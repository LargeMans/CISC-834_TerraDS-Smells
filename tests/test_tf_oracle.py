import csv
import importlib.util
import io
import json
import sys
import tarfile
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


runner = load("detect_resource_smells")
maker = load("make_tf_oracle")
scorer = load("score_tf_oracle")
from terrasmells import resource_rules as rr  # noqa: E402
from terrasmells import tf_codebook as book  # noqa: E402

DB_BAD = 'resource "aws_db_instance" "main" {\n  engine = "mysql"\n  storage_encrypted = false\n  instance_class = "db.t3.micro"\n}\n'
DB_GOOD = 'resource "aws_db_instance" "main" {\n  storage_encrypted = true\n}\n'
IP_ONLY = 'resource "aws_subnet" "s" {\n  map_public_ip_on_launch = true\n}\n'
ADMIN = 'resource "aws_iam_role_policy_attachment" "a" {\n  role = "x"\n  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}\n'
EBS_ABSENT = 'resource "aws_ebs_volume" "v" { size = 1 }\n'


def inner(members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def write_archive(path, repos):
    with tarfile.open(path, "w:gz") as tar:
        for repo_id, files in repos.items():
            data = inner([(f"{repo_id}/{name}", text.encode()) for name, text in files.items()])
            info = tarfile.TarInfo(f"{repo_id}.tar.gz")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


@pytest.fixture
def world(tmp_path):
    repos = {str(i): {"main.tf": DB_BAD} for i in range(101, 109)}       # eight repositories with an explicit database smell
    repos["109"] = {"main.tf": DB_BAD, "subnet.tf": IP_ONLY}              # excluded below
    repos["110"] = {"main.tf": DB_GOOD, "subnet.tf": IP_ONLY}             # only a public-IP finding
    repos["111"] = {"iam.tf": ADMIN, "ebs.tf": EBS_ABSENT}                # a statement-level finding and an absent default
    archive = tmp_path / "TerraDS.tar.gz"
    write_archive(archive, repos)
    out = tmp_path / "tf"
    assert runner.main(["--archive", str(archive), "--out", str(out), "--workers", "1"]) == 0
    excluded = tmp_path / "excluded.csv"
    excluded.write_text("REPO_ID,CLASS\n109,tutorial\n")
    return {"archive": archive, "instances": Path(f"{out}.instances.csv"), "excluded": excluded, "dir": tmp_path}


def rows(path):
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


# --- the codebook ----------------------------------------------------------------------


def test_codebook_covers_every_rule_that_can_flag_an_explicit_setting():
    ids = set(rr.RULE_IDS) | {r[0] for r in rr.IAM_RULES}
    skipped = {i for i in ids if i.startswith(book.SKIPPED_PREFIXES)}
    assert skipped and all(i.startswith("publicip.") for i in skipped)
    assert book.ABSENT_ONLY <= ids
    assert set(book.BOOK) == ids - skipped - book.ABSENT_ONLY
    for rid, (title, definition) in book.BOOK.items():
        assert title and definition.endswith("."), rid
    shown = book.codebook(["enc_rest.db_instance"])["enc_rest.db_instance"]
    assert shown["tp"] == book.TP_TAGS and shown["fp"] == book.FP_TAGS


def test_absent_only_rules_never_yield_an_insecure_status():
    """If one of them could, it would need a codebook entry; this guards the list."""
    from terrasmells import parse_bytes
    samples = [DB_BAD, EBS_ABSENT, 'resource "aws_s3_bucket" "b" { acl = "public-read" }\n', 'resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }\n',
               'resource "aws_security_group" "g" { name = "g" }\n', 'resource "aws_cloudwatch_log_group" "l" { name = "l" }\n',
               'resource "aws_cloudfront_distribution" "d" { enabled = true }\n', 'resource "azurerm_key_vault_secret" "s" { name = "s" }\n']
    for text in samples:
        parsed = parse_bytes(text.encode(), "x.tf")
        res = rr.build_resources(parsed, "x.tf")
        for rule_id, _, status in rr.evaluate(res, rr.Context()):
            if rule_id in book.ABSENT_ONLY:
                assert status != rr.INSECURE, rule_id


# --- pool and sample -------------------------------------------------------------------


def test_pool_is_explicit_only_without_skipped_rules_or_excluded_repos(world):
    excluded = maker.read_excluded(world["excluded"])
    pool, stats = maker.build_pool(world["instances"], excluded)
    assert set(pool) == {"enc_rest.db_instance", "iam.admin_policy_arn"}
    assert set(pool["enc_rest.db_instance"]) == {str(i) for i in range(101, 109)}   # 109 excluded
    assert stats["excluded_repo"] >= 1 and stats["skipped_rule"] >= 2 and stats["not_explicit"] >= 1
    path, line, resource = pool["enc_rest.db_instance"]["101"][0]
    assert (path, line, resource) == ("main.tf", 1, "aws_db_instance.main")
    assert pool["iam.admin_policy_arn"]["111"][0][2] == ""


def test_pool_without_exclusions_keeps_the_excluded_repo(world):
    pool, _ = maker.build_pool(world["instances"], set())
    assert "109" in pool["enc_rest.db_instance"]


def test_one_site_per_repo_n_per_rule_and_census_of_small_pools(world):
    pool, _ = maker.build_pool(world["instances"], maker.read_excluded(world["excluded"]))
    cands = maker.draw_candidates(pool, seed=7, n=3, spare=2)
    assert [len(c) for c in cands.values()] == [5, 1]
    db = cands["enc_rest.db_instance"]
    assert len({c["repo_id"] for c in db}) == len(db)
    readable = {(c["repo_id"], c["path"]) for cs in cands.values() for c in cs}
    items, strata, short = maker.select_items(cands, readable, pool, 3, 7)
    by = {s["rule"]: s for s in strata}
    assert (by["enc_rest.db_instance"]["N"], by["enc_rest.db_instance"]["n"]) == (8, 3)
    assert (by["iam.admin_policy_arn"]["N"], by["iam.admin_policy_arn"]["n"]) == (1, 1)   # judged in full
    assert not short and len(items) == 4
    assert sorted(s["order"] for s in items) == [1, 2, 3, 4]
    assert len({s["item_id"] for s in items}) == 4


def test_sample_is_deterministic_and_seed_dependent(world):
    pool, _ = maker.build_pool(world["instances"], set())
    first = maker.draw_candidates(pool, 1, 3, 0)["enc_rest.db_instance"]
    again = maker.draw_candidates(pool, 1, 3, 0)["enc_rest.db_instance"]
    other = [maker.draw_candidates(pool, s, 3, 0)["enc_rest.db_instance"] for s in range(2, 8)]
    assert [c["repo_id"] for c in first] == [c["repo_id"] for c in again]
    assert any([c["repo_id"] for c in o] != [c["repo_id"] for c in first] for o in other)


def test_first_candidates_that_can_be_read_are_used(world):
    pool, _ = maker.build_pool(world["instances"], set())
    cands = maker.draw_candidates(pool, 3, 2, 2)
    db = cands["enc_rest.db_instance"]
    readable = {(c["repo_id"], c["path"]) for c in db[1:]} | {(c["repo_id"], c["path"]) for c in cands["iam.admin_policy_arn"]}
    items, _, short = maker.select_items(cands, readable, pool, 2, 3)
    chosen = [s["repo_id"] for s in items if s["rule"] == "enc_rest.db_instance"]
    assert sorted(chosen) == sorted(c["repo_id"] for c in db[1:3]) and not short


# --- sources and page ------------------------------------------------------------------


def test_fetch_sources_reads_only_what_is_wanted(world):
    got = maker.fetch_sources(world["archive"], {"102": {"main.tf"}, "111": {"iam.tf", "missing.tf"}})
    assert set(got) == {("102", "main.tf"), ("111", "iam.tf")}
    assert got[("102", "main.tf")] == DB_BAD.encode()


def test_block_view_marks_the_resource_and_the_iam_window():
    item = {"line": 3, "path": "main.tf", "resource": "aws_db_instance.main", "rule": "enc_rest.db_instance"}
    text = "# top\n# more\n" + DB_BAD + "\n# after\n# after 2\n# after 3\n# after 4\n"
    view = maker.block_view(item, text.encode())
    assert view["text"] == "aws_db_instance.main" and view["end"] == 7 and view["start"] == 1
    assert view["lines"][2].startswith("resource") and view["lines"][-1] == "# after 2"
    assert view["marks"] == [5]   # the storage_encrypted = false line
    iam = maker.block_view({"line": 3, "path": "a.tf", "resource": ""}, b"a\nb\n  policy_arn = \"x\"\nd\n")
    assert iam["text"] == 'policy_arn = "x"' and iam["end"] == 3 and iam["start"] == 1
    gone = maker.block_view({"line": 99, "path": "main.tf", "resource": "aws_db_instance.main", "rule": "enc_rest.db_instance"}, DB_BAD.encode())
    assert gone["text"] == "aws_db_instance.main" and gone["end"] == 99 and gone["marks"] == []


def test_end_to_end(world, tmp_path):
    out = tmp_path / "oracle_tf"
    code = maker.main(["--archive", str(world["archive"]), "--instances", str(world["instances"]),
                       "--exclude", str(world["excluded"]), "--out-dir", str(out), "--n", "3", "--spare", "2"])
    assert code == 0
    items = rows(out / "items.csv")
    assert len(items) == 4 and {i["rule"] for i in items} == {"enc_rest.db_instance", "iam.admin_policy_arn"}
    assert "109" not in {i["repo_id"] for i in items}
    strata = {r["rule"]: r for r in rows(out / "strata.csv")}
    assert (strata["enc_rest.db_instance"]["N"], strata["enc_rest.db_instance"]["n"], strata["enc_rest.db_instance"]["instances"]) == ("8", "3", "8")
    info = json.loads((out / "oracle-info.json").read_text())
    assert info["items"] == 4 and info["excluded_repos"] == 1 and info["unreadable_candidates"] == 0
    page = (out / "label.html").read_text()
    assert "__ORACLE_DATA__" not in page and "Terraform rule labelling" in page and info["set_id"] in page
    data = json.loads(page.split('id="oracle-data">')[1].split("</script>")[0].replace("\\u003c", "<").replace("\\u003e", ">").replace("\\u0026", "&"))
    assert data["heading"] == "Terraform rule labelling" and "Yes = " in data["general"]
    assert set(data["codebook"]) == {"enc_rest.db_instance", "iam.admin_policy_arn"}
    db = next(i for i in data["items"] if i["smell"] == "enc_rest.db_instance")
    assert db["text"] == "aws_db_instance.main" and db["line"] == 1 and db["end"] == 5 and db["lines"][0].startswith("resource")
    assert db["marks"] == [3]
    assert "storage_encrypted = false" in db["lines"][2]
    again = tmp_path / "again"
    assert maker.main(["--archive", str(world["archive"]), "--instances", str(world["instances"]),
                       "--exclude", str(world["excluded"]), "--out-dir", str(again), "--n", "3", "--spare", "2"]) == 0
    assert (again / "items.csv").read_text() == (out / "items.csv").read_text()


def test_errors_are_reported_not_raised(world, tmp_path, capsys):
    assert maker.main(["--archive", str(tmp_path / "nope.tar.gz"), "--instances", str(world["instances"]), "--out-dir", str(tmp_path / "o")]) == 2
    assert maker.main(["--archive", str(world["archive"]), "--instances", str(world["instances"]), "--out-dir", str(tmp_path / "o"), "--n", "0"]) == 2
    assert "error" in capsys.readouterr().err


# --- scoring ---------------------------------------------------------------------------


def make_labels(path, items, verdicts, rater="ab", tags=None):
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["item_id", "rater", "verdict", "tag", "notes", "timestamp"])
        for it, v in zip(items, verdicts):
            w.writerow([it["item_id"], rater, v, (tags or {}).get(it["item_id"], ""), "", ""])


@pytest.fixture
def oracle(world, tmp_path):
    out = tmp_path / "oracle_tf"
    maker.main(["--archive", str(world["archive"]), "--instances", str(world["instances"]),
                "--exclude", str(world["excluded"]), "--out-dir", str(out), "--n", "4", "--spare", "0"])
    return out


def test_census_rule_is_exact_and_sampled_rule_is_scaled(oracle, tmp_path, capsys):
    items = rows(oracle / "items.csv")
    verdicts = ["TP" if it["rule"] == "iam.admin_policy_arn" or n % 2 == 0 else "FP" for n, it in enumerate(items)]
    labels = tmp_path / "labels_ab.csv"
    make_labels(labels, items, verdicts)
    out_csv = tmp_path / "res.csv"
    assert scorer.main(["--oracle-dir", str(oracle), "--labels", str(labels), "--draws", "300", "--out-csv", str(out_csv)]) == 0
    res = {(r["kind"], r["scope"]): r for r in rows(out_csv)}
    iam = res[("rule", "iam.admin_policy_arn")]
    assert (iam["N"], iam["n"], iam["tp"], iam["fp"]) == ("1", "1", "1", "0")
    assert float(iam["precision"]) == 1.0 and float(iam["lo"]) == 1.0 and float(iam["hi"]) == 1.0   # judged in full
    db_items = [(it, v) for it, v in zip(items, verdicts) if it["rule"] == "enc_rest.db_instance"]
    tp = sum(v == "TP" for _, v in db_items)
    db = res[("rule", "enc_rest.db_instance")]
    assert (db["N"], db["n"], db["tp"], db["fp"]) == ("8", "4", str(tp), str(4 - tp))
    assert float(db["precision"]) == pytest.approx(tp / 4)      # 8 pairs, 4 judged, rest assumed at the sample rate
    assert float(db["lo"]) < float(db["precision"]) < float(db["hi"])
    allr = res[("all", "ALL")]
    assert allr["N"] == "9" and float(allr["precision"]) == pytest.approx((tp / 4 * 8 + 1) / 9)
    assert "ALL RULES" in capsys.readouterr().out


def test_unlabelled_items_need_allow_partial(oracle, tmp_path, capsys):
    items = rows(oracle / "items.csv")
    labels = tmp_path / "labels_ab.csv"
    make_labels(labels, items[:2], ["TP", "TP"])
    assert scorer.main(["--oracle-dir", str(oracle), "--labels", str(labels), "--draws", "50"]) == 2
    assert "no label" in capsys.readouterr().err


def test_two_raters_kappa_and_tags(oracle, tmp_path, capsys):
    items = rows(oracle / "items.csv")
    first, second = tmp_path / "labels_a.csv", tmp_path / "labels_b.csv"
    tags = {it["item_id"]: "plain" for it in items}
    make_labels(first, items, ["TP"] * len(items), "a", tags)
    make_labels(second, items, ["TP"] * (len(items) - 1) + ["FP"], "b")
    assert scorer.main(["--oracle-dir", str(oracle), "--labels", str(first), str(second), "--draws", "50",
                        "--disagreements", str(tmp_path / "dis.csv")]) == 0
    out = capsys.readouterr().out
    assert "Cohen's kappa" in out and "disagreements" in out and "Yes: plain" in out
    assert len(rows(tmp_path / "dis.csv")) == 1


def test_labels_from_another_sample_are_rejected(oracle, tmp_path, capsys):
    labels = tmp_path / "labels_x.csv"
    labels.write_text("item_id,rater,verdict,tag,notes,timestamp\nffffffffff,x,TP,,,\n")
    assert scorer.main(["--oracle-dir", str(oracle), "--labels", str(labels)]) == 2
    assert "not in items.csv" in capsys.readouterr().err
