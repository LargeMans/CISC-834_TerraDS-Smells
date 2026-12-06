"""Tests for the oracle: make_oracle.py builds one labelling sample with two parts (the five shared smells and
the Terraform resource rules) and score_oracle.py scores both parts from the same label files."""
import csv
import importlib.util
import io
import json
import re
import sys
import tarfile
from collections import Counter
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
make_oracle = load("make_oracle")
score_oracle = load("score_oracle")
from terrasmells import resource_rules as rr  # noqa: E402
from terrasmells import tf_codebook as book  # noqa: E402

FIXTURE = (
    '# TODO tighten this\n'                                      # 1  comment, flagged by all
    '# workaround for the old agent\n'                           # 2  comment, cue only
    'resource "aws_db_instance" "db" {\n'                        # 3
    '  password = "hunter2"\n'                                   # 4  secret, flagged by all
    '  url      = "http://example.com/x"\n'                      # 5  http, flagged by all
    '}\n'                                                        # 6
    'resource "aws_security_group_rule" "r" {\n'                 # 7
    '  type        = "ingress"\n'                                # 8
    '  cidr_blocks = ["0.0.0.0/0"]\n'                            # 9  ip, flagged by all
    '}\n'                                                        # 10
    'resource "aws_lb_listener" "l" {\n'                         # 11
    '  protocol = "HTTP"\n'                                      # 12 http, cue only
    '}\n'                                                        # 13
    'resource "aws_security_group_rule" "v6" {\n'                # 14
    '  ipv6_cidr_blocks = ["::/0"]\n'                            # 15 ip, cue only
    '}\n'                                                        # 16
    'resource "x" "y" {\n'                                       # 17
    '  source = "https://example.com/tool.jar"\n'                # 18 integrity, cue only
    '  access_key = "AKIAEXAMPLE"\n'                             # 19 secret, adapted_tf only
    '  token = "abcdef"\n'                                       # 20 secret, adapted + adapted_tf
    '}\n'
)
HOSTILE = '# TODO </script><script>window.__pwned = 1</script>   end\nx = 1\n'
SHARED_ITEMS = 11   # the sites of FIXTURE and HOSTILE; every stratum is small enough to be judged in full

DB_BAD = 'resource "aws_db_instance" "main" {\n  engine = "mysql"\n  storage_encrypted = false\n  instance_class = "db.t3.micro"\n}\n'
DB_GOOD = 'resource "aws_db_instance" "main" {\n  storage_encrypted = true\n}\n'
IP_ONLY = 'resource "aws_subnet" "s" {\n  map_public_ip_on_launch = true\n}\n'
ADMIN = 'resource "aws_iam_role_policy_attachment" "a" {\n  role = "x"\n  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}\n'
EBS_ABSENT = 'resource "aws_ebs_volume" "v" { size = 1 }\n'
TF_RULES = {"enc_rest.db_instance", "iam.admin_policy_arn"}
SMELLS = {"secret", "http", "ip", "comment", "integrity"}


def make_tree(tmp_path, files):
    root = tmp_path / "root"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    paths = tmp_path / "paths.txt"
    paths.write_text("\n".join(files) + "\n")
    return root, paths


@pytest.fixture
def tree(tmp_path):
    return make_tree(tmp_path, {"repo-terrads/1/1/a.tf": FIXTURE, "repo-terrads/2/b.tf": HOSTILE})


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
    """A small archive run through the resource rules: the inputs of the Terraform part."""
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
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def build(root, paths_file):
    rels = [ln for ln in paths_file.read_text().splitlines() if ln]
    return make_oracle.build_pool(root, rels)


# --- identity -----------------------------------------------------------------


def test_normalize_path_strips_only_the_redundant_repo_folder():
    assert make_oracle.normalize_path("repo-terrads/12/12/main.tf") == ("12", "main.tf")
    assert make_oracle.normalize_path("repo-terrads/12/modules/x.tf") == ("12", "modules/x.tf")
    assert make_oracle.normalize_path("repo-terrads/12/123/x.tf") == ("12", "123/x.tf")
    assert make_oracle.normalize_path("somewhere/else.tf") == ("", "somewhere/else.tf")


def test_item_id_is_stable_across_path_layouts(tmp_path):
    a = make_tree(tmp_path / "a", {"repo-terrads/1/1/a.tf": FIXTURE})
    b = make_tree(tmp_path / "b", {"repo-terrads/1/a.tf": FIXTURE})
    ids = []
    for root, paths in (a, b):
        sites, _ = build(root, paths)
        items, _ = make_oracle.draw_sample(sites, 1, 8, 14, 200, 12)
        ids.append(sorted(i["item_id"] for i in items))
    assert ids[0] == ids[1] and len(ids[0]) == len(set(ids[0]))


# --- shared part: pool and strata ---------------------------------------------


def stratum_of(sites, smell, line):
    (hit,) = [s for s in sites if s["smell"] == smell and s["line"] == line and s["path"] == "a.tf"]
    return make_oracle.stratum_name(hit["flags"])


def test_strata_follow_the_rule_sets(tree):
    sites, stats = build(*tree)
    assert stats["parsed"] == 2
    assert stratum_of(sites, "comment", 1) == "paper+adapted+adapted_tf"
    assert stratum_of(sites, "comment", 2) == "cue_only"
    assert stratum_of(sites, "secret", 4) == "paper+adapted+adapted_tf"
    assert stratum_of(sites, "secret", 19) == "adapted_tf"
    assert stratum_of(sites, "secret", 20) == "adapted+adapted_tf"
    assert stratum_of(sites, "http", 5) == "paper+adapted+adapted_tf"
    assert stratum_of(sites, "http", 12) == "cue_only"
    assert stratum_of(sites, "ip", 9) == "paper+adapted+adapted_tf"
    assert stratum_of(sites, "ip", 15) == "cue_only"
    assert stratum_of(sites, "integrity", 18) == "cue_only"


def test_a_cue_on_a_flagged_site_is_not_a_second_site(tree):
    sites, _ = build(*tree)
    keys = [(s["source_path"], s["smell"], s["line"], s["key"]) for s in sites]
    assert len(keys) == len(set(keys))
    # `password` matches the loose secret cue too, but it stays one site, in its flagged stratum
    assert stratum_of(sites, "secret", 4) == "paper+adapted+adapted_tf"


def test_a_second_credential_on_a_flagged_line_is_still_a_candidate(tmp_path):
    root, paths = make_tree(tmp_path, {"repo-terrads/1/a.tf": 'x = { username = "bob", psk = "abc12345" }\n'})
    sites, _ = build(root, paths)
    found = {s["key"]: make_oracle.stratum_name(s["flags"]) for s in sites if s["smell"] == "secret"}
    assert found == {"username": "adapted+adapted_tf", "psk": "cue_only"}


def test_unparsable_and_missing_files_are_counted_not_sampled(tmp_path):
    root, paths = make_tree(tmp_path, {"repo-terrads/1/bad.tf": '# TODO x\nresource "a" "b" {\n  x =\n'})
    paths.write_text("repo-terrads/1/bad.tf\nrepo-terrads/1/gone.tf\n../escape.tf\n")
    sites, stats = build(root, paths)
    assert sites == [] and stats["parse_failed"] == 1 and stats["missing_file"] == 1 and stats["unsafe_path"] == 1


# --- shared part: sampling ----------------------------------------------------


def many_sites(n_flagged, n_cue):
    base = {"key": "k", "text": "t", "where": "attr", "context": "", "repo_id": "1", "path": "f.tf", "source_path": "f.tf", "full": None}
    sites = [{**base, "smell": "ip", "line": i, "flags": (True, True, True)} for i in range(1, n_flagged + 1)]
    sites += [{**base, "smell": "ip", "line": 1000 + i, "flags": (False, False, False)} for i in range(n_cue)]
    return sites


def test_sample_sizes_census_and_determinism():
    sites = many_sites(300, 5)
    items, strata = make_oracle.draw_sample(sites, 834, n_small=8, n_large=14, large_at=200, n_cue=12)
    by = {r["stratum"]: r for r in strata}
    assert by["paper+adapted+adapted_tf"]["N"] == 300 and by["paper+adapted+adapted_tf"]["n"] == 14
    assert by["cue_only"]["N"] == 5 and by["cue_only"]["n"] == 5  # a small stratum is judged in full
    assert len(items) == 19
    again, _ = make_oracle.draw_sample(sites, 834, 8, 14, 200, 12)
    assert [i["item_id"] for i in items] == [i["item_id"] for i in again]
    other, _ = make_oracle.draw_sample(sites, 835, 8, 14, 200, 12)
    assert {i["item_id"] for i in items} != {i["item_id"] for i in other}


def test_each_stratum_has_its_own_random_stream():
    sites = many_sites(300, 50)
    first, _ = make_oracle.draw_sample(sites, 7, 8, 14, 200, 12)
    extra = [{**sites[0], "smell": "http", "line": 9999, "key": "z", "flags": (True, False, False)}]
    second, _ = make_oracle.draw_sample(sites + extra, 7, 8, 14, 200, 12)
    ids = lambda items: {i["item_id"] for i in items if i["smell"] == "ip"}  # noqa: E731
    assert ids(first) == ids(second)


def test_items_are_shuffled_across_strata():
    items, _ = make_oracle.draw_sample(many_sites(300, 50), 834, 8, 14, 200, 12)
    order = [i["stratum"] for i in items]
    assert order != sorted(order) and [i["order"] for i in items] == list(range(1, len(items) + 1))


# --- terraform part: the codebook ----------------------------------------------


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


def test_terraform_rule_ids_do_not_collide_with_the_shared_smells():
    assert not SMELLS & set(book.BOOK) and set(book.BOOK) <= set(make_oracle.RULE_ORDER)   # every sampled rule has a place in the order
    assert set(make_oracle.CODEBOOK) == SMELLS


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


# --- terraform part: pool and sample -------------------------------------------


def test_pool_is_explicit_only_without_skipped_rules_or_excluded_repos(world):
    excluded = make_oracle.read_excluded(world["excluded"])
    pool, stats = make_oracle.tf_build_pool(world["instances"], excluded)
    assert set(pool) == TF_RULES
    assert set(pool["enc_rest.db_instance"]) == {str(i) for i in range(101, 109)}   # 109 excluded
    assert stats["excluded_repo"] >= 1 and stats["skipped_rule"] >= 2 and stats["not_explicit"] >= 1
    path, line, resource = pool["enc_rest.db_instance"]["101"][0]
    assert (path, line, resource) == ("main.tf", 1, "aws_db_instance.main")
    assert pool["iam.admin_policy_arn"]["111"][0][2] == ""


def test_pool_without_exclusions_keeps_the_excluded_repo(world):
    pool, _ = make_oracle.tf_build_pool(world["instances"], set())
    assert "109" in pool["enc_rest.db_instance"]


def test_one_site_per_repo_n_per_rule_and_census_of_small_pools(world):
    pool, _ = make_oracle.tf_build_pool(world["instances"], make_oracle.read_excluded(world["excluded"]))
    cands = make_oracle.tf_draw_candidates(pool, seed=7, n=3, spare=2)
    assert [len(c) for c in cands.values()] == [5, 1]
    db = cands["enc_rest.db_instance"]
    assert len({c["repo_id"] for c in db}) == len(db)
    readable = {(c["repo_id"], c["path"]) for cs in cands.values() for c in cs}
    items, strata, short = make_oracle.tf_select_items(cands, readable, pool, 3, 7)
    by = {s["rule"]: s for s in strata}
    assert (by["enc_rest.db_instance"]["N"], by["enc_rest.db_instance"]["n"]) == (8, 3)
    assert (by["iam.admin_policy_arn"]["N"], by["iam.admin_policy_arn"]["n"]) == (1, 1)   # judged in full
    assert not short and len(items) == 4
    assert sorted(s["order"] for s in items) == [1, 2, 3, 4]
    assert len({s["item_id"] for s in items}) == 4


def test_terraform_sample_is_deterministic_and_seed_dependent(world):
    pool, _ = make_oracle.tf_build_pool(world["instances"], set())
    draw = lambda seed: [c["repo_id"] for c in make_oracle.tf_draw_candidates(pool, seed, 3, 0)["enc_rest.db_instance"]]  # noqa: E731
    assert draw(1) == draw(1)
    assert any(draw(s) != draw(1) for s in range(2, 8))


def test_first_candidates_that_can_be_read_are_used(world):
    pool, _ = make_oracle.tf_build_pool(world["instances"], set())
    cands = make_oracle.tf_draw_candidates(pool, 3, 2, 2)
    db = cands["enc_rest.db_instance"]
    readable = {(c["repo_id"], c["path"]) for c in db[1:]} | {(c["repo_id"], c["path"]) for c in cands["iam.admin_policy_arn"]}
    items, _, short = make_oracle.tf_select_items(cands, readable, pool, 2, 3)
    chosen = [s["repo_id"] for s in items if s["rule"] == "enc_rest.db_instance"]
    assert sorted(chosen) == sorted(c["repo_id"] for c in db[1:3]) and not short


# --- terraform part: sources and block view ---------------------------------------


def test_fetch_sources_reads_only_what_is_wanted(world):
    got = make_oracle.fetch_sources(world["archive"], {"102": {"main.tf"}, "111": {"iam.tf", "missing.tf"}})
    assert set(got) == {("102", "main.tf"), ("111", "iam.tf")}
    assert got[("102", "main.tf")] == DB_BAD.encode()


def test_block_view_marks_the_resource_and_the_iam_window():
    item = {"line": 3, "path": "main.tf", "resource": "aws_db_instance.main", "rule": "enc_rest.db_instance"}
    text = "# top\n# more\n" + DB_BAD + "\n# after\n# after 2\n# after 3\n# after 4\n"
    view = make_oracle.block_view(item, text.encode())
    assert view["text"] == "aws_db_instance.main" and view["end"] == 7 and view["start"] == 1
    assert view["lines"][2].startswith("resource") and view["lines"][-1] == "# after 2"
    assert view["marks"] == [5]   # the storage_encrypted = false line
    iam = make_oracle.block_view({"line": 3, "path": "a.tf", "resource": ""}, b"a\nb\n  policy_arn = \"x\"\nd\n")
    assert iam["text"] == 'policy_arn = "x"' and iam["end"] == 3 and iam["start"] == 1
    gone = make_oracle.block_view({"line": 99, "path": "main.tf", "resource": "aws_db_instance.main", "rule": "enc_rest.db_instance"}, DB_BAD.encode())
    assert gone["text"] == "aws_db_instance.main" and gone["end"] == 99 and gone["marks"] == []


# --- the combined build --------------------------------------------------------


def run_cli(tree, world, out_dir, *extra):
    """Build the whole oracle (three Terraform repositories per rule); later options override the defaults."""
    root, paths = tree
    args = ["--paths", str(paths), "--root", str(root), "--archive", str(world["archive"]), "--instances", str(world["instances"]),
            "--exclude", str(world["excluded"]), "--out-dir", str(out_dir), "--tf-n", "3", "--tf-spare", "2"]
    return make_oracle.main([*args, *extra])


def embedded(html):
    match = re.search(r'<script type="application/json" id="oracle-data">(.*?)</script>', html, re.S)
    return json.loads(match.group(1))


@pytest.fixture
def built(tree, world, tmp_path):
    out = tmp_path / "oracle"
    assert run_cli(tree, world, out) == 0
    return out


def test_cli_writes_one_oracle_with_both_parts(built):
    assert sorted(p.name for p in built.iterdir()) == ["items.csv", "label.html", "oracle-info.json", "strata.csv"]
    items = rows(built / "items.csv")
    assert len(items) == SHARED_ITEMS + 4 and [int(i["order"]) for i in items] == list(range(1, len(items) + 1))
    assert [i["part"] for i in items] == ["shared"] * SHARED_ITEMS + ["terraform"] * 4          # shared part first
    assert len({i["item_id"] for i in items}) == len(items)
    assert {i["smell"] for i in items if i["part"] == "shared"} <= SMELLS
    assert {i["smell"] for i in items if i["part"] == "terraform"} == TF_RULES
    shared = next(i for i in items if i["part"] == "shared")
    assert shared["stratum"] and shared["flagged_by"] is not None and shared["family"] == "" and shared["repo_instances"] == ""
    tf = next(i for i in items if i["part"] == "terraform")
    assert tf["stratum"] == "" and tf["family"] and tf["repo_instances"] and tf["in_paper"] == ""

    strata = rows(built / "strata.csv")
    s_rows, t_rows = ([r for r in strata if r["part"] == p] for p in ("shared", "terraform"))
    assert sum(int(r["N"]) for r in s_rows) == SHARED_ITEMS and all(r["n"] == r["N"] for r in s_rows)
    by = {r["smell"]: r for r in t_rows}
    assert set(by) == TF_RULES
    assert (by["enc_rest.db_instance"]["N"], by["enc_rest.db_instance"]["n"], by["enc_rest.db_instance"]["instances"]) == ("8", "3", "8")
    assert (by["iam.admin_policy_arn"]["N"], by["iam.admin_policy_arn"]["n"]) == ("1", "1")   # judged in full
    assert by["enc_rest.db_instance"]["title"] and by["enc_rest.db_instance"]["stratum"] == ""

    info = json.loads((built / "oracle-info.json").read_text())
    assert info["items"] == len(items) and info["shared"]["items"] == SHARED_ITEMS and info["terraform"]["items"] == 4
    assert info["terraform"]["rules"] == 2 and info["terraform"]["unreadable_candidates"] == 0 and info["excluded_repos"] == 1
    assert info["terraform"]["pool_repo_rule_pairs"] == 9 and info["shared"]["pool_sites"] == SHARED_ITEMS


def test_page_is_blinded_and_carries_both_parts(built):
    html = (built / "label.html").read_text(encoding="utf-8")
    data = embedded(html)
    info = json.loads((built / "oracle-info.json").read_text())
    assert "__ORACLE_DATA__" not in html and data["set_id"] == info["set_id"] and info["set_id"] in html
    for hidden in ("cue_only", "adapted_tf", "paper+adapted", "in_paper", "flagged_by", "stratum"):
        assert hidden not in html
    assert data["heading"] == "Security smell labelling"
    assert set(data["parts"]) == {"shared", "terraform"} and "Yes = " in data["parts"]["terraform"]["general"]
    assert "general" not in data["parts"]["shared"] and data["parts"]["shared"]["title"] != data["parts"]["terraform"]["title"]
    assert set(data["codebook"]) == SMELLS | TF_RULES   # only the Terraform rules that are in the sample

    page = data["items"]
    assert [i["part"] for i in page] == ["shared"] * SHARED_ITEMS + ["terraform"] * 4
    assert [i["id"] for i in page] == [r["item_id"] for r in rows(built / "items.csv")]
    assert set(page[0]) == {"id", "part", "smell", "repo", "path", "line", "text", "start", "lines"}
    assert set(page[-1]) == {"id", "part", "smell", "repo", "path", "line", "end", "marks", "text", "start", "lines"}
    db = next(i for i in page if i["smell"] == "enc_rest.db_instance")
    assert db["text"] == "aws_db_instance.main" and db["line"] == 1 and db["end"] == 5 and db["lines"][0].startswith("resource")
    assert db["marks"] == [3] and "storage_encrypted = false" in db["lines"][2]


def test_untrusted_file_text_cannot_break_out_of_the_page(built):
    html = (built / "label.html").read_text(encoding="utf-8")
    assert "<script>window.__pwned" not in html and "</script><script>" not in html
    assert "\u2028" not in html and "\u2029" not in html   # raw line separators would end a JS string early
    hostile = [i for i in embedded(html)["items"] if i["path"] == "b.tf"]
    assert hostile and "</script><script>window.__pwned = 1</script>" in hostile[0]["text"] + "".join(hostile[0]["lines"])


def test_build_is_deterministic_and_seed_dependent(tree, world, built, tmp_path):
    again = tmp_path / "again"
    assert run_cli(tree, world, again) == 0
    for name in ("items.csv", "strata.csv"):
        assert (again / name).read_text() == (built / name).read_text()
    assert embedded((again / "label.html").read_text())["set_id"] == embedded((built / "label.html").read_text())["set_id"]
    other = tmp_path / "other"
    assert run_cli(tree, world, other, "--seed", "7") == 0
    assert {r["item_id"] for r in rows(other / "items.csv") if r["part"] == "terraform"} != \
        {r["item_id"] for r in rows(built / "items.csv") if r["part"] == "terraform"}


def test_exclusion_list_applies_to_both_parts(tree, world, tmp_path):
    root, paths = tree
    excl = tmp_path / "excluded2.csv"
    excl.write_text("REPO_ID,FULL_NAME,CLASS,SOURCE,REASON,EVIDENCE\n2,x/y,tutorial,metadata,workshop,x\n109,x/z,vulnerable,metadata,intended,x\n"
                    "101,x/w,tutorial,metadata,workshop,x\n")
    out = tmp_path / "o2"
    assert run_cli(tree, world, out, "--exclude", str(excl)) == 0
    items = rows(out / "items.csv")
    assert {i["repo_id"] for i in items if i["part"] == "shared"} == {"1"} and "2" not in {i["repo_id"] for i in items}
    assert "101" not in {i["repo_id"] for i in items}
    info = json.loads((out / "oracle-info.json").read_text())
    assert info["shared"]["files"]["excluded_repo"] == 1 and info["exclusion_list"] == str(excl) and info["excluded_repos"] == 3
    assert info["terraform"]["pool_repo_rule_pairs"] == 8   # seven database repositories and the policy attachment
    assert make_oracle.main(["--paths", str(paths), "--root", str(root), "--archive", str(world["archive"]),
                             "--instances", str(world["instances"]), "--exclude", str(tmp_path / "none.csv")]) == 2


def test_cli_errors(tree, world, tmp_path, capsys):
    out = tmp_path / "o"
    assert make_oracle.main(["--paths", str(tmp_path / "nope.txt")]) == 2
    assert run_cli(tree, world, out, "--archive", str(tmp_path / "nope.tar.gz")) == 2
    assert run_cli(tree, world, out, "--instances", str(tmp_path / "nope.csv")) == 2
    assert run_cli(tree, world, out, "--tf-n", "0") == 2
    assert "error" in capsys.readouterr().err and not out.exists()
    # nothing to sample in one part is an error, not an empty oracle
    nothing = make_tree(tmp_path / "n", {"repo-terrads/1/x.tf": 'x = 1\n'})
    assert run_cli(nothing, world, out) == 1
    everything = tmp_path / "everything.csv"
    everything.write_text("REPO_ID\n" + "\n".join(str(i) for i in range(101, 112)) + "\n")
    assert run_cli(tree, world, out, "--exclude", str(everything)) == 1
    assert not out.exists()


# --- agreement ----------------------------------------------------------------


def test_cohen_kappa_known_values():
    pairs = [("TP", "TP")] * 20 + [("TP", "FP")] * 5 + [("FP", "TP")] * 10 + [("FP", "FP")] * 15
    kappa, observed, n = score_oracle.cohen_kappa(pairs)
    assert n == 50 and observed == pytest.approx(0.7) and kappa == pytest.approx(0.4)
    assert score_oracle.cohen_kappa([("TP", "TP")] * 3 + [("FP", "FP")] * 3)[0] == pytest.approx(1.0)
    assert score_oracle.cohen_kappa([("TP", "TP")] * 4)[0] is None  # one category only: undefined
    assert score_oracle.cohen_kappa([])[2] == 0


def test_combine_agreement_disagreement_and_adjudication():
    lab = lambda v, t="": {"verdict": v, "tag": t, "notes": ""}  # noqa: E731
    first = {"a": lab("TP", "ingress"), "b": lab("TP"), "c": lab("FP"), "d": lab("TP")}
    second = {"a": lab("TP", "egress"), "b": lab("FP"), "c": lab("FP")}
    final, info = score_oracle.combine(["a", "b", "c", "d", "e"], first, second, {"b": lab("FP")})
    assert final["b"]["verdict"] == "FP" and info["adjudicated"] == 1
    assert final["a"]["tag"] == "ingress" and info["tag_differs"] == 1
    assert final["d"]["verdict"] == "TP" and info["single_rater"] == 1 and info["unlabelled"] == 1
    final, info = score_oracle.combine(["b"], first, second, None)
    assert final["b"]["verdict"] == "UNSURE" and info["disagreed_unresolved"] == 1


# --- estimation: shared smells ---------------------------------------------------

PROFILES = ["paper", "adapted"]


def stratum(smell, name, N, n, paper, adapted):
    return {"smell": smell, "stratum": name, "N": N, "n": n, "flags": {"paper": paper, "adapted": adapted}}


def tally_of(**counts):
    return {("ip", name): Counter(c) for name, c in counts.items()}


def test_census_reproduces_exact_counts():
    strata = [stratum("ip", "both", 4, 4, True, True), stratum("ip", "cue_only", 2, 2, False, False)]
    tally = tally_of(both={"TP": 3, "FP": 1}, cue_only={"TP": 1, "FP": 1})
    res = score_oracle.score(strata, PROFILES, tally, draws=200)
    m = res[("ip", "paper")]
    assert m["flagged"] == 4 and m["est_true"] == pytest.approx(3)
    assert m["precision"] == pytest.approx(0.75) and m["recall"] == pytest.approx(0.75)
    assert m["f1"] == pytest.approx(0.75)
    assert m["precision_ci"] == (0.75, 0.75) and m["est_true_ci"] == (3, 3)  # nothing sampled: no spread


def test_sampled_strata_scale_up():
    strata = [stratum("ip", "both", 100, 10, True, True), stratum("ip", "cue_only", 100, 10, False, False)]
    tally = tally_of(both={"TP": 8, "FP": 2}, cue_only={"TP": 2, "FP": 8})
    res = score_oracle.score(strata, PROFILES, tally, draws=2000, seed=1)
    m = res[("ip", "paper")]
    assert m["est_true"] == pytest.approx(80) and m["precision"] == pytest.approx(0.8)
    assert m["recall"] == pytest.approx(80 / 100)
    lo, hi = m["precision_ci"]
    assert lo < 0.8 < hi and 0.4 < lo and hi < 1.0
    again = score_oracle.score(strata, PROFILES, tally, draws=2000, seed=1)[("ip", "paper")]
    assert again["precision_ci"] == m["precision_ci"]  # same seed, same interval


def test_known_part_of_a_stratum_is_not_estimated():
    # 8 of 10 sites judged true, all 10 judged: the true count is exactly 8, whatever the prior
    strata = [stratum("ip", "both", 10, 10, True, True)]
    res = score_oracle.score(strata, PROFILES, tally_of(both={"TP": 8, "FP": 2}), draws=100)
    assert res[("ip", "paper")]["est_true_ci"] == (8, 8)


def test_unsure_is_left_out_of_the_rate():
    strata = [stratum("ip", "both", 50, 15, True, True)]
    res = score_oracle.score(strata, PROFILES, tally_of(both={"TP": 8, "FP": 2, "UNSURE": 5}), draws=50)
    assert res[("ip", "paper")]["precision"] == pytest.approx(0.8)


def test_stratum_without_any_judgement_is_an_error():
    strata = [stratum("ip", "both", 50, 5, True, True)]
    with pytest.raises(ValueError, match="no TP/FP labels"):
        score_oracle.score(strata, PROFILES, tally_of(both={"UNSURE": 5}), draws=10)


def test_rule_sets_flag_different_strata():
    strata = [stratum("ip", "both", 10, 10, True, True), stratum("ip", "paper_only", 10, 10, True, False)]
    res = score_oracle.score(strata, PROFILES, tally_of(both={"TP": 9, "FP": 1}, paper_only={"TP": 1, "FP": 9}), draws=20)
    assert res[("ip", "paper")]["precision"] == pytest.approx(0.5)
    assert res[("ip", "adapted")]["precision"] == pytest.approx(0.9)
    assert res[("ip", "adapted")]["recall"] == pytest.approx(0.9 / 1.0)  # 9 of the 10 true sites in the pool
    assert res[("ip", "paper")]["recall"] == pytest.approx(1.0)
    assert res[("ALL", "paper")]["est_true"] == pytest.approx(10)


def test_variant_recodes_tagged_true_positives():
    items = [{"item_id": "a", "smell": "ip", "stratum": "both"}, {"item_id": "b", "smell": "ip", "stratum": "both"}]
    final = {"a": {"verdict": "TP", "tag": "egress"}, "b": {"verdict": "TP", "tag": "ingress"}}
    variant = score_oracle.VARIANTS["ip ingress/bind/other only"]
    assert score_oracle.make_tally(items, final)[("ip", "both")]["TP"] == 2
    t = score_oracle.make_tally(items, final, variant)[("ip", "both")]
    assert (t["TP"], t["FP"]) == (1, 1)


# --- estimation: terraform rules ---------------------------------------------------


def rule_stratum(rule, N, n, family="F"):
    return {"rule": rule, "family": family, "title": rule, "N": N, "n": n}


def test_rule_precision_is_scaled_to_the_pool_and_pooled_by_family():
    strata = [rule_stratum("a", 100, 10), rule_stratum("b", 4, 4), rule_stratum("c", 10, 10, "G")]
    tally = {"a": Counter(TP=8, FP=2), "b": Counter(TP=1, FP=3), "c": Counter(TP=10)}
    res = score_oracle.tf_score(strata, tally, draws=500, seed=3)
    a, b = res[("rule", "a")], res[("rule", "b")]
    assert a["precision"] == pytest.approx(0.8) and a["lo"] < 0.8 < a["hi"]
    assert (b["precision"], b["lo"], b["hi"]) == (0.25, 0.25, 0.25)       # judged in full: no sampling error
    fam = res[("family", "F")]
    assert fam["N"] == 104 and fam["est_true"] == pytest.approx(81) and fam["precision"] == pytest.approx(81 / 104)
    assert res[("all", "ALL")]["N"] == 114 and res[("all", "ALL")]["est_true"] == pytest.approx(91)
    assert score_oracle.tf_score(strata, tally, draws=500, seed=3)[("rule", "a")]["lo"] == a["lo"]   # same seed, same interval
    for m in res.values():
        assert m["lo"] <= m["precision"] <= m["hi"]


def test_rule_without_any_judgement_is_an_error():
    with pytest.raises(ValueError, match="no TP/FP labels"):
        score_oracle.tf_score([rule_stratum("a", 20, 5)], {"a": Counter(UNSURE=5)}, draws=10)


def test_wilson_interval_known_values():
    lo, hi = score_oracle.wilson(0.5, 100)
    assert (lo, hi) == pytest.approx((0.4038, 0.5962), abs=1e-4)
    lo, hi = score_oracle.wilson(1.0, 50)          # all successes: the upper end is exactly 1
    assert hi == pytest.approx(1.0) and lo == pytest.approx(50 / (50 + score_oracle.Z95 ** 2))
    assert score_oracle.wilson(0.0, 50)[0] == 0.0


def test_every_interval_contains_its_estimate_also_when_all_judged_items_agree():
    """The draws from Beta(tp+.5, fp+.5) never reach 1, and the pooled rows used to inherit the shrinkage."""
    strata = [rule_stratum(f"r{i}", 40 + 30 * i, 6, "F" if i % 2 else "G") for i in range(10)]
    for tally in ({r["rule"]: Counter(TP=6) for r in strata},
                  {r["rule"]: Counter(TP=6) if i else Counter(TP=5, FP=1) for i, r in enumerate(strata)},
                  {r["rule"]: Counter(FP=6) for r in strata}):
        for (kind, scope), m in score_oracle.tf_score(strata, tally, draws=300, seed=1).items():
            assert m["lo"] <= m["precision"] <= m["hi"], (kind, scope)
    res = score_oracle.tf_score(strata, {r["rule"]: Counter(TP=6) for r in strata}, draws=300, seed=1)
    assert res[("rule", "r3")]["hi"] == 1.0 and res[("all", "ALL")]["hi"] == 1.0


def test_pooled_interval_does_not_inherit_the_per_rule_shrinkage():
    # 20 rules, 6 of 6 judged in each: the pooled rate is 100% and the interval reflects about 120 judged
    # repositories, not 20 independent Jeffreys priors (which gave an upper bound near 96%)
    strata = [rule_stratum(f"r{i}", 100, 6) for i in range(20)]
    res = score_oracle.tf_score(strata, {s["rule"]: Counter(TP=6) for s in strata}, draws=300, seed=1)
    all_ = res[("all", "ALL")]
    assert all_["precision"] == 1.0 and all_["hi"] == 1.0 and 0.95 < all_["lo"] < 1.0
    # the same with two failures among the 120: the estimate drops and the interval still contains it
    tally = {s["rule"]: Counter(TP=6) for s in strata}
    tally["r0"], tally["r1"] = Counter(TP=5, FP=1), Counter(TP=5, FP=1)
    pooled = score_oracle.tf_score(strata, tally, draws=300, seed=1)[("all", "ALL")]
    assert pooled["precision"] == pytest.approx(1 - 2 / 120) and pooled["lo"] < pooled["precision"] < pooled["hi"] < 1.0


def test_pooled_interval_has_no_spread_when_every_rule_was_judged_in_full():
    strata = [rule_stratum("a", 5, 5), rule_stratum("b", 3, 3)]
    res = score_oracle.tf_score(strata, {"a": Counter(TP=4, FP=1), "b": Counter(TP=3)}, draws=50, seed=1)
    all_ = res[("all", "ALL")]
    assert all_["precision"] == pytest.approx(7 / 8) and (all_["lo"], all_["hi"]) == (all_["precision"], all_["precision"])


def test_pooled_interval_narrows_with_more_judged_repositories_and_has_nominal_coverage():
    import random
    strata = [rule_stratum(f"r{i}", 200, 6) for i in range(30)]
    wide = score_oracle.tf_pooled_ci(strata, {s["rule"]: Counter(TP=5, FP=1) for s in strata})[("all", "ALL")]
    more = [rule_stratum(f"r{i}", 200, 12) for i in range(30)]
    narrow = score_oracle.tf_pooled_ci(more, {s["rule"]: Counter(TP=10, FP=2) for s in more})[("all", "ALL")]
    assert narrow[1] - narrow[0] < wide[1] - wide[0]
    # coverage of the true pooled precision when every rule is 97% precise, 6 repositories judged per rule
    rng, covered, sims = random.Random(5), 0, 400
    for _ in range(sims):
        tally = {}
        for s in strata:
            tp = sum(rng.random() < 0.97 for _ in range(6))
            tally[s["rule"]] = Counter(TP=tp, FP=6 - tp)
        lo, hi = score_oracle.tf_pooled_ci(strata, tally)[("all", "ALL")]
        covered += lo <= 0.97 <= hi
    assert covered / sims >= 0.93


# --- end to end: scoring -------------------------------------------------------------


def label_all(path, items, verdict="TP", rater="r", tf_tag=""):
    """Label every given item the same way (items.csv rows); ip sites get a direction, rules the tag ``tf_tag``."""
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["item_id", "rater", "verdict", "tag", "notes", "timestamp"])
        for it in items:
            tag = "ingress" if it["smell"] == "ip" else (tf_tag if it["part"] == "terraform" else "")
            w.writerow([it["item_id"], rater, verdict, tag, "", ""])


def read_items(out):
    return rows(out / "items.csv")


def only(items, part):
    return [i for i in items if i["part"] == part]


def test_score_cli_end_to_end_scores_both_parts(built, tmp_path, capsys):
    items = read_items(built)
    labels = tmp_path / "l.csv"
    verdicts = {i["item_id"]: ("TP" if i["part"] == "shared" or i["smell"] == "iam.admin_policy_arn" or n % 2 == 0 else "FP")
                for n, i in enumerate(items)}
    with open(labels, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["item_id", "rater", "verdict", "tag", "notes", "timestamp"])
        for i in items:
            w.writerow([i["item_id"], "r", verdicts[i["item_id"]], "ingress" if i["smell"] == "ip" else "", "", ""])
    res = tmp_path / "res"
    assert score_oracle.main(["--oracle-dir", str(built), "--labels", str(labels), "--out-dir", str(res), "--draws", "50"]) == 0
    printed = capsys.readouterr().out
    assert "=== Shared smells ===" in printed and "=== Terraform rules ===" in printed
    assert "As labelled" in printed and "Variant, for reference only: ip ingress/bind/other only" in printed
    assert f"items in sample: {len(items)} (shared {SHARED_ITEMS}, terraform 4)" in printed and "ALL RULES" in printed
    assert sorted(p.name for p in res.iterdir()) == ["results_shared.csv", "results_terraform.csv"]

    shared = rows(res / "results_shared.csv")
    everything = [r for r in shared if r["variant"] == "as labelled" and r["smell"] == "ALL" and r["rule_set"] == "adapted"]
    assert everything and float(everything[0]["precision"]) == pytest.approx(1.0)
    # every shared site was judged true: the adapted set flags 6 of the 11 sites, so recall is 6/11
    assert float(everything[0]["recall"]) == pytest.approx(6 / 11)

    tf = {(r["kind"], r["scope"]): r for r in rows(res / "results_terraform.csv")}
    iam = tf[("rule", "iam.admin_policy_arn")]
    assert (iam["N"], iam["n"], iam["tp"], iam["fp"]) == ("1", "1", "1", "0")
    assert float(iam["precision"]) == 1.0 and float(iam["lo"]) == 1.0 and float(iam["hi"]) == 1.0   # judged in full
    db_items = [i for i in only(items, "terraform") if i["smell"] == "enc_rest.db_instance"]
    tp = sum(verdicts[i["item_id"]] == "TP" for i in db_items)
    db = tf[("rule", "enc_rest.db_instance")]
    assert (db["N"], db["n"], db["tp"], db["fp"]) == ("8", "3", str(tp), str(3 - tp))
    assert float(db["precision"]) == pytest.approx(tp / 3)      # 8 pairs, 3 judged, the rest assumed at the sample rate
    assert float(db["lo"]) <= float(db["precision"]) <= float(db["hi"]) and float(db["lo"]) < float(db["hi"])
    allr = tf[("all", "ALL")]
    assert allr["N"] == "9" and float(allr["precision"]) == pytest.approx((tp / 3 * 8 + 1) / 9)


def test_part_option_scores_one_part_and_ignores_the_other_parts_labels(built, tmp_path, capsys):
    items = read_items(built)
    shared_only = tmp_path / "shared.csv"
    label_all(shared_only, only(items, "shared"))
    args = ["--oracle-dir", str(built), "--draws", "20", "--no-strata"]
    # the Terraform items have no label: scoring both parts is refused and says which part is short
    assert score_oracle.main([*args, "--labels", str(shared_only)]) == 2
    assert "terraform 4" in capsys.readouterr().err
    assert score_oracle.main([*args, "--labels", str(shared_only), "--part", "shared"]) == 0
    printed = capsys.readouterr().out
    assert "=== Shared smells ===" in printed and "Terraform rules" not in printed
    # allowed to be partial, a part without labels is skipped with a note
    assert score_oracle.main([*args, "--labels", str(shared_only), "--allow-partial"]) == 0
    printed = capsys.readouterr().out
    assert "no labels for the terraform part" in printed and "=== Shared smells ===" in printed
    both = tmp_path / "both.csv"
    label_all(both, items)
    assert score_oracle.main([*args, "--labels", str(both), "--part", "terraform"]) == 0
    printed = capsys.readouterr().out
    assert f"items in sample: 4 (terraform 4)" in printed and "=== Shared smells ===" not in printed and "=== Terraform rules ===" in printed


def test_score_cli_refuses_unlabelled_and_foreign_labels(built, tmp_path, capsys):
    items = read_items(built)
    # the two comment sites share a stratum, so leaving one out still leaves every stratum judged
    shared = [i for i in items if i["smell"] == "comment" and i["stratum"] == "paper+adapted+adapted_tf"]
    assert len(shared) == 2
    part = tmp_path / "part.csv"
    label_all(part, [i for i in items if i is not shared[0]])
    args = ["--oracle-dir", str(built), "--labels", str(part), "--draws", "20"]
    assert score_oracle.main(args) == 2 and "without a label" in capsys.readouterr().err
    assert score_oracle.main(args + ["--allow-partial"]) == 0
    # a stratum with nothing judged cannot be estimated, even with --allow-partial
    label_all(part, [i for i in items if i["smell"] != "ip"])
    assert score_oracle.main(["--oracle-dir", str(built), "--labels", str(part), "--allow-partial"]) == 2
    assert "no TP/FP labels" in capsys.readouterr().err
    foreign = tmp_path / "foreign.csv"
    foreign.write_text("item_id,rater,verdict,tag,notes,timestamp\nffffffffff,r,TP,,,\n")
    assert score_oracle.main(["--oracle-dir", str(built), "--labels", str(foreign)]) == 2
    assert "different sample" in capsys.readouterr().err
    assert score_oracle.main(["--oracle-dir", str(built), "--labels", str(part), str(part), str(part)]) == 2
    assert score_oracle.main(["--oracle-dir", str(tmp_path / "missing"), "--labels", str(part)]) == 2


def test_score_cli_two_raters_reports_kappa_tags_and_disagreements(built, tmp_path, capsys):
    items = read_items(built)
    label_all(tmp_path / "a.csv", items, "TP", "a", tf_tag="plain")
    label_all(tmp_path / "b.csv", items, "TP", "b")
    shared = next(n for n, i in enumerate(items) if i["smell"] == "comment" and i["stratum"] == "paper+adapted+adapted_tf")
    lines = list(csv.reader(open(tmp_path / "b.csv", newline="")))
    lines[shared + 1][2] = "FP"  # rater b disagrees on one item (row 0 is the header)
    with open(tmp_path / "b.csv", "w", newline="") as fh:
        csv.writer(fh).writerows(lines)
    code = score_oracle.main(["--oracle-dir", str(built), "--labels", str(tmp_path / "a.csv"), str(tmp_path / "b.csv"),
                              "--disagreements", str(tmp_path / "dis.csv"), "--draws", "20", "--no-strata"])
    printed = capsys.readouterr().out
    assert code == 0 and "Cohen's kappa" in printed and "wrote 1 disagreements" in printed
    assert "disagreed_unresolved=1" in printed and "Yes: plain" in printed
    assert len(rows(tmp_path / "dis.csv")) == 1


# --- the page in a real browser -------------------------------------------------


@pytest.fixture
def browser_page(tree, world, tmp_path):
    sync_api = pytest.importorskip("playwright.sync_api")
    out = tmp_path / "oracle"
    run_cli(tree, world, out)
    with sync_api.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception as exc:  # no browser installed here
            pytest.skip(f"chromium unavailable: {exc}")
        context = browser.new_context(accept_downloads=True)
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto((out / "label.html").as_uri())
        yield page, errors, out
        browser.close()


def test_page_labels_exports_and_does_not_run_file_text(browser_page, tmp_path):
    page, errors, out = browser_page
    items = embedded((out / "label.html").read_text(encoding="utf-8"))["items"]
    assert page.evaluate("window.__pwned") is None
    page.fill("#rater", "tester")
    page.press("#rater", "Enter")
    page.click("#export")  # nothing labelled yet: header only, but a name is set
    for key in ("1", "2", "3"):
        page.keyboard.press(key)
        page.keyboard.press("ArrowRight")
    assert page.inner_text("#count").startswith(f"3 of {len(items)}")
    with page.expect_download() as dl:
        page.click("#export")
    saved = tmp_path / "labels.csv"
    dl.value.save_as(str(saved))
    got = rows(saved)
    assert [r["verdict"] for r in got] == ["TP", "FP", "UNSURE"]
    assert [r["item_id"] for r in got] == [i["id"] for i in items[:3]] and {r["rater"] for r in got} == {"tester"}
    assert errors == []


def test_page_names_the_part_and_shows_the_rule_instructions_on_terraform_items(browser_page):
    page, errors, out = browser_page
    items = embedded((out / "label.html").read_text(encoding="utf-8"))["items"]
    first_tf = next(n for n, i in enumerate(items) if i["part"] == "terraform")
    assert first_tf == SHARED_ITEMS
    page.fill("#rater", "t")
    page.press("#rater", "Enter")
    eyebrow = page.locator(".eyebrow").first   # the page upper-cases it with CSS, so read the text, not the rendering
    assert eyebrow.text_content().startswith("Shared smells") and f"Item 1 of {len(items)}" in eyebrow.text_content()
    how = page.locator("summary", has_text="How to answer")   # the general instructions, shown for the Terraform part only
    assert how.count() == 0
    for _ in range(first_tf):
        page.keyboard.press("ArrowRight")
    assert eyebrow.text_content().startswith("Terraform rules") and f"Item {first_tf + 1} of {len(items)}" in eyebrow.text_content()
    assert how.count() == 1 and "Yes = " in page.locator("details", has=how).text_content()
    assert errors == []


def test_page_requires_a_tag_for_yes_on_ip_items(browser_page):
    page, _, out = browser_page
    items = embedded((out / "label.html").read_text(encoding="utf-8"))["items"]
    ip_index = next(n for n, i in enumerate(items) if i["smell"] == "ip")
    page.fill("#rater", "t")
    page.press("#rater", "Enter")
    for _ in range(ip_index):
        page.keyboard.press("ArrowRight")
    page.keyboard.press("1")
    page.click("#export")
    assert "direction tag" in page.inner_text("#warn")
    page.select_option("#tag", "ingress")
    with page.expect_download():
        page.click("#export")


def test_page_import_restores_labels(browser_page, tmp_path):
    page, _, out = browser_page
    items = read_items(out)
    saved = tmp_path / "labels.csv"
    label_all(saved, items[:4], "FP", "someone")
    page.set_input_files("#importfile", str(saved))
    page.wait_for_function("document.getElementById('count').textContent.startsWith('4 of')")
    assert page.input_value("#rater") == "someone"
