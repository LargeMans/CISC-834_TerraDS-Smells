"""Tests for rq1_density.py: the full-run densities of the five shared smells, corrected with the oracle's precision
and set beside the Ansible and Chef baselines."""
import csv
import importlib.util
import sys
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


rq1 = load("rq1_density")

FILE_COLUMNS = ["REPO_ID", "FILE_NAME", "PARSE_OK", "FAILURE_CLASS", "RAW_LINES", "NONBLANK_LINES", "HARD_CODE_SECR", "HTTP_USAG",
                "BIND_USAG", "SUSP_COMM", "INTE_CHCK", "HARD_CODE_UNAME", "HARD_CODE_PASS", "TOTAL"]


def write_rows(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(rows[0])
        w.writerows(rows[1:])


# --- the baselines ------------------------------------------------------------


def test_baselines_agree_with_the_papers_own_arithmetic():
    sizes, smells = rq1.read_baselines(ROOT / "baselines")
    assert sizes[("chef", "github")]["loc"] == 1981203
    for (language, dataset, smell), v in smells.items():
        if smell == "combined":
            continue
        printed = next(r for r in rq1.so.read_csv(ROOT / "baselines" / "ansible_chef_smells.csv")
                       if (r["language"], r["dataset"], r["smell"]) == (language, dataset, smell))["per_kloc_printed"]
        assert abs(v["per_kloc"] - float(printed)) < 0.1, (language, dataset, smell)
    for (language, dataset) in sizes:
        parts = sum(v["occurrences"] for (lg, ds, k), v in smells.items() if (lg, ds) == (language, dataset) and k != "combined")
        assert parts == smells[(language, dataset, "combined")]["occurrences"]


def test_baseline_totals_of_the_five_shared_smells():
    sizes, smells = rq1.read_baselines(ROOT / "baselines")
    occ, density = rq1.baseline_total(sizes, smells, "ansible", "github")
    assert occ == 14409 + 194 + 1421 + 129 + 934 and density == pytest.approx(28.34, abs=0.005)
    assert rq1.baseline_total(sizes, smells, "chef", "github")[1] == pytest.approx(12.58, abs=0.005)


# --- the correction -----------------------------------------------------------


def stratum(smell, name, N, n, adapted, paper=False):
    return {"smell": smell, "stratum": name, "N": N, "n": n, "flags": {"adapted": adapted, "paper": paper}}


def world(secret_adapted=(1, 1), secret_cue=(0, 2)):
    """Strata and tally in which precision and recall of every smell are known by hand."""
    strata = [stratum("secret", "adapted", 10, sum(secret_adapted), True), stratum("secret", "cue_only", 10, sum(secret_cue), False)]
    tally = {("secret", "adapted"): Counter(TP=secret_adapted[0], FP=secret_adapted[1]),
             ("secret", "cue_only"): Counter(TP=secret_cue[0], FP=secret_cue[1])}
    for smell in ("http", "ip", "comment", "integrity"):
        strata.append(stratum(smell, "adapted", 4, 4, True))
        tally[(smell, "adapted")] = Counter(TP=4)
    return strata, tally


RAW = {"adapted": {"secret": 2.0, "http": 1.0, "ip": 3.0, "comment": 0.5, "integrity": 0.5},
       "paper": {"secret": 1.0, "http": 1.0, "ip": 3.0, "comment": 0.5, "integrity": 0.5}}


def test_corrected_density_is_raw_density_times_precision_and_the_total_is_weighted_by_the_run():
    strata, tally = world()
    point = rq1.derive(rq1.so.aggregate(rq1.so.stratum_truth(strata, tally), ["adapted"]), RAW, ["adapted"])
    secret = point[("adapted", "secret")]
    assert secret["precision"] == pytest.approx(0.5)            # (1 + 8 * 0.5) / 10, judged sites count as themselves
    assert secret["recall"] == pytest.approx(1.0)               # nothing true among the cue-only sites
    assert secret["corrected"] == pytest.approx(1.0) and secret["with_misses"] == pytest.approx(1.0)
    assert point[("adapted", "ip")]["corrected"] == pytest.approx(3.0)
    total = point[("adapted", "ALL")]
    assert total["corrected"] == pytest.approx(1.0 + 1.0 + 3.0 + 0.5 + 0.5)
    assert total["precision"] == pytest.approx(total["corrected"] / 7.0)
    no_address = point[("adapted", rq1.NO_ADDRESS)]
    assert no_address["corrected"] == pytest.approx(3.0) and no_address["precision"] == pytest.approx(3.0 / 4.0)


def test_unflagged_candidates_raise_the_density_by_precision_over_recall():
    strata, tally = world(secret_cue=(1, 1))                   # half of the 10 cue-only sites are real: 5 more true sites
    point = rq1.derive(rq1.so.aggregate(rq1.so.stratum_truth(strata, tally), ["adapted"]), RAW, ["adapted"])
    secret = point[("adapted", "secret")]
    assert secret["recall"] == pytest.approx(5 / 10)           # 5 of the 10 true sites are flagged
    assert secret["with_misses"] == pytest.approx(2.0 * 0.5 / 0.5)


def test_a_fully_judged_world_has_no_spread_and_every_interval_contains_its_estimate():
    strata, tally = world()
    strata[0].update(N=2, n=2)
    strata[1].update(N=2, n=2)
    out = rq1.correction(strata, ["adapted"], tally, {"adapted": RAW["adapted"]}, draws=50)
    for key, m in out.items():
        for name in ("precision", "corrected", "with_misses"):
            lo, hi = m[name + "_ci"]
            assert lo <= m[name] <= hi, (key, name)
    assert out[("adapted", "secret")]["corrected_ci"] == pytest.approx((1.0, 1.0))


def test_intervals_are_reproducible_and_widen_when_few_sites_were_judged():
    strata, tally = world()
    a = rq1.correction(strata, ["adapted"], tally, {"adapted": RAW["adapted"]}, draws=300, seed=1)
    b = rq1.correction(strata, ["adapted"], tally, {"adapted": RAW["adapted"]}, draws=300, seed=1)
    assert a == b
    lo, hi = a[("adapted", "secret")]["corrected_ci"]
    assert lo < 1.0 < hi
    assert a[("adapted", "ip")]["corrected_ci"][0] <= 3.0 <= a[("adapted", "ip")]["corrected_ci"][1]


# --- end to end ---------------------------------------------------------------


@pytest.fixture
def files(tmp_path):
    def file_row(repo, name, nonblank, secret=0, http=0, ip=0, comment=0, integrity=0, ok="True"):
        total = secret + http + ip + comment + integrity
        return [repo, f"repo-terrads/{repo}/{name}", ok, "", nonblank + 10, nonblank, secret, http, ip, comment, integrity, 0, 0, total]

    rows = [FILE_COLUMNS, file_row("1", "a.tf", 1000, secret=4), file_row("2", "b.tf", 1000, http=2, ip=2, comment=1, integrity=1),
            file_row("2", "bad.tf", 5000, secret=50, ok="False"), file_row("3", "c.tf", 1000, secret=100)]
    prefix = tmp_path / "out" / "full"
    prefix.parent.mkdir()
    for profile in ("adapted", "paper"):
        write_rows(prefix.with_name(f"full_{profile}.csv"), rows)
    excluded = tmp_path / "excluded.csv"
    write_rows(excluded, [["REPO_ID", "FULL_NAME", "CLASS", "SOURCE", "REASON", "EVIDENCE"], ["3", "x/y", "tutorial", "metadata", "workshop", "x"]])

    oracle = tmp_path / "oracle"
    oracle.mkdir()
    strata_header = ["part", "smell", "stratum", "family", "title", "in_paper", "in_adapted", "in_adapted_tf", "N", "instances", "n"]
    strata = [strata_header,
              ["shared", "secret", "adapted", "", "", 1, 1, 1, 10, "", 2], ["shared", "secret", "cue_only", "", "", 0, 0, 0, 10, "", 2],
              ["shared", "http", "adapted", "", "", 1, 1, 1, 2, "", 2], ["shared", "ip", "adapted", "", "", 1, 1, 1, 2, "", 2],
              ["shared", "comment", "adapted", "", "", 1, 1, 1, 2, "", 2], ["shared", "integrity", "adapted", "", "", 1, 1, 1, 2, "", 2],
              ["terraform", "", "", "Encryption", "Rule", 0, 0, 0, 5, 5, 2]]
    write_rows(oracle / "strata.csv", strata)
    items = [["item_id", "part", "smell", "stratum"]]
    labels = [["item_id", "verdict", "tag", "notes"]]
    for i, (smell, name, verdict) in enumerate([("secret", "adapted", "TP"), ("secret", "adapted", "FP"), ("secret", "cue_only", "FP"),
                                                ("secret", "cue_only", "FP"), ("http", "adapted", "TP"), ("http", "adapted", "TP"),
                                                ("ip", "adapted", "TP"), ("ip", "adapted", "TP"), ("comment", "adapted", "TP"),
                                                ("comment", "adapted", "FP"), ("integrity", "adapted", "TP"), ("integrity", "adapted", "TP")]):
        items.append([f"s{i}", "shared", smell, name])
        labels.append([f"s{i}", verdict, "", ""])
    items.append(["t0", "terraform", "", ""])
    write_rows(oracle / "items.csv", items)
    write_rows(tmp_path / "labels.csv", labels)
    return {"prefix": prefix, "excluded": excluded, "oracle": oracle, "labels": tmp_path / "labels.csv", "tmp": tmp_path}


def run(files, capsys, *extra, labels=None):
    code = rq1.main(["--prefix", str(files["prefix"]), "--exclude", str(files["excluded"]), "--oracle-dir", str(files["oracle"]),
                     "--labels", str(labels or files["labels"]), "--baselines", str(ROOT / "baselines"), "--draws", "100", *extra])
    return code, capsys.readouterr()


def test_cli_leaves_out_excluded_repositories_and_failed_files_and_applies_the_precisions(files, capsys):
    code, out = run(files, capsys, "--csv-out", str(files["tmp"] / "rq1.csv"))
    assert code == 0, out.err
    assert "2,000 non-blank lines" in out.out and "1 repositories left out" in out.out
    rows = {(r["profile"], r["smell"]): r for r in csv.DictReader(open(files["tmp"] / "rq1.csv", newline=""))}
    secret = rows[("adapted", "secret")]
    assert float(secret["per_kloc"]) == pytest.approx(2.0)      # 4 occurrences over 2,000 lines: neither the failed file nor repo 3
    assert float(secret["precision"]) == pytest.approx(0.5)
    assert float(secret["corrected_per_kloc"]) == pytest.approx(1.0)
    assert float(rows[("adapted", "http")]["corrected_per_kloc"]) == pytest.approx(1.0)
    assert float(rows[("adapted", "comment")]["precision"]) == pytest.approx(0.5)
    assert float(rows[("adapted", "ALL")]["per_kloc"]) == pytest.approx(5.0)
    assert float(rows[("adapted", rq1.NO_ADDRESS)]["per_kloc"]) == pytest.approx(4.0)
    assert "GitHub baselines" in out.out and "OpenStack baselines" in out.out and "without the unrestricted address" in out.out


def test_cli_refuses_an_unfinished_label_file(files, capsys):
    rows = rq1.so.read_csv(files["labels"])[:-1]
    short = files["tmp"] / "short.csv"
    write_rows(short, [["item_id", "verdict", "tag", "notes"]] + [[r["item_id"], r["verdict"], r["tag"], r["notes"]] for r in rows])
    code, out = run(files, capsys, labels=short)
    assert code == 2 and "no label" in out.err


def test_cli_refuses_labels_from_another_sample(files, capsys):
    other = files["tmp"] / "other.csv"
    write_rows(other, [["item_id", "verdict", "tag", "notes"], ["zzz", "TP", "", ""]])
    code, out = run(files, capsys, labels=other)
    assert code == 2 and "items.csv" in out.err
