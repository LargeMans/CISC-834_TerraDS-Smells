"""Tests for all_smells_table.py: one table with the five shared smells and the Terraform-specific smells by family."""
import csv
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_rq1_density import files, write_rows  # noqa: E402,F401  (fixture: small run, exclusion list and oracle)

spec = importlib.util.spec_from_file_location("all_smells_table", SCRIPTS / "all_smells_table.py")
table = importlib.util.module_from_spec(spec)
sys.modules["all_smells_table"] = table
spec.loader.exec_module(table)


@pytest.fixture
def tf_run(files):
    """Terraform-specific run next to the shared one: repo 3 is excluded, publicip.x is a skipped rule."""
    out = files["tmp"] / "out" / "full_tfspecific"
    rules = [{"id": "enc.a", "family": "Encryption", "title": "A", "xref": "", "note": ""},
             {"id": "enc.b", "family": "Encryption", "title": "B", "xref": "", "note": ""},
             {"id": "log.c", "family": "Logging", "title": "C", "xref": "", "note": ""},
             {"id": "publicip.x", "family": "Public IP", "title": "X", "xref": "", "note": ""}]
    out.with_name(out.name + ".summary.json").write_text(json.dumps({"consumed": 3, "status": {}, "rules": rules}))
    header = ["REPO_ID", "RULE", "RESOURCES", "INSECURE", "ABSENT", "COVERED", "DYNAMIC", "SECURE", "UNSET"]
    rows = [header, ["1", "enc.a", 5, 3, 0, 0, 0, 2, 0], ["2", "enc.a", 4, 0, 0, 0, 0, 4, 0], ["2", "log.c", 2, 1, 0, 0, 0, 1, 0],
            ["3", "enc.a", 60, 50, 0, 0, 0, 10, 0], ["1", "publicip.x", 3, 9, 0, 0, 0, 0, 0]]
    write_rows(out.with_name(out.name + ".repo_rules.csv"), rows)
    write_rows(out.with_name(out.name + ".instances.csv"), [["REPO_ID", "RULE", "STATUS", "SIG"], ["1", "enc.a", "insecure", "s1"]])
    (files["oracle"] / "results").mkdir()
    write_rows(files["oracle"] / "results" / "results_terraform.csv",
               [["kind", "scope", "N", "n", "tp", "fp", "unsure", "est_true", "precision", "lo", "hi"],
                ["family", "Encryption", 2, "", 0, 0, 0, 2, 1, 0.5, 1], ["family", "Logging", 1, "", 0, 0, 0, 1, 0.5, 0.1, 0.9],
                ["all", "ALL", 3, "", 0, 0, 0, 2.5, 0.8333, 0.4, 0.99]])
    return out


def test_table_counts_kept_repositories_only_and_adds_the_two_groups(files, tf_run, capsys):
    code = table.main(["--prefix", str(files["prefix"]), "--tf-out", str(tf_run), "--exclude", str(files["excluded"]),
                       "--oracle-dir", str(files["oracle"]), "--labels", str(files["labels"]), "--draws", "50",
                       "--csv-out", str(files["tmp"] / "all.csv")])
    out = capsys.readouterr()
    assert code == 0, out.err
    rows = {r["smell"]: r for r in csv.DictReader(open(files["tmp"] / "all.csv", newline=""))}
    assert int(rows["Hard-coded secret"]["occurrences"]) == 4                  # repo 3 and the failed file are left out
    assert int(rows["All five shared smells"]["occurrences"]) == 10 and float(rows["All five shared smells"]["per_kloc"]) == pytest.approx(5.0)
    assert int(rows["Encryption"]["occurrences"]) == 3 and int(rows["Encryption"]["repositories"]) == 1 and int(rows["Encryption"]["rules"]) == 2
    assert int(rows["Logging"]["occurrences"]) == 1
    assert "Public IP" not in rows                                              # the skipped rule is not a row
    assert int(rows["All Terraform-specific smells"]["occurrences"]) == 4 and int(rows["All Terraform-specific smells"]["rules"]) == 3
    assert int(rows["Everything"]["occurrences"]) == 14 and float(rows["Everything"]["per_kloc"]) == pytest.approx(7.0)
    assert int(rows["Everything"]["repositories"]) == 2                         # repositories 1 and 2 hold something of either kind
    assert float(rows["Encryption"]["precision"]) == 1 and float(rows["Encryption"]["precision_lo"]) == 0.5
    assert float(rows["Hard-coded secret"]["precision"]) == pytest.approx(0.5)
    assert "Repositories (of 2)" in out.out
    assert "shared only 0, Terraform-specific only 0, both 2" in out.out


def test_the_union_counts_a_repository_once_whichever_kinds_it_has(files, tf_run, capsys):
    """Repository 1 has both kinds, 2 only shared smells, 4 only a Terraform-specific one."""
    with open(files["prefix"].with_name("full_adapted.csv"), "a", newline="", encoding="utf-8") as fh:
        csv.writer(fh, lineterminator="\n").writerow(["4", "repo-terrads/4/clean.tf", "True", "", 110, 100, 0, 0, 0, 0, 0, 0, 0, 0])
    rules = tf_run.with_name(tf_run.name + ".repo_rules.csv")
    rows = [r for r in csv.reader(open(rules, newline=""))]
    write_rows(rules, [rows[0]] + [r for r in rows[1:] if r[0] != "2"] + [["4", "log.c", 2, 2, 0, 0, 0, 0, 0]])
    assert table.main(["--prefix", str(files["prefix"]), "--tf-out", str(tf_run), "--exclude", str(files["excluded"]),
                       "--oracle-dir", str(files["oracle"]), "--labels", str(files["labels"]), "--draws", "50"]) == 0
    out = capsys.readouterr().out
    assert "shared only 1, Terraform-specific only 1, both 1" in out
    assert "at least one smell of either kind: 3 (100.0%)" in out


def test_missing_run_output_is_an_error_not_a_traceback(files, capsys):
    assert table.main(["--prefix", str(files["prefix"]), "--tf-out", str(files["tmp"] / "nope"), "--oracle-dir", str(files["oracle"]),
                       "--labels", str(files["labels"])]) == 2
    assert "error:" in capsys.readouterr().err
