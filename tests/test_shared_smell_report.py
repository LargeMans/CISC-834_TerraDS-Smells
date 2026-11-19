import csv
import importlib.util
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


detect_smells = load("detect_smells")
smell_statistics = load("smell_statistics")
report = load("shared_smell_report")

GOOD = (
    '# TODO tidy\n'
    'resource "aws_db_instance" "db" {\n'
    '  password = "hunter2"\n'
    '  url      = "http://example.com"\n'
    '}\n'
    'resource "aws_security_group_rule" "r" {\n'
    '  type        = "ingress"\n'
    '  cidr_blocks = ["0.0.0.0/0"]\n'
    '}\n'
)
CLEAN = 'variable "region" {\n  default = "us-east-1"\n}\n'


@pytest.fixture
def run_outputs(tmp_path):
    """Whole-run style outputs for repositories 10 (smelly + clean), 11 (clean) and 12 (smelly, to be excluded)."""
    root = tmp_path / "root"
    files = {"repo-terrads/10/good.tf": GOOD, "repo-terrads/10/clean.tf": CLEAN,
             "repo-terrads/11/clean.tf": CLEAN, "repo-terrads/12/good.tf": GOOD}
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    paths = tmp_path / "paths.txt"
    paths.write_text("\n".join(files) + "\n")
    prefix = tmp_path / "out" / "full"
    for suffix, extra in (("adapted", []), ("paper", ["--profile", "paper"]), ("adapted.noscript", ["--exclude-script"])):
        out = prefix.with_name(f"full_{suffix}.csv")
        assert detect_smells.main(["--paths", str(paths), "--root", str(root), "--out", str(out), *extra]) == 0
    excl = tmp_path / "excluded.csv"
    excl.write_text("REPO_ID,FULL_NAME,CLASS,SOURCE,REASON,EVIDENCE\n12,x/y,tutorial,metadata,workshop,x\n")
    return prefix, excl


def test_report_with_and_without_the_exclusion_list(run_outputs, capsys):
    prefix, excl = run_outputs
    assert report.main(["--prefix", str(prefix)]) == 0
    everything = capsys.readouterr().out
    assert "Repositories with at least one parsed file: 3\n" in everything
    assert "| Hard-coded secret | 2 |" in everything and "| **Total** | **8** |" in everything

    assert report.main(["--prefix", str(prefix), "--exclude", str(excl)]) == 0
    kept = capsys.readouterr().out
    assert "Repositories with at least one parsed file: 2 (after leaving out 1 excluded repositories; 1 of their parsed files)" in kept
    assert "| Hard-coded secret | 1 |" in kept and "| **Total** | **4** |" in kept
    assert "50.0% of repositories with parsed files have at least one smell" in kept
    assert "Unrestricted address by context: resource:aws_security_group_rule 1" in kept
    assert "Copies: 4 instances" in kept


def test_statistics_exclude_option(run_outputs, capsys):
    prefix, excl = run_outputs
    csv_path = prefix.with_name("full_adapted.csv")
    assert smell_statistics.main([str(csv_path)]) == 0
    assert "files reported: 4 of 4" in capsys.readouterr().out
    assert smell_statistics.main([str(csv_path), "--exclude", str(excl)]) == 0
    assert "files reported: 3 of 3" in capsys.readouterr().out


def test_top_share():
    assert report.top_share({"a": 90, "b": 5, "c": 5}, 3, 0.3) == pytest.approx(0.9)
    assert report.top_share({}, 10) == 0.0
