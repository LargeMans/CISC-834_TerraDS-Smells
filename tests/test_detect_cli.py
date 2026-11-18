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

GOOD = (
    '# TODO tidy\n'                                    # 1
    'resource "aws_db_instance" "db" {\n'              # 2
    '  password = "hunter2"\n'                         # 3
    '  url      = "http://example.com"\n'              # 4
    '  user_data = <<-EOT\n'                           # 5
    '    curl http://a.com/x\n'                        # 6
    '  EOT\n'                                          # 7
    '}\n'
)
CLEAN = 'variable "region" {\n  default = "us-east-1"\n}\n\n'
BROKEN = '# FIXME broken\nresource "a" "b" {\n  x =\n'


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "root"
    files = {"repo-terrads/10/good.tf": GOOD, "repo-terrads/10/clean.tf": CLEAN, "repo-terrads/11/broken.tf": BROKEN}
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    paths = tmp_path / "paths.txt"
    paths.write_text("\n".join(files) + "\n")
    return root, paths, tmp_path / "out" / "result.csv"


def run(tree, *extra):
    root, paths, out = tree
    code = detect_smells.main(["--paths", str(paths), "--root", str(root), "--out", str(out), *extra])
    with open(out, newline="") as fh:
        rows = {r["FILE_NAME"].split("/")[-1]: r for r in csv.DictReader(fh)}
    return code, rows, out


def test_per_file_counts_and_columns(tree):
    code, rows, out = run(tree)
    assert code == 0
    assert list(rows["good.tf"]) == detect_smells.FILE_COLUMNS
    good = rows["good.tf"]
    assert good["REPO_ID"] == "10" and good["PARSE_OK"] == "True"
    assert (good["HARD_CODE_SECR"], good["HTTP_USAG"], good["SUSP_COMM"], good["BIND_USAG"], good["INTE_CHCK"]) == ("1", "2", "1", "0", "0")
    assert (good["HARD_CODE_PASS"], good["HARD_CODE_UNAME"], good["TOTAL"]) == ("1", "0", "4")
    assert rows["clean.tf"]["TOTAL"] == "0"


def test_parse_failure_is_recorded_and_comments_still_counted(tree):
    _, rows, _ = run(tree)
    broken = rows["broken.tf"]
    assert broken["PARSE_OK"] == "False" and broken["FAILURE_CLASS"] == "syntax"
    assert broken["SUSP_COMM"] == "1" and broken["TOTAL"] == "1" and broken["REPO_ID"] == "11"


def test_instances_file_has_lines_and_tags(tree):
    _, _, out = run(tree)
    with open(out.with_name("result.instances.csv"), newline="") as fh:
        inst = [r for r in csv.DictReader(fh) if r["FILE_NAME"].endswith("good.tf")]
    assert [(r["SMELL"], r["LINE"], r["WHERE"]) for r in inst] == [
        ("comment", "1", "comment"), ("secret", "3", "attr"), ("http", "4", "attr"), ("http", "6", "script"),
    ]
    assert inst[1]["SUBLABEL"] == "password" and inst[1]["VALUE_CLASS"] == "literal"


def test_exclude_script_drops_script_instances(tree):
    _, rows, _ = run(tree, "--exclude-script")
    assert rows["good.tf"]["HTTP_USAG"] == "1" and rows["good.tf"]["TOTAL"] == "3"


def test_paper_profile_runs(tree):
    code, rows, _ = run(tree, "--profile", "paper")
    assert code == 0 and rows["good.tf"]["HARD_CODE_SECR"] == "1"


def test_unsafe_paths_are_refused(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "outside.tf").write_text('password = "x"\n')
    paths = tmp_path / "paths.txt"
    paths.write_text("../outside.tf\n/etc/passwd\n")
    code = detect_smells.main(["--paths", str(paths), "--root", str(root), "--out", str(tmp_path / "o.csv")])
    assert code == 1
    with open(tmp_path / "o.csv", newline="") as fh:
        assert list(csv.DictReader(fh)) == []


def test_terraform_keywords_only_with_adapted(tree):
    root, paths, out = tree
    assert detect_smells.main(["--paths", str(paths), "--root", str(root), "--out", str(out),
                               "--profile", "paper", "--terraform-keywords"]) == 2


def test_missing_paths_file(tmp_path):
    assert detect_smells.main(["--paths", str(tmp_path / "nope.txt")]) == 2


# --- statistics ------------------------------------------------------------


def row(nonblank, raw, secr=0, http=0, ip=0, susp=0, integ=0, uname=0, pw=0, ok="True"):
    total = secr + http + ip + susp + integ
    return {"PARSE_OK": ok, "NONBLANK_LINES": nonblank, "RAW_LINES": raw, "HARD_CODE_SECR": secr, "HTTP_USAG": http,
            "BIND_USAG": ip, "SUSP_COMM": susp, "INTE_CHCK": integ, "HARD_CODE_UNAME": uname, "HARD_CODE_PASS": pw,
            "TOTAL": total}


def test_compute_density_and_proportion():
    stats = smell_statistics.compute([row(80, 100, secr=2, pw=1), row(20, 100, http=1), row(0, 0)])
    assert stats["files"] == 3 and stats["nonblank"] == 100 and stats["raw"] == 200
    assert stats["occurrences"]["HARD_CODE_SECR"] == 2 and stats["occurrences"]["TOTAL"] == 3
    assert stats["occurrences"]["HARD_CODE_PASS"] == 1
    assert stats["with_smell"]["TOTAL"] == 2
    assert smell_statistics.per_kloc(stats["occurrences"]["TOTAL"], stats["nonblank"]) == pytest.approx(30.0)
    assert smell_statistics.per_kloc(3, stats["raw"]) == pytest.approx(15.0)


def test_statistics_cli_leaves_out_failed_files(tree, capsys):
    _, _, out = run(tree)
    assert smell_statistics.main([str(out)]) == 0
    printed = capsys.readouterr().out
    assert "files reported: 2 of 3 (1 failed to parse and left out)" in printed
    assert "HARD_CODE_SECR" in printed and "sub-label" in printed
    assert smell_statistics.main([str(out), "--include-failed"]) == 0
    assert "files reported: 3" in capsys.readouterr().out
