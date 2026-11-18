import csv
import importlib.util
import io
import json
import multiprocessing
import sys
import tarfile
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # worker processes find the functions by module name
    spec.loader.exec_module(module)
    return module


detect_archive = load("detect_archive")
detect_smells = load("detect_smells")

GOOD = (
    '# TODO tidy\n'
    'resource "aws_db_instance" "db" {\n'
    '  password = "hunter2"\n'
    '  url      = "http://example.com"\n'
    '  user_data = <<-EOT\n'
    '    curl http://a.com/x\n'
    '  EOT\n'
    '}\n'
)
SUB = 'resource "aws_security_group_rule" "r" {\n  cidr_blocks = ["0.0.0.0/0"]\n}\n'
COMMENT_ONLY = '# FIXME later\nvariable "x" {}\n'
BROKEN = '# hack\nresource "a" "b" {\n  x =\n'
HUGE = b"#" + b"x" * 2_000_100 + b"\n"


def inner_archive(members):
    """members: list of (name, bytes | None for a symlink)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            if data is None:
                info.type, info.linkname = tarfile.SYMTYPE, "target.tf"
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def build_archive(path):
    outer_members = [
        ("11.tar.gz", inner_archive([("11/main.tf", GOOD.encode()), ("11/modules/x/y.tf", SUB.encode()), ("11/README.md", b"# hi\n")])),
        ("22.tar.gz", inner_archive([
            ("22/main.tf", COMMENT_ONLY.encode()), ("22/sub/bad.tf", BROKEN.encode()), ("22/link.tf", None),
            ("../escape.tf", b"x = 1\n"), ("/abs.tf", b"x = 1\n"),
        ])),
        ("readme.txt", b"not a repository\n"),
        ("33.tar.gz", inner_archive([("big.tf", HUGE), ("ok.tf", b'password = "x"\n')])),
        ("44.tar.gz", b"this is not a gzip archive"),
        ("55.tar.gz", inner_archive([("55/latin.tf", b'# caf\xe9 todo\nx = "\xff"\n')])),
    ]
    with tarfile.open(path, "w:gz") as tar:
        for name, data in outer_members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


@pytest.fixture
def archive(tmp_path):
    return build_archive(tmp_path / "TerraDS.tar.gz")


def run(archive, out, *extra):
    return detect_archive.main(["--archive", str(archive), "--out", str(out), "--workers", "1", *extra])


def read(path):
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


# --- member handling -------------------------------------------------------------


@pytest.mark.parametrize("name,expected", [
    ("main.tf", "main.tf"), ("11/main.tf", "main.tf"), ("11/modules/a/b.tf", "modules/a/b.tf"),
    ("./11/main.tf", "main.tf"), ("12/main.tf", "12/main.tf"), ("11", "11"),
    ("../x.tf", None), ("a/../../x.tf", None), ("/etc/x.tf", None), ("a\\b.tf", None), ("", None), ("a\x00b.tf", None),
])
def test_safe_relpath(name, expected):
    assert detect_archive.safe_relpath(name, "11") == expected


def test_iter_tf_members_filters_and_counts():
    from collections import Counter
    data = inner_archive([("1/a.tf", b"x = 1\n"), ("1/b.txt", b"no"), ("1/l.tf", None), ("../e.tf", b"x"), ("1/big.tf", HUGE)])
    status = Counter()
    found = list(detect_archive.iter_tf_members(data, "1", status))
    assert found == [("a.tf", b"x = 1\n"), ("big.tf", len(HUGE))]  # a too-large file is reported by size, unread
    assert status["unsafe_member"] == 1


def test_unreadable_and_truncated_inner_archives_are_counted():
    from collections import Counter
    status = Counter()
    assert list(detect_archive.iter_tf_members(b"garbage", "1", status)) == [] and status["inner_unreadable"] == 1
    good = inner_archive([("1/a.tf", b"x = 1\n" * 5000), ("1/b.tf", b"y = 2\n" * 5000)])
    status = Counter()
    list(detect_archive.iter_tf_members(good[: len(good) // 2], "1", status))
    assert status["inner_truncated"] + status["inner_unreadable"] >= 1


# --- end to end ------------------------------------------------------------------


def test_run_matches_the_file_based_detector(archive, tmp_path):
    out = tmp_path / "res" / "full"
    assert run(archive, out) == 0
    names = {r["FILE_NAME"] for r in read(f"{out}_adapted.csv")}
    assert names == {
        "repo-terrads/11/main.tf", "repo-terrads/11/modules/x/y.tf", "repo-terrads/22/main.tf", "repo-terrads/22/sub/bad.tf",
        "repo-terrads/33/big.tf", "repo-terrads/33/ok.tf", "repo-terrads/55/latin.tf",
    }
    # same files extracted to disk and run through detect_smells must give identical counts
    root = tmp_path / "tree"
    listing = []
    for rel, text in [("11/main.tf", GOOD), ("11/modules/x/y.tf", SUB), ("22/main.tf", COMMENT_ONLY), ("22/sub/bad.tf", BROKEN),
                      ("33/ok.tf", 'password = "x"\n')]:
        path = root / "repo-terrads" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        listing.append(f"repo-terrads/{rel}")
    (tmp_path / "paths.txt").write_text("\n".join(listing) + "\n")
    for profile in ("paper", "adapted"):
        ref = tmp_path / f"ref_{profile}.csv"
        detect_smells.main(["--paths", str(tmp_path / "paths.txt"), "--root", str(root), "--profile", profile, "--out", str(ref)])
        mine = {r["FILE_NAME"]: r for r in read(f"{out}_{profile}.csv")}
        for row in read(ref):
            assert mine[row["FILE_NAME"]] == row, row["FILE_NAME"]


def test_summary_counts_every_kind_of_problem(archive, tmp_path):
    out = tmp_path / "full"
    run(archive, out)
    summary = json.loads(Path(f"{out}.summary.json").read_text())
    status = summary["status"]
    assert summary["complete"] and summary["consumed"] == 6 and len(summary["archive_md5"]) == 32
    assert status["unexpected_member"] == 1 and status["inner_unreadable"] == 1 and status["unsafe_member"] == 2
    assert status["failed_syntax"] == 1 and status["failed_skipped"] == 1
    assert status["files"] == 7 and status["parsed"] == 5
    big = [r for r in read(f"{out}_adapted.csv") if r["FILE_NAME"].endswith("big.tf")][0]
    assert big["PARSE_OK"] == "False" and big["FAILURE_CLASS"] == "skipped"


def test_noscript_view_and_instances(archive, tmp_path):
    out = tmp_path / "full"
    run(archive, out)
    full = {r["FILE_NAME"]: r for r in read(f"{out}_adapted.csv")}["repo-terrads/11/main.tf"]
    noscript = {r["FILE_NAME"]: r for r in read(f"{out}_adapted.noscript.csv")}["repo-terrads/11/main.tf"]
    assert (full["HTTP_USAG"], noscript["HTTP_USAG"]) == ("2", "1") and (full["TOTAL"], noscript["TOTAL"]) == ("4", "3")
    instances = [r for r in read(f"{out}_adapted.instances.csv") if r["FILE_NAME"] == "repo-terrads/11/main.tf"]
    assert [(r["SMELL"], r["LINE"], r["WHERE"]) for r in instances] == [
        ("comment", "1", "comment"), ("secret", "3", "attr"), ("http", "4", "attr"), ("http", "6", "script")]
    assert instances[0]["REPO_ID"] == "11"


def test_invalid_utf8_is_parsed_not_dropped(archive, tmp_path):
    out = tmp_path / "full"
    run(archive, out)
    row = {r["FILE_NAME"]: r for r in read(f"{out}_adapted.csv")}["repo-terrads/55/latin.tf"]
    assert row["SUSP_COMM"] == "1"


def test_existing_outputs_need_a_flag(archive, tmp_path, capsys):
    out = tmp_path / "full"
    assert run(archive, out) == 0
    assert run(archive, out) == 2 and "--overwrite" in capsys.readouterr().err
    assert run(archive, out, "--overwrite") == 0
    assert detect_archive.main(["--archive", str(archive), "--out", str(out), "--resume", "--profiles", "paper"]) == 2


def test_resume_gives_the_same_files_as_one_run(archive, tmp_path):
    whole = tmp_path / "whole"
    run(archive, whole)
    part = tmp_path / "part"
    assert run(archive, part, "--max-repos", "2", "--wave-repos", "1") == 0
    assert not Path(f"{part}.summary.json").exists()
    first = json.loads(Path(f"{part}.progress.json").read_text())
    assert first["consumed"] == 2 and not first["complete"]
    assert run(archive, part, "--resume") == 0
    for profile in ("paper", "adapted"):
        for view in ("", ".noscript", ".instances"):
            assert Path(f"{part}_{profile}{view}.csv").read_bytes() == Path(f"{whole}_{profile}{view}.csv").read_bytes()
    a, b = (json.loads(Path(f"{x}.summary.json").read_text()) for x in (whole, part))
    assert a["status"] == b["status"] and a["consumed"] == b["consumed"]


def test_resume_discards_output_written_after_the_checkpoint(archive, tmp_path):
    whole, part = tmp_path / "whole", tmp_path / "part"
    run(archive, whole)
    run(archive, part, "--max-repos", "2", "--wave-repos", "1")
    with open(f"{part}_adapted.csv", "ab") as fh:  # a wave that was written but never checkpointed
        fh.write(b"11,repo-terrads/11/ghost.tf,True,,1,1,0,0,0,0,0,0,0,0\n")
    run(archive, part, "--resume")
    assert Path(f"{part}_adapted.csv").read_bytes() == Path(f"{whole}_adapted.csv").read_bytes()


def test_bad_arguments(tmp_path, archive, capsys):
    assert detect_archive.main(["--archive", str(tmp_path / "none.tar.gz")]) == 2
    assert run(archive, tmp_path / "o", "--profiles", "nope") == 2
    assert run(archive, tmp_path / "o2", "--resume") == 2 and "nothing to resume" in capsys.readouterr().err


@pytest.mark.skipif(multiprocessing.get_start_method() != "fork", reason="needs fork to find the loaded module")
def test_two_workers_give_the_same_files_as_one(archive, tmp_path):
    one, two = tmp_path / "one", tmp_path / "two"
    run(archive, one)
    assert detect_archive.main(["--archive", str(archive), "--out", str(two), "--workers", "2", "--wave-repos", "2"]) == 0
    for profile in ("paper", "adapted"):
        assert Path(f"{one}_{profile}.csv").read_bytes() == Path(f"{two}_{profile}.csv").read_bytes()
