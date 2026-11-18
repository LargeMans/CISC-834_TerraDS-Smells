import csv
import importlib.util
import io
import json
import random
import sqlite3
import tarfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "make_pilot_sample.py"
spec = importlib.util.spec_from_file_location("make_pilot_sample", SCRIPT)
mps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mps)


# --- helpers ---------------------------------------------------------------


def _add(tar, name, data=b"", type_=tarfile.REGTYPE, linkname=""):
    info = tarfile.TarInfo(name)
    info.type = type_
    info.linkname = linkname
    info.size = len(data) if type_ == tarfile.REGTYPE else 0
    tar.addfile(info, io.BytesIO(data) if type_ == tarfile.REGTYPE else None)


def inner_targz(files, extra=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in files.items():
            _add(tar, name, data)
        for name, kwargs in (extra or {}).items():
            _add(tar, name, **kwargs)
    return buf.getvalue()


REPOS = {
    1: {"main.tf": b'variable "a" {}\n', "modules/net/main.tf": b'x = 1\n', "README.md": b"# hi\n"},
    2: {"main.tf": b'y = 2\n', ".terraform/modules/m/main.tf": b'z = 3\n'},
    3: {"main.tf": b'w = 4\n'},
    # big repo: incompressible bytes, so its compressed size is also large (repeated text would shrink to ~160 B)
    4: {"main.tf": random.Random(0).randbytes(6000)},
    5: {"a.tf": b'a = 1\n', "b.tf": b'b = 2\n'},
}


def make_nested(path, repos=REPOS, hostile=False):
    with tarfile.open(path, "w:gz") as outer:
        for rid, files in repos.items():
            extra = None
            if hostile and rid == 1:
                extra = {
                    "../escape.tf": {"data": b"evil\n"},
                    "/abs/evil.tf": {"data": b"evil\n"},
                    "C:evil.tf": {"data": b"evil\n"},
                    "link.tf": {"type_": tarfile.SYMTYPE, "linkname": "/etc/passwd"},
                    "huge.tf": {"data": b"x" * 3000},
                }
            _add(outer, f"{rid}.tar.gz", inner_targz(files, extra))
        _add(outer, "notes.txt", b"ignore me")


def make_flat(path, repos=REPOS, prefix="repositories/"):
    with tarfile.open(path, "w:gz") as outer:
        for rid, files in repos.items():
            for name, data in files.items():
                _add(outer, f"{prefix}{rid}/{name}", data)


def make_sqlite(path):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE Repositories (Id INTEGER PRIMARY KEY, FullName TEXT, StarCount INTEGER, License TEXT)")
    for rid in REPOS:
        con.execute("INSERT INTO Repositories VALUES (?,?,?,?)", (rid, f"owner{rid}/repo{rid}", rid * 10, "MIT"))
    con.commit()
    con.close()


def run(tmp_path, archive, *extra):
    out = tmp_path / "out"
    code = mps.main(["--archive", str(archive), "--out", str(out), *extra])
    return code, out


def all_files(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


# --- name handling ---------------------------------------------------------


@pytest.mark.parametrize(
    "name,expected",
    [
        ("12.tar.gz", (12, "nested", [])),
        ("repositories/12.tar.gz", (12, "nested", [])),
        ("12/main.tf", (12, "flat", ["main.tf"])),
        ("./repositories/12/a/b.tf", (12, "flat", ["a", "b.tf"])),
        ("notes.txt", None),
        ("12.tar.gz/extra", None),
    ],
)
def test_classify(name, expected):
    assert mps.classify(name) == expected


@pytest.mark.parametrize("parts", [["..", "x.tf"], ["a", "..", "x.tf"], ["C:x.tf"], ["a\\b.tf"], [""], []])
def test_safe_relpath_rejects(parts):
    assert mps.safe_relpath(parts) is None


def test_safe_relpath_accepts():
    assert mps.safe_relpath(["a", "b.tf"]) == "a/b.tf"


# --- nested layout ---------------------------------------------------------


def test_nested_sample_extracts_only_tf(tmp_path):
    archive = tmp_path / "t.tar.gz"
    make_nested(archive)
    code, out = run(tmp_path, archive, "--n", "10", "--max-repo-kb", "0")
    assert code == 0
    files = all_files(out)
    assert "repo-terrads/1/main.tf" in files
    assert "repo-terrads/1/modules/net/main.tf" in files
    assert "repo-terrads/2/.terraform/modules/m/main.tf" in files
    assert not any(f.endswith("README.md") for f in files)

    paths = (out / "tfPaths" / "pilot.txt").read_text().splitlines()
    assert paths == sorted(paths)
    assert "repo-terrads/5/a.tf" in paths
    info = json.loads((out / "pilot-info.json").read_text())
    assert info["sampled_repos"] == 5 and info["tf_files_written"] == len(paths)
    assert info["skipped"].get("non_tf_ignored") == 1  # README.md


def test_size_cap_excludes_big_repo(tmp_path):
    archive = tmp_path / "t.tar.gz"
    make_nested(archive)
    # repo 4 is much larger than the rest; a 1 KB cap on the compressed inner archive should exclude only it
    code, out = run(tmp_path, archive, "--n", "10", "--max-repo-kb", "1")
    assert code == 0
    sampled = {int(p.split("/")[1]) for p in (out / "tfPaths" / "pilot.txt").read_text().split()}
    info = json.loads((out / "pilot-info.json").read_text())
    assert 4 not in sampled
    assert info["excluded_by_size_cap"] >= 1


def test_hostile_members_are_not_written(tmp_path):
    archive = tmp_path / "t.tar.gz"
    make_nested(archive, hostile=True)
    code, out = run(tmp_path, archive, "--n", "10", "--max-repo-kb", "0", "--max-file-bytes", "1000")
    assert code == 0
    assert not (tmp_path / "escape.tf").exists()
    assert not (out / "escape.tf").exists()
    files = all_files(tmp_path)
    assert not any("evil" in f or "escape" in f or "link.tf" in f or "huge.tf" in f for f in files)
    info = json.loads((out / "pilot-info.json").read_text())
    assert info["skipped"]["unsafe_path"] >= 3
    # huge.tf (3,000 B) and repo 4's 6,000 B file both exceed the 1,000 B cap
    assert info["skipped"]["file_too_large"] == 2


def test_same_seed_same_sample_and_n_is_respected(tmp_path):
    archive = tmp_path / "t.tar.gz"
    make_nested(archive)
    _, out1 = run(tmp_path, archive, "--n", "3", "--max-repo-kb", "0", "--seed", "7")
    first = (out1 / "tfPaths" / "pilot.txt").read_text()
    import shutil

    shutil.rmtree(out1)
    _, out2 = run(tmp_path, archive, "--n", "3", "--max-repo-kb", "0", "--seed", "7")
    assert first == (out2 / "tfPaths" / "pilot.txt").read_text()
    with open(out2 / "repoList" / "pilot.csv", newline="") as fh:
        assert len(list(csv.DictReader(fh))) == 3


def test_dry_run_writes_nothing(tmp_path):
    archive = tmp_path / "t.tar.gz"
    make_nested(archive)
    code, out = run(tmp_path, archive, "--dry-run")
    assert code == 0 and not out.exists()


# --- flat layout and metadata ---------------------------------------------


def test_flat_layout_with_prefix_and_sqlite_manifest(tmp_path):
    archive = tmp_path / "t.tar.gz"
    make_flat(archive)
    db = tmp_path / "t.sqlite"
    make_sqlite(db)
    code, out = run(tmp_path, archive, "--n", "10", "--max-repo-kb", "0", "--sqlite", str(db))
    assert code == 0
    assert "repo-terrads/1/modules/net/main.tf" in all_files(out)
    with open(out / "repoList" / "pilot.csv", newline="", encoding="utf-8") as fh:
        rows = {int(r["Id"]): r for r in csv.DictReader(fh)}
    assert rows[1]["FullName"] == "owner1/repo1" and rows[1]["StarCount"] == "10"
    assert rows[1]["tf_files"] == "2"
    assert rows[2]["tf_files"] == "2"
    info = json.loads((out / "pilot-info.json").read_text())
    assert info["repos_missing_from_sqlite"] == 0
    assert info["layout_counts"] == {"flat": 5}


def test_manifest_without_sqlite_has_ids_only(tmp_path):
    archive = tmp_path / "t.tar.gz"
    make_nested(archive)
    _, out = run(tmp_path, archive, "--n", "2", "--max-repo-kb", "0")
    with open(out / "repoList" / "pilot.csv", newline="") as fh:
        reader = csv.DictReader(fh)
        assert reader.fieldnames == ["Id", "tf_files", "tf_bytes"]


def test_unrecognised_archive_fails_cleanly(tmp_path, capsys):
    archive = tmp_path / "t.tar.gz"
    with tarfile.open(archive, "w:gz") as outer:
        _add(outer, "readme.txt", b"hi")
    code, out = run(tmp_path, archive)
    assert code == 2 and not out.exists()


def test_missing_archive(tmp_path):
    assert mps.main(["--archive", str(tmp_path / "nope.tar.gz"), "--out", str(tmp_path / "o")]) == 2


# --- redundant top-level <id>/ folder inside inner archives (as in the real TerraDS v2) ----


def make_nested_prefixed(path, repos=REPOS, only_some=False):
    """Inner archives whose members all live under '<id>/', like the real data."""
    with tarfile.open(path, "w:gz") as outer:
        for rid, files in repos.items():
            if only_some and rid == 2:
                prefixed = dict(files)  # no prefix at all for repo 2
            else:
                prefixed = {f"{rid}/{name}": data for name, data in files.items()}
            _add(outer, f"{rid}.tar.gz", inner_targz(prefixed))


def test_redundant_id_folder_is_stripped(tmp_path):
    archive = tmp_path / "t.tar.gz"
    make_nested_prefixed(archive)
    code, out = run(tmp_path, archive, "--n", "10", "--max-repo-kb", "0")
    assert code == 0
    paths = (out / "tfPaths" / "pilot.txt").read_text().splitlines()
    assert "repo-terrads/1/main.tf" in paths and "repo-terrads/1/modules/net/main.tf" in paths
    assert "repo-terrads/2/.terraform/modules/m/main.tf" in paths
    assert not any(p.split("/")[1] == p.split("/")[2] for p in paths)  # no repo-terrads/<id>/<id>/


def test_id_folder_kept_when_not_every_file_has_it(tmp_path):
    archive = tmp_path / "t.tar.gz"
    with tarfile.open(archive, "w:gz") as outer:
        mixed = {"7/main.tf": b"a = 1\n", "other.tf": b"b = 2\n"}
        _add(outer, "7.tar.gz", inner_targz(mixed))
    code, out = run(tmp_path, archive, "--n", "10", "--max-repo-kb", "0")
    assert code == 0
    paths = (out / "tfPaths" / "pilot.txt").read_text().splitlines()
    assert paths == ["repo-terrads/7/7/main.tf", "repo-terrads/7/other.tf"]


def test_repos_without_the_prefix_are_untouched(tmp_path):
    archive = tmp_path / "t.tar.gz"
    make_nested_prefixed(archive, only_some=True)
    _, out = run(tmp_path, archive, "--n", "10", "--max-repo-kb", "0")
    paths = (out / "tfPaths" / "pilot.txt").read_text().splitlines()
    assert "repo-terrads/2/main.tf" in paths and "repo-terrads/1/main.tf" in paths


# --- .gitignore must not swallow sampled files -------------------------------------------


def test_gitignore_does_not_ignore_sampled_data_folders():
    import shutil
    import subprocess

    if shutil.which("git") is None:
        pytest.skip("git not available")
    root = SCRIPT.parent.parent

    def ignored(path):
        return subprocess.run(["git", "check-ignore", "-q", "--no-index", path], cwd=root).returncode == 0

    # a repo's own folder named 'data' (this dropped 4 files from the first pilot sample)
    assert not ignored("repo-terrads/1103983654/modules/data/s3/main.tf")
    # the download folder and big raw files stay ignored
    assert ignored("data/TerraDS.tar.gz")
    assert ignored("data/TerraDS.sqlite")
