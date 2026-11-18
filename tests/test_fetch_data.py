import functools
import hashlib
import http.server
import importlib.util
import json
import threading
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "fetch_data.py"
spec = importlib.util.spec_from_file_location("fetch_data", SCRIPT)
fd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fd)

PAYLOAD = b"terraform-data-" * 5000


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


@pytest.fixture
def server(tmp_path):
    root = tmp_path / "www"
    root.mkdir()
    (root / "good.bin").write_bytes(PAYLOAD)
    (root / "corrupt.bin").write_bytes(PAYLOAD[:-10] + b"XXXXXXXXXX")
    handler = functools.partial(Quiet, directory=str(root))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def manifest(tmp_path, files):
    path = tmp_path / "sources.json"
    path.write_text(json.dumps({"files": files}))
    return path


def md5(data):
    return hashlib.md5(data).hexdigest()


def run(tmp_path, files, *extra):
    dest = tmp_path / "data"
    code = fd.main(["--manifest", str(manifest(tmp_path, files)), "--dest", str(dest), *extra])
    return code, dest


def test_download_and_verify(tmp_path, server):
    entry = {"name": "TerraDS.tar.gz", "md5": md5(PAYLOAD), "urls": [f"{server}/good.bin"]}
    code, dest = run(tmp_path, [entry])
    assert code == 0
    assert (dest / "TerraDS.tar.gz").read_bytes() == PAYLOAD
    assert not (dest / "TerraDS.tar.gz.part").exists()


def test_md5_mismatch_fails_and_leaves_nothing(tmp_path, server):
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": [f"{server}/corrupt.bin"]}
    code, dest = run(tmp_path, [entry])
    assert code == 1
    assert not (dest / "x.bin").exists() and not (dest / "x.bin.part").exists()


def test_falls_back_to_second_url(tmp_path, server):
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": [f"{server}/missing.bin", f"{server}/good.bin"]}
    code, dest = run(tmp_path, [entry])
    assert code == 0 and (dest / "x.bin").read_bytes() == PAYLOAD


def test_present_file_is_not_downloaded_again(tmp_path):
    dest = tmp_path / "data"
    dest.mkdir()
    (dest / "x.bin").write_bytes(PAYLOAD)
    # unreachable URL: success proves no download was attempted
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": ["http://127.0.0.1:9/never"]}
    code, _ = run(tmp_path, [entry])
    assert code == 0


def test_corrupt_present_file_is_replaced(tmp_path, server):
    dest = tmp_path / "data"
    dest.mkdir()
    (dest / "x.bin").write_bytes(b"truncated")
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": [f"{server}/good.bin"]}
    code, _ = run(tmp_path, [entry])
    assert code == 0 and (dest / "x.bin").read_bytes() == PAYLOAD


def test_verify_only_never_downloads(tmp_path, server):
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": [f"{server}/good.bin"]}
    code, dest = run(tmp_path, [entry], "--verify-only")
    assert code == 1 and not dest.exists()

    dest.mkdir()
    (dest / "x.bin").write_bytes(PAYLOAD)
    code, _ = run(tmp_path, [entry], "--verify-only")
    assert code == 0


@pytest.mark.parametrize("name", ["../evil.bin", "a/b.bin", "..", ""])
def test_unsafe_names_are_refused(tmp_path, server, name):
    entry = {"name": name, "md5": md5(PAYLOAD), "urls": [f"{server}/good.bin"]}
    code, dest = run(tmp_path, [entry])
    assert code == 1
    assert not (tmp_path / "evil.bin").exists()


def test_only_filter(tmp_path, server):
    files = [
        {"name": "a.sqlite", "md5": md5(PAYLOAD), "urls": [f"{server}/good.bin"]},
        {"name": "b.tar.gz", "md5": md5(PAYLOAD), "urls": [f"{server}/good.bin"]},
    ]
    code, dest = run(tmp_path, files, "--only", "sqlite")
    assert code == 0 and (dest / "a.sqlite").exists() and not (dest / "b.tar.gz").exists()
    assert run(tmp_path, files, "--only", "nothing-matches")[0] == 1


def test_repo_manifest_is_well_formed():
    data = json.loads((SCRIPT.parent.parent / "data-sources.json").read_text())
    names = [f["name"] for f in data["files"]]
    assert names == ["TerraDS.sqlite", "TerraDS.tar.gz"]
    for entry in data["files"]:
        assert len(entry["md5"]) == 32 and int(entry["md5"], 16) >= 0
        assert all(u.startswith("https://zenodo.org/records/20339474/files/") for u in entry["urls"])
        assert Path(entry["name"]).name == entry["name"]


# --- GitHub release source (gh CLI) ---------------------------------------------

RELEASE = {"repo": "someone/some-repo", "tag": "data-v1"}


class FakeGh:
    """Stands in for `gh api` (patched into fetch_data), so the tests run on any OS."""

    def __init__(self, payload=PAYLOAD, assets=None, fail=None):
        self.payload, self.fail, self.calls = payload, fail, []
        self.assets = assets if assets is not None else [("111", "other.bin"), ("222", "x.bin"), ("333", "TerraDS.tar.gz")]

    def run(self, cmd, stdout=None, stderr=None, text=False, timeout=None):
        import subprocess
        self.calls.append(list(cmd))
        assert cmd[1] == "api"
        if self.fail:
            return subprocess.CompletedProcess(cmd, 1, stdout="" if text else b"", stderr=self.fail if text else self.fail.encode())
        if "--jq" in cmd:
            listing = "".join(f"{i}\t{n}\n" for i, n in self.assets)
            return subprocess.CompletedProcess(cmd, 0, stdout=listing, stderr="")
        stdout.write(self.payload)
        return subprocess.CompletedProcess(cmd, 0, stdout=None, stderr=b"")


@pytest.fixture
def fake_gh(monkeypatch):
    gh = FakeGh()
    monkeypatch.setattr(fd.shutil, "which", lambda name: "gh" if name == "gh" else None)
    monkeypatch.setattr(fd.subprocess, "run", gh.run)
    return gh


def run_with_release(tmp_path, entry, *extra, release=RELEASE):
    dest = tmp_path / "data"
    path = tmp_path / "sources.json"
    path.write_text(json.dumps({"github_release": release, "files": [entry]}))
    code = fd.main(["--manifest", str(path), "--dest", str(dest), *extra])
    return code, dest


def test_release_download_looks_up_the_asset_and_verifies_md5(tmp_path, fake_gh):
    entry = {"name": "TerraDS.tar.gz", "md5": md5(PAYLOAD), "urls": ["http://127.0.0.1:9/never"]}
    code, dest = run_with_release(tmp_path, entry, "--source", "github")
    assert code == 0 and (dest / "TerraDS.tar.gz").read_bytes() == PAYLOAD
    lookup, fetch = fake_gh.calls
    assert lookup[2] == "repos/someone/some-repo/releases/tags/data-v1"
    assert fetch[-1] == "repos/someone/some-repo/releases/assets/333"  # the id of the asset with that exact name
    assert "Accept: application/octet-stream" in fetch
    assert not (dest / "TerraDS.tar.gz.part").exists()


def test_auto_falls_back_from_a_dead_url_to_the_release(tmp_path, fake_gh):
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": ["http://127.0.0.1:9/dead"]}
    code, dest = run_with_release(tmp_path, entry)
    assert code == 0 and (dest / "x.bin").read_bytes() == PAYLOAD


def test_release_copy_with_wrong_md5_is_rejected(tmp_path, fake_gh):
    fake_gh.payload = PAYLOAD[:-5] + b"XXXXX"
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": []}
    code, dest = run_with_release(tmp_path, entry, "--source", "github")
    assert code == 1 and not (dest / "x.bin").exists() and not (dest / "x.bin.part").exists()


def test_asset_missing_from_the_release_is_explained(tmp_path, fake_gh, capsys):
    entry = {"name": "absent.bin", "md5": md5(PAYLOAD), "urls": []}
    code, dest = run_with_release(tmp_path, entry, "--source", "github")
    assert code == 1 and "no asset named absent.bin" in capsys.readouterr().out
    assert not (dest / "absent.bin.part").exists()


def test_gh_error_is_reported(tmp_path, fake_gh, capsys):
    fake_gh.fail = "HTTP 404: Not Found"
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": []}
    code, _ = run_with_release(tmp_path, entry, "--source", "github")
    assert code == 1 and "HTTP 404" in capsys.readouterr().out


def test_zenodo_source_never_calls_gh(tmp_path, fake_gh, server):
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": [f"{server}/good.bin"]}
    code, _ = run_with_release(tmp_path, entry, "--source", "zenodo")
    assert code == 0 and fake_gh.calls == []


def test_gh_not_installed_is_explained(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(fd.shutil, "which", lambda name: None)
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": []}
    code, _ = run_with_release(tmp_path, entry, "--source", "github")
    assert code == 1 and "gh CLI is not installed" in capsys.readouterr().out


@pytest.mark.parametrize("release", [{"repo": "a/b", "tag": "--oops"}, {"repo": "../b", "tag": "v1"}, {"repo": "a/b"}])
def test_unsafe_release_values_are_refused(tmp_path, fake_gh, release):
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": []}
    code, _ = run_with_release(tmp_path, entry, "--source", "github", release=release)
    assert code == 1 and fake_gh.calls == []


def test_github_source_without_a_release_in_the_manifest(tmp_path, capsys):
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": []}
    path = tmp_path / "sources.json"
    path.write_text(json.dumps({"files": [entry]}))
    assert fd.main(["--manifest", str(path), "--dest", str(tmp_path / "data"), "--source", "github"]) == 1
    assert "no github_release" in capsys.readouterr().out
