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


@pytest.fixture
def fake_gh(tmp_path, monkeypatch):
    """A `gh` on PATH that logs its arguments and copies $GH_PAYLOAD to the -O target (or fails)."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "gh"
    script.write_text(
        '#!/bin/bash\n'
        'echo "$@" >> "$GH_LOG"\n'
        '[ -n "$GH_FAIL" ] && { echo "HTTP 404: Not Found" >&2; exit 1; }\n'
        'out=""; while [ $# -gt 0 ]; do [ "$1" = "-O" ] && out="$2"; shift; done\n'
        'cp "$GH_PAYLOAD" "$out"\n'
    )
    script.chmod(0o755)
    payload = tmp_path / "payload.bin"
    payload.write_bytes(PAYLOAD)
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    monkeypatch.setenv("GH_LOG", str(tmp_path / "gh.log"))
    monkeypatch.setenv("GH_PAYLOAD", str(payload))
    return tmp_path / "gh.log", payload


def run_with_release(tmp_path, entry, *extra, release=RELEASE):
    dest = tmp_path / "data"
    path = tmp_path / "sources.json"
    path.write_text(json.dumps({"github_release": release, "files": [entry]}))
    code = fd.main(["--manifest", str(path), "--dest", str(dest), *extra])
    return code, dest


def test_release_download_uses_gh_and_verifies_md5(tmp_path, fake_gh):
    log, _ = fake_gh
    entry = {"name": "TerraDS.tar.gz", "md5": md5(PAYLOAD), "urls": ["http://127.0.0.1:9/never"]}
    code, dest = run_with_release(tmp_path, entry, "--source", "github")
    assert code == 0 and (dest / "TerraDS.tar.gz").read_bytes() == PAYLOAD
    args = log.read_text().split()
    assert args[:3] == ["release", "download", "data-v1"] and "-R" in args and "someone/some-repo" in args
    assert args[args.index("-p") + 1] == "TerraDS.tar.gz"
    assert not (dest / "TerraDS.tar.gz.part").exists()


def test_auto_falls_back_from_a_dead_url_to_the_release(tmp_path, fake_gh):
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": ["http://127.0.0.1:9/dead"]}
    code, dest = run_with_release(tmp_path, entry)
    assert code == 0 and (dest / "x.bin").read_bytes() == PAYLOAD


def test_release_copy_with_wrong_md5_is_rejected(tmp_path, fake_gh):
    _, payload = fake_gh
    payload.write_bytes(PAYLOAD[:-5] + b"XXXXX")
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": []}
    code, dest = run_with_release(tmp_path, entry, "--source", "github")
    assert code == 1 and not (dest / "x.bin").exists() and not (dest / "x.bin.part").exists()


def test_missing_release_asset_fails_cleanly(tmp_path, fake_gh, monkeypatch, capsys):
    monkeypatch.setenv("GH_FAIL", "1")
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": []}
    code, _ = run_with_release(tmp_path, entry, "--source", "github")
    assert code == 1 and "HTTP 404" in capsys.readouterr().out


def test_zenodo_source_never_calls_gh(tmp_path, fake_gh, server):
    log, _ = fake_gh
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": [f"{server}/good.bin"]}
    code, _ = run_with_release(tmp_path, entry, "--source", "zenodo")
    assert code == 0 and not log.exists()


def test_gh_not_installed_is_explained(tmp_path, monkeypatch, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": []}
    code, _ = run_with_release(tmp_path, entry, "--source", "github")
    assert code == 1 and "gh CLI is not installed" in capsys.readouterr().out


@pytest.mark.parametrize("release", [{"repo": "a/b", "tag": "--oops"}, {"repo": "../b", "tag": "v1"}, {"repo": "a/b"}])
def test_unsafe_release_values_are_refused(tmp_path, fake_gh, release):
    log, _ = fake_gh
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": []}
    code, _ = run_with_release(tmp_path, entry, "--source", "github", release=release)
    assert code == 1 and not log.exists()


def test_github_source_without_a_release_in_the_manifest(tmp_path, capsys):
    entry = {"name": "x.bin", "md5": md5(PAYLOAD), "urls": []}
    path = tmp_path / "sources.json"
    path.write_text(json.dumps({"files": [entry]}))
    assert fd.main(["--manifest", str(path), "--dest", str(tmp_path / "data"), "--source", "github"]) == 1
    assert "no github_release" in capsys.readouterr().out
