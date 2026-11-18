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
