#!/usr/bin/env python3
"""Download the raw TerraDS files listed in data-sources.json and verify their MD5 checksums.

Standard library only. Files go to <repo>/data/ by default, which is git-ignored.

    python scripts/fetch_data.py                 # download whatever is missing, verify everything
    python scripts/fetch_data.py --only sqlite   # only files whose name contains "sqlite"
    python scripts/fetch_data.py --verify-only   # check files already in data/, download nothing

A file that is already present with the right checksum is left alone, so if you downloaded the
files by hand, put them in data/ and run this to confirm they are intact. A download is written
to <name>.part, checked, and only then renamed; a checksum mismatch deletes the .part file and
fails, so a truncated or corrupted download never ends up under the real name.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CHUNK = 1 << 20


def md5_of(path: Path) -> str:
    digest = hashlib.md5()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def download(url: str, part: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "terrasmells-fetch/0.1"})
    done = 0
    with urllib.request.urlopen(request, timeout=60) as response, open(part, "wb") as out:
        total = int(response.headers.get("Content-Length") or 0)
        for block in iter(lambda: response.read(CHUNK), b""):
            out.write(block)
            done += len(block)
            if total and (done // CHUNK) % 25 == 0:
                print(f"    {done / 1e6:,.0f} / {total / 1e6:,.0f} MB", file=sys.stderr, end="\r")
    print(" " * 40, file=sys.stderr, end="\r")


def fetch_one(entry: dict, dest_dir: Path, verify_only: bool) -> bool:
    name = entry["name"]
    if Path(name).name != name or name in ("", ".", ".."):
        print(f"{name!r}: refusing a name that is not a plain file name")
        return False
    expected = entry["md5"].lower()
    target = dest_dir / name

    if target.exists():
        actual = md5_of(target)
        if actual == expected:
            print(f"{name}: present, md5 ok")
            return True
        print(f"{name}: present but md5 {actual} != expected {expected}")
        if verify_only:
            return False
        print(f"{name}: re-downloading")
    elif verify_only:
        print(f"{name}: missing")
        return False

    dest_dir.mkdir(parents=True, exist_ok=True)
    part = target.with_name(name + ".part")
    errors = []
    for url in entry["urls"]:
        print(f"{name}: downloading {url}")
        try:
            download(url, part)
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            errors.append(f"{url}: {exc}")
            part.unlink(missing_ok=True)
            continue
        actual = md5_of(part)
        if actual != expected:
            errors.append(f"{url}: md5 {actual} != expected {expected}")
            part.unlink(missing_ok=True)
            continue
        os.replace(part, target)
        print(f"{name}: downloaded, md5 ok")
        return True

    print(f"{name}: FAILED")
    for message in errors:
        print(f"    {message}")
    return False


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Download and verify the raw TerraDS files")
    ap.add_argument("--manifest", type=Path, default=REPO_ROOT / "data-sources.json")
    ap.add_argument("--dest", type=Path, default=REPO_ROOT / "data")
    ap.add_argument("--only", help="only files whose name contains this text")
    ap.add_argument("--verify-only", action="store_true", help="check existing files; download nothing")
    args = ap.parse_args(argv)

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    entries = [e for e in manifest["files"] if not args.only or args.only.lower() in e["name"].lower()]
    if not entries:
        print("no files match --only")
        return 1

    results = [fetch_one(entry, args.dest, args.verify_only) for entry in entries]
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
