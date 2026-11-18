#!/usr/bin/env python3
"""Download the raw TerraDS files listed in data-sources.json and verify their MD5 checksums.

Standard library only. Files go to <repo>/data/ by default, which is git-ignored.

    python scripts/fetch_data.py                 # download whatever is missing, verify everything
    python scripts/fetch_data.py --only sqlite   # only files whose name contains "sqlite"
    python scripts/fetch_data.py --verify-only   # check files already in data/, download nothing
    python scripts/fetch_data.py --source github # skip Zenodo, use the GitHub release mirror (needs gh)

A file that is already present with the right checksum is left alone, so if you downloaded the
files by hand, put them in data/ and run this to confirm they are intact. A download is written
to <name>.part, checked, and only then renamed; a checksum mismatch deletes the .part file and
fails, so a truncated or corrupted download never ends up under the real name.

Sources, tried in this order: the URLs listed for the file (Zenodo, the canonical copy), then the
GitHub release named by "github_release" in the manifest, fetched with the `gh` CLI so that a
private repository works with your own login. Both are checked against the same Zenodo MD5, so the
mirror cannot differ from the original without failing.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CHUNK = 1 << 20
_REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+$")
_TAG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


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


def _gh_api(gh: str, args: list, stdout=None):
    try:
        proc = subprocess.run([gh, "api", *args], stdout=stdout if stdout is not None else subprocess.PIPE,
                              stderr=subprocess.PIPE, text=stdout is None, timeout=7200)
    except subprocess.TimeoutExpired as exc:
        raise OSError("gh api timed out") from exc
    if proc.returncode != 0:
        err = proc.stderr if isinstance(proc.stderr, str) else proc.stderr.decode("utf-8", "replace")
        raise OSError(f"gh api failed: {err.strip()[:300]}")
    return proc


def download_release(release: dict, name: str, part: Path) -> None:
    """Fetch one asset of a GitHub release with the gh CLI (works for private repositories).

    Uses the REST API (find the asset id by name, then stream the asset) rather than
    `gh release download`, which needs GraphQL and is refused in some environments.
    """
    repo, tag = str(release.get("repo", "")), str(release.get("tag", ""))
    if not _REPO.match(repo) or not _TAG.match(tag):
        raise OSError(f"github_release needs a plain 'owner/repo' and tag, got {repo!r} / {tag!r}")
    gh = shutil.which("gh")
    if gh is None:
        raise OSError("the gh CLI is not installed; install it (https://cli.github.com) and run `gh auth login`, "
                      f"or download {name} from the release page into data/ and use --verify-only")
    listing = _gh_api(gh, [f"repos/{repo}/releases/tags/{tag}", "--jq", r'.assets[] | "\(.id)\t\(.name)"'])
    ids = [i for i, _, n in (ln.partition("\t") for ln in listing.stdout.splitlines()) if n == name and i.isdigit()]
    if not ids:
        raise OSError(f"release {tag} has no asset named {name} (is it still a draft?)")
    with open(part, "wb") as out:
        _gh_api(gh, ["-H", "Accept: application/octet-stream", f"repos/{repo}/releases/assets/{ids[0]}"], stdout=out)


def fetch_one(entry: dict, dest_dir: Path, verify_only: bool, release: dict | None = None, source: str = "auto") -> bool:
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
    attempts = []
    if source in ("auto", "zenodo"):
        attempts += [(url, lambda url=url: download(url, part)) for url in entry["urls"]]
    if source in ("auto", "github"):
        if release:
            label = f"github release {release.get('repo')} {release.get('tag')}"
            attempts.append((label, lambda: download_release(release, name, part)))
        elif source == "github":
            errors.append("no github_release in the manifest")
    for label, run in attempts:
        print(f"{name}: downloading {label}")
        try:
            run()
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            errors.append(f"{label}: {exc}")
            part.unlink(missing_ok=True)
            continue
        actual = md5_of(part)
        if actual != expected:
            errors.append(f"{label}: md5 {actual} != expected {expected}")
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
    ap.add_argument("--source", choices=["auto", "zenodo", "github"], default="auto",
                    help="where to download from: the listed URLs, the GitHub release, or both in that order")
    args = ap.parse_args(argv)

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    entries = [e for e in manifest["files"] if not args.only or args.only.lower() in e["name"].lower()]
    if not entries:
        print("no files match --only")
        return 1

    release = manifest.get("github_release")
    results = [fetch_one(entry, args.dest, args.verify_only, release, args.source) for entry in entries]
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
