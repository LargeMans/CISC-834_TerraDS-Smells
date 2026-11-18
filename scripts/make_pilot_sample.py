#!/usr/bin/env python3
"""Extract a reproducible pilot sample of .tf files from TerraDS.tar.gz.

Standard library only (Python 3.9+).

What it does
    1. Streams the archive once to list the repositories in it (pass 1).
    2. Draws a seeded random sample of N repositories (pass 2 streams it again).
    3. Writes only the .tf files of those repositories, in the same layout style as the
       SLIC-Ansible dataset:

           <out>/repo-terrads/<repoId>/<path/inside/repo>.tf
           <out>/repoList/pilot.csv        one row per sampled repo (+ SQLite metadata)
           <out>/tfPaths/pilot.txt         one repo-root-relative path per .tf file
           <out>/pilot-info.json           seed, caps and counts, for the write-up

The archive is treated as untrusted data. Nothing is extracted with tarfile.extract*; every
member name is validated, only regular files ending in ".tf" are written, symlinks and
device files are ignored, and file and repository sizes are capped.

Two archive layouts are understood (the pipeline code suggests the first; use --dry-run to
see which one your file has):
    nested  <id>.tar.gz members, each an archive of one repository
    flat    <id>/path/to/file.tf members

Example
    python scripts/make_pilot_sample.py --archive TerraDS.tar.gz --sqlite TerraDS.sqlite --out . --dry-run
    python scripts/make_pilot_sample.py --archive TerraDS.tar.gz --sqlite TerraDS.sqlite --out . --n 500
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import random
import re
import sqlite3
import sys
import tarfile
from collections import Counter
from pathlib import Path, PurePosixPath

ID_PART = re.compile(r"^(\d+)(\.tar\.gz)?$")
MAX_INNER_ARCHIVE_BYTES = 256 * 1024 * 1024  # refuse to load a nested archive bigger than this
MAX_REPO_BYTES = 100 * 1024 * 1024  # uncompressed .tf bytes written per repository
REPO_DIR = "repo-terrads"


# --------------------------------------------------------------------------- names


def classify(name: str):
    """Split a member name into (repo_id, kind, rest_parts), or None if no repo id is found.

    kind is "nested" for ``<id>.tar.gz`` (rest is empty) and "flat" for ``<id>/...``.
    Leading directories before the id (for example ``repositories/``) are ignored.
    """
    parts = [p for p in PurePosixPath(name).parts if p not in ("", ".")]
    for i, part in enumerate(parts):
        match = ID_PART.match(part)
        if not match:
            continue
        rest = parts[i + 1 :]
        if match.group(2):
            return (int(match.group(1)), "nested", rest) if not rest else None
        return int(match.group(1)), "flat", rest
    return None


def safe_relpath(parts):
    """Return a '/'-joined relative path if every component is safe, else None."""
    if not parts:
        return None
    for part in parts:
        if part in ("", ".", "..") or len(part) > 200:
            return None
        if any(ch in part for ch in ("\\", ":", "\0")):
            return None
    return "/".join(parts)


# --------------------------------------------------------------------------- pass 1


def index_archive(archive: Path):
    """Stream the archive; return ({repo_id: {"kind", "size"}}, info dict)."""
    repos: dict[int, dict] = {}
    first_names: list[str] = []
    inner_names: list[str] = []
    members = 0
    with tarfile.open(archive, "r|gz") as tar:
        for member in tar:
            members += 1
            if members % 50000 == 0:
                print(f"  pass 1: {members:,} members read", file=sys.stderr)
            if len(first_names) < 8:
                first_names.append(member.name)
            if not member.isreg():
                continue
            found = classify(member.name)
            if found is None:
                continue
            repo_id, kind, rest = found
            if kind == "nested":
                repos[repo_id] = {"kind": "nested", "size": member.size}
                if not inner_names and member.size <= 5 * 1024 * 1024:
                    try:
                        data = tar.extractfile(member).read()
                        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as inner:
                            inner_names = [m.name for m in inner.getmembers()[:8]]
                    except (tarfile.TarError, OSError, EOFError):
                        inner_names = ["<could not open inner archive>"]
            elif rest and rest[-1].endswith(".tf"):
                entry = repos.setdefault(repo_id, {"kind": "flat", "size": 0})
                entry["size"] += member.size
    info = {"members": members, "first_names": first_names, "first_inner_names": inner_names}
    return repos, info


# --------------------------------------------------------------------------- pass 2


class Writer:
    """Writes validated .tf files under <out>/repo-terrads/<id>/ and keeps counts."""

    def __init__(self, out: Path, max_file_bytes: int):
        self.root = (out / REPO_DIR).resolve()
        self.max_file_bytes = max_file_bytes
        self.paths: dict[int, set[str]] = {}
        self.bytes: Counter = Counter()
        self.skipped: Counter = Counter()

    def add(self, repo_id: int, parts, size: int, read) -> None:
        rel = safe_relpath(parts)
        if rel is None:
            self.skipped["unsafe_path"] += 1
            return
        if not rel.endswith(".tf"):
            self.skipped["non_tf_ignored"] += 1
            return
        if size > self.max_file_bytes:
            self.skipped["file_too_large"] += 1
            return
        if self.bytes[repo_id] + size > MAX_REPO_BYTES:
            self.skipped["repo_byte_cap"] += 1
            return
        base = self.root / str(repo_id)
        dest = base / rel
        try:
            if not dest.resolve().is_relative_to(base.resolve()):
                self.skipped["unsafe_path"] += 1
                return
            data = read()
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        except (OSError, ValueError, EOFError, tarfile.TarError):
            self.skipped["write_or_read_error"] += 1
            return
        self.paths.setdefault(repo_id, set()).add(rel)
        self.bytes[repo_id] += len(data)


def extract_sample(archive: Path, chosen: set[int], writer: Writer) -> None:
    done = 0
    with tarfile.open(archive, "r|gz") as tar:
        for member in tar:
            if not member.isreg():
                continue
            found = classify(member.name)
            if found is None or found[0] not in chosen:
                continue
            repo_id, kind, rest = found
            if kind == "flat":
                writer.add(repo_id, rest, member.size, lambda m=member: tar.extractfile(m).read())
                continue
            if member.size > MAX_INNER_ARCHIVE_BYTES:
                writer.skipped["inner_archive_too_large"] += 1
                continue
            try:
                data = tar.extractfile(member).read()
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as inner:
                    regular = [im for im in inner.getmembers() if im.isreg()]
                    split = {im.name: [p for p in PurePosixPath(im.name).parts if p not in ("", ".")] for im in regular}
                    # TerraDS inner archives carry a redundant top-level "<id>/" folder; drop it
                    # only when every file has it, so a repo's own folders are never touched.
                    strip = bool(regular) and all(len(p) > 1 and p[0] == str(repo_id) for p in split.values())
                    for im in regular:
                        parts = split[im.name][1:] if strip else split[im.name]
                        writer.add(repo_id, parts, im.size, lambda i=im: inner.extractfile(i).read())
            except (tarfile.TarError, OSError, EOFError):
                writer.skipped["bad_inner_archive"] += 1
            done += 1
            if done % 100 == 0:
                print(f"  pass 2: {done} repositories extracted", file=sys.stderr)


# --------------------------------------------------------------------------- metadata


def load_metadata(sqlite_path: Path | None, ids):
    """Return (columns, {id: row}) from the Repositories table, or ([], {}) with a warning."""
    if sqlite_path is None:
        return [], {}
    uri = sqlite_path.resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    try:
        table = next(
            (r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type IN ('table','view')")
             if r[0].lower() == "repositories"),
            None,
        )
        if table is None:
            print("warning: no 'Repositories' table found; manifest will have ids only", file=sys.stderr)
            return [], {}
        qt = '"' + table.replace('"', '""') + '"'
        columns = [r[1] for r in con.execute(f"PRAGMA table_info({qt})")]
        id_col = next((c for c in columns if c.lower() == "id"), None)
        if id_col is None:
            print("warning: Repositories has no Id column; manifest will have ids only", file=sys.stderr)
            return [], {}
        qi = '"' + id_col.replace('"', '""') + '"'
        rows: dict[int, dict] = {}
        ids = sorted(ids)
        for start in range(0, len(ids), 500):
            chunk = ids[start : start + 500]
            marks = ",".join("?" * len(chunk))
            for row in con.execute(f"SELECT * FROM {qt} WHERE {qi} IN ({marks})", chunk):
                record = dict(zip(columns, row))
                rows[int(record[id_col])] = record
        return columns, rows
    finally:
        con.close()


# --------------------------------------------------------------------------- main


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Extract a reproducible pilot sample of .tf files from TerraDS.tar.gz")
    ap.add_argument("--archive", required=True, type=Path, help="path to TerraDS.tar.gz")
    ap.add_argument("--sqlite", type=Path, help="path to TerraDS.sqlite (adds repo metadata to the manifest)")
    ap.add_argument("--out", required=True, type=Path, help="directory to write into (use your repo root)")
    ap.add_argument("--n", type=int, default=500, help="number of repositories to sample (default 500)")
    ap.add_argument("--seed", type=int, default=834, help="random seed (default 834)")
    ap.add_argument("--max-repo-kb", type=int, default=1024,
                    help="exclude repos larger than this in the archive (nested: compressed size of the "
                         "repo archive; flat: total .tf bytes). 0 = no cap. Default 1024")
    ap.add_argument("--max-file-bytes", type=int, default=2_000_000,
                    help="skip individual .tf files larger than this (default 2,000,000)")
    ap.add_argument("--dry-run", action="store_true", help="index the archive and report; write nothing")
    args = ap.parse_args(argv)

    if not args.archive.is_file():
        print(f"error: archive not found: {args.archive}", file=sys.stderr)
        return 2

    print("pass 1: indexing archive (streams the whole file, takes a minute or two)...", file=sys.stderr)
    repos, info = index_archive(args.archive)

    kinds = Counter(v["kind"] for v in repos.values())
    print(f"archive members read:   {info['members']:,}")
    print(f"repositories found:     {len(repos):,}  (nested: {kinds['nested']:,}, flat: {kinds['flat']:,})")
    print("first member names:     " + ", ".join(info["first_names"][:5]))
    if info["first_inner_names"]:
        print("first inner names:      " + ", ".join(info["first_inner_names"][:5]))

    if not repos:
        print("error: no repository ids recognised in member names. Paste the 'first member names' "
              "line above into the chat.", file=sys.stderr)
        return 2

    cap = args.max_repo_kb * 1024
    eligible = sorted(r for r, v in repos.items() if cap == 0 or v["size"] <= cap)
    excluded = len(repos) - len(eligible)
    print(f"excluded by size cap:   {excluded:,}  (cap {args.max_repo_kb} KB; 0 = none)")
    n = min(args.n, len(eligible))
    chosen = sorted(random.Random(args.seed).sample(eligible, n))
    print(f"sample:                 {n} of {len(eligible):,} eligible (seed {args.seed})")

    if args.dry_run:
        print("dry run: nothing written")
        return 0

    out = args.out
    writer = Writer(out, args.max_file_bytes)
    print("pass 2: extracting sampled repositories...", file=sys.stderr)
    extract_sample(args.archive, set(chosen), writer)

    columns, meta = load_metadata(args.sqlite, chosen)
    (out / "repoList").mkdir(parents=True, exist_ok=True)
    (out / "tfPaths").mkdir(parents=True, exist_ok=True)

    header = (columns if columns else ["Id"]) + ["tf_files", "tf_bytes"]
    id_key = next((c for c in header if c.lower() == "id"), "Id")
    with open(out / "repoList" / "pilot.csv", "w", newline="", encoding="utf-8") as fh:
        wr = csv.writer(fh)
        wr.writerow(header)
        for repo_id in chosen:
            record = meta.get(repo_id, {id_key: repo_id})
            base = [record.get(c, "") for c in header[:-2]]
            wr.writerow(base + [len(writer.paths.get(repo_id, ())), writer.bytes[repo_id]])

    all_paths = sorted(f"{REPO_DIR}/{rid}/{rel}" for rid, rels in writer.paths.items() for rel in rels)
    (out / "tfPaths" / "pilot.txt").write_text("\n".join(all_paths) + ("\n" if all_paths else ""), encoding="utf-8")

    empty = [r for r in chosen if not writer.paths.get(r)]
    summary = {
        "archive": args.archive.name,
        "archive_bytes": args.archive.stat().st_size,
        "seed": args.seed,
        "requested_n": args.n,
        "sampled_repos": n,
        "eligible_repos": len(eligible),
        "excluded_by_size_cap": excluded,
        "max_repo_kb": args.max_repo_kb,
        "max_file_bytes": args.max_file_bytes,
        "repos_with_no_tf_written": len(empty),
        "tf_files_written": len(all_paths),
        "tf_bytes_written": sum(writer.bytes.values()),
        "repos_missing_from_sqlite": sum(1 for r in chosen if r not in meta) if args.sqlite else None,
        "skipped": dict(writer.skipped),
        "layout_counts": dict(kinds),
    }
    (out / "pilot-info.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(summary, indent=2))
    print(f"\nwrote {REPO_DIR}/, repoList/pilot.csv, tfPaths/pilot.txt, pilot-info.json under {out.resolve()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
