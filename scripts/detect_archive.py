#!/usr/bin/env python3
"""Run the smell rules over every .tf file in TerraDS.tar.gz, reading the archive directly.

Nothing is unpacked to disk: the outer archive is streamed, each repository's inner archive is read
in memory, and each .tf member is parsed from bytes. Repositories are handled in waves by a pool of
worker processes (parsing is the slow part, about 5 ms per file, so expect roughly an hour for the
1.5 million files of TerraDS v2 on two cores). After every wave the outputs are flushed and a
checkpoint is written, so an interrupted run continues with --resume.

For each rule set (default paper and adapted) three files are written next to --out:

    <out>_<profile>.csv             one row per file, columns as detect_smells.py
    <out>_<profile>.noscript.csv    the same counts with script text (heredocs, user_data) left out
    <out>_<profile>.instances.csv   one row per smell instance, for spot checks and the oracle

plus <out>.progress.json (checkpoint) and, when the archive has been read to the end,
<out>.summary.json (counts, timings, archive MD5, settings).

    python scripts/fetch_data.py --verify-only
    python scripts/detect_archive.py --archive data/TerraDS.tar.gz --out smellsList/full
    python scripts/smell_statistics.py smellsList/full_adapted.csv

Archive members are untrusted: names are checked (no absolute paths, no "..", no links), sizes are
capped, and unreadable or oversized pieces are counted in the summary rather than skipped silently.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import multiprocessing
import os
import re
import sys
import tarfile
import time
import zlib
from collections import Counter
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from detect_smells import FILE_COLUMNS, INSTANCE_COLUMNS, file_row, instance_rows  # noqa: E402
from terrasmells import parse_bytes  # noqa: E402
from terrasmells.detector import detect, get_profile  # noqa: E402
from terrasmells.hclparse import ParsedFile  # noqa: E402

MAX_FILE_BYTES = 2_000_000          # as the pilot sampler: a larger .tf file is recorded as skipped, not parsed
MAX_INNER_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_REPO_BYTES = 256 * 1024 * 1024  # total .tf bytes read from one repository
_ID_NAME = re.compile(r"^(?:.*/)?(\d+)\.tar\.gz$")
PROFILES = {
    "paper": lambda: get_profile("paper"),
    "adapted": lambda: get_profile("adapted"),
    "adapted_tf": lambda: get_profile("adapted", terraform_keywords=True),
}
VIEWS = ("", ".noscript", ".instances")  # file name suffixes before .csv


# --- archive members ------------------------------------------------------------


def safe_relpath(name: str, repo_id: str):
    """Path of a member inside its repository, or None if the name is not safe.

    Rejects absolute paths, "..", NUL and empty names. A leading "<repo_id>/" (the redundant folder
    TerraDS inner archives carry) is dropped.
    """
    if not name or name.startswith("/") or "\x00" in name or "\\" in name:
        return None
    parts = [p for p in PurePosixPath(name).parts if p not in ("", ".")]
    if not parts or ".." in parts:
        return None
    if len(parts) > 1 and parts[0] == repo_id:
        parts = parts[1:]
    return "/".join(parts)


def iter_tf_members(data: bytes, repo_id: str, status: Counter):
    """Yield (relative path, bytes) for each regular .tf member of an inner archive.

    A file over MAX_FILE_BYTES is yielded as (path, size) without reading it. Problems are counted
    in ``status`` and never raise.
    """
    try:
        inner = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
    except (tarfile.TarError, OSError, EOFError, zlib.error):
        status["inner_unreadable"] += 1
        return
    total = 0
    with inner:
        try:
            for member in inner:
                if not member.isreg() or not member.name.endswith(".tf"):
                    continue
                rel = safe_relpath(member.name, repo_id)
                if rel is None:
                    status["unsafe_member"] += 1
                    continue
                if member.size > MAX_FILE_BYTES:
                    yield rel, member.size
                    continue
                total += member.size
                if total > MAX_REPO_BYTES:
                    status["repo_over_cap"] += 1
                    return
                handle = inner.extractfile(member)
                if handle is None:
                    status["unreadable_member"] += 1
                    continue
                yield rel, handle.read()
        except (tarfile.TarError, OSError, EOFError, zlib.error):
            status["inner_truncated"] += 1


# --- worker -----------------------------------------------------------------------

_PROFILES: dict = {}


def init_worker(names):
    _PROFILES.clear()
    _PROFILES.update({name: PROFILES[name]() for name in names})


def analyse_repo(task):
    """Process one repository. Returns (repo_id, rows per profile and view, status counts, error messages)."""
    repo_id, data = task
    status, errors = Counter(), []
    rows = {name: {view: [] for view in VIEWS} for name in _PROFILES}
    try:
        for rel, payload in iter_tf_members(data, repo_id, status):
            full_rel = f"repo-terrads/{repo_id}/{rel}"
            try:
                if isinstance(payload, int):
                    parsed = ParsedFile(full_rel, False, f"skipped: too_large ({payload} bytes)", 0, 0)
                else:
                    parsed = parse_bytes(payload, full_rel, max_bytes=MAX_FILE_BYTES)
                found = {name: detect(parsed, profile) for name, profile in _PROFILES.items()}
            except Exception as exc:  # one bad file must not stop the run, but it must be visible
                status["detector_error"] += 1
                errors.append(f"{full_rel}: {type(exc).__name__}: {exc}")
                failure = [repo_id, full_rel, False, "detector", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
                for name in rows:
                    rows[name][""].append(failure)
                    rows[name][".noscript"].append(failure)
                continue
            status["files"] += 1
            status["parsed" if parsed.ok else f"failed_{parsed.failure_class}"] += 1
            for name, instances in found.items():
                rows[name][""].append(file_row(repo_id, full_rel, parsed, instances))
                rows[name][".noscript"].append(file_row(repo_id, full_rel, parsed, [i for i in instances if i.where != "script"]))
                rows[name][".instances"].extend(instance_rows(repo_id, full_rel, instances))
        if not status["files"] and not status["detector_error"]:
            status["repos_without_tf"] += 1
    except Exception as exc:  # last resort: record the repository and keep going
        status["repo_error"] += 1
        errors.append(f"repo {repo_id}: {type(exc).__name__}: {exc}")
    return repo_id, rows, status, errors


# --- outer archive ------------------------------------------------------------------


def read_members(archive: Path, skip: int, stop: int | None, status: Counter):
    """Yield (members consumed so far, repo id, inner archive bytes) in archive order.

    Members that are not "<id>.tar.gz" files, or are too large, yield (n, None, None) after being
    counted in ``status``. The first ``skip`` regular members are passed over unread.
    """
    n = 0
    with tarfile.open(archive, "r|gz") as outer:
        for member in outer:
            if not member.isreg():
                continue
            n += 1
            if n <= skip:
                continue
            if stop is not None and n > stop:
                return
            match = _ID_NAME.match(member.name)
            if not match:
                status["unexpected_member"] += 1
                yield n, None, None
            elif member.size > MAX_INNER_ARCHIVE_BYTES:
                status["inner_too_big"] += 1
                yield n, None, None
            else:
                yield n, match.group(1), outer.extractfile(member).read()


def waves(members, max_repos: int, max_bytes: int):
    """Group members into waves of bounded size. Yields (tasks, members consumed after the wave)."""
    tasks, size, consumed, last = [], 0, None, None
    for n, repo_id, data in members:
        consumed = n
        if repo_id is not None:
            tasks.append((repo_id, data))
            size += len(data)
        if len(tasks) >= max_repos or size >= max_bytes:
            yield tasks, consumed
            tasks, size, last = [], 0, consumed
    if consumed is not None and (tasks or consumed != last):
        yield tasks, consumed  # the tail, including trailing members that were counted but not analysed


# --- outputs and checkpoint ---------------------------------------------------------


def output_paths(out: Path, profiles):
    return {(p, v): out.with_name(f"{out.name}_{p}{v}.csv") for p in profiles for v in VIEWS}


class Outputs:
    def __init__(self, paths: dict, mode: str):
        self.paths = paths
        self.handles = {key: open(path, mode, newline="", encoding="utf-8") for key, path in paths.items()}
        self.writers = {key: csv.writer(fh) for key, fh in self.handles.items()}

    def write_headers(self):
        for (_, view), writer in self.writers.items():
            writer.writerow(INSTANCE_COLUMNS if view == ".instances" else FILE_COLUMNS)

    def write_wave(self, results):
        for _, rows, _, _ in results:
            for (profile, view), writer in self.writers.items():
                writer.writerows(rows[profile][view])

    def flush_sizes(self) -> dict:
        sizes = {}
        for key, fh in self.handles.items():
            fh.flush()
            sizes[str(self.paths[key])] = os.path.getsize(self.paths[key])
        return sizes

    def close(self):
        for fh in self.handles.values():
            fh.close()


def save_progress(path: Path, data: dict):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def file_md5(path: Path) -> str:
    digest = hashlib.md5()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


# --- main -----------------------------------------------------------------------------


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run the smell rules over every .tf file in TerraDS.tar.gz")
    ap.add_argument("--archive", type=Path, default=Path("data/TerraDS.tar.gz"))
    ap.add_argument("--out", type=Path, default=Path("smellsList/full"), help="output prefix")
    ap.add_argument("--profiles", default="paper,adapted", help=f"comma list from: {', '.join(PROFILES)}")
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--wave-repos", type=int, default=300, help="repositories per wave")
    ap.add_argument("--wave-mb", type=int, default=48, help="archive megabytes per wave")
    ap.add_argument("--max-repos", type=int, help="stop after this many archive members (quick test; --resume continues)")
    ap.add_argument("--resume", action="store_true", help="continue from <out>.progress.json")
    ap.add_argument("--overwrite", action="store_true", help="replace existing outputs")
    args = ap.parse_args(argv)

    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    unknown = [p for p in profiles if p not in PROFILES]
    if not profiles or unknown:
        print(f"error: unknown profile(s) {unknown or '(none given)'}; choose from {', '.join(PROFILES)}", file=sys.stderr)
        return 2
    if not args.archive.is_file():
        print(f"error: archive not found: {args.archive}", file=sys.stderr)
        return 2
    if args.workers < 1 or args.wave_repos < 1 or args.wave_mb < 1:
        print("error: --workers, --wave-repos and --wave-mb must be at least 1", file=sys.stderr)
        return 2

    paths = output_paths(args.out, profiles)
    progress_path = args.out.with_name(args.out.name + ".progress.json")
    summary_path = args.out.with_name(args.out.name + ".summary.json")
    existing = [p for p in [*paths.values(), progress_path] if p.exists()]
    archive_bytes = args.archive.stat().st_size
    args.out.parent.mkdir(parents=True, exist_ok=True)

    status, consumed, seconds_before = Counter(), 0, 0.0
    if args.resume:
        if not progress_path.exists():
            print(f"error: nothing to resume: {progress_path} not found", file=sys.stderr)
            return 2
        progress = json.loads(progress_path.read_text(encoding="utf-8"))
        if progress.get("profiles") != profiles or progress.get("archive_bytes") != archive_bytes:
            print("error: the checkpoint was made with a different archive or --profiles", file=sys.stderr)
            return 2
        for path, size in progress["sizes"].items():  # drop anything written after the last checkpoint
            if not Path(path).exists():
                print(f"error: output missing: {path}", file=sys.stderr)
                return 2
            with open(path, "r+b") as fh:
                fh.truncate(size)
        status, consumed, seconds_before = Counter(progress["status"]), progress["consumed"], progress["seconds"]
        outputs = Outputs(paths, "a")
        print(f"resuming after {consumed:,} archive members")
    else:
        if existing and not args.overwrite:
            print("error: outputs already exist (" + ", ".join(str(p) for p in existing[:2]) + ", ...); use --resume or --overwrite",
                  file=sys.stderr)
            return 2
        for path in existing + [summary_path]:
            path.unlink(missing_ok=True)
        outputs = Outputs(paths, "w")
        outputs.write_headers()

    base = {"archive": args.archive.name, "archive_bytes": archive_bytes, "profiles": profiles}

    def checkpoint(done: int, complete: bool = False):
        save_progress(progress_path, {**base, "consumed": done, "status": dict(status), "sizes": outputs.flush_sizes(),
                                      "seconds": seconds_before + time.time() - started, "complete": complete})

    started = time.time()
    checkpoint(consumed)
    pool = multiprocessing.Pool(args.workers, init_worker, (profiles,)) if args.workers > 1 else None
    if pool is None:
        init_worker(profiles)
    errors_seen = 0
    try:
        members = read_members(args.archive, consumed, args.max_repos, status)
        for tasks, done in waves(members, args.wave_repos, args.wave_mb * 1024 * 1024):
            results = pool.map(analyse_repo, tasks, chunksize=4) if pool else [analyse_repo(t) for t in tasks]
            outputs.write_wave(results)
            for _, _, repo_status, errors in results:
                status.update(repo_status)
                for message in errors[:5]:
                    print(f"error: {message}", file=sys.stderr)
                errors_seen += len(errors)
            consumed = done
            checkpoint(consumed)
            elapsed = seconds_before + time.time() - started
            print(f"  {consumed:,} members, {status['files']:,} files, {elapsed:,.0f}s "
                  f"({status['files'] / max(elapsed, 1e-9):,.0f} files/s)", file=sys.stderr)
    finally:
        if pool is not None:
            pool.close()
            pool.join()
        outputs.close()

    ended_early = args.max_repos is not None
    elapsed = seconds_before + time.time() - started
    checkpoint_data = {**base, "consumed": consumed, "status": dict(status), "seconds": elapsed}
    if ended_early:
        # not necessarily the end of the archive: keep the checkpoint written after the last wave
        print(f"stopped after {consumed:,} archive members (--max-repos); continue with --resume")
    else:
        progress = json.loads(progress_path.read_text(encoding="utf-8"))
        progress["complete"] = True
        save_progress(progress_path, progress)
        summary = {**checkpoint_data, "archive_md5": file_md5(args.archive), "workers": args.workers,
                   "outputs": [str(p) for p in paths.values()], "complete": True}
        summary_path.write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
        print(f"done: {consumed:,} archive members in {elapsed:,.0f}s; summary in {summary_path}")
    print("status: " + ", ".join(f"{k}={v}" for k, v in sorted(status.items())))
    problems = errors_seen or any(status[k] for k in ("detector_error", "repo_error", "inner_unreadable", "inner_truncated",
                                                       "unsafe_member", "unreadable_member", "inner_too_big", "repo_over_cap"))
    if problems:
        print("note: some archive pieces were skipped or failed; see the status counts above", file=sys.stderr)
    return 1 if (status["detector_error"] or status["repo_error"]) else 0


if __name__ == "__main__":
    sys.exit(main())
