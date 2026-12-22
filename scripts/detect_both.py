#!/usr/bin/env python3
"""One pass over TerraDS.tar.gz for the shared-smell run and the per-repository Terraform-specific table.

scripts/detect_archive.py (the five shared smells and the one-language rules) and scripts/detect_resource_smells.py (the Terraform-specific
rules) each parse every .tf file, and parsing is most of the cost. This wrapper runs detect_archive.py's own main loop unchanged (waves,
checkpoints, --resume, all of its outputs) and, inside each worker, also calls detect_resource_smells.analyse_repo on the same repository,
sharing one parse of each file. What it adds is the Terraform-specific per-(repository, rule) table, `<tf-out>.repo_rules.csv`, which is
the input of scripts/rq3_characteristics.py and scripts/rq3_forest.py.

It does NOT write the Terraform-specific instances, resource inventory or summary files: for those, run detect_resource_smells.py. On the
same archive the shared outputs are byte-identical to a detect_archive.py run and the rule table holds the same rows as a
detect_resource_smells.py run (tests/test_detect_both.py).

    python3 -I scripts/detect_both.py --archive data/TerraDS.tar.gz --out smellsList/full --profiles adapted --workers 2 \\
        [--tf-out smellsList/full_tfspecific] [--resume | --overwrite]

Every argument except --tf-out is detect_archive.py's. Each worker appends to its own `<tf-out>.part_<pid>.csv`; when the run finishes the
parts are merged into `<tf-out>.repo_rules.csv` (rows already there, from a run that is being resumed, are kept; a (repository, rule) pair
appears once) and deleted. If a run is cut off, `--resume` continues and the merge happens at the end of the last one.
"""
from __future__ import annotations

import argparse
import csv
import os
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SCRIPTS.parent))

import detect_archive as da  # noqa: E402
import detect_resource_smells as drs  # noqa: E402

_state: dict = {"cache": {}, "part": None, "handle": None, "orig_parse": None, "orig_analyse": None}


def _cached_parse(payload, full, max_bytes=None):
    """parse_bytes with a one-repository cache, so the two detectors share each file's parse."""
    cache = _state["cache"]
    hit = cache.get(full)
    if hit is not None and hit[0] == len(payload):
        return hit[1]
    parsed = _state["orig_parse"](payload, full, max_bytes=max_bytes)
    cache[full] = (len(payload), parsed)
    return parsed


def _analyse_both(task):
    """detect_archive.analyse_repo's result; the Terraform-specific rule rows go to this worker's part file."""
    _state["cache"].clear()
    result = _state["orig_analyse"](task)
    rules = drs.analyse_repo(task)  # (repo id, rule rows, instances, resource types, status); parses come from the cache
    _state["cache"].clear()
    if _state["handle"] is None or _state["handle"][0] != os.getpid():
        _state["handle"] = (os.getpid(), open(f"{_state['part']}{os.getpid()}.csv", "a", newline="", encoding="utf-8"))
    handle = _state["handle"][1]
    csv.writer(handle, lineterminator="\n").writerows(rules[1])
    handle.flush()
    return result


def merge_parts(tf_out: Path) -> int:
    """Merge the part files into <tf-out>.repo_rules.csv; returns the number of rows."""
    target = Path(f"{tf_out}.repo_rules.csv")
    seen, rows = set(), []

    def take(reader):
        for row in reader:
            key = (row[0], row[1])
            if key not in seen:
                seen.add(key)
                rows.append(row)

    if target.exists():
        with open(target, newline="", encoding="utf-8") as fh:
            reader = csv.reader(fh)
            next(reader, None)
            take(reader)
    parts = sorted(tf_out.parent.glob(f"{tf_out.name}.part_*.csv"))
    for part in parts:
        with open(part, newline="", encoding="utf-8") as fh:
            take(csv.reader(fh))
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(drs.RULE_HEADER)
        writer.writerows(rows)
    for part in parts:
        part.unlink()
    return len(rows)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, add_help=False)
    ap.add_argument("--tf-out", type=Path, default=Path("smellsList/full_tfspecific"))
    ap.add_argument("-h", "--help", action="store_true")
    args, rest = ap.parse_known_args(argv)
    if args.help:
        print(__doc__)
        return 0
    tf_out = args.tf_out
    target = Path(f"{tf_out}.repo_rules.csv")
    stale = sorted(tf_out.parent.glob(f"{tf_out.name}.part_*.csv"))
    if "--resume" not in rest:
        if target.exists() and "--overwrite" not in rest:
            print(f"{target} exists: pass --overwrite to replace it or --resume to continue a run", file=sys.stderr)
            return 2
        if "--overwrite" in rest:  # a fresh run: nothing from an earlier one may be merged in
            for path in [*stale, *([target] if target.exists() else [])]:
                path.unlink()
    tf_out.parent.mkdir(parents=True, exist_ok=True)

    _state.update(cache={}, handle=None, part=f"{tf_out}.part_", orig_parse=da.parse_bytes, orig_analyse=da.analyse_repo)
    da.parse_bytes = drs.parse_bytes = _cached_parse  # both detectors call parse_bytes by its module-level name
    da.analyse_repo = _analyse_both  # detect_archive's pool calls analyse_repo by its module-level name
    try:
        status = da.main(rest)
    finally:
        da.parse_bytes, drs.parse_bytes, da.analyse_repo = _state["orig_parse"], _state["orig_parse"], _state["orig_analyse"]
        if _state["handle"] is not None:
            _state["handle"][1].close()
    if status == 0:
        print(f"{target}: {merge_parts(tf_out)} rule rows")
    return status


if __name__ == "__main__":
    sys.exit(main())
