#!/usr/bin/env python3
"""Occurrences, density and proportion per smell. Terraform counterpart of GetSmellStatistics.py.

Reads the per-file CSV written by detect_smells.py and prints, for each smell:

    occurrences  total count over the files
    density      occurrences per 1,000 lines, using non-blank lines (what the SLIC-Ansible code
                 divides by) and using all lines (what the paper says); both are shown
    proportion   percentage of files with at least one instance

Files that failed to parse are left out by default (their attribute-based smells cannot be seen,
so including them would understate density); pass --include-failed to keep them.
HARD_CODE_UNAME and HARD_CODE_PASS are sub-labels of HARD_CODE_SECR: occurrences only.
--exclude leaves out the repositories listed in an exclusion file (repoList/excluded_repos.csv).

    python scripts/smell_statistics.py smellsList/full_adapted.csv --exclude repoList/excluded_repos.csv

scripts/shared_smell_report.py prints the full set of figures for the whole-dataset run.
"""
from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

SMELL_COLUMNS = ["HARD_CODE_SECR", "HTTP_USAG", "BIND_USAG", "SUSP_COMM", "INTE_CHCK"]
SUB_COLUMNS = ["HARD_CODE_UNAME", "HARD_CODE_PASS"]


def compute(rows):
    """Return a dict of statistics for an iterable of per-file CSV rows (dicts)."""
    files = nonblank = raw = 0
    occurrences = {c: 0 for c in SMELL_COLUMNS + SUB_COLUMNS + ["TOTAL"]}
    with_smell = {c: 0 for c in SMELL_COLUMNS + ["TOTAL"]}
    for row in rows:
        files += 1
        nonblank += int(row["NONBLANK_LINES"])
        raw += int(row["RAW_LINES"])
        for column in occurrences:
            occurrences[column] += int(row[column])
        for column in with_smell:
            if int(row[column]) > 0:
                with_smell[column] += 1
    return {"files": files, "nonblank": nonblank, "raw": raw, "occurrences": occurrences, "with_smell": with_smell}


def per_kloc(count: int, lines: int) -> float:
    return count / (lines / 1000) if lines else float("nan")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Occurrences, density and proportion per smell")
    ap.add_argument("csv", type=Path, help="per-file CSV from detect_smells.py")
    ap.add_argument("--include-failed", action="store_true", help="keep files that failed to parse")
    ap.add_argument("--exclude", type=Path, help="exclusion list (REPO_ID column): leave those repositories out")
    args = ap.parse_args(argv)

    with open(args.csv, newline="", encoding="utf-8") as fh:
        all_rows = list(csv.DictReader(fh))
    if args.exclude:
        with open(args.exclude, newline="", encoding="utf-8") as fh:
            excluded = {r["REPO_ID"] for r in csv.DictReader(fh)}
        all_rows = [r for r in all_rows if r["REPO_ID"] not in excluded]
    kept = [r for r in all_rows if args.include_failed or r["PARSE_OK"] == "True"]
    if not kept:
        print("no files to report on", file=sys.stderr)
        return 1
    stats = compute(kept)

    print(f"file: {args.csv.name}")
    print(f"files reported: {stats['files']:,} of {len(all_rows):,}"
          f" ({len(all_rows) - len(kept):,} failed to parse and left out)" if not args.include_failed
          else f"files reported: {stats['files']:,} (failed files included)")
    print(f"lines: {stats['nonblank']:,} non-blank, {stats['raw']:,} total\n")
    print(f"{'smell':<16}{'occurrences':>12}{'per KLOC (non-blank)':>22}{'per KLOC (all)':>16}{'files with':>12}")
    for column in SMELL_COLUMNS + ["TOTAL"]:
        n = stats["occurrences"][column]
        share = 100 * stats["with_smell"][column] / stats["files"]
        print(f"{column:<16}{n:>12,}{per_kloc(n, stats['nonblank']):>22.2f}{per_kloc(n, stats['raw']):>16.2f}{share:>11.2f}%")
    for column in SUB_COLUMNS:
        print(f"{column:<16}{stats['occurrences'][column]:>12,}{'(sub-label of HARD_CODE_SECR)':>50}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
