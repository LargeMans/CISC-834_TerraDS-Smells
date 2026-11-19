#!/usr/bin/env python3
"""The figures in docs/FULL_RUN.md, from the whole-dataset CSVs (stdlib only).

    python3 -I scripts/shared_smell_report.py --prefix smellsList/full --exclude repoList/excluded_repos.csv

Reads ``<prefix>_{adapted,paper}.csv`` and ``<prefix>_adapted.noscript.csv`` (one row per file) and
``<prefix>_adapted.instances.csv`` (one row per instance), all written by ``detect_archive.py``. Statistics
use parsed files only. With ``--exclude`` the repositories in that list (deliberately vulnerable and
tutorial repositories, ``scripts/exclude_repos.py``) are left out of every figure; without it the output is the
all-repository run. Prints markdown.
"""

from __future__ import annotations

import argparse
import csv
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import smell_statistics as ss  # noqa: E402

LABELS = {"HARD_CODE_SECR": "Hard-coded secret", "HTTP_USAG": "Use of HTTP without TLS", "BIND_USAG": "Unrestricted address",
          "SUSP_COMM": "Suspicious comment", "INTE_CHCK": "No integrity check"}
INSTANCE_SMELL = {"secret": "HARD_CODE_SECR", "http": "HTTP_USAG", "ip": "BIND_USAG", "comment": "SUSP_COMM", "integrity": "INTE_CHCK"}


def read_excluded(path: Path | None) -> set[str]:
    if path is None:
        return set()
    with open(path, newline="", encoding="utf-8") as fh:
        return {row["REPO_ID"] for row in csv.DictReader(fh)}


def read_files(path: Path, excluded: set[str]):
    """Parsed-file rows of one per-file CSV outside the excluded repositories, plus the parsed files left out."""
    rows, left_out = [], 0
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row["PARSE_OK"] != "True":
                continue
            if row["REPO_ID"] in excluded:
                left_out += 1
            else:
                rows.append(row)
    return rows, left_out


def pct(part, whole) -> str:
    return f"{100 * part / whole:.1f}%" if whole else "n/a"


def top_share(counts: dict, repos: int, fraction: float = 0.01) -> float:
    """Share of all occurrences held by the top ``fraction`` of the repositories (ranked by this count)."""
    total = sum(counts.values())
    if not total:
        return 0.0
    k = max(1, math.ceil(repos * fraction))
    return sum(sorted(counts.values(), reverse=True)[:k]) / total


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--prefix", type=Path, default=Path("smellsList/full"))
    ap.add_argument("--exclude", type=Path, help="exclusion list from exclude_repos.py (REPO_ID column)")
    args = ap.parse_args(argv)
    excluded = read_excluded(args.exclude)

    def name(profile, view=""):
        return args.prefix.with_name(f"{args.prefix.name}_{profile}{view}.csv")

    adapted, out_a = read_files(name("adapted"), excluded)
    noscript, _ = read_files(name("adapted", ".noscript"), excluded)
    paper, _ = read_files(name("paper"), excluded)
    stats = {"adapted": ss.compute(adapted), "noscript": ss.compute(noscript), "paper": ss.compute(paper)}
    repos = {r["REPO_ID"] for r in adapted}
    nonblank, raw = stats["adapted"]["nonblank"], stats["adapted"]["raw"]

    print(f"Repositories with at least one parsed file: {len(repos):,}"
          + (f" (after leaving out {len(excluded):,} excluded repositories; {out_a:,} of their parsed files)" if excluded else ""))
    print(f"Files in the statistics (parsed): {stats['adapted']['files']:,}; lines: {nonblank:,} non-blank, {raw:,} total\n")

    print("### Occurrences (parsed files)\n")
    print("| Smell | adapted | per KLOC | files | adapted, no script | paper | per KLOC | files |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    a, n, p = stats["adapted"], stats["noscript"], stats["paper"]
    for col in ss.SMELL_COLUMNS + ["TOTAL"]:
        bold = "**" if col == "TOTAL" else ""
        label = LABELS.get(col, "Total")
        print(f"| {bold}{label}{bold} | {bold}{a['occurrences'][col]:,}{bold} | {bold}{ss.per_kloc(a['occurrences'][col], nonblank):.2f}{bold} | "
              f"{bold}{100 * a['with_smell'][col] / a['files']:.2f}%{bold} | {n['occurrences'][col]:,} | {p['occurrences'][col]:,} | "
              f"{ss.per_kloc(p['occurrences'][col], p['nonblank']):.2f} | {100 * p['with_smell'][col] / p['files']:.2f}% |")
    print(f"\nSub-labels of the secret rule (not added to the total): user names {a['occurrences']['HARD_CODE_UNAME']:,} and "
          f"passwords {a['occurrences']['HARD_CODE_PASS']:,} under `adapted`; {p['occurrences']['HARD_CODE_UNAME']:,} and "
          f"{p['occurrences']['HARD_CODE_PASS']:,} under `paper`.\n")

    per_repo = defaultdict(Counter)
    for row in adapted:
        for col in ss.SMELL_COLUMNS + ["TOTAL"]:
            per_repo[row["REPO_ID"]][col] += int(row[col])
    n_repos = len(repos)
    with_any = sum(1 for c in per_repo.values() if c["TOTAL"])
    share = {col: sum(1 for c in per_repo.values() if c[col]) for col in ss.SMELL_COLUMNS}
    print("### By repository (`adapted`)\n")
    print(f"{pct(with_any, n_repos)} of repositories with parsed files have at least one smell ("
          + ", ".join(f"{label} {pct(share[col], n_repos)}" for col, label in
                      (("HARD_CODE_SECR", "secrets"), ("BIND_USAG", "unrestricted address"), ("SUSP_COMM", "comments"),
                       ("HTTP_USAG", "HTTP"), ("INTE_CHCK", "integrity"))) + ").")
    total_counts = {r: c["TOTAL"] for r, c in per_repo.items()}
    print(f"The top 1% of repositories hold {100 * top_share(total_counts, n_repos):.1f}% of all occurrences "
          f"(integrity {100 * top_share({r: c['INTE_CHCK'] for r, c in per_repo.items()}, n_repos):.1f}%, "
          f"HTTP {100 * top_share({r: c['HTTP_USAG'] for r, c in per_repo.items()}, n_repos):.1f}%); "
          f"the single largest repository holds {100 * max(total_counts.values()) / sum(total_counts.values()):.1f}% of the total.\n")

    ctx, keys, where, sites = Counter(), Counter(), Counter(), Counter()
    site_repos = defaultdict(set)
    values, per_smell, secrets, instances = Counter(), Counter(), 0, 0
    with open(name("adapted", ".instances"), newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row["REPO_ID"] in excluded:
                continue
            instances += 1
            per_smell[row["SMELL"]] += 1
            where[(row["SMELL"], row["WHERE"])] += 1
            if row["SMELL"] == "ip":
                ctx[row["CONTEXT"]] += 1
            if row["SMELL"] == "secret":
                secrets += 1
                keys[row["KEY"].lower()] += 1
                values[row["VALUE_CLASS"]] += 1
            site = (row["SMELL"], row["FILE_NAME"].split("/", 2)[-1], row["LINE"], row["KEY"], row["TEXT"])
            sites[site] += 1
            site_repos[site].add(row["REPO_ID"])
    print("### Read with the numbers\n")
    print("Unrestricted address by context: " + ", ".join(f"{k or '(none)'} {v:,}" for k, v in ctx.most_common(8)) + ".")
    print("Most common secret keys: " + ", ".join(f"`{k}` {pct(v, secrets)}" for k, v in keys.most_common(3))
          + f" of {secrets:,} secret instances.")
    script = {s: where[(s, "script")] for s in INSTANCE_SMELL if where[(s, "script")]}
    print(f"Script text adds {sum(script.values()):,} occurrences ({pct(sum(script.values()), a['occurrences']['TOTAL'])} of the adapted total): "
          + ", ".join(f"{LABELS[INSTANCE_SMELL[s]]} {v:,}" for s, v in sorted(script.items(), key=lambda kv: -kv[1])) + ".")
    print(f"Placeholders are {values['placeholder']:,} of {secrets:,} secret instances ({pct(values['placeholder'], secrets)}).")
    in_5 = sum(c for site, c in sites.items() if len(site_repos[site]) >= 5)
    print(f"Copies: {instances:,} instances (all files, `adapted`) fall on {len(sites):,} distinct sites ({pct(len(sites), instances)}); "
          f"{pct(in_5, instances)} of instances are at a site that occurs in five or more repositories.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
