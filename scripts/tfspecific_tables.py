#!/usr/bin/env python3
"""Markdown tables from the output of detect_resource_smells.py (stdlib only).

    python3 -I scripts/tfspecific_tables.py --out smellsList/full_tfspecific [--lines 70976379] > tables.md

Reads ``<out>.summary.json`` and ``<out>.repo_rules.csv``. Prints a per-family table, a per-rule table
and overall figures. ``--lines`` is the non-blank line count of the parsed files (``docs/FULL_RUN.md``)
and is used only for the per-KLOC figure.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from pathlib import Path


def pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.1f}%" if whole else "n/a"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, default=Path("smellsList/full_tfspecific"))
    ap.add_argument("--lines", type=int, default=70_976_379, help="non-blank lines in parsed files (for per-KLOC)")
    args = ap.parse_args(argv)
    summary = json.loads(args.out.with_name(args.out.name + ".summary.json").read_text(encoding="utf-8"))
    rules = {r["id"]: r for r in summary["rules"]}

    smell_repos = defaultdict(set)      # family -> repos with insecure or absent
    explicit_repos = defaultdict(set)   # family -> repos with insecure
    all_smell, all_explicit, repos_seen = set(), set(), set()
    with open(args.out.with_name(args.out.name + ".repo_rules.csv"), newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            fam = rules[row["RULE"]]["family"]
            repos_seen.add(row["REPO_ID"])
            if int(row["INSECURE"]):
                explicit_repos[fam].add(row["REPO_ID"])
                all_explicit.add(row["REPO_ID"])
            if int(row["INSECURE"]) + int(row["ABSENT"]):
                smell_repos[fam].add(row["REPO_ID"])
                all_smell.add(row["REPO_ID"])

    families = []
    for r in summary["rules"]:
        if r["family"] not in families:
            families.append(r["family"])

    st = summary["status"]
    print(f"Archive members {summary['consumed']:,}; .tf files {st.get('files', 0):,}; parsed {st.get('parsed', 0):,}; "
          f"syntax failures {st.get('failed_syntax', 0):,}.\n")
    total_ins = sum(r["insecure"] for r in rules.values())
    total_abs = sum(r["absent"] for r in rules.values())
    print(f"All rules: {total_ins:,} explicit insecure settings, {total_abs:,} absent-with-insecure-default "
          f"({(total_ins + total_abs) / args.lines * 1000:.2f} instances per KLOC, not comparable with the shared-smell densities).")
    print(f"Repositories with at least one explicit insecure setting: {len(all_explicit):,}; "
          f"with an explicit or default one: {len(all_smell):,}; with any rule applicable: {len(repos_seen):,}.\n")

    print("### By family\n")
    print("| Family | Rules | Resources judged | Explicit insecure | Insecure default (absent) | Repos with explicit | Repos with explicit or default |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for fam in families:
        rs = [r for r in summary["rules"] if r["family"] == fam]
        print(f"| {fam} | {len(rs)} | {sum(r['resources'] for r in rs):,} | {sum(r['insecure'] for r in rs):,} | "
              f"{sum(r['absent'] for r in rs):,} | {len(explicit_repos[fam]):,} | {len(smell_repos[fam]):,} |")

    print("\n### By rule\n")
    print("| Rule | Resources | Insecure | Absent | Covered | Dynamic | Secure | Unset | Explicit share | With default | Repos (smell/applicable) | Distinct configs | Largest identical group |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for fam in families:
        for r in (x for x in summary["rules"] if x["family"] == fam):
            n = r["resources"]
            print(f"| `{r['id']}` {r['title']} | {n:,} | {r['insecure']:,} | {r['absent']:,} | {r['covered']:,} | {r['dynamic']:,} | "
                  f"{r['secure']:,} | {r['unset']:,} | {pct(r['insecure'], n)} | {pct(r['insecure'] + r['absent'], n)} | "
                  f"{r['repos_with_smell']:,} / {r['repos_applicable']:,} | {r.get('distinct_configs', 0):,} | {r.get('largest_identical_group', 0):,} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
