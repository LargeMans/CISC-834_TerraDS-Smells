#!/usr/bin/env python3
"""Markdown tables from the output of detect_resource_smells.py (stdlib only).

    python3 -I scripts/tfspecific_tables.py --out smellsList/full_tfspecific \
        --exclude repoList/excluded_repos.csv > docs/tfspecific_tables.md

Reads ``<out>.summary.json``, ``<out>.repo_rules.csv`` and ``<out>.instances.csv``. Counts **explicit**
settings only: a resource counts when it sets the insecure value itself. Resources that leave the setting
out and fall back on an insecure provider default ("absent") are not counted unless ``--with-defaults`` is
given. Rules whose id starts with a ``--skip-prefix`` (default ``publicip.``) are left out, and so are the
repositories listed in ``--exclude`` (deliberately vulnerable and tutorial repositories, see
``scripts/exclude_repos.py``). Nothing is read from the archive.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path


def pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.1f}%" if whole else "n/a"


def read_excluded(path: Path | None) -> dict[str, str]:
    """repo id -> class ('vulnerable' or 'tutorial') for the repositories in an exclusion list."""
    if path is None:
        return {}
    with open(path, newline="", encoding="utf-8") as fh:
        return {row["REPO_ID"]: row["CLASS"] for row in csv.DictReader(fh)}


def collect(out: Path, rules: dict, skip: tuple, excluded: dict):
    """Per-rule totals over the repositories that are kept, plus the same totals before exclusion."""
    keep = {rid: defaultdict(int) for rid in rules}
    before_ins = Counter()
    repos_judged, repos_explicit = set(), set()
    fam_repos = defaultdict(set)
    rule_repos = {rid: {"applicable": set(), "explicit": set()} for rid in rules}
    with open(out.with_name(out.name + ".repo_rules.csv"), newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            rid = row["RULE"]
            if rid.startswith(skip) or rid not in rules:
                continue
            ins = int(row["INSECURE"])
            before_ins["all"] += ins
            if row["REPO_ID"] in excluded:
                before_ins["excluded"] += ins
                continue
            tot = keep[rid]
            for key, col in (("resources", "RESOURCES"), ("insecure", "INSECURE"), ("absent", "ABSENT"),
                             ("covered", "COVERED"), ("dynamic", "DYNAMIC"), ("secure", "SECURE"), ("unset", "UNSET")):
                tot[key] += int(row[col])
            if int(row["RESOURCES"]) > 0:
                rule_repos[rid]["applicable"].add(row["REPO_ID"])
                repos_judged.add(row["REPO_ID"])
            if ins:
                rule_repos[rid]["explicit"].add(row["REPO_ID"])
                repos_explicit.add(row["REPO_ID"])
                fam_repos[rules[rid]["family"]].add(row["REPO_ID"])
    sigs = defaultdict(Counter)
    with open(out.with_name(out.name + ".instances.csv"), newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row["STATUS"] != "insecure" or row["REPO_ID"] in excluded or row["RULE"].startswith(skip):
                continue
            if row["SIG"]:
                sigs[row["RULE"]][row["SIG"]] += 1
    for rid in rules:
        counter = sigs.get(rid, Counter())
        keep[rid]["distinct"] = len(counter)
        keep[rid]["largest"] = max(counter.values()) if counter else 0
    return keep, rule_repos, fam_repos, repos_judged, repos_explicit, before_ins


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, default=Path("smellsList/full_tfspecific"))
    ap.add_argument("--exclude", type=Path, help="CSV with REPO_ID and CLASS columns (scripts/exclude_repos.py)")
    ap.add_argument("--skip-prefix", action="append", default=None,
                    help="leave out rules whose id starts with this (default: publicip.); repeat to give several")
    ap.add_argument("--with-defaults", action="store_true",
                    help="add the columns for resources that fall back on an insecure default (not counted otherwise)")
    args = ap.parse_args(argv)
    skip = tuple(args.skip_prefix) if args.skip_prefix is not None else ("publicip.",)

    summary = json.loads(args.out.with_name(args.out.name + ".summary.json").read_text(encoding="utf-8"))
    rules = {r["id"]: r for r in summary["rules"] if not r["id"].startswith(skip)}
    excluded = read_excluded(args.exclude)
    keep, rule_repos, fam_repos, repos_judged, repos_explicit, before = collect(args.out, rules, skip, excluded)

    families = []
    for r in rules.values():
        if r["family"] not in families:
            families.append(r["family"])

    st = summary["status"]
    total = sum(t["insecure"] for t in keep.values())
    print(f"Archive members {summary['consumed']:,}; .tf files {st.get('files', 0):,}; parsed {st.get('parsed', 0):,}; "
          f"syntax failures {st.get('failed_syntax', 0):,}.\n")
    kinds = Counter(excluded.values())
    print(f"Scope: explicit insecure settings only; {len(rules)} rules ({len(summary['rules']) - len(rules)} skipped: "
          f"{', '.join(p + '*' for p in skip)}); "
          + (f"{len(excluded):,} repositories excluded ({kinds['vulnerable']:,} deliberately vulnerable, "
             f"{kinds['tutorial']:,} tutorial) from `{args.exclude}`.\n" if excluded else "no repositories excluded.\n"))
    print(f"Explicit insecure settings kept: {total:,} in {len(repos_explicit):,} repositories "
          f"(of {len(repos_judged):,} repositories with at least one resource a rule judges). "
          f"Before exclusion: {before['all']:,}; the excluded repositories hold {before['excluded']:,} "
          f"({pct(before['excluded'], before['all'])}).\n")

    print("### By family\n")
    print("| Family | Rules | Resources judged | Explicit insecure | Repos with explicit |")
    print("|---|---:|---:|---:|---:|")
    for fam in families:
        rs = [r for r in rules.values() if r["family"] == fam]
        print(f"| {fam} | {len(rs)} | {sum(keep[r['id']]['resources'] for r in rs):,} | "
              f"{sum(keep[r['id']]['insecure'] for r in rs):,} | {len(fam_repos[fam]):,} |")

    print("\n### By rule\n")
    head = "| Rule | Resources judged | Explicit insecure | Explicit share | Repos (explicit / applicable) | Distinct configs | Largest identical group |"
    sep = "|---|---:|---:|---:|---:|---:|---:|"
    if args.with_defaults:
        head += " Absent (insecure default) | With default |"
        sep += "---:|---:|"
    print(head)
    print(sep)
    for fam in families:
        for r in (x for x in rules.values() if x["family"] == fam):
            t, rr = keep[r["id"]], rule_repos[r["id"]]
            line = (f"| `{r['id']}` {r['title']} | {t['resources']:,} | {t['insecure']:,} | {pct(t['insecure'], t['resources'])} | "
                    f"{len(rr['explicit']):,} / {len(rr['applicable']):,} | {t['distinct']:,} | {t['largest']:,} |")
            if args.with_defaults:
                line += f" {t['absent']:,} | {pct(t['insecure'] + t['absent'], t['resources'])} |"
            print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
