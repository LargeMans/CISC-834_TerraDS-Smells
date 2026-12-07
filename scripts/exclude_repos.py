#!/usr/bin/env python3
"""List the repositories to leave out of the Terraform-specific analysis, with the reason for each (stdlib only).

    python3 -I scripts/exclude_repos.py --db data/TerraDS.sqlite \
        --instances smellsList/full_tfspecific.instances.csv --out repoList/excluded_repos

Two kinds of repository are set aside, because their insecure settings are there on purpose or only to show
how a tool works: deliberately vulnerable repositories (TerraGoat and its relatives) and tutorial material
(HashiCorp "learn-terraform-*" guides, hashicat, courses, workshops, bootcamps, exercises).

Step 1, metadata. The repository name, description and topics are matched against the word lists in
``terrasmells/repo_filter.py``. Every hit keeps the rule that caused it.

Step 2, content. Copies of such repositories are common and often renamed. A *template fingerprint* is a
finding that appears in at least ``--min-seeds`` repositories found in step 1: the same file name, rule,
resource address and resource signature. A repository that is not already excluded is added when at least
``--min-hits`` of its findings are template fingerprints and they make up at least ``--min-share`` of all its
findings. One or two shared findings are not enough: snippets from the provider documentation are copied into
many unrelated projects.

Writes ``<out>.csv`` (one row per excluded repository), ``<out>.summary.json`` (counts, thresholds) and, with
``--broad``, ``<out>.broad.csv`` listing what the loose words (demo, example, lab, learning, ...) would add.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sqlite3
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from terrasmells.repo_filter import classify, verdict  # noqa: E402

OUT_HEADER = ["REPO_ID", "FULL_NAME", "CLASS", "SOURCE", "REASON", "EVIDENCE"]
EXCLUDED_RULE_PREFIXES = ("publicip.",)   # rules ruled out of the analysis; they give no evidence either way


def load_repos(db: Path) -> dict[str, tuple[str, str, str]]:
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        return {
            str(rid): (full or "", desc or "", topics or "[]")
            for rid, full, desc, topics in con.execute("select Id, FullName, Description, Topics from Repositories")
        }
    finally:
        con.close()


def metadata_pass(repos, broad: bool = False) -> dict[str, tuple[str, list]]:
    """repo id -> (class, hits) for every repository whose metadata matches a rule."""
    found = {}
    for rid, (full, desc, topics) in repos.items():
        hits = classify(full, desc, topics, broad=broad)
        v = verdict(hits)
        if v:
            found[rid] = (v, hits)
    return found


def read_fingerprints(instances: Path, statuses=("insecure",)) -> dict[str, set[tuple]]:
    """repo id -> set of (file name, rule, resource, signature) for the instances in ``statuses``."""
    by_repo: dict[str, set[tuple]] = defaultdict(set)
    with open(instances, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row["STATUS"] not in statuses or row["RULE"].startswith(EXCLUDED_RULE_PREFIXES):
                continue
            by_repo[row["REPO_ID"]].add((os.path.basename(row["FILE_NAME"]), row["RULE"], row["RESOURCE"], row["SIG"]))
    return by_repo


def content_pass(seeds: dict[str, str], fps: dict[str, set[tuple]], min_seeds: int, min_hits: int, min_share: float):
    """Repositories (not in ``seeds``) that contain template fingerprints. Returns id -> (class, hits, total, evidence)."""
    holders: dict[tuple, list[str]] = defaultdict(list)
    for rid, items in fps.items():
        if rid in seeds:
            for fp in items:
                holders[fp].append(rid)
    template = {fp: reps for fp, reps in holders.items() if len(reps) >= min_seeds}
    found = {}
    for rid, items in fps.items():
        if rid in seeds or not items:
            continue
        hit = [fp for fp in items if fp in template]
        if len(hit) < min_hits or len(hit) / len(items) < min_share:
            continue
        votes = Counter()
        sources = Counter()
        for fp in sorted(hit):
            for s in template[fp]:
                votes[seeds[s]] += 1
                sources[s] += 1
        # ties are broken the same way on every run: a class tie goes to "vulnerable" (as in the metadata step), and
        # equally common source repositories are named in order of id (set order changes from one run to the next)
        cls = max(votes, key=lambda c: (votes[c], c == "vulnerable"))
        found[rid] = (cls, len(hit), len(items), sorted(sources, key=lambda s: (-sources[s], s))[:2])
    return found, len(template)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--db", type=Path, default=Path("data/TerraDS.sqlite"))
    ap.add_argument("--instances", type=Path, default=Path("smellsList/full_tfspecific.instances.csv"))
    ap.add_argument("--out", type=Path, default=Path("repoList/excluded_repos"))
    ap.add_argument("--min-seeds", type=int, default=3, help="repositories a finding must occur in to count as a template")
    ap.add_argument("--min-hits", type=int, default=3, help="template findings a repository needs to be added as a copy")
    ap.add_argument("--min-share", type=float, default=0.5, help="share of the repository's findings that are template findings")
    ap.add_argument("--statuses", default="insecure,absent", help="instance statuses used as content evidence")
    ap.add_argument("--broad", action="store_true", help="also write the repositories the loose words would add")
    args = ap.parse_args(argv)

    repos = load_repos(args.db)
    seeds_full = metadata_pass(repos)
    seeds = {rid: cls for rid, (cls, _) in seeds_full.items()}
    fps = read_fingerprints(args.instances, tuple(args.statuses.split(",")))
    copies, n_templates = content_pass(seeds, fps, args.min_seeds, args.min_hits, args.min_share)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    for rid, (cls, hits) in seeds_full.items():
        reason = ";".join(sorted({h.label for h in hits}))
        evidence = "; ".join(f"{h.field}:{h.matched}" for h in hits[:4])
        rows.append([rid, repos[rid][0], cls, "metadata", reason, evidence])
    for rid, (cls, n_hit, n_all, sources) in copies.items():
        rows.append([rid, repos[rid][0], cls, "content", "copy-of-excluded",
                     f"{n_hit}/{n_all} findings shared with {', '.join(repos[s][0] for s in sources)}"])
    rows.sort(key=lambda r: (r[2], r[3], r[1].lower()))
    csv_path = args.out.with_name(args.out.name + ".csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(OUT_HEADER)
        w.writerows(rows)

    summary = {
        "repositories": len(repos),
        "excluded": len(rows),
        "by_class_source": {f"{c}/{s}": n for (c, s), n in sorted(Counter((r[2], r[3]) for r in rows).items())},
        "by_reason": dict(Counter(label for r in rows if r[3] == "metadata" for label in r[4].split(";")).most_common()),
        "excluded_with_findings": sum(1 for r in rows if r[0] in fps),
        "by_class": dict(Counter(r[2] for r in rows)),
        "templates": n_templates,
        "thresholds": {"min_seeds": args.min_seeds, "min_hits": args.min_hits, "min_share": args.min_share,
                       "statuses": args.statuses},
    }
    if args.broad:
        loose = metadata_pass(repos, broad=True)
        extra = [(rid, v[0], sorted({h.label for h in v[1] if h.label.startswith("broad:")}))
                 for rid, v in loose.items() if rid not in seeds and any(h.label.startswith("broad:") for h in v[1])
                 and rid not in copies]
        with open(args.out.with_name(args.out.name + ".broad.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["REPO_ID", "FULL_NAME", "CLASS", "REASON"])
            for rid, cls, labels in sorted(extra, key=lambda x: repos[x[0]][0].lower()):
                w.writerow([rid, repos[rid][0], cls, ";".join(labels)])
        summary["broad_extra"] = len(extra)
        summary["broad_extra_with_findings"] = sum(1 for rid, _, _ in extra if rid in fps)
    args.out.with_name(args.out.name + ".summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
