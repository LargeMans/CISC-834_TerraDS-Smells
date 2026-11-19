#!/usr/bin/env python3
"""Build the hand-labelling sample for the Terraform-specific rules (the second oracle).

The five shared smells are checked by ``make_oracle.py``. This script does the same job for the rules in
``terrasmells/resource_rules.py``, so that each rule's precision can be measured instead of assumed.

What is sampled. Only **explicit** insecure settings count (``STATUS == insecure`` in the instances file
written by ``detect_resource_smells.py``); settings that are merely left out are not in the pool. Rules
ruled out of the analysis (``publicip.*``) and the repositories in the exclusion list
(``scripts/exclude_repos.py``: deliberately vulnerable and tutorial repositories) are left out.

The unit is a *repository-rule pair*: the pool of a rule is the repositories that have at least one explicit
instance of it. Copied code makes instances within a repository and across repositories far from
independent, so counting instances would let one repository, or one popular tutorial, stand for hundreds of
findings. For each rule ``--n`` repositories are drawn at random and one flagged instance is drawn at random
inside each. A rule whose pool is not larger than ``--n`` is judged in full. Precision is therefore "in what
share of the repositories the rule flags is a flagged instance really insecure".

    python3 -I scripts/make_tf_oracle.py --archive data/TerraDS.tar.gz \
        --instances smellsList/full_tfspecific.instances.csv --exclude repoList/excluded_repos.csv --out-dir oracle_tf

Reading the archive is one streaming pass (about five minutes). Writes into --out-dir: items.csv (the
sample), strata.csv (pool and sample size per rule, needed for scoring), label.html (the page a rater
opens), oracle-info.json. Then ``scripts/score_tf_oracle.py`` (see docs/ORACLE.md).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import sys
import tarfile
import time
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import detect_archive as da  # noqa: E402
from terrasmells import parse_bytes  # noqa: E402
from terrasmells import resource_rules as rr  # noqa: E402
from terrasmells import tf_codebook as book  # noqa: E402

TEMPLATE = HERE / "oracle_label_template.html"
ITEM_COLUMNS = ["order", "item_id", "rule", "family", "repo_id", "path", "line", "resource", "repo_instances"]
STRATA_COLUMNS = ["rule", "family", "title", "N", "instances", "n"]
HEADING = "Terraform rule labelling"
LINE_CAP = 300     # characters kept per displayed line
CONTEXT = 3        # lines shown above and below a resource block
BLOCK_CAP = 300    # longest resource block shown in full (a flagged attribute further down is always included)
WINDOW = 12        # lines each side of a statement-level (IAM) finding

RULE_ORDER = list(rr.RULE_IDS) + [r[0] for r in rr.IAM_RULES]
FAMILY = {r.id: r.family for r in rr.RULES} | {r[0]: r[1] for r in rr.IAM_RULES}


def item_id(repo_id: str, path: str, rule: str, line: int, resource: str) -> str:
    return hashlib.sha1("|".join((repo_id, path, rule, str(line), resource)).encode("utf-8")).hexdigest()[:10]


# --- pool -----------------------------------------------------------------------


def read_excluded(path: Path | None) -> set[str]:
    if path is None:
        return set()
    with open(path, newline="", encoding="utf-8") as fh:
        return {row["REPO_ID"] for row in csv.DictReader(fh)}


def build_pool(instances: Path, excluded: set[str], skip=book.SKIPPED_PREFIXES):
    """{rule: {repo id: [(path in repo, line, resource), ...]}} for explicit instances, and a Counter of what was left out."""
    pool: dict[str, dict[str, list]] = defaultdict(lambda: defaultdict(list))
    stats = Counter()
    with open(instances, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            stats["rows"] += 1
            if row["STATUS"] != rr.INSECURE:
                stats["not_explicit"] += 1
                continue
            if row["RULE"].startswith(skip):
                stats["skipped_rule"] += 1
                continue
            if row["REPO_ID"] in excluded:
                stats["excluded_repo"] += 1
                continue
            parts = row["FILE_NAME"].split("/", 2)
            if len(parts) < 3:
                stats["bad_path"] += 1
                continue
            pool[row["RULE"]][row["REPO_ID"]].append((parts[2], int(row["LINE"]), row["RESOURCE"]))
            stats["kept"] += 1
    unknown = sorted(set(pool) - set(book.BOOK))
    if unknown:
        raise SystemExit(f"error: rules with explicit instances but no codebook entry: {unknown}")
    return pool, stats


# --- sampling -------------------------------------------------------------------


def draw_candidates(pool, seed: int, n: int, spare: int):
    """Per rule, the first ``n + spare`` repositories of a seeded random order, each with one random instance.

    The order is a random permutation, so the first ``n`` that can be read are a simple random sample of the
    rule's repositories; the spares stand in for a file the archive cannot supply.
    """
    out = {}
    for rule in sorted(pool, key=RULE_ORDER.index):
        repos = sorted(pool[rule], key=lambda r: (len(r), r))
        random.Random(f"{seed}|{rule}").shuffle(repos)
        cands = []
        for repo in repos[: n + spare]:
            sites = sorted(pool[rule][repo])
            path, line, resource = random.Random(f"{seed}|{rule}|{repo}").choice(sites)
            cands.append({"rule": rule, "family": FAMILY[rule], "repo_id": repo, "path": path, "line": line,
                          "resource": resource, "repo_instances": len(sites)})
        out[rule] = cands
    return out


def select_items(candidates, readable, pool, n: int, seed: int):
    """First ``n`` readable candidates per rule, the strata table, and the shuffled item list."""
    items, strata, short = [], [], []
    for rule, cands in candidates.items():
        chosen = [c for c in cands if (c["repo_id"], c["path"]) in readable][:n]
        if len(chosen) < min(n, len(pool[rule])):
            short.append(rule)
        items.extend(chosen)
        title = book.BOOK[rule][0]
        strata.append({"rule": rule, "family": FAMILY[rule], "title": title, "N": len(pool[rule]),
                       "instances": sum(len(v) for v in pool[rule].values()), "n": len(chosen)})
    for s in items:
        s["item_id"] = item_id(s["repo_id"], s["path"], s["rule"], s["line"], s["resource"])
    ids = Counter(s["item_id"] for s in items)
    clash = [i for i, c in ids.items() if c > 1]
    if clash:
        raise SystemExit(f"error: item id collision: {clash}")
    random.Random(f"{seed}|order").shuffle(items)
    for k, s in enumerate(items, 1):
        s["order"] = k
    return items, strata, short


# --- sources --------------------------------------------------------------------


def fetch_sources(archive: Path, wanted: dict[str, set[str]]):
    """{(repo id, path): bytes} for the wanted files, read in one streaming pass over the archive."""
    found: dict[tuple[str, str], bytes] = {}
    todo = set(wanted)
    with tarfile.open(archive, "r|gz") as outer:
        for member in outer:
            if not todo:
                break
            if not member.isreg():
                continue
            match = da._ID_NAME.match(member.name)
            if not match or match.group(1) not in todo or member.size > da.MAX_INNER_ARCHIVE_BYTES:
                continue
            repo_id = match.group(1)
            todo.discard(repo_id)
            data = outer.extractfile(member).read()
            for rel, payload in da.iter_tf_members(data, repo_id, Counter()):
                if rel in wanted[repo_id] and isinstance(payload, bytes):
                    found[(repo_id, rel)] = payload
    return found


def split_lines(data: bytes):
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("utf-8-sig", errors="replace")
    return [ln[:-1] if ln.endswith("\r") else ln for ln in text.split("\n")]


def clip(line: str) -> str:
    return line if len(line) <= LINE_CAP else line[:LINE_CAP] + " ..."


def block_view(item, data: bytes):
    """What the page shows: {start, end, marks, lines, text}.

    ``end`` is where the flagged resource ends (== line for a statement-level finding) and ``marks`` are the
    lines of the attributes that make the rule fire, so the rater need not hunt through a long block.
    """
    lines = split_lines(data)
    line = item["line"]
    resource, marks = None, []
    if item["resource"]:
        parsed = parse_bytes(data, item["path"], max_bytes=da.MAX_FILE_BYTES)
        if parsed.ok:
            for res in rr.build_resources(parsed, item["path"]):
                if res.line == line and f"{res.rtype}.{res.name}" == item["resource"]:
                    resource = res
                    marks = rr.focus_lines(rr._BY_ID[item["rule"]], res)
                    break
    if resource is not None:
        start = max(1, line - CONTEXT)
        end = min(resource.end_line, max([line + BLOCK_CAP] + marks))
        last = min(len(lines), end + CONTEXT)
        text = item["resource"]
    else:
        start, end, last = max(1, line - WINDOW), line, min(len(lines), line + WINDOW)
        text = item["resource"] or (lines[line - 1].strip() if 0 < line <= len(lines) else "")
    return {"start": start, "end": end, "marks": marks,
            "lines": [clip(lines[i - 1]) for i in range(start, last + 1)], "text": clip(text)}


# --- output ---------------------------------------------------------------------


def embed_json(payload) -> str:
    text = json.dumps(payload, ensure_ascii=True)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def page_payload(items, views):
    out = []
    for s in items:
        v = views[s["item_id"]]
        out.append({"id": s["item_id"], "smell": s["rule"], "repo": s["repo_id"], "path": s["path"], "line": s["line"],
                    "end": v["end"], "marks": v["marks"], "text": v["text"], "start": v["start"], "lines": v["lines"]})
    set_id = hashlib.sha1("|".join(sorted(s["item_id"] for s in items)).encode()).hexdigest()[:8]
    rules = sorted({s["rule"] for s in items}, key=RULE_ORDER.index)
    return {"set_id": set_id, "heading": HEADING, "general": book.GENERAL, "codebook": book.codebook(rules), "items": out}


def write_outputs(out_dir: Path, items, strata, views, info: dict):
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "items.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=ITEM_COLUMNS, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(items)
    with open(out_dir / "strata.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=STRATA_COLUMNS, lineterminator="\n")
        w.writeheader()
        w.writerows(strata)
    payload = page_payload(items, views)
    template = TEMPLATE.read_text(encoding="utf-8")
    if "__ORACLE_DATA__" not in template:
        raise SystemExit(f"error: placeholder missing in {TEMPLATE}")
    (out_dir / "label.html").write_text(template.replace("__ORACLE_DATA__", embed_json(payload)), encoding="utf-8")
    info = {"set_id": payload["set_id"], **info}
    (out_dir / "oracle-info.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build the hand-labelling sample for the Terraform-specific rules")
    ap.add_argument("--archive", type=Path, default=Path("data/TerraDS.tar.gz"))
    ap.add_argument("--instances", type=Path, default=Path("smellsList/full_tfspecific.instances.csv"))
    ap.add_argument("--exclude", type=Path, help="exclusion list from exclude_repos.py (REPO_ID column)")
    ap.add_argument("--out-dir", type=Path, default=Path("oracle_tf"))
    ap.add_argument("--seed", type=int, default=834)
    ap.add_argument("--n", type=int, default=6, help="repositories sampled per rule")
    ap.add_argument("--spare", type=int, default=3, help="extra candidates per rule in case a file cannot be read")
    args = ap.parse_args(argv)
    for path, what in ((args.instances, "instances file"), (args.archive, "archive"), (TEMPLATE, "template")):
        if not path.is_file():
            print(f"error: {what} not found: {path}", file=sys.stderr)
            return 2
    if args.n < 1 or args.spare < 0:
        print("error: --n must be at least 1 and --spare at least 0", file=sys.stderr)
        return 2

    started = time.time()
    excluded = read_excluded(args.exclude)
    pool, stats = build_pool(args.instances, excluded)
    if not pool:
        print("error: no explicit instances left after the exclusions", file=sys.stderr)
        return 1
    candidates = draw_candidates(pool, args.seed, args.n, args.spare)
    wanted: dict[str, set[str]] = defaultdict(set)
    for cands in candidates.values():
        for c in cands:
            wanted[c["repo_id"]].add(c["path"])
    print(f"reading {len(wanted)} repositories from {args.archive} ...", file=sys.stderr)
    sources = fetch_sources(args.archive, wanted)
    readable = set(sources)
    all_candidates = {(c["repo_id"], c["path"]) for cs in candidates.values() for c in cs}
    items, strata, short = select_items(candidates, readable, pool, args.n, args.seed)
    views = {s["item_id"]: block_view(s, sources[(s["repo_id"], s["path"])]) for s in items}

    info = {
        "seed": args.seed, "n_per_rule": args.n, "spare": args.spare, "items": len(items), "rules": len(strata),
        "pool_repo_rule_pairs": sum(r["N"] for r in strata), "pool_instances": sum(r["instances"] for r in strata),
        "instances_file": args.instances.name, "excluded_repos": len(excluded),
        "exclusion_file": args.exclude.name if args.exclude else None,
        "skipped_rule_prefixes": list(book.SKIPPED_PREFIXES), "absent_only_rules": sorted(book.ABSENT_ONLY),
        "pool_stats": dict(stats), "candidates": sum(len(c) for c in candidates.values()),
        "unreadable_candidates": len(all_candidates - readable),
        "rules_short_of_n": short,
    }
    write_outputs(args.out_dir, items, strata, views, info)

    print(f"{'rule':42} {'repos':>6} {'instances':>9} {'n':>3}")
    for r in strata:
        print(f"{r['rule']:42} {r['N']:6d} {r['instances']:9d} {r['n']:3d}")
    print(f"sample: {len(items)} items for {len(strata)} rules from {info['pool_repo_rule_pairs']:,} repository-rule pairs "
          f"-> {args.out_dir}/  ({time.time() - started:.0f}s)")
    if short:
        print(f"note: fewer than {args.n} readable files for: {', '.join(short)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
