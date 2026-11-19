#!/usr/bin/env python3
"""Run the Terraform-specific resource rules (terrasmells.resource_rules) over TerraDS.tar.gz.

Streams the archive the same way ``detect_archive.py`` does (no extraction; same size caps and path
checks), parses every ``.tf`` file, and for each repository evaluates the rules in
``terrasmells/resource_rules.py`` on all of its resource blocks. A repository is evaluated as a whole
because some rules look at sibling resources in the same directory.

Outputs (prefix ``--out``, default ``smellsList/full_tfspecific``):

``<out>.repo_rules.csv``   one row per (repository, rule) with the resources the rule applied to, split by status
``<out>.instances.csv``    one row per smell instance (status insecure/absent, plus statement-level IAM hits)
``<out>.inventory.csv``    resource type, resource blocks, repositories declaring it
``<out>.summary.json``     totals per rule and family, examples, coverage; rebuilt by ``--summarize-only``
``<out>.progress.json``    checkpoint for ``--resume``
"""

from __future__ import annotations

import argparse
import csv
import json
import multiprocessing
import os
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import detect_archive as da  # noqa: E402
from terrasmells import parse_bytes  # noqa: E402
from terrasmells import resource_rules as rr  # noqa: E402

RULE_HEADER = ["REPO_ID", "RULE", "RESOURCES", "INSECURE", "ABSENT", "COVERED", "DYNAMIC", "SECURE", "UNSET"]
INSTANCE_HEADER = ["REPO_ID", "FILE_NAME", "LINE", "RULE", "STATUS", "RESOURCE", "SIG"]
INVENTORY_HEADER = ["RESOURCE_TYPE", "BLOCKS", "REPOS"]
EXAMPLES_PER_CELL = 3


def analyse_repo(task):
    """One repository. Returns (repo_id, rule rows, instance rows, resource type counts, status)."""
    repo_id, data = task
    status = Counter()
    per_file = []
    ctx = rr.Context()
    try:
        for rel, payload in da.iter_tf_members(data, repo_id, status):
            full = f"repo-terrads/{repo_id}/{rel}"
            if isinstance(payload, int):
                status["skipped_too_large"] += 1
                continue
            parsed = parse_bytes(payload, full, max_bytes=da.MAX_FILE_BYTES)
            status["files"] += 1
            status["parsed" if parsed.ok else f"failed_{parsed.failure_class}"] += 1
            if not parsed.ok:
                continue
            resources = rr.build_resources(parsed, full)
            ctx.add(resources)
            iam = rr.iam_hits(parsed, payload.decode("utf-8", "replace"))
            if resources or iam:
                per_file.append((full, resources, iam))
    except Exception as exc:  # a repository that cannot be read is recorded, not fatal
        status["repo_error"] += 1
        print(f"error: repo {repo_id}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return repo_id, [], [], Counter(), status

    totals = defaultdict(Counter)
    instances = []
    types = Counter()
    for full, resources, iam in per_file:
        for res in resources:
            types[res.rtype] += 1
        for rule_id, res, state in rr.evaluate(resources, ctx):
            totals[rule_id][state] += 1
            if state in rr.SMELL_STATUSES:
                instances.append([repo_id, full, res.line, rule_id, state, f"{res.rtype}.{res.name}", res.signature()])
        for rule_id, line in iam:
            totals[rule_id][rr.INSECURE] += 1
            instances.append([repo_id, full, line, rule_id, rr.INSECURE, "", ""])
    rows = []
    for rule_id in sorted(totals):
        c = totals[rule_id]
        applicable = sum(c.values()) if rule_id in rr._BY_ID else 0
        rows.append([repo_id, rule_id, applicable, c[rr.INSECURE], c[rr.ABSENT], c[rr.COVERED], c[rr.DYNAMIC], c[rr.SECURE], c[rr.UNSET]])
    return repo_id, rows, instances, types, status


class Outputs:
    def __init__(self, out: Path, mode: str):
        self.paths = {"rules": out.with_name(out.name + ".repo_rules.csv"), "instances": out.with_name(out.name + ".instances.csv")}
        self.files = {k: open(p, mode, newline="", encoding="utf-8") for k, p in self.paths.items()}
        self.writers = {k: csv.writer(f, lineterminator="\n") for k, f in self.files.items()}

    def write_headers(self):
        self.writers["rules"].writerow(RULE_HEADER)
        self.writers["instances"].writerow(INSTANCE_HEADER)

    def write_wave(self, results):
        for _, rows, instances, _, _ in results:
            self.writers["rules"].writerows(rows)
            self.writers["instances"].writerows(instances)

    def sizes(self) -> dict:
        out = {}
        for key, handle in self.files.items():
            handle.flush()
            os.fsync(handle.fileno())
            out[str(self.paths[key])] = os.path.getsize(self.paths[key])
        return out

    def close(self):
        for handle in self.files.values():
            handle.close()


def write_inventory(path: Path, blocks: Counter, repos: Counter):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(INVENTORY_HEADER)
        for rtype, n in sorted(blocks.items(), key=lambda kv: (-kv[1], kv[0])):
            writer.writerow([rtype, n, repos[rtype]])


def summarize(out: Path, status: dict, consumed: int) -> dict:
    """Totals per rule from the two CSVs."""
    rules = {r.id: {"id": r.id, "family": r.family, "title": r.title, "glitch": r.glitch, "note": r.note,
                    "resources": 0, "insecure": 0, "absent": 0, "covered": 0, "dynamic": 0, "secure": 0, "unset": 0,
                    "repos_applicable": 0, "repos_with_smell": 0, "files_with_smell": 0, "distinct_configs": 0, "largest_identical_group": 0, "examples": {}}
             for r in rr.RULES}
    for rule_id, family, title in rr.IAM_RULES:
        rules[rule_id] = {"id": rule_id, "family": family, "title": title, "glitch": "", "note": "statement-level / text pattern; no denominator",
                          "resources": 0, "insecure": 0, "absent": 0, "covered": 0, "dynamic": 0, "secure": 0, "unset": 0,
                          "repos_applicable": 0, "repos_with_smell": 0, "files_with_smell": 0, "distinct_configs": 0, "largest_identical_group": 0, "examples": {}}
    with open(out.with_name(out.name + ".repo_rules.csv"), newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            entry = rules[row["RULE"]]
            entry["resources"] += int(row["RESOURCES"])
            for key, col in (("insecure", "INSECURE"), ("absent", "ABSENT"), ("covered", "COVERED"), ("dynamic", "DYNAMIC"),
                             ("secure", "SECURE"), ("unset", "UNSET")):
                entry[key] += int(row[col])
            if int(row["RESOURCES"]) > 0:
                entry["repos_applicable"] += 1
            if int(row["INSECURE"]) + int(row["ABSENT"]) > 0:
                entry["repos_with_smell"] += 1
    files = defaultdict(set)
    sigs = defaultdict(Counter)
    with open(out.with_name(out.name + ".instances.csv"), newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            files[row["RULE"]].add(row["FILE_NAME"])
            if row["SIG"]:
                sigs[row["RULE"]][row["SIG"]] += 1
            cell = rules[row["RULE"]]["examples"].setdefault(row["STATUS"], [])
            if len(cell) < EXAMPLES_PER_CELL and (not cell or cell[-1][0] != row["REPO_ID"]):
                cell.append([row["REPO_ID"], row["FILE_NAME"].split("/", 2)[-1], int(row["LINE"]), row["RESOURCE"]])
    for rule_id, names in files.items():
        rules[rule_id]["files_with_smell"] = len(names)
    for rule_id, counter in sigs.items():
        rules[rule_id]["distinct_configs"] = len(counter)
        rules[rule_id]["largest_identical_group"] = max(counter.values())
    return {"consumed": consumed, "status": status, "rules": [rules[k] for k in list(rr.RULE_IDS) + [r[0] for r in rr.IAM_RULES]]}


def save_json(path: Path, data: dict):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run the Terraform-specific resource rules over every .tf file in TerraDS.tar.gz")
    ap.add_argument("--archive", type=Path, default=Path("data/TerraDS.tar.gz"))
    ap.add_argument("--out", type=Path, default=Path("smellsList/full_tfspecific"), help="output prefix")
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--wave-repos", type=int, default=300)
    ap.add_argument("--wave-mb", type=int, default=48)
    ap.add_argument("--max-repos", type=int, help="stop after this many archive members (quick test; --resume continues)")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--summarize-only", action="store_true", help="rebuild <out>.summary.json from the existing CSVs")
    args = ap.parse_args(argv)

    progress_path = args.out.with_name(args.out.name + ".progress.json")
    summary_path = args.out.with_name(args.out.name + ".summary.json")
    inventory_path = args.out.with_name(args.out.name + ".inventory.csv")

    if args.summarize_only:
        if not progress_path.exists():
            print(f"error: {progress_path} not found", file=sys.stderr)
            return 2
        progress = json.loads(progress_path.read_text(encoding="utf-8"))
        save_json(summary_path, summarize(args.out, progress["status"], progress["consumed"]))
        print(f"wrote {summary_path}")
        return 0

    if not args.archive.is_file():
        print(f"error: archive not found: {args.archive}", file=sys.stderr)
        return 2
    if args.workers < 1 or args.wave_repos < 1 or args.wave_mb < 1:
        print("error: --workers, --wave-repos and --wave-mb must be at least 1", file=sys.stderr)
        return 2
    archive_bytes = args.archive.stat().st_size
    args.out.parent.mkdir(parents=True, exist_ok=True)
    out_paths = [args.out.with_name(args.out.name + s) for s in (".repo_rules.csv", ".instances.csv")]
    existing = [p for p in [*out_paths, progress_path, summary_path, inventory_path] if p.exists()]

    status, blocks, repos, consumed, before = Counter(), Counter(), Counter(), 0, 0.0
    if args.resume:
        if not progress_path.exists():
            print(f"error: nothing to resume: {progress_path} not found", file=sys.stderr)
            return 2
        progress = json.loads(progress_path.read_text(encoding="utf-8"))
        if progress.get("archive_bytes") != archive_bytes:
            print("error: the checkpoint was made with a different archive", file=sys.stderr)
            return 2
        for path, size in progress["sizes"].items():
            if not Path(path).exists():
                print(f"error: output missing: {path}", file=sys.stderr)
                return 2
            with open(path, "r+b") as fh:
                fh.truncate(size)
        status, consumed, before = Counter(progress["status"]), progress["consumed"], progress["seconds"]
        blocks, repos = Counter(progress["inventory_blocks"]), Counter(progress["inventory_repos"])
        outputs = Outputs(args.out, "a")
        print(f"resuming after {consumed:,} archive members")
    else:
        if existing and not args.overwrite:
            print("error: outputs already exist (" + ", ".join(str(p) for p in existing[:2]) + ", ...); use --resume or --overwrite", file=sys.stderr)
            return 2
        for path in existing:
            path.unlink()
        outputs = Outputs(args.out, "w")
        outputs.write_headers()

    started = time.time()

    def checkpoint(done: int, complete: bool = False):
        save_json(progress_path, {"archive": args.archive.name, "archive_bytes": archive_bytes, "consumed": done, "status": dict(status),
                                  "sizes": outputs.sizes(), "seconds": before + time.time() - started, "complete": complete,
                                  "inventory_blocks": dict(blocks), "inventory_repos": dict(repos)})

    checkpoint(consumed)
    pool = multiprocessing.Pool(args.workers) if args.workers > 1 else None
    try:
        members = da.read_members(args.archive, consumed, args.max_repos, status)
        for tasks, done in da.waves(members, args.wave_repos, args.wave_mb * 1024 * 1024):
            results = pool.map(analyse_repo, tasks, chunksize=4) if pool else [analyse_repo(t) for t in tasks]
            outputs.write_wave(results)
            for _, _, _, types, repo_status in results:
                status.update(repo_status)
                blocks.update(types)
                repos.update(dict.fromkeys(types, 1))
            consumed = done
            checkpoint(consumed)
            elapsed = before + time.time() - started
            print(f"  {consumed:,} members, {status['files']:,} files, {elapsed:,.0f}s", file=sys.stderr)
    finally:
        if pool is not None:
            pool.close()
            pool.join()
        outputs.close()

    if args.max_repos is not None:
        print(f"stopped after {consumed:,} archive members (--max-repos); continue with --resume")
        return 0
    progress = json.loads(progress_path.read_text(encoding="utf-8"))
    progress["complete"] = True
    save_json(progress_path, progress)
    write_inventory(inventory_path, blocks, repos)
    summary = summarize(args.out, dict(status), consumed)
    summary.update({"seconds": before + time.time() - started, "archive_md5": da.file_md5(args.archive), "workers": args.workers, "complete": True})
    save_json(summary_path, summary)
    print(f"done: {consumed:,} archive members; summary in {summary_path}")
    print("status: " + ", ".join(f"{k}={v}" for k, v in sorted(status.items())))
    return 1 if status["repo_error"] else 0


if __name__ == "__main__":
    sys.exit(main())
