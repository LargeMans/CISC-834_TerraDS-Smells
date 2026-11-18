#!/usr/bin/env python3
"""Count security smells per .tf file. Terraform counterpart of SLIC-Ansible's AnsibleSmellDetector.py.

Reads a list of .tf paths (one per line, relative to --root; tfPaths/pilot.txt from the sampler),
parses each file, applies the five shared smell rules, and writes:

    <out>.csv            one row per file: line counts, parse status, one column per smell
    <out>.instances.csv  one row per smell instance (file, line, smell, matched text) for hand-checking

Columns follow the original smellsList CSV: HARD_CODE_SECR, HTTP_USAG, BIND_USAG, SUSP_COMM,
INTE_CHCK, HARD_CODE_UNAME, HARD_CODE_PASS, TOTAL. EMPT_PASS is not produced (out of scope).
UNAME and PASS are sub-labels of HARD_CODE_SECR and are not added to TOTAL.

    pip install -r requirements.txt
    python scripts/detect_smells.py --paths tfPaths/pilot.txt --root . --profile adapted
"""
from __future__ import annotations

import argparse
import csv
import re
import sys
import time
from collections import Counter
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from terrasmells import parse_file  # noqa: E402
from terrasmells.detector import count, detect, get_profile  # noqa: E402

FILE_COLUMNS = [
    "REPO_ID", "FILE_NAME", "PARSE_OK", "FAILURE_CLASS", "RAW_LINES", "NONBLANK_LINES",
    "HARD_CODE_SECR", "HTTP_USAG", "BIND_USAG", "SUSP_COMM", "INTE_CHCK",
    "HARD_CODE_UNAME", "HARD_CODE_PASS", "TOTAL",
]
INSTANCE_COLUMNS = ["REPO_ID", "FILE_NAME", "LINE", "SMELL", "SUBLABEL", "WHERE", "CONTEXT", "KEY", "TEXT", "VALUE_CLASS"]
_REPO_ID = re.compile(r"(?:^|/)repo-terrads/(\d+)/")


def repo_id_of(path: str) -> str:
    match = _REPO_ID.search(path)
    return match.group(1) if match else ""


def file_row(repo_id: str, rel: str, parsed, instances) -> list:
    """One per-file CSV row (columns as FILE_COLUMNS) from a parse result and its instances."""
    c = count(instances)
    return [
        repo_id, rel, parsed.ok, parsed.failure_class or "", parsed.raw_lines, parsed.nonblank_lines,
        c["secret"], c["http"], c["ip"], c["comment"], c["integrity"], c["username"], c["password"], c["total"],
    ]


def instance_rows(repo_id: str, rel: str, instances) -> list:
    """Per-instance CSV rows (columns as INSTANCE_COLUMNS)."""
    return [[repo_id, rel, i.line, i.smell, i.sub, i.where, i.context, i.key, i.text, i.value_class] for i in instances]


def safe_path(root: Path, rel: str):
    """Resolve rel under root, or return None if it would escape it."""
    if not rel or rel.startswith("/") or ".." in PurePosixPath(rel).parts:
        return None
    full = (root / rel).resolve()
    return full if full.is_relative_to(root.resolve()) else None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Count security smells per .tf file")
    ap.add_argument("--paths", type=Path, default=Path("tfPaths/pilot.txt"), help="file listing .tf paths")
    ap.add_argument("--root", type=Path, default=Path("."), help="directory the listed paths are relative to")
    ap.add_argument("--profile", choices=["paper", "adapted"], default="adapted")
    ap.add_argument("--terraform-keywords", action="store_true",
                    help="adapted profile only: also treat access_key, secret_key, api_key, private_key as secret names")
    ap.add_argument("--exclude-script", action="store_true",
                    help="drop instances found inside heredocs and command text (where=script)")
    ap.add_argument("--out", type=Path, help="per-file CSV (default smellsList/<paths stem>_<profile>.csv)")
    ap.add_argument("--limit", type=int, help="only the first N files (for a quick test)")
    args = ap.parse_args(argv)

    if args.terraform_keywords and args.profile != "adapted":
        print("error: --terraform-keywords only applies to the adapted profile", file=sys.stderr)
        return 2
    if not args.paths.is_file():
        print(f"error: paths file not found: {args.paths}", file=sys.stderr)
        return 2

    profile = get_profile(args.profile, args.terraform_keywords)
    out = args.out or Path("smellsList") / f"{args.paths.stem}_{args.profile}.csv"
    inst_out = out.with_name(out.stem + ".instances.csv")
    out.parent.mkdir(parents=True, exist_ok=True)

    rels = [line.strip() for line in args.paths.read_text(encoding="utf-8").splitlines() if line.strip()]
    if args.limit:
        rels = rels[: args.limit]

    status = Counter()
    started = time.time()
    with open(out, "w", newline="", encoding="utf-8") as fh, open(inst_out, "w", newline="", encoding="utf-8") as ih:
        files, insts = csv.writer(fh), csv.writer(ih)
        files.writerow(FILE_COLUMNS)
        insts.writerow(INSTANCE_COLUMNS)
        for n, rel in enumerate(rels, 1):
            full = safe_path(args.root, rel)
            if full is None:
                status["unsafe_path"] += 1
                print(f"skipped unsafe path: {rel!r}", file=sys.stderr)
                continue
            try:
                parsed = parse_file(full)
                instances = detect(parsed, profile)
            except Exception as exc:  # one bad file must not stop the run, but it must be visible
                status["detector_error"] += 1
                print(f"error on {rel}: {type(exc).__name__}: {exc}", file=sys.stderr)
                files.writerow([repo_id_of(rel), rel, False, "detector", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                continue
            if args.exclude_script:
                instances = [i for i in instances if i.where != "script"]
            status["parsed" if parsed.ok else f"failed_{parsed.failure_class}"] += 1
            files.writerow(file_row(repo_id_of(rel), rel, parsed, instances))
            insts.writerows(instance_rows(repo_id_of(rel), rel, instances))
            if n % 1000 == 0:
                print(f"  {n:,}/{len(rels):,} files", file=sys.stderr)

    print(f"profile={args.profile} files={len(rels):,} seconds={time.time() - started:.1f}")
    print("status: " + ", ".join(f"{k}={v}" for k, v in sorted(status.items())))
    print(f"wrote {out} and {inst_out}")
    return 1 if status["detector_error"] or status["unsafe_path"] else 0


if __name__ == "__main__":
    sys.exit(main())
