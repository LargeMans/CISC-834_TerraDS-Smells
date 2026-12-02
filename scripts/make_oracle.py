#!/usr/bin/env python3
"""Build the hand-labelling sample (the "oracle") used to score the smell rules.

Why: the rules are counted, not validated. To know how often a rule is right (precision) and how
much it misses (recall), a person has to judge real instances. Judging all of them is too many, so
this draws a stratified random sample and writes a self-contained labelling page.

Pool = every place any of three rule sets flags (paper, adapted, adapted with the four Terraform
credential names) plus "cue-only" near-misses that none flags (terrasmells.cues). Each pool item
(a "site": file, smell, line, key) falls in a stratum = smell x which rule sets flag it. Strata are
sampled at random without replacement, so a rater's TP/FP counts scale back up to the whole pool.

    python scripts/make_oracle.py --paths paths.txt --root . --out-dir oracle --exclude repoList/excluded_repos.csv

Writes into --out-dir:
    items.csv         the sample, with stratum and flags (keep this away from raters)
    strata.csv        per stratum: pool size N and sample size n (needed for scoring)
    label.html        the page a rater opens; blind to rule sets and strata
    oracle-info.json  seed, parameters, counts
Then: python scripts/score_oracle.py --labels labels_<rater>.csv   (see docs/ORACLE.md)
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from terrasmells import parse_file  # noqa: E402
from terrasmells.cues import cue_candidates  # noqa: E402
from terrasmells.detector import COMMENT, HTTP, INTEGRITY, IP, SECRET, SMELLS, detect, get_profile  # noqa: E402

TEMPLATE = HERE / "oracle_label_template.html"
PROFILES = ("paper", "adapted", "adapted_tf")  # adapted_tf = adapted + --terraform-keywords
ITEM_COLUMNS = ["order", "item_id", "smell", "stratum", "repo_id", "path", "source_path", "line", "key", "text",
                "where", "context", "flagged_by"] + [f"in_{p}" for p in PROFILES]
STRATA_COLUMNS = ["smell", "stratum"] + [f"in_{p}" for p in PROFILES] + ["N", "n"]
_REPO_PREFIX = re.compile(r"^(?:.*/)?repo-terrads/(\d+)/(.*)$")
LINE_CAP = 300  # characters kept per displayed line

# What the rater sees. Wording is deliberately independent of how the rules are written.
CODEBOOK = {
    SECRET: {
        "title": "Hard-coded secret",
        "definition": (
            "A password, login/user name, token, API or secret key, or private key is written into the code "
            "as a literal value (a quoted string, not a variable, reference or function call). Obvious dummy "
            "values (changeme, password, xxx) still count, as in the original study: tag them placeholder. Not a "
            "smell: an empty value; "
            "a reference such as var.x or data.x; a name, ID or path that is not a credential (owner, "
            "key = \"terraform.tfstate\", a policy name, a length)."),
        "tp": ["username", "password", "token-or-key", "placeholder"],
        "fp": ["not-a-credential", "reference-or-expression", "empty-or-flag", "script-or-path"],
    },
    HTTP: {
        "title": "Use of HTTP without TLS",
        "definition": (
            "A literal http:// URL, or a protocol set to HTTP, that the code uses to call or serve something "
            "in plain text. External hosts, loopback addresses and metadata endpoints all count: tag which. "
            "Not a smell: http:// inside a description, docs link or XML namespace; an HTTP listener whose "
            "only action is a redirect to HTTPS."),
        "tp": ["external", "loopback", "metadata-endpoint", "listener-protocol"],
        "fp": ["docs-or-description", "xml-namespace", "redirect-to-https", "not-a-request"],
    },
    IP: {
        "title": "Unrestricted address",
        "definition": (
            "The all-addresses value (0.0.0.0, 0.0.0.0/0, ::/0, or a bare wildcard source such as * or any) "
            "opens access to, or binds on, every address. Tag where it is used: ingress, egress, route, bind "
            "or other. Every occurrence counts, as in the original study: whichever way it points, in an egress "
            "rule or a route, and in test or example code. The direction tag is required when you answer yes; "
            "it only records where it is used. Not a smell: part of a longer address, or a mention in text."),
        "tp": ["ingress", "egress", "route", "bind", "other"],
        "fp": ["not-an-address", "other"],
    },
    COMMENT: {
        "title": "Suspicious comment",
        "definition": (
            "A comment that admits unfinished, broken or hacky code: TODO, FIXME, a bug note, a workaround, a "
            "hack, a ticket reference. Not a smell: the same word in another sense (issue a certificate, a "
            "fixed address, a debug feature described in plain terms)."),
        "tp": ["todo", "bug", "workaround", "other"],
        "fp": ["unrelated-word-sense", "other"],
    },
    INTEGRITY: {
        "title": "No integrity check",
        "definition": (
            "Software, an archive or a package is fetched from a URL, or a package repository has signature "
            "checking turned off, and nothing nearby (a checksum, hash, signature or gpg step in the same "
            "block or script) verifies it. Not a smell: a URL that is not a download (docs, API endpoint); a "
            "visible checksum or signature check."),
        "tp": ["archive-download", "script-download", "gpgcheck-off", "package-or-binary"],
        "fp": ["has-verification", "not-a-download"],
    },
}


# --- identity and paths -------------------------------------------------------


def normalize_path(source_path: str):
    """Return (repo_id, path inside the repo) from a listed path such as repo-terrads/<id>/<id>/main.tf.

    The sampler once left the archive's own <id>/ folder in place; stripping it makes item ids stay
    the same when the sample is regenerated.
    """
    match = _REPO_PREFIX.match(source_path)
    if not match:
        return "", source_path
    repo_id, rest = match.group(1), match.group(2)
    if rest.startswith(repo_id + "/"):
        rest = rest[len(repo_id) + 1:]
    return repo_id, rest


def item_id(repo_id: str, path: str, smell: str, line: int, key: str) -> str:
    return hashlib.sha1("|".join((repo_id, path, smell, str(line), key)).encode("utf-8")).hexdigest()[:10]


def safe_path(root: Path, rel: str):
    if not rel or rel.startswith("/") or ".." in PurePosixPath(rel).parts:
        return None
    full = (root / rel).resolve()
    return full if full.is_relative_to(root.resolve()) else None


# --- pool ---------------------------------------------------------------------


def file_sites(parsed, profiles: dict):
    """Sites for one parsed file: {(smell, line, key): record}. ``record['flags']`` is a tuple of bools."""
    found = {}  # site -> {"inst": Instance, "flags": [..]}
    for n, name in enumerate(PROFILES):
        for inst in detect(parsed, profiles[name]):
            site = (inst.smell, inst.line, inst.key)
            rec = found.setdefault(site, {"inst": inst, "flags": [False] * len(PROFILES)})
            rec["flags"][n] = True
    for inst in cue_candidates(parsed):
        # a cue that lands on a site a rule already flagged *is* that site and keeps its flags
        found.setdefault((inst.smell, inst.line, inst.key), {"inst": inst, "flags": [False] * len(PROFILES)})
    return found


def stratum_name(flags) -> str:
    names = [p for p, on in zip(PROFILES, flags) if on]
    return "+".join(names) if names else "cue_only"


def read_lines(path: Path):
    data = path.read_bytes()
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("utf-8-sig", errors="replace")
    return [ln[:-1] if ln.endswith("\r") else ln for ln in text.split("\n")]


def clip(line: str) -> str:
    return line if len(line) <= LINE_CAP else line[:LINE_CAP] + " ..."


def read_excluded(path: Path | None) -> set[str]:
    """Repository ids in an exclusion list (``repoList/excluded_repos.csv``); empty when no list is given."""
    if path is None:
        return set()
    with open(path, newline="", encoding="utf-8") as fh:
        return {row["REPO_ID"] for row in csv.DictReader(fh)}


def build_pool(root: Path, rels, limit=None, excluded=frozenset()):
    profiles = {"paper": get_profile("paper"), "adapted": get_profile("adapted"),
                "adapted_tf": get_profile("adapted", terraform_keywords=True)}
    sites, stats = [], Counter()
    for n, rel in enumerate(rels[:limit] if limit else rels, 1):
        if excluded and normalize_path(rel)[0] in excluded:
            stats["excluded_repo"] += 1
            continue
        full = safe_path(root, rel)
        if full is None:
            stats["unsafe_path"] += 1
            print(f"skipped unsafe path: {rel!r}", file=sys.stderr)
            continue
        if not full.is_file():
            stats["missing_file"] += 1
            continue
        try:
            parsed = parse_file(full)
        except Exception as exc:  # visible, never silent
            stats["parse_error"] += 1
            print(f"error on {rel}: {type(exc).__name__}: {exc}", file=sys.stderr)
            continue
        if not parsed.ok:
            stats["parse_failed"] += 1
            continue
        stats["parsed"] += 1
        repo_id, path = normalize_path(rel)
        for (smell, line, key), rec in file_sites(parsed, profiles).items():
            inst = rec["inst"]
            sites.append({
                "smell": smell, "line": line, "key": key, "text": inst.text, "where": inst.where,
                "context": inst.context, "flags": tuple(rec["flags"]), "repo_id": repo_id, "path": path,
                "source_path": rel, "full": full,
            })
        if n % 1000 == 0:
            print(f"  {n:,} files", file=sys.stderr)
    return sites, stats


# --- sampling -----------------------------------------------------------------


def draw_sample(sites, seed: int, n_small: int, n_large: int, large_at: int, n_cue: int):
    """Stratified simple random sample without replacement. Returns (items, strata rows)."""
    by_stratum = defaultdict(list)
    for s in sites:
        by_stratum[(s["smell"], s["flags"])].append(s)
    items, strata = [], []
    for (smell, flags) in sorted(by_stratum, key=lambda k: (SMELLS.index(k[0]), k[1])):
        pool = sorted(by_stratum[(smell, flags)], key=lambda s: (s["repo_id"], s["path"], s["line"], s["key"]))
        name = stratum_name(flags)
        if not any(flags):
            want = n_cue
        else:
            want = n_large if len(pool) >= large_at else n_small
        n = min(want, len(pool))
        rng = random.Random(f"{seed}|{smell}|{name}")  # per-stratum stream: adding a stratum moves no other
        for s in rng.sample(pool, n):
            items.append({**s, "stratum": name})
        strata.append({"smell": smell, "stratum": name, **{f"in_{p}": int(on) for p, on in zip(PROFILES, flags)},
                       "N": len(pool), "n": n})
    for s in items:
        s["item_id"] = item_id(s["repo_id"], s["path"], s["smell"], s["line"], s["key"])
    ids = Counter(s["item_id"] for s in items)
    clash = [i for i, c in ids.items() if c > 1]
    if clash:
        raise SystemExit(f"error: item id collision: {clash}")
    random.Random(f"{seed}|order").shuffle(items)  # strata intermixed so the rater cannot tell them apart
    for n, s in enumerate(items, 1):
        s["order"] = n
    return items, strata


# --- output -------------------------------------------------------------------


def page_payload(items, context: int):
    """The blinded data the page embeds: no stratum, no rule-set flags."""
    out = []
    for s in items:
        lines = read_lines(s["full"])
        lo, hi = max(1, s["line"] - context), min(len(lines), s["line"] + context)
        out.append({
            "id": s["item_id"], "smell": s["smell"], "repo": s["repo_id"], "path": s["path"], "line": s["line"],
            "text": s["text"], "start": lo, "lines": [clip(lines[i - 1]) for i in range(lo, hi + 1)],
        })
    set_id = hashlib.sha1("|".join(sorted(s["item_id"] for s in items)).encode()).hexdigest()[:8]
    return {"set_id": set_id, "codebook": CODEBOOK, "items": out}


def embed_json(payload) -> str:
    """JSON safe to put inside <script type="application/json">."""
    text = json.dumps(payload, ensure_ascii=True)  # also escapes U+2028 / U+2029
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def write_outputs(out_dir: Path, items, strata, stats, args, context: int):
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "items.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=ITEM_COLUMNS, extrasaction="ignore")
        w.writeheader()
        for s in items:
            row = dict(s)
            row["flagged_by"] = ",".join(p for p, on in zip(PROFILES, s["flags"]) if on)
            row.update({f"in_{p}": int(on) for p, on in zip(PROFILES, s["flags"])})
            w.writerow(row)
    with open(out_dir / "strata.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=STRATA_COLUMNS)
        w.writeheader()
        w.writerows(strata)
    payload = page_payload(items, context)
    template = TEMPLATE.read_text(encoding="utf-8")
    if "__ORACLE_DATA__" not in template:
        raise SystemExit(f"error: placeholder missing in {TEMPLATE}")
    (out_dir / "label.html").write_text(template.replace("__ORACLE_DATA__", embed_json(payload)), encoding="utf-8")
    info = {
        "set_id": payload["set_id"], "seed": args.seed, "profiles": list(PROFILES), "items": len(items),
        "pool_sites": sum(r["N"] for r in strata), "files": dict(stats),
        "n_small": args.n_small, "n_large": args.n_large, "large_at": args.large_at, "n_cue": args.n_cue,
        "context_lines": context, "exclusion_list": str(args.exclude) if args.exclude else None,
    }
    (out_dir / "oracle-info.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build the hand-labelling sample for the smell rules")
    ap.add_argument("--paths", type=Path, required=True, help="file listing .tf paths, e.g. repo-terrads/<id>/main.tf")
    ap.add_argument("--root", type=Path, default=Path("."))
    ap.add_argument("--out-dir", type=Path, default=Path("oracle"))
    ap.add_argument("--seed", type=int, default=834)
    ap.add_argument("--n-small", type=int, default=8, help="items from each flagged stratum smaller than --large-at")
    ap.add_argument("--n-large", type=int, default=14, help="items from each flagged stratum of --large-at or more")
    ap.add_argument("--large-at", type=int, default=200)
    ap.add_argument("--n-cue", type=int, default=12, help="items from each cue-only stratum (near-misses)")
    ap.add_argument("--context", type=int, default=60, help="lines of source kept each side of an item")
    ap.add_argument("--exclude", type=Path, help="exclusion list (REPO_ID column); files of those repositories are left out of the pool")
    ap.add_argument("--limit", type=int, help="only the first N files (quick test)")
    args = ap.parse_args(argv)
    if not args.paths.is_file():
        print(f"error: paths file not found: {args.paths}", file=sys.stderr)
        return 2
    if not TEMPLATE.is_file():
        print(f"error: template not found: {TEMPLATE}", file=sys.stderr)
        return 2
    rels = [ln.strip() for ln in args.paths.read_text(encoding="utf-8").splitlines() if ln.strip()]
    started = time.time()
    try:
        excluded = read_excluded(args.exclude)
    except (OSError, KeyError) as exc:
        print(f"error: cannot read the exclusion list {args.exclude}: {exc}", file=sys.stderr)
        return 2
    sites, stats = build_pool(args.root, rels, args.limit, excluded)
    if not sites:
        print("error: no candidate sites found", file=sys.stderr)
        return 1
    items, strata = draw_sample(sites, args.seed, args.n_small, args.n_large, args.large_at, args.n_cue)
    write_outputs(args.out_dir, items, strata, stats, args, args.context)

    print(f"files: {dict(stats)}  seconds={time.time() - started:.0f}")
    print(f"{'smell':10} {'stratum':28} {'N':>6} {'n':>4}")
    for r in strata:
        print(f"{r['smell']:10} {r['stratum']:28} {r['N']:6d} {r['n']:4d}")
    print(f"sample: {len(items)} items from a pool of {sum(r['N'] for r in strata):,} sites -> {args.out_dir}/")
    return 1 if stats["unsafe_path"] or stats["parse_error"] else 0


if __name__ == "__main__":
    sys.exit(main())
