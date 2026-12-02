#!/usr/bin/env python3
"""Build the hand-labelling sample (the "oracle") used to score the smell rules.

Why: the rules are counted, not validated. To know how often a rule is right (precision) and how much it
misses (recall), a person has to judge real instances. Judging all of them is too many, so this draws random
samples and writes one self-contained labelling page. The oracle has two parts that are labelled together
and scored by one command (``score_oracle.py``):

* **shared** - the five smells Ansible and Chef share. Pool = every place any of three rule sets flags
  (paper, adapted, adapted with the four Terraform credential names) plus "cue-only" near-misses that none
  flags (terrasmells.cues). Each pool item (a "site": file, smell, line, key) falls in a stratum = smell x
  which rule sets flag it. Strata are sampled at random without replacement, so a rater's TP/FP counts scale
  back up to the whole pool. Source: the .tf files listed in --paths.
* **terraform** - the rules in terrasmells/resource_rules.py. Only **explicit** insecure settings are
  sampled (``STATUS == insecure`` in the instances file written by detect_resource_smells.py); rules ruled out
  of the analysis (``publicip.*``) are left out. The unit is a *repository-rule pair*: copied code makes
  instances far from independent, so for each rule --tf-n repositories are drawn at random and one flagged
  instance is drawn inside each. A rule whose pool is not larger than that is judged in full. Source: the
  archive, one streaming pass (about five minutes).

Repositories in the exclusion list (scripts/exclude_repos.py: deliberately vulnerable and tutorial
repositories) are left out of both parts.

    python3 -I scripts/make_oracle.py --out-dir oracle --paths paths.txt --root . \
        --archive data/TerraDS.tar.gz --instances smellsList/full_tfspecific.instances.csv \
        --exclude repoList/excluded_repos.csv

Writes into --out-dir:
    items.csv         the sample, one row per item (column ``part``: shared or terraform); keep it away from raters
    strata.csv        per stratum (shared) or per rule (terraform): pool size N and sample size n, needed for scoring
    label.html        the page a rater opens, shared items first; blind to rule sets and strata
    oracle-info.json  seed, parameters, counts
Then: python3 -I scripts/score_oracle.py --labels labels_<rater>.csv   (see docs/ORACLE.md)
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import re
import sys
import tarfile
import time
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import detect_archive as da  # noqa: E402
from terrasmells import parse_bytes, parse_file  # noqa: E402
from terrasmells import resource_rules as rr  # noqa: E402
from terrasmells import tf_codebook as book  # noqa: E402
from terrasmells.cues import cue_candidates  # noqa: E402
from terrasmells.detector import COMMENT, HTTP, INTEGRITY, IP, SECRET, SMELLS, detect, get_profile  # noqa: E402

TEMPLATE = HERE / "oracle_label_template.html"
PROFILES = ("paper", "adapted", "adapted_tf")  # adapted_tf = adapted + --terraform-keywords
PARTS = ("shared", "terraform")
ITEM_COLUMNS = ["order", "item_id", "part", "smell", "stratum", "family", "repo_id", "path", "source_path", "line", "key",
                "resource", "text", "where", "context", "flagged_by"] + [f"in_{p}" for p in PROFILES] + ["repo_instances"]
STRATA_COLUMNS = ["part", "smell", "stratum", "family", "title"] + [f"in_{p}" for p in PROFILES] + ["N", "instances", "n"]
HEADING = "Security smell labelling"
PART_PAGE = {
    "shared": {"title": "Shared smells"},
    "terraform": {"title": "Terraform rules", "general": book.GENERAL},
}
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


# --- terraform part: pool, sample, view ---------------------------------------


RULE_ORDER = list(rr.RULE_IDS) + [r[0] for r in rr.IAM_RULES]
FAMILY = {r.id: r.family for r in rr.RULES} | {r[0]: r[1] for r in rr.IAM_RULES}
TF_CONTEXT = 3        # lines shown above and below a resource block
TF_BLOCK_CAP = 300    # longest resource block shown in full (a flagged attribute further down is always included)
TF_WINDOW = 12        # lines each side of a statement-level (IAM) finding


def tf_item_id(repo_id: str, path: str, rule: str, line: int, resource: str) -> str:
    return hashlib.sha1("|".join((repo_id, path, rule, str(line), resource)).encode("utf-8")).hexdigest()[:10]



# --- pool ---


def tf_build_pool(instances: Path, excluded: set[str], skip=book.SKIPPED_PREFIXES):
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


def tf_draw_candidates(pool, seed: int, n: int, spare: int):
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


def tf_select_items(candidates, readable, pool, n: int, seed: int):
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
        s["item_id"] = tf_item_id(s["repo_id"], s["path"], s["rule"], s["line"], s["resource"])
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
        start = max(1, line - TF_CONTEXT)
        end = min(resource.end_line, max([line + TF_BLOCK_CAP] + marks))
        last = min(len(lines), end + TF_CONTEXT)
        text = item["resource"]
    else:
        start, end, last = max(1, line - TF_WINDOW), line, min(len(lines), line + TF_WINDOW)
        text = item["resource"] or (lines[line - 1].strip() if 0 < line <= len(lines) else "")
    return {"start": start, "end": end, "marks": marks,
            "lines": [clip(lines[i - 1]) for i in range(start, last + 1)], "text": clip(text)}


# --- output -------------------------------------------------------------------


def shared_page_items(items, context: int):
    """The blinded data the page embeds for the shared part: no stratum, no rule-set flags."""
    out = []
    for s in items:
        lines = read_lines(s["full"])
        lo, hi = max(1, s["line"] - context), min(len(lines), s["line"] + context)
        out.append({
            "id": s["item_id"], "part": "shared", "smell": s["smell"], "repo": s["repo_id"], "path": s["path"],
            "line": s["line"], "text": s["text"], "start": lo, "lines": [clip(lines[i - 1]) for i in range(lo, hi + 1)],
        })
    return out


def tf_page_items(items, views):
    out = []
    for s in items:
        v = views[s["item_id"]]
        out.append({"id": s["item_id"], "part": "terraform", "smell": s["rule"], "repo": s["repo_id"], "path": s["path"],
                    "line": s["line"], "end": v["end"], "marks": v["marks"], "text": v["text"], "start": v["start"],
                    "lines": v["lines"]})
    return out


def embed_json(payload) -> str:
    """JSON safe to put inside <script type="application/json">."""
    text = json.dumps(payload, ensure_ascii=True)  # also escapes U+2028 / U+2029
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def item_rows(shared_items, tf_items, tf_views):
    """One CSV row per item: the shared part first, then the Terraform part, numbered in one sequence."""
    rows = []
    for s in shared_items:
        row = {c: "" for c in ITEM_COLUMNS}
        row.update(s)
        row.update(part="shared", flagged_by=",".join(p for p, on in zip(PROFILES, s["flags"]) if on),
                   **{f"in_{p}": int(on) for p, on in zip(PROFILES, s["flags"])})
        rows.append(row)
    offset = len(shared_items)
    for s in tf_items:
        row = {c: "" for c in ITEM_COLUMNS}
        row.update({k: s[k] for k in ("item_id", "family", "repo_id", "path", "line", "resource", "repo_instances")})
        row.update(order=offset + s["order"], part="terraform", smell=s["rule"], text=tf_views[s["item_id"]]["text"])
        rows.append(row)
    return rows


def strata_rows(shared_strata, tf_strata):
    rows = []
    for r in shared_strata:
        rows.append({"part": "shared", "family": "", "title": "", "instances": "", **r})
    for r in tf_strata:
        rows.append({"part": "terraform", "smell": r["rule"], "stratum": "", "family": r["family"], "title": r["title"],
                     "N": r["N"], "instances": r["instances"], "n": r["n"]})
    return rows


def write_outputs(out_dir: Path, shared_items, shared_strata, tf_items, tf_strata, tf_views, infos: dict, context: int):
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "items.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=ITEM_COLUMNS, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(item_rows(shared_items, tf_items, tf_views))
    with open(out_dir / "strata.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=STRATA_COLUMNS, restval="", lineterminator="\n")
        w.writeheader()
        w.writerows(strata_rows(shared_strata, tf_strata))
    page_items = shared_page_items(shared_items, context) + tf_page_items(tf_items, tf_views)
    set_id = hashlib.sha1("|".join(sorted(i["id"] for i in page_items)).encode()).hexdigest()[:8]
    rules = sorted({s["rule"] for s in tf_items}, key=RULE_ORDER.index)
    payload = {"set_id": set_id, "heading": HEADING, "parts": PART_PAGE, "codebook": {**CODEBOOK, **book.codebook(rules)},
               "items": page_items}
    template = TEMPLATE.read_text(encoding="utf-8")
    if "__ORACLE_DATA__" not in template:
        raise SystemExit(f"error: placeholder missing in {TEMPLATE}")
    (out_dir / "label.html").write_text(template.replace("__ORACLE_DATA__", embed_json(payload)), encoding="utf-8")
    info = {"set_id": set_id, "items": len(page_items), **infos}
    (out_dir / "oracle-info.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    return set_id


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build the hand-labelling sample for the smell rules (both parts)")
    ap.add_argument("--out-dir", type=Path, default=Path("oracle"))
    ap.add_argument("--seed", type=int, default=834)
    ap.add_argument("--exclude", type=Path, help="exclusion list (REPO_ID column): those repositories are left out of both parts")
    shared = ap.add_argument_group("shared part (five smells)")
    shared.add_argument("--paths", type=Path, required=True, help="file listing .tf paths, e.g. repo-terrads/<id>/main.tf")
    shared.add_argument("--root", type=Path, default=Path("."))
    shared.add_argument("--n-small", type=int, default=8, help="items from each flagged stratum smaller than --large-at")
    shared.add_argument("--n-large", type=int, default=14, help="items from each flagged stratum of --large-at or more")
    shared.add_argument("--large-at", type=int, default=200)
    shared.add_argument("--n-cue", type=int, default=12, help="items from each cue-only stratum (near-misses)")
    shared.add_argument("--context", type=int, default=60, help="lines of source kept each side of an item")
    shared.add_argument("--limit", type=int, help="only the first N files (quick test)")
    tf = ap.add_argument_group("terraform part (resource rules)")
    tf.add_argument("--archive", type=Path, default=Path("data/TerraDS.tar.gz"))
    tf.add_argument("--instances", type=Path, default=Path("smellsList/full_tfspecific.instances.csv"))
    tf.add_argument("--tf-n", type=int, default=6, help="repositories sampled per rule")
    tf.add_argument("--tf-spare", type=int, default=3, help="extra candidates per rule in case a file cannot be read")
    args = ap.parse_args(argv)
    for path, what in ((args.paths, "paths file"), (args.instances, "instances file"), (args.archive, "archive"),
                       (TEMPLATE, "template")):
        if not path.is_file():
            print(f"error: {what} not found: {path}", file=sys.stderr)
            return 2
    if args.tf_n < 1 or args.tf_spare < 0:
        print("error: --tf-n must be at least 1 and --tf-spare at least 0", file=sys.stderr)
        return 2
    started = time.time()
    try:
        excluded = read_excluded(args.exclude)
    except (OSError, KeyError) as exc:
        print(f"error: cannot read the exclusion list {args.exclude}: {exc}", file=sys.stderr)
        return 2

    # shared part
    rels = [ln.strip() for ln in args.paths.read_text(encoding="utf-8").splitlines() if ln.strip()]
    sites, stats = build_pool(args.root, rels, args.limit, excluded)
    if not sites:
        print("error: no candidate sites found", file=sys.stderr)
        return 1
    shared_items, shared_strata = draw_sample(sites, args.seed, args.n_small, args.n_large, args.large_at, args.n_cue)
    print(f"shared: files {dict(stats)}", file=sys.stderr)

    # terraform part
    pool, pool_stats = tf_build_pool(args.instances, excluded)
    if not pool:
        print("error: no explicit instances left after the exclusions", file=sys.stderr)
        return 1
    candidates = tf_draw_candidates(pool, args.seed, args.tf_n, args.tf_spare)
    wanted: dict[str, set[str]] = defaultdict(set)
    for cands in candidates.values():
        for c in cands:
            wanted[c["repo_id"]].add(c["path"])
    print(f"terraform: reading {len(wanted)} repositories from {args.archive} ...", file=sys.stderr)
    sources = fetch_sources(args.archive, wanted)
    readable = set(sources)
    all_candidates = {(c["repo_id"], c["path"]) for cs in candidates.values() for c in cs}
    tf_items, tf_strata, short = tf_select_items(candidates, readable, pool, args.tf_n, args.seed)
    tf_views = {s["item_id"]: block_view(s, sources[(s["repo_id"], s["path"])]) for s in tf_items}

    clash = {s["item_id"] for s in shared_items} & {s["item_id"] for s in tf_items}
    if clash:
        raise SystemExit(f"error: item id collision between the parts: {sorted(clash)[:3]}")
    infos = {
        "seed": args.seed, "exclusion_list": str(args.exclude) if args.exclude else None, "excluded_repos": len(excluded),
        "shared": {
            "items": len(shared_items), "profiles": list(PROFILES), "pool_sites": sum(r["N"] for r in shared_strata),
            "files": dict(stats), "n_small": args.n_small, "n_large": args.n_large, "large_at": args.large_at,
            "n_cue": args.n_cue, "context_lines": args.context,
        },
        "terraform": {
            "items": len(tf_items), "rules": len(tf_strata), "n_per_rule": args.tf_n, "spare": args.tf_spare,
            "pool_repo_rule_pairs": sum(r["N"] for r in tf_strata), "pool_instances": sum(r["instances"] for r in tf_strata),
            "instances_file": args.instances.name, "skipped_rule_prefixes": list(book.SKIPPED_PREFIXES),
            "absent_only_rules": sorted(book.ABSENT_ONLY), "pool_stats": dict(pool_stats),
            "candidates": sum(len(c) for c in candidates.values()), "unreadable_candidates": len(all_candidates - readable),
            "rules_short_of_n": short,
        },
    }
    set_id = write_outputs(args.out_dir, shared_items, shared_strata, tf_items, tf_strata, tf_views, infos, args.context)

    print(f"{'part':9} {'smell / rule':42} {'stratum':28} {'N':>6} {'n':>4}")
    for r in shared_strata:
        print(f"{'shared':9} {r['smell']:42} {r['stratum']:28} {r['N']:6d} {r['n']:4d}")
    for r in tf_strata:
        print(f"{'terraform':9} {r['rule']:42} {'':28} {r['N']:6d} {r['n']:4d}")
    print(f"oracle {set_id}: {len(shared_items)} shared items from a pool of {sum(r['N'] for r in shared_strata):,} sites, "
          f"{len(tf_items)} Terraform items for {len(tf_strata)} rules from {sum(r['N'] for r in tf_strata):,} repository-rule pairs "
          f"-> {args.out_dir}/  ({time.time() - started:.0f}s)")
    if short:
        print(f"note: fewer than {args.tf_n} readable files for: {', '.join(short)}", file=sys.stderr)
    return 1 if stats["unsafe_path"] or stats["parse_error"] else 0


if __name__ == "__main__":
    sys.exit(main())
