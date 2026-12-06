#!/usr/bin/env python3
"""Score the smell rules against hand labels from the oracle sample (scripts/make_oracle.py).

Input: oracle/items.csv and oracle/strata.csv, plus one or two label files exported from label.html
(item_id, rater, verdict, tag, notes, timestamp). Standard library only. The oracle has two parts, scored
side by side from the same label files; ``--part`` scores one of them.

**Shared smells.** For each smell, the pool is split into strata (which rule sets flag a site, or none:
"cue_only"). Each stratum h has N_h sites, of which a random n_h were judged. With tp_h true and fp_h false
among the judged, p_h = tp_h / (tp_h + fp_h) and the stratum holds about T_h = tp_h + (N_h - judged_h) * p_h
true smells. For a rule set P (the strata it flags, F_P):

    precision_P = sum_{h in F_P} T_h / sum_{h in F_P} N_h
    recall_P    = sum_{h in F_P} T_h / sum_{all h} T_h     (relative to the pool, see docs/ORACLE.md)
    est_true_P  = sum_{h in F_P} T_h                       (corrected count of real smells)

**Terraform rules.** For each rule the pool is the N repositories where the rule flags an explicit insecure
setting. A random n of them were judged, one flagged instance each, with tp true and fp false among the judged
(UNSURE left out). The rule's precision is the share of its N repositories where the flagged instance is really
insecure:

    p = tp / (tp + fp)        T = tp + (N - judged) * p        precision = T / N

A rule judged in full has no sampling error. Family and overall rows pool the rules by repository-rule pairs
(sum T / sum N). The estimates describe repositories, not instances, and say nothing about what the rules miss.

Intervals are 95%. In the shared part, and for each single Terraform rule, they are posterior intervals: each
non-census p is drawn from Beta(tp+0.5, fp+0.5), which stays honest when every judged item is true or false. The
interval is widened, if need be, to contain the estimate itself (which sits on the edge when every judged item
agrees). The pooled Terraform rows (family, overall) do not use those draws: drawing every rule from the same weak
prior pulls each one towards 93% when six repositories were judged, and a pool of 48 rules inherits the pull, so its
interval ended up below its own estimate. They use a design-based interval instead: the pool is a stratified sample
(rule = stratum), the variance of the estimated total is sum N_r^2 (1 - m_r/N_r) q_r (1 - q_r) / m_r, with m_r judged
repositories and q_r = (tp_r + 0.5)/(m_r + 1) so that a rule with no failures still contributes spread, and the
Wilson interval is taken at the effective sample size n_eff = q (1 - q) / variance of the pooled rate. UNSURE items
are left out of p and reported.

    python3 -I scripts/score_oracle.py --oracle-dir oracle --labels labels_ab.csv [labels_cd.csv]
"""
from __future__ import annotations

import argparse
import csv
import math
import random
import sys
from collections import Counter
from pathlib import Path

PARTS = ("shared", "terraform")
VERDICTS = ("TP", "FP", "UNSURE")

SMELL_ORDER = ["secret", "http", "ip", "comment", "integrity"]
# sensitivity variants, printed beside the headline (which counts placeholders and every direction, as the
# original study does): (smell, tags that turn a TP into a FP)
VARIANTS = {
    "ip ingress/bind/other only": ("ip", {"egress", "route"}),
    "secret without placeholders": ("secret", {"placeholder"}),
}


# --- reading ------------------------------------------------------------------


def read_csv(path: Path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def load_strata(rows):
    """Shared-part strata from the ``strata.csv`` rows of the shared part."""
    profiles = [c[3:] for c in rows[0] if c.startswith("in_")] if rows else []
    strata = []
    for r in rows:
        strata.append({"smell": r["smell"], "stratum": r["stratum"], "N": int(r["N"]), "n": int(r["n"]),
                       "flags": {p: r[f"in_{p}"] == "1" for p in profiles}})
    return strata, profiles


def load_labels(path: Path, known_ids):
    """Return {item_id: {verdict, tag, notes}}; raises ValueError for labels that do not belong."""
    out, unknown, bad = {}, [], []
    for r in read_csv(path):
        iid, verdict = r.get("item_id", "").strip(), r.get("verdict", "").strip().upper()
        if iid not in known_ids:
            unknown.append(iid)
        elif verdict not in VERDICTS:
            bad.append((iid, verdict))
        else:
            out[iid] = {"verdict": verdict, "tag": (r.get("tag") or "").strip(), "notes": r.get("notes") or ""}
    if unknown:
        raise ValueError(f"{path}: {len(unknown)} item ids are not in items.csv (labels from a different sample?), e.g. {unknown[:3]}")
    if bad:
        raise ValueError(f"{path}: invalid verdicts {bad[:3]}; use TP, FP or UNSURE")
    return out


# --- agreement ----------------------------------------------------------------


def cohen_kappa(pairs):
    """Cohen's kappa for two raters over categorical labels. Returns (kappa or None, observed agreement, n)."""
    n = len(pairs)
    if n == 0:
        return None, None, 0
    observed = sum(a == b for a, b in pairs) / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    expected = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    if expected == 1:
        return None, observed, n  # both raters used one category throughout: kappa undefined
    return (observed - expected) / (1 - expected), observed, n


def combine(item_ids, first, second, adjudicated):
    """Final label per item. Disagreements without adjudication become UNSURE and are counted."""
    final, info = {}, Counter()
    for iid in item_ids:
        a, b, j = first.get(iid), (second or {}).get(iid), (adjudicated or {}).get(iid)
        if j:
            final[iid] = j
            info["adjudicated"] += 1
        elif a and b:
            if a["verdict"] == b["verdict"]:
                tag = a["tag"] or b["tag"]
                if a["tag"] and b["tag"] and a["tag"] != b["tag"]:
                    info["tag_differs"] += 1
                final[iid] = {"verdict": a["verdict"], "tag": a["tag"] or tag, "notes": a["notes"]}
                info["agreed"] += 1
            else:
                final[iid] = {"verdict": "UNSURE", "tag": "", "notes": "raters disagree"}
                info["disagreed_unresolved"] += 1
        elif a or b:
            final[iid] = a or b
            info["single_rater"] += 1
        else:
            info["unlabelled"] += 1
    return final, info


# --- estimation ---------------------------------------------------------------


def make_tally(items, final, variant=None):
    """Counter of TP/FP/UNSURE per (smell, stratum), optionally recoding one smell's tags to FP."""
    tally = {}
    for it in items:
        lab = final.get(it["item_id"])
        if lab is None:
            continue
        verdict = lab["verdict"]
        if variant and it["smell"] == variant[0] and verdict == "TP" and lab["tag"] in variant[1]:
            verdict = "FP"
        tally.setdefault((it["smell"], it["stratum"]), Counter())[verdict] += 1
    return tally


def stratum_truth(strata, tally, draw=None):
    """[(row, N, T)] with T the estimated number of true smells in the stratum.

    Judged sites are known exactly. The rest of the stratum is assumed to be true at rate p, taken
    as tp/(tp+fp) or, when ``draw`` is given, a Beta draw for it. A fully judged stratum has no spread.
    """
    out = []
    for row in strata:
        t = tally.get((row["smell"], row["stratum"]), Counter())
        tp, fp = t["TP"], t["FP"]
        judged = tp + fp
        if row["N"] == 0:
            out.append((row, 0, 0.0))
            continue
        if judged == 0:
            raise ValueError(f"stratum {row['smell']}/{row['stratum']} has no TP/FP labels (all unsure or unlabelled)")
        rest = row["N"] - judged
        p = draw.betavariate(tp + 0.5, fp + 0.5) if (draw and rest > 0) else tp / judged
        out.append((row, row["N"], tp + rest * p))
    return out


def aggregate(truth, profiles):
    """{(scope, profile): metrics} for each smell and for ALL smells together."""
    res = {}
    for scope in sorted({r["smell"] for r, _, _ in truth}, key=SMELL_ORDER.index) + ["ALL"]:
        sel = [(r, n, t) for r, n, t in truth if scope == "ALL" or r["smell"] == scope]
        pool_true = sum(t for _, _, t in sel)
        for prof in profiles:
            flagged = [(n, t) for r, n, t in sel if r["flags"][prof]]
            n_f, t_f = sum(n for n, _ in flagged), sum(t for _, t in flagged)
            prec = t_f / n_f if n_f else None
            rec = t_f / pool_true if pool_true else None
            f1 = 2 * prec * rec / (prec + rec) if prec and rec else (0.0 if prec is not None and rec is not None else None)
            res[(scope, prof)] = {"flagged": n_f, "est_true": t_f, "precision": prec, "recall": rec, "f1": f1,
                                  "pool_true": pool_true}
    return res


def bracket(point, lo, hi):
    """(lo, hi) widened to contain ``point``: draws from Beta(tp+.5, fp+.5) never reach 0 or 1, so when every
    judged item agrees the observed rate would otherwise sit just outside its own interval."""
    if point is None or lo is None:
        return lo, hi
    return min(lo, point), max(hi, point)


def quantile(sorted_values, q):
    if not sorted_values:
        return None
    pos = q * (len(sorted_values) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(sorted_values) - 1)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (pos - lo)


def score(strata, profiles, tally, draws=2000, seed=834):
    """Point estimates plus 95% intervals for each (scope, profile)."""
    point = aggregate(stratum_truth(strata, tally), profiles)
    rng = random.Random(seed)
    samples = {k: {"precision": [], "recall": [], "est_true": [], "f1": []} for k in point}
    for _ in range(draws):
        sim = aggregate(stratum_truth(strata, tally, rng), profiles)
        for k, m in sim.items():
            for name in samples[k]:
                if m[name] is not None:
                    samples[k][name].append(m[name])
    for k, m in point.items():
        for name in ("precision", "recall", "est_true", "f1"):
            vals = sorted(samples[k][name])
            m[name + "_ci"] = bracket(m[name], quantile(vals, 0.025), quantile(vals, 0.975)) if vals else (None, None)
    return point


# --- output -------------------------------------------------------------------


def pct(x):
    return "  -  " if x is None else f"{100 * x:5.1f}"


def ci(c):
    return "(  -  ,  -  )" if c[0] is None else f"({100 * c[0]:4.0f},{100 * c[1]:4.0f})"


def print_results(title, result, profiles):
    print(f"\n{title}")
    print(f"{'smell':10} {'rule set':11} {'flagged':>7} {'est.true':>9} {'precision %':>12} {'':14} {'recall %':>9} {'':14} {'F1 %':>6}")
    for (scope, prof), m in result.items():
        print(f"{scope:10} {prof:11} {m['flagged']:7d} {m['est_true']:9.0f} {pct(m['precision']):>12} {ci(m['precision_ci']):14} "
              f"{pct(m['recall']):>9} {ci(m['recall_ci']):14} {pct(m['f1']):>6}")


def print_strata(strata, tally):
    print("\nPer stratum (judged sites; UNSURE left out of p)")
    print(f"{'smell':10} {'stratum':28} {'N':>6} {'n':>4} {'TP':>4} {'FP':>4} {'UNS':>4} {'p %':>6}")
    for row in strata:
        t = tally.get((row["smell"], row["stratum"]), Counter())
        judged = t["TP"] + t["FP"]
        p = f"{100 * t['TP'] / judged:6.0f}" if judged else "     -"
        print(f"{row['smell']:10} {row['stratum']:28} {row['N']:6d} {row['n']:4d} {t['TP']:4d} {t['FP']:4d} {t['UNSURE']:4d} {p}")


def write_results(path: Path, blocks):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["variant", "smell", "rule_set", "flagged", "est_true", "est_true_lo", "est_true_hi",
                    "precision", "precision_lo", "precision_hi", "recall", "recall_lo", "recall_hi", "f1"])
        for variant, result in blocks:
            for (scope, prof), m in result.items():
                row = [variant, scope, prof, m["flagged"], m["est_true"], *m["est_true_ci"], m["precision"],
                       *m["precision_ci"], m["recall"], *m["recall_ci"], m["f1"]]
                w.writerow(["" if v is None else (f"{v:.6g}" if isinstance(v, float) else v) for v in row])


def write_disagreements(path: Path, items, first, second):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["item_id", "smell", "path", "line", "text", "verdict_1", "tag_1", "verdict_2", "tag_2", "notes_1", "notes_2"])
        n = 0
        for it in items:
            a, b = first.get(it["item_id"]), second.get(it["item_id"])
            if a and b and a["verdict"] != b["verdict"]:
                w.writerow([it["item_id"], it["smell"], it["path"], it["line"], it["text"], a["verdict"], a["tag"],
                            b["verdict"], b["tag"], a["notes"], b["notes"]])
                n += 1
    return n


# --- terraform part -----------------------------------------------------------


def tf_strata_rows(rows):
    """Terraform-part strata from the ``strata.csv`` rows of the terraform part."""
    return [{"rule": r["smell"], "family": r["family"], "title": r["title"], "N": int(r["N"]), "n": int(r["n"])} for r in rows]


def tf_tally(items, final):
    """{rule: Counter of TP/FP/UNSURE} and {(rule, verdict): Counter of tags}."""
    tally, tags = {}, {}
    for it in items:
        lab = final.get(it["item_id"])
        if lab is None:
            continue
        tally.setdefault(it["rule"], Counter())[lab["verdict"]] += 1
        if lab["tag"]:
            tags.setdefault((it["rule"], lab["verdict"]), Counter())[lab["tag"]] += 1
    return tally, tags


def tf_truth(strata, tally, draw=None):
    """[(row, T)] with T the estimated number of repositories where the rule is right."""
    out = []
    for row in strata:
        t = tally.get(row["rule"], Counter())
        tp, fp = t["TP"], t["FP"]
        judged = tp + fp
        if row["N"] == 0:
            out.append((row, 0.0))
            continue
        if judged == 0:
            raise ValueError(f"rule {row['rule']} has no TP/FP labels (all unsure or unlabelled)")
        rest = row["N"] - judged
        p = draw.betavariate(tp + 0.5, fp + 0.5) if (draw and rest > 0) else tp / judged
        out.append((row, tp + rest * p))
    return out


def tf_scopes(rows_t):
    """{scope: (N, T)} for every rule, every family and ALL."""
    res = {}
    for row, t in rows_t:
        for key in (("rule", row["rule"]), ("family", row["family"]), ("all", "ALL")):
            n0, t0 = res.get(key, (0, 0.0))
            res[key] = (n0 + row["N"], t0 + t)
    return res


Z95 = 1.959964


def wilson(p, n, z=Z95):
    """Wilson score interval for a rate ``p`` seen on ``n`` (effective) observations."""
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(max(p * (1 - p), 0.0) / n + z * z / (4 * n * n)) / d
    return max(0.0, centre - half), min(1.0, centre + half)


def tf_pooled_ci(strata, tally):
    """{("family", f) or ("all", "ALL"): (lo, hi)}: design-based intervals for the pooled precision (see the docstring).

    The pool is a stratified sample, one stratum per rule. The estimated total of true repositories in a rule is
    N * p_hat, with variance N^2 (1 - m/N) q (1 - q) / m for m judged repositories (q is p smoothed so that a rule
    with no failures still has spread). The rate's variance gives an effective sample size, and the Wilson interval
    at that size always contains the pooled estimate, also when every judged repository is true.
    """
    acc = {}
    for row in strata:
        n_pop = row["N"]
        if not n_pop:
            continue
        t = tally.get(row["rule"], Counter())
        tp, m = t["TP"], t["TP"] + t["FP"]
        if m == 0:
            raise ValueError(f"rule {row['rule']} has no TP/FP labels (all unsure or unlabelled)")
        q = (tp + 0.5) / (m + 1)
        total = tp + (n_pop - m) * tp / m                       # the estimate, as in tf_truth
        smooth = tp + (n_pop - m) * q                           # the same with the smoothed rate, for n_eff
        var = n_pop * n_pop * max(1 - m / n_pop, 0.0) * q * (1 - q) / m
        for key in (("family", row["family"]), ("all", "ALL")):
            a = acc.setdefault(key, [0, 0.0, 0.0, 0.0])
            a[0] += n_pop
            a[1] += total
            a[2] += smooth
            a[3] += var
    out = {}
    for key, (n_pop, total, smooth, var) in acc.items():
        rate = total / n_pop
        if var == 0:                                            # every rule judged in full: nothing was sampled
            out[key] = (rate, rate)
            continue
        q = smooth / n_pop
        n_eff = q * (1 - q) * n_pop * n_pop / var
        out[key] = bracket(rate, *wilson(rate, n_eff))
    return out


def tf_score(strata, tally, draws=2000, seed=834):
    """Point estimates for every rule, family and ALL; posterior-draw intervals for the rules, design-based
    intervals (``tf_pooled_ci``) for the pooled rows."""
    point = {k: {"N": n, "est_true": t, "precision": t / n if n else None} for k, (n, t) in tf_scopes(tf_truth(strata, tally)).items()}
    rng = random.Random(seed)
    samples = {k: [] for k in point if k[0] == "rule"}
    for _ in range(draws):
        for row, t in tf_truth(strata, tally, rng):
            if row["N"]:
                samples[("rule", row["rule"])].append(t / row["N"])
    for k, vals in samples.items():
        vals.sort()
        point[k]["lo"], point[k]["hi"] = bracket(point[k]["precision"], quantile(vals, 0.025), quantile(vals, 0.975))
    pooled = tf_pooled_ci(strata, tally)
    for k, m in point.items():
        if k[0] != "rule":
            m["lo"], m["hi"] = pooled.get(k, (None, None))
    return point


def fmt_pct(x):
    return "  -  " if x is None else f"{100 * x:5.1f}"


def fmt_ci(lo, hi):
    return "(  -  ,  -  )" if lo is None else f"({100 * lo:4.0f},{100 * hi:4.0f})"


def tag_text(counter):
    return ", ".join(f"{k} {v}" for k, v in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))) if counter else ""


def tf_print(strata, tally, tags, result):
    print(f"\n{'rule':42} {'N':>5} {'n':>3} {'TP':>3} {'FP':>3} {'UNS':>3} {'precision %':>11} {'95% interval':14}  tags")
    for row in strata:
        t = tally.get(row["rule"], Counter())
        m = result[("rule", row["rule"])]
        note = tag_text(tags.get((row["rule"], "TP"), Counter()))
        fp_note = tag_text(tags.get((row["rule"], "FP"), Counter()))
        extra = "; ".join(x for x in (note and f"Yes: {note}", fp_note and f"No: {fp_note}") if x)
        print(f"{row['rule']:42} {row['N']:5d} {row['n']:3d} {t['TP']:3d} {t['FP']:3d} {t['UNSURE']:3d} "
              f"{fmt_pct(m['precision']):>11} {fmt_ci(m['lo'], m['hi']):14}  {extra}")
    print(f"\n{'family / overall':42} {'N':>5} {'precision %':>11} {'95% interval':14}")
    for key in sorted((k for k in result if k[0] == "family"), key=lambda k: k[1]):
        m = result[key]
        print(f"{key[1]:42} {m['N']:5d} {fmt_pct(m['precision']):>11} {fmt_ci(m['lo'], m['hi']):14}")
    m = result[("all", "ALL")]
    print(f"{'ALL RULES (repository-rule pairs)':42} {m['N']:5d} {fmt_pct(m['precision']):>11} {fmt_ci(m['lo'], m['hi']):14}")


def tf_write(path: Path, strata, tally, result):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["kind", "scope", "N", "n", "tp", "fp", "unsure", "est_true", "precision", "lo", "hi"])
        by_rule = {r["rule"]: r for r in strata}
        for (kind, scope), m in result.items():
            t = tally.get(scope, Counter()) if kind == "rule" else Counter()
            n = by_rule[scope]["n"] if kind == "rule" else ""
            vals = [m["est_true"], m["precision"], m["lo"], m["hi"]]
            w.writerow([kind, scope, m["N"], n, t["TP"], t["FP"], t["UNSURE"]] + ["" if v is None else f"{v:.6g}" for v in vals])


# --- command line -------------------------------------------------------------


def main_blocks_shared(items, strata_rows, final, args):
    """Score and print the shared smells; returns the blocks for the CSV."""
    strata, profiles = load_strata(strata_rows)
    blocks = [("as labelled", score(strata, profiles, make_tally(items, final), args.draws, args.seed))]
    for name, variant in VARIANTS.items():
        blocks.append((name, score(strata, profiles, make_tally(items, final, variant), args.draws, args.seed)))
    print("\n=== Shared smells ===")
    print_results("As labelled", blocks[0][1], profiles)
    for name, result in blocks[1:]:
        scope = VARIANTS[name][0]
        print_results(f"Variant, for reference only: {name} (smell {scope} only; other rows are unchanged from above)",
                      {k: v for k, v in result.items() if k[0] == scope}, profiles)
    if not args.no_strata:
        print_strata(strata, make_tally(items, final))
    print("\nRecall is relative to the pool of flagged sites plus cue-only candidates, so it is an upper bound on true recall.")
    return blocks


def main_terraform(items, strata_rows, final, args):
    """Score and print the Terraform rules; returns (strata, tally, result) for the CSV."""
    rule_items = [{**it, "rule": it["smell"]} for it in items]
    strata = tf_strata_rows(strata_rows)
    tally, tags = tf_tally(rule_items, final)
    if args.allow_partial:
        strata = [r for r in strata if r["rule"] in tally]
    result = tf_score(strata, tally, args.draws, args.seed)
    print("\n=== Terraform rules ===")
    tf_print(strata, tally, tags, result)
    print("Precision is per repository-rule pair; it says nothing about instances the rules miss.")
    return strata, tally, result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Score the smell rules against hand labels (shared smells and Terraform rules)")
    ap.add_argument("--oracle-dir", type=Path, default=Path("oracle"))
    ap.add_argument("--labels", type=Path, nargs="+", required=True, help="one or two label CSVs from label.html")
    ap.add_argument("--part", choices=("both",) + PARTS, default="both", help="score one part of the oracle (default: both)")
    ap.add_argument("--adjudicated", type=Path, help="labels that settle disagreements between two raters")
    ap.add_argument("--disagreements", type=Path, help="write the items two raters disagreed on")
    ap.add_argument("--out-dir", type=Path, help="write the results as results_shared.csv and results_terraform.csv here")
    ap.add_argument("--draws", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=834)
    ap.add_argument("--allow-partial", action="store_true", help="score even if some items have no label")
    ap.add_argument("--no-strata", action="store_true", help="skip the per-stratum table of the shared smells")
    args = ap.parse_args(argv)

    if len(args.labels) > 2:
        print("error: at most two label files", file=sys.stderr)
        return 2
    try:
        every_item = read_csv(args.oracle_dir / "items.csv")
        every_stratum = read_csv(args.oracle_dir / "strata.csv")
        every_item[0]["part"], every_stratum[0]["part"]
    except (OSError, KeyError, IndexError) as exc:
        print(f"error: cannot read the oracle files in {args.oracle_dir}: {exc}", file=sys.stderr)
        return 2
    parts = PARTS if args.part == "both" else (args.part,)
    items = [it for it in every_item if it["part"] in parts]
    known = {it["item_id"] for it in every_item}       # labels for the other part are accepted and ignored
    ids = {it["item_id"] for it in items}
    try:
        first = load_labels(args.labels[0], known)
        second = load_labels(args.labels[1], known) if len(args.labels) == 2 else None
        adjudicated = load_labels(args.adjudicated, known) if args.adjudicated else None
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    first = {i: v for i, v in first.items() if i in ids}
    second = {i: v for i, v in second.items() if i in ids} if second is not None else None
    adjudicated = {i: v for i, v in adjudicated.items() if i in ids} if adjudicated is not None else None

    print(f"items in sample: {len(items)} ({', '.join(f'{p} {sum(it['part'] == p for it in items)}' for p in parts)}); "
          f"labelled by rater 1: {len(first)}" + (f", rater 2: {len(second)}" if second is not None else ""))
    if second is not None:
        pairs = [(first[i]["verdict"], second[i]["verdict"]) for i in ids if i in first and i in second]
        decided = [(a, b) for a, b in pairs if a != "UNSURE" and b != "UNSURE"]
        kappa, observed, n = cohen_kappa(decided)
        print(f"agreement on {len(pairs)} items both labelled: {sum(a == b for a, b in pairs)} equal")
        if kappa is None:
            print(f"Cohen's kappa (TP/FP only, n={n}): undefined" + (f"; observed agreement {observed:.2f}" if observed is not None else ""))
        else:
            print(f"Cohen's kappa (TP/FP only, n={n}): {kappa:.2f}; observed agreement {observed:.2f}")
        if args.disagreements:
            print(f"wrote {write_disagreements(args.disagreements, items, first, second)} disagreements to {args.disagreements}")
    final, info = combine([it["item_id"] for it in items], first, second, adjudicated)
    if info:
        print("labels used: " + ", ".join(f"{k}={v}" for k, v in sorted(info.items())))
    missing = {p: sum(1 for it in items if it["part"] == p and it["item_id"] not in final) for p in parts}
    if any(missing.values()) and not args.allow_partial:
        detail = ", ".join(f"{p} {n}" for p, n in missing.items() if n)
        print(f"error: items without a label ({detail}); finish labelling, score one part with --part, or pass --allow-partial",
              file=sys.stderr)
        return 2
    if info["disagreed_unresolved"]:
        print(f"note: {info['disagreed_unresolved']} disagreements are treated as UNSURE (left out); pass --adjudicated to settle them")

    wrote, scored = [], []
    try:
        for part in parts:
            part_items = [it for it in items if it["part"] == part]
            part_strata = [r for r in every_stratum if r["part"] == part]
            if not any(it["item_id"] in final for it in part_items):
                print(f"\nnote: no labels for the {part} part; skipped")
                continue
            scored.append(part)
            if part == "shared":
                blocks = main_blocks_shared(part_items, part_strata, final, args)
                if args.out_dir:
                    args.out_dir.mkdir(parents=True, exist_ok=True)
                    write_results(args.out_dir / "results_shared.csv", blocks)
                    wrote.append(args.out_dir / "results_shared.csv")
            else:
                strata, tally, result = main_terraform(part_items, part_strata, final, args)
                if args.out_dir:
                    args.out_dir.mkdir(parents=True, exist_ok=True)
                    tf_write(args.out_dir / "results_terraform.csv", strata, tally, result)
                    wrote.append(args.out_dir / "results_terraform.csv")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    posterior = f"posterior intervals from {args.draws} draws (seed {args.seed})"
    if "terraform" in scored:
        print(f"\nIntervals: 95%. {'Shared smells and single' if 'shared' in scored else 'Single'} Terraform rules: {posterior}; "
              "family and overall rows: design-based (docs/ORACLE.md).")
    elif scored:
        print(f"\nIntervals: 95% {posterior}.")
    for path in wrote:
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
