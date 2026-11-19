#!/usr/bin/env python3
"""Score the Terraform-specific rules against hand labels (sample built by make_tf_oracle.py).

Input: ``oracle_tf/items.csv`` and ``strata.csv`` plus one or two label files exported from ``label.html``
(item_id, rater, verdict, tag, notes, timestamp). Standard library only.

For each rule the pool is the N repositories where the rule flags an explicit insecure setting. A random n
of them were judged, one flagged instance each, with tp true and fp false among the judged (UNSURE left
out). The rule's precision is the share of its N repositories where the flagged instance is really insecure:

    p = tp / (tp + fp)        T = tp + (N - judged) * p        precision = T / N

A rule judged in full has no sampling error. Otherwise p is drawn from Beta(tp + 0.5, fp + 0.5), which stays
honest when every judged item is true or false, and the interval is the 2.5% and 97.5% points of the
resulting precision. Family and overall rows pool the rules by repository-rule pairs (sum T / sum N). The
estimates describe repositories, not instances, and say nothing about what the rules miss.

    python3 -I scripts/score_tf_oracle.py --oracle-dir oracle_tf --labels labels_ab.csv [labels_cd.csv]
"""

from __future__ import annotations

import argparse
import csv
import random
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import score_oracle as so  # noqa: E402


def tally_labels(items, final):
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


def truth(strata, tally, draw=None):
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


def scopes(rows_t):
    """{scope: (N, T)} for every rule, every family and ALL."""
    res = {}
    for row, t in rows_t:
        for key in (("rule", row["rule"]), ("family", row["family"]), ("all", "ALL")):
            n0, t0 = res.get(key, (0, 0.0))
            res[key] = (n0 + row["N"], t0 + t)
    return res


def score(strata, tally, draws=2000, seed=834):
    point = {k: {"N": n, "est_true": t, "precision": t / n if n else None} for k, (n, t) in scopes(truth(strata, tally)).items()}
    rng = random.Random(seed)
    samples = {k: [] for k in point}
    for _ in range(draws):
        for k, (n, t) in scopes(truth(strata, tally, rng)).items():
            if n:
                samples[k].append(t / n)
    for k, m in point.items():
        vals = sorted(samples[k])
        m["lo"], m["hi"] = so.quantile(vals, 0.025), so.quantile(vals, 0.975)
    return point


def fmt_pct(x):
    return "  -  " if x is None else f"{100 * x:5.1f}"


def fmt_ci(lo, hi):
    return "(  -  ,  -  )" if lo is None else f"({100 * lo:4.0f},{100 * hi:4.0f})"


def tag_text(counter):
    return ", ".join(f"{k} {v}" for k, v in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))) if counter else ""


def print_results(strata, tally, tags, result):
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


def write_results(path: Path, strata, tally, result):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["kind", "scope", "N", "n", "tp", "fp", "unsure", "est_true", "precision", "lo", "hi"])
        by_rule = {r["rule"]: r for r in strata}
        for (kind, scope), m in result.items():
            t = tally.get(scope, Counter()) if kind == "rule" else Counter()
            n = by_rule[scope]["n"] if kind == "rule" else ""
            vals = [m["est_true"], m["precision"], m["lo"], m["hi"]]
            w.writerow([kind, scope, m["N"], n, t["TP"], t["FP"], t["UNSURE"]] + ["" if v is None else f"{v:.6g}" for v in vals])


def load_strata(path: Path):
    return [{"rule": r["rule"], "family": r["family"], "title": r["title"], "N": int(r["N"]), "n": int(r["n"])}
            for r in so.read_csv(path)]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Score the Terraform-specific rules against hand labels")
    ap.add_argument("--oracle-dir", type=Path, default=Path("oracle_tf"))
    ap.add_argument("--labels", type=Path, nargs="+", required=True, help="one or two label CSVs from label.html")
    ap.add_argument("--adjudicated", type=Path, help="labels that settle disagreements between two raters")
    ap.add_argument("--disagreements", type=Path, help="write the items two raters disagreed on")
    ap.add_argument("--out-csv", type=Path, help="write all results as CSV")
    ap.add_argument("--draws", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=834)
    ap.add_argument("--allow-partial", action="store_true", help="score even if some items have no label")
    args = ap.parse_args(argv)

    if len(args.labels) > 2:
        print("error: at most two label files", file=sys.stderr)
        return 2
    try:
        items = so.read_csv(args.oracle_dir / "items.csv")
        strata = load_strata(args.oracle_dir / "strata.csv")
    except (OSError, KeyError, IndexError, ValueError) as exc:
        print(f"error: cannot read the oracle files in {args.oracle_dir}: {exc}", file=sys.stderr)
        return 2
    ids = {it["item_id"] for it in items}
    try:
        first = so.load_labels(args.labels[0], ids)
        second = so.load_labels(args.labels[1], ids) if len(args.labels) == 2 else None
        adjudicated = so.load_labels(args.adjudicated, ids) if args.adjudicated else None
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"items in sample: {len(items)}; labelled by rater 1: {len(first)}" + (f", rater 2: {len(second)}" if second is not None else ""))
    if second is not None:
        pairs = [(first[i]["verdict"], second[i]["verdict"]) for i in ids if i in first and i in second]
        decided = [(a, b) for a, b in pairs if a != "UNSURE" and b != "UNSURE"]
        kappa, observed, n = so.cohen_kappa(decided)
        print(f"agreement on {len(pairs)} items both labelled: {sum(a == b for a, b in pairs)} equal")
        if kappa is None:
            print(f"Cohen's kappa (TP/FP only, n={n}): undefined" + (f"; observed agreement {observed:.2f}" if observed is not None else ""))
        else:
            print(f"Cohen's kappa (TP/FP only, n={n}): {kappa:.2f}; observed agreement {observed:.2f}")
        if args.disagreements:
            rows = [it | {"smell": it["rule"], "text": it["resource"]} for it in items]
            print(f"wrote {so.write_disagreements(args.disagreements, rows, first, second)} disagreements to {args.disagreements}")
    final, info = so.combine([it["item_id"] for it in items], first, second, adjudicated)
    if info:
        print("labels used: " + ", ".join(f"{k}={v}" for k, v in sorted(info.items())))
    if info["unlabelled"] and not args.allow_partial:
        print(f"error: {info['unlabelled']} items have no label; finish labelling or pass --allow-partial", file=sys.stderr)
        return 2
    if info["disagreed_unresolved"]:
        print(f"note: {info['disagreed_unresolved']} disagreements are treated as UNSURE (left out); pass --adjudicated to settle them")

    tally, tags = tally_labels(items, final)
    if args.allow_partial:
        strata = [r for r in strata if r["rule"] in tally]
    try:
        result = score(strata, tally, args.draws, args.seed)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print_results(strata, tally, tags, result)
    print(f"\nIntervals: 95% posterior intervals from {args.draws} draws (seed {args.seed}). Precision is per repository-rule pair; "
          "it says nothing about instances the rules miss.")
    if args.out_csv:
        write_results(args.out_csv, strata, tally, result)
        print(f"wrote {args.out_csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
