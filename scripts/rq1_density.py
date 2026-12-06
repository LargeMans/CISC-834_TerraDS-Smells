#!/usr/bin/env python3
"""RQ1: the density of the five shared smells in Terraform, raw and corrected with the hand-labelled oracle,
beside the Ansible and Chef baselines. Standard library only.

    python3 -I scripts/rq1_density.py --prefix smellsList/full --exclude repoList/excluded_repos.csv \\
        --oracle-dir oracle --labels oracle/labels_LC.csv --baselines baselines [--csv-out oracle/results/rq1_density.csv]

*Raw density* is occurrences per 1,000 non-blank lines of the parsed files of the kept repositories (the figures
of docs/FULL_RUN.md, read from the per-file CSVs of scripts/detect_archive.py). *Corrected density* is the raw
density times the oracle's precision for that smell and rule set. The full run is a census, so the only
uncertainty is the oracle's sampling error; the interval is the 95% range of that product over the same
posterior draws as score_oracle.py (seed 834). *With unflagged candidates* multiplies by precision / recall
instead, which counts the real smells among the cue-only near-misses as well; recall is relative to the candidate
pool, so that figure is a lower bound on the real density, and it counts smells (`::/0`, a bare `*`) that the
original study's rules do not look for, so it is not the number to put next to the baselines.

The baselines (baselines/) are the GitHub and OpenStack datasets of Rahman et al., arXiv 1907.07159. Their density
is occurrences / lines of code from the paper's own tables; the paper does not say how it counts lines.
"""

from __future__ import annotations

import argparse
import csv
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import score_oracle as so  # noqa: E402
import shared_smell_report as sr  # noqa: E402
import smell_statistics as ss  # noqa: E402

SMELLS = [("secret", "HARD_CODE_SECR", "Hard-coded secret"), ("http", "HTTP_USAG", "Use of HTTP without TLS"),
          ("ip", "BIND_USAG", "Unrestricted address"), ("comment", "SUSP_COMM", "Suspicious comment"),
          ("integrity", "INTE_CHCK", "No integrity check")]
KEYS = [k for k, _, _ in SMELLS]
NAME = {k: n for k, _, n in SMELLS}
PROFILES = ("adapted", "paper")
NO_ADDRESS = "NOIP"  # the five smells without the unrestricted address


# --- the full run -------------------------------------------------------------


def parsed_rows(path: Path, excluded: set[str]):
    """Parsed files outside the excluded repositories, one row at a time (the CSVs are large)."""
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row["PARSE_OK"] == "True" and row["REPO_ID"] not in excluded:
                yield row


def full_run(prefix: Path, excluded: set[str]):
    """{profile: ss.compute(...)} for the rule sets used here."""
    return {p: ss.compute(parsed_rows(prefix.with_name(f"{prefix.name}_{p}.csv"), excluded)) for p in PROFILES}


def raw_density(stats):
    """{profile: {smell: occurrences per KLOC of non-blank lines}}."""
    return {p: {k: ss.per_kloc(s["occurrences"][col], s["nonblank"]) for k, col, _ in SMELLS} for p, s in stats.items()}


# --- the oracle ---------------------------------------------------------------


def load_oracle(oracle_dir: Path, label_paths):
    """(strata, profiles, tally) of the shared part from the label file(s); refuses unlabelled shared items."""
    items_all = so.read_csv(oracle_dir / "items.csv")
    items = [r for r in items_all if r["part"] == "shared"]
    strata_rows = [r for r in so.read_csv(oracle_dir / "strata.csv") if r["part"] == "shared"]
    known = {r["item_id"] for r in items_all}
    first = so.load_labels(label_paths[0], known)
    second = so.load_labels(label_paths[1], known) if len(label_paths) > 1 else None
    final, _ = so.combine([r["item_id"] for r in items], first, second, None)
    missing = [r["item_id"] for r in items if r["item_id"] not in final]
    if missing:
        raise ValueError(f"{len(missing)} shared items have no label, e.g. {missing[:3]}; score a finished label file")
    strata, profiles = so.load_strata(strata_rows)
    return strata, profiles, so.make_tally(items, final)


def derive(agg, raw, profiles):
    """{(profile, smell or "ALL"): {...}} from one aggregate() result (the point estimate or one posterior draw)."""
    out = {}
    for prof in profiles:
        if prof not in raw:
            continue
        sums = {"ALL": [0.0, 0.0, 0.0], NO_ADDRESS: [0.0, 0.0, 0.0]}
        for s in KEYS:
            m, d = agg[(s, prof)], raw[prof][s]
            p, r = m["precision"], m["recall"]
            corrected = d * p if p is not None else 0.0
            with_misses = d * p / r if p is not None and r else 0.0
            out[(prof, s)] = {"precision": p, "recall": r, "corrected": corrected, "with_misses": with_misses}
            for scope in ("ALL", NO_ADDRESS):
                if scope == "ALL" or s != "ip":
                    sums[scope] = [a + b for a, b in zip(sums[scope], (d, corrected, with_misses))]
        for scope, (sum_raw, sum_corr, sum_miss) in sums.items():
            # precision of a total is weighted by the full run's counts (the oracle's own ALL row is weighted by its pool)
            out[(prof, scope)] = {"precision": sum_corr / sum_raw if sum_raw else None, "recall": None,
                                  "corrected": sum_corr, "with_misses": sum_miss}
    return out


def correction(strata, profiles, tally, raw, draws=2000, seed=834):
    """Point estimates and 95% intervals of precision, recall, corrected density and density with unflagged candidates."""
    point = derive(so.aggregate(so.stratum_truth(strata, tally), profiles), raw, profiles)
    rng = random.Random(seed)
    samples = {k: {name: [] for name in m} for k, m in point.items()}
    for _ in range(draws):
        sim = derive(so.aggregate(so.stratum_truth(strata, tally, rng), profiles), raw, profiles)
        for k, m in sim.items():
            for name, v in m.items():
                if v is not None:
                    samples[k][name].append(v)
    for k, m in point.items():
        for name in list(m):
            vals = sorted(samples[k][name])
            m[name + "_ci"] = so.bracket(m[name], so.quantile(vals, 0.025), so.quantile(vals, 0.975)) if vals and m[name] is not None else (None, None)
    return point


# --- baselines ----------------------------------------------------------------


def read_baselines(directory: Path):
    """({(language, dataset): sizes}, {(language, dataset, smell): {occurrences, per_kloc, pct_scripts}})."""
    sizes = {(r["language"], r["dataset"]): {k: int(r[k]) for k in ("repos", "scripts", "loc")}
             for r in so.read_csv(directory / "ansible_chef_datasets.csv")}
    smells = {}
    for r in so.read_csv(directory / "ansible_chef_smells.csv"):
        loc = sizes[(r["language"], r["dataset"])]["loc"]
        smells[(r["language"], r["dataset"], r["smell"])] = {
            "occurrences": int(r["occurrences"]), "per_kloc": 1000 * int(r["occurrences"]) / loc, "pct_scripts": float(r["pct_scripts"])}
    return sizes, smells


def baseline_total(sizes, smells, language, dataset):
    """(occurrences, per KLOC) of the five shared smells in one baseline dataset."""
    occ = sum(smells[(language, dataset, k)]["occurrences"] for k in KEYS)
    return occ, 1000 * occ / sizes[(language, dataset)]["loc"]


# --- output -------------------------------------------------------------------


def num(x, nd=2):
    return "-" if x is None else f"{x:.{nd}f}"


def rng_text(c, nd=2, scale=1.0):
    return "" if c is None or c[0] is None else f" ({c[0] * scale:.{nd}f}-{c[1] * scale:.{nd}f})"


def pct_text(m, name):
    v = m[name]
    return "-" if v is None else f"{100 * v:.1f}%{rng_text(m[name + '_ci'], 0, 100)}"


def table_profile(profile, stats, raw, corr):
    s = stats[profile]
    lines = [f"| Smell | Occurrences | Per KLOC | Precision | Corrected per KLOC | Recall in pool | With unflagged candidates per KLOC |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    for k, col, name in SMELLS + [("ALL", "TOTAL", "**Five smells**")]:
        occ = s["occurrences"][col] if k != "ALL" else sum(s["occurrences"][c] for _, c, _ in SMELLS)
        d = raw[profile][k] if k != "ALL" else sum(raw[profile].values())
        m = corr[(profile, k)]
        lines.append(f"| {name} | {occ:,} | {d:.2f} | {pct_text(m, 'precision')} | {num(m['corrected'])}{rng_text(m['corrected_ci'])} | "
                     f"{pct_text(m, 'recall') if m['recall'] is not None else '-'} | {num(m['with_misses'])}{rng_text(m['with_misses_ci'])} |")
    return "\n".join(lines)


def table_compare(profile, stats, raw, corr, sizes, smells, dataset):
    s = stats[profile]
    lines = [f"| Smell | Terraform | Terraform, corrected | Ansible | Chef | Terraform / Ansible | Terraform / Chef | "
             f"Files with it (Terraform) | Scripts with it (Ansible) | Scripts with it (Chef) |",
             "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for k, col, name in SMELLS:
        a, c = smells[("ansible", dataset, k)], smells[("chef", dataset, k)]
        d, m = raw[profile][k], corr[(profile, k)]
        share = 100 * s["with_smell"][col] / s["files"]
        lines.append(f"| {name} | {d:.2f} | {m['corrected']:.2f}{rng_text(m['corrected_ci'])} | {a['per_kloc']:.2f} | {c['per_kloc']:.2f} | "
                     f"{d / a['per_kloc']:.2f}x | {d / c['per_kloc']:.2f}x | {share:.1f}% | {a['pct_scripts']:.1f}% | {c['pct_scripts']:.1f}% |")
    d, m = sum(raw[profile].values()), corr[(profile, "ALL")]
    _, ta = baseline_total(sizes, smells, "ansible", dataset)
    _, tc = baseline_total(sizes, smells, "chef", dataset)
    lines.append(f"| **Five smells** | {d:.2f} | {m['corrected']:.2f}{rng_text(m['corrected_ci'])} | {ta:.2f} | {tc:.2f} | "
                 f"{d / ta:.2f}x | {d / tc:.2f}x | {100 * s['with_smell']['TOTAL'] / s['files']:.1f}% | - | - |")
    return "\n".join(lines)


def table_no_address(raw, corr, sizes, smells):
    lines = ["| Rule set | Dataset | Terraform | Terraform, corrected | Ansible | Chef | Terraform / Ansible | Terraform / Chef |",
             "|---|---|---:|---:|---:|---:|---:|---:|"]
    for dataset in ("github", "openstack"):
        a = 1000 * sum(smells[("ansible", dataset, k)]["occurrences"] for k in KEYS if k != "ip") / sizes[("ansible", dataset)]["loc"]
        c = 1000 * sum(smells[("chef", dataset, k)]["occurrences"] for k in KEYS if k != "ip") / sizes[("chef", dataset)]["loc"]
        for profile in PROFILES:
            d, m = sum(v for k, v in raw[profile].items() if k != "ip"), corr[(profile, NO_ADDRESS)]
            lines.append(f"| {profile} | {dataset} | {d:.2f} | {m['corrected']:.2f}{rng_text(m['corrected_ci'])} | {a:.2f} | {c:.2f} | {d / a:.2f}x | {d / c:.2f}x |")
    return "\n".join(lines)


def order(values):
    return " > ".join(k for k, _ in sorted(values.items(), key=lambda kv: -kv[1]))


def write_csv(path: Path, stats, raw, corr):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["profile", "smell", "occurrences", "per_kloc", "precision", "precision_lo", "precision_hi", "corrected_per_kloc",
                    "corrected_lo", "corrected_hi", "recall", "recall_lo", "recall_hi", "with_unflagged_per_kloc", "with_unflagged_lo",
                    "with_unflagged_hi"])
        for (prof, smell), m in corr.items():
            keys = KEYS if smell == "ALL" else [k for k in KEYS if k != "ip"] if smell == NO_ADDRESS else [smell]
            col = {k: c for k, c, _ in SMELLS}
            occ = sum(stats[prof]["occurrences"][col[k]] for k in keys)
            d = sum(raw[prof][k] for k in keys)
            vals = [prof, smell, occ, d, m["precision"], *m["precision_ci"], m["corrected"], *m["corrected_ci"], m["recall"], *m["recall_ci"],
                    m["with_misses"], *m["with_misses_ci"]]
            w.writerow(["" if v is None else (f"{v:.6g}" if isinstance(v, float) else v) for v in vals])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--prefix", type=Path, default=Path("smellsList/full"))
    ap.add_argument("--exclude", type=Path, help="exclusion list (REPO_ID column)")
    ap.add_argument("--oracle-dir", type=Path, default=Path("oracle"))
    ap.add_argument("--labels", type=Path, nargs="+", required=True, help="label file of one rater, or of two")
    ap.add_argument("--baselines", type=Path, default=Path("baselines"))
    ap.add_argument("--draws", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=834)
    ap.add_argument("--csv-out", type=Path, help="write the corrected densities to this CSV")
    args = ap.parse_args(argv)
    if len(args.labels) > 2:
        print("error: give one or two label files", file=sys.stderr)
        return 2
    try:
        excluded = sr.read_excluded(args.exclude)
        stats = full_run(args.prefix, excluded)
        raw = raw_density(stats)
        strata, profiles, tally = load_oracle(args.oracle_dir, args.labels)
        sizes, smells = read_baselines(args.baselines)
        corr = correction(strata, profiles, tally, raw, args.draws, args.seed)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    a = stats["adapted"]
    print(f"Terraform, kept repositories: {a['files']:,} parsed files, {a['nonblank']:,} non-blank lines ({a['raw']:,} lines of any kind)"
          + (f"; {len(excluded):,} repositories left out" if excluded else "") + "\n")
    for profile, title in (("adapted", "Primary: `adapted` rule set"), ("paper", "Sensitivity: `paper` rule set")):
        print(f"### {title}\n")
        print(table_profile(profile, stats, raw, corr) + "\n")
    for dataset, title in (("github", "GitHub baselines (primary)"), ("openstack", "OpenStack baselines")):
        print(f"### Terraform (`adapted`) against the {title}\n")
        print(table_compare("adapted", stats, raw, corr, sizes, smells, dataset) + "\n")
        print(f"Order by density: Terraform {order(raw['adapted'])}; Ansible "
              f"{order({k: smells[('ansible', dataset, k)]['per_kloc'] for k in KEYS})}; Chef "
              f"{order({k: smells[('chef', dataset, k)]['per_kloc'] for k in KEYS})}.\n")
    five = sum(a["occurrences"][c] for _, c, _ in SMELLS)
    print(f"Per 1,000 lines of any kind (if the baselines count blank lines): Terraform five smells "
          f"{ss.per_kloc(five, a['raw']):.2f} (against {ss.per_kloc(five, a['nonblank']):.2f} per 1,000 non-blank lines).\n")
    print("### The five smells without the unrestricted address (the rule whose meaning differs most between the languages)\n")
    print(table_no_address(raw, corr, sizes, smells))
    print()
    print(f"Intervals: 95%, from the oracle's sampling error ({args.draws} draws, seed {args.seed}); the full run itself is a census.")
    if args.csv_out:
        args.csv_out.parent.mkdir(parents=True, exist_ok=True)
        write_csv(args.csv_out, stats, raw, corr)
        print(f"wrote {args.csv_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
