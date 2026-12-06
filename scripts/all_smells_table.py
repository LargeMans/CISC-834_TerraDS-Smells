#!/usr/bin/env python3
"""One table of every smell measured: the five shared with Ansible and Chef, and the Terraform-specific ones by
family. Standard library only; reads the outputs of the two whole-dataset runs and the oracle results.

    python3 -I scripts/all_smells_table.py --exclude repoList/excluded_repos.csv --labels oracle/labels_LC.csv \\
        [--csv-out oracle/results/all_smells.csv] > docs/ALL_SMELLS_table.md

Scope is the one used everywhere else: parsed files of the kept repositories, `adapted` rules for the shared smells,
explicit insecure settings only for the Terraform-specific rules (public-IP rules out). Density is occurrences per
1,000 non-blank lines of those parsed files, for both groups. The two groups count different things (a literal or
comment against a resource setting) and their precisions are for different units (a site against a repository-rule
pair), so the groups are subtotalled apart; the total row only adds the occurrences and the repositories.
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import rq1_density as rq1  # noqa: E402
import score_oracle as so  # noqa: E402
import shared_smell_report as sr  # noqa: E402
import tfspecific_tables as tft  # noqa: E402


def shared_pass(path: Path, excluded: set[str]):
    """Totals of one per-file CSV over parsed files of kept repositories: lines, occurrences and repositories per smell."""
    cols = {k: c for k, c, _ in rq1.SMELLS}
    out = {"nonblank": 0, "occ": {k: 0 for k in cols}, "repos": {k: set() for k in cols}, "any": set(), "parsed": set()}
    for row in rq1.parsed_rows(path, excluded):
        rid = row["REPO_ID"]
        out["nonblank"] += int(row["NONBLANK_LINES"])
        out["parsed"].add(rid)
        for k, c in cols.items():
            n = int(row[c])
            if n:
                out["occ"][k] += n
                out["repos"][k].add(rid)
                out["any"].add(rid)
    return out


def terraform_precision(results_csv: Path):
    """{family or 'ALL': (precision, lo, hi)} from the Terraform part of the oracle results."""
    out = {}
    for r in so.read_csv(results_csv):
        if r["kind"] in ("family", "all") and r["precision"] != "":
            out[r["scope"] if r["kind"] == "family" else "ALL"] = (float(r["precision"]), float(r["lo"]), float(r["hi"]))
    return out


def prec_text(p):
    if p is None:
        return "-"
    return f"{100 * p[0]:.0f}% ({100 * p[1]:.0f}-{100 * p[2]:.0f})"


def build(shared, tf_families, tf_precision, shared_precision, kloc, repos_total, union):
    """Table rows as dicts: group, name, rules, occurrences, per_kloc, repos, precision (tuple or None)."""
    rows = []
    for k, _, name in rq1.SMELLS:
        rows.append({"group": "shared", "name": name, "rules": None, "occ": shared["occ"][k], "repos": len(shared["repos"][k]),
                     "precision": shared_precision.get(k)})
    s_occ = sum(shared["occ"].values())
    rows.append({"group": "shared", "name": "All five shared smells", "rules": None, "occ": s_occ, "repos": len(shared["any"]),
                 "precision": shared_precision.get("ALL"), "total": True})
    for fam, d in tf_families.items():
        rows.append({"group": "terraform", "name": fam, "rules": d["rules"], "occ": d["occ"], "repos": len(d["repos"]),
                     "precision": tf_precision.get(fam)})
    t_occ = sum(d["occ"] for d in tf_families.values())
    t_repos = set().union(*[d["repos"] for d in tf_families.values()]) if tf_families else set()
    rows.append({"group": "terraform", "name": "All Terraform-specific smells", "rules": sum(d["rules"] for d in tf_families.values()),
                 "occ": t_occ, "repos": len(t_repos), "precision": tf_precision.get("ALL"), "total": True})
    rows.append({"group": "both", "name": "Everything", "rules": None, "occ": s_occ + t_occ, "repos": len(union), "precision": None, "total": True})
    for r in rows:
        r["per_kloc"] = r["occ"] / kloc
        r["repos_pct"] = 100 * r["repos"] / repos_total
    return rows


def markdown(rows, repos_total, lines, files_note=""):
    out = [f"| Group | Smell | Rules | Occurrences | Per KLOC | Repositories (of {repos_total:,}) | Precision (95%) |",
           "|---|---|---:|---:|---:|---:|---:|"]
    label = {"shared": "Shared with Ansible/Chef", "terraform": "Terraform-specific", "both": ""}
    last = None
    for r in rows:
        g = label[r["group"]] if r["group"] != last else ""
        last = r["group"]
        name = f"**{r['name']}**" if r.get("total") else r["name"]
        rules = "-" if r["rules"] is None else str(r["rules"])
        occ = f"**{r['occ']:,}**" if r.get("total") else f"{r['occ']:,}"
        out.append(f"| {g} | {name} | {rules} | {occ} | {r['per_kloc']:.3f} | {r['repos']:,} ({r['repos_pct']:.1f}%) | {prec_text(r['precision'])} |")
    return "\n".join(out)


def write_csv(path: Path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["group", "smell", "rules", "occurrences", "per_kloc", "repositories", "repositories_pct", "precision", "precision_lo", "precision_hi"])
        for r in rows:
            p = r["precision"] or ("", "", "")
            w.writerow([r["group"], r["name"], "" if r["rules"] is None else r["rules"], r["occ"], f"{r['per_kloc']:.6g}", r["repos"],
                        f"{r['repos_pct']:.4g}", *[f"{v:.6g}" if v != "" else "" for v in p]])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--prefix", type=Path, default=Path("smellsList/full"), help="shared-smell run (full_adapted.csv)")
    ap.add_argument("--tf-out", type=Path, default=Path("smellsList/full_tfspecific"), help="Terraform-specific run prefix")
    ap.add_argument("--exclude", type=Path, help="exclusion list (REPO_ID, CLASS)")
    ap.add_argument("--oracle-dir", type=Path, default=Path("oracle"))
    ap.add_argument("--labels", type=Path, nargs="+", required=True)
    ap.add_argument("--draws", type=int, default=2000)
    ap.add_argument("--csv-out", type=Path)
    args = ap.parse_args(argv)
    try:
        excluded_ids = sr.read_excluded(args.exclude)
        excluded_cls = tft.read_excluded(args.exclude)
        shared = shared_pass(args.prefix.with_name(f"{args.prefix.name}_adapted.csv"), excluded_ids)

        import json
        summary = json.loads(args.tf_out.with_name(args.tf_out.name + ".summary.json").read_text(encoding="utf-8"))
        skip = ("publicip.",)
        rules = {r["id"]: r for r in summary["rules"] if not r["id"].startswith(skip)}
        keep, _, fam_repos, _, repos_explicit, _ = tft.collect(args.tf_out, rules, skip, excluded_cls)
        families = {}
        for rid, r in rules.items():
            d = families.setdefault(r["family"], {"rules": 0, "occ": 0, "repos": fam_repos.get(r["family"], set())})
            d["rules"] += 1
            d["occ"] += keep[rid]["insecure"]

        strata, profiles, tally = rq1.load_oracle(args.oracle_dir, args.labels)
        raw = rq1.raw_density({"adapted": {"occurrences": {c: shared["occ"][k] for k, c, _ in rq1.SMELLS}, "nonblank": shared["nonblank"]}})
        corr = rq1.correction(strata, profiles, tally, raw, args.draws)
        shared_precision = {k: (m["precision"], *m["precision_ci"]) for (prof, k), m in corr.items() if prof == "adapted" and m["precision"] is not None}
        tf_precision = terraform_precision(args.oracle_dir / "results" / "results_terraform.csv")
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    kloc = shared["nonblank"] / 1000
    repos_total = len(shared["parsed"])
    union = shared["any"] | repos_explicit
    rows = build(shared, families, tf_precision, shared_precision, kloc, repos_total, union)
    print(f"Kept repositories with parsed files: {repos_total:,}; {shared['nonblank']:,} non-blank lines. "
          f"Shared smells: `adapted` rules. Terraform-specific: explicit insecure settings only.\n")
    print(markdown(rows, repos_total, shared["nonblank"]))
    print(f"\nRepositories with at least one smell of either kind: {len(union):,} ({100 * len(union) / repos_total:.1f}%); "
          f"shared only {len(shared['any'] - repos_explicit):,}, Terraform-specific only {len(repos_explicit - shared['any']):,}, both {len(shared['any'] & repos_explicit):,}.")
    if args.csv_out:
        args.csv_out.parent.mkdir(parents=True, exist_ok=True)
        write_csv(args.csv_out, rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())
