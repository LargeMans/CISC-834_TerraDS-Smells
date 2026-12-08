#!/usr/bin/env python3
"""RQ3: how do repository characteristics relate to security smells in Terraform?

    python3 -I scripts/rq3_characteristics.py --exclude repoList/excluded_repos.csv --out-dir results/rq3 > results/rq3/rq3.md

Unit: a kept repository with at least one parsed file (the population of docs/FULL_RUN.md). Outcomes, all from the two
whole-dataset runs (`adapted` rules for the five shared smells, explicit insecure settings for the Terraform-specific
rules, public-IP rules out): whether the repository has one, and how many. Shared smells are counted per 1,000 non-blank
lines. Terraform-specific smells are counted per 100 judged resource-rule pairs (the resources a rule applies to), among the
repositories that have any, because the rules cover some providers and resource types and not others and lines say nothing
about that. The four IAM rules match statements and have no count of what they judged, so they are left out of this part.
Characteristics, all from TerraDS.sqlite: stars, forks, creation year, years since the last commit, archived, code size,
cloud provider (the provider with most managed resources), number of providers, licence.

Two views of the same data. *Bands*: for each characteristic, the share of repositories with a smell and the pooled density
(all occurrences over all lines of the band), with 95% intervals from a bootstrap that resamples whole owners, since one
owner's repositories are alike. *Models*: logistic regressions for having a smell and Poisson regressions (rate ratios, offset
log lines) for the count, on all characteristics at once, with owner-clustered standard errors. Raw detections are used:
the oracle's precision is one number per smell, and nothing says it is the same in every band.

Needs numpy, pandas and statsmodels (requirements-analysis.txt); the rest of the repository is standard library only.
"""

from __future__ import annotations

import argparse
import csv
import sqlite3
import sys
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
import statsmodels.api as sm

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import rq1_density as rq1  # noqa: E402
import shared_smell_report as sr  # noqa: E402

SHARED_COLS = ["HARD_CODE_SECR", "HTTP_USAG", "BIND_USAG", "SUSP_COMM", "INTE_CHCK"]
SKIP_RULES = ("publicip.",)
BOOT = 1000
SEED = 834

# --- building the table of repositories ------------------------------------------------------


def read_shared(path: Path, excluded: set[str]) -> pd.DataFrame:
    """Per repository: parsed files, non-blank lines and the five shared smells (parsed files, kept repositories)."""
    cols = ["REPO_ID", "PARSE_OK", "NONBLANK_LINES", *SHARED_COLS]
    df = pd.read_csv(path, usecols=cols, dtype={"REPO_ID": str, "PARSE_OK": str})
    df = df[(df["PARSE_OK"] == "True") & ~df["REPO_ID"].isin(excluded)]
    g = df.groupby("REPO_ID").agg(files=("PARSE_OK", "size"), lines=("NONBLANK_LINES", "sum"), **{c: (c, "sum") for c in SHARED_COLS})
    g["shared"] = g[SHARED_COLS].sum(axis=1)
    g["shared_noip"] = g["shared"] - g["BIND_USAG"]
    return g


def read_terraform(path: Path, excluded: set[str]) -> pd.DataFrame:
    """Per repository: explicit insecure settings of the Terraform-specific rules, and the resource-rule pairs they were judged on."""
    df = pd.read_csv(path, usecols=["REPO_ID", "RULE", "RESOURCES", "INSECURE"], dtype={"REPO_ID": str, "RULE": str})
    df = df[~df["RULE"].str.startswith(SKIP_RULES)]
    # the IAM rules match statements, not resources, so they have no count of what they judged: they are left out here
    pattern = set(df.groupby("RULE")["RESOURCES"].sum().loc[lambda s: s == 0].index)
    df = df[~df["REPO_ID"].isin(excluded) & ~df["RULE"].isin(pattern)]
    if (df["INSECURE"] > df["RESOURCES"]).any():
        raise ValueError("a rule reports more insecure settings than resources it judged")
    return df.groupby("REPO_ID").agg(tf=("INSECURE", "sum"), tf_judged=("RESOURCES", "sum"))


def provider_group(counts: dict[str, int]) -> str:
    """The provider with most managed resources, as aws / azure / google / other; none without managed resources."""
    if not counts:
        return "none"
    top = max(sorted(counts), key=lambda p: counts[p])
    return {"aws": "aws", "azurerm": "azure", "google": "google", "google-beta": "google"}.get(top, "other")


def read_metadata(db: Path):
    """(repositories frame, per-repository provider group and number of providers) from TerraDS.sqlite, read-only."""
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        meta = pd.read_sql_query(
            "select Id as repo_id, FullName, CreatedAt, LatestCommitAt, License, StarCount as stars, ForkCount as forks, "
            "Archived as archived, SizeInKb as size_kb from Repositories", con)
        pairs = con.execute("select m.RepositoryId, r.Provider, count(*) from Resources r join Modules m on m.Id = r.ModuleId "
                            "where r.ResourceType = 'Managed' group by m.RepositoryId, r.Provider").fetchall()
    finally:
        con.close()
    meta["repo_id"] = meta["repo_id"].astype(str)
    by_repo: dict[str, dict[str, int]] = {}
    for rid, prov, n in pairs:
        by_repo.setdefault(str(rid), {})[prov] = n
    prov = pd.DataFrame({"repo_id": list(by_repo), "provider": [provider_group(c) for c in by_repo.values()],
                         "n_providers": [len(c) for c in by_repo.values()]})
    return meta, prov


def build_frame(shared_csv: Path, tf_csv: Path, db: Path, excluded: set[str]) -> pd.DataFrame:
    """One row per kept repository with parsed files: counts, density inputs and characteristics."""
    sh = read_shared(shared_csv, excluded)
    tf = read_terraform(tf_csv, excluded)
    meta, prov = read_metadata(db)
    snapshot = pd.to_datetime(meta["LatestCommitAt"]).max()
    meta["created"] = pd.to_datetime(meta["CreatedAt"])
    meta["latest"] = pd.to_datetime(meta["LatestCommitAt"])
    meta["span_years"] = (meta["latest"] - meta["created"]).dt.days / 365.25
    meta["inactive_years"] = (snapshot - meta["latest"]).dt.days / 365.25
    meta["owner"] = meta["FullName"].str.split("/").str[0].str.lower()
    meta = meta.merge(prov, on="repo_id", how="left")
    meta["provider"] = meta["provider"].fillna("none")
    meta["n_providers"] = meta["n_providers"].fillna(0).astype(int)
    df = sh.join(tf).fillna({"tf": 0, "tf_judged": 0}).reset_index().rename(columns={"REPO_ID": "repo_id"})
    df = df.merge(meta[["repo_id", "owner", "created", "span_years", "inactive_years", "License", "stars", "forks", "archived", "size_kb",
                        "provider", "n_providers"]], on="repo_id", how="left", validate="one_to_one")
    if df["owner"].isna().any():
        raise ValueError(f"{int(df['owner'].isna().sum())} repositories have no metadata row")
    df["tf"] = df["tf"].astype(int)
    df["tf_judged"] = df["tf_judged"].astype(int)
    df["has_judged"] = (df["tf_judged"] > 0).astype(int)
    df["kloc"] = df["lines"] / 1000
    df["any_shared"] = (df["shared"] > 0).astype(int)
    df["any_tf"] = (df["tf"] > 0).astype(int)
    df.attrs["snapshot"] = snapshot
    return df


# --- bands -----------------------------------------------------------------------------------


def cut(series, edges, labels):
    return pd.cut(series, bins=edges, labels=labels, right=False, include_lowest=True)


def bands(df: pd.DataFrame) -> dict[str, pd.Series]:
    """{characteristic: band label per repository}, in the order the tables list them."""
    inf = np.inf
    lic = df["License"].fillna("none")
    big = lic.value_counts(normalize=True)
    top = list(big[big >= 0.02].index)
    return {
        "Stars": cut(df["stars"], [0, 1, 2, 10, 100, inf], ["0", "1", "2-9", "10-99", "100+"]),
        "Forks": cut(df["forks"], [0, 1, 2, 10, inf], ["0", "1", "2-9", "10+"]),
        "Year created": cut(df["created"].dt.year, [0, 2019, 2021, 2023, 2025, inf], ["2018 or earlier", "2019-2020", "2021-2022", "2023-2024", "2025-2026"]),
        "Since last commit": cut(df["inactive_years"], [-inf, 0.5, 1, 2, 4, inf], ["under 6 months", "6-12 months", "1-2 years", "2-4 years", "over 4 years"]),
        "Archived": df["archived"].map({0: "no", 1: "yes"}).astype("category"),
        "Code size (non-blank lines)": cut(df["lines"], [0, 100, 1000, 10000, 100000, inf], ["under 100", "100-999", "1,000-9,999", "10,000-99,999", "100,000+"]),
        "Main provider": pd.Categorical(df["provider"], ["aws", "azure", "google", "other", "none"]),
        "Providers used": cut(df["n_providers"], [0, 1, 2, 3, inf], ["none", "1", "2", "3 or more"]),
        "Licence": pd.Categorical(lic.where(lic.isin(top), "other"), [*top, "other"]),
    }


SUM_COLS = ["n", "any_shared", "has_judged", "any_tf", "shared", "kloc", "tf", "tf_judged"]


def boot_stats(g: np.ndarray) -> np.ndarray:
    """From owner-level sums (SUM_COLS, along the first axis) to: % with a shared smell, % with a Terraform-specific smell
    (of the repositories with a resource a rule judges), shared per KLOC, Terraform-specific per 100 judged resource-rule pairs."""
    n, a_sh, n_j, a_tf, sh, kloc, tf, judged = g
    with np.errstate(divide="ignore", invalid="ignore"):
        return np.array([100 * a_sh / n, 100 * a_tf / n_j, sh / kloc, 100 * tf / judged])


def band_table(df: pd.DataFrame, labels: pd.Series, name: str, boot: int = BOOT, seed: int = SEED) -> pd.DataFrame:
    """Rows per band: repositories, share with a smell, pooled density, each with an owner-cluster bootstrap interval."""
    rng = np.random.default_rng(seed)
    labels = pd.Series(labels, index=df.index).astype("category")
    work = df.assign(band=labels.astype(object), n=1)
    out = []
    for band in labels.cat.categories:
        part = work[work["band"] == band]
        if part.empty:
            continue
        own = part.groupby("owner")[SUM_COLS].sum().to_numpy(float)
        est = boot_stats(own.sum(axis=0))
        draws = np.empty((boot, 4))
        step = max(1, int(2e6 // max(1, own.shape[0])))
        for lo in range(0, boot, step):
            hi = min(boot, lo + step)
            idx = rng.integers(0, own.shape[0], size=(hi - lo, own.shape[0]))
            sums = own[idx].sum(axis=1)                      # (hi-lo, len(SUM_COLS))
            draws[lo:hi] = boot_stats(sums.T).T
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)          # a band with nothing judged has no Terraform-specific rate
            lo_ci, hi_ci = np.nanpercentile(draws, [2.5, 97.5], axis=0)
        row = {"characteristic": name, "band": str(band), "repos": int(len(part)), "owners": int(own.shape[0]), "lines": int(part["lines"].sum())}
        for k, key in enumerate(("pct_shared", "pct_tf", "dens_shared", "rate_tf")):
            row[key], row[key + "_lo"], row[key + "_hi"] = est[k], lo_ci[k], hi_ci[k]
        out.append(row)
    return pd.DataFrame(out)


# --- models ----------------------------------------------------------------------------------

TERMS = [
    ("log2_size", "Size, per doubling (lines; judged resource-rule pairs for Terraform-specific)"),
    ("log10_popularity", "Popularity, per 10-fold (1 + stars; 1 + forks in the sensitivity run)"),
    ("span_years", "Development span, per year (creation to last commit)"),
    ("inactive_years", "Time since last commit, per year"),
    ("archived", "Archived (against not archived)"),
    ("prov_azure", "Main provider Azure (against AWS)"),
    ("prov_google", "Main provider Google (against AWS)"),
    ("prov_other", "Main provider other (against AWS)"),
    ("prov_none", "No managed resources (against AWS)"),
]


def design(df: pd.DataFrame, size: str = "lines", popularity: str = "stars") -> pd.DataFrame:
    """Terms of the models; ``size`` is the column whose log is the size term, ``popularity`` stars or forks."""
    x = pd.DataFrame(index=df.index)
    x["log2_size"] = np.log2(df[size].clip(lower=1))
    x["log10_popularity"] = np.log10(1 + df[popularity])
    x["span_years"] = df["span_years"]
    x["inactive_years"] = df["inactive_years"]
    x["archived"] = df["archived"].astype(float)
    for p in ("azure", "google", "other", "none"):
        x[f"prov_{p}"] = (df["provider"] == p).astype(float)
    x = x.loc[:, x.nunique() > 1]                              # a provider group nobody in the sample belongs to has no term
    return sm.add_constant(x, has_constant="add")


def vif(x: pd.DataFrame) -> dict[str, float]:
    """Variance inflation factor of each term (the constant left out): how much the others explain it."""
    from statsmodels.stats.outliers_influence import variance_inflation_factor as v
    cols = [c for c in x.columns if c != "const"]
    return {c: float(v(x.to_numpy(float), i + 1)) for i, c in enumerate(cols)}


def fit(df: pd.DataFrame, outcome: str, kind: str, label: str | None = None, popularity: str = "stars") -> pd.DataFrame:
    """Odds ratios (kind='logit', outcome is 0/1) or rate ratios (kind='poisson', outcome is a count) with 95% intervals.
    Terraform-specific outcomes ('tf', 'any_tf') use the repositories with something to judge and count per judged pair."""
    tf = outcome in ("tf", "any_tf")
    size = "tf_judged" if tf else "lines"
    d = df[df[size] > 0]
    x = design(d, size, popularity)
    groups = pd.factorize(d["owner"])[0]
    if kind == "logit":
        model = sm.Logit((d[outcome] > 0).astype(float), x)
    else:
        model = sm.GLM(d[outcome].astype(float), x, family=sm.families.Poisson(), offset=np.log(d[size]))
    res = model.fit(disp=0, cov_type="cluster", cov_kwds={"groups": groups}) if kind == "logit" else model.fit(cov_type="cluster", cov_kwds={"groups": groups})
    ci = res.conf_int()
    rows = []
    for key, text in TERMS:
        if key not in res.params.index:
            continue
        rows.append({"outcome": label or outcome, "model": kind, "term": key, "label": text, "ratio": float(np.exp(res.params[key])),
                     "lo": float(np.exp(ci.loc[key, 0])), "hi": float(np.exp(ci.loc[key, 1])), "p": float(res.pvalues[key]),
                     "n": int(len(d)), "events": int((d[outcome] > 0).sum())})
    return pd.DataFrame(rows)


# --- output ----------------------------------------------------------------------------------


def fmt_p(p: float) -> str:
    return "<0.001" if p < 0.001 else f"{p:.3f}"


def bands_markdown(tab: pd.DataFrame) -> str:
    lines = ["| Characteristic | Band | Repositories | With a shared smell | With a Terraform-specific smell (of those with a judged resource) | Shared per KLOC | Terraform-specific per 100 judged |",
             "|---|---|---:|---:|---:|---:|---:|"]
    last = None
    for r in tab.itertuples():
        first = r.characteristic if r.characteristic != last else ""
        last = r.characteristic
        def cell(v, lo, hi, nd, unit=""):
            return "-" if np.isnan(v) else f"{v:.{nd}f}{unit} ({lo:.{nd}f}-{hi:.{nd}f})"
        lines.append(f"| {first} | {r.band} | {r.repos:,} | {cell(r.pct_shared, r.pct_shared_lo, r.pct_shared_hi, 1, '%')} | "
                     f"{cell(r.pct_tf, r.pct_tf_lo, r.pct_tf_hi, 1, '%')} | {cell(r.dens_shared, r.dens_shared_lo, r.dens_shared_hi, 2)} | "
                     f"{cell(r.rate_tf, r.rate_tf_lo, r.rate_tf_hi, 2)} |")
    return "\n".join(lines)


def models_markdown(models: pd.DataFrame, columns: list[tuple[str, str, str]]) -> str:
    """Rows are terms, one column per (outcome, kind, heading)."""
    head = "| Characteristic | " + " | ".join(h for _, _, h in columns) + " |"
    lines = [head, "|---|" + "---:|" * len(columns)]
    for key, label in TERMS:
        cells = []
        for outcome, kind, _ in columns:
            hit = models[(models["outcome"] == outcome) & (models["model"] == kind) & (models["term"] == key)]
            cells.append("-" if hit.empty else f"{hit.iloc[0].ratio:.2f} ({hit.iloc[0].lo:.2f}-{hit.iloc[0].hi:.2f}){'' if hit.iloc[0].p < 0.05 else ' ns'}")
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    n = models.groupby(["outcome", "model"])[["n", "events"]].first()
    lines.append("| *Repositories (with the outcome)* | " + " | ".join(f"{n.loc[(o, k), 'n']:,} ({n.loc[(o, k), 'events']:,})" for o, k, _ in columns) + " |")
    return "\n".join(lines)


def population_check(df: pd.DataFrame, baselines: Path, boot: int) -> str:
    """RQ1's gap to Ansible and Chef, within popular and maintained repositories, whose population is closer to theirs."""
    sizes, smells = rq1.read_baselines(baselines)
    ans = rq1.baseline_total(sizes, smells, "ansible", "github")[1]
    chef = rq1.baseline_total(sizes, smells, "chef", "github")[1]
    pops = [("All kept repositories", pd.Series(True, index=df.index)), ("10 or more stars", df["stars"] >= 10),
            ("Last commit within a year of the snapshot", df["inactive_years"] < 1),
            ("Both", (df["stars"] >= 10) & (df["inactive_years"] < 1))]
    lines = [f"| Repositories | Count | Shared per KLOC | Ansible per KLOC {ans:.2f} over this | Chef per KLOC {chef:.2f} over this |", "|---|---:|---:|---:|---:|"]
    for name, cond in pops:
        tab = band_table(df, pd.Series(np.where(cond, "in", "out"), index=df.index), name, boot)
        if tab[tab["band"] == "in"].empty:
            lines.append(f"| {name} | 0 | - | - | - |")
            continue
        r = tab[tab["band"] == "in"].iloc[0]
        lines.append(f"| {name} | {r.repos:,} | {r.dens_shared:.2f} ({r.dens_shared_lo:.2f}-{r.dens_shared_hi:.2f}) | {ans / r.dens_shared:.1f}x | {chef / r.dens_shared:.1f}x |")
    return "\n".join(lines)


def provider_smells(df: pd.DataFrame) -> str:
    """Pooled density of each shared smell, and the Terraform-specific rate, by main provider."""
    names = {"HARD_CODE_SECR": "Secret", "HTTP_USAG": "HTTP", "BIND_USAG": "Address", "SUSP_COMM": "Comment", "INTE_CHCK": "Integrity"}
    lines = ["| Main provider | Repositories | " + " | ".join(f"{n} per KLOC" for n in names.values()) + " | Terraform-specific per 100 judged |", "|---|---:|" + "---:|" * 6]
    for prov in ("aws", "azure", "google", "other", "none"):
        d = df[df["provider"] == prov]
        cells = [f"{d[c].sum() / d['kloc'].sum():.2f}" if d["kloc"].sum() else "-" for c in names]
        rate = f"{100 * d['tf'].sum() / d['tf_judged'].sum():.2f}" if d["tf_judged"].sum() else "-"
        lines.append(f"| {prov} | {len(d):,} | " + " | ".join(cells) + f" | {rate} |")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--prefix", type=Path, default=Path("smellsList/full"))
    ap.add_argument("--tf-out", type=Path, default=Path("smellsList/full_tfspecific"))
    ap.add_argument("--db", type=Path, default=Path("data/TerraDS.sqlite"))
    ap.add_argument("--exclude", type=Path, help="exclusion list (REPO_ID column)")
    ap.add_argument("--baselines", type=Path, default=Path("baselines"))
    ap.add_argument("--out-dir", type=Path, help="write the repository table's summaries and the model results here as CSV")
    ap.add_argument("--boot", type=int, default=BOOT)
    args = ap.parse_args(argv)
    try:
        excluded = sr.read_excluded(args.exclude)
        rq1.read_baselines(args.baselines)
        df = build_frame(args.prefix.with_name(f"{args.prefix.name}_adapted.csv"), args.tf_out.with_name(args.tf_out.name + ".repo_rules.csv"), args.db, excluded)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    snapshot = df.attrs["snapshot"]
    print(f"Repositories: {len(df):,} kept with parsed files ({int((df['lines'] == 0).sum())} with no non-blank line); {int(df['lines'].sum()):,} non-blank lines; "
          f"{df['owner'].nunique():,} owners. Snapshot date (latest commit in TerraDS): {snapshot:%Y-%m-%d}.\n")

    tabs = [band_table(df, lab, name, args.boot) for name, lab in bands(df).items()]
    tab = pd.concat(tabs, ignore_index=True)
    print("### Bands\n")
    print(bands_markdown(tab) + "\n")

    noip = df.assign(any_shared_noip=(df["shared_noip"] > 0).astype(int))
    runs = [("any_shared", "logit"), ("any_tf", "logit"), ("shared", "poisson"), ("tf", "poisson")]
    models = pd.concat([fit(noip, o, k) for o, k in runs] + [fit(noip, "any_shared_noip", "logit"), fit(noip, "shared_noip", "poisson")]
                       + [fit(noip, o, k, label=o + "_forks", popularity="forks") for o, k in runs], ignore_index=True)
    print("### Models: all characteristics at once\n")
    print(models_markdown(models, [("any_shared", "logit", "Has a shared smell (odds ratio)"), ("any_tf", "logit", "Has a Terraform-specific smell (odds ratio)"),
                                   ("shared", "poisson", "Shared smells per KLOC (rate ratio)"), ("tf", "poisson", "Terraform-specific per judged pair (rate ratio)")]) + "\n")
    print("Sensitivity 1, shared smells without the unrestricted address:\n")
    print(models_markdown(models, [("any_shared_noip", "logit", "Has one (odds ratio)"), ("shared_noip", "poisson", "Per KLOC (rate ratio)")]) + "\n")
    print("Sensitivity 2, forks in place of stars:\n")
    print(models_markdown(models, [("any_shared_forks", "logit", "Has a shared smell (odds ratio)"), ("any_tf_forks", "logit", "Has a Terraform-specific smell (odds ratio)"),
                                   ("shared_forks", "poisson", "Shared per KLOC (rate ratio)"), ("tf_forks", "poisson", "Terraform-specific per judged pair (rate ratio)")]) + "\n")
    print("### Does RQ1's gap depend on who is in the sample?\n")
    print(population_check(df, args.baselines, args.boot) + "\n")
    print("### The main provider and each smell\n")
    print(provider_smells(df) + "\n")
    x = design(df[df["lines"] > 0])
    print("Variance inflation of the terms (shared models): " + ", ".join(f"{k} {v:.1f}" for k, v in vif(x).items()) + ".")
    print(f"Intervals: 95%; bands by owner-cluster bootstrap ({args.boot} resamples, seed {SEED}); models with owner-clustered standard errors. "
          "'ns' marks a ratio whose interval includes 1.")
    if args.out_dir:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        tab.to_csv(args.out_dir / "rq3_bands.csv", index=False, float_format="%.6g", lineterminator="\n")
        models.to_csv(args.out_dir / "rq3_models.csv", index=False, float_format="%.6g", lineterminator="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
