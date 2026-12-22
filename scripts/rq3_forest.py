#!/usr/bin/env python3
"""RQ3 robustness check: random forest and boosting against the logistic and Poisson regressions, owner-grouped CV.

Reads the two whole-dataset detector runs and TerraDS.sqlite through scripts/rq3_characteristics.py (same exclusion list,
same characteristics, same units), builds one row per kept repository with a non-blank line, and compares

  any smell (0/1)      logistic (linear terms)  |  logistic with splines and provider x size  |  random forest  |  boosting
  smells per line      Poisson  (linear terms)  |  Poisson with splines and provider x size   |  random forest  |  boosting
                       (Poisson forests and boosting use rate = count / lines with weight = lines, the same likelihood as a
                        log-lines offset)

by repeated 5-fold cross-validation in which every owner's repositories sit in the same fold. Scores: ROC AUC / log loss /
Brier (presence), mean Poisson deviance and share of the null deviance explained (count). Permutation importance is computed
on the held-out folds. Nothing here is a significance test of an effect: it asks whether a flexible model that ignores
linearity and additivity finds a different story from the regressions.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
import statsmodels.api as sm
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import (HistGradientBoostingClassifier, HistGradientBoostingRegressor, RandomForestClassifier,
                              RandomForestRegressor)
from sklearn.linear_model import LogisticRegression, PoissonRegressor
from sklearn.metrics import brier_score_loss, log_loss, mean_poisson_deviance, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, OrdinalEncoder, PolynomialFeatures, SplineTransformer, StandardScaler

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rq3_characteristics as rq3  # noqa: E402
import shared_smell_report as sr  # noqa: E402

warnings.filterwarnings("ignore")

NUM = ["log2_lines", "log10_stars", "span_years", "inactive_years"]
FEATURES = NUM + ["archived", "provider"]
GROUPS = {  # name shown in the paper -> columns permuted together
    "Size": ["log2_lines"], "Popularity": ["log10_stars"], "Development span": ["span_years"],
    "Time since last commit": ["inactive_years"], "Archived": ["archived"], "Main provider": ["provider"],
}
PROVIDERS = ["aws", "azure", "google", "other", "none"]


# --- data ------------------------------------------------------------------------------------------------------------


def build(args) -> pd.DataFrame:
    excluded = sr.read_excluded(args.exclude)
    df = rq3.build_frame(args.prefix.with_name(f"{args.prefix.name}_adapted.csv"),
                         args.tf_out.with_name(args.tf_out.name + ".repo_rules.csv"), args.db, excluded)
    df = df[df["lines"] > 0].copy()
    # every explicit insecure setting of the Terraform-specific rules, the IAM statement rules included (read_terraform leaves those out
    # because they have no count of the resource-rule pairs they judged, which only the per-pair rate needs); public-IP rules stay out
    rules = pd.read_csv(args.tf_out.with_name(args.tf_out.name + ".repo_rules.csv"), usecols=["REPO_ID", "RULE", "INSECURE"], dtype={"REPO_ID": str, "RULE": str})
    rules = rules[~rules["RULE"].str.startswith(rq3.SKIP_RULES) & ~rules["REPO_ID"].isin(excluded)]
    df["tf_all"] = df["repo_id"].map(rules.groupby("REPO_ID")["INSECURE"].sum()).fillna(0).astype(int)
    df["count"] = (df["shared"] + df["tf_all"]).astype(int)
    df["any"] = (df["count"] > 0).astype(int)
    df["addr"] = (df["BIND_USAG"] > 0).astype(int)
    df["nonaddr"] = ((df["shared"] - df["BIND_USAG"] + df["tf_all"]) > 0).astype(int)
    df["log2_lines"] = np.log2(df["lines"].clip(lower=1))
    df["log10_stars"] = np.log10(1 + df["stars"])
    df["archived"] = df["archived"].astype(float)
    df["provider"] = pd.Categorical(df["provider"], categories=PROVIDERS)
    return df.reset_index(drop=True)


def folds(owners: np.ndarray, k: int, seed: int) -> np.ndarray:
    """Fold id per row, every owner's repositories in one fold."""
    codes, uniq = pd.factorize(owners)
    rng = np.random.default_rng(seed)
    fold_of_owner = rng.permutation(len(uniq)) % k
    return fold_of_owner[codes]


# --- models ----------------------------------------------------------------------------------------------------------


def _onehot_provider(drop=None):
    return OneHotEncoder(categories=[PROVIDERS], drop=drop, sparse_output=False, handle_unknown="ignore")


def linear_pre() -> ColumnTransformer:
    """The regressions' terms: the four numbers, archived, and provider dummies (AWS the reference)."""
    return ColumnTransformer([("num", StandardScaler(), NUM + ["archived"]), ("prov", _onehot_provider("first"), ["provider"])])


def flex_pre() -> ColumnTransformer:
    """Splines on the four numbers, archived, provider dummies, and provider x log size (the interaction is linear in size)."""
    def inter(X):
        X = pd.DataFrame(X, columns=["log2_lines", "provider"])
        s = (X["log2_lines"].astype(float) - 8.0).to_numpy()[:, None]
        d = np.column_stack([(X["provider"] == p).astype(float) for p in PROVIDERS[1:]])
        return d * s
    spl = SplineTransformer(n_knots=6, degree=3, knots="quantile", include_bias=False)
    return ColumnTransformer([("spl", Pipeline([("s", spl), ("z", StandardScaler())]), NUM),
                              ("arch", "passthrough", ["archived"]),
                              ("prov", _onehot_provider("first"), ["provider"]),
                              ("int", Pipeline([("f", FunctionTransformer(inter)), ("z", StandardScaler())]), ["log2_lines", "provider"])])


def tree_pre() -> ColumnTransformer:
    return ColumnTransformer([("num", "passthrough", NUM + ["archived"]), ("prov", _onehot_provider(None), ["provider"])])


def hgb_pre() -> ColumnTransformer:
    return ColumnTransformer([("num", "passthrough", NUM + ["archived"]),
                              ("prov", OrdinalEncoder(categories=[PROVIDERS], handle_unknown="use_encoded_value", unknown_value=-1), ["provider"])])


def make(kind: str, target: str, leaf: int = 25, trees: int = 300, seed: int = 834):
    clf = target in ("any", "addr", "nonaddr")
    if kind == "linear":
        pre = linear_pre()
        est = LogisticRegression(C=1e6, max_iter=2000) if clf else PoissonRegressor(alpha=1e-9, max_iter=2000)
    elif kind == "flex":
        pre = flex_pre()
        est = LogisticRegression(C=1e3, max_iter=3000) if clf else PoissonRegressor(alpha=1e-7, max_iter=3000)
    elif kind == "inter":  # the flexible terms plus every pairwise product of the regressions' own terms
        from sklearn.pipeline import FeatureUnion
        pre = Pipeline([("u", FeatureUnion([
            ("flex", Pipeline([("c", flex_pre())])),
            ("pairs", Pipeline([("c", linear_pre()), ("p", PolynomialFeatures(2, interaction_only=True, include_bias=False))]))]))])
        est = LogisticRegression(C=10, max_iter=3000) if clf else PoissonRegressor(alpha=1e-5, max_iter=3000)
    elif kind == "forest":
        pre = tree_pre()
        if clf:
            est = RandomForestClassifier(n_estimators=trees, min_samples_leaf=leaf, max_features=0.6, n_jobs=-1, random_state=seed)
        else:
            est = RandomForestRegressor(n_estimators=trees, criterion="poisson", min_samples_leaf=leaf, max_features=0.6, n_jobs=-1, random_state=seed)
    elif kind == "boost":
        pre = hgb_pre()
        cat = [len(NUM) + 1]  # provider is the last column
        kw = dict(max_iter=400, learning_rate=0.04, max_leaf_nodes=15, min_samples_leaf=50, l2_regularization=1.0, categorical_features=cat,
                  early_stopping=True, validation_fraction=0.1, n_iter_no_change=30, random_state=seed)
        est = HistGradientBoostingClassifier(**kw) if clf else HistGradientBoostingRegressor(loss="poisson", **kw)
    else:
        raise ValueError(kind)
    return Pipeline([("pre", pre), ("est", est)])


def fit(model, X, y, w=None):
    if w is None:
        model.fit(X, y)
    else:
        model.fit(X, y, est__sample_weight=w)
    return model


def predict(model, X, clf: bool, lines: np.ndarray | None = None) -> np.ndarray:
    """Probability of any smell, or expected count (rate times lines)."""
    if clf:
        return model.predict_proba(X)[:, 1]
    return model.predict(X) * lines


# --- scores ----------------------------------------------------------------------------------------------------------


def deviance(y, mu) -> float:
    mu = np.clip(mu, 1e-9, None)
    return float(mean_poisson_deviance(y, mu))


def score_clf(y, p) -> dict:
    p = np.clip(p, 1e-6, 1 - 1e-6)
    return {"auc": roc_auc_score(y, p), "logloss": log_loss(y, p), "brier": brier_score_loss(y, p)}


def score_cnt(y, mu, null_mu) -> dict:
    d, d0 = deviance(y, mu), deviance(y, null_mu)
    return {"deviance": d, "dev_explained": 1 - d / d0}


# --- one cross-validated comparison ---------------------------------------------------------------------------------


def cv_compare(df: pd.DataFrame, target: str, kinds: list[str], k: int, reps: int, perms: int, leaf: int, trees: int, tag: str,
               do_importance: bool = True, log=print):
    """Repeated owner-grouped CV; returns (metrics per model and repeat, importance rows, out-of-fold predictions of repeat 0)."""
    clf = target in ("any", "addr", "nonaddr")
    y = df[target].to_numpy()
    lines = df["lines"].to_numpy(float)
    rate = y / lines if not clf else None
    X = df[FEATURES]
    owners = df["owner"].to_numpy()
    rng = np.random.default_rng(834)
    metrics, imps = [], []
    oof0 = {m: np.zeros(len(df)) for m in kinds}
    for rep in range(reps):
        fid = folds(owners, k, seed=1000 + rep)
        oof = {m: np.zeros(len(df)) for m in kinds}
        for f in range(k):
            tr, te = np.flatnonzero(fid != f), np.flatnonzero(fid == f)
            null_rate = y[tr].sum() / lines[tr].sum() if not clf else None
            for m in kinds:
                t0 = time.time()
                mod = make(m, target, leaf=leaf, trees=trees, seed=834 + rep)
                if clf:
                    fit(mod, X.iloc[tr], y[tr])
                else:
                    fit(mod, X.iloc[tr], rate[tr], lines[tr])
                p = predict(mod, X.iloc[te], clf, lines[te])
                oof[m][te] = p
                if do_importance:
                    base = (roc_auc_score(y[te], p) if clf else deviance(y[te], p))
                    for gname, cols in GROUPS.items():
                        drops = []
                        for _ in range(perms):
                            Xp = X.iloc[te].copy()
                            idx = rng.permutation(len(te))
                            for c in cols:
                                Xp[c] = Xp[c].to_numpy()[idx] if c != "provider" else pd.Categorical(Xp[c].to_numpy()[idx], categories=PROVIDERS)
                            pp = predict(mod, Xp, clf, lines[te])
                            sc = roc_auc_score(y[te], pp) if clf else deviance(y[te], pp)
                            drops.append((base - sc) if clf else (sc - base))
                        imps.append({"tag": tag, "target": target, "model": m, "rep": rep, "fold": f, "feature": gname, "drop": float(np.mean(drops))})
                log(f"  {tag} {target} rep{rep} fold{f} {m:<7} {time.time() - t0:5.1f}s")
        for m in kinds:
            if clf:
                row = score_clf(y, oof[m])
            else:
                row = score_cnt(y, oof[m], (y.sum() / lines.sum()) * lines)
            metrics.append({"tag": tag, "target": target, "model": m, "rep": rep, **row})
        if rep == 0:
            oof0 = oof
    return pd.DataFrame(metrics), pd.DataFrame(imps), oof0


def owner_boot_delta(df, target, oof, a, b, n=300, seed=7):
    """Owner-cluster bootstrap of the AUC (or deviance) difference between model a and model b on repeat 0's out-of-fold predictions."""
    clf = target in ("any", "addr", "nonaddr")
    y = df[target].to_numpy()
    codes, uniq = pd.factorize(df["owner"].to_numpy())
    order = np.argsort(codes, kind="stable")
    bounds = np.searchsorted(codes[order], np.arange(len(uniq) + 1))
    rng = np.random.default_rng(seed)
    out = []
    for _ in range(n):
        pick = rng.integers(0, len(uniq), len(uniq))
        idx = np.concatenate([order[bounds[i]:bounds[i + 1]] for i in pick])
        if clf:
            out.append(roc_auc_score(y[idx], oof[a][idx]) - roc_auc_score(y[idx], oof[b][idx]))
        else:
            out.append(deviance(y[idx], oof[a][idx]) - deviance(y[idx], oof[b][idx]))
    return float(np.mean(out)), float(np.percentile(out, 2.5)), float(np.percentile(out, 97.5))


# --- the regressions the paper reports -------------------------------------------------------------------------------


def regressions(df: pd.DataFrame) -> pd.DataFrame:
    d = df.assign(any_smell=df["any"], smells=df["count"])
    out = pd.concat([rq3.fit(d, "any_smell", "logit"), rq3.fit(d, "smells", "poisson")], ignore_index=True)
    return out[["outcome", "model", "term", "ratio", "lo", "hi", "p", "n", "events"]]


# --- partial dependence ----------------------------------------------------------------------------------------------


def partial_dependence(df: pd.DataFrame, model, clf: bool, column: str, grid: np.ndarray) -> list[float]:
    X = df[FEATURES].copy()
    sub = X.sample(min(8000, len(X)), random_state=1)
    lines = df.loc[sub.index, "lines"].to_numpy(float)
    vals = []
    for g in grid:
        Xg = sub.copy()
        Xg[column] = g
        if clf:
            vals.append(float(model.predict_proba(Xg)[:, 1].mean()))
        else:
            vals.append(float(model.predict(Xg).mean()))  # the mean rate (per line)
    return vals


PD_GRIDS = {"log2_size": ("log2_lines", [5, 7, 9, 11, 13]), "span_years": ("span_years", [0, 0.25, 1, 2, 4]),
            "inactive_years": ("inactive_years", [0, 0.5, 1, 2, 4, 6]), "log10_stars": ("log10_stars", [0, 0.5, 1, 2])}


def partial_dependences(df: pd.DataFrame, args) -> None:
    """Average predicted share with a smell and smells per KLOC as one characteristic is set to each grid value (models fitted on all rows)."""
    X, y = df[FEATURES], df["any"].to_numpy()
    lines = df["lines"].to_numpy(float)
    rate = df["count"].to_numpy() / lines
    out = {name: {"grid": grid} for name, (_, grid) in PD_GRIDS.items()}
    for kind in ("linear", "forest", "boost"):
        mc = fit(make(kind, "any", leaf=args.leaf, trees=args.trees), X, y)
        mr = fit(make(kind, "count", leaf=args.leaf, trees=args.trees), X, rate, lines)
        for name, (col, grid) in PD_GRIDS.items():
            out[name][kind + "_any"] = partial_dependence(df, mc, True, col, np.array(grid, float))
            out[name][kind + "_per_kloc"] = [1000 * v for v in partial_dependence(df, mr, False, col, np.array(grid, float))]
    (args.out / "pd_all.json").write_text(json.dumps(out, indent=1))


FEATURE_ORDER = ["Size", "Main provider", "Time since last commit", "Development span", "Popularity", "Archived"]


def summarise(out: Path) -> None:
    """Mean and spread over repeats of the scores, and each characteristic's share of a model's total permutation importance."""
    met = pd.read_csv(out / "cv_metrics.csv")
    cols = [c for c in ("auc", "logloss", "brier", "deviance", "dev_explained") if c in met]
    met.groupby(["tag", "target", "model"])[cols].agg(["mean", "std"]).round(5).to_csv(out / "metrics_summary.csv")
    imp = pd.read_csv(out / "importance.csv")
    per_rep = imp.groupby(["tag", "target", "model", "feature", "rep"])["drop"].mean().reset_index()
    tab = per_rep.groupby(["tag", "target", "model", "feature"])["drop"].agg(["mean", "std"]).reset_index()
    tab["share_pct"] = 100 * tab["mean"] / tab.groupby(["tag", "target", "model"])["mean"].transform("sum")
    tab["feature"] = pd.Categorical(tab["feature"], categories=FEATURE_ORDER, ordered=True)
    tab.sort_values(["tag", "target", "model", "feature"]).round(5).to_csv(out / "importance_summary.csv", index=False)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", type=Path, default=REPO / "smellsList/full")
    ap.add_argument("--tf-out", type=Path, default=REPO / "smellsList/full_tfspecific")
    ap.add_argument("--db", type=Path, default=REPO / "data/TerraDS.sqlite")
    ap.add_argument("--exclude", type=Path, default=REPO / "repoList/excluded_repos.csv")
    ap.add_argument("--out", type=Path, default=REPO / "results/rq3_forest")
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--perms", type=int, default=2)
    ap.add_argument("--leaf", type=int, default=25)
    ap.add_argument("--trees", type=int, default=300)
    ap.add_argument("--sample", type=int, help="quick test: random subsample of owners")
    ap.add_argument("--cache", type=Path, help="pickle of the repository table: read if present, written otherwise")
    ap.add_argument("--only", default="", help="comma list of steps: base,any,count,types,sens,pd,summary (default all)")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    steps = set(args.only.split(",")) if args.only else {"base", "any", "count", "types", "sens", "pd", "summary"}

    if args.cache and args.cache.exists():
        df = pd.read_pickle(args.cache)
    else:
        df = build(args)
        if args.cache:
            df.to_pickle(args.cache)
    if args.sample:
        keep = pd.Series(df["owner"].unique()).sample(args.sample, random_state=3)
        df = df[df["owner"].isin(set(keep))].reset_index(drop=True)
    info = {"repos": int(len(df)), "owners": int(df["owner"].nunique()), "with_smell": int(df["any"].sum()), "smells": int(df["count"].sum()),
            "lines": int(df["lines"].sum())}
    print(json.dumps(info))
    (args.out / "frame_info.json").write_text(json.dumps(info))

    if "base" in steps:
        reg = regressions(df)
        reg.to_csv(args.out / "regressions.csv", index=False)
        print(reg.to_string(index=False, float_format=lambda v: f"{v:.3f}"))

    kinds = ["linear", "flex", "inter", "forest", "boost"]
    allm, alli = [], []

    def save():
        if allm:
            met = pd.concat(allm, ignore_index=True)
            met.to_csv(args.out / "cv_metrics.csv", index=False)
        if alli:
            pd.concat(alli, ignore_index=True).to_csv(args.out / "importance.csv", index=False)

    if "any" in steps:
        m, i, oof = cv_compare(df, "any", kinds, args.folds, args.reps, args.perms, args.leaf, args.trees, "main")
        allm.append(m); alli.append(i)
        ci = {f"{a}-{b}": owner_boot_delta(df, "any", oof, a, b) for a, b in (("forest", "linear"), ("boost", "linear"), ("flex", "linear"), ("forest", "flex"), ("inter", "linear"), ("forest", "inter"))}
        (args.out / "any_delta_ci.json").write_text(json.dumps(ci)); save()
        print("any: delta AUC (mean, lo, hi):", ci)
    if "count" in steps:
        m, i, oof = cv_compare(df, "count", kinds, args.folds, args.reps, args.perms, args.leaf, args.trees, "main")
        allm.append(m); alli.append(i)
        ci = {f"{a}-{b}": owner_boot_delta(df, "count", oof, a, b) for a, b in (("forest", "linear"), ("boost", "linear"), ("flex", "linear"), ("boost", "flex"), ("inter", "linear"), ("boost", "inter"))}
        (args.out / "count_delta_ci.json").write_text(json.dumps(ci)); save()
        print("count: delta deviance (mean, lo, hi):", ci)
    if "types" in steps:
        for tgt in ("addr", "nonaddr"):
            m, i, _ = cv_compare(df, tgt, ["linear", "forest"], args.folds, 1, args.perms, args.leaf, args.trees, "types")
            allm.append(m); alli.append(i); save()
    if "sens" in steps:
        for leaf in (5, 100):
            m, _, _ = cv_compare(df, "any", ["forest"], args.folds, 1, 1, leaf, args.trees, f"leaf{leaf}", do_importance=False)
            allm.append(m); save()
    if allm:
        met = pd.concat(allm, ignore_index=True)
        met.to_csv(args.out / "cv_metrics.csv", index=False)
    if alli:
        pd.concat(alli, ignore_index=True).to_csv(args.out / "importance.csv", index=False)
    if "pd" in steps:
        partial_dependences(df, args)
    if "summary" in steps:
        summarise(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
