import importlib.util
import sys
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")
pd = pytest.importorskip("pandas")
pytest.importorskip("statsmodels")
pytest.importorskip("sklearn")

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


rf = load("rq3_forest")


def simulated(n=1800, seed=5):
    """Repositories in owner clusters; having a smell rises steeply with size, smells per line fall with it, provider shifts the rate."""
    rng = np.random.default_rng(seed)
    owner = rng.integers(0, n // 6, n).astype(str)
    log2_lines = rng.normal(8, 2.2, n).clip(3, 15)
    provider = pd.Categorical(rng.choice(rf.PROVIDERS, n, p=[0.5, 0.15, 0.1, 0.2, 0.05]), categories=rf.PROVIDERS)
    lines = np.round(2 ** log2_lines)
    rate = 0.01 * np.exp(-0.1 * (log2_lines - 8)) * np.where(provider == "aws", 2.0, 1.0)
    count = rng.poisson(rate * lines)
    return pd.DataFrame({
        "owner": owner, "lines": lines, "log2_lines": log2_lines, "log10_stars": rng.uniform(0, 2, n), "span_years": rng.uniform(0, 4, n),
        "inactive_years": rng.uniform(0, 6, n), "archived": rng.integers(0, 2, n).astype(float), "provider": provider,
        "count": count, "any": (count > 0).astype(int),
    })


def test_folds_keep_every_owner_in_one_fold_and_depend_on_the_seed():
    df = simulated()
    fid = rf.folds(df["owner"].to_numpy(), 5, seed=1)
    assert (pd.Series(fid).groupby(df["owner"]).nunique() == 1).all()
    assert set(fid) == set(range(5))
    assert (rf.folds(df["owner"].to_numpy(), 5, seed=1) == fid).all()
    assert (rf.folds(df["owner"].to_numpy(), 5, seed=2) != fid).any()


def test_cross_validated_models_find_size_and_provider_and_score_above_chance():
    df = simulated()
    metrics, imp, oof = rf.cv_compare(df, "any", ["linear", "forest"], k=3, reps=1, perms=1, leaf=20, trees=40, tag="t", log=lambda *_: None)
    assert (metrics["auc"] > 0.75).all()
    share = imp.groupby(["model", "feature"])["drop"].mean().unstack()
    assert (share.idxmax(axis=1) == "Size").all()
    assert (share["Popularity"] < share["Size"] / 10).all()
    assert set(oof) == {"linear", "forest"} and all(len(v) == len(df) for v in oof.values())


def test_count_models_explain_part_of_the_deviance_and_importance_is_a_deviance_increase():
    df = simulated()
    metrics, imp, _ = rf.cv_compare(df, "count", ["linear", "boost"], k=3, reps=1, perms=1, leaf=20, trees=40, tag="t", log=lambda *_: None)
    assert (metrics["dev_explained"] > 0.05).all()
    drops = imp.groupby(["model", "feature"])["drop"].mean().unstack()
    assert (drops[["Size", "Main provider"]].min(axis=1) > drops[["Popularity", "Archived"]].max(axis=1)).all()


def test_owner_bootstrap_of_a_model_against_itself_is_zero_and_the_interval_is_ordered():
    df = simulated()
    _, _, oof = rf.cv_compare(df, "any", ["linear", "forest"], k=3, reps=1, perms=1, leaf=20, trees=40, tag="t", do_importance=False, log=lambda *_: None)
    assert rf.owner_boot_delta(df, "any", oof, "linear", "linear", n=20) == (0.0, 0.0, 0.0)
    mean, lo, hi = rf.owner_boot_delta(df, "any", oof, "forest", "linear", n=50)
    assert lo <= mean <= hi


def test_summary_shares_add_to_100_per_model(tmp_path):
    df = simulated(900)
    metrics, imp, _ = rf.cv_compare(df, "any", ["linear", "forest"], k=3, reps=2, perms=1, leaf=20, trees=20, tag="main", log=lambda *_: None)
    metrics.to_csv(tmp_path / "cv_metrics.csv", index=False)
    imp.to_csv(tmp_path / "importance.csv", index=False)
    rf.summarise(tmp_path)
    shares = pd.read_csv(tmp_path / "importance_summary.csv").groupby(["target", "model"])["share_pct"].sum()
    assert np.allclose(shares, 100, atol=0.1)
    assert (tmp_path / "metrics_summary.csv").exists()
