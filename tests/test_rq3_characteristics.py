"""Tests for rq3_characteristics.py: repository table, bands, owner-cluster bootstrap and regressions."""
import csv
import importlib.util
import sqlite3
import sys
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")
pd = pytest.importorskip("pandas")
pytest.importorskip("statsmodels")

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("rq3_characteristics", SCRIPTS / "rq3_characteristics.py")
rq3 = importlib.util.module_from_spec(spec)
sys.modules["rq3_characteristics"] = rq3
spec.loader.exec_module(rq3)

SHARED_HEAD = ["REPO_ID", "FILE_NAME", "PARSE_OK", "FAILURE_CLASS", "RAW_LINES", "NONBLANK_LINES", "HARD_CODE_SECR", "HTTP_USAG", "BIND_USAG",
               "SUSP_COMM", "INTE_CHCK", "HARD_CODE_UNAME", "HARD_CODE_PASS", "TOTAL"]


def write(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        csv.writer(fh, lineterminator="\n").writerows(rows)


@pytest.fixture
def world(tmp_path):
    def f(repo, lines, secret=0, http=0, ip=0, comment=0, integrity=0, ok="True"):
        return [repo, f"r/{repo}/x.tf", ok, "", lines + 5, lines, secret, http, ip, comment, integrity, 0, 0, secret + http + ip + comment + integrity]
    write(tmp_path / "full_adapted.csv", [SHARED_HEAD, f("1", 500, secret=3, ip=2), f("1", 500), f("1", 999, secret=99, ok="False"),
                                          f("2", 1000, http=1), f("3", 1000), f("4", 100, secret=50), f("5", 100, comment=1)])
    write(tmp_path / "full_tfspecific.repo_rules.csv", [["REPO_ID", "RULE", "RESOURCES", "INSECURE", "ABSENT", "COVERED", "DYNAMIC", "SECURE", "UNSET"],
                                                        ["1", "enc.a", 5, 2, 0, 0, 0, 3, 0], ["1", "iam.x", 0, 4, 0, 0, 0, 0, 0], ["1", "publicip.x", 3, 3, 0, 0, 0, 0, 0],
                                                        ["2", "enc.a", 4, 0, 0, 0, 0, 4, 0], ["4", "enc.a", 60, 50, 0, 0, 0, 10, 0]])
    write(tmp_path / "excluded.csv", [["REPO_ID", "FULL_NAME", "CLASS"], ["4", "tut/x", "tutorial"]])
    con = sqlite3.connect(tmp_path / "t.sqlite")
    con.executescript("""
        create table Repositories (Id integer, FullName text, CreatedAt text, LatestCommitAt text, License text, StarCount integer,
                                   ForkCount integer, Archived integer, SizeInKb integer);
        create table Modules (Id integer, RepositoryId integer);
        create table Resources (Id integer, ModuleId integer, ResourceType text, Provider text);""")
    con.executemany("insert into Repositories values (?,?,?,?,?,?,?,?,?)", [
        (1, "Acme/a", "2020-01-01 00:00:00", "2021-01-01 00:00:00", "MIT", 0, 0, 0, 10), (2, "acme/b", "2024-01-01 00:00:00", "2026-01-01 00:00:00", "MIT", 5, 1, 1, 20),
        (3, "bob/c", "2025-06-01 00:00:00", "2026-07-01 00:00:00", "Apache-2.0", 120, 30, 0, 30), (4, "tut/x", "2019-01-01 00:00:00", "2019-02-01 00:00:00", "MIT", 0, 0, 0, 1),
        (5, "cat/d", "2018-01-01 00:00:00", "2018-02-01 00:00:00", "MIT", 0, 0, 0, 1)])
    con.executemany("insert into Modules values (?,?)", [(10, 1), (11, 2), (12, 3), (13, 4)])
    con.executemany("insert into Resources values (?,?,?,?)", [(i, 10, "Managed", "aws") for i in range(3)] + [(i, 10, "Managed", "azurerm") for i in range(3, 5)] +
                    [(5, 10, "Data", "google"), (6, 10, "Data", "google"), (7, 10, "Data", "google")] +        # data sources do not count
                    [(8, 11, "Managed", "azurerm"), (9, 12, "Managed", "google-beta"), (20, 12, "Managed", "google")])
    con.commit()
    con.close()
    return tmp_path


def frame(world):
    return rq3.build_frame(world / "full_adapted.csv", world / "full_tfspecific.repo_rules.csv", world / "t.sqlite", {"4"}).set_index("repo_id")


# --- the table of repositories ----------------------------------------------------------------


def test_provider_group_takes_the_provider_with_most_managed_resources():
    assert rq3.provider_group({"aws": 3, "azurerm": 9}) == "azure"
    assert rq3.provider_group({"google": 1, "google-beta": 5}) == "google"
    assert rq3.provider_group({"kubernetes": 4, "aws": 4}) == "aws"      # a tie goes to the provider first in order, always the same one
    assert rq3.provider_group({"oci": 2}) == "other" and rq3.provider_group({}) == "none"


def test_frame_counts_kept_parsed_files_and_leaves_out_pattern_and_skipped_rules(world):
    df = frame(world)
    assert sorted(df.index) == ["1", "2", "3", "5"]                       # repository 4 is excluded
    r1 = df.loc["1"]
    assert (r1.lines, r1.shared, r1.shared_noip, r1.files) == (1000, 5, 3, 2)   # the file that failed to parse does not count
    assert (r1.tf, r1.tf_judged) == (2, 5)                                 # not the IAM pattern rule (no resource count), not publicip
    assert (df.loc["2"].tf, df.loc["2"].tf_judged, df.loc["3"].tf_judged) == (0, 4, 0)
    assert df.loc["1", "owner"] == df.loc["2", "owner"] == "acme"          # owners are compared in lower case
    assert df["has_judged"].tolist() == [1, 1, 0, 0]


def test_frame_dates_providers_and_snapshot(world):
    df = frame(world)
    assert df.attrs["snapshot"] == pd.Timestamp("2026-07-01")
    assert df.loc["1", "span_years"] == pytest.approx(366 / 365.25, abs=0.01)
    assert df.loc["2", "inactive_years"] == pytest.approx(181 / 365.25, abs=0.01)
    assert [df.loc[i, "provider"] for i in "1235"] == ["aws", "azure", "google", "none"]   # repository 1 has three aws and two azure resources
    assert df.loc["1", "n_providers"] == 2 and df.loc["3", "n_providers"] == 2 and df.loc["5", "n_providers"] == 0


def test_a_repository_without_a_metadata_row_is_an_error(world):
    con = sqlite3.connect(world / "t.sqlite")
    con.execute("delete from Repositories where Id = 3")
    con.commit()
    con.close()
    with pytest.raises(ValueError, match="no metadata row"):
        frame(world)


# --- bands ------------------------------------------------------------------------------------


def test_band_edges():
    df = pd.DataFrame({"stars": [0, 1, 2, 9, 10, 99, 100], "forks": [0, 1, 2, 9, 10, 11, 500], "lines": [50, 100, 999, 1000, 9999, 10000, 100000],
                       "created": pd.to_datetime(["2018-12-31", "2019-01-01", "2020-12-31", "2021-01-01", "2024-06-01", "2025-01-01", "2026-01-01"]),
                       "inactive_years": [0.0, 0.49, 0.5, 1.0, 3.99, 4.0, 9.0], "archived": [0, 1, 0, 0, 0, 0, 0], "provider": ["aws"] * 7,
                       "n_providers": [0, 1, 1, 2, 3, 4, 9], "License": ["MIT"] * 7})
    b = rq3.bands(df)
    assert b["Stars"].astype(str).tolist() == ["0", "1", "2-9", "2-9", "10-99", "10-99", "100+"]
    assert b["Forks"].astype(str).tolist() == ["0", "1", "2-9", "2-9", "10+", "10+", "10+"]
    assert b["Year created"].astype(str).tolist() == ["2018 or earlier", "2019-2020", "2019-2020", "2021-2022", "2023-2024", "2025-2026", "2025-2026"]
    assert b["Since last commit"].astype(str).tolist() == ["under 6 months", "under 6 months", "6-12 months", "1-2 years", "2-4 years", "over 4 years", "over 4 years"]
    assert b["Code size (non-blank lines)"].astype(str).tolist() == ["under 100", "100-999", "100-999", "1,000-9,999", "1,000-9,999", "10,000-99,999", "100,000+"]
    assert b["Providers used"].astype(str).tolist() == ["none", "1", "1", "2", "3 or more", "3 or more", "3 or more"]


def toy(owners):
    n = len(owners)
    rng = np.random.default_rng(1)
    shared = rng.poisson(2, n)
    return pd.DataFrame({"owner": owners, "n": 1, "any_shared": (shared > 0).astype(int), "has_judged": 1, "any_tf": (rng.poisson(0.5, n) > 0).astype(int),
                         "shared": shared, "kloc": rng.uniform(0.5, 2, n), "tf": rng.poisson(1, n), "tf_judged": rng.integers(5, 20, n), "lines": 1000})


def test_bootstrap_interval_contains_the_estimate_and_is_reproducible():
    df = toy([f"o{i % 50}" for i in range(400)])
    lab = pd.Series(["a"] * 400, index=df.index)
    t1 = rq3.band_table(df, lab, "x", boot=200, seed=3)
    t2 = rq3.band_table(df, lab, "x", boot=200, seed=3)
    pd.testing.assert_frame_equal(t1, t2)
    r = t1.iloc[0]
    assert r.dens_shared == pytest.approx(df["shared"].sum() / df["kloc"].sum())
    assert r.rate_tf == pytest.approx(100 * df["tf"].sum() / df["tf_judged"].sum())
    assert r.dens_shared_lo <= r.dens_shared <= r.dens_shared_hi and r.pct_shared_lo <= r.pct_shared <= r.pct_shared_hi


def test_the_bootstrap_resamples_owners_not_repositories():
    one_owner = toy(["same"] * 300)
    lab = pd.Series(["a"] * 300, index=one_owner.index)
    r = rq3.band_table(one_owner, lab, "x", boot=100).iloc[0]
    assert r.dens_shared_lo == pytest.approx(r.dens_shared) == pytest.approx(r.dens_shared_hi)       # one cluster: nothing to resample
    many = toy([f"o{i}" for i in range(300)])
    r2 = rq3.band_table(many, pd.Series(["a"] * 300, index=many.index), "x", boot=100).iloc[0]
    assert r2.dens_shared_hi > r2.dens_shared_lo


# --- models -----------------------------------------------------------------------------------


def simulated(n=20000, seed=7):
    rng = np.random.default_rng(seed)
    lines = np.exp(rng.normal(6.5, 1.2, n)).round().clip(10)
    stars = rng.poisson(0.4, n)
    inactive = rng.uniform(0, 5, n)
    prov = rng.choice(["aws", "azure", "google", "other", "none"], n, p=[.5, .2, .1, .15, .05])
    log_rate = -1.0 - 0.15 * np.log2(lines / 1000) + 0.10 * inactive + np.where(prov == "azure", np.log(2), 0)        # per KLOC
    shared = rng.poisson(np.exp(log_rate) * lines / 1000)
    judged = rng.integers(0, 40, n)
    tf = rng.binomial(judged, np.where(prov == "azure", 0.10, 0.05))
    return pd.DataFrame({"owner": rng.integers(0, 6000, n).astype(str), "lines": lines, "kloc": lines / 1000, "stars": stars, "forks": stars, "span_years": rng.uniform(0, 5, n),
                         "inactive_years": inactive, "archived": rng.integers(0, 2, n), "provider": prov, "shared": shared, "any_shared": (shared > 0).astype(int),
                         "tf": tf, "tf_judged": judged, "any_tf": (tf > 0).astype(int)})


def test_poisson_model_recovers_known_rate_ratios_with_the_offset():
    res = rq3.fit(simulated(), "shared", "poisson").set_index("term")
    assert res.loc["log2_size", "ratio"] == pytest.approx(np.exp(-0.15), rel=0.05)        # per doubling of lines, as simulated
    assert res.loc["inactive_years", "ratio"] == pytest.approx(np.exp(0.10), rel=0.05)
    assert res.loc["prov_azure", "ratio"] == pytest.approx(2.0, rel=0.08)
    assert res.loc["prov_google", "lo"] <= 1.0 <= res.loc["prov_google", "hi"]            # no effect was put in
    assert res.loc["log2_size", "n"] == 20000


def test_terraform_specific_model_uses_what_was_judged_and_drops_repositories_with_nothing_judged():
    d = simulated()
    d.loc[d["provider"] == "none", ["tf", "tf_judged", "any_tf"]] = 0                       # as in the data: no managed resources, nothing judged
    res = rq3.fit(d, "tf", "poisson").set_index("term")
    assert res.loc["log2_size", "n"] == int((d["tf_judged"] > 0).sum()) < len(d)
    assert res.loc["prov_azure", "ratio"] == pytest.approx(2.0, rel=0.12)
    assert "prov_none" not in res.index                                                       # nobody left in that group, so no term


def test_logit_model_has_the_expected_direction_and_a_label_can_rename_the_outcome():
    res = rq3.fit(simulated(), "any_shared", "logit", label="renamed")
    assert set(res["outcome"]) == {"renamed"}
    r = res.set_index("term")
    assert r.loc["log2_size", "ratio"] > 1 and r.loc["inactive_years", "ratio"] > 1 and r.loc["prov_azure", "ratio"] > 1


# --- the command ------------------------------------------------------------------------------


def big_world(tmp_path, n=500, seed=5):
    """A few hundred repositories in the files the script reads, with a known drift: Azure repositories hold more settings."""
    rng = np.random.default_rng(seed)
    shared, rules, repos, modules, resources = [SHARED_HEAD], [["REPO_ID", "RULE", "RESOURCES", "INSECURE", "ABSENT", "COVERED", "DYNAMIC", "SECURE", "UNSET"]], [], [], []
    rid_res = 0
    for i in range(1, n + 1):
        prov = rng.choice(["aws", "azurerm", "google", "oci"], p=[.5, .25, .15, .1])
        lines = int(np.exp(rng.normal(6, 1)))
        secret = rng.poisson(0.002 * lines * (2 if prov == "azurerm" else 1))
        shared.append([str(i), "f.tf", "True", "", lines + 3, lines, secret, 0, rng.poisson(0.002 * lines), 0, 0, 0, 0, 0])
        judged = 0 if prov == "oci" else int(rng.integers(1, 12))
        if judged:
            rules.append([str(i), "enc.a", judged, rng.binomial(judged, 0.2 if prov == "azurerm" else 0.1), 0, 0, 0, 0, 0])
        stars = int(rng.poisson(0.5))
        repos.append((i, f"owner{i % 120}/r{i}", f"{2018 + i % 8}-03-01 00:00:00", f"{2022 + i % 4}-06-01 00:00:00", "MIT", stars, stars, int(i % 17 == 0), 10))
        modules.append((i, i))
        for _ in range(3):
            rid_res += 1
            resources.append((rid_res, i, "Managed", prov))
    write(tmp_path / "b_adapted.csv", shared)
    write(tmp_path / "b_tf.repo_rules.csv", rules)
    con = sqlite3.connect(tmp_path / "b.sqlite")
    con.executescript("""create table Repositories (Id integer, FullName text, CreatedAt text, LatestCommitAt text, License text, StarCount integer,
                         ForkCount integer, Archived integer, SizeInKb integer);
                         create table Modules (Id integer, RepositoryId integer);
                         create table Resources (Id integer, ModuleId integer, ResourceType text, Provider text);""")
    con.executemany("insert into Repositories values (?,?,?,?,?,?,?,?,?)", repos)
    con.executemany("insert into Modules values (?,?)", modules)
    con.executemany("insert into Resources values (?,?,?,?)", resources)
    con.commit()
    con.close()
    return tmp_path


def test_cli_end_to_end_on_a_few_hundred_repositories(tmp_path, capsys):
    w = big_world(tmp_path)
    out = tmp_path / "out"
    code = rq3.main(["--prefix", str(w / "b"), "--tf-out", str(w / "b_tf"), "--db", str(w / "b.sqlite"), "--out-dir", str(out), "--boot", "30",
                     "--baselines", str(SCRIPTS.parent / "baselines")])
    text = capsys.readouterr()
    assert code == 0, text.err
    assert "Repositories: 500 kept" in text.out and "### Bands" in text.out and "### Models" in text.out and "### The main provider and each smell" in text.out
    assert "### Does RQ1's gap depend on who is in the sample?" in text.out and "| Both |" in text.out
    bands = pd.read_csv(out / "rq3_bands.csv")
    for name, group in bands.groupby("characteristic"):
        assert group["repos"].sum() == 500, name                        # every repository falls in exactly one band of each characteristic
    models = pd.read_csv(out / "rq3_models.csv")
    azure = models[(models["outcome"] == "tf") & (models["term"] == "prov_azure")].iloc[0]
    assert azure["ratio"] > 1.2                                            # Azure repositories carry more of them, as built in
    assert set(models["outcome"]) >= {"any_shared", "any_tf", "shared", "tf", "any_shared_noip", "shared_noip", "tf_forks"}


def test_cli_reports_a_missing_input(world, capsys, tmp_path):
    assert rq3.main(["--prefix", str(world / "nope" / "full"), "--tf-out", str(world / "full_tfspecific"), "--db", str(world / "t.sqlite"),
                     "--baselines", str(SCRIPTS.parent / "baselines")]) == 2
    assert "error:" in capsys.readouterr().err
