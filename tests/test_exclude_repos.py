import csv
import importlib.util
import json
import sqlite3
import sys
from pathlib import Path

import pytest

from terrasmells.repo_filter import classify, verdict

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("exclude_repos", SCRIPTS / "exclude_repos.py")
excl = importlib.util.module_from_spec(spec)
sys.modules["exclude_repos"] = excl
spec.loader.exec_module(excl)


def labels(full, desc="", topics="[]", **kw):
    return {h.label for h in classify(full, desc, topics, **kw)}


# --- metadata rules ----------------------------------------------------------------------


@pytest.mark.parametrize("full,desc,expected", [
    ("bridgecrewio/terragoat", "", "terragoat"),
    ("someone/TerraGoat-fork", "", "terragoat"),
    ("drata-compliance-as-code/terrafail", "", "terrafail"),
    ("x/cloudgoat", "", "other-goat"),
    ("x/aws-vulnerable-lab", "", "vulnerable-name"),
    ("x/infra", "An intentionally vulnerable Terraform project", "intentionally-insecure"),
    ("x/infra", "Vulnerable by Design AWS lab", "vulnerable-by-design"),
    ("hashicorp-education/learn-consul-x", "", "hashicorp-education"),
    ("x/learn-terraform-github-actions", "", "learn-terraform"),
    ("x/hashicat-app", "", "hashicat"),
    ("x/terraform-workshop", "", "workshop"),
    ("x/terraform-beginner-bootcamp-2023", "", "bootcamp"),
    ("x/terraform-course", "", "course"),
    ("x/infra", "Exercise files for the Pluralsight course", "exercise"),
    ("x/terraform-up-and-running-code", "", "up-and-running"),
    ("x/terraform-101", "", "101"),
])
def test_rules_that_should_fire(full, desc, expected):
    assert expected in labels(full, desc)


@pytest.mark.parametrize("full,desc", [
    ("x/terraform-example-module", "Terraform module for VPCs"),          # "example", "demo", "sample" are not rules
    ("x/demo-app", "A demo"),
    ("x/home-lab", "My homelab with Terraform"),
    ("x/practice", "Learning and practice"),
    ("x/terraform-aws-insecure-ec2-key-pair", "Creates an SSH key pair"),   # "insecure" alone is not enough
    ("vulna-felickz/advanced-security-terraform", ""),                     # "vuln" inside an owner name
    ("x/blog-stats", "goat counter installation to produce some stats"),   # unrelated "goat"
    ("x/terraform-example", "Terraform example repository"),               # must not read "terraform-exam" + "ple"
    ("x/aws-vulnerability-alert", "Runbook for a vulnerability alert"),
    ("x/recourse", "of course the code works"),
    ("x/learning-notes", "my notes"),
])
def test_rules_that_should_not_fire(full, desc):
    assert verdict(classify(full, desc, "[]")) == ""


def test_verdict_prefers_vulnerable_and_reads_topics():
    assert verdict(classify("x/terragoat-workshop", "", "[]")) == "vulnerable"
    assert verdict(classify("x/tool", "", '["terraform","tutorial"]')) == "tutorial"
    assert verdict(classify("x/tool", "", "not json, workshop")) == "tutorial"
    assert verdict(classify("x/tool", None, None)) == ""
    assert verdict(classify("noslash", "", "[]")) == ""


def test_broad_words_only_with_broad_flag():
    assert labels("x/terraform-demo", "") == set()
    assert "broad:demo" in labels("x/terraform-demo", "", broad=True)
    assert "broad:learning" in labels("x/tool", "learning terraform", broad=True)


def test_hit_records_where_and_what_matched():
    hit = next(h for h in classify("x/infra", "A tutorial on VPCs", "[]") if h.label == "tutorial")
    assert (hit.cls, hit.field, hit.matched.lower()) == ("tutorial", "description", "tutorial")


# --- the exclusion script ----------------------------------------------------------------


def instance_rows(repo, n, resource="aws_db_instance.main", sig="s", rule="enc_rest.db_instance", status="insecure", base="main.tf"):
    return [[repo, f"repo-terrads/{repo}/{base}", i + 1, f"{rule}", status, f"{resource}{i}", f"{sig}{i}"] for i in range(n)]


@pytest.fixture
def world(tmp_path):
    db = tmp_path / "t.sqlite"
    con = sqlite3.connect(db)
    con.execute("create table Repositories (Id integer, FullName text, Description text, Topics text)")
    repos = [
        (1, "bridgecrewio/terragoat", "", "[]"),                 # seed (vulnerable)
        (2, "a/terragoat-fork", "", "[]"),                       # seed
        (3, "b/terragoat2", "", "[]"),                           # seed
        (4, "c/renamed-copy", "", "[]"),                         # copy of the seeds under another name
        (5, "d/one-shared-snippet", "", "[]"),                   # shares only two findings: not enough
        (6, "e/mostly-own-code", "", "[]"),                      # shares three of ten: share too low
        (7, "f/real-project", "A real project", "[]"),
        (8, "g/learn-terraform-x", "", "[]"),                    # seed (tutorial) without findings
    ]
    con.executemany("insert into Repositories values (?,?,?,?)", repos)
    con.commit()
    con.close()
    inst = tmp_path / "instances.csv"
    rows = []
    for seed in ("1", "2", "3"):
        rows += instance_rows(seed, 5)
    rows += instance_rows("4", 5)                                # all five findings shared with the seeds
    rows += instance_rows("5", 2)                                # two shared findings
    rows += instance_rows("6", 3) + instance_rows("6", 7, resource="own.res", sig="own")   # 3 of 10
    rows += instance_rows("7", 4, resource="x.y", sig="u")
    rows += instance_rows("4", 3, status="absent", resource="abs", sig="a")
    rows += instance_rows("1", 1, rule="publicip.aws_subnet", resource="pub", sig="p")
    with open(inst, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["REPO_ID", "FILE_NAME", "LINE", "RULE", "STATUS", "RESOURCE", "SIG"])
        w.writerows(rows)
    return {"db": db, "inst": inst, "out": tmp_path / "list" / "excluded"}


def run(world, *extra):
    return excl.main(["--db", str(world["db"]), "--instances", str(world["inst"]), "--out", str(world["out"]), *extra])


def read(world):
    with open(f"{world['out']}.csv", newline="") as fh:
        return {r["REPO_ID"]: r for r in csv.DictReader(fh)}


def test_metadata_seeds_and_content_copies(world):
    assert run(world) == 0
    got = read(world)
    assert set(got) == {"1", "2", "3", "4", "8"}
    assert (got["1"]["CLASS"], got["1"]["SOURCE"], got["1"]["REASON"]) == ("vulnerable", "metadata", "terragoat")
    assert (got["4"]["CLASS"], got["4"]["SOURCE"], got["4"]["REASON"]) == ("vulnerable", "content", "copy-of-excluded")
    assert "5/8 findings" in got["4"]["EVIDENCE"] or "8/8 findings" in got["4"]["EVIDENCE"]
    assert got["8"]["CLASS"] == "tutorial"
    summary = json.loads(Path(f"{world['out']}.summary.json").read_text())
    assert summary["excluded"] == 5 and summary["by_class_source"]["vulnerable/content"] == 1
    assert summary["thresholds"]["min_hits"] == 3


def test_thresholds_can_be_loosened_or_tightened(world):
    assert run(world, "--min-hits", "2", "--min-share", "0.5") == 0
    assert "5" in read(world)                                    # two shared findings are enough now
    assert run(world, "--min-hits", "9") == 0
    assert "4" not in read(world)                                # not enough shared findings


def test_evidence_statuses_and_ruled_out_rules(world):
    assert run(world, "--statuses", "insecure") == 0
    assert "4" in read(world)
    # the public-IP finding on a seed never becomes a template
    fps = excl.read_fingerprints(world["inst"], ("insecure",))
    assert not any(fp[1].startswith("publicip.") for items in fps.values() for fp in items)


def test_broad_file_lists_what_loose_words_add(world, tmp_path):
    con = sqlite3.connect(world["db"])
    con.execute("insert into Repositories values (9, 'h/demo-site', 'A demo', '[]')")
    con.commit()
    con.close()
    assert run(world, "--broad") == 0
    with open(f"{world['out']}.broad.csv", newline="") as fh:
        extra = {r["REPO_ID"]: r["REASON"] for r in csv.DictReader(fh)}
    assert extra == {"9": "broad:demo"}
    assert "9" not in read(world)


def test_content_step_gives_the_same_answer_whatever_the_set_order():
    """Equally common source repositories and tied class votes are resolved by rule, not by hash order."""
    for round_ in range(40):                                       # new strings each round, so a new hash order each round
        tag = f"r{round_}"
        fp1, fp2 = ("a.tf", f"{tag}.one", "res", "s1"), ("b.tf", f"{tag}.two", "res", "s2")
        seeds = {"3": "tutorial", "4": "tutorial", "5": "tutorial", "1": "vulnerable", "2": "vulnerable", "6": "vulnerable"}
        fps = {rid: {fp1} for rid in ("3", "4", "5")} | {rid: {fp2} for rid in ("1", "2", "6")} | {"9": {fp1, fp2}}
        found, _ = excl.content_pass(seeds, fps, min_seeds=3, min_hits=2, min_share=0.5)
        assert found["9"] == ("vulnerable", 2, 2, ["1", "2"]), (round_, found["9"])
