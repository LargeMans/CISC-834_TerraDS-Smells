import csv
import importlib.util
import json
import re
from collections import Counter
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


make_oracle = load("make_oracle")
score_oracle = load("score_oracle")

FIXTURE = (
    '# TODO tighten this\n'                                      # 1  comment, flagged by all
    '# workaround for the old agent\n'                           # 2  comment, cue only
    'resource "aws_db_instance" "db" {\n'                        # 3
    '  password = "hunter2"\n'                                   # 4  secret, flagged by all
    '  url      = "http://example.com/x"\n'                      # 5  http, flagged by all
    '}\n'                                                        # 6
    'resource "aws_security_group_rule" "r" {\n'                 # 7
    '  type        = "ingress"\n'                                # 8
    '  cidr_blocks = ["0.0.0.0/0"]\n'                            # 9  ip, flagged by all
    '}\n'                                                        # 10
    'resource "aws_lb_listener" "l" {\n'                         # 11
    '  protocol = "HTTP"\n'                                      # 12 http, cue only
    '}\n'                                                        # 13
    'resource "aws_security_group_rule" "v6" {\n'                # 14
    '  ipv6_cidr_blocks = ["::/0"]\n'                            # 15 ip, cue only
    '}\n'                                                        # 16
    'resource "x" "y" {\n'                                       # 17
    '  source = "https://example.com/tool.jar"\n'                # 18 integrity, cue only
    '  access_key = "AKIAEXAMPLE"\n'                             # 19 secret, adapted_tf only
    '  token = "abcdef"\n'                                       # 20 secret, adapted + adapted_tf
    '}\n'
)
HOSTILE = '# TODO </script><script>window.__pwned = 1</script>   end\nx = 1\n'


def make_tree(tmp_path, files):
    root = tmp_path / "root"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    paths = tmp_path / "paths.txt"
    paths.write_text("\n".join(files) + "\n")
    return root, paths


@pytest.fixture
def tree(tmp_path):
    return make_tree(tmp_path, {"repo-terrads/1/1/a.tf": FIXTURE, "repo-terrads/2/b.tf": HOSTILE})


def build(root, paths_file):
    rels = [ln for ln in paths_file.read_text().splitlines() if ln]
    return make_oracle.build_pool(root, rels)


# --- identity -----------------------------------------------------------------


def test_normalize_path_strips_only_the_redundant_repo_folder():
    assert make_oracle.normalize_path("repo-terrads/12/12/main.tf") == ("12", "main.tf")
    assert make_oracle.normalize_path("repo-terrads/12/modules/x.tf") == ("12", "modules/x.tf")
    assert make_oracle.normalize_path("repo-terrads/12/123/x.tf") == ("12", "123/x.tf")
    assert make_oracle.normalize_path("somewhere/else.tf") == ("", "somewhere/else.tf")


def test_item_id_is_stable_across_path_layouts(tmp_path):
    a = make_tree(tmp_path / "a", {"repo-terrads/1/1/a.tf": FIXTURE})
    b = make_tree(tmp_path / "b", {"repo-terrads/1/a.tf": FIXTURE})
    ids = []
    for root, paths in (a, b):
        sites, _ = build(root, paths)
        items, _ = make_oracle.draw_sample(sites, 1, 8, 14, 200, 12)
        ids.append(sorted(i["item_id"] for i in items))
    assert ids[0] == ids[1] and len(ids[0]) == len(set(ids[0]))


# --- pool and strata ----------------------------------------------------------


def stratum_of(sites, smell, line):
    (hit,) = [s for s in sites if s["smell"] == smell and s["line"] == line and s["path"] == "a.tf"]
    return make_oracle.stratum_name(hit["flags"])


def test_strata_follow_the_rule_sets(tree):
    sites, stats = build(*tree)
    assert stats["parsed"] == 2
    assert stratum_of(sites, "comment", 1) == "paper+adapted+adapted_tf"
    assert stratum_of(sites, "comment", 2) == "cue_only"
    assert stratum_of(sites, "secret", 4) == "paper+adapted+adapted_tf"
    assert stratum_of(sites, "secret", 19) == "adapted_tf"
    assert stratum_of(sites, "secret", 20) == "adapted+adapted_tf"
    assert stratum_of(sites, "http", 5) == "paper+adapted+adapted_tf"
    assert stratum_of(sites, "http", 12) == "cue_only"
    assert stratum_of(sites, "ip", 9) == "paper+adapted+adapted_tf"
    assert stratum_of(sites, "ip", 15) == "cue_only"
    assert stratum_of(sites, "integrity", 18) == "cue_only"


def test_a_cue_on_a_flagged_site_is_not_a_second_site(tree):
    sites, _ = build(*tree)
    keys = [(s["source_path"], s["smell"], s["line"], s["key"]) for s in sites]
    assert len(keys) == len(set(keys))
    # `password` matches the loose secret cue too, but it stays one site, in its flagged stratum
    assert stratum_of(sites, "secret", 4) == "paper+adapted+adapted_tf"


def test_a_second_credential_on_a_flagged_line_is_still_a_candidate(tmp_path):
    root, paths = make_tree(tmp_path, {"repo-terrads/1/a.tf": 'x = { username = "bob", psk = "abc12345" }\n'})
    sites, _ = build(root, paths)
    found = {s["key"]: make_oracle.stratum_name(s["flags"]) for s in sites if s["smell"] == "secret"}
    assert found == {"username": "adapted+adapted_tf", "psk": "cue_only"}


def test_unparsable_and_missing_files_are_counted_not_sampled(tmp_path):
    root, paths = make_tree(tmp_path, {"repo-terrads/1/bad.tf": '# TODO x\nresource "a" "b" {\n  x =\n'})
    paths.write_text("repo-terrads/1/bad.tf\nrepo-terrads/1/gone.tf\n../escape.tf\n")
    sites, stats = build(root, paths)
    assert sites == [] and stats["parse_failed"] == 1 and stats["missing_file"] == 1 and stats["unsafe_path"] == 1


# --- sampling -----------------------------------------------------------------


def many_sites(n_flagged, n_cue):
    base = {"key": "k", "text": "t", "where": "attr", "context": "", "repo_id": "1", "path": "f.tf", "source_path": "f.tf", "full": None}
    sites = [{**base, "smell": "ip", "line": i, "flags": (True, True, True)} for i in range(1, n_flagged + 1)]
    sites += [{**base, "smell": "ip", "line": 1000 + i, "flags": (False, False, False)} for i in range(n_cue)]
    return sites


def test_sample_sizes_census_and_determinism():
    sites = many_sites(300, 5)
    items, strata = make_oracle.draw_sample(sites, 834, n_small=8, n_large=14, large_at=200, n_cue=12)
    by = {r["stratum"]: r for r in strata}
    assert by["paper+adapted+adapted_tf"]["N"] == 300 and by["paper+adapted+adapted_tf"]["n"] == 14
    assert by["cue_only"]["N"] == 5 and by["cue_only"]["n"] == 5  # a small stratum is judged in full
    assert len(items) == 19
    again, _ = make_oracle.draw_sample(sites, 834, 8, 14, 200, 12)
    assert [i["item_id"] for i in items] == [i["item_id"] for i in again]
    other, _ = make_oracle.draw_sample(sites, 835, 8, 14, 200, 12)
    assert {i["item_id"] for i in items} != {i["item_id"] for i in other}


def test_each_stratum_has_its_own_random_stream():
    sites = many_sites(300, 50)
    first, _ = make_oracle.draw_sample(sites, 7, 8, 14, 200, 12)
    extra = [{**sites[0], "smell": "http", "line": 9999, "key": "z", "flags": (True, False, False)}]
    second, _ = make_oracle.draw_sample(sites + extra, 7, 8, 14, 200, 12)
    ids = lambda items: {i["item_id"] for i in items if i["smell"] == "ip"}  # noqa: E731
    assert ids(first) == ids(second)


def test_items_are_shuffled_across_strata():
    items, _ = make_oracle.draw_sample(many_sites(300, 50), 834, 8, 14, 200, 12)
    order = [i["stratum"] for i in items]
    assert order != sorted(order) and [i["order"] for i in items] == list(range(1, len(items) + 1))


# --- the page -----------------------------------------------------------------


def run_cli(tree, out_dir, *extra):
    root, paths = tree
    code = make_oracle.main(["--paths", str(paths), "--root", str(root), "--out-dir", str(out_dir), *extra])
    return code


def embedded(html):
    match = re.search(r'<script type="application/json" id="oracle-data">(.*?)</script>', html, re.S)
    return json.loads(match.group(1))


def test_cli_writes_files_and_a_blinded_page(tree, tmp_path):
    out = tmp_path / "oracle"
    assert run_cli(tree, out) == 0
    assert sorted(p.name for p in out.iterdir()) == ["items.csv", "label.html", "oracle-info.json", "strata.csv"]
    html = (out / "label.html").read_text(encoding="utf-8")
    data = embedded(html)
    assert len(data["items"]) == 11
    for hidden in ("cue_only", "adapted_tf", "paper+adapted", "in_paper", "flagged_by", "stratum"):
        assert hidden not in html
    assert set(data["items"][0]) == {"id", "smell", "repo", "path", "line", "text", "start", "lines"}
    with open(out / "strata.csv", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert sum(int(r["N"]) for r in rows) == 11 and all(r["n"] == r["N"] for r in rows)


def test_untrusted_file_text_cannot_break_out_of_the_page(tree, tmp_path):
    out = tmp_path / "oracle"
    run_cli(tree, out)
    html = (out / "label.html").read_text(encoding="utf-8")
    assert "<script>window.__pwned" not in html and "</script><script>" not in html
    assert " " not in html
    hostile = [i for i in embedded(html)["items"] if i["path"] == "b.tf"]
    assert hostile and "</script><script>window.__pwned = 1</script>" in hostile[0]["text"] + "".join(hostile[0]["lines"])


def test_exclusion_list_leaves_a_repository_out_of_the_pool(tree, tmp_path):
    root, paths = tree
    excl = tmp_path / "excluded.csv"
    excl.write_text("REPO_ID,FULL_NAME,CLASS,SOURCE,REASON,EVIDENCE\n2,x/y,tutorial,metadata,workshop,x\n")
    out = tmp_path / "oracle"
    assert run_cli(tree, out, "--exclude", str(excl)) == 0
    items = embedded((out / "label.html").read_text(encoding="utf-8"))["items"]
    assert items and {i["repo"] for i in items} == {"1"}
    info = json.loads((out / "oracle-info.json").read_text())
    assert info["files"]["excluded_repo"] == 1 and info["exclusion_list"] == str(excl)
    assert make_oracle.main(["--paths", str(paths), "--root", str(root), "--exclude", str(tmp_path / "none.csv")]) == 2


def test_cli_errors(tmp_path):
    assert make_oracle.main(["--paths", str(tmp_path / "nope.txt")]) == 2
    root, paths = make_tree(tmp_path, {"repo-terrads/1/x.tf": 'x = 1\n'})
    assert make_oracle.main(["--paths", str(paths), "--root", str(root), "--out-dir", str(tmp_path / "o")]) == 1  # no sites


# --- agreement ----------------------------------------------------------------


def test_cohen_kappa_known_values():
    pairs = [("TP", "TP")] * 20 + [("TP", "FP")] * 5 + [("FP", "TP")] * 10 + [("FP", "FP")] * 15
    kappa, observed, n = score_oracle.cohen_kappa(pairs)
    assert n == 50 and observed == pytest.approx(0.7) and kappa == pytest.approx(0.4)
    assert score_oracle.cohen_kappa([("TP", "TP")] * 3 + [("FP", "FP")] * 3)[0] == pytest.approx(1.0)
    assert score_oracle.cohen_kappa([("TP", "TP")] * 4)[0] is None  # one category only: undefined
    assert score_oracle.cohen_kappa([])[2] == 0


def test_combine_agreement_disagreement_and_adjudication():
    lab = lambda v, t="": {"verdict": v, "tag": t, "notes": ""}  # noqa: E731
    first = {"a": lab("TP", "ingress"), "b": lab("TP"), "c": lab("FP"), "d": lab("TP")}
    second = {"a": lab("TP", "egress"), "b": lab("FP"), "c": lab("FP")}
    final, info = score_oracle.combine(["a", "b", "c", "d", "e"], first, second, {"b": lab("FP")})
    assert final["b"]["verdict"] == "FP" and info["adjudicated"] == 1
    assert final["a"]["tag"] == "ingress" and info["tag_differs"] == 1
    assert final["d"]["verdict"] == "TP" and info["single_rater"] == 1 and info["unlabelled"] == 1
    final, info = score_oracle.combine(["b"], first, second, None)
    assert final["b"]["verdict"] == "UNSURE" and info["disagreed_unresolved"] == 1


# --- estimation ---------------------------------------------------------------

PROFILES = ["paper", "adapted"]


def stratum(smell, name, N, n, paper, adapted):
    return {"smell": smell, "stratum": name, "N": N, "n": n, "flags": {"paper": paper, "adapted": adapted}}


def tally_of(**counts):
    return {("ip", name): Counter(c) for name, c in counts.items()}


def test_census_reproduces_exact_counts():
    strata = [stratum("ip", "both", 4, 4, True, True), stratum("ip", "cue_only", 2, 2, False, False)]
    tally = tally_of(both={"TP": 3, "FP": 1}, cue_only={"TP": 1, "FP": 1})
    res = score_oracle.score(strata, PROFILES, tally, draws=200)
    m = res[("ip", "paper")]
    assert m["flagged"] == 4 and m["est_true"] == pytest.approx(3)
    assert m["precision"] == pytest.approx(0.75) and m["recall"] == pytest.approx(0.75)
    assert m["f1"] == pytest.approx(0.75)
    assert m["precision_ci"] == (0.75, 0.75) and m["est_true_ci"] == (3, 3)  # nothing sampled: no spread


def test_sampled_strata_scale_up():
    strata = [stratum("ip", "both", 100, 10, True, True), stratum("ip", "cue_only", 100, 10, False, False)]
    tally = tally_of(both={"TP": 8, "FP": 2}, cue_only={"TP": 2, "FP": 8})
    res = score_oracle.score(strata, PROFILES, tally, draws=2000, seed=1)
    m = res[("ip", "paper")]
    assert m["est_true"] == pytest.approx(80) and m["precision"] == pytest.approx(0.8)
    assert m["recall"] == pytest.approx(80 / 100)
    lo, hi = m["precision_ci"]
    assert lo < 0.8 < hi and 0.4 < lo and hi < 1.0
    again = score_oracle.score(strata, PROFILES, tally, draws=2000, seed=1)[("ip", "paper")]
    assert again["precision_ci"] == m["precision_ci"]  # same seed, same interval


def test_known_part_of_a_stratum_is_not_estimated():
    # 8 of 10 sites judged true, all 10 judged: the true count is exactly 8, whatever the prior
    strata = [stratum("ip", "both", 10, 10, True, True)]
    res = score_oracle.score(strata, PROFILES, tally_of(both={"TP": 8, "FP": 2}), draws=100)
    assert res[("ip", "paper")]["est_true_ci"] == (8, 8)


def test_unsure_is_left_out_of_the_rate():
    strata = [stratum("ip", "both", 50, 15, True, True)]
    res = score_oracle.score(strata, PROFILES, tally_of(both={"TP": 8, "FP": 2, "UNSURE": 5}), draws=50)
    assert res[("ip", "paper")]["precision"] == pytest.approx(0.8)


def test_stratum_without_any_judgement_is_an_error():
    strata = [stratum("ip", "both", 50, 5, True, True)]
    with pytest.raises(ValueError, match="no TP/FP labels"):
        score_oracle.score(strata, PROFILES, tally_of(both={"UNSURE": 5}), draws=10)


def test_rule_sets_flag_different_strata():
    strata = [stratum("ip", "both", 10, 10, True, True), stratum("ip", "paper_only", 10, 10, True, False)]
    res = score_oracle.score(strata, PROFILES, tally_of(both={"TP": 9, "FP": 1}, paper_only={"TP": 1, "FP": 9}), draws=20)
    assert res[("ip", "paper")]["precision"] == pytest.approx(0.5)
    assert res[("ip", "adapted")]["precision"] == pytest.approx(0.9)
    assert res[("ip", "adapted")]["recall"] == pytest.approx(0.9 / 1.0)  # 9 of the 10 true sites in the pool
    assert res[("ip", "paper")]["recall"] == pytest.approx(1.0)
    assert res[("ALL", "paper")]["est_true"] == pytest.approx(10)


def test_variant_recodes_tagged_true_positives():
    items = [{"item_id": "a", "smell": "ip", "stratum": "both"}, {"item_id": "b", "smell": "ip", "stratum": "both"}]
    final = {"a": {"verdict": "TP", "tag": "egress"}, "b": {"verdict": "TP", "tag": "ingress"}}
    variant = score_oracle.VARIANTS["ip ingress/bind/other only"]
    assert score_oracle.make_tally(items, final)[("ip", "both")]["TP"] == 2
    t = score_oracle.make_tally(items, final, variant)[("ip", "both")]
    assert (t["TP"], t["FP"]) == (1, 1)


# --- end to end ---------------------------------------------------------------


def label_all(path, items, verdict="TP", rater="r"):
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["item_id", "rater", "verdict", "tag", "notes", "timestamp"])
        for it in items:
            w.writerow([it["item_id"], rater, verdict, "ingress" if it["smell"] == "ip" else "", "", ""])


def read_items(out):
    with open(out / "items.csv", newline="") as fh:
        return list(csv.DictReader(fh))


def test_score_cli_end_to_end(tree, tmp_path, capsys):
    out = tmp_path / "oracle"
    run_cli(tree, out)
    items = read_items(out)
    label_all(tmp_path / "l.csv", items)
    assert score_oracle.main(["--oracle-dir", str(out), "--labels", str(tmp_path / "l.csv"),
                              "--out-csv", str(tmp_path / "res.csv"), "--draws", "50"]) == 0
    printed = capsys.readouterr().out
    assert "As labelled" in printed and "Variant: ip ingress/bind/other only" in printed
    with open(tmp_path / "res.csv", newline="") as fh:
        rows = list(csv.DictReader(fh))
    everything = [r for r in rows if r["variant"] == "as labelled" and r["smell"] == "ALL" and r["rule_set"] == "adapted"]
    assert everything and float(everything[0]["precision"]) == pytest.approx(1.0)
    # every site was judged true: the adapted set flags 6 of the 11 sites, so recall is 6/11
    assert float(everything[0]["recall"]) == pytest.approx(6 / 11)


def test_score_cli_refuses_unlabelled_and_foreign_labels(tree, tmp_path, capsys):
    out = tmp_path / "oracle"
    run_cli(tree, out)
    items = read_items(out)
    # the two comment sites share a stratum, so leaving one out still leaves every stratum judged
    shared = [i for i in items if i["smell"] == "comment" and i["stratum"] == "paper+adapted+adapted_tf"]
    assert len(shared) == 2
    part = tmp_path / "part.csv"
    label_all(part, [i for i in items if i is not shared[0]])
    args = ["--oracle-dir", str(out), "--labels", str(part), "--draws", "20"]
    assert score_oracle.main(args) == 2 and "no label" in capsys.readouterr().err
    assert score_oracle.main(args + ["--allow-partial"]) == 0
    # a stratum with nothing judged cannot be estimated, even with --allow-partial
    label_all(part, [i for i in items if i["smell"] != "ip"])
    assert score_oracle.main(["--oracle-dir", str(out), "--labels", str(part), "--allow-partial"]) == 2
    assert "no TP/FP labels" in capsys.readouterr().err
    foreign = tmp_path / "foreign.csv"
    foreign.write_text("item_id,rater,verdict,tag,notes,timestamp\nffffffffff,r,TP,,,\n")
    assert score_oracle.main(["--oracle-dir", str(out), "--labels", str(foreign)]) == 2
    assert "different sample" in capsys.readouterr().err


def test_score_cli_two_raters_reports_kappa_and_disagreements(tree, tmp_path, capsys):
    out = tmp_path / "oracle"
    run_cli(tree, out)
    items = read_items(out)
    label_all(tmp_path / "a.csv", items, "TP", "a")
    label_all(tmp_path / "b.csv", items, "TP", "b")
    shared = next(n for n, i in enumerate(items) if i["smell"] == "comment" and i["stratum"] == "paper+adapted+adapted_tf")
    rows = list(csv.reader(open(tmp_path / "b.csv", newline="")))
    rows[shared + 1][2] = "FP"  # rater b disagrees on one item (row 0 is the header)
    with open(tmp_path / "b.csv", "w", newline="") as fh:
        csv.writer(fh).writerows(rows)
    code = score_oracle.main(["--oracle-dir", str(out), "--labels", str(tmp_path / "a.csv"), str(tmp_path / "b.csv"),
                              "--disagreements", str(tmp_path / "dis.csv"), "--draws", "20", "--no-strata"])
    printed = capsys.readouterr().out
    assert code == 0 and "Cohen's kappa" in printed and "wrote 1 disagreements" in printed
    assert "disagreed_unresolved=1" in printed
    with open(tmp_path / "dis.csv", newline="") as fh:
        assert len(list(csv.DictReader(fh))) == 1


# --- the page in a real browser -------------------------------------------------


@pytest.fixture
def browser_page(tree, tmp_path):
    sync_api = pytest.importorskip("playwright.sync_api")
    out = tmp_path / "oracle"
    run_cli(tree, out)
    with sync_api.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception as exc:  # no browser installed here
            pytest.skip(f"chromium unavailable: {exc}")
        context = browser.new_context(accept_downloads=True)
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto((out / "label.html").as_uri())
        yield page, errors, out
        browser.close()


def test_page_labels_exports_and_does_not_run_file_text(browser_page, tmp_path):
    page, errors, out = browser_page
    items = embedded((out / "label.html").read_text(encoding="utf-8"))["items"]
    assert page.evaluate("window.__pwned") is None
    page.fill("#rater", "tester")
    page.press("#rater", "Enter")
    page.click("#export")  # nothing labelled yet: header only, but a name is set
    for key in ("1", "2", "3"):
        page.keyboard.press(key)
        page.keyboard.press("ArrowRight")
    assert page.inner_text("#count").startswith("3 of 11")
    with page.expect_download() as dl:
        page.click("#export")
    saved = tmp_path / "labels.csv"
    dl.value.save_as(str(saved))
    with open(saved, newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert [r["verdict"] for r in rows] == ["TP", "FP", "UNSURE"]
    assert [r["item_id"] for r in rows] == [i["id"] for i in items[:3]] and {r["rater"] for r in rows} == {"tester"}
    assert errors == []


def test_page_requires_a_tag_for_yes_on_ip_items(browser_page):
    page, _, out = browser_page
    items = embedded((out / "label.html").read_text(encoding="utf-8"))["items"]
    ip_index = next(n for n, i in enumerate(items) if i["smell"] == "ip")
    page.fill("#rater", "t")
    page.press("#rater", "Enter")
    for _ in range(ip_index):
        page.keyboard.press("ArrowRight")
    page.keyboard.press("1")
    page.click("#export")
    assert "direction tag" in page.inner_text("#warn")
    page.select_option("#tag", "ingress")
    with page.expect_download():
        page.click("#export")


def test_page_import_restores_labels(browser_page, tmp_path):
    page, _, out = browser_page
    items = read_items(out)
    saved = tmp_path / "labels.csv"
    label_all(saved, items[:4], "FP", "someone")
    page.set_input_files("#importfile", str(saved))
    page.wait_for_function("document.getElementById('count').textContent.startsWith('4 of')")
    assert page.input_value("#rater") == "someone"
