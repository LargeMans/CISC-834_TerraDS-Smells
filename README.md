# CISC-834_TerraDS-Smells

Security-smell detection for Terraform, replicating *Security Smells in Ansible and
Chef Scripts* (Rahman et al.) on the TerraDS dataset (CISC-834).

**Status:** parser, the five shared smell rules and the Terraform-specific rules, both run over the whole
dataset with deliberately vulnerable and tutorial repositories left out, the hand-labelled validation samples
(scored), RQ1, the comparison of the shared smells with the Ansible and Chef baselines (`docs/RQ1.md`), and RQ3,
how smells relate to repository characteristics (`docs/RQ3.md`, with a random-forest robustness check in `docs/RQ3_FOREST.md`).

## Layout

```
terrasmells/hclparse.py        HCL file -> flat Attribute / Block / Comment records
scripts/fetch_data.py          download and checksum-verify the raw TerraDS files (stdlib only)
data-sources.json              where the raw data comes from: URLs, md5, license
docs/RULES.md                  smell rule specification (shared Ansible/Chef smells)
terrasmells/detector.py        the five smell rules, two profiles (paper, adapted)
scripts/detect_smells.py       per-file smell counts -> smellsList/*.csv (like AnsibleSmellDetector.py)
scripts/smell_statistics.py    occurrences, density, proportion (like GetSmellStatistics.py)
scripts/shared_smell_report.py every figure in docs/FULL_RUN.md from the whole-dataset CSVs (--exclude applies the repository list)
docs/FULL_RUN.md               the whole-dataset run of the five shared smells: coverage, counts, caveats
terrasmells/cues.py            loose near-miss candidates, for measuring what the rules miss
scripts/make_oracle.py         the hand-labelling sample, both parts (five shared smells, Terraform rules) -> oracle/ (items, strata, label.html); oracle/ is the sample itself
scripts/score_oracle.py        precision / recall / corrected counts from the hand labels, both parts, kappa for two raters
docs/ORACLE.md                 codebook, labelling steps, estimators, limits
baselines/                     the Ansible and Chef occurrence tables of the original paper, with how they were checked
scripts/rq1_density.py         RQ1: full-run densities corrected with the oracle's precisions, beside the baselines
docs/RQ1.md                    RQ1 answer, tables, checks, limits
scripts/all_smells_table.py    one table of every smell (shared and Terraform-specific) from the two whole-dataset runs
docs/ALL_SMELLS.md             that table, how to read it, and the check that the stored runs are current
scripts/rq3_characteristics.py RQ3: smells by repository characteristic (bands and regressions); needs requirements-analysis.txt
docs/RQ3.md                    RQ3 answer, tables, limits; full results in results/rq3/
scripts/rq3_forest.py          RQ3 robustness check: random forest and boosted trees against the regressions, cross-validated by owner; needs requirements-analysis.txt
docs/RQ3_FOREST.md             that check: answer, method, limits; results in results/rq3_forest/
scripts/detect_archive.py      whole-dataset run straight from TerraDS.tar.gz (parallel, resumable)
terrasmells/resource_rules.py  54 resource-level rules for Terraform-specific smells (encryption, public access, logging, ...)
scripts/detect_resource_smells.py  whole-dataset run of those rules (parallel, resumable)
scripts/detect_both.py         one pass for both runs (shares each file's parse; writes the shared outputs and the Terraform-specific rule table only)
scripts/tfspecific_tables.py   markdown tables from that run (explicit settings only; --exclude applies the repository list)
terrasmells/repo_filter.py     word rules that spot deliberately vulnerable and tutorial repositories from their metadata
scripts/exclude_repos.py       builds repoList/excluded_repos.csv (metadata rules + copies found by content)
docs/EXCLUDED_REPOS.md         what is excluded and why, how, checks, effect on the numbers
terrasmells/tf_codebook.py     what a rater sees for each Terraform-specific rule (used by make_oracle.py)
docs/TERRAFORM_SMELLS.md       Terraform-only smells: literature, measurement, results, limits
docs/CHEF_SMELLS.md            the three Chef-only smells against Terraform
tests/                         parser, extractor, detector, oracle and runner tests
requirements.txt               pinned dependencies

repoList/excluded_repos.csv    repositories left out of the analysis, with the reason for each
results/                       machine-readable outputs of the analyses: rq1/, all_smells/, rq3/, rq3_forest/ (oracle scores are in oracle/results/)
oracle/                        the hand-labelling sample: 446 items, 163 for the five shared smells and 283 for the Terraform-specific rules
```

## Data

The raw TerraDS v2 files (Zenodo record 20339474, CC BY 4.0) are **not stored in git**. They are
too large for it (`TerraDS.sqlite` 613 MB, `TerraDS.tar.gz` 524 MB; GitHub blocks files over
100 MiB), and unpacked the source is an estimated 1.25 million loose `.tf` files (1,513,378 in the archive), which no normal
repository can hold. Instead:

- `data-sources.json` lists each file, its Zenodo URL and its MD5 checksum.
- Both files are also attached, unmodified, to the GitHub release `data-terrads-v2` of this
  repository (`github_release` in the manifest). Release assets have no storage quota and take
  files up to 2 GiB each.
- `scripts/fetch_data.py` downloads whatever is missing into `data/` (git-ignored), from Zenodo
  first and then the release, and refuses any file whose checksum does not match.

```
python scripts/fetch_data.py                  # download and verify both files into data/
python scripts/fetch_data.py --source github  # use the release copy only (needs gh, logged in)
python scripts/fetch_data.py --verify-only    # check files you already downloaded by hand
```

If you downloaded the files yourself, copy them into `data/` and run `--verify-only`.

**Publishing the files as a release** (done once, from the machine that has them). `gh` is the
GitHub CLI: on Windows, `winget install --id GitHub.cli`, then open a new terminal and run
`gh auth login`. The command is one line so it pastes into cmd, PowerShell and bash alike.

```
python scripts/fetch_data.py --verify-only
gh release create data-terrads-v2 data/TerraDS.tar.gz data/TerraDS.sqlite --repo LargeMans/CISC-834_TerraDS-Smells --target main --latest=false --title "TerraDS v2 raw data (unmodified copy of Zenodo 20339474)" --notes "TerraDS v2 by Buhler et al., CC BY 4.0, https://doi.org/10.5281/zenodo.20339474. MD5 in data-sources.json."
```

Without `gh`: on the repository page choose Releases, Draft a new release, type `data-terrads-v2`
as the tag (create it on publish, target `main`), untick "Set as the latest release", drag in both
files and publish.

If the upload is interrupted, re-run just the upload with
`gh release upload data-terrads-v2 data/TerraDS.tar.gz data/TerraDS.sqlite --clobber --repo LargeMans/CISC-834_TerraDS-Smells`.
The repository is private, so only people with access to it can download the release.

What **is** committed: the scripts, the exclusion list, the two labelling samples, and the documents
that report the results. The big outputs of the whole-dataset runs (`smellsList/full*`) are git-ignored and
regenerated by the scripts below. A 500-repository sample of `.tf` files that was used while the rules were
being written has been removed; it is in commit `8c32b33` and earlier (`docs/ORACLE.md` says how to get it
back for `make_oracle.py`).

Inside the archive each repository's own archive carries a redundant top-level `<id>/` folder; the scripts
drop it, so files are named `repo-terrads/<id>/<path inside repo>` in the CSVs.

Known limits of the source data: only `.tf` files were kept (no `.tfvars`, no `.tf.json`),
no git history (shallow clone), and only repos with a license were downloaded.

## Setup

```
pip install -r requirements.txt
python -m pytest
```

## Usage

```python
from terrasmells import parse_file

parsed = parse_file("main.tf")
if not parsed.ok:
    print(parsed.failure_class, parsed.error)       # syntax / skipped / io / internal

for attr in parsed.attributes:
    value = attr.value                              # Scalar, or None for lists/objects
    print(attr.line, attr.path, attr.block_path, value and (value.kind, value.dynamic, value.text))
```

`Scalar.dynamic` is the Terraform equivalent of the Ansible detector's `'{{' not in value`
test: it is True for references (`var.x`), function calls, other expressions, and
strings containing `${...}`.

## Running on the whole dataset

`detect_archive.py` reads `data/TerraDS.tar.gz` directly (nothing is unpacked), parses each `.tf`
file once, applies both rule sets, and writes per-file and per-instance CSVs next to `--out`:

```
python scripts/fetch_data.py                     # once: get and verify the raw files
python scripts/detect_archive.py --archive data/TerraDS.tar.gz --out smellsList/full
python scripts/smell_statistics.py smellsList/full_adapted.csv --exclude repoList/excluded_repos.csv
python scripts/smell_statistics.py smellsList/full_adapted.noscript.csv   # script text left out
python3 -I scripts/shared_smell_report.py --prefix smellsList/full --exclude repoList/excluded_repos.csv   # docs/FULL_RUN.md
python3 -I scripts/rq1_density.py --prefix smellsList/full --exclude repoList/excluded_repos.csv --labels oracle/labels_LC.csv   # docs/RQ1.md
python3 -I scripts/all_smells_table.py --exclude repoList/excluded_repos.csv --labels oracle/labels_LC.csv   # docs/ALL_SMELLS.md
python3 -I scripts/rq3_characteristics.py --exclude repoList/excluded_repos.csv --out-dir results/rq3   # docs/RQ3.md (pip install -r requirements-analysis.txt first)
python3 -I scripts/rq3_forest.py --exclude repoList/excluded_repos.csv --out results/rq3_forest   # docs/RQ3_FOREST.md (about 20 minutes on two cores)
```

Output files per rule set (`paper`, `adapted`): `full_<set>.csv`, `full_<set>.noscript.csv`,
`full_<set>.instances.csv`; plus `full.progress.json` (checkpoint) and `full.summary.json` (counts,
timings, archive MD5). They are git-ignored because of their size. The whole archive is 82,749
repositories and 1,513,378 `.tf` files; parsing runs at roughly 220 files/s per core, so about an
hour on two cores. After an interruption, add `--resume`. `--max-repos N` stops early for a quick
test, `--workers N` sets the process count. Archive members are untrusted: unsafe names, oversized
pieces and unreadable inner archives are counted in the summary, never skipped silently.

## Validating the rules

The rule counts are detections; a person has judged a sample of them (one rater, scored 2026-12-06: about 87% precision
over the five shared smells, 99% over the Terraform rules, `docs/ORACLE.md`). `make_oracle.py` draws
one sample with two parts (446 items, without the excluded repositories): 163 items for the five shared
smells, with near-misses the rules did not flag, and 283 items for the Terraform-specific rules, six
repositories per rule with one flagged instance each. `oracle/label.html` is the page to judge them in,
and `score_oracle.py` turns the labels into precision, recall within the candidate pool and corrected
counts for the shared smells and precision per rule for the Terraform rules. The sample is already drawn
and labelled (`oracle/`, labels in `oracle/labels_LC.csv`, scores in `oracle/results/`); `docs/ORACLE.md` says how it
was made and how to draw it again.

```
python3 -I scripts/score_oracle.py --oracle-dir oracle --labels labels_<name>.csv    # --part shared|terraform for one part
```

## What changed relative to the Ansible detector (SLIC-Ansible)

| Ansible detector | Here |
|---|---|
| YAML tree of key / value / children / parent | Flat attribute records with `block_path`, `path`, `line` and a sibling-grouping `block_id` |
| `'{{' not in value` | `Scalar.dynamic`, covering references, functions, templates |
| Bare `except` silently turns parse failures into comment-only rows | Failures recorded in `ParsedFile.ok`, `error` and `failure_class` |
| Comments = lines starting with `#` | Scanner for `#`, `//`, `/* */` that skips strings, interpolations and heredocs; works on files that fail to parse |
| Density denominator: non-blank lines | Both `raw_lines` and `nonblank_lines` kept; choose deliberately |

## Known limitations

- python-hcl2 rejects a multi-line `${...}` inside a quoted string. It was the only one
  of 24 common constructs tested that failed. Such files are recorded as `syntax` failures.
- String escape sequences are not decoded; `Scalar.text` is the raw source text.
- The whole archive (1,513,378 files) took 54 minutes on two cores, about 470 files/s (`docs/FULL_RUN.md`).
