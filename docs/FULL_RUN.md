# Full-dataset run (TerraDS v2)

Raw detections from the five shared smell rules over every `.tf` file in the archive. **These are
detection counts, not validated results**: the hand-labelled sample (`docs/ORACLE.md`, "Results") puts the
precision of the `adapted` rules at 87% over the five smells (secret 82%, HTTP 50%, unrestricted address 100%,
comment 75%, integrity 67%) and their recall within the candidate pool at 69%, from one rater and a sample of 163 sites.

The primary result is the `adapted` rule set (decided 2026-11-19, `docs/RULES.md`); `paper` is shown
beside it as a sensitivity check.

The figures below leave out deliberately vulnerable and tutorial repositories (6,313 repositories,
`repoList/excluded_repos.csv`, how it was built: `docs/EXCLUDED_REPOS.md`). Their smells are there on
purpose or to teach, and copies of them inflate the counts. Figures for all repositories are given
where they differ (Coverage and "Before the exclusion").

## What was run

- Command: `python scripts/detect_archive.py --archive data/TerraDS.tar.gz --out smellsList/full`
- Code: branch `full-run`, commit `e1c07aa` (rules as in `docs/RULES.md`; rule sets `paper` and `adapted`)
- Data: `TerraDS.tar.gz`, MD5 `f3cc4d3e1c3b6328111ff6284711dc6b` (matches the Zenodo record), read
  from the GitHub release copy
- Date and cost: 2026-11-18, 3,215 s on 2 worker processes (about 470 files/s)
- Outputs (git-ignored, 686 MB): `smellsList/full_{paper,adapted}{,.noscript,.instances}.csv`,
  `full.summary.json`
- Figures in this file: `python3 -I scripts/shared_smell_report.py --prefix smellsList/full --exclude repoList/excluded_repos.csv`
  (drop `--exclude` for all repositories)

## Coverage

| | All | Kept |
|---|---:|---:|
| Repositories in the archive | 82,749 | |
| `.tf` files in the archive | 1,513,378 | |
| Files analysed | 1,513,377 | |
| Not analysed: unsafe member name | 1 (`853289609/exemples\complete/main.tf`, backslash in the name, 366 bytes) | |
| Analysed but not parsed: syntax errors | 10,822 (0.72%) | |
| Analysed but not parsed: over 2 MB | 4 | |
| Files in the statistics (parsed) | 1,502,551 | 1,373,546 |
| Repositories with at least one parsed file | 82,649 | 76,337 |
| Lines in parsed files | 70,976,379 non-blank, 82,335,033 total | 65,960,062 non-blank, 76,487,140 total |

"Kept" is after leaving out the 6,313 excluded repositories (6,312 of them have parsed files, 129,005
parsed files in all). Files that did not parse still get the comment rule in the per-file CSVs, but
statistics leave them out (`smell_statistics.py`, `--include-failed` to keep them).

## Occurrences (parsed files, kept repositories)

Density is per 1,000 non-blank lines. "Files" is the share of parsed files with at least one
instance. `adapted` counts script text (heredocs, `user_data`, `remote-exec`); the `.noscript`
view leaves it out.

| Smell | adapted | per KLOC | files | adapted, no script | paper | per KLOC | files |
|---|---:|---:|---:|---:|---:|---:|---:|
| Hard-coded secret | 90,423 | 1.37 | 3.89% | 90,379 | 36,612 | 0.56 | 1.79% |
| Use of HTTP without TLS | 26,501 | 0.40 | 1.06% | 20,871 | 27,860 | 0.42 | 1.14% |
| Unrestricted address | 166,690 | 2.53 | 4.89% | 165,163 | 166,690 | 2.53 | 4.89% |
| Suspicious comment | 54,206 | 0.82 | 2.51% | 54,206 | 31,293 | 0.47 | 1.52% |
| No integrity check | 4,010 | 0.06 | 0.19% | 1,863 | 1,310 | 0.02 | 0.05% |
| **Total** | **341,830** | **5.18** | **11.31%** | 332,482 | 263,765 | 4.00 | 8.70% |

Sub-labels of the secret rule (not added to the total): user names 69,266 and passwords 13,460
under `adapted`; 19,501 and 13,418 under `paper`.

By repository (`adapted`): 58.0% of repositories with parsed files have at least one smell (secrets
28.2%, unrestricted address 36.5%, comments 15.5%, HTTP 9.3%, integrity 2.2%). Counts are
concentrated: the top 1% of repositories hold 24.7% of all occurrences (integrity 76.3%, HTTP 55.6%);
the single largest repository holds 0.5% of the total.

### Before the exclusion (all 82,649 repositories)

| Profile | Total | per KLOC | files | Repositories with a smell |
|---|---:|---:|---:|---:|
| adapted | 407,993 | 5.75 | 11.97% | 58.9% |
| paper | 320,127 | 4.51 | 9.35% | 51.0% |

Per KLOC, adapted, all → kept: secret 1.57 → 1.37, HTTP 0.47 → 0.40, unrestricted address 2.85 → 2.53,
comment 0.79 → 0.82, integrity 0.06 → 0.06. The density falls about 10%, the repository share about one
point, and the order of the five smells does not change.

## Read these before using the numbers

- **Precision is measured only on a small sample.** The `owner` key alone is 18.5% of secret detections, then `user`
  12.7% and `username` 11.1%. The labelled sample judged most of the literal user-name sites to be smells (one `owner`
  value was not), and 82% of the adapted secret sites real overall (`docs/ORACLE.md`).
- **Unrestricted address counts every direction**, as the original does (decided 2026-12-02). Instance contexts: ingress 34,332, egress 33,884,
  route 16,319 (`aws_route` 8,357 more), plus variables 16,323, locals and module arguments. The paper's
  rule has no notion of direction; the oracle's ingress/egress/route tags allow a split.
- **Script text is a choice.** It adds 9,348 occurrences (2.7% of the adapted total), mostly HTTP
  (5,630) and integrity (2,147). More than half of the adapted integrity count comes from the
  script heuristic, which has not been validated.
- **`adapted` vs `paper` differ mainly in secrets and comments**, where the SLIC-Ansible keyword
  lists are wider than the paper's.
- Placeholders such as `changeme` are 3,087 of 90,423 secret detections (3.4%) and are counted, as in the original (decided 2026-12-02).
- **Copied code is counted every time.** Grouping the 342,329 instances (all kept files, `adapted`) by
  smell, file path inside the repository, line, key and text gives 233,489 distinct sites (68%); 22% of
  instances are at a site that occurs in five or more repositories. The most copied are the two comment
  lines of the CloudPosse `context.tf` boilerplate (432 repositories) and a `terraform/main.tf` that opens
  `0.0.0.0/0` in about 280 repositories (it looks like a data-engineering project template; the
  repositories' names and descriptions do not say tutorial, so the exclusion list does not catch them).
  Before the exclusion one HashiCorp "hashicat" tutorial file (`exercises/13-main.tf`) alone repeated the
  same findings in 834 repositories. Nothing here is deduplicated; see `docs/TERRAFORM_SMELLS.md` for
  the same check on the resource-level rules.
- **The exclusion list is built from names, descriptions and shared findings**, not read repository by
  repository; `docs/EXCLUDED_REPOS.md` lists what it misses.
- `.tfvars` files are not in TerraDS, so secrets kept there are invisible.

## Consistency check

Before the 500-repository pilot sample was removed from the tree (it is in commit `8c32b33` and earlier),
the full run reproduced the file-based pilot results exactly for both rule sets, apart from four files
under `modules/data/s3/` that the pilot had lost to a `.gitignore` rule (fixed; they parse here).
Run with no exclusion list, `shared_smell_report.py` gives the all-repository totals above to the last
digit (407,993 adapted and 320,127 paper occurrences).

## Re-run check

On 2026-12-06 the whole run was done a second time (both detectors, all 82,749 archive members, fresh output directory, same code). Every output file
was byte-identical to the stored one, and the archive's MD5 matched. Checksums of the nine outputs, which are not in the repository, are in
`docs/FULL_RUN.sha256` (`cd smellsList && sha256sum -c ../docs/FULL_RUN.sha256`). Details in `docs/ALL_SMELLS.md`.

## Not done yet

The repository-metadata analysis from `TerraDS.sqlite` (RQ3), and triage of the 10,822 syntax failures.
The hand labels are scored (`docs/ORACLE.md`) and their precisions are applied to these densities in the
comparison with the Ansible and Chef baselines (`docs/RQ1.md`).
