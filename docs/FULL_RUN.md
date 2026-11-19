# Full-dataset run (TerraDS v2)

Raw detections from the five shared smell rules over every `.tf` file in the archive. **These are
detection counts, not validated results**: precision and recall are unmeasured until the hand
labels (`docs/ORACLE.md`) are scored.

These figures cover **all** repositories. Since 2026-11-19 deliberately vulnerable and tutorial
repositories are left out of the Terraform-specific analysis; the effect on the shared-smell numbers
(density about 10% lower, repository share about one point lower) is in `docs/EXCLUDED_REPOS.md`.
They have not been recomputed here.

## What was run

- Command: `python scripts/detect_archive.py --archive data/TerraDS.tar.gz --out smellsList/full`
- Code: branch `full-run`, commit `e1c07aa` (rules as in `docs/RULES.md`; rule sets `paper` and `adapted`)
- Data: `TerraDS.tar.gz`, MD5 `f3cc4d3e1c3b6328111ff6284711dc6b` (matches the Zenodo record), read
  from the GitHub release copy
- Date and cost: 2026-11-18, 3,215 s on 2 worker processes (about 470 files/s)
- Outputs (git-ignored, 686 MB): `smellsList/full_{paper,adapted}{,.noscript,.instances}.csv`,
  `full.summary.json`

## Coverage

| | |
|---|---|
| Repositories in the archive | 82,749 |
| `.tf` files in the archive | 1,513,378 |
| Files analysed | 1,513,377 |
| Not analysed: unsafe member name | 1 (`853289609/exemples\complete/main.tf`, backslash in the name, 366 bytes) |
| Analysed but not parsed: syntax errors | 10,822 (0.72%) |
| Analysed but not parsed: over 2 MB | 4 |
| Files in the statistics (parsed) | 1,502,551 |
| Repositories with at least one parsed file | 82,649 |
| Lines in parsed files | 70,976,379 non-blank, 82,335,033 total |

Files that did not parse still get the comment rule in the per-file CSVs, but statistics leave them
out (`smell_statistics.py`, `--include-failed` to keep them).

## Occurrences (parsed files)

Density is per 1,000 non-blank lines. "Files" is the share of parsed files with at least one
instance. `adapted` counts script text (heredocs, `user_data`, `remote-exec`); the `.noscript`
view leaves it out.

| Smell | adapted | per KLOC | files | adapted, no script | paper | per KLOC | files |
|---|---:|---:|---:|---:|---:|---:|---:|
| Hard-coded secret | 111,275 | 1.57 | 4.20% | 111,230 | 47,695 | 0.67 | 2.00% |
| Use of HTTP without TLS | 33,530 | 0.47 | 1.15% | 27,511 | 35,713 | 0.50 | 1.28% |
| Unrestricted address | 202,590 | 2.85 | 5.42% | 201,045 | 202,590 | 2.85 | 5.42% |
| Suspicious comment | 56,350 | 0.79 | 2.40% | 56,350 | 32,798 | 0.46 | 1.46% |
| No integrity check | 4,248 | 0.06 | 0.19% | 1,929 | 1,331 | 0.02 | 0.05% |
| **Total** | **407,993** | **5.75** | **11.97%** | 398,065 | 320,127 | 4.51 | 9.35% |

Sub-labels of the secret rule (not added to the total): user names 84,274 and passwords 18,944
under `adapted`; 24,781 and 18,900 under `paper`.

By repository (`adapted`): 58.9% of repositories with parsed files have at least one smell (secrets
29.6%, unrestricted address 37.7%, comments 15.0%, HTTP 10.9%, integrity 2.2%). Counts are
concentrated: the top 1% of repositories hold 25.5% of all occurrences (integrity 76.8%, HTTP 53.7%);
the single largest repository holds 1.4% of the total.

## Read these before using the numbers

- **Precision is unknown.** In the pilot the `owner` key alone was about 19% of secret detections; in
  the full run `owner` is 16% of them, then `user` 15% and `username` 11%. Whether those are real
  smells is what the labelled sample decides.
- **Unrestricted address counts every direction.** Instance contexts: ingress 47,476, egress 41,818,
  route 22,722 (`aws_route` 9,319 more), plus variables, locals and module arguments. The paper's
  rule has no notion of direction; the oracle's ingress/egress/route tags give the stricter figure.
- **Script text is a choice.** It adds 9,928 occurrences (2.4% of the adapted total), mostly HTTP
  (6,019) and integrity (2,319). More than half of the adapted integrity count comes from the
  script heuristic, which has not been validated.
- **`adapted` vs `paper` differ mainly in secrets and comments**, where the SLIC-Ansible keyword
  lists are wider than the paper's.
- Placeholders such as `changeme` are 3,131 of 111,275 secret detections (2.8%) and are counted.
- **Copied code is counted every time.** Grouping the 408,501 instances (all files, `adapted`) by smell,
  file path inside the repository, line, key and text gives 253,341 distinct sites (62%); 29% of
  instances are at a site that occurs in five or more repositories. One tutorial file
  (`exercises/13-main.tf`, a HashiCorp "hashicat" example) accounts for the same findings in 834
  repositories. Nothing here is deduplicated; see `docs/TERRAFORM_SMELLS.md` for the same check on the
  resource-level rules.
- `.tfvars` files are not in TerraDS, so secrets kept there are invisible.

## Consistency check

For the 500 pilot repositories (7,579 files) the full run reproduces the file-based pilot results
exactly, for both rule sets, apart from four files under `modules/data/s3/` that the committed
pilot lost to a `.gitignore` rule (fixed; they parse here).

## Not done yet

Comparison with the Ansible and Chef baselines (RQ1), the repository-metadata analysis from
`TerraDS.sqlite` (RQ3), triage of the 10,822 syntax failures, the Terraform-specific smells, and
scoring of the hand labels.
