# RQ1: how dense are the shared smells in Terraform?

RQ1 asks how the density of the five security smells that the Ansible and Chef study also looked for
(hard-coded secret, HTTP without TLS, unrestricted address, suspicious comment, no integrity check) in Terraform
compares with the density in Ansible and Chef. The Terraform side is the full run (`docs/FULL_RUN.md`: 76,337 kept
repositories, 65,960,062 non-blank lines, `adapted` rule set), shown raw and corrected with the precisions of the hand-labelled oracle
(`docs/ORACLE.md`, one rater). The Ansible and Chef side is the paper's own tables (`baselines/`).

## Answer

**Terraform has fewer of these smells per line than either baseline, and a different mix.**

- All five together: **5.18 per KLOC** raw and **4.50 (3.93-4.65)** after correcting for precision, against 28.34
  for Ansible and 12.58 for Chef (GitHub datasets). Terraform is 0.18 of Ansible and 0.41 of Chef raw; 0.16 and 0.36 corrected.
- **Hard-coded secrets are the big difference.** 1.37 per KLOC raw (1.12 corrected) against 23.90 in Ansible and 7.15 in
  Chef, 17 and 5 times lower. The other three (HTTP, comment, integrity) are 2 to 19 times lower in Terraform.
- **Unrestricted address goes the other way**: 2.53 per KLOC against 0.21 (Ansible) and 0.30 (Chef), about 12 and 8 times higher,
  and it is about half of Terraform's total. In Ansible and Chef it is the rarest of the five smells; in Terraform it is the commonest.
  The rule counts `0.0.0.0` in every direction, as the original rule does, so egress rules count as well as ingress; the largest
  contexts are ingress (34,332 instances), egress (33,884), variable defaults (16,323) and routes (16,319). That is a decision
  about the rule, and this half of the comparison depends on it.
- **Without the unrestricted address**, Terraform is 2.66 raw (1.98 corrected, 1.61-2.17) against 28.12 and 12.28, so 0.09 of
  Ansible and 0.22 of Chef, and its order of the other four smells (secret, comment, HTTP, integrity) is Ansible's.
- **The correction does not change any conclusion.** It lowers Terraform's total by 13% and never reorders the smells. It only
  lowers densities, so it widens every gap where Terraform is lower, and it cannot close the address gap: that smell's precision is
  100% by decision, and even the low end of its interval (2.13) is 7 times Chef's 0.30.

## What was compared

| | Terraform | Ansible and Chef |
|---|---|---|
| Source | TerraDS v2 full run, kept repositories (6,313 deliberately vulnerable and tutorial repositories left out) | Rahman et al., arXiv 1907.07159, Tables 13-17; GitHub (349 Ansible and 438 Chef repositories) and OpenStack datasets |
| Detector | `adapted` rules of `scripts/detect_smells.py` | SLAC, as the paper ran it |
| Density | occurrences per 1,000 non-blank lines of parsed files | occurrences per 1,000 lines of code (not defined in the paper); recomputed from occurrences and lines of code |
| Repository filter | none beyond the exclusion list | at least 11% IaC files, not a clone, at least two commits a month, at least 10 developers (GitHub datasets); none for OpenStack |

**Raw against raw is the primary comparison.** The baselines are raw SLAC detections, so putting Terraform's raw density next to
them compares like with like. The corrected Terraform density answers a different question: how many of our detections
are real by our own definition. The paper's own check of SLAC (as read through a summarising tool, not by eye) reports
precision and recall averages of 0.9 to 1.0 on samples of 76 to 100 scripts per round, a script-level judgement that is not our
site-level one, so nothing here corrects the baselines.

**Corrected density** is raw density times the oracle's precision for that smell. Its interval is the 95% range of that
product over the oracle's sampling error (2,000 posterior draws, seed 834); the full run itself is a census and adds
none. The five-smell precision (86.9%) is weighted by the full run's counts, so it differs a little from the
oracle's pooled 87.1%, which is weighted by the pilot's. **With unflagged candidates** divides by the oracle's recall as well
(precision over recall), adding the real smells among the cue-only near-misses; recall is relative to the
candidate pool, so this is a lower bound on the real density, and it counts things the original rules do not look for (`::/0`, a bare
`*`). It is in `oracle/results/rq1_density.csv` and is not for comparison with the baselines.

## Terraform, raw and corrected (`adapted`)

| Smell | Occurrences | Per KLOC | Precision | Corrected per KLOC | Recall in pool | With unflagged candidates per KLOC |
|---|---:|---:|---:|---:|---:|---:|
| Hard-coded secret | 90,423 | 1.37 | 81.6% (61-91) | 1.12 (0.83-1.25) | 71.0% (57-84) | 1.58 (1.21-1.89) |
| Use of HTTP without TLS | 26,501 | 0.40 | 50.0% (21-77) | 0.20 (0.08-0.31) | 96.4% (56-97) | 0.21 (0.11-0.37) |
| Unrestricted address | 166,690 | 2.53 | 100.0% (84-100) | 2.53 (2.13-2.53) | 64.8% (60-71) | 3.90 (3.35-3.99) |
| Suspicious comment | 54,206 | 0.82 | 75.0% (53-89) | 0.62 (0.44-0.73) | 79.3% (73-84) | 0.78 (0.59-0.89) |
| No integrity check | 4,010 | 0.06 | 67.3% (52-78) | 0.04 (0.03-0.05) | 66.3% (60-71) | 0.06 (0.05-0.07) |
| **Five smells** | 341,830 | 5.18 | 86.9% (76-90) | 4.50 (3.93-4.65) | - | 6.53 (5.81-6.83) |

Precision and recall are the oracle's (`docs/ORACLE.md`). The `paper` rule set (sensitivity) gives 4.00 per KLOC raw and 3.67
(3.19-3.76) corrected for all five, and 1.47 and 1.14 without the address; every comparison below has the same direction under it
(`oracle/results/rq1_density.txt`).

## Against Ansible and Chef, GitHub datasets (primary)

| Smell | Terraform | Terraform, corrected | Ansible | Chef | Terraform / Ansible | Terraform / Chef |
|---|---:|---:|---:|---:|---:|---:|
| Hard-coded secret | 1.37 | 1.12 (0.83-1.25) | 23.90 | 7.15 | 0.06x | 0.19x |
| Use of HTTP without TLS | 0.40 | 0.20 (0.08-0.31) | 1.55 | 2.47 | 0.26x | 0.16x |
| Unrestricted address | 2.53 | 2.53 (2.13-2.53) | 0.21 | 0.30 | 11.81x | 8.47x |
| Suspicious comment | 0.82 | 0.62 (0.44-0.73) | 2.36 | 1.53 | 0.35x | 0.54x |
| No integrity check | 0.06 | 0.04 (0.03-0.05) | 0.32 | 1.14 | 0.19x | 0.05x |
| **Five smells** | 5.18 | 4.50 (3.93-4.65) | 28.34 | 12.58 | 0.18x | 0.41x |

The ratios are raw Terraform over each baseline. Order by density, from the full output: Terraform address > secret > comment > HTTP > integrity;
Ansible secret > comment > HTTP > integrity > address; Chef secret > HTTP > comment > integrity > address. Share of files or scripts
with the smell:

| Smell | Files with it (Terraform) | Scripts with it (Ansible) | Scripts with it (Chef) |
|---|---:|---:|---:|
| Hard-coded secret | 3.9% | 19.2% | 6.8% |
| Use of HTTP without TLS | 1.1% | 3.7% | 4.9% |
| Unrestricted address | 4.9% | 0.5% | 1.1% |
| Suspicious comment | 2.5% | 6.3% | 6.6% |
| No integrity check | 0.2% | 1.1% | 3.6% |
| **Five smells** | 11.3% | - | - |

The shares count files in Terraform and scripts in Ansible and Chef. The paper's "Combined" shares (25.3% Ansible, 20.5% Chef) include smells outside
this comparison (empty password; admin by default, missing default in switch, weak crypto), and the Terraform share
of files with any of the five (11.3%) is not comparable with them. The OpenStack datasets (16 Ansible and 10 Chef repositories) give the same
direction: 18.47 (Ansible) and 29.07 (Chef) per KLOC against 5.18, and unrestricted address 19 and 8 times higher in Terraform.

## The five smells without the unrestricted address

| Rule set | Dataset | Terraform | Terraform, corrected | Ansible | Chef | Terraform / Ansible | Terraform / Chef |
|---|---|---:|---:|---:|---:|---:|---:|
| adapted | github | 2.66 | 1.98 (1.61-2.17) | 28.12 | 12.28 | 0.09x | 0.22x |
| paper | github | 1.47 | 1.14 (0.91-1.27) | 28.12 | 12.28 | 0.05x | 0.12x |
| adapted | openstack | 2.66 | 1.98 (1.61-2.17) | 18.34 | 28.77 | 0.14x | 0.09x |
| paper | openstack | 1.47 | 1.14 (0.91-1.27) | 18.34 | 28.77 | 0.08x | 0.05x |

## Checks

- **Baselines.** In each of the four datasets the paper's "Combined" row is the sum of the smell rows, and the printed densities agree with
  occurrences over lines of code to within 0.1, with one exception (Chef/OpenStack combined, printed 31.5, 31.1 by division), so the lines of
  code are right. Repository and script counts were not compared with the PDF by eye (`baselines/README.md`).
- **The pilot looks like the full run.** The oracle's precision and recall come from the pilot (460 repositories); here are the shares of the flagged
  pool by smell against the full run's: secret 28.2% and 26.5%, HTTP 6.0% and 7.8%, address 47.5% and 48.8%, comment 16.1% and 15.9%,
  integrity 2.2% and 1.2%. The mix is close; HTTP and integrity differ most, and together they are under 10% of the total.
- **Reproduction.** The raw densities equal `docs/FULL_RUN.md` to the digit; the corrected precisions equal `oracle/results/scores.txt`
  (81.6, 50.0, 100, 75.0, 67.3%). `tests/test_rq1_density.py` covers the arithmetic, the exclusion list, failed files and refusing unfinished labels.

## Limits

- **Different populations.** The baselines are curated, active repositories with ten or more developers. TerraDS repositories are every public Terraform repository in the dataset
  apart from the exclusion list, and the kept set probably includes many small, personal or short-lived ones (not measured here). The metadata has no contributor or commit counts, so that filter cannot be applied, but restricting to repositories with 10 or more stars, or with a commit in the last
  year, lowers Terraform's density (4.50 and 4.39 per KLOC, 3.75 for both) and widens the gap to Ansible and Chef (`docs/RQ3.md`), so the gap does not close in the subsets nearest the paper's population.
- **Different tools, different rules.** The Terraform rules are an adaptation of SLAC's, not SLAC. Terraform has variables and references where Ansible and Chef have
  literal strings, so a literal secret may well be rarer, but this was not tested. `.tfvars` files are not in TerraDS, so secrets kept there are invisible to the Terraform
  count, which pushes it down.
- **Lines of code are not the same measure.** The paper does not say how it counts lines. Per 1,000 lines of any kind, Terraform's five smells are 4.47 instead
  of 5.18; the comparison keeps non-blank lines.
- **Copied code counts every time.** About a third of the adapted instances are repeats of a site seen elsewhere (233,489 distinct sites of 342,329 instances),
  so the densities describe code as committed, not how many different mistakes were made. Removing the repeats would change the line count too, and has not been done.
- **The correction extends a small sample.** The precisions come from 8 to 14 judged sites per stratum in 460 pilot repositories, one rater, and their intervals do not account for
  clustering or for the pilot's lean towards repositories under 1 MB (`docs/ORACLE.md`, Limits). Secret precision (81.6%, 61-91) and HTTP precision (50%, 21-77) are the loose ones; HTTP's
  corrected density is half its raw one but is 0.2 per KLOC either way.
- **Unrestricted address is not corrected.** All its judged sites were counted as smells, by the decision to count every direction, so its precision is 100% and its
  interval has no upper side.

## Reproduce

```
python3 -I scripts/rq1_density.py --prefix smellsList/full --exclude repoList/excluded_repos.csv \
    --oracle-dir oracle --labels oracle/labels_LC.csv --baselines baselines \
    --csv-out oracle/results/rq1_density.csv > oracle/results/rq1_density.txt
```

About 15 seconds. The per-file outputs (`smellsList/full_*.csv`) are from `docs/FULL_RUN.md`.

Sources: Rahman, Rahman, Parnin and Williams, "Security Smells in Ansible and Chef Scripts: A Replication Study", arXiv 1907.07159.
