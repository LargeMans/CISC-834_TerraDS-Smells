# RQ3: how do repository characteristics relate to security smells?

RQ3 asks which characteristics of a repository go with having, and with the density of, the smells measured in RQ1 and RQ2. Characteristics
come from TerraDS's own metadata (stars, forks, dates, archived, size, licence) and from the providers the repository uses. Smells are the raw
detections of the two whole-dataset runs (`docs/FULL_RUN.md`), not the oracle-corrected ones. Repositories: 76,337 kept with parsed files (6 with no non-blank line); 65,960,062 non-blank lines; 38,636 owners. Snapshot date (latest commit in TerraDS): 2026-02-07.

## Answer

| Characteristic | Has a shared smell | Shared smells per KLOC | Terraform-specific smells |
|---|---|---|---|
| **Code size** | **Much more likely**: 23% of repositories under 100 lines, 89% at 1,000-9,999, 99% at 10,000+. Odds ratio 2.0 per doubling of lines | **Falls with size**: 8.7 per KLOC under 100 lines, 3.1 at 10,000+. Rate ratio 0.90 per doubling | More likely with more judged resources (odds ratio 2.0 per doubling); the rate per judged pair is flat (1.03, not distinguishable from 1) |
| **Popularity** (stars, forks) | Rises with stars on its face (56% at 0 stars, 85% at 100+), **gone once size is allowed for**: odds ratio 1.05 (0.95-1.17) per 10-fold | No relation: rate ratio 1.04 (0.97-1.12) | No relation: 0.96 (0.84-1.10) |
| **Time since last commit** | Slightly more likely the longer dormant: odds ratio 1.07 per year | **Higher in dormant repositories**: 4.1 per KLOC if committed to in the last 6 months, 7.7 if not for over 4 years. Rate ratio 1.08 per year | Slightly less likely (odds ratio 0.94 per year); rate per judged pair about flat (0.98) |
| Development span (creation to last commit) | Less likely per year of span (0.90) | No relation (1.02, 0.99-1.04) | No relation (0.96, 0.92-1.01) |
| Archived | Less likely (0.76) | No relation (0.88, 0.76-1.02) | No relation (0.84, 0.66-1.07) |
| **Main provider** | Azure 0.52 and Google 0.45 times AWS's odds | Azure 0.57 and Google 0.38 times AWS **only because of the unrestricted address**: without it Azure is 1.21 times AWS, Google 0.60 | **Azure 2.7 times AWS** per judged pair (10.6 against 3.9 per 100); Google no different (0.90, 0.75-1.07) |
| Providers used | More: 49% with one provider, 81% with three or more | Lower: 6.3 with one, 4.5 with three or more | Share with a smell 20% and 32%; rate per judged pair flat (4.9 and 5.0 per 100) |

**In short.** Size is by far the strongest predictor of whether a repository has a smell at all; but bigger repositories have fewer per line. Popular
repositories are no cleaner and no dirtier than unpopular ones of the same size. The smell profile follows the cloud provider (AWS repositories have far more unrestricted addresses, Azure ones more secrets and more explicit insecure
settings, Google ones the fewest of most) and, for the shared smells, how long ago anyone last touched the code. None of this shows a cause.

**RQ1 does not hinge on who is in the sample.** Restricting to repositories that are popular or maintained, which sit closer to the paper's active,
multi-developer repositories, lowers Terraform's density further and widens the gap to Ansible and Chef:

| Repositories | Count | Shared per KLOC | Ansible per KLOC 28.34 over this | Chef per KLOC 12.58 over this |
|---|---:|---:|---:|---:|
| All kept repositories | 76,337 | 5.18 (4.98-5.39) | 5.5x | 2.4x |
| 10 or more stars | 2,986 | 4.50 (3.94-5.19) | 6.3x | 2.8x |
| Last commit within a year of the snapshot | 23,875 | 4.39 (4.14-4.66) | 6.4x | 2.9x |
| Both | 1,306 | 3.75 (3.12-4.44) | 7.6x | 3.4x |

## Bands

For each characteristic, the share of repositories with a smell and the pooled density (all occurrences over all lines of the band). Intervals are
95%, from a bootstrap that resamples whole owners. The Terraform-specific columns cover the 45,011 repositories with at least one resource a rule
judges (31,988 of the 38,161 with AWS as main provider, 7,257 of 11,214 Azure, 4,021 of 6,622 Google, 1,745 of 18,982 other); a band can have
none, and "other" rests on few repositories.

| Characteristic | Band | Repositories | With a shared smell | With a Terraform-specific smell (of those with a judged resource) | Shared per KLOC | Terraform-specific per 100 judged |
|---|---|---:|---:|---:|---:|---:|
| Stars | 0 | 57,937 | 56.2% (55.0-57.2) | 22.7% (22.2-23.3) | 5.24 (4.99-5.50) | 4.96 (4.60-5.45) |
|  | 1 | 7,991 | 60.1% (58.3-61.7) | 24.0% (22.5-25.5) | 5.97 (5.62-6.37) | 4.43 (4.08-4.87) |
|  | 2-9 | 7,423 | 62.9% (61.1-64.6) | 24.5% (23.0-26.2) | 4.93 (4.55-5.30) | 4.93 (4.19-5.95) |
|  | 10-99 | 2,588 | 74.1% (71.8-76.5) | 26.2% (23.5-29.1) | 4.48 (3.96-5.18) | 3.83 (3.11-4.66) |
|  | 100+ | 398 | 85.2% (80.4-89.7) | 34.9% (27.2-43.8) | 4.54 (3.44-5.88) | 5.28 (3.05-7.74) |
| Forks | 0 | 57,449 | 57.1% (55.9-58.1) | 23.3% (22.8-23.9) | 5.20 (4.95-5.44) | 5.04 (4.70-5.50) |
|  | 1 | 8,414 | 57.1% (55.5-58.7) | 21.1% (19.7-22.5) | 5.73 (5.38-6.10) | 4.30 (3.51-5.44) |
|  | 2-9 | 7,874 | 60.7% (58.9-62.5) | 23.5% (22.0-25.0) | 5.20 (4.82-5.59) | 4.46 (4.05-4.87) |
|  | 10+ | 2,600 | 73.3% (70.4-76.7) | 26.5% (23.5-29.5) | 4.56 (3.89-5.42) | 4.22 (3.27-5.33) |
| Year created | 2018 or earlier | 4,794 | 63.5% (61.3-66.0) | 18.4% (16.9-20.1) | 7.46 (6.41-8.86) | 3.63 (3.17-4.19) |
|  | 2019-2020 | 11,489 | 56.6% (54.9-58.4) | 19.7% (18.4-21.0) | 6.41 (5.93-6.89) | 4.38 (3.83-4.99) |
|  | 2021-2022 | 19,166 | 56.0% (54.7-57.4) | 22.9% (22.0-24.0) | 5.25 (4.95-5.60) | 4.81 (4.34-5.29) |
|  | 2023-2024 | 24,826 | 56.5% (54.0-58.4) | 23.1% (22.2-24.0) | 4.71 (4.41-5.03) | 5.16 (4.53-6.26) |
|  | 2025-2026 | 16,062 | 61.9% (60.3-63.3) | 27.7% (26.3-29.0) | 4.60 (4.23-4.99) | 5.17 (4.73-5.65) |
| Since last commit | under 6 months | 15,091 | 62.1% (60.5-63.7) | 26.8% (25.5-28.0) | 4.12 (3.86-4.40) | 4.31 (3.88-4.74) |
|  | 6-12 months | 8,784 | 60.0% (57.9-62.2) | 24.8% (23.1-26.6) | 5.13 (4.54-5.76) | 5.52 (4.79-6.39) |
|  | 1-2 years | 12,539 | 58.4% (57.0-59.8) | 23.3% (22.2-24.5) | 5.09 (4.44-5.73) | 5.48 (4.88-6.22) |
|  | 2-4 years | 21,495 | 54.9% (52.4-56.9) | 23.3% (22.4-24.2) | 5.24 (5.01-5.48) | 5.24 (4.51-6.28) |
|  | over 4 years | 18,428 | 57.0% (55.8-58.4) | 19.5% (18.7-20.5) | 7.65 (7.30-7.99) | 4.14 (3.81-4.46) |
| Archived | no | 72,943 | 58.1% (57.0-59.1) | 23.4% (22.8-23.9) | 5.17 (4.95-5.39) | 4.87 (4.59-5.24) |
|  | yes | 3,394 | 55.0% (49.7-59.9) | 20.1% (17.8-22.3) | 5.41 (4.62-6.33) | 3.74 (2.99-4.80) |
| Code size (non-blank lines) | under 100 | 15,927 | 22.7% (21.1-24.0) | 9.4% (8.7-10.2) | 8.68 (7.93-9.36) | 3.66 (3.37-3.97) |
|  | 100-999 | 48,964 | 62.0% (61.0-62.9) | 22.1% (21.4-22.8) | 7.57 (7.36-7.77) | 4.97 (4.82-5.12) |
|  | 1,000-9,999 | 10,631 | 89.4% (88.6-90.3) | 36.6% (35.1-38.1) | 5.10 (4.91-5.30) | 4.45 (4.22-4.72) |
|  | 10,000-99,999 | 800 | 99.1% (98.3-99.8) | 43.0% (39.3-47.0) | 3.15 (2.87-3.45) | 5.54 (3.86-7.88) |
|  | 100,000+ | 15 | 100.0% (100.0-100.0) | 66.7% (38.4-91.7) | 3.13 (1.67-5.02) | 7.11 (1.59-13.66) |
| Main provider | aws | 38,161 | 65.9% (65.0-66.8) | 22.5% (21.9-23.1) | 6.84 (6.60-7.08) | 3.92 (3.70-4.17) |
|  | azure | 11,214 | 53.7% (51.9-55.5) | 35.4% (33.7-37.0) | 3.68 (3.43-3.94) | 10.56 (9.88-11.27) |
|  | google | 6,622 | 50.4% (48.0-52.7) | 12.4% (11.2-13.7) | 2.19 (1.99-2.42) | 3.38 (2.83-3.96) |
|  | other | 18,982 | 49.5% (46.5-52.0) | 11.2% (9.6-12.7) | 4.52 (4.01-5.06) | 11.31 (4.12-23.30) |
|  | none | 1,358 | 27.2% (22.7-32.7) | - | 4.39 (3.17-5.52) | - |
| Providers used | none | 1,358 | 27.2% (22.9-32.5) | - | 4.39 (3.10-5.53) | - |
|  | 1 | 43,993 | 49.4% (48.0-50.6) | 20.0% (19.4-20.6) | 6.33 (5.76-6.78) | 4.94 (4.42-5.76) |
|  | 2 | 16,170 | 62.9% (61.4-64.4) | 23.3% (22.2-24.3) | 5.61 (5.23-5.95) | 4.33 (4.08-4.60) |
|  | 3 or more | 14,816 | 80.8% (80.0-81.7) | 31.6% (30.5-32.6) | 4.54 (4.32-4.76) | 4.97 (4.53-5.40) |
| Licence | MIT | 39,139 | 57.3% (56.3-58.4) | 25.6% (24.8-26.3) | 5.48 (5.15-5.79) | 5.16 (4.81-5.51) |
|  | Apache-2.0 | 23,459 | 57.9% (55.3-60.2) | 17.7% (16.9-18.6) | 4.38 (4.12-4.65) | 3.69 (3.46-3.93) |
|  | GPL-3.0 | 6,659 | 61.9% (60.1-63.5) | 23.7% (22.3-25.1) | 7.25 (6.58-7.89) | 5.40 (4.62-6.86) |
|  | MPL-2.0 | 2,493 | 47.7% (43.6-51.8) | 25.3% (22.7-27.7) | 5.35 (4.61-6.18) | 7.85 (4.26-16.06) |
|  | other | 4,587 | 64.0% (61.2-66.5) | 26.9% (24.4-29.9) | 6.28 (5.58-7.00) | 4.07 (3.60-4.63) |

## All characteristics at once

Logistic regressions for having a smell (odds ratios) and Poisson regressions for how many (rate ratios, with log lines or log judged pairs as the offset),
all terms in one model, standard errors clustered by owner. "ns" marks an interval that includes 1. Terraform-specific models use the repositories with
something to judge, size is the number of judged resource-rule pairs there, and rate is per judged pair.

| Characteristic | Has a shared smell (odds ratio) | Has a Terraform-specific smell (odds ratio) | Shared smells per KLOC (rate ratio) | Terraform-specific per judged pair (rate ratio) |
|---|---:|---:|---:|---:|
| Size, per doubling (lines; judged resource-rule pairs for Terraform-specific) | 2.01 (1.97-2.06) | 2.02 (1.98-2.07) | 0.90 (0.88-0.91) | 1.03 (0.97-1.10) ns |
| Popularity, per 10-fold (1 + stars; 1 + forks in the sensitivity run) | 1.05 (0.95-1.17) ns | 1.01 (0.92-1.11) ns | 1.04 (0.97-1.12) ns | 0.96 (0.84-1.10) ns |
| Development span, per year (creation to last commit) | 0.90 (0.87-0.93) | 0.89 (0.87-0.92) | 1.02 (0.99-1.04) ns | 0.96 (0.92-1.01) ns |
| Time since last commit, per year | 1.07 (1.05-1.09) | 0.94 (0.93-0.95) | 1.08 (1.07-1.09) | 0.98 (0.97-1.00) |
| Archived (against not archived) | 0.76 (0.62-0.93) | 0.84 (0.71-1.00) | 0.88 (0.76-1.02) ns | 0.84 (0.66-1.07) ns |
| Main provider Azure (against AWS) | 0.52 (0.47-0.56) | 3.41 (3.13-3.71) | 0.57 (0.52-0.61) | 2.72 (2.48-2.97) |
| Main provider Google (against AWS) | 0.45 (0.40-0.50) | 0.81 (0.70-0.93) | 0.38 (0.35-0.42) | 0.90 (0.75-1.07) ns |
| Main provider other (against AWS) | 0.56 (0.51-0.62) | 0.96 (0.80-1.14) ns | 0.69 (0.63-0.75) | 3.02 (1.02-8.99) |
| No managed resources (against AWS) | 0.33 (0.23-0.46) | - | 0.58 (0.39-0.86) | - |
| *Repositories (with the outcome)* | 76,331 (44,263) | 45,011 (10,460) | 76,331 (44,263) | 45,011 (10,460) |

Variance inflation of the terms (shared models): log2_size 1.1, log10_popularity 1.3, span_years 1.4, inactive_years 1.1, archived 1.0, prov_azure 1.1, prov_google 1.1, prov_other 1.1, prov_none 1.0.

Three variations are in `results/rq3/rq3.md` and `rq3_models.csv`:
- *Shared smells without the unrestricted address.* Provider flips: Azure 1.21 times AWS's density (1.10-1.32). Stars gain a small odds ratio of 1.15 (1.04-1.27)
  per 10-fold, with no density effect (1.05, ns). Everything else keeps its direction.
- *Forks in place of stars.* Nothing changes: odds ratio 0.93 (0.84-1.03), rate ratio 1.07 (0.98-1.16), neither distinguishable from 1.
- *Why the Terraform-specific rate is per judged pair and not per KLOC.* The rules cover some providers and resource types and not others, so per KLOC would mix up how much
  of a repository the rules can see with how often what they see is insecure.

## The provider and each smell

Pooled density per KLOC, and the Terraform-specific rate per 100 judged resource-rule pairs.

| Main provider | Repositories | Secret per KLOC | HTTP per KLOC | Address per KLOC | Comment per KLOC | Integrity per KLOC | Terraform-specific per 100 judged |
|---|---:|---:|---:|---:|---:|---:|---:|
| aws | 38,161 | 1.26 | 0.48 | 4.15 | 0.89 | 0.06 | 3.92 |
| azure | 11,214 | 1.96 | 0.20 | 0.58 | 0.87 | 0.07 | 10.56 |
| google | 6,622 | 0.56 | 0.15 | 0.77 | 0.66 | 0.05 | 3.38 |
| other | 18,982 | 1.74 | 0.56 | 1.46 | 0.70 | 0.06 | 11.31 |
| none | 1,358 | 0.76 | 0.19 | 1.38 | 1.84 | 0.22 | - |

The unrestricted address is 4.15 per KLOC in AWS repositories against 0.58 in Azure and 0.77 in Google: it is security-group `0.0.0.0/0` rules. Azure leads AWS and Google on secrets
(1.96 against 1.26 and 0.56) and has a Terraform-specific rate of 10.6 against 3.9 for AWS and 3.4 for Google. The other-provider group includes Kubernetes, Helm, Docker, Oracle and a long tail, and
only 1,745 of its repositories have anything a Terraform-specific rule judges, so its rate (11.3 per 100, wide interval) is the least certain figure here.

## Limits

- **Association only.** Repositories differ in many ways the metadata does not show, and size, provider and age move together. Nothing here says that a
  characteristic causes a smell, or that changing it would remove one.
- **Raw detections.** The oracle's precision is one number per smell, from 460 pilot repositories; nothing says it is the same in every band, and it was not checked. If
  precision differs by size or provider, so would part of the differences above.
- **No contributor or commit counts.** TerraDS does not hold them, so the paper's repository filter (at least ten developers, two commits a month) cannot be applied. Stars,
  forks and recency stand in for it, and the check above is as close as the data allows.
- **Copies.** About a third of the instances repeat a site seen elsewhere (`docs/FULL_RUN.md`). Resampling whole owners allows for copying inside an owner's repositories, not
  between owners.
- **Not everything is counted.** The four IAM rules (4,420 settings in 2,647 repositories) match statements and have no count of what they judged, so they are out of the
  Terraform-specific part. Public-IP rules are out as everywhere.
- **Many comparisons.** Each table has dozens of intervals, each at 95% and none adjusted for the others; an effect whose interval only just excludes 1 (time since last commit for the
  Terraform-specific rate, 0.98) should be read as flat. Licence was looked at in the bands and not modelled; Apache-2.0 repositories have a lower Terraform-specific rate than
  MIT ones (3.7 against 5.2 per 100), and why was not looked into.
- **Dates.** "Time since last commit" is measured to the newest commit in TerraDS (2026-02-07). Repositories created in 2025 and 2026 have had little time to be dormant, so
  creation year and dormancy overlap, and development span is the clean version of age.

## Reproduce

```
pip install -r requirements-analysis.txt
python3 -I scripts/rq3_characteristics.py --exclude repoList/excluded_repos.csv --out-dir results/rq3 > results/rq3/rq3.md
```

About 30 seconds. `results/rq3/rq3_bands.csv` and `rq3_models.csv` hold every figure with its interval and the number of repositories behind it.
