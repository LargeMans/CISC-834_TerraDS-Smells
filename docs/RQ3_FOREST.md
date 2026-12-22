# RQ3 robustness check: random forest and boosted trees against the regressions

`docs/RQ3.md` reads RQ3 off logistic and Poisson regressions, which assume that each repository characteristic acts additively and
monotonically (on a log or logit scale). This check asks whether a model that assumes neither tells the same story. It does not replace the
regressions: a forest gives importance without a direction, an effect size or an interval, and the regressions stay the answer to RQ3.

## Answer

**The forest ranks the characteristics as the regressions do, and it predicts only a little better.** Size comes first, main provider second,
time since the last commit third; popularity and archived status are near zero for both models, for having a smell and for smells per line.
Repository characteristics explain little of the variation either way.

| Model | AUC for having a smell | Deviance explained, smells per line |
|---|---:|---:|
| Logistic / Poisson regression, the terms of `docs/RQ3.md` | 0.795 | 19.2% |
| Same, with splines and a provider-by-size term | 0.798 | 18.9% |
| Same, and every pairwise product of the regression terms | 0.801 | 19.3% |
| Boosted trees | 0.806 | 21.4% |
| **Random forest** | **0.810** | **22.3%** |

The forest's AUC gain over the logistic model is 0.015 (95% interval 0.013 to 0.018, resampling owners); its drop in Poisson deviance is 0.19
(0.13 to 0.24). Splines and the provider-by-size term close 15% of the AUC gap and adding every pairwise product 38%, so most of it comes from
something the additive terms do not describe (thresholds or higher-order interactions; not pinned down here). The forest's AUC stays within
0.805 to 0.811 for leaves of 5 to 100 repositories (25 is used).

**Share of each model's total permutation importance** (held-out owners; drop in AUC for having a smell, rise in Poisson deviance for smells
per line):

| Characteristic | Any smell: logistic | Any smell: forest | Smells per line: Poisson | Smells per line: forest |
|---|---:|---:|---:|---:|
| Code size (lines) | 88.2% | 78.8% | 55.7% | 48.5% |
| Main provider | 9.3% | 11.5% | 34.6% | 33.6% |
| Time since last commit | 1.0% | 4.7% | 9.4% | 13.3% |
| Development span (creation to last commit) | 1.3% | 4.6% | 0.2% | 4.4% |
| Popularity (stars) | 0.0% | 0.3% | 0.0% | 0.2% |
| Archived | 0.2% | 0.1% | 0.0% | 0.0% |

Boosted trees give the same order (`importance_summary.csv`).

**What the forest adds** (partial dependence, models fitted on all repositories, averaged over the other characteristics; `pd_all.json`):

- **Provider is mostly one smell.** Run separately, for the unrestricted address alone provider takes 41.5% of the forest's importance, almost
  as much as size (48.4%), and the forest's AUC is 0.831 (logistic 0.811). For all other smells provider takes 7.7% and size 85.0% (AUC 0.791
  against 0.776). This agrees with the regression finding that the provider gap in density comes from the address smell.
- **Size is not monotone for density.** Smells per KLOC are 6.8 near 32 lines, 10.4 near 128, 8.3 near 512, 5.8 near 2,048 and 4.6 near 8,192;
  the Poisson model, which can only fall with size, gives 11.9 near 32 lines.
- **Dormancy acts late.** Smells per KLOC are 7.9, 7.8, 7.9, 8.2 and 8.5 at 0, 0.5, 1, 2 and 4 years since the last commit and 10.3 at 6.
- **Development span matters more than the regressions say.** The Poisson model finds no relation (rate +2% per year, interval -1% to +4%), yet
  the forest gives span 4.4% of its importance for density and 4.6% for having a smell, with smells per KLOC falling from 8.8 at no span to 6.6
  at two years. We have no explanation, and the pattern is not part of the RQ3 answer until one is found.

## Method

- **Table.** One row per kept repository with a non-blank line: 76,331 repositories from 38,633 owners, 65,960,062 non-blank lines
  (`results/rq3_forest/frame_info.json`). Six characteristics from `docs/RQ3.md`: log2 of non-blank lines, log10 of 1 + stars, development
  span and years since the last commit (to the snapshot, 7 February 2026), archived, and main provider (AWS, Azure, Google, other, none).
- **Outcome.** A smell is an occurrence of one of the five shared smells (adapted rules, raw detections) or an explicit insecure setting of
  one of the Terraform-specific rules, the IAM statement rules included and the public-IP rules left out: 341,830 + 26,633 = 368,463
  occurrences, 46,415 repositories with at least one. This is the "any smell" of the report except for the three one-language rules (empty
  password, admin by default, weak cryptography), which the detectors at this commit do not include; with them the report counts 46,791
  repositories, so 376 (0.5%) would change label. The regressions refit on this table (`regressions.csv`) stay within five points of the
  report's Table VII (for example odds +105% per doubling of lines; Azure 56% and Google 40% of AWS's odds against 57% and 44%).
- **Models.** Logistic and Poisson regressions with the terms of `docs/RQ3.md` plus development span; the same with splines (6 knots) on the
  four numbers, a provider-by-size term and, in a third variant, every pairwise product; a random forest (200 trees, at least 25 repositories
  per leaf, 60% of the features per split); histogram gradient boosting (early stopping on 10% of the training rows). Settings were fixed
  before the run, not tuned. Count models predict the rate per line with each repository weighted by its lines (Poisson criterion or loss),
  which is the likelihood of a log-lines offset.
- **Validation.** Five-fold cross-validation repeated three times with every owner's repositories in one fold (ordinary folds would put one
  owner's near-copies on both sides: 76,331 repositories, 38,633 owners). Scores are out of fold: AUC, log loss, Brier score; Poisson deviance
  and the share of the deviance of a constant-rate model it removes. Intervals for differences between models resample owners (300 draws, first
  repeat).
- **Importance.** Permutation importance on the held-out fold (two permutations per characteristic and fold): the fall in AUC, or rise in
  deviance, when one characteristic's values are shuffled across the fold's repositories (provider as one block). Shares are each
  characteristic's mean drop over the sum for that model.

## Limits

- Permutation importance with correlated characteristics (size, span and dormancy are related) can credit one characteristic with another's
  effect, and shuffling creates combinations that do not occur. Treat the ordering of the small shares (dormancy, span) as soft; that of size
  and provider is not.
- Importance has no sign. The direction and size of each effect are the regressions' (`docs/RQ3.md`).
- Partial dependence averages over the other characteristics and is a description of the fitted model, not an effect of intervening on a
  repository.
- The outcome leaves out the three one-language rules (see Method), and the Terraform-specific smells are explicit settings only
  (`docs/TERRAFORM_SMELLS.md`).
- All of it is association, not cause.

## Reproduce

```
pip install -r requirements-analysis.txt
python3 -I scripts/detect_both.py --archive data/TerraDS.tar.gz --out smellsList/full --profiles adapted --workers 2   # about an hour on two cores
python3 -I scripts/rq3_forest.py --exclude repoList/excluded_repos.csv --cache data/rq3_forest_frame.pkl --out results/rq3_forest
```

`detect_both.py` parses each file once for both detectors; running `detect_archive.py` and `detect_resource_smells.py` separately, as in the
README, gives the same inputs more slowly. `rq3_forest.py` takes about 20 minutes on two cores; its seeds are fixed, and rerunning it
reproduces `results/rq3_forest/` to rounding. `--only base,any,count,types,sens,pd,summary` runs steps separately.

Files in `results/rq3_forest/`: `regressions.csv` (the refit regressions), `cv_metrics.csv` and `metrics_summary.csv` (out-of-fold scores per
model and repeat, and their mean and spread), `importance.csv` and `importance_summary.csv` (per fold, and shares), `any_delta_ci.json` and
`count_delta_ci.json` (owner-bootstrap intervals for differences between models), `pd_all.json` (partial dependence), `frame_info.json`.
