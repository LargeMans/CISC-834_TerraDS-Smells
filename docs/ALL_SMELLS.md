# All smells in one table

Every smell measured on TerraDS v2: the five shared with the Ansible and Chef study, and the Terraform-specific ones by
family. Kept repositories with parsed files: 76,337; 65,960,062 non-blank lines. Shared smells: `adapted` rules. Terraform-specific: explicit insecure settings only.

| Group | Smell | Rules | Occurrences | Per KLOC | Repositories (of 76,337) | Precision (95%) |
|---|---|---:|---:|---:|---:|---:|
| Shared with Ansible/Chef | Hard-coded secret | - | 90,423 | 1.371 | 21,505 (28.2%) | 82% (61-91) |
|  | Use of HTTP without TLS | - | 26,501 | 0.402 | 7,124 (9.3%) | 50% (21-77) |
|  | Unrestricted address | - | 166,690 | 2.527 | 27,831 (36.5%) | 100% (84-100) |
|  | Suspicious comment | - | 54,206 | 0.822 | 11,797 (15.5%) | 75% (53-89) |
|  | No integrity check | - | 4,010 | 0.061 | 1,715 (2.2%) | 67% (52-78) |
|  | **All five shared smells** | - | **341,830** | 5.182 | 44,263 (58.0%) | 87% (76-90) |
| Terraform-specific | Missing encryption | 8 | 484 | 0.007 | 265 (0.3%) | 100% (88-100) |
|  | Encryption in transit | 7 | 6,949 | 0.105 | 4,498 (5.9%) | 100% (78-100) |
|  | Public access | 8 | 4,479 | 0.068 | 2,965 (3.9%) | 100% (89-100) |
|  | Logging | 5 | 38 | 0.001 | 27 (0.0%) | 100% (73-100) |
|  | Key management | 2 | 88 | 0.001 | 70 (0.1%) | 100% (61-100) |
|  | Integrity | 2 | 1,585 | 0.024 | 1,037 (1.4%) | 100% (61-100) |
|  | Authentication | 3 | 3,818 | 0.058 | 1,568 (2.1%) | 100% (76-100) |
|  | Firewall and network | 5 | 1,662 | 0.025 | 883 (1.2%) | 100% (85-100) |
|  | Weak password policy | 3 | 1,289 | 0.020 | 1,071 (1.4%) | 100% (63-100) |
|  | Threat detection | 2 | 1,028 | 0.016 | 208 (0.3%) | 100% (62-100) |
|  | DNS | 2 | 247 | 0.004 | 122 (0.2%) | 100% (62-100) |
|  | Versioning | 1 | 239 | 0.004 | 173 (0.2%) | 100% (61-100) |
|  | Naming | 1 | 0 | 0.000 | 0 (0.0%) | - |
|  | Outdated feature | 2 | 307 | 0.005 | 214 (0.3%) | 100% (76-100) |
|  | IAM | 4 | 4,420 | 0.067 | 2,647 (3.5%) | 95% (76-99) |
|  | **All Terraform-specific smells** | 55 | **26,633** | 0.404 | 11,886 (15.6%) | 99% (94-100) |
|  | **Everything** | - | **368,463** | 5.586 | 46,415 (60.8%) | - |

Repositories with at least one smell of either kind: 46,415 (60.8%); shared only 34,529, Terraform-specific only 2,152, both 9,734.


## Reading it

- **Density is per 1,000 non-blank lines of the same parsed files for every row**, so rows can be compared with each other, and the
  shared rows with the baselines (`docs/RQ1.md`). The raw column of `docs/RQ1.md` is the density here; its corrected densities are not repeated.
- **Two units.** A shared-smell occurrence is a literal, address or comment; a Terraform-specific one is a resource setting
  (`docs/TERRAFORM_SMELLS.md`). The *Everything* row adds occurrences and counts repositories, and nothing more should be read into its density.
- **Precision is for different units too.** Shared smells: per site, 8 to 14 judged sites per stratum, `adapted` rules, one rater. Terraform-specific: per
  repository-rule pair, six repositories judged per rule, so a family at 100% rests on at most 48 pairs, which is why its interval is wide
  (61 to 100) even with no wrong answer. Only the IAM patterns had a miss. The Naming family has no explicit setting to judge. Counts here are detections;
  they are not multiplied by these precisions, because a repository-rule pair is not an instance.
- **Rules.** 55 rules are counted (three public-IP rules are out), but only 48 can flag an explicit setting: seven fire only when an attribute is left out,
  and count nothing under the explicit-only decision, which is why Logging has 38 settings and Naming none.
- **Repositories.** 58.0% have one of the five shared smells, 15.6% one Terraform-specific smell, 60.8% either.
  Copied code is counted every time (`docs/FULL_RUN.md`).

## Was anything missed or tainted?

A second whole-dataset run on 2026-12-06 (both detectors, all 82,749 archive members, same code as the first, written to a fresh directory) gave
output files **byte-identical** to the stored run: the six shared-smell files, and the Terraform-specific instance, inventory and
repository-rule files. The archive's MD5 matched the recorded one, the counts of files, parsed files and syntax failures matched
(1,513,377; 1,502,551; 10,822), and this table, `results/rq1/rq1_density.csv` and `docs/tfspecific_tables.md` rebuilt from the second run
matched the committed ones. The checksums of the outputs are in `docs/FULL_RUN.sha256`
(`cd smellsList && sha256sum -c ../docs/FULL_RUN.sha256`).

Regenerating the exclusion list from the second run also gave the same 6,313 repositories, classes, sources and reasons; four evidence cells
differed, because the repository named as the source of a copy was chosen by set order. That is now chosen by rule (`scripts/exclude_repos.py`),
and the list is the same on every run.

## Reproduce

```
python3 -I scripts/all_smells_table.py --exclude repoList/excluded_repos.csv --labels oracle/labels_LC.csv \
    --csv-out results/all_smells/all_smells.csv
```

About six seconds, from `smellsList/full_adapted.csv`, `smellsList/full_tfspecific.*` and `oracle/`.
