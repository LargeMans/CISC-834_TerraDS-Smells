# Repositories left out of the analysis

Decision (2026-11-19): deliberately vulnerable repositories and tutorial repositories are ignored,
because their insecure settings are there on purpose or only to show how a tool works, and copies of
them inflate the counts.

Status: **list built and applied to both sets of results**: the Terraform-specific rules
(`docs/TERRAFORM_SMELLS.md`) and the five shared smells (`docs/FULL_RUN.md`, `docs/ORACLE.md`). The list is
`repoList/excluded_repos.csv`, one row per repository with the reason.

## 1. What counts

| Class | Meaning | Examples in TerraDS |
|---|---|---|
| `vulnerable` | built to be insecure: TerraGoat and its relatives, "intentionally vulnerable" labs | `bridgecrewio/terragoat` and 223 other TerraGoat repositories, TerraFail, CloudGoat, KaiMonkey |
| `tutorial` | built to teach Terraform: guides, courses, workshops, exercises, book code | `hashicorp-education/learn-terraform-*`, the hashicat sample (1,313 repositories), `terraform-beginner-bootcamp-2023` copies |

Not excluded, on purpose: repositories that merely say demo, example, sample, lab, learning, practice,
playground, sandbox, training or quickstart. Those words are common in working projects (a `lab` is
often a company name, `example` a module folder), so a word list on them would remove real code. Section
4 shows how much the numbers move if they are removed too.

## 2. How the list is built

`scripts/exclude_repos.py` makes the list in two steps, both from data in the repository.

**Step 1, metadata.** The repository name, owner, description and topics in `TerraDS.sqlite` are matched
against the word rules in `terrasmells/repo_filter.py`. Each repository keeps the rules that matched
(`REASON`) and the text that matched (`EVIDENCE`). Repositories matched by this step:

| Class | Rule | Repositories |
|---|---|---:|
| vulnerable | `terragoat` | 224 |
| vulnerable | `intentionally-insecure` (description) | 29 |
| vulnerable | `vulnerable-name` | 15 |
| vulnerable | `vulnerable-by-design` | 13 |
| vulnerable | `other-goat` (cloud/kube/k8s/iam/pacu/serverless/xygeni + goat) | 6 |
| vulnerable | `terrafail` | 5 |
| tutorial | `learn-terraform` / `learn-prefix` (HashiCorp guides and their copies) | 1,874 / 1,631 |
| tutorial | `hashicat` | 1,313 |
| tutorial | `tutorial`, `workshop`, `bootcamp`, `exercise`, `hands-on` | 469, 435, 377, 275, 207 |
| tutorial | `course`, `course-desc` (Udemy, Pluralsight, "course material") | 157, 180 |
| tutorial | `hashicorp-education` (owner), `getting-started`, `beginners`, `zero-to-hero`, `up-and-running`, `101`, `certification`, `crash-course` | 156, 99, 92, 83, 62, 60, 56, 8 |

A repository can match several rules, so the rows add to more than the 5,737 repositories (276
vulnerable, 5,461 tutorial) this step finds. A repository that matches both classes is `vulnerable`.

**Step 2, content.** Copies are common and often renamed (a TerraGoat fork called `python-demoapp`). A
finding (file name, rule, resource address, resource signature) that appears in at least three
repositories from step 1 is a *template finding*; 1,066 were found. A repository not yet excluded is added
when at least three of its findings are template findings and they make up at least half of all its
findings (`--min-hits 3`, `--min-share 0.5`, evidence from `insecure` and `absent` instances). It takes
the class of the template repositories it shares most findings with. This adds **576 repositories**
(410 tutorial, 166 vulnerable). One or two shared findings are not enough on purpose: snippets from the
provider documentation are copied into many unrelated projects.

**Result: 6,313 repositories** (442 vulnerable, 5,871 tutorial); 6,312 of them have parsed files.
76,337 repositories with parsed files remain.

## 3. Checks

- I read eight random matches per metadata rule (about 200 names and descriptions). That read found three
  false-positive patterns, now fixed: `terraform-exam` matching inside `terraform-example`; a bare `goat`
  matching a web-analytics tool; and CTF/pentest words, which also match infrastructure for running
  capture-the-flag events and security tooling, so those rules were dropped.
- I read 44 of the 576 content copies with the repositories they share findings with. Most share 80% or
  more of their findings with TerraGoat, hashicat, "Terraform: Up and Running" or KaiMonkey and are
  plainly copies. The weakest are repositories with only three to five findings, all shared with a
  few learn guides (a small module, say); a few of those may be coincidence.
- This is a read-through, not a measured precision. If the list matters for a claim, label a sample of it
  (the oracle machinery in `docs/ORACLE.md` can be pointed at it).

## 4. How much it changes

**Terraform-specific rules** (explicit insecure settings, public-IP rules out): 37,365 instances before,
26,633 after; the excluded repositories hold 10,732 (28.7%).

| Removed by | Class | Repositories | Explicit instances |
|---|---|---:|---:|
| metadata | vulnerable | 276 | 5,910 |
| content | vulnerable | 166 | 1,307 |
| metadata | tutorial | 5,461 | 2,597 |
| content | tutorial | 410 | 918 |

Vulnerable-by-design repositories are 0.5% of repositories and 19% of the explicit findings: they are
what the exclusion is for.

**Loose words** (demo, example, sample, lab, learning, practice, playground, sandbox, training,
assignment, study, quickstart) would remove 7,377 more repositories and another 2,944 explicit instances
(11% of what remains). They stay in; the list is written by `--broad` to `repoList/excluded_repos.broad.csv`
(ignored by git) if you want to look at it.

**Five shared smells** (`docs/FULL_RUN.md` reports the kept repositories; figures from
`smellsList/full_adapted*.csv` and `full_paper*.csv`, parsed files only):

| Profile | Repositories | Repos with a smell | Smells per KLOC |
|---|---|---|---|
| adapted, all | 82,649 | 48,685 (58.9%) | 5.75 |
| adapted, kept | 76,337 | 44,263 (58.0%) | 5.18 |
| paper, all | 82,649 | 42,147 (51.0%) | 4.51 |
| paper, kept | 76,337 | 38,095 (49.9%) | 4.00 |

Adapted, per smell per KLOC (all → kept): hard-coded secret 1.57 → 1.37, HTTP without TLS 0.47 → 0.40,
unrestricted IP 2.85 → 2.53, suspicious comment 0.79 → 0.82, no integrity check 0.06 → 0.06. The density
falls about 10%, the repository share about one point, and the order of the five smells does not
change. The exclusion matters much less here than for the Terraform-specific rules (29% of explicit
findings).

**Five-smell labelling sample** (`oracle/`): 23 of its 172 items, from 13 of its 91 repositories, were in
excluded repositories (40 of the 500 pilot repositories are excluded). The sample was drawn again with the
same seed and the excluded repositories left out of the pool: 163 items from a pool of 3,023 sites (3,496
before). Many items are therefore new; labels given to the earlier sample (set `c05d4369`) do not carry over.

## 5. Limits

- **Names and descriptions only.** A tutorial repository with a neutral name, no description and no
  copied files is not found; so is a vulnerable lab that never says so. Both leave smells in.
- **Not every example collection is a tutorial.** Large sample collections stay in unless their name or
  description says tutorial, workshop or similar. The biggest still present: `futurice/terraform-examples`
  ("Terraform samples for all the major clouds", about 174 repositories carry its CloudFront files) and
  `Azure/Mission-Critical-Online` (27). Whether such collections count as tutorials is your call.
- **Copies of a repository that is not on the list are not found**, however many there are: the content
  step spreads only from step 1's repositories.
- **A repository with real code that also carries a tutorial** is excluded whole if the tutorial's name
  matches, and kept whole if only the code does.

## 6. Reproduce and change

```
python3 -I scripts/exclude_repos.py --broad          # reads data/TerraDS.sqlite and smellsList/full_tfspecific.instances.csv
python3 -I scripts/tfspecific_tables.py --exclude repoList/excluded_repos.csv > docs/tfspecific_tables.md
python3 -I scripts/shared_smell_report.py --prefix smellsList/full --exclude repoList/excluded_repos.csv   # docs/FULL_RUN.md
python3 -I scripts/smell_statistics.py smellsList/full_adapted.csv --exclude repoList/excluded_repos.csv  # one profile
```

Edit the word rules in `terrasmells/repo_filter.py` (each has a label that appears in `REASON`) or the
thresholds on the command line, then rerun them all. `tests/test_exclude_repos.py` pins the rules with
examples of what must and must not match. Outputs: `repoList/excluded_repos.csv` (REPO_ID, FULL_NAME,
CLASS, SOURCE, REASON, EVIDENCE) and `repoList/excluded_repos.summary.json`.
