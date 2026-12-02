# Hand-labelled sample (the oracle)

Status: **tooling implemented**; labelling not done yet. Until a person has judged the sample, the
rule counts in `docs/RULES.md` are detections, not validated results: nobody knows yet how many are
real smells (precision) or how many real smells the rules miss (recall).

This note covers the five shared smells. The Terraform-specific rules have their own sample,
`oracle_tf/`, described in the section "Terraform-specific rules (`oracle_tf/`)" below.

The five-smell sample was drawn from the 500-repository pilot with the deliberately vulnerable and
tutorial repositories left out (`docs/EXCLUDED_REPOS.md`; set `864fa43e`, 163 items). The pilot files
themselves are no longer in the tree: they are in commit `8c32b33` and earlier, which is what
`scripts/make_oracle.py` needs to draw the sample again.

## What it answers

- **Precision** of each smell rule under each rule set, with an interval.
- **Recall**, relative to a pool (see Limits), and a **corrected count** of real smells, so density
  can be reported as "estimated real smells per KLOC" next to the raw detections.
- Which of the open choices in `docs/RULES.md` matter: the Terraform credential names
  (`access_key`, `secret_key`, `api_key`, `private_key`) and the paper's definitions versus the adapted
  ones. Two choices are settled (2026-12-02), to keep the results comparable with the original study:
  placeholder values count as hard-coded secrets, and `0.0.0.0` counts as a smell in every direction.

## Three rule sets, one pool

| Name | What it is |
|---|---|
| `paper` | the published definitions |
| `adapted` | the SLIC-Ansible lists with their defects removed |
| `adapted_tf` | `adapted` plus the four Terraform credential names (`--terraform-keywords`) |

`make_oracle.py` runs all three on every parsed file and adds **cue-only** sites: places a person
might call a smell that none of the three flags (`terrasmells/cues.py`): credential-like names the
rules lack, `protocol = "HTTP"`, `::/0` and bare wildcards, comments such as `workaround` or
`kludge`, download URLs with extensions the rules do not list, `curl`/`wget` lines with no check.
Cue-only sites are what let recall be measured at all; only about 12% of files contain any smell, so
sampling files at random would show almost nothing the rules missed.

A **site** is (file, smell, line, key). A site's **stratum** is its smell plus the rule sets that flag
it (`paper+adapted+adapted_tf`, `adapted+adapted_tf`, `paper`, `adapted_tf`, `cue_only`, ...). Strata
are sampled at random without replacement: 8 sites from each flagged stratum, 14 from flagged strata
of 200 or more, 12 from each cue-only stratum, or the whole stratum if it is smaller. On the pilot
without the excluded repositories (6,974 parsed files) this gives 163 items from a pool of 3,023 sites.

Run it (the pilot files and `tfPaths/pilot.txt` come from commit `8c32b33`, for example with
`git checkout 8c32b33 -- repo-terrads tfPaths`):

```
python scripts/make_oracle.py --paths tfPaths/pilot.txt --root . --out-dir oracle --exclude repoList/excluded_repos.csv
```

`items.csv` and `strata.csv` say which stratum each item came from. **Do not give raters
`items.csv`.** `label.html` carries no stratum or rule-set information, and the items are shuffled
so strata are intermixed.

## Codebook

The page shows this text for each item. A rater answers **Yes** (an instance of the smell), **No**, or
**Unsure**, picks a tag, and may add a note. Judge the code as a security reviewer would, not
whether a rule would fire.

**Hard-coded secret.** A password, login/user name, token, API or secret key, or private key is
written into the code as a literal value (a quoted string, not a variable, reference or function
call). Obvious dummy values (`changeme`, `password`, `xxx`) still count, as in the original study: tag
them `placeholder`.
Not a smell: an empty value; a reference such as `var.x` or `data.x`; a name, ID or path that is not a
credential (`owner`, `key = "terraform.tfstate"`, a policy name, a length).
Tags, yes: `username`, `password`, `token-or-key`, `placeholder`. No: `not-a-credential`,
`reference-or-expression`, `empty-or-flag`, `script-or-path`.

**Use of HTTP without TLS.** A literal `http://` URL, or a protocol set to HTTP, that the code uses
to call or serve something in plain text. External hosts, loopback addresses and metadata endpoints
all count: tag which. Not a smell: `http://` inside a description, docs link or XML namespace; an
HTTP listener whose only action is a redirect to HTTPS.
Tags, yes: `external`, `loopback`, `metadata-endpoint`, `listener-protocol`. No:
`docs-or-description`, `xml-namespace`, `redirect-to-https`, `not-a-request`.

**Unrestricted address.** The all-addresses value (`0.0.0.0`, `0.0.0.0/0`, `::/0`, or a bare wildcard
source such as `*` or `any`) opens access to, or binds on, every address. Every occurrence counts, as
in the original study: whichever way it points, in an egress rule or a route, and in test or example
code. A direction tag is **required** when the answer is yes; it only records where the value is used.
Not a smell: part of a longer address, or a mention in text.
Tags, yes: `ingress`, `egress`, `route`, `bind`, `other`. No: `not-an-address`, `other`.

**Suspicious comment.** A comment that admits unfinished, broken or hacky code: TODO, FIXME, a bug
note, a workaround, a hack, a ticket reference. Not a smell: the same word in another sense (issue a
certificate, a fixed address, a debug feature described in plain terms).
Tags, yes: `todo`, `bug`, `workaround`, `other`. No: `unrelated-word-sense`, `other`.

**No integrity check.** Software, an archive or a package is fetched from a URL, or a package
repository has signature checking turned off, and nothing nearby (a checksum, hash, signature or gpg
step in the same block or script) verifies it. Not a smell: a URL that is not a download (docs, API
endpoint); a visible checksum or signature check.
Tags, yes: `archive-download`, `script-download`, `gpgcheck-off`, `package-or-binary`. No:
`has-verification`, `not-a-download`.

Rules for borderline cases, so two raters decide alike:

- If the file text is not enough to decide, press **More context** (up to 60 lines each side) before
  choosing Unsure. Unsure is for cases that stay unclear after that.
- Judge the highlighted line. Do not credit or penalise the module as a whole.
- Text inside a comment is judged only as a comment: a commented-out `password = "x"` is not a hard-coded secret.
- Test and example code is judged like any other code; tag placeholders as `placeholder`.

## Labelling

1. Open `label.html` in a browser (any modern one; no network needed, nothing leaves the machine).
2. Enter your name or initials. Press **Enter** in that box, then label with the keyboard: **1** Yes,
   **2** No, **3** Unsure, arrow keys to move, **n** for the next unlabelled item.
3. Progress is saved in the browser as you go, but browsers can clear it. Click **Export CSV** every
   so often; **Import CSV** restores an export. The export needs a name and, for Yes on an
   unrestricted-address item, a direction tag.
4. Send back `labels_<name>.csv` (columns `item_id, rater, verdict, tag, notes, timestamp`).

163 items should take under an hour. A second person labelling the same items independently
is what makes the agreement figure meaningful; ask them not to see the first person's labels.

## Scoring

```
python scripts/score_oracle.py --oracle-dir oracle --labels labels_a.csv [labels_b.csv] \
    [--adjudicated settled.csv] [--disagreements disagreements.csv] [--out-csv results.csv]
```

With two label files the script prints Cohen's kappa on the Yes/No answers (Unsure left out) and can
write the items the raters disagreed on. Disagreements stay out of the estimates (treated as Unsure)
until they are settled in a file passed to `--adjudicated` (same columns).

For stratum `h` with `N_h` sites, `tp_h` judged yes and `fp_h` judged no (Unsure left out), the rate
is `p_h = tp_h / (tp_h + fp_h)` and the stratum holds about `T_h = tp_h + (N_h − judged_h) · p_h`
real smells. For a rule set `P` that flags the strata `F_P`:

- precision = Σ T_h / Σ N_h over `F_P`
- recall = Σ T_h over `F_P` / Σ T_h over all strata of the smell (the pool)
- estimated real count = Σ T_h over `F_P`

Intervals are 95% posterior intervals (2,000 draws, seed 834): each sampled `p_h` is drawn from
Beta(tp + ½, fp + ½), which does not collapse to a point when a stratum is all yes or all no. A
stratum judged in full has no spread. The `ALL` rows add the five smells, matching `TOTAL`.

The headline counts placeholders and every direction. Two variants are printed beside it for
reference, without relabelling: **ip ingress/bind/other only** (egress and route answered yes are
recoded to no) and **secret without placeholders**. They show how much the two settled choices move the
numbers; neither is the result.

## Limits

- **Recall is relative to the pool**: flagged sites plus the cue-only candidates. A smell with no cue
  is invisible to it, so true recall is lower. Report it as "recall within the candidate pool".
- **Wide intervals at this size.** Eight judged sites per stratum gives roughly ±30 points on one
  stratum. The estimates are for choosing between rule sets and spotting weak rules, not for
  tight claims. Raise `--n-small`, `--n-large`, `--n-cue` if the intervals matter.
- **Sites, not occurrences.** The sample counts a site once even if two list elements on one line
  both match (2 of 2,087 on the full pilot), so est. real counts can differ from detector totals by
  that much.
- **Clustering.** Sites are drawn at random, not one per repository, so a repository with hundreds of
  rules can dominate a large stratum. The intervals do not account for that.
- **Pilot only.** The sample is drawn from the 460 pilot repositories that are not excluded. The pilot
  was a random sample of the dataset, but it left out repositories larger than 1,024 KB, so it leans
  towards small repositories. Treat rates found here as estimates for the full dataset.
- **Parse failures and missing files are out of scope**: 39 files failed to parse and 4 are missing
  from the pilot, so smells in them are not in the pool.
- Unsure answers are left out, which assumes they resemble the answered ones.

## Terraform-specific rules (`oracle_tf/`)

Built 2026-11-19 for the rules in `docs/TERRAFORM_SMELLS.md`. Status: **sample built, no labels yet.**

**What is in it.** 283 items for 48 rules. Only explicit insecure settings are in the pool, the public-IP
rules are out, and so are the 6,313 deliberately vulnerable and tutorial repositories
(`docs/EXCLUDED_REPOS.md`). The pool is 17,039 repository-rule pairs (26,633 explicit instances). For
each rule six repositories are drawn at random and one flagged instance is drawn at random in each. A rule
with six or fewer repositories is judged in full (`enc_rest.redshift` 5, `integrity.gce_shielded` 5,
`dns.dnssec` 3). Seed 834; the draw depends only on the seed and the instance file.

**Why one instance per repository.** Copied code makes instances inside a repository, and across
repositories, far from independent. Counting instances would let one repository, or one popular example,
stand for hundreds of findings. The unit is the repository-rule pair, so the estimate answers "in what
share of the repositories the rule flags is a flagged instance really insecure".

**The question.** "Is this an instance of *title*?", with a one- or two-sentence definition per rule
(`terrasmells/tf_codebook.py`) and a how-to-answer note on the page. The page shows the flagged resource
shaded, the resource header and the attribute that triggered the rule highlighted, and three lines
around it; "More context" widens the window. For the IAM patterns it shows twelve lines each side of
the flagged line. Yes, No or Unsure, as before.

Tags (optional, same for every rule). For Yes: `plain`, `deliberate` (set on purpose, for example a
public website), `non-production` (clearly a test, demo or local setup). For No: `different-meaning`
(the setting does not mean what the question assumes), `mitigated-here` (another setting in view makes
it safe), `wrong-resource` (disabled with `count = 0`, commented out, not the kind of resource meant),
`other`. Two definitions carry a hint that depends on how you read the Terraform: DynamoDB (encrypted
by default; `enabled = false` selects the AWS-owned key) and EKS (a short `public_access_cidrs`
list). Judge as a security reviewer would and use the tags to say why.

**Labelling.** Open `oracle_tf/label.html`, enter your name, and use the keys as above (1 Yes, 2 No,
3 Unsure, arrows, `n`). 283 items should take about an hour and a half. **Export CSV** saves
`labels_<name>.csv`; keep working copies from several sittings by exporting as you go. A second person
labelling the same items independently makes the agreement figure meaningful.

**Scoring.**

```
python3 -I scripts/score_tf_oracle.py --oracle-dir oracle_tf --labels labels_a.csv [labels_b.csv] \
    [--adjudicated settled.csv] [--disagreements disagreements.csv] [--out-csv results.csv]
```

For a rule with `N` repositories in the pool, `n` sampled, `tp` judged yes and `fp` judged no (Unsure left
out): `p = tp / (tp + fp)`, the rule is right in about `T = tp + (N - tp - fp) * p` of its `N`
repositories, and precision = `T / N`. A rule judged in full has no sampling error; otherwise `p` is drawn
from Beta(tp + 0.5, fp + 0.5) and the interval is the 2.5% to 97.5% range over 2,000 draws. Family and
overall rows pool the rules by repository-rule pair. The output also lists how often each tag was used
per rule. Two raters: Cohen's kappa on Yes/No, disagreements treated as Unsure until adjudicated.

**Limits.**
- **Precision only.** Nothing here estimates what the rules miss; there is no pool of near-misses for
  these rules.
- **Wide intervals.** Six judged repositories per rule: a rule with 6 of 6 yes still has a lower bound
  near 60%; the sample finds weak rules, it does not separate good ones. Raise `--n` if intervals matter.
- **Repositories, not instances.** One instance stands for the repository, so rules whose repositories hold
  many instances are not weighted by them.
- **Only what the exclusion left in.** Repositories removed as tutorial or vulnerable are not in the
  pool, so these precisions do not describe them (their settings are intended).
- **Source access.** The page embeds the flagged file for each item, read from `data/TerraDS.tar.gz` in one
  pass; the build fails loudly if the archive or instance file is missing, and spare candidates replace
  files the archive cannot supply (none were needed).

Rebuild: `python3 -I scripts/make_tf_oracle.py --exclude repoList/excluded_repos.csv --out-dir oracle_tf`
(about 20 seconds). Files: `items.csv` (the sample),
`strata.csv` (pool and sample size per rule, needed for scoring), `label.html`, `oracle-info.json`.

## Labels from the original study

Found on 2026-11-18. None are Terraform labels, so none can score the Terraform rules.

- **The paper's oracle** (arXiv 1907.07159, TOSEM version). Round 1: 96 Ansible and 76 Chef scripts,
  each rated by at least two graduate students (balanced block design); agreement 66.7% (kappa 0.4)
  for Ansible and 80.2% (kappa 0.5) for Chef; the first author settled disagreements and added
  occurrences the students missed. Round 2: 100 scripts rated by one PhD student. Reported
  precision/recall for the smells we share: hard-coded secret 0.8/1.0 (Chef, round 1), 0.89/1.0
  (Ansible, round 2), 0.75/0.75 (Chef, round 2); HTTP without TLS 1.0/1.0 throughout; unrestricted
  IP 1.0/1.0 (Chef); suspicious comment 1.0/1.0; no integrity check 0.75/1.0 (Ansible, round 2).
  These figures were read through a summarizing tool, not from the PDF: check them before citing.
- **`SLIC-Ansible` repository, `backups/oracle dataset testing/`.** `ANSIBLE_FINAL_ORACLE_DATASET.csv`
  (86 files, one category each: none 65, HTTP 12, suspicious comment 4, no integrity check 2, hard-coded
  secret 1, empty password 1, binding to 0.0.0.0 1), `comparison.csv` (labels next to the detector's
  output, with "Corrected" notes), `accuracy.txt`, and the labelled YAML scripts in
  `backups/oracle-dataset/`. This is an older working copy: it has 86 files where the paper says 96,
  and its `accuracy.txt` gives hard-coded secret precision 93.75%, not the paper's 1.0.
- **Not found:** the per-rater labels before adjudication, and any Chef oracle. The paper says all
  constructed datasets are on figshare (Rahman, Rahman, Parnin, Williams, "Dataset for Security
  Smells for Ansible and Chef Scripts Used in DevOps", doi:10.6084/m9.figshare.8085755). That site is
  not reachable from this environment, so it has not been looked at.

What they are good for here: reference values to set our measured Terraform precision beside; and
design evidence. Raters agreed only "fair to moderate" (kappa 0.4 and 0.5) even with a fixed smell
list, which is why this sample has a written codebook, an unsure option, and a second-rater step.
The original unit was one category per file; ours is one site per item, so the figures are not
directly comparable.
