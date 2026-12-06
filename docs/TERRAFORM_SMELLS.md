# Security smells that exist only in Terraform

Question: which security smells does TerraDS contain that Ansible and Chef have no counterpart for,
and how common are they?

Status: **measured with 51 resource-level rules and 4 IAM patterns, counting explicit settings only, with
deliberately vulnerable and tutorial repositories left out.** No rule has been checked against hand labels
yet beyond a sample: the Terraform part of `oracle/` (283 items, one rater) found 282 of 283 judged repository–rule
pairs right, 99.1% pooled (94–100%; `docs/ORACLE.md`, "Results"). Counts are detections.

## Answer in brief

- **Explicit insecure settings under these rules are in 11,886 of the 76,337 repositories with parsed
  files (15.6%), 26,633 settings in all** (48 rules can flag one: 44 resource rules and 4 IAM patterns).
  For comparison, 58.0% of the same repositories contain one of the five shared smells (adapted profile;
  49.9% under the paper's definitions; `docs/EXCLUDED_REPOS.md`). The unit differs (a resource property,
  not a literal), so the two are not densities of the same thing.
- **Decisions applied (2026-11-19).** Only explicit settings count; an attribute that is left out and falls
  back on an insecure provider default is not counted. The three public-IP rules are out. Deliberately
  vulnerable and tutorial repositories are out (6,313 of 82,749), `docs/EXCLUDED_REPOS.md`.
- **The exclusion matters.** The excluded repositories held 28.7% of the explicit settings (37,365 before,
  26,633 after), and more than 80% of them for four rules: Azure app HTTPS-only (95%), database SSL
  enforcement (85%), unencrypted `aws_db_instance` (84%) and GCE serial port (80%).
- **Ten of GLITCH's 19 Terraform smells have no Ansible or Chef counterpart** (missing encryption, key
  management, logging, threat detection, authentication, DNSSEC, attached resource, versioning,
  replication, naming). The other nine are Terraform forms of Rahman smells. Nine of the ten were
  measured. Seven rules (S3 public access block, S3 access logging, VPC flow logs, CloudFront logging,
  CloudWatch log-group key, Key Vault expiry date, security-group description) fire only when something is
  left out, so under the explicit-only rule they count nothing; the logging and naming families are
  therefore nearly empty (38 and 0 explicit settings).
- **Where explicit settings are common.** Access and transport settings: a load-balancer listener on
  HTTP without a redirect on 38.6% of listeners, ECR mutable tags on 38.2%, Key Vault purge protection off
  on 36.1%, Azure Linux VM password login on 35.6% (the legacy VM resource 55.7%), old TLS on 23.8% of
  resources that set a TLS version. They are rare for encryption at rest: 484 explicit settings across
  eight rules, 2.5% to 3.8% of databases, volumes and file systems.
- **Insecure defaults are not counted and are much larger:** 171,305 resources across the same rules
  fall back on one (logging 44,283, naming 35,767, outdated features 33,191), against 26,633 explicit.
  They are close to universal and move with provider versions, so they stay out of the headline.
- **Copies still inflate the counts.** After the exclusion 63% of explicit resource-rule instances are
  distinct (rule, configuration) pairs and 15% belong to configurations that appear in 10 or more
  repositories (table below). Nothing is deduplicated.

## 1. What the literature reports

You asked me on 2026-11-18 to look at GLITCH for this note. None of its rules or code are used by this
project; what follows is what I read in its papers and repository.

**GLITCH** (Saavedra and Ferreira, ASE 2022; repository `sr-lab/GLITCH`, commit 21db8c4).
- The paper describes nine security smells, which are the Rahman et al. set for Ansible, Chef and
  Puppet. As I read it, Terraform is future work there. The README repeats "nine security smells".
- The repository registers more. `glitch/analysis/rules.py` lists **19 security smells that apply to
  Terraform only**, each with a CWE, plus two generic ones (full filesystem permission, obsolete
  command) that are listed outside the Terraform group. I found no paper that reports prevalence for the 19.
- The 19 are policy tables over cloud resource types: for example "this resource type, this attribute,
  this required value". The Terraform configuration names 112 resource types across AWS, Azure, Google
  and a few others.

**Other sources.**
- Verdet et al. (arXiv 2308.03952) analyse Terraform with Checkov policies for AWS, Azure and Google and
  group them in eight categories: hard-coded secret, IP address binding, admin by default, encryption at
  rest, encryption in transit, access policy, logging/monitoring and outdated feature. They present
  access policy and logging/monitoring as additions to Rahman's list and outdated feature as a later
  addition. They report that encryption at rest, logging/monitoring and outdated features are often
  neglected, which fits what is measured below.
- War et al. (arXiv 2509.18761) revisit the Rahman smells across seven tools with an LLM-assisted
  taxonomy of 62 categories. It does not enumerate Terraform-specific categories, so it adds nothing
  here.

### The 19 GLITCH Terraform smells against the Rahman set

"Unique" means the Rahman set (admin by default, empty password, hard-coded secret, missing default in
case, no integrity check, suspicious comment, unrestricted IP, HTTP without TLS, weak cryptography) has
no smell with the same security property. "Terraform form" means it has a related one, applied to a
resource attribute instead of a literal value. That split is my judgement.

| GLITCH smell | CWE | Against the Rahman set | Our rules |
|---|---|---|---|
| Missing Encryption | 311 | **unique** | `enc_rest.*`, `transit.elasticache` |
| Key Management | 1394 | **unique** | `keys.*` |
| Logging | 223, 778 | **unique** | `logging.*` |
| Missing Threats Detection/Alerts | 693 | **unique** | `threats.*` |
| Disabled/Weak Authentication | 287, 306 | **unique** (nearest: empty password) | `auth.*` |
| Use of DNS without DNSSEC | 350 | **unique** | `dns.dnssec` |
| Attached Resource | 200 | **unique** | `dns.route53_ip` |
| Versioning | none | **unique** (resilience) | `versioning.s3` |
| Replication | none | **unique** (availability) | not measured |
| Naming | 1099, 710 | **unique** (documentation) | `naming.sg_description` |
| SSL/TLS/mTLS Policy | 326 | Terraform form of HTTP without TLS / weak crypto | `transit.tls_version`, `transit.db_ssl` |
| Integrity Policy | 471 | Terraform form of no integrity check | `integrity.*` |
| Associated Public IP | 1327 | Terraform form of unrestricted IP | `publicip.*` |
| Insecure Access Control | 284 | Terraform form of unrestricted IP (same CWE) | `access.*` |
| Firewall Misconfiguration | 693 | Terraform form of unrestricted IP | `network.gce_ip_forward`, `network.alb_invalid_headers` |
| Network Security Rules | 923 | Terraform form of unrestricted IP | `network.gce_*`, `network.azure_default_allow` |
| Sensitive Action by IAM | 284 | Terraform form of admin by default | `iam.*` (partly) |
| Permission of IAM Policies | 732, 284 | Terraform form of admin by default | `iam.*` (partly) |
| Weak Password/Key Policy | 521 | Terraform form of empty password / weak crypto | `policy.*` |

Ten are unique and nine are Terraform forms. Two rules in the project, `outdated.imds_v1` and
`outdated.minor_upgrade`, come from Verdet's "outdated feature" category and have no GLITCH
counterpart. The Terraform forms matter for RQ2 too: the property is shared with Ansible and Chef but
the construct is not, so a Terraform number for it is not a replication.

## 2. What was measured

**Unit.** One `resource` block. Each rule applies to a set of resource types and gives a block one
status (`terrasmells/resource_rules.py`):

| Status | Meaning |
|---|---|
| `insecure` | the attribute is set, as a literal, to an insecure value (`encrypted = false`) |
| `absent` | not set, and the provider default is the insecure one |
| `covered` | as `absent`, but another resource in the same directory sets it (S3 settings moved to `aws_s3_bucket_*` resources) |
| `dynamic` | a variable, function or `dynamic` block; the rule cannot tell |
| `secure` | set to a literal that is not insecure |
| `unset` | not set, and not setting it is not a smell under this rule |

**Only `insecure` counts.** It is an explicit decision in the code, visible on one line. `absent` depends
on the provider default at the time, an account-level setting or a module outside the repository. The
detector still records it (`<out>.instances.csv`, and `tfspecific_tables.py --with-defaults` shows it)
but no figure in this note includes it unless it says so.

**Rules.** 54 resource rules in 15 families were written for this project from the kind of property each
GLITCH smell names, not copied from its tables. They name 54 resource types, of which 45 also appear in
GLITCH's Terraform configuration (112 types); one rule reads any resource that sets a TLS-version key
and one reads `azurerm_` resources. This is a sample of what a full checker covers, not the whole
catalogue; the 19 GLITCH smells are covered unevenly (replication not at all). Of the 54, **3 are out**
(`publicip.*`: a public subnet or an instance that must be reachable is configured this way on purpose)
and **7 never flag an explicit setting** (they fire only when something is left out), which leaves 44.
Four IAM patterns are counted on policy statements and text: AWS `AdministratorAccess` attached, a
statement allowing `Action *` on `Resource *` (`aws_iam_policy_document`, `Deny` excluded), a wildcard
principal in a policy document with no `condition`, and a wildcard principal in JSON policy text with no
`Condition` within 10 lines. Rules with an explicit form: 44 + 4 = 48.

**Scope.** The 1,502,551 parsed `.tf` files in 82,749 repositories (`docs/FULL_RUN.md`); the 10,822 files
that failed to parse are out. From those, the 6,313 repositories in `repoList/excluded_repos.csv` are
left out (`docs/EXCLUDED_REPOS.md`), which leaves 76,337 repositories with parsed files. Reproduce with
`scripts/detect_resource_smells.py`, `scripts/exclude_repos.py` and `scripts/tfspecific_tables.py`.

## 3. Results

All figures below are after the exclusion, explicit settings only, without `publicip.*`. Full per-rule
table, with distinct configurations and the largest identical group: `docs/tfspecific_tables.md`. Across
all repositories (before the exclusion) 2,081,976 resource blocks of 15,983 types were seen (AWS 51.7%,
Azure 14.8%, Google 9.5%); the 54 rules name types covering 20.8% of them.

### By family

"Resources judged" is the number of resources of the types a family's rules apply to. "Against Rahman
set" is the judgement from section 1.

| Family | Against Rahman set | Resources judged | Explicit | Repos with explicit |
|---|---|---:|---:|---:|
| Encryption in transit | form of HTTP without TLS | 36,317 | 6,949 | 4,498 |
| Public access | form of unrestricted IP | 68,697 | 4,479 | 2,965 |
| IAM statements | form of admin by default | n/a | 4,420 | 2,647 |
| Authentication | unique | 11,062 | 3,818 | 1,568 |
| Firewall and network | form of unrestricted IP | 37,728 | 1,662 | 883 |
| Integrity | form of no integrity check | 10,425 | 1,585 | 1,037 |
| Weak password policy | form of empty password | 10,115 | 1,289 | 1,071 |
| Threat detection | unique | 6,639 | 1,028 | 208 |
| Missing encryption | unique | 45,816 | 484 | 265 |
| Outdated feature | (Verdet) | 40,681 | 307 | 214 |
| DNS (DNSSEC, attached resource) | unique | 12,643 | 247 | 122 |
| Versioning | unique | 19,937 | 239 | 173 |
| Key management | unique | 19,133 | 88 | 70 |
| Logging | unique | 49,142 | 38 | 27 |
| Naming | unique | 91,781 | 0 | 0 |

### Highest explicit shares

Share = explicit instances / resources of that type (rules with at least 300 resources).

| Rule | Explicit | Of resources | Share | Repos with it / repos with the type |
|---|---:|---:|---:|---:|
| `azurerm_virtual_machine` password login | 1,897 | 3,405 | 55.7% | 617 / 1,249 |
| Load balancer listener on HTTP, no redirect | 3,882 | 10,054 | 38.6% | 2,997 / 5,339 |
| ECR repository, mutable tags | 1,579 | 4,135 | 38.2% | 1,032 / 2,563 |
| Key Vault, purge protection off | 1,228 | 3,402 | 36.1% | 1,021 / 2,333 |
| Azure Linux VM password login | 1,853 | 5,205 | 35.6% | 942 / 2,859 |
| GitHub repository, vulnerability alerts off | 676 | 2,504 | 27.0% | **8** / 810 |
| EKS API endpoint public | 645 | 2,636 | 24.5% | 587 / 2,403 |
| Old TLS/SSL version or policy | 2,247 | 9,432 | 23.8% | 1,413 / 5,172 |
| Azure resource, public network access on | 868 | 3,708 | 23.4% | 580 / 1,641 |
| IAM password policy below the minimum | 61 | 313 | 19.5% | 52 / 271 |

The GitHub row is eight repositories that each manage hundreds of other repositories in one configuration;
read the last column before the share.

### Rules the exclusion changes most

Explicit settings in the excluded repositories as a share of all explicit settings of the rule (rules
with at least 50):

| Rule | In excluded repos | Of all |
|---|---:|---:|
| Azure app/function not HTTPS-only | 496 | 524 (95%) |
| Database server not enforcing SSL | 1,006 | 1,180 (85%) |
| `aws_db_instance` without storage encryption | 534 | 638 (84%) |
| Compute instance, serial port on | 520 | 649 (80%) |
| Database reachable from the internet | 747 | 1,313 (57%) |
| IMDSv1 allowed | 119 | 275 (43%) |
| Instance disk with `encrypted = false` | 122 | 290 (42%) |

### Missing encryption

| Resource | Resources | `encrypted = false` (counted) | Left unset (not counted) | Dynamic | Set securely |
|---|---:|---:|---:|---:|---:|
| `aws_db_instance` | 4,221 | 104 (2.5%) | 2,913 (69.0%) | 413 | 791 |
| `aws_rds_cluster` | 1,006 | 27 (2.7%) | 549 (54.6%) | 173 | 257 |
| `aws_ebs_volume` | 2,014 | 76 (3.8%) | 1,121 (55.7%) | 256 | 561 |
| `aws_efs_file_system` | 1,426 | 46 (3.2%) | 650 (45.6%) | 175 | 555 |

Most unencrypted storage is storage that never mentions encryption; the explicit-only rule leaves it out.
Account-level defaults (EBS encryption by default) would make part of the "left unset" column secure and
cannot be seen in the repository. Before the exclusion `aws_db_instance` showed 638 explicit settings
(10.0% of 6,352); 84% of those were in excluded repositories.

### IAM statement patterns

| Pattern | Instances | Repositories |
|---|---:|---:|
| AWS-managed `AdministratorAccess` attached | 1,219 | 888 |
| Statement `Action *` on `Resource *`, not `Deny` | 258 | 162 |
| Wildcard principal, policy document, no `condition` | 1,330 | 792 |
| Wildcard principal, JSON/HCL text, no `Condition` within 10 lines (heuristic) | 1,613 | 1,006 |

The first version of the wildcard-principal rule counted conditioned statements too and gave 8,788
instances; ignoring statements with a condition left 3,682 (58% fewer; both figures from before the
exclusion). These lines cover only parsed files. The raw-text counts in `docs/CHEF_SMELLS.md` include the 10,822 unparsed files
and the excluded repositories, so they are higher.

### Copies

| Check | Result |
|---|---|
| Explicit resource-rule instances (the four IAM patterns have no signature and are left out here) | 22,213 |
| Distinct (rule, configuration) pairs | 13,944 (63%) |
| Instances in a configuration that appears in 5 or more repositories | 4,901 (22%) |
| Instances in a configuration that appears in 10 or more repositories | 3,281 (15%) |
| Repositories with an explicit setting, all vs. excluding configurations in 10 or more repositories | 11,886 vs. 10,501 |
| Same, missing encryption only | 265 vs. 265 |

"Configuration" is a hash of the resource type and every attribute value (`Resource.signature`), so two
identical small blocks written independently also collide; the figures overstate copying. The largest
identical configuration in the per-rule table appears in 176 repositories (old TLS on a CloudFront
distribution; about 174 of them carry `aws/aws_reverse_proxy/cloudfront.tf` from the
`futurice/terraform-examples` sample collection, which is not on the exclusion list because nothing in its
name or description says tutorial).

## 4. Limits

- **Detections, not validated smells.** Precision was measured on a sample of six repositories per rule (282 of 283 right;
  per-rule intervals are wide, `docs/ORACLE.md`), by one rater. Before the
  exclusion I read 30 flagged resources in their source (8 chosen by hand, 22 at random with a fixed
  seed). For the 25 whose relevant lines were in view the finding matched the rule's definition, and several
  were demonstration code; the other 5 excerpts stopped before the attribute. That is a check for gross
  errors, not a precision estimate.
- **Defaults are not counted.** The explicit-only figures are a lower bound on insecure configuration,
  and some rules (logging, naming) can count almost nothing by construction. The `absent` rules assume the
  AWS, Azure and Google provider defaults named in the rule notes; a setting made by a module in another
  directory, an account-level control or `terraform.tfvars` is invisible.
- **Syntactic.** Values behind variables are `dynamic` and not judged: 8.2% of rule applications after the
  exclusion, median 8.9% per rule (rules with at least 300 resources), up to 49% for Route53 records.
  `count = 0`, `for_each` and conditional resources are counted as resources.
- **The exclusion is an approximation.** It rests on repository names, descriptions, topics and copied
  findings, so tutorial or vulnerable repositories with neutral names stay in, and example collections stay
  in (`docs/EXCLUDED_REPOS.md`, section 5).
- **AWS-heavy.** 51.7% of resource blocks are AWS. Rules for other clouds (OCI, IBM, Kubernetes
  provider) are absent, so a repository on those providers reads as clean.
- **Unequal coverage of GLITCH's catalogue**: 54 resource types of its 112, replication not at all, IAM
  only as the four patterns above.
- **Density is not comparable.** There is no sensible per-KLOC figure for "an encryption attribute is
  missing"; the rates above are per resource of the type. A repository-level share is comparable in kind
  only.
- **Clustering.** Rates are over resources, and repositories with hundreds of resources (and copies of
  them) dominate. Intervals are not computed for the counts; the labelled sample uses one flagged
  instance per sampled repository for that reason.

## 5. What to do with it

1. **Labelling is done** (`docs/ORACLE.md`, "Results"): one rater judged 283 items, 48 rules, six repositories per rule
   (all of them for the three rules with five or fewer). 47 rules were right in every sampled repository and
   `iam.admin_policy_arn` in 5 of 6, so no rule has to leave the headline on this evidence; six repositories cannot
   separate a good rule from a very good one.
2. **Candidate core set** (clear rationale, explicit form, enough volume, low design-intent noise):
   `enc_rest.db_instance`, `enc_rest.ebs_volume`, `transit.tls_version`, `transit.lb_listener_http`,
   `access.s3_acl`, `access.db_public`, `integrity.ecr_mutable`, `auth.azure_vm_password`,
   `iam.admin_policy_arn`, `iam.principal_wildcard`, `keys.kms_rotation`,
   `logging.cloudtrail_validation`. Hold `dns.route53_ip` back as low-confidence. Confirm or change the
   set after the labels are in.
3. **Deduplicate before comparing repositories.** Decide whether to drop or down-weight repeated
   configurations (the `SIG` column) in RQ1 and RQ3 as well.
4. **Open choices for you:** whether example collections such as `futurice/terraform-examples` count as
   tutorials; whether the seven absent-only rules should be reported at all, in a
   separate "defaults" table.

## Reproducing

```
python3 -I scripts/detect_resource_smells.py --out smellsList/full_tfspecific --workers 2   # ~47 min
python3 -I scripts/exclude_repos.py                                                          # repoList/excluded_repos.csv
python3 -I scripts/tfspecific_tables.py --exclude repoList/excluded_repos.csv > docs/tfspecific_tables.md
python3 -I scripts/make_oracle.py --paths tfPaths/pilot.txt --root . --exclude repoList/excluded_repos.csv --out-dir oracle   # ~1 min, both parts (`docs/ORACLE.md`)
```

The CSVs (`<out>.repo_rules.csv` 13 MB, `<out>.instances.csv` 37 MB, `<out>.inventory.csv`) are ignored by
git like the other full-run outputs. `<out>.summary.json` has the per-rule totals with three example
resources per status. Two runs of the same code give identical rows (checked: the second run matches the
first outside the rules that were changed between them).
