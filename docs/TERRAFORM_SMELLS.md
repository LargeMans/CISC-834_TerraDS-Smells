# Security smells that exist only in Terraform

Question: which security smells does TerraDS contain that Ansible and Chef have no counterpart for,
and how common are they?

Status: **measured with 54 resource-level rules and 4 IAM patterns. No rule has been checked against
hand labels yet** (`docs/ORACLE.md` covers only the five shared smells). Counts are detections.

## Answer in brief

- **Resource-level smells (the unique ones and the Terraform forms together) are common in TerraDS.**
  22,476 of the 82,649 repositories with parsed files (27.2%) contain at least one explicit insecure
  setting under these rules, and 41,202
  (49.9%) contain an explicit setting or an insecure provider default. For comparison, 58.9% of
  repositories contain one of the five shared smells (`docs/FULL_RUN.md`). The unit differs (a resource
  property, not a literal), so the two are not densities of the same thing.
- **Ten of GLITCH's 19 Terraform smells have no Ansible or Chef counterpart** (missing encryption, key
  management, logging, threat detection, authentication, DNSSEC, attached resource, versioning,
  replication, naming). The other nine are Terraform forms of Rahman smells. Nine of the ten were
  measured; all nine occur.
- **Explicit insecure settings are the clearest signal.** They are common in access and transport
  settings (HTTP listener without redirect on 44% of listeners, old TLS on 28% of resources that set a
  TLS version, ECR mutable tags 45%, Linux VM password login 45%, public database 19%) and rare for
  encryption at rest (1,167 explicit `encrypted = false` against 11,769 resources that leave it unset).
- **Insecure defaults dominate the totals** (230,369 against 69,457), mostly logging, IMDSv1, key
  management and missing S3 settings. They are close to universal, so they separate repositories
  poorly and depend on provider versions. Report them in a separate column from explicit settings.
- **Copied code inflates everything.** 52% of resource-rule instances are distinct (rule,
  configuration) pairs; 30% belong to configurations that appear in 10 or more repositories, for
  example the HashiCorp "hashicat" tutorial file in 834 repositories. The same check on the five
  shared smells gives 62% distinct and 29% in groups of five or more. Neither result is deduplicated.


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

A smell instance is `insecure` or `absent`. **Report them apart.** `insecure` is an explicit decision in
the code. `absent` depends on the provider default at the time, an account-level setting or a module
outside the repository, so it is an upper bound and moves with provider versions.

**Rules.** 54 resource rules in 15 families, written for this project from the kind of property each
GLITCH smell names, not copied from its tables. They name 54 resource types, of which 45 also appear in
GLITCH's Terraform configuration (112 types); one rule reads any resource that sets a TLS-version key
and one reads `azurerm_` resources. This is a sample of what a full checker covers, not the whole
catalogue; the 19 GLITCH smells are covered unevenly (replication not at all). Four IAM patterns are
counted on policy statements and text: AWS `AdministratorAccess` attached, a statement allowing
`Action *` on `Resource *` (`aws_iam_policy_document`, `Deny` excluded), a wildcard principal in a
policy document with no `condition`, and a wildcard principal in JSON policy text with no `Condition`
within 10 lines.

**Scope.** All 1,502,551 parsed `.tf` files in 82,749 repositories (`docs/FULL_RUN.md`); the 10,822
files that failed to parse are out. Reproduce with `scripts/detect_resource_smells.py`; tables with
`scripts/tfspecific_tables.py`.

## 3. Results

Counts are over 1,502,551 parsed files; 2,081,976 resource blocks of 15,983 types were seen (AWS 51.7%,
Azure 14.8%, Google 9.5%). The 54 rules name types covering 20.8% of all resource blocks. Full per-rule
table, with distinct configurations and the largest identical group: `docs/tfspecific_tables.md`.

### By family

"Resources judged" is the number of resources of the types a family's rules apply to. "Explicit" counts
`insecure`; "default" counts `absent`. The last two columns count repositories.

| Family | Against Rahman set | Resources | Explicit | Default | Repos, explicit | Repos, explicit or default |
|---|---|---:|---:|---:|---:|---:|
| Logging | unique | 64,739 | 60 | 57,906 | 34 | 23,259 |
| Outdated feature | (Verdet) | 54,554 | 427 | 44,663 | 276 | 18,184 |
| Public IP | form of unrestricted IP | 110,256 | 32,092 | 0 | 13,765 | 13,765 |
| Public access | form of unrestricted IP | 89,342 | 6,778 | 21,269 | 3,590 | 11,776 |
| Naming | unique | 107,262 | 0 | 47,754 | 0 | 11,000 |
| Versioning | unique | 26,542 | 247 | 16,202 | 180 | 8,245 |
| Key management | unique | 21,365 | 101 | 15,026 | 76 | 7,110 |
| Encryption in transit | form of HTTP without TLS | 43,240 | 10,728 | 2,211 | 5,527 | 6,395 |
| Missing encryption | unique | 64,643 | 1,167 | 11,769 | 652 | 4,457 |
| Weak password policy | form of empty password | 11,876 | 1,341 | 8,363 | 1,109 | 2,606 |
| Integrity | form of no integrity check | 12,176 | 2,178 | 1,811 | 1,399 | 2,376 |
| Authentication | unique | 13,359 | 5,079 | 0 | 2,240 | 2,240 |
| Threat detection | unique | 7,352 | 1,035 | 2,205 | 215 | 1,605 |
| Firewall and network | form of unrestricted IP | 45,055 | 2,749 | 853 | 1,227 | 1,760 |
| DNS (DNSSEC, attached resource) | unique | 13,878 | 263 | 337 | 131 | 379 |
| IAM statements | form of admin by default | n/a | 5,212 | n/a | 3,099 | 3,099 |

### Highest explicit shares

Share = explicit instances / resources of that type (rules with at least 300 resources).

| Rule | Explicit | Of resources | Share | Repos with it / repos with the type |
|---|---:|---:|---:|---:|
| GCE instance with an external IP (`access_config`) | 4,908 | 7,389 | 66.4% | 2,763 / 3,620 |
| `azurerm_virtual_machine` password login | 2,000 | 3,545 | 56.4% | 675 / 1,328 |
| Azure Linux VM password login | 3,008 | 6,629 | 45.4% | 1,560 / 3,623 |
| ECR repository, mutable tags (explicit) | 2,160 | 4,787 | 45.1% | 2,365 / 2,964 |
| Load balancer listener on HTTP, no redirect | 5,169 | 11,646 | 44.4% | 3,433 / 5,813 |
| Azure resource, public network access on | 1,442 | 4,362 | 33.1% | 899 / 1,982 |
| `aws_subnet` mapping public IPs | 18,219 | 55,381 | 32.9% | 7,923 / 14,634 |
| Key Vault, purge protection off (explicit) | 1,271 | 4,016 | 31.6% | 1,993 / 2,689 |
| Old TLS/SSL version or policy | 2,925 | 10,382 | 28.2% | 1,778 / 5,614 |
| Database server not enforcing SSL | 1,180 | 4,216 | 28.0% | 454 / 1,612 |

The public-IP rows measure intent more than error: a public subnet or an instance that must be reachable
is configured this way on purpose. Treat `publicip.*` as the lowest-confidence family.

### Missing encryption and the insecure defaults

| Resource | Resources | `encrypted = false` | Not set (default unencrypted) | Dynamic | Set securely |
|---|---:|---:|---:|---:|---:|
| `aws_db_instance` | 6,352 | 638 (10.0%) | 4,402 (69.3%) | 421 | 891 |
| `aws_rds_cluster` | 5,140 | 34 (0.7%) | 4,646 (90.4%) | 176 | 284 |
| `aws_ebs_volume` | 2,602 | 81 (3.1%) | 1,692 (65.0%) | 258 | 571 |
| `aws_efs_file_system` | 1,564 | 47 (3.0%) | 674 (43.1%) | 176 | 667 |

Most unencrypted storage is storage that never mentions encryption, which is why the explicit and
default columns must stay apart. Account-level defaults (EBS encryption by default) would make part of the
"not set" column secure, and cannot be seen in the repository.

### IAM statement patterns

| Pattern | Instances | Repositories |
|---|---:|---:|
| AWS-managed `AdministratorAccess` attached | 1,267 | 920 |
| Statement `Action *` on `Resource *`, not `Deny` | 263 | 166 |
| Wildcard principal, policy document, no `condition` | 1,917 | 1,136 |
| Wildcard principal, JSON/HCL text, no `Condition` within 10 lines (heuristic) | 1,765 | 1,094 |

The first version of the wildcard-principal rule counted conditioned statements too and gave 8,788
instances; ignoring statements with a condition leaves 3,682 (the two rows above), 58% fewer. These lines cover only parsed
files. The raw-text counts in `docs/CHEF_SMELLS.md` include the 10,822 unparsed files and are higher.

### Copies

| Check | Result |
|---|---|
| Resource-rule instances, distinct (rule, configuration) pairs | 153,663 of 294,614 (52%) |
| Instances in a configuration that appears in 5 or more repositories | 108,597 (37%) |
| Instances in a configuration that appears in 10 or more repositories | 89,539 (30%) |
| Repositories with an explicit setting, all vs. excluding configurations in 10 or more repositories | 21,305 vs. 17,124 |
| Same repositories for Missing encryption only | 652 vs. 307 |
| Shared five smells, distinct (path, line, key, text) | 253,341 of 408,501 (62%); 29% in groups of 5 or more |

"Configuration" is a hash of the resource type and every attribute value (`Resource.signature`), so two
identical small blocks written independently also collide; the figures overstate copying. A path-level
check is stronger: the same file `exercises/13-main.tf` with the same findings on the same lines occurs
in 834 repositories. The largest identical configurations appear in 913, 842 and 725 repositories (a
security group, and the hashicat instance and VPC). TerraDS also contains deliberately vulnerable demo
projects (TerraGoat and TerraFail names appear in resources), whose findings are intended.

## 4. Limits

- **Detections, not validated smells.** Precision is unknown. I read 30 flagged resources in their
  source (8 chosen by hand, 22 at random with a fixed seed). For the 25 whose relevant lines were in view
  the finding matched the rule's definition, and several were demonstration code; the other 5 excerpts
  stopped before the attribute. That is a check for gross errors, not a precision estimate.
- **Defaults are provider facts that change.** `absent` rules assume the AWS, Azure and Google provider
  defaults named in the rule notes. Provider v4 and v5 moved S3 settings into separate resources, which
  is why the same-directory `covered` status exists; a setting made by a module in another directory,
  an account-level control or `terraform.tfvars` is invisible.
- **Syntactic.** Values behind variables are `dynamic` and not judged: 6.4% of all rule applications,
  median 6.3% per rule, up to 52% for Route53 records and 43% for the IAM password policy. `count = 0`, `for_each` and conditional resources are counted as resources.
- **AWS-heavy.** 51.7% of resource blocks are AWS. Rules for other clouds (OCI, IBM, Kubernetes
  provider) are absent, so a repository on those providers reads as clean.
- **Unequal coverage of GLITCH's catalogue**: 54 resource types of its 112, replication not at all, IAM
  only as the four patterns above.
- **Density is not comparable.** There is no sensible per-KLOC figure for "an encryption attribute is
  missing"; the rates above are per resource of the type. A repository-level share is comparable in kind
  only.
- **Clustering.** Rates are over resources, and repositories with hundreds of resources (and copies of
  them) dominate. Intervals are not computed.

## 5. What to do with it

1. **Use explicit settings as the headline for RQ2's "unique" half**, reporting insecure defaults in a
   separate column. The explicit set is where a rule can be audited against a single line.
2. **Candidate core set** (clear rationale, explicit form, enough volume, low design-intent noise):
   `enc_rest.db_instance` and `enc_rest.ebs_volume` (explicit and default), `transit.tls_version`,
   `transit.lb_listener_http`, `access.s3_acl`, `access.db_public`, `integrity.ecr_mutable`,
   `auth.azure_vm_password`, `iam.admin_policy_arn`, `iam.principal_wildcard`, `keys.kms_rotation`,
   `logging.cloudtrail_validation`. Hold `publicip.*`, `naming.*` and `dns.route53_ip` back as
   low-confidence.
3. **Label before reporting.** Add strata for the core set to the oracle sample (`docs/ORACLE.md`), eight
   to fourteen sites per rule, using the instance file (`<out>.instances.csv`, with the file, line and
   resource) and the same blinded page. About 12 rules is roughly 150 more items.
4. **Deduplicate before comparing repositories.** Decide whether to drop or down-weight repeated
   configurations (the `SIG` column) in RQ1 and RQ3 as well; the five-smell results have the same issue.
5. **Open choices for you**: whether `absent` counts toward the headline at all; whether public-IP rules
   are in or out; how to treat deliberately vulnerable and tutorial repositories.

## Reproducing

```
python3 -I scripts/detect_resource_smells.py --out smellsList/full_tfspecific --workers 2   # ~47 min
python3 -I scripts/tfspecific_tables.py --out smellsList/full_tfspecific > docs/tfspecific_tables.md
```

The CSVs (`<out>.repo_rules.csv` 13 MB, `<out>.instances.csv` 37 MB, `<out>.inventory.csv`) are ignored by
git like the other full-run outputs. `<out>.summary.json` has the per-rule totals with three example
resources per status. Two runs of the same code give identical rows (checked: the second run matches the
first outside the rules that were changed between them).
