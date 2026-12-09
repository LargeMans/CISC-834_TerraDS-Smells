# The eight Chef smells and Terraform

Question: which of the smells SLAC reports for Chef can be asked of Terraform, and which should we
implement next? Five of the eight are the smells Ansible and Chef share, and they are already
implemented (`docs/RULES.md`). This note covers the other three, which exist only for Chef in the
original study, and says what a Terraform version would be, how often its signal occurs in TerraDS,
and what it would cost.

Status: **evaluation only, and parked. Nothing here is implemented in the detector**, and the study now
covers the five shared smells and the Terraform-only smells. Counts are text searches over every `.tf`
file in the archive, not parser output and not hand-judged (see Limits), and they were made before the
repository exclusion list (`docs/EXCLUDED_REPOS.md`), so they include the deliberately vulnerable and
tutorial repositories and are not comparable with the figures of `docs/RQ1.md`. The scan scripts and
their JSON output were removed from the tree; they are in commit `01b9e6e` (`scripts/chef_scans/`,
`docs/chef_scans/`).

## Verdicts

| Chef smell | CWE | In the paper (Chef, GitHub) | Terraform | Verdict |
|---|---|---|---|---|
| Hard-coded secret | 798, 259 | 14,160 occ. | implemented | shared, done |
| Use of HTTP without TLS | 319 | 4,898 occ. | implemented | shared, done |
| Unrestricted IP address | 284 | 591 occ. | implemented | shared, done |
| Suspicious comment | 546 | 3,029 occ. | implemented | shared, done |
| No integrity check | 353 | 2,249 occ. | implemented | shared, done |
| **Admin by default** | 250 | 301 occ.; 0.1 per KLOC; 0.3% of scripts | applies, two readings | **adapt** (reading A almost free) |
| **Use of weak cryptography algorithm** | 327, 326 | 94 occ.; 0.05 per KLOC; 0.2% of scripts | applies, but the naive port is mostly noise | **adapt, narrowly** |
| **Missing default in case statement** | 478 | 953 occ.; 0.5 per KLOC; 2.5% of scripts | no such construct in HCL | **not applicable** |

CWE numbers are the ones the paper gives (`docs/RULES.md` lists them for the shared five). The Chef figures come from the draft of the paper kept in the SLIC-Ansible
repository (Tables 11-13), read through a text extraction. Check them against the published TOSEM
version before citing.

## Admin by default

**Chef.** "Specifying default users as administrative users", violating least privilege. Rule:
`isPropertyOfDefaultAttribute(x) ∧ isAdmin(x.name) ∧ isUser(x.name)`, where `isAdmin` looks for
`admin` and `isUser` for `user`. The example is `default['compass']['hc'] = {'user' => 'admin', ...}`.
As printed, the rule tests the attribute *name* for both words while the example has the user key
holding the value `admin`; without the SLIC-Chef source (not reachable) the exact test is not known.
The paper labels that example both "hard-coded (user name)" and "admin by default": the two smells are
allowed to overlap.

**Terraform has two defensible readings.**

*A. A default account that is literally an administrator.* This is the closest translation of the
Chef rule. Chef's "default attribute" has a direct analogue in a `variable` block's `default`, and in
any argument that names the account (`administrator_login`, `master_username`, `admin_username`).
It needs no new parsing: the secret rule already records every hard-coded user name with its key and
value.

| Measure (adapted run) | Count |
|---|---:|
| User-name detections whose value is `admin`, `administrator`, `root`, `sysadmin`, `adminuser`, `superuser`, `sa` or `adminN` | 12,740 (0.18 per KLOC), 9,993 files, 4,883 repos |
| of which exactly `admin` | 5,027 (0.07 per KLOC), 4,632 files, 2,383 repos |
| of which inside a `variable` block | 3,263 |
| Most common values | `admin` 5,027; `root` 4,872; `adminuser` 2,391; `administrator` 262 |

Read against Chef's 0.1 per KLOC, the same order of magnitude. Caveats: `root` and `adminuser` are
the Azure/VM default login names rather than "admin" in the paper's sense, and the `owner` key shows up
(672) because the secret rule's `owner` keyword is still unvalidated. Report the exactly-`admin` figure
and the wider one separately.

*B. Over-granted privilege* (CWE-250 and the least-privilege rationale, but not the paper's rule).
Terraform's defining feature is granting permissions, so this is where the idea has most security
content. It is a Terraform extension, not a replication of the Chef smell, and belongs to the
"unique to Terraform" half of RQ2.

| Candidate pattern | Lines / spans | Files | Repos |
|---|---:|---:|---:|
| AWS managed policy `...:policy/AdministratorAccess` attached | 1,478 | n/a | n/a |
| `Action = "*"` together with `Resource = "*"` in one statement | 1,346 | 1,087 | 767 |
| `Action = "*"` (any resource) | 1,954 | 1,537 | 990 |
| GCP `roles/owner` or `roles/editor` | 2,566 | 1,962 | 863 |
| Azure `role_definition_name = "Owner"` | 274 | 227 | 157 |
| `cluster-admin` (Kubernetes) | 1,104 | 787 | 574 |
| `admin_enabled`/`is_admin`-style flag set to `true` | 908 | 890 | 659 |
| cloud-init `NOPASSWD:ALL` | 582 | 443 | 318 |

These are upper bounds. The `AdministratorAccess` search matches 3,121 lines; 1,478 are real policy
ARNs and 1,474 are names or other mentions (a role called `CustomAdministratorAccessPolicy`, say), and
the `Action = "*"` search does not check for `effect = "Deny"`. `cluster-admin` also matches resource
names. Some `NOPASSWD:ALL` lines are in `user_data`, which the existing script-text option already
treats as script.

## Use of weak cryptography algorithm

**Chef.** MD5 and SHA-1 used "for encryption purposes". Rule: `isAttribute(x) ∧ usesWeakAlgo(x.value)`.
The paper itself says hashing with these may not lead to a breach, and that it matters when they set up
passwords.

**Terraform.** Every part of the paper's rule has a Terraform form, but a literal port flags the wrong
things. Terraform's hash functions are mostly used for change detection and S3 etags, which the S3 API
requires to be MD5.

| `md5()`/`filemd5()` and `sha1()`/`filesha1()` matches, by what is on the line | Count | Share |
|---|---:|---:|
| `etag`, `source_hash`, checksum-like key | 4,910 | 35.1% |
| name, id, tag or interpolation | 5,137 | 36.7% |
| trigger, version, annotation, `*hash*` key | 1,074 | 7.7% |
| anything else | 2,749 | 19.6% |
| a password, secret, token, credential or salt on the same line | 120 | 0.9% |
| **all** | **13,990** | |

The context classes are assigned by regular expression on the line and were not checked by hand. They
are enough to show that a literal port gives about 14,000 hits of which perhaps one in a hundred is in
the situation the paper cares about. If the rule is limited to the paper's own caveat (a weak hash
applied to something that looks like a password or secret) it finds about 120, 0.002 per KLOC, against
Chef's 0.05. That 120 is also an upper bound: of the ten example lines kept in
`docs/chef_scans/context.json` (commit `01b9e6e`), some are the real thing (`admin_password = sha1(each.key)`,
`user_password_hash = SHA1('${var.rackadmin_password}')`) and some only contain the word
(`filemd5(".../onepassword-vault-read.sh")`).

Other forms of the same smell that are cheap and precise:

| Pattern | Lines | Files | Repos |
|---|---:|---:|---:|
| attribute naming an algorithm: `hash_function = "MD5"`, `authentication_algorithm = "md5"` | 39 | 24 | 15 |
| RSA/DH key size 512, 768 or 1024 (`rsa_bits`, `key_length`) | 12 | 11 | 10 |

**Deprecated TLS and SSL versions.** Terraform's own weak-cryptography signal is configuration:
`min_tls_version = "1.0"`, `ssl_policy = "ELBSecurityPolicy-2016-08"`, CloudFront
`origin_ssl_protocols = ["TLSv1", ...]`. It is not in the paper's definition, which names algorithms,
so it should be a separate Terraform smell, not folded into this one.

| Pattern | Lines | Files | Repos |
|---|---:|---:|---:|
| old TLS/SSL token or old ELB policy name on a TLS-ish key | 2,789 | 2,166 | 1,459 |
| Azure-style `min_tls_version`/`minimum_tls_version = "1.0"` or `"1.1"` | 574 | 559 | 329 |

The first row's biggest keys are `ssl_policy` (1,132), `origin_ssl_protocols` (813) and
`minimum_protocol_version` (648). In a second pass over lines that set a quoted TLS version, 786 of
1,570 lines that name an old version also name TLS 1.2 or later (typically a CloudFront list that
still allows the old versions); those need a decision on whether "allowed but not the only one"
counts.

## Missing default in case statement

**Chef.** A Ruby `case` without an `else` branch; an attacker can supply an unhandled value and
trigger an error that leaks information. Rule: `isCaseStmt(x) ∧ x.elseBranch == False`.

**Terraform: not applicable.** HCL has no `case` or `switch`. Its conditional is the ternary
`cond ? a : b`, which cannot be written without the else branch. The nearest "no default" form is the
two-argument `lookup(map, key)`, which fails at plan time if the key is missing:

| Candidate | Count |
|---|---:|
| `lookup(map, key)` with no default | 44,314 calls, 9,611 files, 4,074 repos |
| `lookup(map, key, default)` | 276,824 calls, 23,957 files, 7,432 repos |

That is not the same weakness. The Chef reasoning is that an input an attacker controls reaches the
`case` at run time. A Terraform `lookup` is evaluated by an operator's `plan`, fails closed, and does
not expose a stack trace to a remote party. Counting the 44,314 as a smell would measure "idiomatic
strict lookup", not CWE-478. The only place a real `case` appears is shell text embedded in a
heredoc or `user_data`:

| Shell `case ... esac` in `.tf` text | Count |
|---|---:|
| blocks | 118 (75 files, 38 repos) |
| blocks with no `*)` arm | 46 (27 files, 9 repos) |

27 files out of 1.5 million is too few to estimate a rate, and the text is shell, not Terraform. The
recommendation is to report this smell as not applicable to HCL, with this paragraph as the reason.

## What to implement

1. **Admin by default, reading A.** Nearly free: a tag on existing user-name secret detections whose
   value is an administrator name, reported with its own count and kept out of the shared total (the
   paper double-counts it too, but a separate row is clearer). Decide whether `root` and `adminuser`
   count or only `admin`/`administrator`.
2. **Weak cryptography, narrow version.** Weak hash call applied to a password-like argument, plus
   algorithm-named attributes and weak key sizes. About 170 sites in the whole dataset, so expect a
   very low density. It is cheap, and it completes the Chef comparison, but it will not change the
   story.
3. **Do not implement** missing-default-in-case; report it as not applicable.
4. **Terraform-specific, for RQ2's "unique" half** (separate step, separate decision): over-granted
   privilege (reading B) and deprecated TLS versions are where the counts are, 1,000s of lines each,
   and where a validated rule would say something new about Terraform.

Rule choices to settle first, because they change the numbers:

- Does reading A count `root` / `adminuser`, or only `admin` / `administrator`?
- For weak hashes: password-like context only (precise, tiny) or every `md5()`/`sha1()` (huge,
  mostly benign)?
- For old TLS: does a list that still allows TLS 1.0 next to 1.2 count?

## Limits

- **Text searches, not the parser.** The scans look at raw lines in every `.tf` file (comment lines are
  skipped for line patterns; the `Action`/`Resource` search spans lines and does not skip comments).
  Counts are upper bounds on sites. A hit inside a heredoc or string is counted as it would be by a
  reader.
- **No hand-judged precision.** The labelled sample (`docs/ORACLE.md`) covers the five shared smells
  only. Before any rule from this note enters the headline numbers it needs its own strata in the
  sample.
- **Context classes for hashes and TLS are regex guesses**, as noted above.
- **Chef reference figures** are from the paper draft (see top), and the Chef rule tests are described
  from the paper because the SLIC-Chef source could not be reached.
- Archive coverage is the same as `docs/FULL_RUN.md`: 1,513,373 files read in this pass (four over
  2 MB are skipped).

## Reproducing

The three scans (`scripts/chef_scans/scan_candidates.py`, `scan_context.py`, `scan_case.py`) and the JSON files they wrote
(`docs/chef_scans/`) are in commit `01b9e6e`: `git show 01b9e6e:scripts/chef_scans/scan_candidates.py`, or check the commit out. Each took
about 4-5 minutes with two workers and read the archive in a stream, as `scripts/detect_archive.py` does. The admin-user figures in
Reading A come from `smellsList/full_adapted.instances.csv` (the full-run output, not committed).
