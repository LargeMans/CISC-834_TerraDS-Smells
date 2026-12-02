# Smell rules (scope: smells shared by Ansible and Chef)

Status: **implemented** in `terrasmells/detector.py`, run with `scripts/detect_smells.py`. Written
2026-11-18 from the paper's catalogue and from running the original SLIC-Ansible detector
(`src/AnsibleSmellDetector.py`, Aug 2019 HEAD). Rules are unvalidated until the hand-labelled
sample has been scored.

## Scope

The paper reports six Ansible smells and eight Chef smells. Five are in both, and those are the
only ones implemented for now:

| # | Smell | CWE | SLIC-Ansible column |
|---|---|---|---|
| 1 | Hard-coded secret (sub-labels: user name, password, private key) | 798, 259 | `HARD_CODE_SECR` (`HARD_CODE_UNAME`, `HARD_CODE_PASS`) |
| 2 | Use of HTTP without SSL/TLS | 319 | `HTTP_USAG` |
| 3 | Unrestricted IP address (`0.0.0.0`) | 284 | `BIND_USAG` |
| 4 | Suspicious comment | 546 | `SUSP_COMM` |
| 5 | No integrity check | 353 | `INTE_CHCK` |

**Deferred (not dropped):** empty password (Ansible only), admin by default, missing default in
case statement and weak cryptography (Chef only; the case-statement smell has no HCL equivalent). Evaluation of the three Chef-only smells: `docs/CHEF_SMELLS.md`.
Terraform-specific smells, the "present in Terraform but not in Ansible/Chef" half of RQ2, are
surveyed and measured in `docs/TERRAFORM_SMELLS.md` (detections only, not yet validated; explicit settings, tutorial and vulnerable repositories excluded). Shared-smell scope answers RQ1 and the "smells in both" half of RQ2.

## Two profiles, run side by side

- **`paper`**: the published definitions (keywords and patterns from the paper) applied to Terraform.
- **`adapted`**: the SLIC-Ansible code's lists as the base, with its defects removed and Terraform
  semantics (references are not literals). **This is the primary result** (decided 2026-11-19).

Running both on the same files shows how much the definitions matter, so `paper` is reported next to
`adapted` as a sensitivity check. Both are implemented; choose with `--profile`.

## Shared conventions

- Built on `terrasmells.hclparse`: attributes (`key`, `path`, `block_path`, `line`, `Scalar`),
  comments from `scan_comments`, line counts.
- A value is a **literal** when `Scalar.dynamic` is False. `var.x`, function calls and `${...}`
  templates are never literals. This replaces the Ansible `'{{' not in value` test.
- For a `variable "x" { default = ... }` block the name that is judged is the label `x`, not `default`.
- Every instance is recorded (repo id, file, line, rule, profile, sub-label, `block_path`, matched
  text cut to 80 characters). Counts are derived from instances.
- `TOTAL` = sum of the five categories. Sub-labels are **not** extra smells and are excluded from
  `TOTAL`, as in the Ansible aggregate tables.
- Density = occurrences / (lines / 1000), reported with both `raw_lines` and `nonblank_lines`
  (the paper says total lines; the SLIC-Ansible code divides by non-blank lines).
- Proportion = share of files with at least one instance of the smell.
- Primary analysis uses files that parse. Failed files are listed with their failure class; the
  comment rule still works on them (the scanner does not need a parse).

## Rule 1: Hard-coded secret

- **Paper:** a key with a non-empty value where the key is a user, password or private key. User:
  `user`. Password: `pwd`, `pass`, `password`. Private key: a `priv`/`pvt` prefix with one of
  `cert`, `key`, `rsa`, `secret`, `ssl`.
- **SLIC-Ansible:** 46 keywords matched at the end of the key (`[_A-Za-z0-9-]*<kw>\b`); value
  non-empty and without `{{`. 7 password words give the password label, 13 user words give the
  username label. Also: `/id_rsa` inside the value of keys containing `source`, `destination`,
  `path`, `directory`, `src`, `dest` or `file`; keys ending in `key`, `id` or `cert`; and a nested
  mapping under a keyword key makes its `name` child count.
- **`paper` profile:** the paper's keyword set, matched as key tokens, literal non-empty strings only.
- **`adapted` profile:** the code's 46 keywords **without** the bare `key`/`id`/`cert` suffix rule.
  The name must *end* with the keyword (`db_password` yes, `password_length` and `password_file`
  no). Names are normalized first (`dbPassword`, `db-password` -> `db_password`). Keywords of five
  characters or fewer must start at a token boundary (`db_pass` yes, `bypass` no); longer ones may
  be glued to a prefix (`adminpassword` yes). Terraform names the original list lacks (`access_key`,
  `secret_key`, `api_key`, `private_key`) are off by default; `--terraform-keywords` turns them on
  until they have been checked on the oracle sample.
- **Not ported:** the original's `checkSubTree` rule (a nested `name` under a `user:` key), which
  exists for YAML nesting.
- **Value:** literal string or heredoc, non-empty. Empty strings are not counted here (empty
  password is out of scope). Numbers and booleans are not counted.
- **Decided (2026-12-02):** placeholders such as `changeme` are counted, as the original does; the value class is
  recorded so analysis can split them out.
- **Data limit:** the dataset dropped `.tfvars`, so secrets kept there cannot be seen.

## Rule 2: Use of HTTP without TLS

- **Paper:** value contains `http:`.
- **SLIC-Ansible:** URL-like value containing `http` or `www` but no `https` anywhere in it, or
  `urlparse` scheme `http`.
- **Terraform, both profiles:** a literal part of a string containing `http://` after a
  non-alphanumeric boundary (`(?i)(?<![a-z0-9])http://`), so `git::http://...` counts and
  `xhttp://` does not. The scheme is static even in `"http://${var.host}/x"`, so templated
  strings count. `paper` uses the plain substring `http:`; `adapted` uses the boundary regex.
- **Not copied:** `https` elsewhere in the value hiding an `http://` URL; bare `www.example.com`
  counting as HTTP.
- **Scripts:** heredoc bodies are scanned line by line and every matching line is one instance, so
  a long script can contribute several. Values of `inline`, `command`, `user_data` and similar
  keys are tagged `where=script` too. `--exclude-script` drops them from the counts.
- **Open:** whether script text should count at all; both views can be produced from one run. Loopback URLs count (the paper's own example is
  `http://127.0.0.1:5000/v3`); the host class is recorded for later splitting.

## Rule 3: Unrestricted IP address

- **Paper:** value contains `0.0.0.0`.
- **SLIC-Ansible:** `re.match(r'^0.0.0.0', value)`: start of value, unescaped dots.
- **Terraform, both profiles:** any literal scalar, including list elements, matching
  `(?<![\d.])0\.0\.0\.0(?!\d)`. A plain substring test would flag `10.0.0.0/16`, a normal VPC
  CIDR, which contains `0.0.0.0`.
- **Not copied:** `0x0y0z0` matching.
- **Direction:** every occurrence counts (decided 2026-12-02), because the rule has no notion of direction. The
  enclosing block (`ingress`, `egress`, other) is recorded so results can be split later.
- **Open:** IPv6 `::/0` is not in the original and is not counted.

## Rule 4: Suspicious comment

- **Paper:** keywords `bug`, `hack`, `fixme`, `later`, `later2`, `todo`; bug-tracker patterns
  `bug[#\t]*[0-9]+` and `show_bug\.cgi?id=[0-9]+`.
- **SLIC-Ansible:** 14 words (`bug`, `debug`, `todo`, `to-do`, `to_do`, `fix`, `issue`, `problem`,
  `solve`, `hack`, `ticket`, `later`, `incorrect`, `fixme`) as substrings of a whole-line `#`
  comment; at most one instance per line.
- **Terraform:** comments from `scan_comments` (`#`, `//`, `/* */`, trailing comments, files that do
  not parse). One instance per comment.
- **`paper` profile:** the paper's keywords and patterns, case-insensitive substring.
- **`adapted` profile:** the code's 14 words matched as whole words with common endings (`fixed`,
  `bugs`, `debugging`, `incorrectly`), so `prefix`, `issuer_uri` and `todoapp` do not match.
- **Note:** commented-out code such as `# password = "x"` is a comment, not a smell under this rule.

## Rule 5: No integrity check

- **Paper:** a download URL with extension `.tar`, `.tgz`, `.tar.gz`, `.dmg`, `.rpm` or `.zip` and no
  integrity keyword (`gpgcheck`, `check_sha`, `checksum`, `checksha`); also `gpgcheck` set to no/false.
- **SLIC-Ansible:** (a) key contains `gpgcheck` or `get_checksum` with value no/false; (b) a URL
  ending in one of 13 extensions (written without a dot) with no sibling key containing
  `checksum` or `gpg`.
- **Terraform, both profiles:** (a) an attribute named like `gpgcheck` set to a false value;
  (b) a string value that is an `http(s)` URL ending in a download extension, with no other
  attribute in the same block or object whose key contains `checksum`, `check_sha` or `gpg`.
  A `checksum=` query parameter in a go-getter module source counts as an integrity check.
- **Extensions:** `paper` uses the paper's six. `adapted` uses the union of the paper's and the
  code's lists, **with the dot required**, to be reviewed. Not copied: the extension test with
  no dot, which matches `https://example.com/publish` because it ends in "sh".
- **`adapted` only, to be validated first:** inside heredocs and inline command lists
  (`user_data`, `remote-exec`), a download command for a listed extension with no
  `sha256sum`, `sha1sum`, `md5sum`, `gpg` or `checksum` in the same string. Tagged `where=script`.

## Implementation notes

- One instance per attribute for rule 1; one per matching value (or matching heredoc line) for rules
  2, 3 and 5; one per comment for rule 4.
- List elements share the line of the attribute they are in, because the parser does not record a
  line per element.
- `where` is `attr`, `script` or `comment`; `context` is the enclosing block (`ingress`, `egress`,
  `resource:<type>`, `variable`, ...), so results can be split afterwards without re-running.
- Secret instances carry `value_class` (`literal` or `placeholder`).

```
python scripts/detect_smells.py --paths paths.txt --root . --profile adapted --out smellsList/run_adapted.csv
python scripts/smell_statistics.py smellsList/run_adapted.csv
```

`detect_smells.py` (a list of `.tf` files on disk; `detect_archive.py` does the same straight from the archive) writes `<out>.csv` (one row per file, columns as in the original `smellsList`,
minus `EMPT_PASS`) and `<out>.instances.csv` (one row per instance, for hand-checking).
`smell_statistics.py` prints occurrences, density per 1,000 lines (non-blank and all lines) and the
share of files with at least one instance, leaving out files that failed to parse.

## Defects in the Ansible code that these rules avoid

Each was reproduced by running the original detector.

- `valid: yes`, `id: 5` and `key: terraform.tfstate` were reported as hard-coded secrets.
- A `password:` key holding a nested mapping was reported as an empty password.
- `0x0y0z0` matched the unescaped `^0.0.0.0`.
- `https://example.com/publish` was reported as a download without an integrity check.
- `http://example.com/https-info` was not reported because `https` appeared in the path.
- `fix` matched `prefix` in comments.
- Parse failures were swallowed by a bare `except`, leaving comment-only rows. Under current PyYAML
  (6.0.3) every file fails this way, because `yaml.load` is called without a `Loader`, so the
  unmodified code reports only suspicious comments. Our probes used `yaml.safe_load` instead.

## Sources and caveats

- Paper details come from a summarizing tool's reading of arXiv 1907.07159 (about the first 92% of
  the page, which contains the whole catalogue). Regexes may be garbled; verify them against the
  PDF before citing.
- SLIC-Ansible behaviour was observed by executing the code on small inputs, not only by reading it.
- Both profiles need validating on a hand-labelled sample (precision per rule per profile) before
  results are reported.
