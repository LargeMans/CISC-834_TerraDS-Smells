# CISC-834_TerraDS-Smells

Security-smell detection for Terraform, replicating *Security Smells in Ansible and
Chef Scripts* (Rahman et al.) on the TerraDS dataset (CISC-834).

**Status:** parser layer only (step 2 of the plan). The rules, inventory and
aggregation stages come next.

## Layout

```
terrasmells/hclparse.py   HCL file -> flat Attribute / Block / Comment records
tests/test_hclparse.py    27 tests
requirements.txt          pinned dependencies
```

## Setup

```
pip install -r requirements.txt
python -m pytest
```

## Usage

```python
from terrasmells import parse_file

parsed = parse_file("main.tf")
if not parsed.ok:
    print(parsed.failure_class, parsed.error)       # syntax / skipped / io / internal

for attr in parsed.attributes:
    value = attr.value                              # Scalar, or None for lists/objects
    print(attr.line, attr.path, attr.block_path, value and (value.kind, value.dynamic, value.text))
```

`Scalar.dynamic` is the Terraform equivalent of the Ansible detector's `'{{' not in value`
test: it is True for references (`var.x`), function calls, other expressions, and
strings containing `${...}`.

## What changed relative to the Ansible detector (SLIC-Ansible)

| Ansible detector | Here |
|---|---|
| YAML tree of key / value / children / parent | Flat attribute records with `block_path`, `path`, `line` and a sibling-grouping `block_id` |
| `'{{' not in value` | `Scalar.dynamic`, covering references, functions, templates |
| Bare `except` silently turns parse failures into comment-only rows | Failures recorded in `ParsedFile.ok`, `error` and `failure_class` |
| Comments = lines starting with `#` | Scanner for `#`, `//`, `/* */` that skips strings, interpolations and heredocs; works on files that fail to parse |
| Density denominator: non-blank lines | Both `raw_lines` and `nonblank_lines` kept; choose deliberately |

## Known limitations

- python-hcl2 rejects a multi-line `${...}` inside a quoted string. It was the only one
  of 24 common constructs tested that failed. Such files are recorded as `syntax` failures.
- String escape sequences are not decoded; `Scalar.text` is the raw source text.
- Throughput was about 9,000 lines/s in a sandbox test; measure on a pilot sample of TerraDS.
