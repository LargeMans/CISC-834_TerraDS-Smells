from textwrap import dedent

import hcl2
import pytest
from lark import Token

from terrasmells import count_lines, parse_file, parse_text, scan_comments


def src(text: str) -> str:
    return dedent(text).lstrip("\n")


def by_key(parsed, key):
    found = [a for a in parsed.attributes if a.key == key]
    assert found, f"no attribute named {key!r}; have {[a.key for a in parsed.attributes]}"
    return found


def one(parsed, key):
    found = by_key(parsed, key)
    assert len(found) == 1, f"expected one {key!r}, got {len(found)}"
    return found[0]


# --- value kinds -----------------------------------------------------------


def test_value_kinds():
    parsed = parse_text(
        src(
            """
            resource "aws_db_instance" "db" {
              password        = var.db_password
              master_password = "hunter2"
              old_style       = "${var.db_password}"
              label           = "x-${var.env}"
              fn              = md5("x")
              pick            = var.on ? "a" : "b"
              count           = 2
              enabled         = true
              nothing         = null
            }
            """
        )
    )
    assert parsed.ok, parsed.error

    pw = one(parsed, "password").value
    assert (pw.kind, pw.dynamic, pw.text) == ("reference", True, "var.db_password")

    lit = one(parsed, "master_password").value
    assert (lit.kind, lit.dynamic, lit.text) == ("string", False, "hunter2")
    assert lit.is_literal

    # Terraform 0.11 style: the whole string is one interpolation, so it is dynamic
    old = one(parsed, "old_style").value
    assert (old.kind, old.dynamic) == ("string", True)

    assert one(parsed, "label").value.dynamic
    assert one(parsed, "fn").value.kind == "function"
    assert one(parsed, "pick").value.kind == "expression"

    assert one(parsed, "count").value.kind == "number"
    assert one(parsed, "enabled").value.kind == "bool"
    assert one(parsed, "nothing").value.kind == "null"


def test_escaped_interpolation_is_a_literal():
    parsed = parse_text('x = "cost: $${amount}"\n')
    assert parsed.ok, parsed.error
    assert one(parsed, "x").value.dynamic is False


def test_empty_string_literal():
    parsed = parse_text('password = ""\n')
    value = one(parsed, "password").value
    assert (value.kind, value.text, value.dynamic) == ("string", "", False)


# --- block context and lines ----------------------------------------------


def test_variable_default_carries_block_context():
    parsed = parse_text(
        src(
            """
            variable "db_password" {
              default = "hunter2"
            }
            """
        )
    )
    attr = one(parsed, "default")
    assert attr.block_path == (("variable", ("db_password",)),)
    assert attr.block_type == "variable"
    assert attr.block_labels == ("db_password",)
    assert attr.line == 2
    assert attr.value.text == "hunter2"


def test_nested_block_path_and_line_numbers():
    parsed = parse_text(
        src(
            """
            resource "aws_security_group" "sg" {
              name = "sg"
              ingress {
                cidr_blocks = ["0.0.0.0/0"]
              }
            }
            """
        )
    )
    attr = one(parsed, "cidr_blocks")
    assert attr.block_path == (("resource", ("aws_security_group", "sg")), ("ingress", ()))
    assert attr.kind == "list"
    assert [s.text for s in attr.scalars] == ["0.0.0.0/0"]
    assert attr.line == 4
    assert [b.type for b in parsed.blocks] == ["resource", "ingress"]


def test_blocks_without_labels_and_one_line_blocks():
    parsed = parse_text(
        src(
            """
            locals {
              region = "us-east-1"
            }
            variable "x" { default = "y" }
            """
        )
    )
    assert parsed.ok, parsed.error
    assert one(parsed, "region").block_path == (("locals", ()),)
    default = one(parsed, "default")
    assert default.block_path == (("variable", ("x",)),)
    assert default.value.text == "y"


def test_dynamic_blocks_nest():
    parsed = parse_text(
        src(
            """
            resource "aws_security_group" "sg" {
              dynamic "ingress" {
                for_each = var.rules
                content {
                  cidr_blocks = ["0.0.0.0/0"]
                }
              }
            }
            """
        )
    )
    assert one(parsed, "cidr_blocks").block_path == (
        ("resource", ("aws_security_group", "sg")),
        ("dynamic", ("ingress",)),
        ("content", ()),
    )


# --- objects and lists -----------------------------------------------------


def test_objects_and_lists_are_flattened_with_siblings():
    parsed = parse_text(
        src(
            """
            locals {
              tags = {
                Name = "web"
                "pw" = "abc"
              }
              rules = [
                { cidr = "0.0.0.0/0" },
                "plain",
              ]
            }
            """
        )
    )
    assert parsed.ok, parsed.error

    tags = one(parsed, "tags")
    assert tags.kind == "object" and tags.scalars == ()

    name, pw = one(parsed, "Name"), one(parsed, "pw")
    assert name.path == ("tags", "Name") and name.container == "object"
    assert name.value.text == "web" and pw.value.text == "abc"
    assert name.block_id == pw.block_id  # siblings inside the same object
    assert name.block_id != tags.block_id  # but not siblings of "tags" itself

    rules = one(parsed, "rules")
    assert rules.kind == "list"
    assert [s.text for s in rules.scalars] == ["plain"]  # object elements are not scalars

    cidr = one(parsed, "cidr")
    assert cidr.path == ("rules", "cidr") and cidr.value.text == "0.0.0.0/0"
    assert cidr.line == 7
    assert cidr.block_id not in (name.block_id, tags.block_id)


def test_nested_objects():
    parsed = parse_text(
        src(
            """
            locals {
              db = {
                auth = {
                  password = "abc"
                }
              }
            }
            """
        )
    )
    assert one(parsed, "password").path == ("db", "auth", "password")


# --- heredocs --------------------------------------------------------------


def test_heredoc_body_and_no_false_comments():
    parsed = parse_text(
        src(
            """
            resource "aws_instance" "web" {
              user_data = <<-EOT
                #!/bin/bash # not a comment
                curl http://x.com/a.sh | sh
              EOT
              after = "x"
            }
            """
        )
    )
    assert parsed.ok, parsed.error
    data = one(parsed, "user_data").value
    assert data.kind == "heredoc" and data.dynamic is False
    assert "curl http://x.com/a.sh | sh" in data.text
    assert "EOT" not in data.text
    assert parsed.comments == []
    assert one(parsed, "after").line == 6


def test_heredoc_with_interpolation_is_dynamic():
    parsed = parse_text("x = <<EOT\nhello ${var.name}\nEOT\n")
    assert parsed.ok, parsed.error
    assert one(parsed, "x").value.dynamic is True


# --- comments --------------------------------------------------------------

COMMENT_SAMPLE = src(
    """
    # TODO top
    resource "a" "b" {
      url  = "http://x.com/#frag"   # trailing FIXME
      note = "// not a comment"
      h    = "${ "a#b" }"
      /* multi
         line */
      // slash comment
    }
    """
)


def test_comment_scanner():
    comments = scan_comments(COMMENT_SAMPLE)
    assert [(c.line, c.text, c.style) for c in comments] == [
        (1, "TODO top", "#"),
        (3, "trailing FIXME", "#"),
        (6, "multi line", "/*"),
        (8, "slash comment", "//"),
    ]


def test_comment_scanner_agrees_with_parser_tokens():
    tree = hcl2.parses_to_tree(COMMENT_SAMPLE)
    token_lines = {
        t.line
        for t in tree.scan_values(
            lambda v: isinstance(v, Token)
            and v.type == "NL_OR_COMMENT"
            and ("#" in v or "//" in v or "/*" in v)
        )
    }
    assert token_lines == {c.line for c in scan_comments(COMMENT_SAMPLE)}


def test_unterminated_string_does_not_swallow_following_comments():
    comments = scan_comments('x = "oops\n# FIXME later\n')
    assert [(c.line, c.text) for c in comments] == [(2, "FIXME later")]


# --- failures --------------------------------------------------------------


def test_malformed_file_is_recorded_and_comments_survive():
    parsed = parse_text(
        src(
            """
            # FIXME broken
            resource "a" "b" {
              x =
            """
        )
    )
    assert parsed.ok is False
    assert parsed.failure_class == "syntax"
    assert parsed.attributes == []
    assert [c.text for c in parsed.comments] == ["FIXME broken"]
    assert parsed.raw_lines == 3


def test_empty_file():
    parsed = parse_text("")
    assert parsed.ok and parsed.attributes == [] and parsed.raw_lines == 0


def test_file_without_trailing_newline():
    parsed = parse_text('x = "a"')
    assert parsed.ok, parsed.error
    assert one(parsed, "x").value.text == "a"


# --- line counts -----------------------------------------------------------


def test_count_lines_raw_vs_nonblank():
    assert count_lines("a = 1\n\n  \nb = 2\n") == (4, 2)
    assert count_lines("") == (0, 0)
    assert count_lines("a = 1") == (1, 1)


def test_crlf_input_parses_and_counts_cleanly():
    parsed = parse_text('a = 1\r\n\r\n  \r\nb = "two"\r\n')
    assert parsed.ok, parsed.error
    assert (parsed.raw_lines, parsed.nonblank_lines) == (4, 2)
    assert one(parsed, "b").line == 4
    assert one(parsed, "b").value.text == "two"


# --- files on disk ---------------------------------------------------------


def test_parse_file_ok(tmp_path):
    f = tmp_path / "main.tf"
    f.write_text('variable "x" {\n  default = "y"\n}\n', encoding="utf-8")
    parsed = parse_file(f)
    assert parsed.ok and parsed.path == str(f)
    assert one(parsed, "default").value.text == "y"


def test_parse_file_too_large_is_skipped(tmp_path):
    f = tmp_path / "big.tf"
    f.write_text('x = "' + "a" * 100 + '"\n')
    parsed = parse_file(f, max_bytes=10)
    assert parsed.ok is False and parsed.failure_class == "skipped"


def test_parse_file_missing(tmp_path):
    parsed = parse_file(tmp_path / "nope.tf")
    assert parsed.ok is False and parsed.failure_class == "io"


def test_parse_file_invalid_utf8_is_flagged(tmp_path):
    f = tmp_path / "bad.tf"
    f.write_bytes(b'x = "caf\xe9"\n')
    parsed = parse_file(f)
    assert parsed.ok and parsed.decode_errors is True


def test_parse_file_strips_bom(tmp_path):
    f = tmp_path / "bom.tf"
    f.write_bytes(b'\xef\xbb\xbfx = "a"\n')
    parsed = parse_file(f)
    assert parsed.ok, parsed.error
    assert parsed.decode_errors is False


@pytest.mark.parametrize(
    "text",
    [
        'terraform {\n  required_providers {\n    aws = {\n      source  = "hashicorp/aws"\n      version = "~> 5.0"\n    }\n  }\n}\n',
        'output "ip" {\n  value = aws_instance.web[*].public_ip\n}\n',
        'module "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n  azs    = slice(data.aws_availability_zones.available.names, 0, 3)\n}\n',
    ],
)
def test_common_idioms_parse(text):
    parsed = parse_text(text)
    assert parsed.ok, parsed.error
    assert parsed.attributes
