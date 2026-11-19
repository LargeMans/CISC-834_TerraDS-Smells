"""Security-smell detection for Terraform (TerraDS) -- replication of the Ansible/Chef smell study."""

from .hclparse import (
    Attribute,
    Block,
    Comment,
    ParsedFile,
    Scalar,
    count_lines,
    parse_bytes,
    parse_file,
    parse_text,
    scan_comments,
)

__all__ = [
    "Attribute",
    "Block",
    "Comment",
    "ParsedFile",
    "Scalar",
    "count_lines",
    "parse_bytes",
    "parse_file",
    "parse_text",
    "scan_comments",
]
