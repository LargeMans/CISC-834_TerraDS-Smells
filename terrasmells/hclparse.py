"""Parser layer: turn one Terraform (.tf) file into flat, rule-friendly records.

This is the Terraform counterpart of the ``Node`` / ``traverse`` / ``parseYaml``
part of SLIC-Ansible's ``AnsibleSmellDetector.py``.  Where that code walked a
YAML tree of (key, value, children, parent) nodes, this module walks the HCL
parse tree and yields one ``Attribute`` per ``key = value`` it finds, together
with enough context for the smell rules to be written later:

* the value's *kind*: a plain literal, a reference (``var.x``), a template
  (``"a-${var.x}"``), a function call, ... -- the Terraform equivalent of the
  Ansible detector's ``'{{' not in value`` test is ``Scalar.dynamic``;
* the enclosing blocks, e.g. ``resource "aws_db_instance" "db"`` > ``ingress``;
* line numbers, so every finding can be audited;
* a ``block_id`` shared by sibling attributes, because some rules (such as the
  integrity check) look at siblings of an attribute.

Differences from the Ansible detector, on purpose:

* Parse failures are recorded (``ParsedFile.ok`` / ``error``) instead of being
  swallowed by a bare ``except``.
* Comments come from an independent scanner that understands ``#``, ``//``,
  ``/* */``, quoted strings, interpolations and heredocs, so a ``#`` inside a
  string or heredoc is not a comment and comments survive a failed parse.
* Both raw and non-blank line counts are kept, because the density
  denominator needs to be chosen deliberately.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from pathlib import Path

import hcl2
from lark import Tree
from lark.exceptions import LarkError

__all__ = [
    "Attribute",
    "Block",
    "Comment",
    "ParsedFile",
    "Scalar",
    "count_lines",
    "parse_file",
    "parse_text",
    "scan_comments",
]


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Scalar:
    """One scalar value as written in the source.

    ``kind`` is one of: ``string``, ``heredoc``, ``number``, ``bool``,
    ``null``, ``reference``, ``function``, ``expression``.

    ``text`` is the raw source text: for ``string`` the characters between the
    quotes (escape sequences are *not* decoded), for ``heredoc`` the body
    without the opening and closing marker lines, otherwise the expression
    text.

    ``dynamic`` is True when the value is computed rather than written out:
    references, function calls, other expressions, and strings or heredocs
    that contain ``${...}`` / ``%{...}``.  Note that Terraform 0.11 style
    ``"${var.x}"`` is a dynamic string.
    """

    kind: str
    text: str
    dynamic: bool

    @property
    def is_literal(self) -> bool:
        return not self.dynamic


@dataclass(frozen=True)
class Attribute:
    """A ``key = value`` pair, from a block body or from inside an object."""

    key: str
    path: tuple  # keys from the block body down to this attribute
    line: int
    end_line: int
    kind: str  # a Scalar kind, or "list" / "object"
    scalars: tuple  # one Scalar; one per non-object element for a list; () for an object
    block_id: int  # attributes sharing a block_id are siblings
    block_path: tuple  # ((block_type, (label, ...)), ...) outermost first
    container: str  # "block" (directly in a block body) or "object"

    @property
    def value(self) -> Scalar | None:
        """The single scalar of a non-list, non-object attribute, else None."""
        if self.kind in ("list", "object") or not self.scalars:
            return None
        return self.scalars[0]

    @property
    def block_type(self) -> str | None:
        return self.block_path[-1][0] if self.block_path else None

    @property
    def block_labels(self) -> tuple:
        return self.block_path[-1][1] if self.block_path else ()


@dataclass(frozen=True)
class Block:
    type: str
    labels: tuple
    line: int
    end_line: int
    path: tuple  # includes this block as its last element


@dataclass(frozen=True)
class Comment:
    line: int  # line where the comment starts
    text: str  # content without the comment markers, whitespace-collapsed for /* */
    style: str  # "#", "//" or "/*"


@dataclass
class ParsedFile:
    path: str
    ok: bool
    error: str | None
    raw_lines: int
    nonblank_lines: int
    attributes: list = field(default_factory=list)
    blocks: list = field(default_factory=list)
    comments: list = field(default_factory=list)
    decode_errors: bool = False

    @property
    def failure_class(self) -> str | None:
        """``syntax``, ``internal``, ``skipped`` or ``io``; None when parsing succeeded."""
        if self.error is None:
            return None
        return self.error.split(":", 1)[0]


# --------------------------------------------------------------------------- #
# Line counting
# --------------------------------------------------------------------------- #


def count_lines(text: str) -> tuple[int, int]:
    """Return (raw_lines, nonblank_lines) for ``text``."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return len(lines), sum(1 for line in lines if line.strip())


# --------------------------------------------------------------------------- #
# Comment scanner
# --------------------------------------------------------------------------- #

_HEREDOC_START = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\n")


def scan_comments(text: str) -> list:
    """Find every comment in ``text``.

    Works on raw text so it still works when the file fails to parse.  Skips
    over quoted strings (including nested ``${...}`` interpolations) and
    heredoc bodies, where ``#`` and ``//`` are ordinary characters.
    """
    n = len(text)
    newlines = [m.start() for m in re.finditer("\n", text)]
    comments: list = []

    def line_of(pos: int) -> int:
        return 1 + bisect.bisect_left(newlines, pos)

    def skip_interpolation(i: int) -> int:
        # ``i`` is just after "${" or "%{"; return the index after the matching "}".
        depth = 1
        while i < n:
            c = text[i]
            if c == '"':
                i = skip_string(i + 1)
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return i + 1
            i += 1
        return i

    def skip_string(i: int) -> int:
        # ``i`` is just after the opening quote; return the index after the closing one.
        # A raw newline ends the string: quoted HCL strings cannot span lines, and
        # stopping keeps one stray quote from swallowing the rest of a broken file.
        while i < n:
            c = text[i]
            if c == "\\":
                i += 2
                continue
            if c == '"':
                return i + 1
            if c == "\n":
                return i
            if c in "$%":
                if text.startswith(c + c + "{", i):  # escaped: $${ or %%{
                    i += 3
                    continue
                if text.startswith("{", i + 1):
                    i = skip_interpolation(i + 2)
                    continue
            i += 1
        return i

    def skip_heredoc(i: int, marker: str) -> int:
        # ``i`` is the start of the first body line; return the index after the closing line.
        while i < n:
            end = text.find("\n", i)
            line_end = n if end == -1 else end
            if text[i:line_end].strip() == marker:
                return line_end
            i = line_end + 1
        return n

    i = 0
    while i < n:
        c = text[i]
        if c == '"':
            i = skip_string(i + 1)
        elif c == "#" or text.startswith("//", i):
            marker_len = 1 if c == "#" else 2
            end = text.find("\n", i)
            end = n if end == -1 else end
            comments.append(
                Comment(line_of(i), text[i + marker_len : end].strip(), "#" if c == "#" else "//")
            )
            i = end
        elif text.startswith("/*", i):
            close = text.find("*/", i + 2)
            body_end = n if close == -1 else close
            comments.append(Comment(line_of(i), " ".join(text[i + 2 : body_end].split()), "/*"))
            i = n if close == -1 else close + 2
        elif text.startswith("<<", i):
            m = _HEREDOC_START.match(text, i)
            i = skip_heredoc(m.end(), m.group(2)) if m else i + 2
        else:
            i += 1
    return comments


# --------------------------------------------------------------------------- #
# Tree walking
# --------------------------------------------------------------------------- #

_BLOCK_NODES = {"block", "one_line_block"}
# "${" or "%{" that is not itself escaped as "$${" / "%%{"
_INTERPOLATION = re.compile(r"(?<![$%])[$%]\{")


def _trees(node):
    for child in node.children:
        if isinstance(child, Tree):
            yield child


def _head(node):
    """Strip ``expr_term`` wrappers (including parentheses) down to the real expression node."""
    while isinstance(node, Tree) and node.data == "expr_term":
        kids = list(_trees(node))
        if len(kids) != 1:
            break
        node = kids[0]
    return node


def _ident(node) -> str:
    return "".join(str(c) for c in node.children)


def _has_interpolation(s: str) -> bool:
    return _INTERPOLATION.search(s) is not None


def _heredoc_body(text: str) -> str:
    lines = text.split("\n")
    if lines and lines[-1].strip() == "":
        lines.pop()
    return "\n".join(lines[1:-1])


class _Walker:
    def __init__(self, src: str):
        self.src = src
        self.attributes: list = []
        self.blocks: list = []
        self._ids = 0

    def _new_id(self) -> int:
        self._ids += 1
        return self._ids

    def _slice(self, node) -> str:
        meta = node.meta
        if getattr(meta, "empty", True):
            return ""
        return self.src[meta.start_pos : meta.end_pos]

    def run(self, tree) -> None:
        top = tree if tree.data == "body" else None
        if top is not None:
            self._body(top, (), self._new_id())
            return
        for body in _trees(tree):
            if body.data == "body":
                self._body(body, (), self._new_id())

    def _body(self, body, block_path, block_id) -> None:
        for child in _trees(body):
            if child.data == "attribute":
                self._attribute(child, block_path, block_id)
            elif child.data in _BLOCK_NODES:
                self._block(child, block_path)

    def _block(self, node, parent_path) -> None:
        btype = None
        labels: list = []
        body = None
        direct: list = []  # attributes written directly inside a one-line block
        for child in _trees(node):
            d = child.data
            if d == "identifier" and btype is None:
                btype = _ident(child)
            elif d in ("string", "identifier") and btype is not None and body is None:
                labels.append(self._label(child))
            elif d == "body":
                body = child
            elif d == "attribute":
                direct.append(child)
        if btype is None:
            return
        path = parent_path + ((btype, tuple(labels)),)
        self.blocks.append(Block(btype, tuple(labels), node.meta.line, node.meta.end_line, path))
        block_id = self._new_id()
        if body is not None:
            self._body(body, path, block_id)
        for attr in direct:
            self._attribute(attr, path, block_id)

    def _label(self, node) -> str:
        text = self._slice(node).strip()
        if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
            return text[1:-1]
        return text

    def _attribute(self, node, block_path, block_id) -> None:
        kids = list(_trees(node))
        if len(kids) < 2 or kids[0].data != "identifier":
            return
        self._emit(_ident(kids[0]), node, kids[1], block_path, block_id, (), "block")

    def _emit(self, key, node, expr, block_path, block_id, prefix, container) -> None:
        head = _head(expr)
        path = prefix + (key,)
        line, end_line = node.meta.line, node.meta.end_line
        data = head.data if isinstance(head, Tree) else None
        if data == "object":
            self.attributes.append(
                Attribute(key, path, line, end_line, "object", (), block_id, block_path, container)
            )
            self._object(head, path, block_path)
        elif data == "tuple":
            scalars, objects = self._collect(head)
            self.attributes.append(
                Attribute(key, path, line, end_line, "list", tuple(scalars), block_id, block_path, container)
            )
            for obj in objects:
                self._object(obj, path, block_path)
        else:
            scalar = self._scalar(head)
            self.attributes.append(
                Attribute(key, path, line, end_line, scalar.kind, (scalar,), block_id, block_path, container)
            )

    def _object(self, obj, path, block_path) -> None:
        object_id = self._new_id()
        for elem in _trees(obj):
            if elem.data != "object_elem":
                continue
            parts = list(_trees(elem))
            if len(parts) < 2:
                continue
            self._emit(self._elem_key(parts[0]), elem, parts[-1], block_path, object_id, path, "object")

    def _elem_key(self, node) -> str:
        text = self._slice(node).strip()
        if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
            return text[1:-1]
        return text

    def _collect(self, tuple_node):
        scalars: list = []
        objects: list = []
        for child in _trees(tuple_node):
            if child.data == "new_line_or_comment":
                continue
            head = _head(child)
            if isinstance(head, Tree) and head.data == "object":
                objects.append(head)
            elif isinstance(head, Tree) and head.data == "tuple":
                inner_scalars, inner_objects = self._collect(head)
                scalars.extend(inner_scalars)
                objects.extend(inner_objects)
            else:
                scalars.append(self._scalar(head))
        return scalars, objects

    def _scalar(self, head) -> Scalar:
        if not isinstance(head, Tree):
            return Scalar("expression", str(head), True)
        text = self._slice(head)
        data = head.data
        if data == "string":
            inner = text[1:-1] if len(text) >= 2 and text[0] == '"' and text[-1] == '"' else text
            return Scalar("string", inner, _has_interpolation(inner))
        if data in ("heredoc_template", "heredoc_template_trim"):
            body = _heredoc_body(text)
            return Scalar("heredoc", body, _has_interpolation(body))
        if data in ("int_lit", "float_lit"):
            return Scalar("number", text, False)
        if data == "literal_value":
            word = text.strip()
            if word in ("true", "false"):
                return Scalar("bool", word, False)
            if word == "null":
                return Scalar("null", word, False)
            return Scalar("expression", text, True)
        if data == "function_call":
            return Scalar("function", text, True)
        if data == "identifier" or data.endswith("_expr_term"):
            return Scalar("reference", text, True)
        return Scalar("expression", text, True)


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #


def _describe(exc: Exception) -> str:
    first_line = (str(exc).splitlines() or [""])[0][:200]
    if isinstance(exc, LarkError):
        return f"syntax: {first_line}"
    return f"internal: {type(exc).__name__}: {first_line[:150]}"


def parse_text(text: str, path: str = "<string>") -> ParsedFile:
    """Parse Terraform source text.  Never raises on bad input; check ``ParsedFile.ok``."""
    text = text.replace("\r\n", "\n")  # keeps parser offsets and our line counts consistent
    raw_lines, nonblank_lines = count_lines(text)
    parsed = ParsedFile(
        path=path,
        ok=True,
        error=None,
        raw_lines=raw_lines,
        nonblank_lines=nonblank_lines,
        comments=scan_comments(text),
    )
    try:
        tree = hcl2.parses_to_tree(text)
        walker = _Walker(text)
        walker.run(tree)
        parsed.attributes = walker.attributes
        parsed.blocks = walker.blocks
    except Exception as exc:  # noqa: BLE001 - any parser failure is data, not a crash
        parsed.ok = False
        parsed.error = _describe(exc)
    return parsed


def parse_bytes(data: bytes, name: str, *, max_bytes: int = 2_000_000) -> ParsedFile:
    """Parse the raw bytes of a ``.tf`` file (for example one read from an archive).

    Same rules as :func:`parse_file`: more than ``max_bytes`` is not parsed
    (``failure_class == "skipped"``) and invalid UTF-8 is decoded with replacement characters.
    """
    if len(data) > max_bytes:
        return ParsedFile(name, False, f"skipped: too_large ({len(data)} bytes)", 0, 0)
    decode_errors = False
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("utf-8-sig", errors="replace")
        decode_errors = True
    parsed = parse_text(text, name)
    parsed.decode_errors = decode_errors
    return parsed


def parse_file(path, *, max_bytes: int = 2_000_000) -> ParsedFile:
    """Parse a ``.tf`` file from disk.

    Files larger than ``max_bytes`` are not parsed (``failure_class == "skipped"``);
    invalid UTF-8 is decoded with replacement characters and flagged via
    ``decode_errors``.
    """
    p = Path(path)
    try:
        size = p.stat().st_size
        if size > max_bytes:
            return ParsedFile(str(p), False, f"skipped: too_large ({size} bytes)", 0, 0)
        data = p.read_bytes()
    except OSError as exc:
        return ParsedFile(str(p), False, f"io: {type(exc).__name__}: {exc}", 0, 0)
    return parse_bytes(data, str(p), max_bytes=max_bytes)
