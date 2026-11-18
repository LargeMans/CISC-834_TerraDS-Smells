"""Rule engine for the five smells shared by Ansible and Chef, applied to parsed Terraform files.

This is the Terraform counterpart of SLIC-Ansible's ``AnsibleSmellDetector.py``: it takes one
parsed file and returns the smell instances found in it. See docs/RULES.md for the rules and
for what differs from the Ansible code and from the paper.

    from terrasmells import parse_file
    from terrasmells.detector import detect, count, get_profile

    instances = detect(parse_file("main.tf"), get_profile("adapted"))
    print(count(instances))

Two profiles are provided: ``paper`` (the published definitions) and ``adapted`` (the SLIC-Ansible
lists with their defects removed and Terraform semantics applied).
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass

from .hclparse import Attribute, ParsedFile, Scalar

SECRET, HTTP, IP, COMMENT, INTEGRITY = "secret", "http", "ip", "comment", "integrity"
SMELLS = (SECRET, HTTP, IP, COMMENT, INTEGRITY)
SUB_USERNAME, SUB_PASSWORD = "username", "password"

MAX_TEXT = 80
SHORT_KEYWORD = 5  # keywords this short must sit on a name-token boundary (so "bypass" != "pass")
SCAN_KINDS = frozenset({"string", "heredoc", "function", "expression"})
# attribute names whose values are command text, so download rules look inside them
SCRIPT_KEYS = frozenset(
    {"inline", "command", "commands", "user_data", "custom_data", "startup_script", "script", "scripts"}
)

# --------------------------------------------------------------------------- name matching

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def normalize_name(name: str) -> str:
    """``dbPassword`` / ``db-password`` / ``DB.Password`` -> ``db_password``."""
    spaced = _CAMEL.sub("_", name).lower()
    return re.sub(r"[^a-z0-9]+", "_", spaced).strip("_")


def keyword_match(norm: str, keyword: str) -> bool:
    """True when the normalized name ends with the keyword.

    Keywords of SHORT_KEYWORD characters or fewer must start at a token boundary, so ``db_pass``
    matches ``pass`` but ``bypass`` does not. Longer keywords may be glued to a prefix
    (``adminpassword`` matches ``password``).
    """
    if len(keyword) <= SHORT_KEYWORD:
        return norm == keyword or norm.endswith("_" + keyword)
    return norm.endswith(keyword)


# --------------------------------------------------------------------------- profiles

# SLIC-Ansible's list (46 keywords), kept verbatim including its typo 'authetication_token'.
_CODE_KEYWORDS = (
    "root", "passno", "pass-no", "pass_no", "auth_token", "authetication_token", "auth-token",
    "authentication-token", "user", "uname", "username", "user-name", "user_name", "owner-name",
    "owner_name", "owner", "admin", "login", "pass", "pwd", "password", "passwd", "secret", "uuid",
    "crypt", "certificate", "userid", "loginid", "token", "ssh_key", "md5", "rsa", "ssl_content",
    "ca_content", "ssl-content", "ca-content", "ssh_key_content", "ssh-key-content", "ssh_key_public",
    "ssh-key-public", "ssh_key_private", "ssh-key-private", "ssh_key_public_content",
    "ssh_key_private_content", "ssh-key-public-content", "ssh-key-private-content",
)
_CODE_PASSWORD_WORDS = ("pass", "pwd", "password", "passwd", "passno", "pass-no", "pass_no")
_CODE_USER_WORDS = (
    "root", "user", "uname", "username", "user-name", "user_name", "owner-name", "owner_name",
    "owner", "admin", "login", "userid", "loginid",
)
_CODE_PATH_WORDS = ("source", "destination", "path", "directory", "src", "dest", "file")
# Terraform credential names the original list lacks; off unless asked for (see docs/RULES.md)
TERRAFORM_EXTRA_KEYWORDS = ("access_key", "secret_key", "api_key", "private_key")

_PAPER_PRIVATE_KEY = re.compile(r"(?:priv|pvt)[a-z0-9_]*(?:cert|key|rsa|secret|ssl)")

_PAPER_EXTS = ("tar", "tgz", "tar.gz", "dmg", "rpm", "zip")
_ADAPTED_EXTS = _PAPER_EXTS + (
    "iso", "rar", "gz", "gzip", "bz2", "tar.bz2", "tar.bzip2", "deb", "sh", "run", "bin",
)

_PAPER_COMMENT = re.compile(r"bug|hack|fixme|later2?|todo|show_bug\.cgi\?id=\d+", re.I)
# whole words with common endings: "fixed", "bugs", "debugging" count; "prefix", "issuer", "todoapp" do not
_ADAPTED_COMMENT = re.compile(
    r"\b(?:bug|debug|todo|to-do|to_do|fix|issue|problem|solve|hack|ticket|later|incorrect|fixme)"
    r"(?:e?s|e?d|ing|ging|ly)?\b",
    re.I,
)


@dataclass(frozen=True)
class Profile:
    name: str
    secret_keywords: tuple  # normalized
    password_words: frozenset  # normalized
    user_words: frozenset  # normalized
    private_key_pattern: object  # compiled regex or None
    path_words: tuple  # keys whose literal value containing /id_rsa is a secret; () = rule off
    http_regex: object
    comment_regex: object
    download_exts: tuple
    integrity_key_words: tuple  # lower-case words that, in a sibling key, count as an integrity check
    scan_scripts: bool


def get_profile(name: str, terraform_keywords: bool = False) -> Profile:
    """Return the ``paper`` or ``adapted`` profile.

    ``terraform_keywords`` appends TERRAFORM_EXTRA_KEYWORDS to the adapted keyword list.
    """
    if name == "paper":
        keywords = ("user", "pwd", "pass", "password")
        return Profile(
            name="paper",
            secret_keywords=tuple(normalize_name(k) for k in keywords),
            password_words=frozenset(normalize_name(k) for k in ("pwd", "pass", "password")),
            user_words=frozenset({"user"}),
            private_key_pattern=_PAPER_PRIVATE_KEY,
            path_words=(),
            http_regex=re.compile(r"http:", re.I),
            comment_regex=_PAPER_COMMENT,
            download_exts=_PAPER_EXTS,
            integrity_key_words=("gpgcheck", "check_sha", "checksum", "checksha"),
            scan_scripts=False,
        )
    if name == "adapted":
        keywords = _CODE_KEYWORDS + (TERRAFORM_EXTRA_KEYWORDS if terraform_keywords else ())
        return Profile(
            name="adapted",
            secret_keywords=tuple(normalize_name(k) for k in keywords),
            password_words=frozenset(normalize_name(k) for k in _CODE_PASSWORD_WORDS),
            user_words=frozenset(normalize_name(k) for k in _CODE_USER_WORDS),
            private_key_pattern=None,
            path_words=_CODE_PATH_WORDS,
            http_regex=re.compile(r"(?<![a-z0-9])http://", re.I),
            comment_regex=_ADAPTED_COMMENT,
            download_exts=_ADAPTED_EXTS,
            integrity_key_words=("checksum", "check_sha", "checksha", "gpg"),
            scan_scripts=True,
        )
    raise ValueError(f"unknown profile {name!r}; use 'paper' or 'adapted'")


# --------------------------------------------------------------------------- results


@dataclass(frozen=True)
class Instance:
    smell: str  # one of SMELLS
    line: int
    key: str
    text: str  # matched text, cut to MAX_TEXT characters
    sub: str = ""  # "username" / "password" for secrets, else ""
    where: str = "attr"  # "attr", "script" (heredoc / command text) or "comment"
    context: str = ""  # enclosing block, e.g. "ingress" or "resource:aws_security_group_rule"
    value_class: str = ""  # secrets only: "literal" or "placeholder"


def count(instances) -> dict:
    """Counts per smell plus the two secret sub-labels and ``total``.

    ``total`` is the sum of the five smells; ``username`` and ``password`` are sub-labels of
    ``secret`` and are not added to it again.
    """
    result = {s: 0 for s in SMELLS}
    result[SUB_USERNAME] = result[SUB_PASSWORD] = 0
    for inst in instances:
        result[inst.smell] += 1
        if inst.smell == SECRET and inst.sub:
            result[inst.sub] += 1
    result["total"] = sum(result[s] for s in SMELLS)
    return result


# --------------------------------------------------------------------------- helpers

_PLACEHOLDER = re.compile(
    r"^(?:change[-_ ]?me|replace[-_ ]?me|x{3,}|\*+|<[^>]*>|todo|tbd|none|example|dummy|test|"
    r"password|secret|pass|your[-_ ].*)$",
    re.I,
)
_URL_WHOLE = re.compile(r"^(?:[A-Za-z0-9+.-]+::)?https?://\S+$", re.I)
_URL_IN_TEXT = re.compile(r"https?://[^\s\"'`;|)<>\\]+", re.I)
_INTEGRITY_IN_SCRIPT = re.compile(
    r"sha(?:1|224|256|384|512)sum|shasum|md5sum|\bgpg\b|gpgv|checksum|--verify|openssl\s+dgst", re.I
)
_GPG_OFF_IN_SCRIPT = re.compile(r"gpgcheck\s*[=:]\s*(?:0|no|false)\b|--nogpgcheck", re.I)
_FALSE_WORDS = {"no", "false", "0"}
# a standalone 0.0.0.0, not the tail of 10.0.0.0/16 (a plain substring test would flag that)
_IP_REGEX = re.compile(r"(?<![\d.])0\.0\.0\.0(?!\d)")


def _cut(text: str) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= MAX_TEXT else flat[: MAX_TEXT - 3] + "..."


def _context(attr: Attribute) -> str:
    """Innermost meaningful block: ``dynamic "ingress"`` -> ingress; a resource -> resource:<type>."""
    for block_type, labels in reversed(attr.block_path):
        if block_type == "content":
            continue
        if block_type == "dynamic" and labels:
            return labels[0]
        if block_type == "resource" and labels:
            return f"resource:{labels[0]}"
        return block_type
    return ""


def _where(attr: Attribute, scalar: Scalar) -> str:
    return "script" if scalar.kind == "heredoc" or attr.key.lower() in SCRIPT_KEYS else "attr"


def _text_lines(attr: Attribute, scalar: Scalar):
    """Yield (line_number, text) units: one per heredoc line, otherwise the whole value."""
    if scalar.kind == "heredoc":
        for offset, line in enumerate(scalar.text.split("\n")):
            yield attr.line + 1 + offset, line
    else:
        yield attr.line, scalar.text


def _ext_matches(url: str, exts) -> bool:
    path = re.split(r"[?#]", url, maxsplit=1)[0].lower()
    return any(path.endswith("." + e) for e in exts)


# --------------------------------------------------------------------------- rule 1: secrets


def _secret_name(attr: Attribute) -> str:
    """A ``variable`` block's default is judged by the variable's label, not by 'default'."""
    if attr.container == "block" and attr.block_type == "variable" and attr.key == "default" and attr.block_labels:
        return attr.block_labels[0]
    return attr.key


def _rule_secret(attr: Attribute, profile: Profile):
    value = attr.value
    if value is None or value.kind not in ("string", "heredoc") or value.dynamic or not value.text.strip():
        return None  # references, templates, empty strings, numbers and booleans are not secrets
    name = _secret_name(attr)
    norm = normalize_name(name)

    sub = None
    matched = False
    for keyword in profile.secret_keywords:
        if keyword_match(norm, keyword):
            matched = True
            if keyword in profile.password_words:
                sub = SUB_PASSWORD
            elif keyword in profile.user_words:
                sub = SUB_USERNAME
            break
    if not matched and profile.private_key_pattern is not None and profile.private_key_pattern.search(norm):
        matched = True
    if not matched and profile.path_words and "/id_rsa" in value.text:
        lowered = attr.key.lower()
        matched = any(word in lowered for word in profile.path_words)
    if not matched:
        return None

    shown = _cut(value.text)
    return Instance(
        SECRET, attr.line, name, f"{name} = {shown}", sub or "", _where(attr, value), _context(attr),
        "placeholder" if _PLACEHOLDER.match(value.text.strip()) else "literal",
    )


# --------------------------------------------------------------------------- rules 2 and 3


def _rule_regex(attr: Attribute, regex, smell: str):
    for scalar in attr.scalars:
        if scalar.kind not in SCAN_KINDS:
            continue
        for line, text in _text_lines(attr, scalar):
            match = regex.search(text)
            if match:
                excerpt = text[match.start(): match.start() + MAX_TEXT]
                yield Instance(smell, line, attr.key, _cut(excerpt), "", _where(attr, scalar), _context(attr))


# --------------------------------------------------------------------------- rule 5: integrity


def _rule_integrity(attr: Attribute, profile: Profile, siblings):
    """``siblings`` is the [(attribute, lower-case key)] list of everything in the same block/object."""
    lowered = attr.key.lower()
    # (a) integrity checking switched off
    if "gpgcheck" in lowered or "get_checksum" in lowered:
        value = attr.value
        if value is not None and value.text.strip().strip("\"'").lower() in _FALSE_WORDS:
            yield Instance(INTEGRITY, attr.line, attr.key, f"{attr.key} = {_cut(value.text)}", "", "attr", _context(attr))

    # (b) a value that is itself a download URL, with no integrity attribute beside it
    for scalar in attr.scalars:
        if scalar.kind != "string":
            continue
        text = scalar.text.strip()
        if not _URL_WHOLE.match(text) or not _ext_matches(text, profile.download_exts):
            continue
        if "checksum=" in text.lower():
            continue
        others = [key for other, key in siblings if other is not attr]
        if any(w in key for key in others for w in profile.integrity_key_words):
            continue
        yield Instance(INTEGRITY, attr.line, attr.key, _cut(text), "", _where(attr, scalar), _context(attr))

    # (c) adapted profile only: download commands inside script text with no verification in it
    if not profile.scan_scripts:
        return
    scopes = []
    if attr.kind == "heredoc" and attr.value is not None:
        scopes.append((attr.value.text, attr.line + 1))
    elif lowered in SCRIPT_KEYS and attr.kind == "list":
        scopes.append(("\n".join(s.text for s in attr.scalars if s.kind in SCAN_KINDS), attr.line))
    elif lowered in SCRIPT_KEYS and attr.kind == "string" and attr.value is not None:
        if not _URL_WHOLE.match(attr.value.text.strip()):  # a bare URL was handled in (b)
            scopes.append((attr.value.text, attr.line))
    for text, base_line in scopes:
        for match in _GPG_OFF_IN_SCRIPT.finditer(text):
            line = base_line + text.count("\n", 0, match.start())
            yield Instance(INTEGRITY, line, attr.key, _cut(match.group(0)), "", "script", _context(attr))
        if _INTEGRITY_IN_SCRIPT.search(text):
            continue
        for match in _URL_IN_TEXT.finditer(text):
            if _ext_matches(match.group(0), profile.download_exts):
                line = base_line + text.count("\n", 0, match.start())
                yield Instance(INTEGRITY, line, attr.key, _cut(match.group(0)), "", "script", _context(attr))


# --------------------------------------------------------------------------- entry point


def detect(parsed: ParsedFile, profile: Profile) -> list:
    """Return every smell instance in one parsed file, ordered by line.

    A file that failed to parse has no attributes, so only the comment rule can fire on it.
    """
    out: list = []
    siblings = defaultdict(list)  # block_id -> [(attribute, lower-case key)]
    for attr in parsed.attributes:
        siblings[attr.block_id].append((attr, attr.key.lower()))

    for attr in parsed.attributes:
        found = _rule_secret(attr, profile)
        if found is not None:
            out.append(found)
        out.extend(_rule_regex(attr, profile.http_regex, HTTP))
        out.extend(_rule_regex(attr, _IP_REGEX, IP))
        out.extend(_rule_integrity(attr, profile, siblings[attr.block_id]))

    for comment in parsed.comments:
        if profile.comment_regex.search(comment.text):
            out.append(Instance(COMMENT, comment.line, comment.style, _cut(comment.text), "", "comment"))

    out.sort(key=lambda i: (i.line, i.smell))
    return out
