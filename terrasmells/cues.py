"""Broad "near-miss" candidates for the validation sample.

The smell rules in ``detector`` are narrow on purpose. To estimate what they *miss* we need a pool
of places a human might call a smell that neither profile flagged. These cues are deliberately
looser than the rules (high recall, low precision); a rater then judges a random draw of them, and
the share judged true is what lets the scoring script estimate recall relative to the pool.

``cue_candidates`` returns Instances in the same shape the detector does. A cue that lands on a
site a rule already flags is that same site; the caller merges by (smell, line, key) so it is not
counted twice. See docs/ORACLE.md.
"""
from __future__ import annotations

import re

from .detector import (
    COMMENT,
    HTTP,
    INTEGRITY,
    IP,
    SECRET,
    SCRIPT_KEYS,
    Instance,
    _INTEGRITY_IN_SCRIPT,
    _URL_WHOLE,
    _context,
    _cut,
    _ext_matches,
    _secret_name,
    _text_lines,
    _where,
    normalize_name,
)
from .hclparse import ParsedFile

BROAD_SECRET_TOKENS = frozenset(
    {"pass", "pwd", "passwd", "password", "passphrase", "secret", "token", "credential", "credentials",
     "cred", "creds", "auth", "login", "private", "salt", "psk"}
)
BROAD_SECRET_PHRASES = (
    "api_key", "apikey", "access_key", "secret_key", "private_key", "ssh_key", "auth_key", "license_key",
    "shared_key", "master_key", "account_key", "storage_key", "primary_key", "secondary_key",
)
_HTTP_WORD = re.compile(r"^(?:http|http/1\.[01])$", re.I)
_HTTP_ESCAPED = re.compile(r"http:\\/", re.I)
_IP_ALL_WORDS = {"*", "any", "internet", "::/0"}
_IP_KEY_WORDS = ("cidr", "prefix", "source", "range", "address", "ip", "destination")
_COMMENT_CUE = re.compile(
    r"\b(?:xxx|workaround|temporary|temporarily|temp|kludge|broken|wip|ugly|unsafe|insecure|deprecated|"
    r"hard-?coded|not working|doesn'?t work|revisit|refactor)\b",
    re.I,
)
# download-like extensions the rules do not list
_EXTRA_DOWNLOAD_EXTS = ("jar", "war", "exe", "msi", "pkg", "apk", "xz", "tar.xz", "7z", "whl", "appimage", "dll")
_FETCH_LINE = re.compile(r"\b(?:curl|wget)\b[^\n]*https?://", re.I)


def _secret_cue(attr):
    value = attr.value
    if value is None or value.kind != "string" or value.dynamic or not value.text.strip():
        return None
    norm = normalize_name(_secret_name(attr))
    if set(norm.split("_")) & BROAD_SECRET_TOKENS or any(p in norm for p in BROAD_SECRET_PHRASES):
        return Instance(SECRET, attr.line, attr.key, f"{attr.key} = {_cut(value.text)}", "", "attr", _context(attr))
    return None


def cue_candidates(parsed: ParsedFile) -> list:
    """Return loose candidates for all five smells in one parsed file, ordered by line."""
    out: list = []
    for attr in parsed.attributes:
        found = _secret_cue(attr)
        if found is not None:
            out.append(found)

        key_norm = normalize_name(attr.key)
        for scalar in attr.scalars:
            if scalar.kind not in ("string", "heredoc"):
                continue
            # http: a plain protocol word ("HTTP") or JSON-escaped scheme
            for line, text in _text_lines(attr, scalar):
                if _HTTP_WORD.match(text.strip()) or _HTTP_ESCAPED.search(text):
                    out.append(Instance(HTTP, line, attr.key, _cut(text), "", _where(attr, scalar), _context(attr)))
                stripped = text.strip()
                if stripped.lower() in _IP_ALL_WORDS or "::/0" in text:
                    if any(w in key_norm for w in _IP_KEY_WORDS) or "::/0" in text:
                        out.append(Instance(IP, line, attr.key, _cut(text), "", _where(attr, scalar), _context(attr)))
            # integrity: a download URL with an extension the rules do not list
            if scalar.kind == "string":
                text = scalar.text.strip()
                if _URL_WHOLE.match(text) and _ext_matches(text, _EXTRA_DOWNLOAD_EXTS):
                    out.append(Instance(INTEGRITY, attr.line, attr.key, _cut(text), "", _where(attr, scalar), _context(attr)))

        # integrity: curl/wget lines in script text with no verification anywhere in that script
        script_scalars = [s for s in attr.scalars if s.kind in ("string", "heredoc") and _where(attr, s) == "script"]
        if script_scalars:
            scope = "\n".join(s.text for s in attr.scalars)
            if not _INTEGRITY_IN_SCRIPT.search(scope):
                for scalar in script_scalars:
                    for line, text in _text_lines(attr, scalar):
                        if _FETCH_LINE.search(text):
                            out.append(Instance(INTEGRITY, line, attr.key, _cut(text), "", "script", _context(attr)))

    for comment in parsed.comments:
        if _COMMENT_CUE.search(comment.text):
            out.append(Instance(COMMENT, comment.line, comment.style, _cut(comment.text), "", "comment"))

    out.sort(key=lambda i: (i.line, i.smell))
    return out
