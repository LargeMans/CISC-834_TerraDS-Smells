"""Decide from repository metadata whether a repository is teaching or test material.

The analysis of Terraform-specific smells is about code that people run, so two kinds of repository are
set aside because their insecure settings are put there on purpose or only to show how a tool works:

* ``vulnerable``: repositories that are meant to be insecure (TerraGoat and its copies, CTF and pentest
  lab infrastructure, "intentionally vulnerable" examples);
* ``tutorial``: repositories that exist to teach Terraform (HashiCorp "learn-terraform-*" guides, the
  hashicat sample, course, workshop, bootcamp and exercise repositories).

Only metadata the dataset ships with is used here: the repository name, its description and its topics.
Every rule has a label, so each exclusion can be traced to the words that caused it. Words that are common
in real projects ("demo", "example", "sample", "lab", "learning", "practice", "playground", "sandbox") are
deliberately *not* rules: they would remove many working repositories. ``BROAD`` lists them so a sensitivity
run can show how much the results move if they are excluded as well.

Copies of such repositories whose names give nothing away are found by the content check in
``scripts/exclude_repos.py``, which compares the resources each repository contains.
"""

from __future__ import annotations

import json
import re
from typing import NamedTuple

NAME, DESC, TOPIC, OWNER = "name", "description", "topics", "owner"


class Hit(NamedTuple):
    cls: str       # "vulnerable" or "tutorial"
    label: str     # short reason, e.g. "terragoat"
    field: str     # where it matched: name, description, topics or owner
    matched: str   # the text that matched


def _rx(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.I)


# Boundaries: repository names use - _ . as separators, so \b is not enough (it treats _ as a letter).
_B = r"(?<![a-z0-9])"
_E = r"(?![a-z0-9])"


def _word(*alts: str) -> re.Pattern:
    return _rx(_B + "(?:" + "|".join(alts) + ")" + _E)


# (class, label, field(s), regex). The first matching rule of each label is kept.
RULES: list[tuple[str, str, tuple[str, ...], re.Pattern]] = [
    # ---- deliberately vulnerable -------------------------------------------------------------
    ("vulnerable", "terragoat", (NAME, DESC, TOPIC), _rx(r"terra[-_ ]?goat|tfgoat")),
    ("vulnerable", "terrafail", (NAME, DESC), _rx(r"terrafail")),
    ("vulnerable", "other-goat", (NAME,), _rx(r"(?:cloud|kube|k8s|iam|pacu|serverless|xygeni)[-_]?goat")),
    ("vulnerable", "vulnerable-by-design", (NAME, DESC, TOPIC),
     _rx(r"vulnerable[-_ ]by[-_ ]design|insecure[-_ ]by[-_ ]design|damn[-_ ]vulnerable")),
    ("vulnerable", "vulnerable-name", (NAME,), _word(r"vulnerable")),
    ("vulnerable", "intentionally-insecure", (DESC,),
     _rx(r"(?:intentionally|deliberately|purposely|purposefully|knowingly)[ -]+(?:\w+[ -]+){0,2}(?:vulnerable|insecure|misconfigured|weak|broken|bad)"
         r"|vulnerable (?:\w+ ){0,2}(?:terraform|infrastructure|infra|cloud|environment|lab|iac|template)s?"
         r"|(?:vulnerable|insecure|misconfigured) (?:\w+ ){0,2}(?:to (?:practice|test|demonstrate)|for (?:testing|training|teaching|demonstrat))")),
    # ---- tutorial -------------------------------------------------------------------------------
    ("tutorial", "hashicat", (NAME, DESC), _rx(r"hashicat|hashi[-_ ]cat")),
    ("tutorial", "learn-terraform", (NAME, DESC, TOPIC),
     _rx(r"learn(?:ing)?[-_ ]?(?:hashicorp[-_ ]?)?terraform|terraform[-_ ]?(?:learn|learning|learner)\b|learn[-_ ](?:terraform|tf|iac|hcl)")),
    ("tutorial", "learn-prefix", (NAME,), _rx(r"^learn-(?:consul|vault|nomad|packer|boundary|waypoint|terraform|tfc|tfe|cdktf|tf)")),
    ("tutorial", "hashicorp-education", (OWNER,), _rx(r"^hashicorp-education$")),
    ("tutorial", "tutorial", (NAME, DESC, TOPIC), _word(r"tutorials?", r"walk[-_ ]?through", r"guided[-_ ]tour")),
    ("tutorial", "workshop", (NAME, DESC, TOPIC), _word(r"workshops?")),
    ("tutorial", "bootcamp", (NAME, DESC, TOPIC), _rx(r"boot[-_ ]?camp")),
    ("tutorial", "crash-course", (NAME, DESC), _rx(r"crash[-_ ]?course")),
    ("tutorial", "course", (NAME, TOPIC), _word(r"courses?", r"coursework", r"udemy", r"coursera", r"pluralsight", r"kodekloud", r"acloudguru", r"a[-_ ]cloud[-_ ]guru", r"linux[-_ ]academy")),
    ("tutorial", "course-desc", (DESC,),
     _rx(r"(?:terraform|devops|aws|azure|gcp|cloud|infrastructure|online|video|university|college|training|udemy|coursera|pluralsight|kodekloud|acloudguru|bootcamp|class)[ -]course"
         r"|course[ -](?:material|project|assignment|work|exercises?|repo|notes|code|files|labs?)"
         r"|udemy|coursera|pluralsight|kodekloud|a ?cloud ?guru|linux academy|homework|lecture|semester")),
    ("tutorial", "exercise", (NAME, DESC, TOPIC), _word(r"exercises?", r"excercises?", r"kata", r"katas")),
    ("tutorial", "hands-on", (NAME, DESC, TOPIC), _rx(r"hands[-_ ]?on(?:[-_ ]lab)?|handson")),
    ("tutorial", "101", (NAME, DESC), _rx(_B + r"(?:terraform|tf|aws|azure|gcp|devops|iac)[-_ ]?101" + _E + r"|" + _B + r"101[-_ ]?(?:terraform|tf)" + _E)),
    ("tutorial", "zero-to-hero", (NAME, DESC), _rx(r"zero[-_ ]to[-_ ]hero")),
    ("tutorial", "getting-started", (NAME,), _rx(r"getting[-_ ]started|get[-_ ]started|intro(?:duction)?[-_ ]to[-_ ](?:terraform|tf|iac)")),
    ("tutorial", "beginners", (NAME, DESC), _rx(r"for[-_ ]beginners|beginners?[-_ ]guide|beginner[-_ ]terraform|terraform[-_ ]for[-_ ]dummies|terraform[-_ ]basics|terraform[-_ ]101")),
    ("tutorial", "up-and-running", (NAME, DESC), _rx(r"terraform[-_ ]up[-_ ]and[-_ ]running|terraform[-_ ]up[-_ ]&[-_ ]running")),
    ("tutorial", "certification", (NAME, DESC),
     _rx(r"terraform[-_ ]associate|hashicorp[-_ ]certified|terraform[-_ ]certif|terraform[-_ ]exam" + _E
         + r"|(?:aws|azure|gcp)[-_ ](?:saa|sap|developer|solutions?[-_ ]architect)[-_ ](?:associate|professional|exam)")),
]

# Words that often mean "tutorial-like" but are also common in working projects. Not used for the headline
# exclusion; ``classify(..., broad=True)`` adds them for the sensitivity run.
BROAD: list[tuple[str, str, tuple[str, ...], re.Pattern]] = [
    ("tutorial", "broad:demo", (NAME, DESC), _word(r"demos?")),
    ("tutorial", "broad:example", (NAME,), _word(r"examples?")),
    ("tutorial", "broad:sample", (NAME,), _word(r"samples?")),
    ("tutorial", "broad:lab", (NAME, DESC, TOPIC), _word(r"labs?")),
    ("tutorial", "broad:learning", (NAME, DESC, TOPIC), _word(r"learn(?:ing|ed|s)?")),
    ("tutorial", "broad:practice", (NAME, DESC), _word(r"practice", r"practising", r"practicing")),
    ("tutorial", "broad:playground", (NAME, DESC), _word(r"playground", r"sandbox")),
    ("tutorial", "broad:training", (NAME, DESC), _word(r"training", r"trainings")),
    ("tutorial", "broad:assignment", (NAME, DESC), _word(r"assignments?", r"study", r"studying")),
    ("tutorial", "broad:quickstart", (NAME, DESC), _rx(r"quick[-_ ]?start")),
]


def parse_topics(raw) -> list[str]:
    if not raw:
        return []
    if isinstance(raw, (list, tuple)):
        return [str(t) for t in raw]
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return [t.strip() for t in str(raw).split(",") if t.strip()]
    return [str(t) for t in value] if isinstance(value, list) else []


def classify(full_name: str, description: str | None, topics, broad: bool = False) -> list[Hit]:
    """Return every rule that matches the repository's metadata (empty list when none do)."""
    owner, _, name = (full_name or "").partition("/")
    if not name:
        owner, name = "", owner
    fields = {
        NAME: name,
        OWNER: owner,
        DESC: description or "",
        TOPIC: " ".join(parse_topics(topics)),
    }
    hits: list[Hit] = []
    seen: set[str] = set()
    for cls, label, where, rx in RULES + (BROAD if broad else []):
        if label in seen:
            continue
        for fld in where:
            m = rx.search(fields[fld])
            if m:
                hits.append(Hit(cls, label, fld, m.group(0)))
                seen.add(label)
                break
    return hits


def verdict(hits: list[Hit]) -> str:
    """'vulnerable' if any vulnerable rule matched, else 'tutorial' if any tutorial rule matched, else ''."""
    if any(h.cls == "vulnerable" for h in hits):
        return "vulnerable"
    if any(h.cls == "tutorial" for h in hits):
        return "tutorial"
    return ""
