import pytest

from terrasmells import parse_text
from terrasmells.cues import cue_candidates
from terrasmells.detector import COMMENT, HTTP, INTEGRITY, IP, SECRET


def cues(src):
    parsed = parse_text(src, "t.tf")
    assert parsed.ok, parsed.error
    return [(c.smell, c.line, c.key) for c in cue_candidates(parsed)]


def test_secret_cue_needs_a_credential_like_name_and_a_literal():
    assert cues('psk = "abc"\n') == [(SECRET, 1, "psk")]
    assert cues('psk = var.psk\n') == []                    # reference
    assert cues('psk = "${var.psk}"\n') == []               # template
    assert cues('psk = ""\n') == []                         # empty
    assert cues('psk = 5\n') == []                          # not a string
    assert cues('region = "us-east-1"\n') == []             # name is not credential-like


def test_http_cue_is_a_protocol_word_or_escaped_scheme():
    assert cues('protocol = "HTTP"\n') == [(HTTP, 1, "protocol")]
    assert cues('protocol = "HTTPS"\n') == []
    assert cues('policy = "{\\"u\\": \\"http:\\/\\/a.example\\"}"\n') == [(HTTP, 1, "policy")]


def test_ip_cue_is_ipv6_or_wildcard_in_an_address_key():
    assert cues('ipv6_cidr_blocks = ["::/0"]\n') == [(IP, 1, "ipv6_cidr_blocks")]
    assert cues('source_address_prefix = "*"\n') == [(IP, 1, "source_address_prefix")]
    assert cues('name = "*"\n') == []                       # wildcard in a key that is not an address
    assert cues('cidr_blocks = ["10.0.0.0/16"]\n') == []


@pytest.mark.parametrize("word", ["workaround", "kludge", "XXX", "temporary", "WIP", "deprecated"])
def test_comment_cue_words(word):
    assert cues(f"# {word} here\nx = 1\n") == [(COMMENT, 1, "#")]


def test_comment_cue_ignores_plain_comments():
    assert cues("# creates the network\nx = 1\n") == []


def test_integrity_cue_for_unlisted_extensions_and_unverified_fetches():
    assert cues('source = "https://example.com/tool.jar"\n') == [(INTEGRITY, 1, "source")]
    assert cues('source = "https://example.com/tool.zip"\n') == []   # listed extension: the rules' job
    script = 'user_data = <<-EOT\n  curl -O https://example.com/a\nEOT\n'
    assert [c[0] for c in cues(script)] == [INTEGRITY]
    verified = 'user_data = <<-EOT\n  curl -O https://example.com/a\n  sha256sum -c a.sha\nEOT\n'
    assert cues(verified) == []


def test_results_are_ordered_by_line():
    found = cues('# kludge\nx = { psk = "a" }\nprotocol = "HTTP"\n')
    assert [c[1] for c in found] == sorted(c[1] for c in found)
