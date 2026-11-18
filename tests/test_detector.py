from textwrap import dedent

import pytest

from terrasmells import parse_text
from terrasmells.detector import SMELLS, count, detect, get_profile, keyword_match, normalize_name


def run(tf, profile="adapted", **kw):
    parsed = parse_text(dedent(tf).lstrip("\n"))
    return detect(parsed, get_profile(profile, **kw))


def of(instances, smell):
    return [i for i in instances if i.smell == smell]


def n(tf, smell, profile="adapted", **kw):
    return len(of(run(tf, profile, **kw), smell))


# --- name handling ---------------------------------------------------------


@pytest.mark.parametrize(
    "name,expected",
    [("dbPassword", "db_password"), ("db-password", "db_password"), ("DB.Password", "db_password"),
     ("PASSWORD", "password"), ("__x__", "x")],
)
def test_normalize_name(name, expected):
    assert normalize_name(name) == expected


@pytest.mark.parametrize(
    "norm,keyword,expected",
    [("db_pass", "pass", True), ("pass", "pass", True), ("bypass", "pass", False),
     ("compass", "pass", False), ("adminpassword", "password", True), ("password_file", "password", False),
     ("superuser", "user", False), ("db_user", "user", True), ("decrypt", "crypt", False)],
)
def test_keyword_match(norm, keyword, expected):
    assert keyword_match(norm, keyword) is expected


# --- rule 1: hard-coded secret ---------------------------------------------


def test_variable_default_uses_the_variable_label():
    found = of(run('variable "db_password" {\n  default = "hunter2"\n}\n'), "secret")
    assert len(found) == 1 and found[0].sub == "password" and found[0].line == 2
    assert found[0].key == "db_password" and found[0].context == "variable"
    assert n('variable "region" {\n  default = "us-east-1"\n}\n', "secret") == 0


def test_references_templates_and_functions_are_not_secrets():
    tf = '''
    resource "a" "b" {
      password   = var.db_password
      pw2        = "x"
      db_pass    = "${var.p}"
      my_secret  = "pre-${var.p}"
      token      = data.vault.t.value
      auth_token = lookup(var.m, "t")
    }
    '''
    assert n(tf, "secret") == 0


def test_empty_numeric_and_boolean_values_are_not_secrets():
    # the Ansible detector reported 'valid: yes', 'id: 5' and 'key: terraform.tfstate'
    tf = '''
    resource "a" "b" {
      password = ""
      secret   = true
      token    = 5
      valid    = "yes"
      id       = "5"
      key      = "terraform.tfstate"
    }
    '''
    assert n(tf, "secret") == 0


def test_sublabels():
    inst = of(run('resource "a" "b" {\n  master_username = "admin"\n  db_pass = "x"\n  secret = "y"\n}\n'), "secret")
    assert [(i.key, i.sub) for i in inst] == [("master_username", "username"), ("db_pass", "password"), ("secret", "")]
    c = count(inst)
    assert c["secret"] == 3 and c["username"] == 1 and c["password"] == 1
    assert c["total"] == 3  # sub-labels are not added again


def test_short_keywords_need_a_token_boundary():
    assert n('resource "a" "b" {\n  bypass = "yes"\n  compass = "n"\n}\n', "secret") == 0
    assert n('resource "a" "b" {\n  db_pass = "x"\n  adminpassword = "y"\n  dbPassword = "z"\n}\n', "secret") == 3


def test_key_that_only_starts_with_a_keyword_is_not_flagged():
    assert n('resource "a" "b" {\n  password_length = "16"\n  password_file = "p.txt"\n}\n', "secret") == 0


def test_object_entries_are_judged_by_their_own_key():
    tf = 'locals {\n  creds = {\n    password = "abc"\n    region = "x"\n  }\n}\n'
    found = of(run(tf), "secret")
    assert [(i.key, i.line) for i in found] == [("password", 3)]


def test_id_rsa_path_rule_is_adapted_only():
    tf = 'resource "a" "b" {\n  key_file = "~/.ssh/id_rsa"\n}\n'
    assert n(tf, "secret", "adapted") == 1
    assert n(tf, "secret", "paper") == 0


def test_paper_profile_private_key_pattern_and_adapted_extra_keywords():
    tf = 'provider "aws" {\n  access_key = "AKIA"\n  secret_key = "abc"\n}\n'
    assert n(tf, "secret", "adapted") == 0  # not in the original list, off by default
    assert n(tf, "secret", "adapted", terraform_keywords=True) == 2
    assert n('resource "a" "b" {\n  private_key = "-----BEGIN-----"\n}\n', "secret", "paper") == 1


def test_placeholder_values_are_counted_but_classified():
    inst = of(run('resource "a" "b" {\n  password = "changeme"\n  db_pass = "Zk39!x"\n}\n'), "secret")
    assert [i.value_class for i in inst] == ["placeholder", "literal"]


# --- rule 2: HTTP ----------------------------------------------------------


def test_http_basic():
    assert n('x = "http://example.com/a"\n', "http") == 1
    assert n('x = "https://example.com/a"\n', "http") == 0
    assert n('x = "www.example.com"\n', "http") == 0  # the Ansible detector counted this


def test_https_elsewhere_in_the_value_does_not_hide_http():
    assert n('x = "http://example.com/https-info"\n', "http") == 1


def test_http_in_templates_and_prefixed_sources():
    assert n('x = "http://${var.host}/path"\n', "http") == 1
    assert n('x = "git::http://github.com/a/b.git"\n', "http") == 1
    assert n('x = format("http://%s", var.h)\n', "http") == 1


def test_http_profiles_differ_on_glued_prefix():
    assert n('x = "xhttp://a"\n', "http", "adapted") == 0
    assert n('x = "xhttp://a"\n', "http", "paper") == 1


def test_http_in_heredoc_counts_per_line_and_is_tagged_script():
    tf = 'resource "a" "b" {\n  user_data = <<-EOT\n    curl http://a.com/x\n    echo hi\n    wget http://b.com/y\n  EOT\n}\n'
    found = of(run(tf), "http")
    assert [(i.line, i.where) for i in found] == [(3, "script"), (5, "script")]


# --- rule 3: unrestricted IP -----------------------------------------------


def test_ip_basic_and_lists():
    assert n('x = "0.0.0.0"\n', "ip") == 1
    assert n('cidr_blocks = ["0.0.0.0/0"]\n', "ip") == 1
    assert n('cidr_blocks = ["0.0.0.0/0", "0.0.0.0/0"]\n', "ip") == 2
    assert n('x = concat(["0.0.0.0/0"], var.extra)\n', "ip") == 1


@pytest.mark.parametrize("value", ["10.0.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "0x0y0z0", "0.0.0.01"])
def test_ip_does_not_match_look_alikes(value):
    assert n(f'x = "{value}"\n', "ip") == 0


def test_ip_context_distinguishes_ingress_and_egress():
    tf = '''
    resource "aws_security_group" "sg" {
      ingress { cidr_blocks = ["0.0.0.0/0"] }
      egress  { cidr_blocks = ["0.0.0.0/0"] }
    }
    resource "aws_security_group_rule" "r" {
      cidr_blocks = ["0.0.0.0/0"]
    }
    '''
    assert [i.context for i in of(run(tf), "ip")] == ["ingress", "egress", "resource:aws_security_group_rule"]


def test_ip_context_for_dynamic_blocks():
    tf = '''
    resource "aws_security_group" "sg" {
      dynamic "ingress" {
        for_each = var.rules
        content {
          cidr_blocks = ["0.0.0.0/0"]
        }
      }
    }
    '''
    assert [i.context for i in of(run(tf), "ip")] == ["ingress"]


# --- rule 4: suspicious comment --------------------------------------------


@pytest.mark.parametrize("text", ["# TODO: later", "// hack", "/* FIXME */", "x = 1 # later"])
def test_comment_styles_and_trailing_comments(text):
    assert n(text + "\n", "comment") == 1


def test_comment_profiles_differ_on_word_matching():
    assert n("# prefix of the name\n", "comment", "adapted") == 0  # 'fix' inside a word
    assert n("# prefix of the name\n", "comment", "paper") == 0
    assert n("# fixed the thing\n", "comment", "adapted") == 1  # inflected whole word
    assert n("# fixed the thing\n", "comment", "paper") == 0
    assert n("# issue 42\n", "comment", "adapted") == 1
    assert n("# issue 42\n", "comment", "paper") == 0
    assert n("# debug output\n", "comment", "paper") == 1  # 'bug' substring


@pytest.mark.parametrize("text,expected", [
    ("# if users do not provide an issuer_uri", 0),   # 'issue' only as the start of 'issuer'
    ('# pip_name = "pip-todoapp-backend"', 0),         # 'todo' only as the start of 'todoapp'
    ("# fixture setup", 0), ("# debugging this", 1), ("# bugs remain", 1), ("# solved later", 1),
    ("# incorrectly set", 1), ("# See issues/42", 1), ("# to-do: rename", 1),
])
def test_adapted_comment_words_are_whole_words(text, expected):
    assert n(text + "\n", "comment", "adapted") == expected


def test_comment_inside_a_string_is_not_a_comment():
    assert n('x = "# TODO not a comment"\n', "comment") == 0


def test_comments_survive_a_parse_failure():
    parsed = parse_text("# FIXME broken\nresource \"a\" \"b\" {\n  x =\n")
    assert parsed.ok is False
    found = of(detect(parsed, get_profile("adapted")), "comment")
    assert [i.line for i in found] == [1]


# --- rule 5: no integrity check --------------------------------------------


def test_download_url_without_checksum():
    tf = 'module "m" {\n  source = "https://example.com/a.tar.gz"\n}\n'
    assert n(tf, "integrity") == 1 and n(tf, "integrity", "paper") == 1


def test_checksum_sibling_or_query_suppresses():
    sib = 'module "m" {\n  source = "https://example.com/a.zip"\n  checksum = "sha256:abc"\n}\n'
    assert n(sib, "integrity") == 0
    query = 'module "m" {\n  source = "https://example.com/a.zip?checksum=sha256:abc"\n}\n'
    assert n(query, "integrity") == 0
    gpg = 'resource "a" "b" {\n  url = "https://example.com/a.rpm"\n  gpg_key = "k"\n}\n'
    assert n(gpg, "integrity") == 0


def test_extension_needs_a_dot():
    # the Ansible detector flagged URLs merely ending in 'sh', 'bin', 'run'
    assert n('x = "https://example.com/publish"\n', "integrity") == 0
    assert n('x = "https://example.com/usr/bin"\n', "integrity") == 0
    assert n('x = "https://example.com/install.sh"\n', "integrity", "adapted") == 1


def test_extension_lists_differ_between_profiles():
    assert n('x = "https://example.com/a.iso"\n', "integrity", "adapted") == 1
    assert n('x = "https://example.com/a.iso"\n', "integrity", "paper") == 0


def test_integrity_switched_off():
    assert n('resource "a" "b" {\n  gpgcheck = false\n}\n', "integrity") == 1
    assert n('resource "a" "b" {\n  gpgcheck = "no"\n}\n', "integrity", "paper") == 1
    assert n('resource "a" "b" {\n  gpgcheck = true\n}\n', "integrity") == 0


def test_script_download_adapted_only():
    tf = 'resource "a" "b" {\n  user_data = <<-EOT\n    curl -O https://x.com/a.tar.gz\n  EOT\n}\n'
    found = of(run(tf), "integrity")
    assert [(i.line, i.where) for i in found] == [(3, "script")]
    assert n(tf, "integrity", "paper") == 0


def test_script_with_verification_is_clean():
    tf = 'resource "a" "b" {\n  user_data = <<-EOT\n    curl -O https://x.com/a.tar.gz\n    sha256sum -c a.sum\n  EOT\n}\n'
    assert n(tf, "integrity") == 0


def test_inline_command_list_is_one_script():
    base = 'resource "a" "b" {\n  provisioner "remote-exec" {\n    inline = ["curl -O http://x.com/a.zip", "%s"]\n  }\n}\n'
    assert n(base % "tar xf a.zip", "integrity") == 1
    assert n(base % "sha256sum -c a.sum", "integrity") == 0


def test_script_gpgcheck_off():
    tf = 'resource "a" "b" {\n  user_data = <<-EOT\n    yum install -y --nogpgcheck foo\n    echo gpgcheck=0 >> /etc/yum.conf\n  EOT\n}\n'
    assert [i.line for i in of(run(tf), "integrity")] == [3, 4]


def test_bare_url_in_a_script_key_is_not_counted_twice():
    assert n('resource "a" "b" {\n  command = "https://x.com/a.zip"\n}\n', "integrity") == 1


# --- counting --------------------------------------------------------------


def test_count_total_is_the_sum_of_the_five_smells():
    tf = '''
    # TODO
    resource "a" "b" {
      password = "x"
      u = "http://a.com"
      cidr = "0.0.0.0/0"
      d = "https://a.com/a.zip"
    }
    '''
    c = count(run(tf))
    assert [c[s] for s in SMELLS] == [1, 1, 1, 1, 1]
    assert c["total"] == 5 and c["password"] == 1


def test_unknown_profile_is_rejected():
    with pytest.raises(ValueError):
        get_profile("nope")


def test_keyword_list_is_the_original_46():
    from terrasmells import detector

    assert len(detector._CODE_KEYWORDS) == 46
