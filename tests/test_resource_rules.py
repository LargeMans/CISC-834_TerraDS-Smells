from collections import Counter

import pytest

from terrasmells import parse_text
from terrasmells import resource_rules as rr


def run(*files):
    """files: (path, text). Returns {(rule id, resource name): status} and the IAM hits per file."""
    parsed = [(path, parse_text(text, path)) for path, text in files]
    assert all(p.ok for _, p in parsed), [p.error for _, p in parsed]
    ctx = rr.Context()
    per_file = []
    for path, p in parsed:
        resources = rr.build_resources(p, path)
        ctx.add(resources)
        per_file.append((path, p, resources))
    out = {}
    for path, p, resources in per_file:
        for rule_id, res, status in rr.evaluate(resources, ctx):
            out[(rule_id, res.name)] = status
    return out


def status(result, rule, name):
    return result.get((rule, name))


def test_every_rule_has_a_unique_id_and_a_type_or_prefix():
    assert len(set(rr.RULE_IDS)) == len(rr.RULES)
    for rule in rr.RULES:
        assert rule.family and rule.title
        assert rule.types or rule.prefix or rule.id == "transit.tls_version"


def test_build_resources_groups_nested_blocks_and_objects():
    text = '''
resource "google_compute_instance" "g" {
  name = "x"
  network_interface {
    access_config {}
  }
  metadata = { "serial-port-enable" = "true" }
  dynamic "scratch_disk" {
    for_each = var.disks
    content { interface = "NVME" }
  }
}
'''
    (res,) = rr.build_resources(parse_text(text, "m.tf"), "m.tf")
    assert (res.rtype, res.name) == ("google_compute_instance", "g")
    assert ("network_interface", "access_config") in res.blocks
    assert ("metadata", "serial-port-enable") in res.attrs
    assert "scratch_disk" in res.dynamic


def test_insecure_absent_dynamic_secure_unset():
    result = run(("m.tf", '''
resource "aws_ebs_volume" "off"  { encrypted = false }
resource "aws_ebs_volume" "on"   { encrypted = true }
resource "aws_ebs_volume" "none" { size = 1 }
resource "aws_ebs_volume" "var"  { encrypted = var.enc }
resource "aws_db_instance" "str" { storage_encrypted = "false" }
resource "aws_db_instance" "hidden" {
  dynamic "storage_encrypted" { for_each = [] }
}
resource "aws_db_instance" "pub" { publicly_accessible = true }
resource "aws_db_instance" "nopub" { identifier = "x" }
'''))
    assert status(result, "enc_rest.ebs_volume", "off") == rr.INSECURE
    assert status(result, "enc_rest.ebs_volume", "on") == rr.SECURE
    assert status(result, "enc_rest.ebs_volume", "none") == rr.ABSENT
    assert status(result, "enc_rest.ebs_volume", "var") == rr.DYNAMIC
    assert status(result, "enc_rest.db_instance", "str") == rr.INSECURE  # the string "false" is still false
    assert status(result, "enc_rest.db_instance", "hidden") == rr.DYNAMIC
    assert status(result, "access.db_public", "pub") == rr.INSECURE
    assert status(result, "access.db_public", "nopub") == rr.UNSET  # absent is not a smell for this rule


def test_split_s3_resources_cover_a_bucket_in_the_same_directory_only():
    result = run(
        ("a/main.tf", 'resource "aws_s3_bucket" "same" { bucket = "x" }\nresource "aws_s3_bucket_versioning" "v" { bucket = "x" }\n'),
        ("a/more.tf", 'resource "aws_s3_bucket" "other_file" { bucket = "y" }\n'),
        ("b/main.tf", 'resource "aws_s3_bucket" "elsewhere" { bucket = "z" }\n'),
        ("c/main.tf", 'resource "aws_s3_bucket" "inline" {\n  versioning { enabled = true }\n}\n'),
        ("d/main.tf", 'resource "aws_s3_bucket" "off" {\n  versioning { enabled = false }\n}\n'),
    )
    assert status(result, "versioning.s3", "same") == rr.COVERED
    assert status(result, "versioning.s3", "other_file") == rr.COVERED  # same directory = same module
    assert status(result, "versioning.s3", "elsewhere") == rr.ABSENT
    assert status(result, "versioning.s3", "inline") == rr.SECURE
    assert status(result, "versioning.s3", "off") == rr.INSECURE
    assert status(result, "access.s3_no_public_block", "same") == rr.ABSENT


def test_tls_rule_reads_any_resource_and_lists():
    result = run(("m.tf", '''
resource "azurerm_storage_account" "old" { min_tls_version = "TLS1_0" }
resource "azurerm_storage_account" "new" { min_tls_version = "TLS1_2" }
resource "aws_lb_listener" "elb" { ssl_policy = "ELBSecurityPolicy-2016-08" }
resource "aws_lb_listener" "good" { ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06" }
resource "aws_cloudfront_distribution" "cf" {
  viewer_certificate { minimum_protocol_version = "TLSv1.2_2018" }
  origin { custom_origin_config { origin_ssl_protocols = ["TLSv1", "TLSv1.2"] } }
}
resource "aws_cloudfront_distribution" "cf_old" {
  viewer_certificate { minimum_protocol_version = "TLSv1" }
}
resource "azurerm_mssql_server" "v" { minimum_tls_version = "1.1" }
resource "azurerm_mssql_server" "ok" { minimum_tls_version = "1.2" }
resource "aws_instance" "none" { ami = "x" }
'''))
    assert status(result, "transit.tls_version", "old") == rr.INSECURE
    assert status(result, "transit.tls_version", "new") == rr.SECURE
    assert status(result, "transit.tls_version", "elb") == rr.INSECURE
    assert status(result, "transit.tls_version", "good") == rr.SECURE
    assert status(result, "transit.tls_version", "cf") == rr.INSECURE  # a list that still allows TLSv1
    assert status(result, "transit.tls_version", "cf_old") == rr.INSECURE
    assert status(result, "transit.tls_version", "v") == rr.INSECURE
    assert status(result, "transit.tls_version", "ok") == rr.SECURE
    assert ("transit.tls_version", "none") not in result


def test_http_listener_with_and_without_redirect():
    result = run(("m.tf", '''
resource "aws_lb_listener" "plain" { protocol = "HTTP"  port = 80 }
resource "aws_lb_listener" "redirect" {
  protocol = "HTTP"
  default_action { type = "redirect" }
}
resource "aws_lb_listener" "https" { protocol = "HTTPS" }
resource "aws_lb_listener" "unset" { port = 80 }
'''))
    assert status(result, "transit.lb_listener_http", "plain") == rr.INSECURE
    assert status(result, "transit.lb_listener_http", "redirect") == rr.SECURE
    assert status(result, "transit.lb_listener_http", "https") == rr.SECURE
    assert status(result, "transit.lb_listener_http", "unset") == rr.UNSET


def test_public_access_block_each_setting_defaults_to_false():
    result = run(("m.tf", '''
resource "aws_s3_bucket_public_access_block" "all" {
  block_public_acls = true
  block_public_policy = true
  ignore_public_acls = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_public_access_block" "partial" {
  block_public_acls = true
}
resource "aws_s3_bucket_public_access_block" "off" {
  block_public_acls = false
  block_public_policy = true
  ignore_public_acls = true
  restrict_public_buckets = true
}
'''))
    assert status(result, "access.s3_public_block", "all") == rr.SECURE
    assert status(result, "access.s3_public_block", "partial") == rr.ABSENT
    assert status(result, "access.s3_public_block", "off") == rr.INSECURE


def test_block_presence_rule_and_other_gcp_rules():
    result = run(("m.tf", '''
resource "google_compute_instance" "ext" {
  network_interface { access_config {} }
  can_ip_forward = true
  metadata = { "serial-port-enable" = "TRUE" }
  shielded_instance_config { enable_vtpm = false }
}
resource "google_compute_instance" "internal" {
  network_interface { network = "n" }
  can_ip_forward = false
}
resource "google_compute_network" "n" { name = "n" }
resource "google_dns_managed_zone" "pub" { name = "p" }
resource "google_dns_managed_zone" "on" { dnssec_config { state = "on" } }
resource "google_dns_managed_zone" "priv" { visibility = "private" }
'''))
    assert status(result, "publicip.gcp_instance", "ext") == rr.INSECURE
    assert status(result, "publicip.gcp_instance", "internal") == rr.SECURE
    assert status(result, "network.gce_ip_forward", "ext") == rr.INSECURE
    assert status(result, "network.gce_ip_forward", "internal") == rr.SECURE
    assert status(result, "network.gce_serial_port", "ext") == rr.INSECURE
    assert status(result, "integrity.gce_shielded", "ext") == rr.INSECURE
    assert status(result, "network.gce_auto_subnets", "n") == rr.ABSENT
    assert status(result, "dns.dnssec", "pub") == rr.ABSENT
    assert status(result, "dns.dnssec", "on") == rr.SECURE
    assert ("dns.dnssec", "priv") not in result


def test_route53_ip_literal_versus_alias_and_other_types():
    result = run(("m.tf", '''
resource "aws_route53_record" "ip"    { type = "A"  records = ["10.1.2.3"] }
resource "aws_route53_record" "alias" {
  type = "A"
  alias { name = "x" }
}
resource "aws_route53_record" "cname" { type = "CNAME" records = ["a.example.com"] }
resource "aws_route53_record" "var"   { type = "A" records = [var.ip] }
'''))
    assert status(result, "dns.route53_ip", "ip") == rr.INSECURE
    assert status(result, "dns.route53_ip", "alias") == rr.SECURE
    assert ("dns.route53_ip", "cname") not in result
    assert status(result, "dns.route53_ip", "var") == rr.DYNAMIC


def test_kms_rotation_skips_asymmetric_keys():
    result = run(("m.tf", '''
resource "aws_kms_key" "sym" { description = "x" }
resource "aws_kms_key" "rot" { enable_key_rotation = true }
resource "aws_kms_key" "asym" { customer_master_key_spec = "RSA_2048" }
resource "aws_kms_key" "sign" { key_usage = "SIGN_VERIFY" }
'''))
    assert status(result, "keys.kms_rotation", "sym") == rr.ABSENT
    assert status(result, "keys.kms_rotation", "rot") == rr.SECURE
    assert ("keys.kms_rotation", "asym") not in result and ("keys.kms_rotation", "sign") not in result


def test_imds_ecr_password_policy():
    result = run(("m.tf", '''
resource "aws_instance" "v1" { ami = "a" }
resource "aws_instance" "v2" {
  metadata_options { http_tokens = "required" }
}
resource "aws_instance" "opt" {
  metadata_options { http_tokens = "optional" }
}
resource "aws_ecr_repository" "mut" { name = "a" }
resource "aws_ecr_repository" "imm" {
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration { scan_on_push = true }
}
resource "aws_iam_account_password_policy" "weak" { minimum_password_length = 8 }
resource "aws_iam_account_password_policy" "ok" { minimum_password_length = 14 }
'''))
    assert status(result, "outdated.imds_v1", "v1") == rr.ABSENT
    assert status(result, "outdated.imds_v1", "v2") == rr.SECURE
    assert status(result, "outdated.imds_v1", "opt") == rr.INSECURE
    assert status(result, "integrity.ecr_mutable", "mut") == rr.ABSENT
    assert status(result, "integrity.ecr_mutable", "imm") == rr.SECURE
    assert status(result, "threats.ecr_scan", "mut") == rr.ABSENT
    assert status(result, "threats.ecr_scan", "imm") == rr.SECURE
    assert status(result, "policy.iam_password", "weak") == rr.INSECURE
    assert status(result, "policy.iam_password", "ok") == rr.SECURE


def test_iam_statement_and_principal_hits():
    text = '''
data "aws_iam_policy_document" "d" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
  statement {
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
  }
  statement {
    actions   = ["s3:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
  }
  statement {
    actions   = ["s3:GetObject"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::123:role/x"]
    }
  }
}
resource "aws_iam_role_policy_attachment" "a" {
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
# (more than ten lines away from the condition block above)
#
#
#
#
#
#
#
#
#
#
#
resource "aws_iam_role" "r" {
  assume_role_policy = jsonencode({ Statement = [{ Principal = "*", Action = "sts:AssumeRole" }] })
}
# "Principal": "*" in a comment is not counted
resource "aws_s3_bucket_policy" "p" {
  policy = <<EOT
{"Statement": [{"Principal": {"AWS": "*"}, "Effect": "Allow"}]}
EOT
}
#
#
#
#
#
#
#
#
#
#
#
resource "aws_s3_bucket_policy" "q" {
  policy = <<EOT
{"Statement": [{"Principal": "*", "Effect": "Allow",
  "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-1"}}}]}
EOT
}
'''
    hits = Counter(rule for rule, _ in rr.iam_hits(parse_text(text, "m.tf"), text))
    assert hits == {"iam.statement_all_actions_all_resources": 1, "iam.admin_policy_arn": 1,
                    "iam.principal_wildcard": 1, "iam.principal_wildcard_json": 2}


def test_a_file_without_resources_gives_nothing():
    parsed = parse_text('variable "x" { default = "y" }\n', "v.tf")
    assert rr.build_resources(parsed) == []
    assert rr.evaluate([], rr.Context()) == []


def test_prefix_rule_counts_only_resources_that_set_the_attribute():
    result = run(("m.tf", '''
resource "azurerm_key_vault" "a" { public_network_access_enabled = true }
resource "azurerm_key_vault" "b" { public_network_access_enabled = false }
resource "azurerm_resource_group" "rg" { name = "x" }
'''))
    assert status(result, "access.azure_public_network", "a") == rr.INSECURE
    assert status(result, "access.azure_public_network", "b") == rr.SECURE
    assert ("access.azure_public_network", "rg") not in result


def test_signature_ignores_names_and_positions_but_not_values():
    def sig(text):
        return rr.build_resources(parse_text(text, "m.tf"), "m.tf")[0].signature()

    a = 'resource "aws_ebs_volume" "one" {\n  size = 1\n  encrypted = false\n}\n'
    b = '\n\n# moved\nresource "aws_ebs_volume" "two" {\n  encrypted = false\n  size = 1\n}\n'
    c = 'resource "aws_ebs_volume" "one" {\n  size = 2\n  encrypted = false\n}\n'
    d = 'resource "aws_efs_file_system" "one" {\n  size = 1\n  encrypted = false\n}\n'
    assert sig(a) == sig(b)
    assert len({sig(a), sig(c), sig(d)}) == 3


# --- focus_lines: the attribute behind an explicit finding (used only to show a rater where to look) ---------


def focus(text, rule_id, name):
    parsed = parse_text(text, "m.tf")
    res = next(r for r in rr.build_resources(parsed, "m.tf") if r.name == name)
    return rr.focus_lines(rr._BY_ID[rule_id], res)


def test_focus_lines_points_at_the_attribute_for_spec_rules_nested_blocks_and_custom_checks():
    text = (
        'resource "aws_instance" "i" {\n'          # 1
        '  ami = "x"\n'                             # 2
        '  root_block_device {\n'                   # 3
        '    volume_size = 8\n'                     # 4
        '    encrypted = false\n'                   # 5
        '  }\n'                                     # 6
        '}\n'
        'resource "aws_lb_listener" "l" {\n'        # 8
        '  port = 80\n'                              # 9
        '  protocol = "HTTP"\n'                      # 10
        '  default_action { type = "forward" }\n'
        '}\n'
        'resource "aws_cloudfront_distribution" "d" {\n'                              # 13
        '  viewer_certificate {\n'                                                    # 14
        '    minimum_protocol_version = "TLSv1"\n'                                    # 15
        '  }\n'
        '}\n'
        'resource "aws_kms_key" "k" {\n'                                              # 18
        '  enable_key_rotation = false\n'                                             # 19
        '}\n'
    )
    assert focus(text, "enc_rest.root_device", "i") == [5]
    assert focus(text, "transit.lb_listener_http", "l") == [10]
    assert focus(text, "transit.tls_version", "d") == [15]
    assert focus(text, "keys.kms_rotation", "k") == [19]


def test_focus_lines_is_empty_for_secure_values_and_rules_without_attributes():
    text = 'resource "aws_ebs_volume" "v" {\n  encrypted = true\n}\n'
    assert focus(text, "enc_rest.ebs_volume", "v") == []
    assert focus('resource "aws_vpc" "v" {\n  cidr_block = "10.0.0.0/16"\n}\n', "logging.vpc_flow", "v") == []
