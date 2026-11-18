terraform {
  backend "s3" {}
}

module "vpc_presets" {
  source     = "github.com/sgc-main/terraform-aws-vpc-presets"
  vpc_name   = lookup(var.vpc_presets, "VpcName")
  subnets    = lookup(var.vpc_presets, "SubnetNames")
}

locals {
    name       = var.name
    kms_key_id = data.aws_kms_key.rds_kms_key.arn
}

data "aws_kms_key" "rds_kms_key" {
  key_id = var.kms_key_alias
}

data "aws_docdb_engine_version" "docdb" {
  engine  = var.engine
  version = var.engine_version
}

resource "random_password" "master_password" {
  length           = 16
  special          = false
}

resource "aws_secretsmanager_secret" "master_password" {
  name_prefix             = "${local.name}-masterpw-"
  recovery_window_in_days = 0 # Set to zero for this example to force delete during Terraform destroy
}

resource "aws_secretsmanager_secret_version" "master_password" {
  secret_id     = aws_secretsmanager_secret.master_password.id
  secret_string = random_password.master_password.result
}

data "aws_secretsmanager_secret_version" "master_password_version" {
  secret_id = aws_secretsmanager_secret.master_password.id

  depends_on = [aws_secretsmanager_secret_version.master_password]
}

resource "aws_cloudwatch_log_group" "docdb" {
  for_each = toset([for log in var.enabled_cloudwatch_logs_exports : log if var.create_cloudwatch_log_group])

  name              = "/aws/docdb/${local.name}/${each.value}"
  retention_in_days = var.cloudwatch_log_group_retention_in_days
  kms_key_id        = var.cloudwatch_log_group_kms_key_id

  tags = var.tags
}

module "docdb" {
  source     = "github.com/sgc-main/terraform-aws-docdb"


  name              = local.name
  engine            = data.aws_docdb_engine_version.docdb.engine
  engine_version    = data.aws_docdb_engine_version.docdb.version
  storage_encrypted = true
  kms_key_id        = local.kms_key_id

  vpc_id                = module.vpc_presets.vpc_id
  subnets               = module.vpc_presets.subnet_ids
  create_security_group = true
  allowed_cidr_blocks   = var.allowed_cidr_blocks

  apply_immediately   = true
  skip_final_snapshot = true

  create_random_password          = false
  master_password                 = data.aws_secretsmanager_secret_version.master_password_version.secret_string
  db_cluster_parameter_group_name = aws_rds_cluster_parameter_group.docdb.id

  instance_class = var.instance_class
  instances      = var.instances

  enable_performance_insights           = var.enable_performance_insights
  performance_insights_kms_key_id       = var.enable_performance_insights ? local.kms_key_id : null
  enabled_cloudwatch_logs_exports       = var.enabled_cloudwatch_logs_exports
  
  depends_on = [aws_cloudwatch_log_group.docdb]

}

resource "aws_rds_cluster_parameter_group" "docdb" {
  name        = "${local.name}-cluster-parameter-group"
  family      = var.db_cluster_parameter_group_family
  description = "${local.name}-cluster-parameter-group"
  tags        = var.tags

  dynamic "parameter" {
    for_each = var.db_cluster_parameter_group_parameters

    content {
      name         = parameter.value.name
      value        = parameter.value.value
      apply_method = try(parameter.value.apply_method, "immediate")
    }
  }
}

data "aws_route53_zone" "r53-zone-1" {
  name         = var.dns_zone
  private_zone = var.is_private_zone
}
resource "aws_route53_record" "writer_endpoint" {
  zone_id            = data.aws_route53_zone.r53-zone-1.zone_id
  name               = "${local.name}-writer.${var.dns_zone}"
  type               = "CNAME"
  ttl                = "300"
  records            = [module.docdb.cluster_endpoint]
}

resource "aws_route53_record" "reader_endpoint" {
  zone_id            = data.aws_route53_zone.r53-zone-1.zone_id
  name               = "${local.name}-reader.${var.dns_zone}"
  type               = "CNAME"
  ttl                = "300"
  records            = [module.docdb.cluster_reader_endpoint]
}