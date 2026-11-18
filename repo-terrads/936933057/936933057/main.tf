
data "aws_partition" "current" {}

locals {
  port = coalesce(var.port, 27017)

  internal_db_subnet_group_name = try(coalesce(var.db_subnet_group_name, var.name), "")
  db_subnet_group_name          = var.create_db_subnet_group ? try(aws_docdb_subnet_group.this[0].name, null) : local.internal_db_subnet_group_name

  cluster_parameter_group_name = try(coalesce(var.db_cluster_parameter_group_name, var.name), null)
  master_password  = var.create_random_password ? random_password.master_password[0].result : var.master_password
  final_snapshot_identifier_prefix = "${var.final_snapshot_identifier_prefix}-${var.name}-${try(random_id.snapshot_identifier[0].hex, "")}"
}


################################################################################
# Security Group
################################################################################

resource "aws_security_group" "this" {
  count = var.create_security_group ? 1 : 0

  name                   = var.security_group_use_name_prefix ? null : var.name
  name_prefix            = var.security_group_use_name_prefix ? "${var.name}-" : null
  vpc_id                 = var.vpc_id
  description            = coalesce(var.security_group_description, "Control traffic to/from DocumentDB ${var.name}")
  revoke_rules_on_delete = true

  dynamic "ingress" {
    for_each = concat(
      // Rules for allowed security groups
      [for sg in var.allowed_security_groups : {
        from_port                = local.port,
        to_port                  = local.port,
        protocol                 = "tcp",
        source_security_group_id = sg,
        description              = "From allowed SGs"
      }],
      // Rule for allowed CIDR blocks, if provided
      length(var.allowed_cidr_blocks) > 0 ? [{
        from_port   = local.port,
        to_port     = local.port,
        protocol    = "tcp",
        cidr_blocks = var.allowed_cidr_blocks,
        description = "From allowed CIDRs"
      }] : []
    )
    content {
      from_port   = ingress.value.from_port
      to_port     = ingress.value.to_port
      protocol    = ingress.value.protocol
      cidr_blocks = lookup(ingress.value, "cidr_blocks", null)
      description = ingress.value.description
      security_groups = lookup(ingress.value, "source_security_group_id", null) != null ? [lookup(ingress.value, "source_security_group_id", null)] : null
    }
  }
  
  dynamic "egress" {
    for_each = var.security_group_egress_rules
    content {
      from_port                = try(egress.value.from_port, local.port)
      to_port                  = try(egress.value.to_port, local.port)
      protocol                 = "tcp"
      cidr_blocks              = try(egress.value.cidr_blocks, null)
      description              = try(egress.value.description, null)
      ipv6_cidr_blocks         = try(egress.value.ipv6_cidr_blocks, null)
      prefix_list_ids          = try(egress.value.prefix_list_ids, null)
      security_groups          = try(egress.value.source_security_group_id != null ? [egress.value.source_security_group_id] : [], [])
    }
  }

  tags = merge(var.tags, var.security_group_tags, { Name = var.name })

  lifecycle {
    create_before_destroy = true
  }
}

################################################################################
# Random Password & Snapshot ID
################################################################################

resource "random_password" "master_password" {
  count = var.create_random_password ? 1 : 0

  length  = var.random_password_length
  special = false
}

resource "random_id" "snapshot_identifier" {
  count = !var.skip_final_snapshot ? 1 : 0

  keepers = {
    id = var.name
  }

  byte_length = 4
}

################################################################################
# Cluster
################################################################################

resource "aws_docdb_cluster" "this" {
  cluster_identifier              = var.cluster_use_name_prefix ? null : var.name
  cluster_identifier_prefix       = var.cluster_use_name_prefix ? "${var.name}-" : null
  master_password                 = var.is_primary_cluster ? local.master_password : null
  master_username                 = var.is_primary_cluster ? var.master_username : null
  allow_major_version_upgrade     = var.allow_major_version_upgrade
  availability_zones              = var.availability_zones
  backup_retention_period         = var.backup_retention_period
  preferred_backup_window         = var.preferred_backup_window
  preferred_maintenance_window    = var.preferred_maintenance_window
  final_snapshot_identifier       = var.skip_final_snapshot ? null : local.final_snapshot_identifier_prefix
  skip_final_snapshot             = var.skip_final_snapshot
  deletion_protection             = var.deletion_protection
  apply_immediately               = var.apply_immediately
  storage_encrypted               = var.storage_encrypted
  storage_type                    = var.storage_type
  kms_key_id                      = var.kms_key_id
  port                            = local.port
  snapshot_identifier             = var.snapshot_identifier
  vpc_security_group_ids          = compact(concat([try(aws_security_group.this[0].id, "")], var.vpc_security_group_ids))
  db_subnet_group_name            = local.db_subnet_group_name
  db_cluster_parameter_group_name = var.create_db_cluster_parameter_group ? aws_docdb_cluster_parameter_group.this[0].id : var.db_cluster_parameter_group_name
  engine                          = var.engine
  engine_version                  = var.engine_version
  global_cluster_identifier       = var.global_cluster_identifier

  enabled_cloudwatch_logs_exports = var.enabled_cloudwatch_logs_exports
  tags                            = merge(var.tags, var.cluster_tags)

  dynamic "restore_to_point_in_time" {
    for_each = length(var.restore_to_point_in_time) > 0 ? [var.restore_to_point_in_time] : []

    content {
      restore_to_time            = try(restore_to_point_in_time.value.restore_to_time, null)
      restore_type               = try(restore_to_point_in_time.value.restore_type, null)
      source_cluster_identifier  = try(restore_to_point_in_time.value.source_cluster_identifier, null)
      use_latest_restorable_time = try(restore_to_point_in_time.value.use_latest_restorable_time, null)
    }
  }

  timeouts {
    create = try(var.cluster_timeouts.create, null)
    update = try(var.cluster_timeouts.update, null)
    delete = try(var.cluster_timeouts.delete, null)
  }

  lifecycle {
    ignore_changes = [
      global_cluster_identifier,
    ]
  }

}

################################################################################
# Cluster Instance(s)
################################################################################

resource "aws_docdb_cluster_instance" "this" {
  for_each = { for k, v in var.instances : k => v }

  identifier                      = var.instances_use_identifier_prefix ? null : try(each.value.identifier, "${var.name}-${each.key}")
  identifier_prefix               = var.instances_use_identifier_prefix ? try(each.value.identifier_prefix, "${var.name}-${each.key}-") : null
  availability_zone               = try(each.value.availability_zone, null)
  ca_cert_identifier              = try(each.value.ca_cert_identifier, var.ca_cert_identifier)
  cluster_identifier              = aws_docdb_cluster.this.id
  copy_tags_to_snapshot           = try(each.value.copy_tags_to_snapshot, var.copy_tags_to_snapshot)
  apply_immediately               = try(each.value.apply_immediately, var.apply_immediately)
  instance_class                  = try(each.value.instance_class, var.instance_class)
  engine                          = var.engine
  auto_minor_version_upgrade      = try(each.value.auto_minor_version_upgrade, var.auto_minor_version_upgrade)
  enable_performance_insights     = try(each.value.enable_performance_insights, var.enable_performance_insights)
  performance_insights_kms_key_id = try(each.value.performance_insights_kms_key_id, var.performance_insights_kms_key_id)
  # preferred_backup_window - is set at the cluster level and will error if provided here
  preferred_maintenance_window    = try(each.value.preferred_maintenance_window, var.preferred_maintenance_window)
  promotion_tier                  = try(each.value.promotion_tier, null)
  tags                            = merge(var.tags, try(each.value.tags, {}))

  timeouts {
    create = try(var.instance_timeouts.create, null)
    update = try(var.instance_timeouts.update, null)
    delete = try(var.instance_timeouts.delete, null)
  }
}

################################################################################
# DB Subnet Group
################################################################################

resource "aws_docdb_subnet_group" "this" {
  count = var.create_db_subnet_group ? 1 : 0

  name        = local.internal_db_subnet_group_name
  description = "Allowed subnets for DB cluster ${var.name}"
  subnet_ids  = var.subnets

  tags = var.tags
}

################################################################################
# Cluster Parameter Group
################################################################################

resource "aws_docdb_cluster_parameter_group" "this" {
  count = var.create_db_cluster_parameter_group ? 1 : 0

  name        = var.db_cluster_parameter_group_use_name_prefix ? null : local.cluster_parameter_group_name
  name_prefix = var.db_cluster_parameter_group_use_name_prefix ? "${local.cluster_parameter_group_name}-" : null
  description = var.db_cluster_parameter_group_description
  family      = var.db_cluster_parameter_group_family

  dynamic "parameter" {
    for_each = var.db_cluster_parameter_group_parameters

    content {
      name         = parameter.value.name
      value        = parameter.value.value
      apply_method = try(parameter.value.apply_method, "immediate")
    }
  }

  lifecycle {
    create_before_destroy = true
  }

  tags = var.tags
}

################################################################################
# CloudWatch Log Group
################################################################################

# Log groups will not be created if using a cluster identifier prefix
resource "aws_cloudwatch_log_group" "docdb" {
  for_each = toset([for log in var.enabled_cloudwatch_logs_exports : log if var.create_cloudwatch_log_group && !var.cluster_use_name_prefix])

  name              = "/aws/docdb/${var.name}/${each.value}"
  retention_in_days = var.cloudwatch_log_group_retention_in_days
  kms_key_id        = var.cloudwatch_log_group_kms_key_id
  skip_destroy      = var.cloudwatch_log_group_skip_destroy
  log_group_class   = var.cloudwatch_log_group_class

  tags = merge(var.tags, var.cloudwatch_log_group_tags)
}