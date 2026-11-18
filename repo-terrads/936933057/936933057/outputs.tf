################################################################################
# DB Subnet Group
################################################################################

output "docdb_subnet_group_name" {
  description = "The db subnet group name"
  value       = local.db_subnet_group_name
}

################################################################################
# Cluster
################################################################################

output "cluster_arn" {
  description = "Amazon Resource Name (ARN) of cluster"
  value       = try(aws_docdb_cluster.this.arn, "")
}

output "cluster_id" {
  description = "The DocDB Cluster Identifier"
  value       = try(aws_docdb_cluster.this.id, "")
}

output "cluster_resource_id" {
  description = "The DocDB Cluster Resource ID"
  value       = try(aws_docdb_cluster.this.cluster_resource_id, "")
}

output "cluster_members" {
  description = "List of DocDB Instances that are a part of this cluster"
  value       = try(aws_docdb_cluster.this.cluster_members, "")
}

output "cluster_endpoint" {
  description = "Writer endpoint for the cluster"
  value       = try(aws_docdb_cluster.this.endpoint, "")
}

output "cluster_reader_endpoint" {
  description = "A read-only endpoint for the cluster, automatically load-balanced across replicas"
  value       = try(aws_docdb_cluster.this.reader_endpoint, "")
}

output "cluster_engine_version" {
  description = "The running version of the cluster database"
  value       = try(aws_docdb_cluster.this.engine_version, "")
}

output "cluster_port" {
  description = "The database port"
  value       = try(aws_docdb_cluster.this.port, "")
}

output "cluster_master_password" {
  description = "The database master password"
  value       = try(aws_docdb_cluster.this.master_password, "")
  sensitive   = true
}

output "cluster_master_username" {
  description = "The database master username"
  value       = try(aws_docdb_cluster.this.master_username, "")
  sensitive   = true
}

output "cluster_hosted_zone_id" {
  description = "The Route53 Hosted Zone ID of the endpoint"
  value       = try(aws_docdb_cluster.this.hosted_zone_id, "")
}

################################################################################
# Cluster Instance(s)
################################################################################

output "cluster_instances" {
  description = "A map of cluster instances and their attributes"
  value       = aws_docdb_cluster_instance.this
}

################################################################################
# Security Group
################################################################################

output "security_group_id" {
  description = "The security group ID of the cluster"
  value       = try(aws_security_group.this[0].id, "")
}

################################################################################
# Cluster Parameter Group
################################################################################

output "docdb_cluster_parameter_group_arn" {
  description = "The ARN of the DB cluster parameter group created"
  value       = try(aws_docdb_cluster_parameter_group.this[0].arn, "")
}

output "docdb_cluster_parameter_group_id" {
  description = "The ID of the DB cluster parameter group created"
  value       = try(aws_docdb_cluster_parameter_group.this[0].id, "")
}

