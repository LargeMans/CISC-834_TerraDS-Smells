output "task_definition_arn" {
  description = "ARN of the task definition"
  value       = aws_ecs_task_definition.main.arn
}

output "task_definition_family" {
  description = "Family of the task definition"
  value       = aws_ecs_task_definition.main.family
}

output "task_definition_revision" {
  description = "Revision of the task definition"
  value       = aws_ecs_task_definition.main.revision
}

output "service_id" {
  description = "ID of the ECS service"
  value       = aws_ecs_service.main.id
}

output "service_name" {
  description = "Name of the ECS service"
  value       = aws_ecs_service.main.name
}

output "service_arn" {
  description = "ARN of the ECS service"
  value       = aws_ecs_service.main.id
}

output "service_cluster" {
  description = "Cluster of the ECS service"
  value       = aws_ecs_service.main.cluster
}

output "service_desired_count" {
  description = "Desired count of the ECS service"
  value       = aws_ecs_service.main.desired_count
}

output "autoscaling_target_resource_id" {
  description = "Resource ID of the autoscaling target"
  value       = var.enable_autoscaling ? aws_appautoscaling_target.main[0].resource_id : null
}

output "autoscaling_cpu_policy_arn" {
  description = "ARN of the CPU autoscaling policy"
  value       = var.enable_autoscaling && var.autoscaling_cpu_target != null ? aws_appautoscaling_policy.cpu[0].arn : null
}

output "autoscaling_memory_policy_arn" {
  description = "ARN of the memory autoscaling policy"
  value       = var.enable_autoscaling && var.autoscaling_memory_target != null ? aws_appautoscaling_policy.memory[0].arn : null
}

output "autoscaling_request_count_policy_arn" {
  description = "ARN of the request count autoscaling policy"
  value       = var.enable_autoscaling && var.autoscaling_request_count_target != null ? aws_appautoscaling_policy.request_count[0].arn : null
}

output "container_name" {
  description = "Name of the primary container"
  value       = var.container_name
}

output "container_image" {
  description = "Image of the primary container"
  value       = var.container_image
}

output "service_connect_enabled" {
  description = "Whether Service Connect is enabled"
  value       = var.enable_service_connect
}

output "service_connect_namespace" {
  description = "Service Connect namespace ARN"
  value       = var.enable_service_connect ? var.service_connect_namespace_arn : null
}
