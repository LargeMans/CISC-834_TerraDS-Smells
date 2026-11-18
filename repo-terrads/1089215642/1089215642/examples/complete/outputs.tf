# Infrastructure Outputs
output "vpc_id" {
  description = "ID of the VPC"
  value       = module.ecs_infrastructure.vpc_id
}

output "cluster_name" {
  description = "Name of the ECS cluster"
  value       = module.ecs_infrastructure.cluster_name
}

output "cluster_arn" {
  description = "ARN of the ECS cluster"
  value       = module.ecs_infrastructure.cluster_arn
}

# Service Connect Outputs
output "service_connect_namespace" {
  description = "Service Connect namespace name"
  value       = module.service_connect.namespace_name
}

output "service_connect_namespace_arn" {
  description = "Service Connect namespace ARN"
  value       = module.service_connect.namespace_arn
}

output "service_connect_namespace_id" {
  description = "Service Connect namespace ID"
  value       = module.service_connect.namespace_id
}

# Frontend Service Outputs
output "frontend_service_name" {
  description = "Name of the frontend ECS service"
  value       = module.frontend_service.service_name
}

output "frontend_service_arn" {
  description = "ARN of the frontend ECS service"
  value       = module.frontend_service.service_arn
}

output "frontend_task_definition_arn" {
  description = "ARN of the frontend task definition"
  value       = module.frontend_service.task_definition_arn
}

output "frontend_load_balancer_url" {
  description = "URL of the frontend load balancer"
  value       = "http://${aws_lb.frontend.dns_name}"
}

output "frontend_load_balancer_dns" {
  description = "DNS name of the frontend load balancer"
  value       = aws_lb.frontend.dns_name
}

# Backend Service Outputs
output "backend_service_name" {
  description = "Name of the backend ECS service"
  value       = module.backend_service.service_name
}

output "backend_service_arn" {
  description = "ARN of the backend ECS service"
  value       = module.backend_service.service_arn
}

output "backend_task_definition_arn" {
  description = "ARN of the backend task definition"
  value       = module.backend_service.task_definition_arn
}

output "backend_service_connect_dns" {
  description = "Service Connect DNS name for backend (used by other services)"
  value       = "backend:8080"
}

# API Service Outputs
output "api_service_name" {
  description = "Name of the API ECS service"
  value       = module.api_service.service_name
}

output "api_service_arn" {
  description = "ARN of the API ECS service"
  value       = module.api_service.service_arn
}

output "api_task_definition_arn" {
  description = "ARN of the API task definition"
  value       = module.api_service.task_definition_arn
}

output "api_service_connect_dns" {
  description = "Service Connect DNS name for API (used by other services)"
  value       = "api:9090"
}

# CloudWatch Outputs
output "ecs_log_group_name" {
  description = "Name of the ECS CloudWatch log group"
  value       = module.ecs_infrastructure.cloudwatch_log_group_name
}

output "service_connect_log_group_name" {
  description = "Name of the Service Connect CloudWatch log group"
  value       = module.service_connect.service_connect_log_group_name
}

# IAM Outputs
output "ecs_task_execution_role_arn" {
  description = "ARN of the ECS task execution role"
  value       = module.ecs_infrastructure.ecs_task_execution_role_arn
}

output "ecs_task_role_arn" {
  description = "ARN of the ECS task role"
  value       = module.ecs_infrastructure.ecs_task_role_arn
}

# Service Discovery Outputs
output "service_discovery_services" {
  description = "Map of created service discovery services"
  value       = module.service_connect.service_discovery_services
}

# Complete Service Connect Configuration Example
output "service_connect_example_config" {
  description = "Example Service Connect configuration that was used"
  value = {
    namespace = module.service_connect.namespace_name
    services = {
      frontend = "frontend:3000"
      backend  = "backend:8080"
      api      = "api:9090"
    }
    usage_example = "Services can call each other using: http://backend:8080 or http://api:9090"
  }
}

# Deployment Information
output "deployment_info" {
  description = "Important deployment information"
  value = {
    frontend_url     = "http://${aws_lb.frontend.dns_name}"
    cluster_name     = module.ecs_infrastructure.cluster_name
    namespace        = module.service_connect.namespace_name
    service_count    = 3
    services         = ["frontend", "backend", "api"]
    ecs_exec_enabled = var.enable_ecs_exec
  }
}
