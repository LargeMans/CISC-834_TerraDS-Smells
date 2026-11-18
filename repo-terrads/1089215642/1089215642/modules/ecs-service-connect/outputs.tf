output "namespace_id" {
  description = "ID of the Service Discovery namespace"
  value       = aws_service_discovery_private_dns_namespace.main.id
}

output "namespace_arn" {
  description = "ARN of the Service Discovery namespace"
  value       = aws_service_discovery_private_dns_namespace.main.arn
}

output "namespace_name" {
  description = "Name of the Service Discovery namespace"
  value       = aws_service_discovery_private_dns_namespace.main.name
}

output "namespace_hosted_zone" {
  description = "Hosted zone ID of the Service Discovery namespace"
  value       = aws_service_discovery_private_dns_namespace.main.hosted_zone
}

output "http_namespace_id" {
  description = "ID of the HTTP namespace (if created)"
  value       = var.create_http_namespace ? aws_service_discovery_http_namespace.main[0].id : null
}

output "http_namespace_arn" {
  description = "ARN of the HTTP namespace (if created)"
  value       = var.create_http_namespace ? aws_service_discovery_http_namespace.main[0].arn : null
}

output "service_connect_log_group_name" {
  description = "Name of the Service Connect CloudWatch log group"
  value       = aws_cloudwatch_log_group.service_connect.name
}

output "service_connect_log_group_arn" {
  description = "ARN of the Service Connect CloudWatch log group"
  value       = aws_cloudwatch_log_group.service_connect.arn
}

output "service_connect_role_arn" {
  description = "ARN of the Service Connect IAM role (if created)"
  value       = var.create_service_connect_role ? aws_iam_role.service_connect[0].arn : null
}

output "service_discovery_services" {
  description = "Map of created Service Discovery services"
  value = {
    for k, v in aws_service_discovery_service.example : k => {
      id   = v.id
      arn  = v.arn
      name = v.name
    }
  }
}

# Helper output for Service Connect configuration
output "service_connect_configuration" {
  description = "Service Connect configuration to use in ECS services"
  value = {
    enabled   = true
    namespace = aws_service_discovery_private_dns_namespace.main.arn
    log_configuration = {
      log_driver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.service_connect.name
        "awslogs-region"        = data.aws_region.current.name
        "awslogs-stream-prefix" = "service-connect"
      }
    }
  }
}

data "aws_region" "current" {}
