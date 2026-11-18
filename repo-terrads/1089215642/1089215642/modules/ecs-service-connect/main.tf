terraform {
  required_version = ">= 1.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

# Service Discovery Private DNS Namespace (Cloud Map)
# This is the foundation for ECS Service Connect
resource "aws_service_discovery_private_dns_namespace" "main" {
  name        = var.namespace_name
  description = var.namespace_description
  vpc         = var.vpc_id

  tags = merge(
    var.tags,
    {
      Name = var.namespace_name
    }
  )
}

# Service Discovery HTTP Namespace (for Service Connect)
# Service Connect uses both DNS and HTTP namespaces
resource "aws_service_discovery_http_namespace" "main" {
  count = var.create_http_namespace ? 1 : 0

  name        = "${var.namespace_name}-http"
  description = "HTTP namespace for ${var.namespace_name}"

  tags = merge(
    var.tags,
    {
      Name = "${var.namespace_name}-http"
    }
  )
}

# CloudWatch Log Group for Service Connect
resource "aws_cloudwatch_log_group" "service_connect" {
  name              = "/ecs/service-connect/${var.namespace_name}"
  retention_in_days = var.log_retention_in_days

  tags = merge(
    var.tags,
    {
      Name = "service-connect-${var.namespace_name}"
    }
  )
}

# IAM Role for Service Connect (if custom metrics/logging needed)
resource "aws_iam_role" "service_connect" {
  count = var.create_service_connect_role ? 1 : 0

  name = "${var.namespace_name}-service-connect-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ecs-tasks.amazonaws.com"
        }
      }
    ]
  })

  tags = var.tags
}

resource "aws_iam_role_policy" "service_connect" {
  count = var.create_service_connect_role ? 1 : 0

  name = "${var.namespace_name}-service-connect-policy"
  role = aws_iam_role.service_connect[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents",
          "logs:CreateLogGroup",
          "cloudwatch:PutMetricData",
          "xray:PutTraceSegments",
          "xray:PutTelemetryRecords"
        ]
        Resource = "*"
      },
      {
        Effect = "Allow"
        Action = [
          "servicediscovery:RegisterInstance",
          "servicediscovery:DeregisterInstance",
          "servicediscovery:DiscoverInstances",
          "servicediscovery:Get*",
          "servicediscovery:List*"
        ]
        Resource = "*"
      }
    ]
  })
}

# Service Discovery Service (example for creating services programmatically)
# In practice, these are created per application service
resource "aws_service_discovery_service" "example" {
  for_each = var.service_discovery_services

  name = each.key

  dns_config {
    namespace_id = aws_service_discovery_private_dns_namespace.main.id

    dns_records {
      ttl  = lookup(each.value, "dns_ttl", 60)
      type = lookup(each.value, "dns_type", "A")
    }

    routing_policy = lookup(each.value, "routing_policy", "MULTIVALUE")
  }

  health_check_custom_config {
    failure_threshold = lookup(each.value, "failure_threshold", 1)
  }

  tags = merge(
    var.tags,
    {
      Name = each.key
    }
  )
}
