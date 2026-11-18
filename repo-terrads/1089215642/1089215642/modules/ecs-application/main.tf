terraform {
  required_version = ">= 1.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

# ECS Task Definition
resource "aws_ecs_task_definition" "main" {
  family                   = var.service_name
  network_mode             = "awsvpc"
  requires_compatibilities = var.requires_compatibilities
  cpu                      = var.task_cpu
  memory                   = var.task_memory
  execution_role_arn       = var.execution_role_arn
  task_role_arn            = var.task_role_arn

  # Container Definitions
  container_definitions = jsonencode(concat(
    [
      {
        name      = var.container_name
        image     = var.container_image
        cpu       = var.container_cpu
        memory    = var.container_memory
        essential = true

        portMappings = [
          for port in var.container_ports : {
            name          = port.name
            containerPort = port.container_port
            protocol      = lookup(port, "protocol", "tcp")
            appProtocol   = lookup(port, "app_protocol", "http")
          }
        ]

        environment = [
          for k, v in var.environment_variables : {
            name  = k
            value = v
          }
        ]

        secrets = [
          for secret in var.secrets : {
            name      = secret.name
            valueFrom = secret.value_from
          }
        ]

        logConfiguration = {
          logDriver = "awslogs"
          options = {
            "awslogs-group"         = var.cloudwatch_log_group_name
            "awslogs-region"        = data.aws_region.current.name
            "awslogs-stream-prefix" = var.service_name
          }
        }

        healthCheck = var.container_health_check != null ? {
          command     = var.container_health_check.command
          interval    = lookup(var.container_health_check, "interval", 30)
          timeout     = lookup(var.container_health_check, "timeout", 5)
          retries     = lookup(var.container_health_check, "retries", 3)
          startPeriod = lookup(var.container_health_check, "start_period", 0)
        } : null

        dependsOn = var.container_depends_on

        mountPoints = var.mount_points
        volumesFrom = var.volumes_from

        ulimits           = var.ulimits
        linuxParameters   = var.linux_parameters
        dockerLabels      = var.docker_labels
        systemControls    = var.system_controls
        firelensConfiguration = var.firelens_configuration
      }
    ],
    var.additional_containers
  ))

  # Volumes
  dynamic "volume" {
    for_each = var.volumes
    content {
      name      = volume.value.name
      host_path = lookup(volume.value, "host_path", null)

      dynamic "docker_volume_configuration" {
        for_each = lookup(volume.value, "docker_volume_configuration", null) != null ? [volume.value.docker_volume_configuration] : []
        content {
          scope         = lookup(docker_volume_configuration.value, "scope", null)
          autoprovision = lookup(docker_volume_configuration.value, "autoprovision", null)
          driver        = lookup(docker_volume_configuration.value, "driver", null)
          driver_opts   = lookup(docker_volume_configuration.value, "driver_opts", null)
          labels        = lookup(docker_volume_configuration.value, "labels", null)
        }
      }

      dynamic "efs_volume_configuration" {
        for_each = lookup(volume.value, "efs_volume_configuration", null) != null ? [volume.value.efs_volume_configuration] : []
        content {
          file_system_id          = efs_volume_configuration.value.file_system_id
          root_directory          = lookup(efs_volume_configuration.value, "root_directory", null)
          transit_encryption      = lookup(efs_volume_configuration.value, "transit_encryption", null)
          transit_encryption_port = lookup(efs_volume_configuration.value, "transit_encryption_port", null)

          dynamic "authorization_config" {
            for_each = lookup(efs_volume_configuration.value, "authorization_config", null) != null ? [efs_volume_configuration.value.authorization_config] : []
            content {
              access_point_id = lookup(authorization_config.value, "access_point_id", null)
              iam             = lookup(authorization_config.value, "iam", null)
            }
          }
        }
      }
    }
  }

  # Ephemeral Storage
  dynamic "ephemeral_storage" {
    for_each = var.ephemeral_storage_size_gib != null ? [1] : []
    content {
      size_in_gib = var.ephemeral_storage_size_gib
    }
  }

  # Runtime Platform
  dynamic "runtime_platform" {
    for_each = var.runtime_platform != null ? [var.runtime_platform] : []
    content {
      operating_system_family = lookup(runtime_platform.value, "operating_system_family", "LINUX")
      cpu_architecture        = lookup(runtime_platform.value, "cpu_architecture", "X86_64")
    }
  }

  tags = merge(
    var.tags,
    {
      Name = var.service_name
    }
  )
}

# ECS Service
resource "aws_ecs_service" "main" {
  name            = var.service_name
  cluster         = var.cluster_id
  task_definition = aws_ecs_task_definition.main.arn
  desired_count   = var.desired_count
  launch_type     = var.launch_type

  # Capacity Provider Strategy (if not using launch_type)
  dynamic "capacity_provider_strategy" {
    for_each = var.capacity_provider_strategy
    content {
      capacity_provider = capacity_provider_strategy.value.capacity_provider
      weight            = lookup(capacity_provider_strategy.value, "weight", null)
      base              = lookup(capacity_provider_strategy.value, "base", null)
    }
  }

  # Network Configuration
  network_configuration {
    subnets          = var.subnet_ids
    security_groups  = var.security_group_ids
    assign_public_ip = var.assign_public_ip
  }

  # Service Connect Configuration
  dynamic "service_connect_configuration" {
    for_each = var.enable_service_connect ? [1] : []
    content {
      enabled   = true
      namespace = var.service_connect_namespace_arn

      # Service configuration - defines how this service is exposed
      dynamic "service" {
        for_each = var.service_connect_services
        content {
          port_name      = service.value.port_name
          discovery_name = lookup(service.value, "discovery_name", var.service_name)

          # Client alias - how other services will call this service
          dynamic "client_alias" {
            for_each = lookup(service.value, "client_aliases", [])
            content {
              port     = client_alias.value.port
              dns_name = lookup(client_alias.value, "dns_name", service.value.discovery_name)
            }
          }

          # Timeout configuration
          dynamic "timeout" {
            for_each = lookup(service.value, "timeout", null) != null ? [service.value.timeout] : []
            content {
              idle_timeout_seconds        = lookup(timeout.value, "idle_timeout_seconds", null)
              per_request_timeout_seconds = lookup(timeout.value, "per_request_timeout_seconds", null)
            }
          }

          # TLS configuration
          dynamic "tls" {
            for_each = lookup(service.value, "tls", null) != null ? [service.value.tls] : []
            content {
              issuer_cert_authority {
                aws_pca_authority_arn = tls.value.issuer_cert_authority_arn
              }
              kms_key = lookup(tls.value, "kms_key", null)
              role_arn = lookup(tls.value, "role_arn", null)
            }
          }
        }
      }

      # Log configuration for Service Connect
      dynamic "log_configuration" {
        for_each = var.service_connect_log_configuration != null ? [var.service_connect_log_configuration] : []
        content {
          log_driver = log_configuration.value.log_driver
          options    = log_configuration.value.options
          secret_option {
            name       = lookup(log_configuration.value, "secret_name", null)
            value_from = lookup(log_configuration.value, "secret_value_from", null)
          }
        }
      }
    }
  }

  # Load Balancer Configuration
  dynamic "load_balancer" {
    for_each = var.load_balancers
    content {
      target_group_arn = lookup(load_balancer.value, "target_group_arn", null)
      container_name   = lookup(load_balancer.value, "container_name", var.container_name)
      container_port   = load_balancer.value.container_port
    }
  }

  # Service Registries (for traditional service discovery)
  dynamic "service_registries" {
    for_each = var.service_registries
    content {
      registry_arn   = service_registries.value.registry_arn
      port           = lookup(service_registries.value, "port", null)
      container_name = lookup(service_registries.value, "container_name", null)
      container_port = lookup(service_registries.value, "container_port", null)
    }
  }

  # Deployment Configuration
  deployment_maximum_percent         = var.deployment_maximum_percent
  deployment_minimum_healthy_percent = var.deployment_minimum_healthy_percent

  dynamic "deployment_circuit_breaker" {
    for_each = var.enable_deployment_circuit_breaker ? [1] : []
    content {
      enable   = true
      rollback = var.deployment_circuit_breaker_rollback
    }
  }

  # Deployment Controller
  dynamic "deployment_controller" {
    for_each = var.deployment_controller_type != null ? [1] : []
    content {
      type = var.deployment_controller_type
    }
  }

  # Enable ECS Exec
  enable_execute_command = var.enable_execute_command

  # Health Check Grace Period
  health_check_grace_period_seconds = var.health_check_grace_period_seconds

  # Placement Constraints
  dynamic "placement_constraints" {
    for_each = var.placement_constraints
    content {
      type       = placement_constraints.value.type
      expression = lookup(placement_constraints.value, "expression", null)
    }
  }

  # Ordered Placement Strategy
  dynamic "ordered_placement_strategy" {
    for_each = var.ordered_placement_strategy
    content {
      type  = ordered_placement_strategy.value.type
      field = lookup(ordered_placement_strategy.value, "field", null)
    }
  }

  # Propagate Tags
  propagate_tags = var.propagate_tags

  # Wait for steady state
  wait_for_steady_state = var.wait_for_steady_state

  # Force new deployment
  force_new_deployment = var.force_new_deployment

  tags = var.tags

  # Ignore task definition changes if using external deployment
  lifecycle {
    ignore_changes = var.ignore_task_definition_changes ? [task_definition] : []
  }

  depends_on = var.service_depends_on
}

# Auto Scaling Target
resource "aws_appautoscaling_target" "main" {
  count = var.enable_autoscaling ? 1 : 0

  max_capacity       = var.autoscaling_max_capacity
  min_capacity       = var.autoscaling_min_capacity
  resource_id        = "service/${var.cluster_name}/${aws_ecs_service.main.name}"
  scalable_dimension = "ecs:service:DesiredCount"
  service_namespace  = "ecs"
}

# Auto Scaling Policy - CPU
resource "aws_appautoscaling_policy" "cpu" {
  count = var.enable_autoscaling && var.autoscaling_cpu_target != null ? 1 : 0

  name               = "${var.service_name}-cpu-autoscaling"
  policy_type        = "TargetTrackingScaling"
  resource_id        = aws_appautoscaling_target.main[0].resource_id
  scalable_dimension = aws_appautoscaling_target.main[0].scalable_dimension
  service_namespace  = aws_appautoscaling_target.main[0].service_namespace

  target_tracking_scaling_policy_configuration {
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageCPUUtilization"
    }
    target_value       = var.autoscaling_cpu_target
    scale_in_cooldown  = var.autoscaling_scale_in_cooldown
    scale_out_cooldown = var.autoscaling_scale_out_cooldown
  }
}

# Auto Scaling Policy - Memory
resource "aws_appautoscaling_policy" "memory" {
  count = var.enable_autoscaling && var.autoscaling_memory_target != null ? 1 : 0

  name               = "${var.service_name}-memory-autoscaling"
  policy_type        = "TargetTrackingScaling"
  resource_id        = aws_appautoscaling_target.main[0].resource_id
  scalable_dimension = aws_appautoscaling_target.main[0].scalable_dimension
  service_namespace  = aws_appautoscaling_target.main[0].service_namespace

  target_tracking_scaling_policy_configuration {
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageMemoryUtilization"
    }
    target_value       = var.autoscaling_memory_target
    scale_in_cooldown  = var.autoscaling_scale_in_cooldown
    scale_out_cooldown = var.autoscaling_scale_out_cooldown
  }
}

# Auto Scaling Policy - Request Count (ALB)
resource "aws_appautoscaling_policy" "request_count" {
  count = var.enable_autoscaling && var.autoscaling_request_count_target != null ? 1 : 0

  name               = "${var.service_name}-request-count-autoscaling"
  policy_type        = "TargetTrackingScaling"
  resource_id        = aws_appautoscaling_target.main[0].resource_id
  scalable_dimension = aws_appautoscaling_target.main[0].scalable_dimension
  service_namespace  = aws_appautoscaling_target.main[0].service_namespace

  target_tracking_scaling_policy_configuration {
    predefined_metric_specification {
      predefined_metric_type = "ALBRequestCountPerTarget"
      resource_label         = var.autoscaling_alb_resource_label
    }
    target_value       = var.autoscaling_request_count_target
    scale_in_cooldown  = var.autoscaling_scale_in_cooldown
    scale_out_cooldown = var.autoscaling_scale_out_cooldown
  }
}

data "aws_region" "current" {}
