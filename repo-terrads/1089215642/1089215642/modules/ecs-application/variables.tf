# Service Configuration
variable "service_name" {
  description = "Name of the ECS service"
  type        = string
}

variable "cluster_id" {
  description = "ID of the ECS cluster"
  type        = string
}

variable "cluster_name" {
  description = "Name of the ECS cluster"
  type        = string
}

variable "desired_count" {
  description = "Desired number of tasks"
  type        = number
  default     = 1
}

variable "launch_type" {
  description = "Launch type for the service (FARGATE, EC2)"
  type        = string
  default     = "FARGATE"
}

variable "capacity_provider_strategy" {
  description = "Capacity provider strategy for the service"
  type = list(object({
    capacity_provider = string
    weight            = optional(number)
    base              = optional(number)
  }))
  default = []
}

# Task Definition Configuration
variable "task_cpu" {
  description = "CPU units for the task"
  type        = string
  default     = "256"
}

variable "task_memory" {
  description = "Memory for the task in MB"
  type        = string
  default     = "512"
}

variable "requires_compatibilities" {
  description = "Set of launch types required by the task"
  type        = list(string)
  default     = ["FARGATE"]
}

variable "execution_role_arn" {
  description = "ARN of the task execution role"
  type        = string
}

variable "task_role_arn" {
  description = "ARN of the task role"
  type        = string
}

# Container Configuration
variable "container_name" {
  description = "Name of the container"
  type        = string
}

variable "container_image" {
  description = "Docker image for the container"
  type        = string
}

variable "container_cpu" {
  description = "CPU units for the container"
  type        = number
  default     = 256
}

variable "container_memory" {
  description = "Memory for the container in MB"
  type        = number
  default     = 512
}

variable "container_ports" {
  description = "List of port mappings for the container"
  type = list(object({
    name           = string
    container_port = number
    protocol       = optional(string, "tcp")
    app_protocol   = optional(string, "http")
  }))
  default = []
}

variable "environment_variables" {
  description = "Environment variables for the container"
  type        = map(string)
  default     = {}
}

variable "secrets" {
  description = "Secrets for the container"
  type = list(object({
    name      = string
    value_from = string
  }))
  default = []
}

variable "container_health_check" {
  description = "Health check configuration for the container"
  type = object({
    command     = list(string)
    interval    = optional(number, 30)
    timeout     = optional(number, 5)
    retries     = optional(number, 3)
    start_period = optional(number, 0)
  })
  default = null
}

variable "container_depends_on" {
  description = "Container dependencies"
  type = list(object({
    containerName = string
    condition     = string
  }))
  default = []
}

variable "mount_points" {
  description = "Mount points for the container"
  type = list(object({
    sourceVolume  = string
    containerPath = string
    readOnly      = optional(bool, false)
  }))
  default = []
}

variable "volumes_from" {
  description = "Volumes from other containers"
  type = list(object({
    sourceContainer = string
    readOnly        = optional(bool, false)
  }))
  default = []
}

variable "ulimits" {
  description = "Ulimits for the container"
  type = list(object({
    name      = string
    softLimit = number
    hardLimit = number
  }))
  default = []
}

variable "linux_parameters" {
  description = "Linux-specific options for the container"
  type        = any
  default     = null
}

variable "docker_labels" {
  description = "Docker labels for the container"
  type        = map(string)
  default     = {}
}

variable "system_controls" {
  description = "System controls for the container"
  type = list(object({
    namespace = string
    value     = string
  }))
  default = []
}

variable "firelens_configuration" {
  description = "FireLens configuration for the container"
  type        = any
  default     = null
}

variable "additional_containers" {
  description = "Additional sidecar containers"
  type        = list(any)
  default     = []
}

# Volume Configuration
variable "volumes" {
  description = "Task volumes"
  type        = list(any)
  default     = []
}

variable "ephemeral_storage_size_gib" {
  description = "Ephemeral storage size in GiB"
  type        = number
  default     = null
}

variable "runtime_platform" {
  description = "Runtime platform configuration"
  type = object({
    operating_system_family = optional(string, "LINUX")
    cpu_architecture        = optional(string, "X86_64")
  })
  default = null
}

# Network Configuration
variable "subnet_ids" {
  description = "List of subnet IDs for the service"
  type        = list(string)
}

variable "security_group_ids" {
  description = "List of security group IDs for the service"
  type        = list(string)
}

variable "assign_public_ip" {
  description = "Assign public IP to tasks"
  type        = bool
  default     = false
}

# Service Connect Configuration
variable "enable_service_connect" {
  description = "Enable Service Connect for the service"
  type        = bool
  default     = false
}

variable "service_connect_namespace_arn" {
  description = "ARN of the Service Connect namespace"
  type        = string
  default     = ""
}

variable "service_connect_services" {
  description = "Service Connect service configurations"
  type = list(object({
    port_name      = string
    discovery_name = optional(string)
    client_aliases = optional(list(object({
      port     = number
      dns_name = optional(string)
    })), [])
    timeout = optional(object({
      idle_timeout_seconds        = optional(number)
      per_request_timeout_seconds = optional(number)
    }))
    tls = optional(object({
      issuer_cert_authority_arn = string
      kms_key                   = optional(string)
      role_arn                  = optional(string)
    }))
  }))
  default = []
}

variable "service_connect_log_configuration" {
  description = "Log configuration for Service Connect"
  type = object({
    log_driver        = string
    options           = map(string)
    secret_name       = optional(string)
    secret_value_from = optional(string)
  })
  default = null
}

# Load Balancer Configuration
variable "load_balancers" {
  description = "Load balancer configurations"
  type = list(object({
    target_group_arn = string
    container_name   = optional(string)
    container_port   = number
  }))
  default = []
}

# Service Registries
variable "service_registries" {
  description = "Service registry configurations"
  type = list(object({
    registry_arn   = string
    port           = optional(number)
    container_name = optional(string)
    container_port = optional(number)
  }))
  default = []
}

# Deployment Configuration
variable "deployment_maximum_percent" {
  description = "Upper limit on tasks during deployment"
  type        = number
  default     = 200
}

variable "deployment_minimum_healthy_percent" {
  description = "Lower limit on tasks during deployment"
  type        = number
  default     = 100
}

variable "enable_deployment_circuit_breaker" {
  description = "Enable deployment circuit breaker"
  type        = bool
  default     = true
}

variable "deployment_circuit_breaker_rollback" {
  description = "Enable automatic rollback on deployment failure"
  type        = bool
  default     = true
}

variable "deployment_controller_type" {
  description = "Deployment controller type (ECS, CODE_DEPLOY, EXTERNAL)"
  type        = string
  default     = null
}

# ECS Exec
variable "enable_execute_command" {
  description = "Enable ECS Exec for debugging"
  type        = bool
  default     = false
}

# Health Check
variable "health_check_grace_period_seconds" {
  description = "Health check grace period in seconds"
  type        = number
  default     = null
}

# Placement
variable "placement_constraints" {
  description = "Placement constraints for tasks"
  type = list(object({
    type       = string
    expression = optional(string)
  }))
  default = []
}

variable "ordered_placement_strategy" {
  description = "Ordered placement strategy for tasks"
  type = list(object({
    type  = string
    field = optional(string)
  }))
  default = []
}

# Auto Scaling Configuration
variable "enable_autoscaling" {
  description = "Enable auto scaling for the service"
  type        = bool
  default     = false
}

variable "autoscaling_min_capacity" {
  description = "Minimum number of tasks"
  type        = number
  default     = 1
}

variable "autoscaling_max_capacity" {
  description = "Maximum number of tasks"
  type        = number
  default     = 10
}

variable "autoscaling_cpu_target" {
  description = "Target CPU utilization percentage"
  type        = number
  default     = null
}

variable "autoscaling_memory_target" {
  description = "Target memory utilization percentage"
  type        = number
  default     = null
}

variable "autoscaling_request_count_target" {
  description = "Target request count per target"
  type        = number
  default     = null
}

variable "autoscaling_alb_resource_label" {
  description = "ALB resource label for request count scaling"
  type        = string
  default     = null
}

variable "autoscaling_scale_in_cooldown" {
  description = "Scale in cooldown period in seconds"
  type        = number
  default     = 300
}

variable "autoscaling_scale_out_cooldown" {
  description = "Scale out cooldown period in seconds"
  type        = number
  default     = 60
}

# CloudWatch Logs
variable "cloudwatch_log_group_name" {
  description = "Name of the CloudWatch log group"
  type        = string
}

# Tags
variable "tags" {
  description = "Tags for resources"
  type        = map(string)
  default     = {}
}

# Lifecycle
variable "propagate_tags" {
  description = "Propagate tags from service to tasks (SERVICE, TASK_DEFINITION)"
  type        = string
  default     = null
}

variable "wait_for_steady_state" {
  description = "Wait for service to reach steady state"
  type        = bool
  default     = false
}

variable "force_new_deployment" {
  description = "Force new deployment"
  type        = bool
  default     = false
}

variable "ignore_task_definition_changes" {
  description = "Ignore task definition changes in lifecycle"
  type        = bool
  default     = false
}

variable "service_depends_on" {
  description = "Service dependencies"
  type        = list(any)
  default     = []
}
