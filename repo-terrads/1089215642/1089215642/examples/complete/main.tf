terraform {
  required_version = ">= 1.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# Data source for availability zones
data "aws_availability_zones" "available" {
  state = "available"
}

# Module 1: ECS Infrastructure
# Creates VPC, ECS cluster, IAM roles, and security groups
module "ecs_infrastructure" {
  source = "../../modules/ecs-infrastructure"

  name         = var.project_name
  cluster_name = "${var.project_name}-cluster"

  # VPC Configuration
  create_vpc         = true
  vpc_cidr           = var.vpc_cidr
  availability_zones = slice(data.aws_availability_zones.available.names, 0, 3)
  enable_nat_gateway = true

  # ECS Configuration
  enable_container_insights = true
  capacity_providers        = ["FARGATE", "FARGATE_SPOT"]

  default_capacity_provider_strategy = [
    {
      capacity_provider = "FARGATE"
      weight            = 1
      base              = 1
    }
  ]

  # CloudWatch Configuration
  log_retention_in_days = var.log_retention_in_days

  # Security Groups
  create_alb_security_group = true

  tags = var.tags
}

# Module 2: ECS Service Connect
# Creates Service Connect namespace and configuration
module "service_connect" {
  source = "../../modules/ecs-service-connect"

  namespace_name        = "${var.project_name}.local"
  namespace_description = "Service Connect namespace for ${var.project_name}"
  vpc_id                = module.ecs_infrastructure.vpc_id

  create_http_namespace      = true
  create_service_connect_role = true
  log_retention_in_days      = var.log_retention_in_days

  # Pre-create service discovery services (optional)
  service_discovery_services = {
    "frontend" = {
      dns_ttl           = 60
      dns_type          = "A"
      routing_policy    = "MULTIVALUE"
      failure_threshold = 1
    }
    "backend" = {
      dns_ttl           = 60
      dns_type          = "A"
      routing_policy    = "MULTIVALUE"
      failure_threshold = 1
    }
    "api" = {
      dns_ttl           = 60
      dns_type          = "A"
      routing_policy    = "MULTIVALUE"
      failure_threshold = 1
    }
  }

  tags = var.tags
}

# Module 3a: Backend Application
# Backend API service that processes requests
module "backend_service" {
  source = "../../modules/ecs-application"

  # Service Configuration
  service_name = "${var.project_name}-backend"
  cluster_id   = module.ecs_infrastructure.cluster_id
  cluster_name = module.ecs_infrastructure.cluster_name

  desired_count = var.backend_desired_count
  launch_type   = "FARGATE"

  # Task Configuration
  task_cpu    = "512"
  task_memory = "1024"

  execution_role_arn = module.ecs_infrastructure.ecs_task_execution_role_arn
  task_role_arn      = module.ecs_infrastructure.ecs_task_role_arn

  # Container Configuration
  container_name  = "backend"
  container_image = var.backend_image
  container_cpu   = 512
  container_memory = 1024

  # Port mappings with named ports for Service Connect
  container_ports = [
    {
      name           = "http"
      container_port = 8080
      protocol       = "tcp"
      app_protocol   = "http"
    }
  ]

  environment_variables = {
    ENVIRONMENT     = var.environment
    LOG_LEVEL       = "info"
    SERVICE_NAME    = "backend"
    PORT            = "8080"
  }

  # Container health check
  container_health_check = {
    command     = ["CMD-SHELL", "curl -f http://localhost:8080/health || exit 1"]
    interval    = 30
    timeout     = 5
    retries     = 3
    start_period = 60
  }

  # Network Configuration
  subnet_ids         = module.ecs_infrastructure.private_subnet_ids
  security_group_ids = [module.ecs_infrastructure.ecs_tasks_security_group_id]
  assign_public_ip   = false

  # Service Connect Configuration
  enable_service_connect      = true
  service_connect_namespace_arn = module.service_connect.namespace_arn

  service_connect_services = [
    {
      port_name      = "http"
      discovery_name = "backend"
      client_aliases = [
        {
          port     = 8080
          dns_name = "backend"
        }
      ]
      timeout = {
        idle_timeout_seconds        = 60
        per_request_timeout_seconds = 30
      }
    }
  ]

  service_connect_log_configuration = {
    log_driver = "awslogs"
    options = {
      "awslogs-group"         = module.service_connect.service_connect_log_group_name
      "awslogs-region"        = var.aws_region
      "awslogs-stream-prefix" = "backend"
    }
  }

  # CloudWatch Logs
  cloudwatch_log_group_name = module.ecs_infrastructure.cloudwatch_log_group_name

  # Auto Scaling
  enable_autoscaling       = true
  autoscaling_min_capacity = var.backend_desired_count
  autoscaling_max_capacity = var.backend_max_count
  autoscaling_cpu_target   = 70
  autoscaling_memory_target = 80

  # Deployment Configuration
  enable_deployment_circuit_breaker    = true
  deployment_circuit_breaker_rollback = true
  enable_execute_command               = var.enable_ecs_exec

  tags = merge(
    var.tags,
    {
      Service = "backend"
    }
  )
}

# Module 3b: API Service
# Another backend service that backend can call
module "api_service" {
  source = "../../modules/ecs-application"

  # Service Configuration
  service_name = "${var.project_name}-api"
  cluster_id   = module.ecs_infrastructure.cluster_id
  cluster_name = module.ecs_infrastructure.cluster_name

  desired_count = var.api_desired_count
  launch_type   = "FARGATE"

  # Task Configuration
  task_cpu    = "256"
  task_memory = "512"

  execution_role_arn = module.ecs_infrastructure.ecs_task_execution_role_arn
  task_role_arn      = module.ecs_infrastructure.ecs_task_role_arn

  # Container Configuration
  container_name  = "api"
  container_image = var.api_image
  container_cpu   = 256
  container_memory = 512

  container_ports = [
    {
      name           = "http"
      container_port = 9090
      protocol       = "tcp"
      app_protocol   = "http"
    }
  ]

  environment_variables = {
    ENVIRONMENT  = var.environment
    LOG_LEVEL    = "info"
    SERVICE_NAME = "api"
    PORT         = "9090"
  }

  container_health_check = {
    command     = ["CMD-SHELL", "curl -f http://localhost:9090/health || exit 1"]
    interval    = 30
    timeout     = 5
    retries     = 3
    start_period = 60
  }

  # Network Configuration
  subnet_ids         = module.ecs_infrastructure.private_subnet_ids
  security_group_ids = [module.ecs_infrastructure.ecs_tasks_security_group_id]
  assign_public_ip   = false

  # Service Connect Configuration
  enable_service_connect      = true
  service_connect_namespace_arn = module.service_connect.namespace_arn

  service_connect_services = [
    {
      port_name      = "http"
      discovery_name = "api"
      client_aliases = [
        {
          port     = 9090
          dns_name = "api"
        }
      ]
      timeout = {
        idle_timeout_seconds        = 60
        per_request_timeout_seconds = 15
      }
    }
  ]

  service_connect_log_configuration = {
    log_driver = "awslogs"
    options = {
      "awslogs-group"         = module.service_connect.service_connect_log_group_name
      "awslogs-region"        = var.aws_region
      "awslogs-stream-prefix" = "api"
    }
  }

  cloudwatch_log_group_name = module.ecs_infrastructure.cloudwatch_log_group_name

  # Auto Scaling
  enable_autoscaling       = true
  autoscaling_min_capacity = var.api_desired_count
  autoscaling_max_capacity = var.api_max_count
  autoscaling_cpu_target   = 70

  enable_deployment_circuit_breaker    = true
  deployment_circuit_breaker_rollback = true
  enable_execute_command               = var.enable_ecs_exec

  tags = merge(
    var.tags,
    {
      Service = "api"
    }
  )
}

# Application Load Balancer for Frontend
resource "aws_lb" "frontend" {
  name               = "${var.project_name}-frontend-alb"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [module.ecs_infrastructure.alb_security_group_id]
  subnets            = module.ecs_infrastructure.public_subnet_ids

  enable_deletion_protection = false
  enable_http2               = true

  tags = merge(
    var.tags,
    {
      Name = "${var.project_name}-frontend-alb"
    }
  )
}

resource "aws_lb_target_group" "frontend" {
  name        = "${var.project_name}-frontend-tg"
  port        = 3000
  protocol    = "HTTP"
  vpc_id      = module.ecs_infrastructure.vpc_id
  target_type = "ip"

  health_check {
    enabled             = true
    healthy_threshold   = 2
    interval            = 30
    matcher             = "200"
    path                = "/health"
    port                = "traffic-port"
    protocol            = "HTTP"
    timeout             = 5
    unhealthy_threshold = 3
  }

  deregistration_delay = 30

  tags = merge(
    var.tags,
    {
      Name = "${var.project_name}-frontend-tg"
    }
  )
}

resource "aws_lb_listener" "frontend" {
  load_balancer_arn = aws_lb.frontend.arn
  port              = "80"
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.frontend.arn
  }
}

# Module 3c: Frontend Application
# Frontend service that calls backend via Service Connect
module "frontend_service" {
  source = "../../modules/ecs-application"

  # Service Configuration
  service_name = "${var.project_name}-frontend"
  cluster_id   = module.ecs_infrastructure.cluster_id
  cluster_name = module.ecs_infrastructure.cluster_name

  desired_count = var.frontend_desired_count

  # Use capacity provider strategy for cost optimization
  capacity_provider_strategy = [
    {
      capacity_provider = "FARGATE"
      weight            = 1
      base              = 1
    },
    {
      capacity_provider = "FARGATE_SPOT"
      weight            = 3
      base              = 0
    }
  ]

  # Task Configuration
  task_cpu    = "512"
  task_memory = "1024"

  execution_role_arn = module.ecs_infrastructure.ecs_task_execution_role_arn
  task_role_arn      = module.ecs_infrastructure.ecs_task_role_arn

  # Container Configuration
  container_name  = "frontend"
  container_image = var.frontend_image
  container_cpu   = 512
  container_memory = 1024

  container_ports = [
    {
      name           = "http"
      container_port = 3000
      protocol       = "tcp"
      app_protocol   = "http"
    }
  ]

  # Environment variables - Service Connect enables simple service-to-service communication
  environment_variables = {
    ENVIRONMENT     = var.environment
    LOG_LEVEL       = "info"
    SERVICE_NAME    = "frontend"
    PORT            = "3000"
    # Service Connect DNS names for inter-service communication
    BACKEND_URL     = "http://backend:8080"
    API_URL         = "http://api:9090"
  }

  container_health_check = {
    command     = ["CMD-SHELL", "curl -f http://localhost:3000/health || exit 1"]
    interval    = 30
    timeout     = 5
    retries     = 3
    start_period = 60
  }

  # Network Configuration
  subnet_ids         = module.ecs_infrastructure.private_subnet_ids
  security_group_ids = [module.ecs_infrastructure.ecs_tasks_security_group_id]
  assign_public_ip   = false

  # Service Connect Configuration
  enable_service_connect      = true
  service_connect_namespace_arn = module.service_connect.namespace_arn

  service_connect_services = [
    {
      port_name      = "http"
      discovery_name = "frontend"
      client_aliases = [
        {
          port     = 3000
          dns_name = "frontend"
        }
      ]
      timeout = {
        idle_timeout_seconds        = 300
        per_request_timeout_seconds = 60
      }
    }
  ]

  service_connect_log_configuration = {
    log_driver = "awslogs"
    options = {
      "awslogs-group"         = module.service_connect.service_connect_log_group_name
      "awslogs-region"        = var.aws_region
      "awslogs-stream-prefix" = "frontend"
    }
  }

  # Load Balancer Configuration
  load_balancers = [
    {
      target_group_arn = aws_lb_target_group.frontend.arn
      container_name   = "frontend"
      container_port   = 3000
    }
  ]

  health_check_grace_period_seconds = 60

  cloudwatch_log_group_name = module.ecs_infrastructure.cloudwatch_log_group_name

  # Auto Scaling
  enable_autoscaling          = true
  autoscaling_min_capacity    = var.frontend_desired_count
  autoscaling_max_capacity    = var.frontend_max_count
  autoscaling_cpu_target      = 60
  autoscaling_memory_target   = 70
  autoscaling_request_count_target = 1000
  autoscaling_alb_resource_label   = "${aws_lb.frontend.arn_suffix}/${aws_lb_target_group.frontend.arn_suffix}"

  # Deployment Configuration
  enable_deployment_circuit_breaker    = true
  deployment_circuit_breaker_rollback = true
  enable_execute_command               = var.enable_ecs_exec

  # Wait for ALB to be created
  service_depends_on = [aws_lb_listener.frontend]

  tags = merge(
    var.tags,
    {
      Service = "frontend"
    }
  )
}
