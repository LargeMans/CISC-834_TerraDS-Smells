variable "namespace_name" {
  description = "Name of the Service Connect namespace"
  type        = string
}

variable "namespace_description" {
  description = "Description of the Service Connect namespace"
  type        = string
  default     = "ECS Service Connect namespace"
}

variable "vpc_id" {
  description = "VPC ID where the namespace will be created"
  type        = string
}

variable "tags" {
  description = "A map of tags to add to all resources"
  type        = map(string)
  default     = {}
}

variable "create_http_namespace" {
  description = "Whether to create an HTTP namespace for Service Connect"
  type        = bool
  default     = true
}

variable "log_retention_in_days" {
  description = "Number of days to retain Service Connect logs in CloudWatch"
  type        = number
  default     = 30
}

variable "create_service_connect_role" {
  description = "Whether to create a dedicated IAM role for Service Connect"
  type        = bool
  default     = false
}

variable "service_discovery_services" {
  description = "Map of service discovery services to create"
  type = map(object({
    dns_ttl           = optional(number, 60)
    dns_type          = optional(string, "A")
    routing_policy    = optional(string, "MULTIVALUE")
    failure_threshold = optional(number, 1)
  }))
  default = {}
}

variable "enable_service_connect_defaults" {
  description = "Enable default Service Connect configuration"
  type        = bool
  default     = true
}
