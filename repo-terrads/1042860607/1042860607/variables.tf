variable "tenable_access_key" {
  description = "Tenable.io access key for API authentication. Automatically loaded from .env file."
  type        = string
  sensitive   = true
  default     = ""
}

variable "tenable_secret_key" {
  description = "Tenable.io secret key for API authentication. Automatically loaded from .env file."
  type        = string
  sensitive   = true
  default     = ""
}

variable "tenable_api_url" {
  description = "Tenable API URL (defaults to cloud.tenable.com). Can be set via TF_VAR_tenable_api_url environment variable."
  type        = string
  default     = "https://cloud.tenable.com"
}

variable "scan_configurations" {
  description = "Map of scan configurations. Key is the scan identifier, value is the scan configuration."
  type = map(object({
    name        = string
    description = optional(string, "")
    targets     = list(string)
    template_id = optional(string)
    owner_id    = optional(string)
    enabled     = optional(bool, true)
    
    schedule = optional(object({
      enabled   = optional(bool, false)
      rrule     = optional(string)
      starttime = optional(string)
      timezone  = optional(string, "UTC")
      launch    = optional(string)
    }), {})
    
    launch_settings = optional(object({
      auto_launch        = optional(bool, false)
      wait_for_completion = optional(bool, false)
    }), {})
    
    scan_policy = optional(object({
      crawl_depth             = optional(number, 3)
      max_pages              = optional(number, 1000)
      authentication_enabled = optional(bool, false)
      authentication_type    = optional(string, "form")
      username               = optional(string)
      password               = optional(string)
      login_url             = optional(string)
      logout_url            = optional(string)
      custom_headers        = optional(map(string), {})
      user_agent            = optional(string)
      follow_redirects      = optional(bool, true)
      session_timeout       = optional(number, 300)
    }), {})
    
    notification_settings = optional(object({
      enabled         = optional(bool, false)
      email_addresses = optional(list(string), [])
      webhook_url     = optional(string)
    }), {})
    
    tags = optional(map(string), {})
  }))
  
  validation {
    condition = alltrue([
      for scan_key, scan in var.scan_configurations : length(scan.targets) > 0 && length(scan.targets) <= 1000
    ])
    error_message = "Each scan must have between 1 and 1000 targets."
  }
  
  validation {
    condition = alltrue([
      for scan_key, scan in var.scan_configurations : 
      try(scan.schedule.enabled, false) == false || (
        try(scan.schedule.rrule, "") != "" && 
        try(scan.schedule.starttime, "") != "" &&
        try(scan.schedule.launch, "") != ""
      )
    ])
    error_message = "When schedule is enabled, rrule, starttime, and launch must all be specified."
  }
}

variable "force_sync" {
  description = "Set to current timestamp to force sync with remote Tenable state and detect drift. Example: terraform apply -var='force_sync=2024-01-15T10:30:00Z'"
  type        = string
  default     = ""
}