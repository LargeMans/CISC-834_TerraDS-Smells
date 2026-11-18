variable "name" {
  description = "The resource name; this is something that uniquely identifies the resource that's names is beng generated"
  type        = string
  validation {
    condition     = var.name != null || length(var.name) > 0
    error_message = "Please pass a string; the name cannot be empty or null"
  }
}

variable "resource_type" {
  description = "The azure resource type as defined here - https://registry.terraform.io/providers/aztfmod/azurecaf/1.2.28/docs/resources/azurecaf_name#resource-types"
  type        = string
  validation {
    condition     = var.resource_type != null || length(var.resource_type) > 0
    error_message = "Please pass a string; the resource_type cannot be empty or null"
  }
}

variable "subscription_id" {
  description = "The subscription id where the resource will reside; helps with the resource name uniqueness"
  type        = string
  validation {
    condition     = can(regex("^[a-fA-F0-9]{8}-([a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}$", var.subscription_id))
    error_message = "Please provide the subscription id as a guid"
  }
}

variable "tenant_id" {
  description = "The tenant id where the resource will reside; helps with the resource name uniqueness"
  type        = string
  validation {
    condition     = can(regex("^[a-fA-F0-9]{8}-([a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}$", var.tenant_id))
    error_message = "Please provide the tenant id as a guid"
  }
}

variable "client_id" {
  description = "The client id of the user or service principal generating the resource name; useful for dev or sandbox environments"
  default     = null
  type        = string
  validation {
    condition     = var.client_id == null || can(regex("^[a-fA-F0-9]{8}-([a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}$", var.client_id))
    error_message = "Please provide the client id as a guid"
  }
}

variable "location" {
  description = "The location a.k.a Azure Region the resource will reside; helps with the resource name uniqueness"
  type        = string
}

variable "byte_length" {
  description = "The number of random bytes to produce from the resource name string - default is 2"
  default     = 2
  type        = number
  validation {
    condition     = var.byte_length > 0 && var.byte_length <= 12
    error_message = "Please provide a value between 1 and 12"
  }
}

variable "prefixes" {
  description = "Any prefixes to add to the start of the name"
  default     = null
  type        = list(string)
}

variable "suffixes" {
  description = "Any suffixes to add to the end of the name"
  default     = null
  type        = list(string)
}

variable "random_length" {
  description = "Additional characters to pad out the resource name but stay compliant"
  default     = 0
  type        = number
}

variable "random_seed" {
  description = "Uses unix time by default"
  default     = 0
  type        = number
}

variable "separator" {
  description = "The separation character"
  default     = "-"
  type        = string
  validation {
    condition     = can(regex("[.-]", var.separator))
    error_message = "The separator can only be a hyphen or period"
  }
}

variable "use_slug" {
  description = "Should the resource identifer be prefixed to the name?"
  default     = true
  type        = bool
}