# Terraform version
terraform {
  required_version = ">=1.6.6"
}

terraform {
  required_version = ">=1.7.4"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">=3.87.0"
    }
    random = {
      source  = "hashicorp/random"
      version = ">=3.6.0"
    }
    null = {
      source  = "hashicorp/null"
      version = ">= 3.2.2"
    }
  }
}
