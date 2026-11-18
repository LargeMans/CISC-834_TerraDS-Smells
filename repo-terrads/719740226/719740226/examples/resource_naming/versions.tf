terraform {
  required_version = "~> 1.0"
  required_providers {
    azurecaf = {
      source  = "aztfmod/azurecaf"
      version = "~> 1.2"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "4.21.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
  }
}