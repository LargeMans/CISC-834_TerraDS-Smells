terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "4.32.0"
    }
  }

}

provider "azurerm" {
  features {}
  subscription_id = "af6aa2e9-539c-4948-b07c-d9aef5cc7c92"

}
