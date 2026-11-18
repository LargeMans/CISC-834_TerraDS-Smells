locals {

  resources = {
    rg = {
      name          = "example"
      resource_type = "azurerm_resource_group"
      location      = "uksouth"
    }
  }
}

module "naming" {
  for_each = local.resources

  source = "../.."

  name            = each.value.name
  resource_type   = each.value.resource_type
  subscription_id = data.azurerm_client_config.this.subscription_id
  tenant_id       = data.azurerm_client_config.this.tenant_id
  location        = each.value.location
  byte_length     = 10
}