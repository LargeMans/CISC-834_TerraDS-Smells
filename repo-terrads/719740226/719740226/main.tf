resource "random_id" "this" {

  keepers = {
    key             = var.name
    subscription_id = var.subscription_id
    tenant_id       = var.tenant_id
    client_id       = var.client_id
    location        = var.location
  }
  byte_length = var.byte_length
}

resource "azurecaf_name" "this" {
  name          = random_id.this.hex
  resource_type = var.resource_type
  prefixes      = var.prefixes
  suffixes      = var.suffixes
  random_length = var.random_length
  random_seed   = var.random_seed
  separator     = var.separator
  use_slug      = var.use_slug
}