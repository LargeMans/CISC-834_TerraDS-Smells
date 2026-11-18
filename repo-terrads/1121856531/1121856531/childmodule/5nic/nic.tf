resource "azurerm_network_interface" "nic" {
    for_each = var.nic_child
  name                = each.value.nic_name
  location            = each.value.location
  resource_group_name = each.value.rg_name

  dynamic "ip_configuration" {

    for_each = each.value.ip_configuration
    content {
      name                          = ip_configuration.value.name
    subnet_id                     = data.azurerm_subnet.subnet_data[each.key].id
    private_ip_address_allocation = ip_configuration.value.private_ip_address_allocation
    }
    
  }
}

data "azurerm_subnet" "subnet_data" {
  for_each = var.nic_child
  name                 = each.value.subnet_data_name
  virtual_network_name = each.value.vnet_name
  resource_group_name  = each.value.rg_name
}