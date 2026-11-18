variable "nic_child" {
    type = map(object({
      nic_name = string
      location            = string
  rg_name = string
  vnet_name = string
  subnet_data_name = string
ip_configuration = map(object({
  name = string
  private_ip_address_allocation = string
}))

    }))
  
}