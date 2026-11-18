#module "subnet_local" {
#  source              = "../../"
#  name                = "app"
#  resource_group_name = "rg-opentofu-demo-local"
#  vnet_name           = "example-vnet-local"
#  address_prefix      = "10.30.1.0/24"
#  service_endpoints   = ["Microsoft.Storage"]
#  delegations = [
#    {
#      name   = "aks-agentpool-delegation"
#      service = "Microsoft.ContainerService/managedClusters"
#    }
#  ]
#}

#Remote
module "subnet_remote" {
  source              = "git@github.com:DevOpsIaCLabs/iac-azurerm-subnet.git"
  name                = "app"
  resource_group_name = "rg-opentofu-demo-remote"
  vnet_name           = "example-vnet-remote"
  address_prefix      = "10.30.1.0/24"
  service_endpoints   = ["Microsoft.Storage"]
  delegations = [
    {
      name    = "aks-agentpool-delegation"
      service = "Microsoft.ContainerService/managedClusters"
    }
  ]
}