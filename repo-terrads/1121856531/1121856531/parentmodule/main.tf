module "rg" {
  source   = "../childmodule/1rg"
  rg_child = var.rg_parent
}

module "nsg" {
  depends_on = [module.rg]
  source     = "../childmodule/2nsg"
  nsg_child  = var.nsg_parent

}

module "vnet" {
  depends_on = [module.nsg]
  source     = "../childmodule/3vnet"
  vnet_child = var.vnet_parent

}

module "subnet" {
  depends_on   = [module.vnet]
  source       = "../childmodule/4subnet"
  subnet_child = var.subnet_parent

}

module "nic" {
  depends_on = [module.subnet]
  source     = "../childmodule/5nic"
  nic_child  = var.nic_parent

}

module "pip" {

  depends_on = [module.nic]
  source     = "../childmodule/6pip"

  pip_child = var.pip_parent

}

module "vm" {

  depends_on = [module.pip]

  source   = "../childmodule/7vm"
  vm_child = var.vm_parent

}



module "storage" {

  depends_on    = [module.rg]
  source        = "../childmodule/8storage"
  storage_child = var.storage_parent

}

module "sqlserver" {
  depends_on = [ module.rg ]
  source = "../childmodule/9sqlserver"
  sqlserver_child = var.sqlserver_parent
  
}

module "sqldatabase" {
  depends_on = [ module.sqlserver ]

  source = "../childmodule/sqldatabase"
  sql_database_child = var.sqldatabase_parent
}
