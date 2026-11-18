## Variables - modules/rds/variables.tf
variable "allocated_storage" {
description = "creating a storage for the db"
default = 10
type = string
}
variable "db_name" {
    description = "data base name"
    default = " mydb"
    type = string
  
}
variable "engine_version" {
    description = "engine_version"
  default = "5.7"
  type = string
}
variable "instance_class" {
    description = " instance class type "
    default = "db.t3.micro"
    type = string
  
}
variable "username" {
    description = "name of the user"
    default = "foo"
    type = string
  
}
variable "password" {
    description = "name of the password"
    default = "foobarbaz"
    type = string

  
}
variable "parameter_group_name" {
    description = "name of group"
    default = "string"
    type = string
  
}
variable "backup_retention_period" {
    description = "back up numbers"
  default = 0
}
variable "identifier" {
    description = "identity of the team"
    default = "dev-database"
  
}