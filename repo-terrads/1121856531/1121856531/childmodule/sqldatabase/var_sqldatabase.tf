variable "sql_database_child" {

  type = map(object({
    sql_db_name  = string
    server_id    = string
    collation    = string
    license_type = string
    max_size_gb  = number
    sku_name     = string
    enclave_type = string
    tags         = map(string)
  }))

}
