variable "storage_child" {
    type = map(object({
      stg_name = string
      rg_name =string
      location =string
      account_replication_type =string
      account_tier = string
      tags =map(string)
    }))
  
}