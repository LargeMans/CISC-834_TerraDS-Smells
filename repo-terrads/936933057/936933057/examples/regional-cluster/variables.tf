variable name                {}
variable vpc_presets         { type = map }
variable tags                { type = map }

variable dns_zone            {}
variable is_private_zone     {}

variable docdb_identifier    {}
variable engine              {}
variable engine_version      {}
variable kms_key_alias       {}
variable allowed_cidr_blocks {}
variable instance_class      {}
variable instances           {}
variable enable_performance_insights            {}
variable enabled_cloudwatch_logs_exports        {}
variable create_cloudwatch_log_group            {}
variable cloudwatch_log_group_retention_in_days {}
variable cloudwatch_log_group_kms_key_id        {}
variable db_cluster_parameter_group_family      {}
variable db_cluster_parameter_group_parameters  {}