"""What a rater sees for each Terraform-specific rule on the labelling page (scripts/make_tf_oracle.py).

One entry per rule that can flag an explicit insecure setting: a title that completes the question
"Is this an instance of ...?" and a definition that says what the code must show. The wording does not
depend on how the rule is implemented, so a rater judges the Terraform, not the rule.

Seven rules never flag an explicit setting (they fire only when something is left out) and have no entry;
``ABSENT_ONLY`` names them. Rules whose id starts with ``SKIPPED_PREFIXES`` are ruled out of the analysis.
"""

from __future__ import annotations

SKIPPED_PREFIXES = ("publicip.",)

ABSENT_ONLY = frozenset({
    "access.s3_no_public_block", "logging.s3", "logging.vpc_flow", "logging.cloudfront",
    "keys.log_group_cmk", "policy.keyvault_expiry", "naming.sg_description",
})

TP_TAGS = ["plain", "deliberate", "non-production"]
FP_TAGS = ["different-meaning", "mitigated-here", "wrong-resource", "other"]

GENERAL = (
    "Judge the code as written. Yes = the highlighted resource really has the insecure setting the question "
    "names. Tags for Yes: plain (nothing suggests it is intended or made safe), deliberate (set on purpose "
    "for a stated reason, for example a public website), non-production (the resource is clearly a test, demo "
    "or local setup). Tags for No: different-meaning (the setting does not mean what the question assumes), "
    "mitigated-here (another setting in view makes it safe), wrong-resource (disabled with count = 0, "
    "commented out, not the kind of resource meant), other."
)

BOOK = {
    # --- encryption at rest ---------------------------------------------------------------------------------
    "enc_rest.ebs_volume": ("EBS volume stored unencrypted",
        "An aws_ebs_volume sets encrypted = false, so the volume's data is stored unencrypted."),
    "enc_rest.db_instance": ("RDS instance without storage encryption",
        "An aws_db_instance sets storage_encrypted = false. A read replica or restored snapshot that takes its "
        "encryption from the source is a case for mitigated-here."),
    "enc_rest.rds_cluster": ("RDS cluster without storage encryption",
        "An aws_rds_cluster sets storage_encrypted = false."),
    "enc_rest.efs": ("EFS file system without encryption",
        "An aws_efs_file_system sets encrypted = false."),
    "enc_rest.redshift": ("Redshift cluster without encryption",
        "An aws_redshift_cluster sets encrypted = false."),
    "enc_rest.elasticache": ("ElastiCache group without at-rest encryption",
        "An aws_elasticache_replication_group sets at_rest_encryption_enabled = false."),
    "enc_rest.root_device": ("Instance disk with encryption turned off",
        "A root_block_device or ebs_block_device of an aws_instance or aws_launch_configuration sets "
        "encrypted = false."),
    "enc_rest.dynamodb": ("DynamoDB table with server-side encryption off",
        "An aws_dynamodb_table has a server_side_encryption block with enabled = false. DynamoDB encrypts every "
        "table at rest with an AWS-owned key; enabled = true switches to a KMS key. Answer Yes only if you read "
        "enabled = false as an insecure setting; otherwise No with different-meaning."),
    # --- encryption in transit ------------------------------------------------------------------------------
    "transit.tls_version": ("Outdated TLS or SSL version",
        "A resource sets a TLS/SSL version or policy (minimum_tls_version, min_tls_version, ssl_policy, "
        "security_policy, minimum_protocol_version, origin_ssl_protocols and similar) to SSLv3, TLS 1.0, TLS 1.1 "
        "or an ELB security policy that still allows them. A list counts when any element is old."),
    "transit.lb_listener_http": ("Load balancer listener serving plain HTTP",
        "An aws_lb_listener or aws_alb_listener uses protocol = \"HTTP\" and its default action forwards or "
        "answers instead of redirecting to HTTPS. A listener that only redirects to HTTPS is No."),
    "transit.cloudfront_allow_all": ("CloudFront allows plain HTTP",
        "An aws_cloudfront_distribution cache behavior sets viewer_protocol_policy = \"allow-all\", so viewers "
        "may use HTTP."),
    "transit.azure_storage_https": ("Azure storage account allows HTTP",
        "An azurerm_storage_account sets enable_https_traffic_only (or https_traffic_only_enabled) = false."),
    "transit.azure_app_https": ("Azure app or function allows HTTP",
        "An Azure app service, web app or function app sets https_only = false."),
    "transit.elasticache": ("ElastiCache group without in-transit encryption",
        "An aws_elasticache_replication_group sets transit_encryption_enabled = false."),
    "transit.db_ssl": ("Database server not enforcing SSL",
        "An azurerm_postgresql_server, azurerm_mysql_server or google_sql_database_instance turns SSL "
        "enforcement off (ssl_enforcement_enabled = false, or require_ssl = false in ip_configuration)."),
    # --- public access --------------------------------------------------------------------------------------
    "access.s3_acl": ("S3 bucket with a public ACL",
        "An aws_s3_bucket or aws_s3_bucket_acl sets acl to public-read, public-read-write or authenticated-read."),
    "access.s3_public_block": ("S3 public access block with a protection off",
        "An aws_s3_bucket_public_access_block sets at least one of block_public_acls, block_public_policy, "
        "ignore_public_acls or restrict_public_buckets to false."),
    "access.db_public": ("Database reachable from the internet",
        "An aws_db_instance or aws_rds_cluster_instance sets publicly_accessible = true."),
    "access.redshift_public": ("Redshift cluster reachable from the internet",
        "An aws_redshift_cluster sets publicly_accessible = true."),
    "access.eks_public": ("EKS API endpoint open to the internet",
        "An aws_eks_cluster vpc_config sets endpoint_public_access = true. Check public_access_cidrs: a short "
        "allow-list of addresses is a case for mitigated-here."),
    "access.azure_public_network": ("Azure resource open to the public network",
        "An azurerm resource sets public_network_access_enabled = true (or public_network_access = \"Enabled\")."),
    "access.azure_blob_public": ("Azure storage account allowing public blobs",
        "An azurerm_storage_account sets allow_blob_public_access or allow_nested_items_to_be_public = true."),
    # --- logging --------------------------------------------------------------------------------------------
    "logging.cloudtrail_validation": ("CloudTrail without log file validation",
        "An aws_cloudtrail sets enable_log_file_validation = false."),
    "logging.lb_access": ("Load balancer access logs turned off",
        "An aws_lb or aws_alb has an access_logs block with enabled = false."),
    # --- key management -------------------------------------------------------------------------------------
    "keys.kms_rotation": ("KMS key without rotation",
        "An aws_kms_key sets enable_key_rotation = false. Asymmetric keys cannot be rotated: that is a case "
        "for wrong-resource."),
    # --- integrity ------------------------------------------------------------------------------------------
    "integrity.ecr_mutable": ("ECR image tags can be overwritten",
        "An aws_ecr_repository sets image_tag_mutability = \"MUTABLE\"."),
    "integrity.gce_shielded": ("Compute instance with shielded VM checks off",
        "A google_compute_instance shielded_instance_config sets enable_integrity_monitoring or enable_vtpm = false."),
    # --- authentication -------------------------------------------------------------------------------------
    "auth.azure_vm_password": ("Azure Linux VM accepts passwords",
        "An azurerm_linux_virtual_machine (or scale set) sets disable_password_authentication = false, so SSH "
        "password login is allowed."),
    "auth.azure_vm_password_legacy": ("Azure VM accepts passwords (legacy resource)",
        "An azurerm_virtual_machine os_profile_linux_config sets disable_password_authentication = false."),
    "auth.gke_client_cert": ("GKE cluster issues client certificates",
        "A google_container_cluster master_auth client_certificate_config sets issue_client_certificate = true."),
    # --- firewall and network -------------------------------------------------------------------------------
    "network.gce_ip_forward": ("Compute instance forwards IP packets",
        "A google_compute_instance sets can_ip_forward = true. NAT, firewall and VPN appliances need it: "
        "that is a case for deliberate."),
    "network.gce_serial_port": ("Compute instance with the serial port open",
        "A google_compute_instance sets metadata serial-port-enable to true."),
    "network.gce_auto_subnets": ("Network that auto-creates subnets",
        "A google_compute_network sets auto_create_subnetworks = true, creating a subnet in every region."),
    "network.azure_default_allow": ("Azure network rule that allows by default",
        "An azurerm_storage_account, azurerm_storage_account_network_rules or azurerm_key_vault sets "
        "default_action = \"Allow\" in its network rules or ACLs."),
    "network.alb_invalid_headers": ("ALB passes invalid header fields",
        "An aws_lb or aws_alb sets drop_invalid_header_fields = false."),
    # --- password and key policy ----------------------------------------------------------------------------
    "policy.iam_password": ("Weak IAM password policy",
        "An aws_iam_account_password_policy sets minimum_password_length below 14, or turns off a required "
        "character class (lowercase, uppercase, numbers, symbols)."),
    "policy.keyvault_purge": ("Key Vault without purge protection",
        "An azurerm_key_vault sets purge_protection_enabled = false."),
    # --- threat detection -----------------------------------------------------------------------------------
    "threats.ecr_scan": ("ECR images not scanned on push",
        "An aws_ecr_repository image_scanning_configuration sets scan_on_push = false."),
    "threats.github_alerts": ("GitHub vulnerability alerts turned off",
        "A github_repository sets vulnerability_alerts = false."),
    # --- DNS ------------------------------------------------------------------------------------------------
    "dns.dnssec": ("Public DNS zone without DNSSEC",
        "A google_dns_managed_zone (public) has dnssec_config with state = \"off\"."),
    "dns.route53_ip": ("Route53 record pointing at a fixed IP",
        "An aws_route53_record of type A lists a literal IPv4 address in records instead of an alias or a "
        "reference to a resource."),
    # --- versioning and outdated features -------------------------------------------------------------------
    "versioning.s3": ("S3 bucket with versioning off",
        "An aws_s3_bucket has a versioning block with enabled = false."),
    "outdated.imds_v1": ("Instance metadata service v1 allowed",
        "An aws_instance, aws_launch_template or aws_launch_configuration metadata_options sets "
        "http_tokens = \"optional\", so the old unauthenticated metadata service (IMDSv1) still answers."),
    "outdated.minor_upgrade": ("Database minor upgrades off",
        "An aws_db_instance or aws_rds_cluster_instance sets auto_minor_version_upgrade = false."),
    # --- IAM statements and policies ------------------------------------------------------------------------
    "iam.admin_policy_arn": ("AdministratorAccess policy attached",
        "The AWS-managed arn:aws:iam::aws:policy/AdministratorAccess policy is attached to a role, user, group "
        "or attachment. A mention in a comment, output or description is No (wrong-resource)."),
    "iam.statement_all_actions_all_resources": ("Policy statement allowing everything",
        "An aws_iam_policy_document statement allows actions = [\"*\"] on resources = [\"*\"] (effect Allow, or "
        "no effect given, which means Allow)."),
    "iam.principal_wildcard": ("Policy open to any principal",
        "An aws_iam_policy_document statement grants access to principals identifiers = [\"*\"] with no "
        "condition block in the same statement."),
    "iam.principal_wildcard_json": ("JSON policy open to any principal",
        "Policy text (a JSON string or heredoc) has \"Principal\": \"*\" (or {\"AWS\": \"*\"}) and no "
        "\"Condition\" within ten lines of it. Read the whole statement: an Effect of Deny, or a Condition "
        "further away, is No (mitigated-here)."),
}


def codebook(rule_ids) -> dict:
    """{rule id: {title, definition, tp, fp}} in the shape the label page expects."""
    out = {}
    for rid in rule_ids:
        title, definition = BOOK[rid]
        out[rid] = {"title": title, "definition": definition,
                    "tp": list(TP_TAGS), "fp": list(FP_TAGS)}
    return out
