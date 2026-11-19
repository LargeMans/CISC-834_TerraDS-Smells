Archive members 82,749; .tf files 1,513,373; parsed 1,502,551; syntax failures 10,822.

Scope: explicit insecure settings only; 55 rules (3 skipped: publicip.*); 6,313 repositories excluded (442 deliberately vulnerable, 5,871 tutorial) from `repoList/excluded_repos.csv`.

Explicit insecure settings kept: 26,633 in 11,886 repositories (of 45,011 repositories with at least one resource a rule judges). Before exclusion: 37,365; the excluded repositories hold 10,732 (28.7%).

### By family

| Family | Rules | Resources judged | Explicit insecure | Repos with explicit |
|---|---:|---:|---:|---:|
| Missing encryption | 8 | 45,816 | 484 | 265 |
| Encryption in transit | 7 | 36,317 | 6,949 | 4,498 |
| Public access | 8 | 68,697 | 4,479 | 2,965 |
| Logging | 5 | 49,142 | 38 | 27 |
| Key management | 2 | 19,133 | 88 | 70 |
| Integrity | 2 | 10,425 | 1,585 | 1,037 |
| Authentication | 3 | 11,062 | 3,818 | 1,568 |
| Firewall and network | 5 | 37,728 | 1,662 | 883 |
| Weak password policy | 3 | 10,115 | 1,289 | 1,071 |
| Threat detection | 2 | 6,639 | 1,028 | 208 |
| DNS | 2 | 12,643 | 247 | 122 |
| Versioning | 1 | 19,937 | 239 | 173 |
| Naming | 1 | 91,781 | 0 | 0 |
| Outdated feature | 2 | 40,681 | 307 | 214 |
| IAM | 4 | 0 | 4,420 | 2,647 |

### By rule

| Rule | Resources judged | Explicit insecure | Explicit share | Repos (explicit / applicable) | Distinct configs | Largest identical group |
|---|---:|---:|---:|---:|---:|---:|
| `enc_rest.ebs_volume` aws_ebs_volume without encryption | 2,014 | 76 | 3.8% | 40 / 1,070 | 64 | 6 |
| `enc_rest.db_instance` aws_db_instance without storage encryption | 4,221 | 104 | 2.5% | 84 / 3,067 | 82 | 7 |
| `enc_rest.rds_cluster` aws_rds_cluster without storage encryption | 1,006 | 27 | 2.7% | 20 / 820 | 19 | 3 |
| `enc_rest.efs` aws_efs_file_system without encryption | 1,426 | 46 | 3.2% | 32 / 1,210 | 36 | 4 |
| `enc_rest.redshift` aws_redshift_cluster without encryption | 229 | 5 | 2.2% | 5 / 119 | 4 | 2 |
| `enc_rest.elasticache` aws_elasticache_replication_group without at-rest encryption | 524 | 31 | 5.9% | 17 / 401 | 27 | 2 |
| `enc_rest.root_device` instance root/EBS block device with encrypted = false | 31,894 | 168 | 0.5% | 106 / 13,754 | 143 | 6 |
| `enc_rest.dynamodb` aws_dynamodb_table with server-side encryption disabled | 4,502 | 27 | 0.6% | 20 / 3,227 | 17 | 7 |
| `transit.tls_version` old TLS/SSL version or policy on a resource | 9,432 | 2,247 | 23.8% | 1,413 / 5,172 | 1,365 | 176 |
| `transit.lb_listener_http` load balancer listener on HTTP without a redirect | 10,054 | 3,882 | 38.6% | 2,997 / 5,339 | 2,149 | 76 |
| `transit.cloudfront_allow_all` CloudFront viewer_protocol_policy allow-all | 3,089 | 470 | 15.2% | 333 / 2,140 | 359 | 12 |
| `transit.azure_storage_https` azurerm_storage_account with HTTPS-only turned off | 7,494 | 120 | 1.6% | 63 / 4,234 | 79 | 4 |
| `transit.azure_app_https` Azure app/function service not HTTPS-only | 3,064 | 28 | 0.9% | 25 / 1,479 | 26 | 2 |
| `transit.elasticache` aws_elasticache_replication_group without in-transit encryption | 524 | 28 | 5.3% | 19 / 401 | 24 | 4 |
| `transit.db_ssl` database server not enforcing SSL | 2,660 | 174 | 6.5% | 152 / 1,279 | 93 | 22 |
| `access.s3_acl` S3 bucket or ACL with a public ACL | 22,836 | 1,257 | 5.5% | 854 / 10,707 | 808 | 40 |
| `access.s3_public_block` S3 public access block with a setting off | 6,944 | 936 | 13.5% | 768 / 4,243 | 445 | 73 |
| `access.s3_no_public_block` S3 bucket with no public access block in its module | 19,937 | 0 | 0.0% | 0 / 10,698 | 0 | 0 |
| `access.db_public` database reachable from the internet (publicly_accessible) | 4,913 | 566 | 11.5% | 464 / 3,474 | 439 | 12 |
| `access.redshift_public` aws_redshift_cluster publicly accessible | 229 | 20 | 8.7% | 18 / 119 | 14 | 4 |
| `access.eks_public` EKS API endpoint public | 2,636 | 645 | 24.5% | 587 / 2,403 | 477 | 35 |
| `access.azure_public_network` azurerm resource with public network access enabled | 3,708 | 868 | 23.4% | 580 / 1,641 | 695 | 22 |
| `access.azure_blob_public` azurerm_storage_account allowing public blobs | 7,494 | 187 | 2.5% | 97 / 4,234 | 105 | 28 |
| `logging.s3` S3 bucket with no access logging in its module | 19,937 | 0 | 0.0% | 0 / 10,698 | 0 | 0 |
| `logging.cloudtrail_validation` CloudTrail without log file validation | 728 | 9 | 1.2% | 9 / 565 | 9 | 1 |
| `logging.vpc_flow` VPC with no flow log in its module | 17,716 | 0 | 0.0% | 0 / 12,486 | 0 | 0 |
| `logging.lb_access` load balancer without access logs | 7,672 | 29 | 0.4% | 18 / 5,367 | 22 | 2 |
| `logging.cloudfront` CloudFront distribution without logging_config | 3,089 | 0 | 0.0% | 0 / 2,140 | 0 | 0 |
| `keys.kms_rotation` aws_kms_key without key rotation | 6,381 | 88 | 1.4% | 70 / 3,541 | 51 | 9 |
| `keys.log_group_cmk` CloudWatch log group without a customer-managed key | 12,752 | 0 | 0.0% | 0 / 6,303 | 0 | 0 |
| `integrity.ecr_mutable` ECR repository with mutable image tags | 4,135 | 1,579 | 38.2% | 1,032 / 2,563 | 1,262 | 43 |
| `integrity.gce_shielded` Compute instance with integrity monitoring/vTPM off | 6,290 | 6 | 0.1% | 5 / 3,022 | 6 | 1 |
| `auth.azure_vm_password` Linux VM with password authentication enabled | 5,205 | 1,853 | 35.6% | 942 / 2,859 | 1,061 | 82 |
| `auth.azure_vm_password_legacy` azurerm_virtual_machine with password authentication enabled | 3,405 | 1,897 | 55.7% | 617 / 1,249 | 876 | 28 |
| `auth.gke_client_cert` GKE cluster issuing client certificates | 2,452 | 68 | 2.8% | 66 / 1,563 | 37 | 25 |
| `network.gce_ip_forward` Compute instance with can_ip_forward | 6,290 | 726 | 11.5% | 263 / 3,022 | 368 | 24 |
| `network.gce_serial_port` Compute instance with the serial port enabled | 6,290 | 129 | 2.1% | 66 / 3,022 | 96 | 3 |
| `network.gce_auto_subnets` google_compute_network auto-creating subnets | 6,280 | 376 | 6.0% | 303 / 2,920 | 168 | 30 |
| `network.azure_default_allow` Azure storage/key vault network rule defaulting to Allow | 11,196 | 411 | 3.7% | 297 / 5,138 | 244 | 27 |
| `network.alb_invalid_headers` ALB not dropping invalid header fields | 7,672 | 20 | 0.3% | 16 / 5,367 | 15 | 3 |
| `policy.iam_password` IAM account password policy below the usual minimum | 313 | 61 | 19.5% | 52 / 271 | 38 | 8 |
| `policy.keyvault_expiry` Key Vault secret/key without an expiry date | 6,400 | 0 | 0.0% | 0 / 1,782 | 0 | 0 |
| `policy.keyvault_purge` Key Vault without purge protection | 3,402 | 1,228 | 36.1% | 1,021 / 2,333 | 620 | 141 |
| `threats.ecr_scan` ECR repository without scan on push | 4,135 | 352 | 8.5% | 200 / 2,563 | 277 | 43 |
| `threats.github_alerts` GitHub repository with vulnerability alerts off | 2,504 | 676 | 27.0% | 8 / 810 | 676 | 1 |
| `dns.dnssec` Google public DNS zone without DNSSEC | 436 | 3 | 0.7% | 3 / 332 | 3 | 1 |
| `dns.route53_ip` Route53 A record pointing at an IP literal | 12,207 | 244 | 2.0% | 119 / 4,713 | 228 | 3 |
| `versioning.s3` S3 bucket without versioning in its module | 19,937 | 239 | 1.2% | 173 / 10,698 | 178 | 12 |
| `naming.sg_description` security group or rule without a description | 91,781 | 0 | 0.0% | 0 / 19,175 | 0 | 0 |
| `outdated.imds_v1` instance metadata service v1 allowed (http_tokens not required) | 35,768 | 156 | 0.4% | 107 / 15,494 | 130 | 10 |
| `outdated.minor_upgrade` database with auto minor version upgrade off | 4,913 | 151 | 3.1% | 110 / 3,474 | 109 | 9 |
| `iam.admin_policy_arn` AWS-managed AdministratorAccess policy attached | 0 | 1,219 | n/a | 888 / 0 | 0 | 0 |
| `iam.statement_all_actions_all_resources` policy statement allowing Action * on Resource * (aws_iam_policy_document) | 0 | 258 | n/a | 162 / 0 | 0 | 0 |
| `iam.principal_wildcard` policy document principal * with no condition (aws_iam_policy_document) | 0 | 1,330 | n/a | 792 / 0 | 0 | 0 |
| `iam.principal_wildcard_json` JSON/HCL policy text with Principal * and no `Condition` within 10 lines (heuristic) | 0 | 1,613 | n/a | 1,006 / 0 | 0 | 0 |
