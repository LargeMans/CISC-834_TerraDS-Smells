Archive members 82,749; .tf files 1,513,373; parsed 1,502,551; syntax failures 10,822.

All rules: 69,457 explicit insecure settings, 230,369 absent-with-insecure-default (4.22 instances per KLOC, not comparable with the shared-smell densities).
Repositories with at least one explicit insecure setting: 22,476; with an explicit or default one: 41,202; with any rule applicable: 50,894.

### By family

| Family | Rules | Resources judged | Explicit insecure | Insecure default (absent) | Repos with explicit | Repos with explicit or default |
|---|---:|---:|---:|---:|---:|---:|
| Missing encryption | 8 | 64,643 | 1,167 | 11,769 | 652 | 4,457 |
| Encryption in transit | 7 | 43,240 | 10,728 | 2,211 | 5,527 | 6,395 |
| Public access | 8 | 89,342 | 6,778 | 21,269 | 3,590 | 11,776 |
| Public IP | 3 | 110,256 | 32,092 | 0 | 13,765 | 13,765 |
| Logging | 5 | 64,739 | 60 | 57,906 | 34 | 23,259 |
| Key management | 2 | 21,365 | 101 | 15,026 | 76 | 7,110 |
| Integrity | 2 | 12,176 | 2,178 | 1,811 | 1,399 | 2,376 |
| Authentication | 3 | 13,359 | 5,079 | 0 | 2,240 | 2,240 |
| Firewall and network | 5 | 45,055 | 2,749 | 853 | 1,227 | 1,760 |
| Weak password policy | 3 | 11,876 | 1,341 | 8,363 | 1,109 | 2,606 |
| Threat detection | 2 | 7,352 | 1,035 | 2,205 | 215 | 1,605 |
| DNS | 2 | 13,878 | 263 | 337 | 131 | 379 |
| Versioning | 1 | 26,542 | 247 | 16,202 | 180 | 8,245 |
| Naming | 1 | 107,262 | 0 | 47,754 | 0 | 11,000 |
| Outdated feature | 2 | 54,554 | 427 | 44,663 | 276 | 18,184 |
| IAM | 4 | 0 | 5,212 | 0 | 3,099 | 3,099 |

### By rule

| Rule | Resources | Insecure | Absent | Covered | Dynamic | Secure | Unset | Explicit share | With default | Repos (smell/applicable) | Distinct configs | Largest identical group |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `enc_rest.ebs_volume` aws_ebs_volume without encryption | 2,602 | 81 | 1,692 | 0 | 258 | 571 | 0 | 3.1% | 68.1% | 1,117 / 1,437 | 1,065 | 217 |
| `enc_rest.db_instance` aws_db_instance without storage encryption | 6,352 | 638 | 4,402 | 0 | 421 | 891 | 0 | 10.0% | 79.3% | 2,809 / 3,745 | 2,493 | 379 |
| `enc_rest.rds_cluster` aws_rds_cluster without storage encryption | 5,140 | 34 | 4,646 | 0 | 176 | 284 | 0 | 0.7% | 91.1% | 733 / 1,097 | 2,438 | 166 |
| `enc_rest.efs` aws_efs_file_system without encryption | 1,564 | 47 | 674 | 0 | 176 | 667 | 0 | 3.0% | 46.1% | 627 / 1,284 | 391 | 158 |
| `enc_rest.redshift` aws_redshift_cluster without encryption | 235 | 5 | 149 | 0 | 19 | 62 | 0 | 2.1% | 65.5% | 88 / 125 | 103 | 10 |
| `enc_rest.elasticache` aws_elasticache_replication_group without at-rest encryption | 543 | 38 | 206 | 0 | 141 | 158 | 0 | 7.0% | 44.9% | 162 / 412 | 193 | 6 |
| `enc_rest.root_device` instance root/EBS block device with encrypted = false | 43,193 | 290 | 0 | 0 | 1,189 | 1,688 | 40,026 | 0.7% | 0.7% | 168 / 17,406 | 151 | 29 |
| `enc_rest.dynamodb` aws_dynamodb_table with server-side encryption disabled | 5,014 | 34 | 0 | 0 | 259 | 636 | 4,085 | 0.7% | 0.7% | 27 / 3,492 | 19 | 8 |
| `transit.tls_version` old TLS/SSL version or policy on a resource | 10,382 | 2,925 | 0 | 0 | 2,922 | 4,535 | 0 | 28.2% | 28.2% | 1,778 / 5,614 | 1,634 | 254 |
| `transit.lb_listener_http` load balancer listener on HTTP without a redirect | 11,646 | 5,169 | 0 | 0 | 1,007 | 5,124 | 346 | 44.4% | 44.4% | 3,433 / 5,813 | 2,247 | 387 |
| `transit.cloudfront_allow_all` CloudFront viewer_protocol_policy allow-all | 3,441 | 759 | 0 | 0 | 494 | 2,162 | 26 | 22.1% | 22.1% | 620 / 2,468 | 457 | 122 |
| `transit.azure_storage_https` azurerm_storage_account with HTTPS-only turned off | 8,768 | 136 | 0 | 0 | 298 | 1,352 | 6,982 | 1.6% | 1.6% | 73 / 4,707 | 84 | 6 |
| `transit.azure_app_https` Azure app/function service not HTTPS-only | 4,244 | 524 | 2,010 | 0 | 227 | 1,483 | 0 | 12.3% | 59.7% | 1,158 / 1,829 | 1,390 | 254 |
| `transit.elasticache` aws_elasticache_replication_group without in-transit encryption | 543 | 35 | 201 | 0 | 145 | 162 | 0 | 6.4% | 43.5% | 162 / 412 | 190 | 6 |
| `transit.db_ssl` database server not enforcing SSL | 4,216 | 1,180 | 0 | 0 | 181 | 315 | 2,540 | 28.0% | 28.0% | 454 / 1,612 | 518 | 255 |
| `access.s3_acl` S3 bucket or ACL with a public ACL | 29,721 | 1,745 | 0 | 0 | 879 | 9,019 | 18,078 | 5.9% | 5.9% | 1,091 / 12,341 | 1,074 | 84 |
| `access.s3_public_block` S3 public access block with a setting off | 8,087 | 1,110 | 385 | 0 | 474 | 6,118 | 0 | 13.7% | 18.5% | 1,167 / 4,559 | 607 | 145 |
| `access.s3_no_public_block` S3 bucket with no public access block in its module | 26,542 | 0 | 17,905 | 8,637 | 0 | 0 | 0 | 0.0% | 67.5% | 8,510 / 12,331 | 10,567 | 284 |
| `access.db_public` database reachable from the internet (publicly_accessible) | 7,068 | 1,313 | 0 | 0 | 731 | 1,184 | 3,840 | 18.6% | 18.6% | 845 / 4,162 | 687 | 173 |
| `access.redshift_public` aws_redshift_cluster publicly accessible | 235 | 20 | 159 | 0 | 23 | 33 | 0 | 8.5% | 76.2% | 84 / 125 | 111 | 10 |
| `access.eks_public` EKS API endpoint public | 4,559 | 950 | 2,820 | 0 | 714 | 75 | 0 | 20.8% | 82.7% | 2,141 / 2,881 | 1,449 | 384 |
| `access.azure_public_network` azurerm resource with public network access enabled | 4,362 | 1,442 | 0 | 0 | 1,734 | 1,186 | 0 | 33.1% | 33.1% | 899 / 1,982 | 940 | 255 |
| `access.azure_blob_public` azurerm_storage_account allowing public blobs | 8,768 | 198 | 0 | 0 | 235 | 800 | 7,535 | 2.3% | 2.3% | 105 / 4,707 | 113 | 28 |
| `publicip.aws_instance` instance/launch config with associate_public_ip_address = true | 47,486 | 8,965 | 0 | 0 | 2,005 | 1,651 | 34,865 | 18.9% | 18.9% | 5,250 / 19,191 | 5,261 | 1,234 |
| `publicip.aws_subnet` aws_subnet mapping public IPs on launch | 55,381 | 18,219 | 0 | 0 | 1,654 | 4,743 | 30,765 | 32.9% | 32.9% | 7,923 / 14,634 | 8,891 | 725 |
| `publicip.gcp_instance` google_compute_instance with an access_config (external IP) | 7,389 | 4,908 | 0 | 0 | 142 | 2,339 | 0 | 66.4% | 66.4% | 2,763 / 3,620 | 2,954 | 188 |
| `logging.s3` S3 bucket with no access logging in its module | 26,542 | 0 | 23,942 | 1,372 | 1,207 | 21 | 0 | 0.0% | 90.2% | 11,723 / 12,331 | 13,992 | 316 |
| `logging.cloudtrail_validation` CloudTrail without log file validation | 758 | 16 | 343 | 0 | 81 | 318 | 0 | 2.1% | 47.4% | 234 / 586 | 290 | 9 |
| `logging.vpc_flow` VPC with no flow log in its module | 24,803 | 0 | 22,819 | 1,984 | 0 | 0 | 0 | 0.0% | 92.0% | 13,562 / 14,655 | 8,367 | 1,234 |
| `logging.lb_access` load balancer without access logs | 9,195 | 44 | 8,007 | 0 | 380 | 764 | 0 | 0.5% | 87.6% | 5,238 / 5,845 | 4,595 | 173 |
| `logging.cloudfront` CloudFront distribution without logging_config | 3,441 | 0 | 2,795 | 0 | 561 | 85 | 0 | 0.0% | 81.2% | 2,016 / 2,468 | 1,845 | 176 |
| `keys.kms_rotation` aws_kms_key without key rotation | 7,209 | 101 | 3,033 | 0 | 590 | 3,485 | 0 | 1.4% | 43.5% | 1,895 / 4,020 | 1,387 | 274 |
| `keys.log_group_cmk` CloudWatch log group without a customer-managed key | 14,156 | 0 | 11,993 | 0 | 2,122 | 41 | 0 | 0.0% | 84.7% | 5,624 / 6,660 | 7,257 | 209 |
| `integrity.ecr_mutable` ECR repository with mutable image tags | 4,787 | 2,160 | 1,811 | 0 | 442 | 374 | 0 | 45.1% | 83.0% | 2,365 / 2,964 | 2,729 | 187 |
| `integrity.gce_shielded` Compute instance with integrity monitoring/vTPM off | 7,389 | 18 | 0 | 0 | 94 | 241 | 7,036 | 0.2% | 0.2% | 12 / 3,620 | 14 | 5 |
| `auth.azure_vm_password` Linux VM with password authentication enabled | 6,629 | 3,008 | 0 | 0 | 544 | 758 | 2,319 | 45.4% | 45.4% | 1,560 / 3,623 | 1,338 | 440 |
| `auth.azure_vm_password_legacy` azurerm_virtual_machine with password authentication enabled | 3,545 | 2,000 | 0 | 0 | 215 | 845 | 485 | 56.4% | 56.4% | 675 / 1,328 | 937 | 28 |
| `auth.gke_client_cert` GKE cluster issuing client certificates | 3,185 | 71 | 0 | 0 | 438 | 310 | 2,366 | 2.2% | 2.2% | 67 / 1,967 | 40 | 25 |
| `network.gce_ip_forward` Compute instance with can_ip_forward | 7,389 | 1,226 | 0 | 0 | 126 | 230 | 5,807 | 16.6% | 16.6% | 557 / 3,620 | 601 | 188 |
| `network.gce_serial_port` Compute instance with the serial port enabled | 7,389 | 649 | 0 | 0 | 14 | 2 | 6,724 | 8.8% | 8.8% | 366 / 3,620 | 344 | 188 |
| `network.gce_auto_subnets` google_compute_network auto-creating subnets | 7,483 | 404 | 853 | 0 | 341 | 5,885 | 0 | 5.4% | 16.8% | 877 / 3,520 | 443 | 182 |
| `network.azure_default_allow` Azure storage/key vault network rule defaulting to Allow | 13,599 | 449 | 0 | 0 | 750 | 1,725 | 10,675 | 3.3% | 3.3% | 316 / 5,629 | 264 | 27 |
| `network.alb_invalid_headers` ALB not dropping invalid header fields | 9,195 | 21 | 0 | 0 | 143 | 343 | 8,688 | 0.2% | 0.2% | 17 / 5,845 | 16 | 3 |
| `policy.iam_password` IAM account password policy below the usual minimum | 326 | 70 | 0 | 0 | 139 | 115 | 2 | 21.5% | 21.5% | 55 / 278 | 43 | 8 |
| `policy.keyvault_expiry` Key Vault secret/key without an expiry date | 7,534 | 0 | 6,850 | 0 | 624 | 60 | 0 | 0.0% | 90.9% | 1,958 / 2,123 | 3,482 | 258 |
| `policy.keyvault_purge` Key Vault without purge protection | 4,016 | 1,271 | 1,513 | 0 | 461 | 771 | 0 | 31.6% | 69.3% | 1,993 / 2,689 | 1,393 | 257 |
| `threats.ecr_scan` ECR repository without scan on push | 4,787 | 359 | 2,205 | 0 | 356 | 1,867 | 0 | 7.5% | 53.6% | 1,597 / 2,964 | 1,550 | 187 |
| `threats.github_alerts` GitHub repository with vulnerability alerts off | 2,565 | 676 | 0 | 0 | 148 | 800 | 941 | 26.4% | 26.4% | 8 / 840 | 676 | 1 |
| `dns.dnssec` Google public DNS zone without DNSSEC | 442 | 4 | 337 | 0 | 59 | 42 | 0 | 0.9% | 77.1% | 253 / 337 | 250 | 11 |
| `dns.route53_ip` Route53 A record pointing at an IP literal | 13,436 | 259 | 0 | 0 | 7,012 | 6,162 | 3 | 1.9% | 1.9% | 127 / 4,837 | 232 | 10 |
| `versioning.s3` S3 bucket without versioning in its module | 26,542 | 247 | 16,202 | 5,647 | 448 | 3,998 | 0 | 0.9% | 62.0% | 8,245 / 12,331 | 9,216 | 300 |
| `naming.sg_description` security group or rule without a description | 107,262 | 0 | 47,754 | 0 | 8,918 | 50,590 | 0 | 0.0% | 44.5% | 11,000 / 22,122 | 21,318 | 1,753 |
| `outdated.imds_v1` instance metadata service v1 allowed (http_tokens not required) | 47,486 | 275 | 44,663 | 0 | 876 | 1,672 | 0 | 0.6% | 94.6% | 18,138 / 19,191 | 24,907 | 1,234 |
| `outdated.minor_upgrade` database with auto minor version upgrade off | 7,068 | 152 | 0 | 0 | 474 | 375 | 6,067 | 2.2% | 2.2% | 111 / 4,162 | 110 | 9 |
| `iam.admin_policy_arn` AWS-managed AdministratorAccess policy attached | 0 | 1,267 | 0 | 0 | 0 | 0 | 0 | n/a | n/a | 920 / 0 | 0 | 0 |
| `iam.statement_all_actions_all_resources` policy statement allowing Action * on Resource * (aws_iam_policy_document) | 0 | 263 | 0 | 0 | 0 | 0 | 0 | n/a | n/a | 166 / 0 | 0 | 0 |
| `iam.principal_wildcard` policy document principal * with no condition (aws_iam_policy_document) | 0 | 1,917 | 0 | 0 | 0 | 0 | 0 | n/a | n/a | 1,136 / 0 | 0 | 0 |
| `iam.principal_wildcard_json` JSON/HCL policy text with Principal * and no `Condition` within 10 lines (heuristic) | 0 | 1,765 | 0 | 0 | 0 | 0 | 0 | n/a | n/a | 1,094 / 0 | 0 | 0 |
