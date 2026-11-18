# Insecure RDS Configuration
#
# ⚠️  WARNING: This configuration is INTENTIONALLY INSECURE for testing.
# DO NOT use these patterns in production infrastructure.
#
# Expected findings:
#   - AVD-AWS-0176: RDS instance does not have storage encryption (HIGH)
#   - AVD-AWS-0177: RDS instance is publicly accessible (HIGH)
#   - AVD-AWS-0180: RDS instance does not have deletion protection (MEDIUM)
#   - AVD-AWS-0133: RDS instance does not have backup retention (MEDIUM)

# INSECURE: Unencrypted, publicly accessible RDS instance
resource "aws_db_instance" "insecure_database" {
  identifier = "example-insecure-db"

  engine         = "postgres"
  engine_version = "15.4"
  instance_class = "db.t3.micro"

  db_name  = "exampledb"
  username = "admin"
  password = "FAKE_password_for_testing_only"  # INSECURE: Hardcoded password

  allocated_storage     = 20
  max_allocated_storage = 100

  # INSECURE: No encryption
  storage_encrypted = false

  # INSECURE: Publicly accessible
  publicly_accessible = true

  # INSECURE: No deletion protection
  deletion_protection = false

  # INSECURE: Skip final snapshot (data loss risk)
  skip_final_snapshot = true

  # INSECURE: No backup retention
  backup_retention_period = 0

  # INSECURE: No multi-AZ (single point of failure)
  multi_az = false

  # INSECURE: Allow minor version upgrades without control
  auto_minor_version_upgrade = true

  tags = {
    Name        = "Insecure Database"
    Environment = "test"
    Warning     = "INTENTIONALLY_INSECURE"
  }
}

# INSECURE: Security group allowing all inbound traffic
resource "aws_security_group" "insecure_db_sg" {
  name        = "insecure-db-security-group"
  description = "INSECURE: Allows all inbound traffic"

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]  # INSECURE: Open to the world
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name    = "Insecure DB Security Group"
    Warning = "INTENTIONALLY_INSECURE"
  }
}
