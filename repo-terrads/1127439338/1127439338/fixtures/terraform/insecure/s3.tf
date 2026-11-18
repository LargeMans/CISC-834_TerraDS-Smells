# Insecure Terraform Examples
#
# ⚠️  WARNING: These configurations are INTENTIONALLY INSECURE for testing.
# DO NOT use these patterns in production infrastructure.
#
# This file contains an S3 bucket with public access enabled.
# Expected findings:
#   - AVD-AWS-0086: S3 bucket has public access enabled (HIGH)
#   - AVD-AWS-0087: S3 bucket does not have versioning enabled (MEDIUM)
#   - AVD-AWS-0088: S3 bucket does not have logging enabled (MEDIUM)
#   - AVD-AWS-0090: S3 bucket does not have encryption enabled (HIGH)

terraform {
  required_version = ">= 1.0.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "eu-west-1"
}

# INSECURE: Public S3 bucket with no encryption
resource "aws_s3_bucket" "public_bucket" {
  bucket = "example-insecure-public-bucket"

  tags = {
    Name        = "Insecure Public Bucket"
    Environment = "test"
    Warning     = "INTENTIONALLY_INSECURE"
  }
}

# INSECURE: Disabling all public access block settings
resource "aws_s3_bucket_public_access_block" "public_bucket_access" {
  bucket = aws_s3_bucket.public_bucket.id

  block_public_acls       = false  # INSECURE
  block_public_policy     = false  # INSECURE
  ignore_public_acls      = false  # INSECURE
  restrict_public_buckets = false  # INSECURE
}

# INSECURE: Public bucket policy allowing anyone to read
resource "aws_s3_bucket_policy" "public_read_policy" {
  bucket = aws_s3_bucket.public_bucket.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicRead"
        Effect    = "Allow"
        Principal = "*"  # INSECURE: Allows anyone
        Action    = ["s3:GetObject"]
        Resource  = "${aws_s3_bucket.public_bucket.arn}/*"
      }
    ]
  })
}

# Missing: Encryption configuration
# Missing: Versioning configuration
# Missing: Logging configuration
