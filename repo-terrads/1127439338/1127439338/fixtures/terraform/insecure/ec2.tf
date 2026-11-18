# Insecure EC2 Configuration
#
# ⚠️  WARNING: This configuration is INTENTIONALLY INSECURE for testing.
# DO NOT use these patterns in production infrastructure.
#
# Expected findings:
#   - AVD-AWS-0009: Security group allows unrestricted SSH access (HIGH)
#   - AVD-AWS-0010: Security group allows unrestricted ingress (HIGH)
#   - AVD-AWS-0131: EC2 instance does not have detailed monitoring (LOW)
#   - AVD-AWS-0028: EBS volume is not encrypted (HIGH)

data "aws_ami" "amazon_linux" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["amzn2-ami-hvm-*-x86_64-gp2"]
  }
}

# INSECURE: EC2 instance without encryption and with overly permissive security group
resource "aws_instance" "insecure_server" {
  ami           = data.aws_ami.amazon_linux.id
  instance_type = "t3.micro"

  # INSECURE: No encrypted root volume by default
  root_block_device {
    volume_size = 20
    encrypted   = false  # INSECURE
  }

  # INSECURE: Using the insecure security group
  vpc_security_group_ids = [aws_security_group.insecure_server_sg.id]

  # INSECURE: No detailed monitoring
  monitoring = false

  # INSECURE: User data with sensitive information
  user_data = <<-EOF
    #!/bin/bash
    # FAKE credentials for testing - DO NOT USE
    export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
    export AWS_SECRET_ACCESS_KEY=FAKE_wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
    echo "Server configured"
  EOF

  tags = {
    Name        = "Insecure Server"
    Environment = "test"
    Warning     = "INTENTIONALLY_INSECURE"
  }
}

# INSECURE: Security group with unrestricted access
resource "aws_security_group" "insecure_server_sg" {
  name        = "insecure-server-security-group"
  description = "INSECURE: Overly permissive security group"

  # INSECURE: SSH open to the world
  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]  # INSECURE
  }

  # INSECURE: HTTP open to the world
  ingress {
    description = "HTTP from anywhere"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # INSECURE: HTTPS open to the world
  ingress {
    description = "HTTPS from anywhere"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # INSECURE: All ports open from internal network (too broad)
  ingress {
    description = "All traffic from internal"
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]  # Still too broad
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name    = "Insecure Server Security Group"
    Warning = "INTENTIONALLY_INSECURE"
  }
}
