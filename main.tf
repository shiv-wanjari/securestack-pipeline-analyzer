# =====================================================================
# INTENTIONALLY INSECURE TERRAFORM - FOR SECURITY SCANNING PRACTICE
# This file is NEVER applied. Checkov / tfsec read it statically and
# report the misconfigurations. No AWS account is required.
# Each "VULN" comment explains what the scanner should flag.
# =====================================================================

terraform {
  required_version = ">= 1.3.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "ap-south-1"
}

# ---------------------------------------------------------------------
# NETWORK
# ---------------------------------------------------------------------
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
  # VULN: no VPC flow logs configured (no network audit trail)
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.0.1.0/24"
  map_public_ip_on_launch = true # VULN: every instance gets a public IP
}

resource "aws_security_group" "web_sg" {
  name        = "web-sg"
  description = "Web server security group"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # VULN: SSH open to the whole internet
  }

  ingress {
    description = "RDP from anywhere"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # VULN: RDP open to the internet
  }

  ingress {
    description = "Postgres from anywhere"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # VULN: database port exposed publicly
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"] # VULN: unrestricted outbound traffic
  }
}

# ---------------------------------------------------------------------
# SERVER
# ---------------------------------------------------------------------
resource "aws_instance" "app_server" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.web_sg.id]
  associate_public_ip_address = true # VULN: server publicly reachable

  # VULN: IMDSv1 allowed (SSRF can steal instance credentials)
  metadata_options {
    http_tokens = "optional"
  }

  root_block_device {
    encrypted = false # VULN: unencrypted disk
  }

  # VULN: secret hard-coded in user_data
  user_data = <<-EOF
    #!/bin/bash
    export DB_PASSWORD="SuperSecret123!"
  EOF
}

# ---------------------------------------------------------------------
# DATABASE
# ---------------------------------------------------------------------
resource "aws_db_instance" "orders_db" {
  identifier              = "orders-db"
  engine                  = "postgres"
  instance_class          = "db.t3.micro"
  allocated_storage       = 20
  username                = "admin"
  password                = "SuperSecret123!" # VULN: hard-coded DB password
  publicly_accessible     = true              # VULN: DB reachable from internet
  storage_encrypted       = false             # VULN: data at rest not encrypted
  backup_retention_period = 0                 # VULN: no backups
  deletion_protection     = false             # VULN: can be deleted accidentally
  skip_final_snapshot     = true
  vpc_security_group_ids  = [aws_security_group.web_sg.id]
}

# ---------------------------------------------------------------------
# STORAGE
# ---------------------------------------------------------------------
resource "aws_s3_bucket" "customer_data" {
  bucket = "securestack-customer-data-demo"
  # VULN: no server-side encryption, no versioning, no access logging
}

resource "aws_s3_bucket_public_access_block" "customer_data" {
  bucket                  = aws_s3_bucket.customer_data.id
  block_public_acls       = false # VULN: public ACLs allowed
  block_public_policy     = false # VULN: public bucket policy allowed
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_acl" "customer_data" {
  bucket = aws_s3_bucket.customer_data.id
  acl    = "public-read" # VULN: anyone on the internet can read the bucket
}
