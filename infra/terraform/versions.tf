terraform {
  required_version = ">= 1.7.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# Foundation skeleton only. Networking, RDS, and Kubernetes are intentionally
# undeployed until environment-specific values exist.
#
# Intended topology:
#   VPC → private subnets → RDS PostgreSQL 16
#   EKS (or ECS) → API + web
#   Secrets Manager for JWT secret, API key pepper, and database URL
#   OTLP collector sidecar or Grafana Alloy for traces
