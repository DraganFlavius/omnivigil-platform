variable "aws_region" {
  type        = string
  description = "AWS region for the OmniVigil control plane."
  default     = "eu-central-1"
}

variable "environment" {
  type        = string
  description = "Environment name (dev, staging, prod)."
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be dev, staging, or prod."
  }
}

variable "project" {
  type        = string
  description = "Project name used in resource names and tags."
  default     = "omnivigil"
}

variable "vpc_cidr" {
  type        = string
  description = "IPv4 CIDR for the VPC."
  default     = "10.42.0.0/16"
}

variable "eks_version" {
  type        = string
  description = "EKS Kubernetes version."
  default     = "1.31"
}

variable "eks_public_access_cidrs" {
  type        = list(string)
  description = "CIDRs allowed to reach the EKS public API. Restrict to corporate egress for CIS."
  default     = ["0.0.0.0/0"]
}

variable "node_instance_types" {
  type        = list(string)
  description = "EKS managed node instance types."
  default     = ["t3.medium"]
}

variable "node_desired_size" {
  type        = number
  default     = 2
}

variable "node_min_size" {
  type        = number
  default     = 2
}

variable "node_max_size" {
  type        = number
  default     = 4
}

variable "rds_instance_class" {
  type        = string
  default     = "db.t3.medium"
}

variable "rds_allocated_storage" {
  type        = number
  default     = 50
}

variable "redis_node_type" {
  type        = string
  default     = "cache.t3.medium"
}

variable "enable_nat_per_az" {
  type        = bool
  description = "When true, one NAT Gateway per AZ (CIS-aligned). When false, a single NAT (cost-optimized)."
  default     = true
}
