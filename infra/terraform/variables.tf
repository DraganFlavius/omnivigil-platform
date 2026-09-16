variable "aws_region" {
  type        = string
  description = "AWS region for the OmniVigil control plane."
  default     = "eu-central-1"
}

variable "environment" {
  type        = string
  description = "Environment name (dev, staging, prod)."
  default     = "dev"
}

variable "project" {
  type        = string
  description = "Project tag applied to all resources."
  default     = "omnivigil"
}
