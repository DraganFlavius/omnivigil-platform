# Placeholder locals. Replace with real VPC/RDS/EKS modules before any production apply.

locals {
  name = "${var.project}-${var.environment}"
}

# module "vpc" {
#   source = "./modules/vpc"
# }
#
# module "postgres" {
#   source = "./modules/postgres"
# }
