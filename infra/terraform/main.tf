# Production AWS foundation for OmniVigil.
# Modules are shared with terraform/aws/modules (single source of truth).

locals {
  name = "${var.project}-${var.environment}"
}

resource "random_password" "database" {
  length           = 32
  special          = true
  override_special = "!#$%&*()-_=+[]{}<>:?"
}

module "kms" {
  source      = "../../terraform/aws/modules/kms"
  name        = local.name
  environment = var.environment
}

module "vpc" {
  source            = "../../terraform/aws/modules/vpc"
  name              = local.name
  cidr              = var.vpc_cidr
  enable_nat_per_az = var.enable_nat_per_az
}

module "eks" {
  source                    = "../../terraform/aws/modules/eks"
  name                      = local.name
  kubernetes_version        = var.eks_version
  vpc_id                    = module.vpc.vpc_id
  private_subnet_ids        = module.vpc.private_subnet_ids
  cluster_kms_key_arn       = module.kms.eks_key_arn
  public_access_cidrs       = var.eks_public_access_cidrs
  node_instance_types       = var.node_instance_types
  node_desired_size         = var.node_desired_size
  node_min_size             = var.node_min_size
  node_max_size             = var.node_max_size
  node_security_group_id    = module.vpc.node_security_group_id
  cluster_security_group_id = module.vpc.cluster_security_group_id
}

module "rds" {
  source             = "../../terraform/aws/modules/rds"
  name               = local.name
  vpc_id             = module.vpc.vpc_id
  private_subnet_ids = module.vpc.private_subnet_ids
  kms_key_arn        = module.kms.rds_key_arn
  allowed_security_group_ids = [
    module.eks.cluster_security_group_id,
    module.vpc.node_security_group_id,
  ]
  instance_class      = var.rds_instance_class
  allocated_storage   = var.rds_allocated_storage
  multi_az            = var.environment != "dev"
  deletion_protection = var.environment == "prod"
  master_password     = random_password.database.result
}

module "elasticache" {
  source             = "../../terraform/aws/modules/elasticache"
  name               = local.name
  vpc_id             = module.vpc.vpc_id
  private_subnet_ids = module.vpc.private_subnet_ids
  kms_key_arn        = module.kms.redis_key_arn
  allowed_security_group_ids = [
    module.eks.cluster_security_group_id,
    module.vpc.node_security_group_id,
  ]
  node_type = var.redis_node_type
}

module "secrets" {
  source                 = "../../terraform/aws/modules/secrets"
  name                   = local.name
  kms_key_arn            = module.kms.secrets_key_arn
  oidc_provider_arn      = module.eks.oidc_provider_arn
  oidc_provider_url      = module.eks.oidc_provider_url
  service_account        = "system:serviceaccount:omnivigil:omnivigil"
  database_password      = random_password.database.result
  rds_endpoint           = module.rds.endpoint
  rds_port               = module.rds.port
  rds_database_name      = module.rds.database_name
  rds_username           = module.rds.username
  redis_primary_endpoint = module.elasticache.primary_endpoint
}

module "s3" {
  source         = "../../terraform/aws/modules/s3"
  name           = local.name
  kms_key_arn    = module.kms.s3_key_arn
  irsa_role_name = module.secrets.irsa_role_name
  force_destroy  = var.environment == "dev"
}
