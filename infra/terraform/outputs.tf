output "environment" {
  value       = var.environment
  description = "Selected environment name."
}

output "vpc_id" {
  value       = module.vpc.vpc_id
  description = "VPC ID."
}

output "private_subnet_ids" {
  value       = module.vpc.private_subnet_ids
  description = "Private subnet IDs for EKS, RDS, and ElastiCache."
}

output "eks_cluster_name" {
  value       = module.eks.cluster_name
  description = "EKS cluster name."
}

output "eks_cluster_endpoint" {
  value       = module.eks.cluster_endpoint
  description = "EKS API endpoint."
}

output "eks_oidc_provider_arn" {
  value       = module.eks.oidc_provider_arn
  description = "IAM OIDC provider for IRSA."
}

output "rds_endpoint" {
  value       = module.rds.endpoint
  description = "RDS PostgreSQL endpoint (private)."
}

output "redis_primary_endpoint" {
  value       = module.elasticache.primary_endpoint
  description = "ElastiCache Redis primary endpoint (TLS)."
}

output "secrets_manager_arn" {
  value       = module.secrets.app_secret_arn
  description = "Secrets Manager ARN for database, JWT, LLM, and HMAC material."
}

output "irsa_role_arn" {
  value       = module.secrets.irsa_role_arn
  description = "IAM role for the OmniVigil service account (IRSA)."
}

output "kms_key_arns" {
  value = {
    eks     = module.kms.eks_key_arn
    rds     = module.kms.rds_key_arn
    redis   = module.kms.redis_key_arn
    secrets = module.kms.secrets_key_arn
    s3      = module.kms.s3_key_arn
  }
  description = "Customer-managed KMS keys."
}

output "scan_artifact_bucket" {
  value       = module.s3.artifact_bucket_id
  description = "Private KMS-encrypted bucket for scan artifacts (block_public_acls, versioning)."
}

output "report_bucket" {
  value       = module.s3.report_bucket_id
  description = "Private KMS-encrypted bucket for generated reports."
}
