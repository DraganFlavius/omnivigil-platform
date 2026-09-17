# OmniVigil AWS foundation (CIS-aligned)

Do not apply from a laptop against production without a reviewed tfvars and remote state.

```bash
cp terraform.tfvars.example terraform.tfvars
# Restrict eks_public_access_cidrs to corporate egress.
terraform -chdir=terraform/aws init
terraform -chdir=terraform/aws plan -var-file=terraform.tfvars
```

Creates:

- VPC with public/private subnets in 3 AZs and NAT Gateways
- EKS with secrets encryption, control-plane logs, and OIDC (IRSA)
- RDS PostgreSQL 16, encrypted, private, Multi-AZ outside `dev`
- ElastiCache Redis 7 with encryption at rest and TLS in transit
- KMS CMKs (rotation enabled) and Secrets Manager placeholders
- S3 buckets for scan artifacts and reports (`block_public_acls`, versioning, KMS SSE)

Wire Helm `secretName` to the Secrets Manager ARN via External Secrets / CSI.
IRSA role output `irsa_role_arn` is intended for ServiceAccount `omnivigil/omnivigil`.
