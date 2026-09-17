variable "name" {
  type = string
}

variable "kms_key_arn" {
  type = string
}

variable "oidc_provider_arn" {
  type = string
}

variable "oidc_provider_url" {
  type = string
}

variable "service_account" {
  type = string
}

variable "database_password" {
  type      = string
  sensitive = true
}

variable "rds_endpoint" {
  type = string
}

variable "rds_port" {
  type = number
}

variable "rds_database_name" {
  type = string
}

variable "rds_username" {
  type = string
}

variable "redis_primary_endpoint" {
  type = string
}

resource "aws_secretsmanager_secret" "app" {
  name       = "${var.name}/app"
  kms_key_id = var.kms_key_arn
}

resource "aws_secretsmanager_secret_version" "app" {
  secret_id = aws_secretsmanager_secret.app.id
  secret_string = jsonencode({
    # Serving API/worker MUST use LOGIN role omnivigil_app (NOBYPASSRLS, not SUPERUSER / not table owner).
    # Example: postgresql://omnivigil_app:<pwd>@<host>:5432/omnivigil?schema=public
    # var.rds_username is the RDS master (migrations only). Do not copy it into the serving DATABASE_URL.
    DATABASE_URL                    = "postgresql://${var.rds_username}:${var.database_password}@${var.rds_endpoint}:${var.rds_port}/${var.rds_database_name}?schema=public"
    REDIS_URL                       = "rediss://${var.redis_primary_endpoint}:6379"
    OMNIVIGIL_JWT_SECRET_REF        = "aws:${var.name}/app#OMNIVIGIL_JWT_SECRET"
    OMNIVIGIL_API_KEY_PEPPER_REF    = "aws:${var.name}/app#OMNIVIGIL_API_KEY_PEPPER"
    OMNIVIGIL_EVIDENCE_HMAC_KEY_REF = "aws:${var.name}/app#OMNIVIGIL_EVIDENCE_HMAC_KEY"
    OMNIVIGIL_JWT_SECRET            = "REPLACE-IN-FIRST-ROTATION-32BYTES-MIN"
    OMNIVIGIL_API_KEY_PEPPER        = "REPLACE-IN-FIRST-ROTATION-32BYTES-MIN"
    OMNIVIGIL_EVIDENCE_HMAC_KEY     = "REPLACE-IN-FIRST-ROTATION-32BYTES-MIN"
    OMNIVIGIL_AI_API_KEY            = "REPLACE-IN-FIRST-ROTATION"
    POSTGRES_PASSWORD               = var.database_password
  })
}

data "aws_iam_policy_document" "irsa_assume" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [var.oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${var.oidc_provider_url}:sub"
      values   = [var.service_account]
    }
    condition {
      test     = "StringEquals"
      variable = "${var.oidc_provider_url}:aud"
      values   = ["sts.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "irsa" {
  name               = "${var.name}-irsa"
  assume_role_policy = data.aws_iam_policy_document.irsa_assume.json
}

data "aws_iam_policy_document" "secrets_read" {
  statement {
    sid       = "ReadAppSecret"
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
    resources = [aws_secretsmanager_secret.app.arn]
  }
  statement {
    sid       = "DecryptSecret"
    actions   = ["kms:Decrypt"]
    resources = [var.kms_key_arn]
  }
}

resource "aws_iam_role_policy" "secrets_read" {
  name   = "secrets-read"
  role   = aws_iam_role.irsa.id
  policy = data.aws_iam_policy_document.secrets_read.json
}

output "app_secret_arn" {
  value = aws_secretsmanager_secret.app.arn
}

output "irsa_role_arn" {
  value = aws_iam_role.irsa.arn
}

output "irsa_role_name" {
  value = aws_iam_role.irsa.name
}
