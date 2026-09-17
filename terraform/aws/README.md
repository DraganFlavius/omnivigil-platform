# Moved

AWS Terraform lives in **`infra/terraform`** (modules under `infra/terraform/modules`).

This path is not a second stack. Do not `terraform apply` here.

```bash
cp infra/terraform/terraform.tfvars.example infra/terraform/terraform.tfvars
terraform -chdir=infra/terraform init
terraform -chdir=infra/terraform plan -var-file=terraform.tfvars
```

See `infra/README.md`.
