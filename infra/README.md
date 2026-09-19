# OmniVigil infrastructure (canonical)

This directory is the **only** infrastructure tree. Do not apply `terraform/aws` or root `k8s/`; those paths are pointers here.

```
infra/terraform/     AWS foundation: VPC (3 AZ), EKS + IRSA, RDS, ElastiCache, KMS, Secrets Manager, S3
infra/helm/omnivigil Production chart: API + web + worker + optional Postgres, NetworkPolicy, CSI secrets, PDB, HPA
infra/k8s/           Kustomize manifests mirroring the chart
infra/argocd/        GitOps Application + ApplicationSet for staging and production
infra/otel/          Local collector for docker compose --profile observability
```

Apply:

```bash
cp infra/terraform/terraform.tfvars.example infra/terraform/terraform.tfvars
# Restrict eks_public_access_cidrs to corporate egress.
terraform -chdir=infra/terraform init
terraform -chdir=infra/terraform plan -var-file=terraform.tfvars

kubectl apply -k infra/k8s
helm upgrade --install omnivigil infra/helm/omnivigil --namespace omnivigil --create-namespace
```

Local production parity: `docker compose -f docker-compose.prod-sim.yml --env-file .env.compose up --build` (see `docs/runbooks/compose-prod.md`).

Deploy: `docs/deployment/kubernetes.md`
Air-gap: `docs/deployment/air-gapped.md`
