# OmniVigil infrastructure.
#
# terraform/aws/     CIS-aligned AWS modules: VPC (3 AZ), EKS + IRSA, RDS, ElastiCache, KMS, Secrets Manager, S3
# infra/terraform/   Production Terraform root that composes those modules (VPC, EKS, RDS, Redis, S3)
# helm/omnivigil     Production chart: API + web + worker + optional Postgres, zero-trust NP, CSI secrets, PDB, HPA
# k8s/               Kustomize manifests mirroring the chart (api, web, postgres, worker, NetworkPolicy, SecretProviderClass)
# argocd/            GitOps Application + ApplicationSet for staging and production
# otel/              Local collector for docker compose --profile observability
#
# Apply cluster manifests:
#   kubectl apply -k infra/k8s
#   helm upgrade --install omnivigil infra/helm/omnivigil --namespace omnivigil --create-namespace
#
# Local production parity: docker compose -f docker-compose.prod-sim.yml --env-file .env.prod-sim up --build
# Deploy: docs/deployment/kubernetes.md
# Air-gap: docs/deployment/air-gapped.md
