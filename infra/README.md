# OmniVigil infrastructure.
#
# terraform/aws/   CIS-aligned AWS foundation: VPC (3 AZ), EKS + IRSA, RDS, ElastiCache, KMS, Secrets Manager
# infra/terraform/ Legacy pointer only — do not apply
# helm/omnivigil   Production chart (infra/helm/omnivigil): API+web+worker, zero-trust NP, PDB, HPA/KEDA
# argocd/          GitOps Application + ApplicationSet for staging and production
# k8s/network-policies  Default-deny templates for omnivigil, observability, monitoring
# otel/            Local collector for docker compose --profile observability
# monitoring/dashboards  Grafana JSON for scans, findings, AI agents
#
# Local production parity: docker compose -f docker-compose.prod-sim.yml --env-file .env.prod-sim up --build
# Deploy: docs/deployment/kubernetes.md
# Air-gap: docs/deployment/air-gapped.md
