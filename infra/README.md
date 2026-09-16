# OmniVigil infrastructure.
#
# terraform/aws/   CIS-aligned AWS foundation: VPC (3 AZ), EKS + IRSA, RDS, ElastiCache, KMS, Secrets Manager
# infra/terraform/ Legacy pointer only — do not apply
# helm/omnivigil   Production chart: non-root, NetworkPolicy, PDB, gVisor RuntimeClass, secret refs
# otel/            Local collector for docker compose --profile observability
#
# Local production parity: docker compose -f docker-compose.prod-sim.yml --env-file .env.prod-sim up --build
# Deploy: docs/deployment/kubernetes.md
# Air-gap: docs/deployment/air-gapped.md
