# OmniVigil infrastructure.
#
# terraform/     AWS provider placeholders (VPC, RDS, compute).
# helm/omnivigil Production chart: non-root, NetworkPolicy, PDB, gVisor RuntimeClass, secret refs.
# otel/          Local collector for docker compose --profile observability.
#
# Deploy: docs/deployment/kubernetes.md
# Air-gap: docs/deployment/air-gapped.md
