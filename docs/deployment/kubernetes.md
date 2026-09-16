# Kubernetes production deployment

Chart: `infra/helm/omnivigil`.

## Prerequisites

- Kubernetes 1.28+ (EKS 1.31 via `terraform/aws`)
- PostgreSQL 16 (RDS or in-cluster) with migrations applied (`prisma migrate deploy`)
- Secrets in Vault or AWS Secrets Manager, synced by External Secrets / Secrets Store CSI
- Optional: gVisor `runsc` RuntimeClass for analyzer pods

## Install

```bash
helm upgrade --install omnivigil infra/helm/omnivigil \
  --namespace omnivigil --create-namespace \
  --set image.tag=0.1.0 \
  --set web.image.tag=0.1.0 \
  --set secretName=omnivigil-api \
  --set web.publicApiUrl=https://omnivigil.example.com
```

The chart:

- Deploys API and web as non-root (`65532`) with read-only root filesystem, dropped capabilities, and PDBs (`minAvailable: 1`)
- Sets NetworkPolicy: API ingress only from web pods (optional ingress namespace); egress to kube-dns, PostgreSQL, and Vault/AWS
- Injects `DATABASE_URL`, JWT, API-key pepper, and evidence HMAC from `secretName` (or `*_REF` into Vault/AWS)
- Defaults `OMNIVIGIL_SANDBOX_RUNTIME=gvisor` (override to `process` only with an explicit waiver)
- Runs `prisma migrate deploy` as a Helm pre-install/pre-upgrade Job (`migrateJob.enabled`)

## Database

Migrations run automatically via the Helm hook Job. To apply them out of band:

```
kubectl -n omnivigil exec deploy/omnivigil-api -- \
  node node_modules/prisma/build/index.js migrate deploy --schema /app/prisma/schema.prisma
```

## Verification

- `GET /health` and `GET /ready`
- `GET /openapi.json` reports `"openapi": "3.1.0"`
- Create a tenant, enqueue `engine: orchestrated`, confirm findings include `complianceMappings`
