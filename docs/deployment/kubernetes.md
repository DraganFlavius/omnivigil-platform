# Kubernetes production deployment

Chart: `infra/helm/omnivigil`.

## Prerequisites

- Kubernetes 1.28+ (EKS 1.31 via `infra/terraform`)
- PostgreSQL 16 (RDS or in-cluster) with migrations applied (`prisma migrate deploy`)
- Secrets in Vault or AWS Secrets Manager, synced by External Secrets / Secrets Store CSI
- Optional: gVisor `runsc` RuntimeClass for analyzer pods

## Install

```bash
helm upgrade --install omnivigil infra/helm/omnivigil \
  --namespace omnivigil --create-namespace \
  --set image.tag=0.1.0 \
  --set web.image.tag=0.1.0 \
  --set worker.image.tag=0.1.0 \
  --set migrateJob.image.tag=0.1.0-migrate \
  --set secretName=omnivigil-api \
  --set web.publicApiUrl=https://omnivigil.example.com \
  --set env.OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector.observability.svc:4318
```

The chart:

- Deploys **API**, **web**, and **worker** as non-root (`runAsUser: 65532`) with `readOnlyRootFilesystem`, dropped capabilities, tmpfs `/tmp`, and PDBs (`minAvailable: 1`)
- Autoscales API/web/worker on CPU and memory; worker queue depth via HPA external metric `omnivigil_scan_queue_depth` (optional KEDA Redis/Prometheus ScaledObject)
- Default-deny NetworkPolicy in the release namespace, then allow: `web → api:8080`, `api/worker → postgres:5432` and `redis:6379`, worker HTTPS/RPC egress, Prometheus scrape of `/metrics`
- Injects `DATABASE_URL`, JWT, API-key pepper, and evidence HMAC from `secretName` (or `*_REF` into Vault/AWS)
- Defaults `OMNIVIGIL_SANDBOX_RUNTIME=gvisor` and `OMNIVIGIL_SCAN_DEFER=true` (API enqueues; workers drain)
- Runs `prisma migrate deploy` as a Helm pre-install/pre-upgrade Job (`migrateJob` uses the bookworm migrate image tag)
- Scrapes Prometheus at **`GET /metrics`** (API :8080, worker :9464). Grafana models: `monitoring/dashboards/`

Default-deny NetworkPolicy is in `infra/k8s/networkpolicy.yaml` and `infra/helm/omnivigil` (do not apply to `kube-system`).

## GitOps (Argo CD)

Apply the AppProject and ApplicationSet from `infra/argocd/` (recommended):

```bash
kubectl apply -k infra/argocd
```

Clusters that do not run ApplicationSet can apply the equivalent static Applications:

```bash
kubectl apply -k infra/argocd/applications
```

Do not apply both kustomizations in the same cluster — Application names would collide.

Staging (`omnivigil-staging`) and production (`omnivigil-production`) sync automatically (`prune: true`, `selfHeal: true`, `CreateNamespace=true`, `RespectIgnoreDifferences=true`) from `main` using Helm chart `infra/helm/omnivigil` and value overlays in `infra/argocd/environments/<env>/values.yaml`.


## Database

Migrations run automatically via the Helm hook Job. To apply them out of band:

```
kubectl -n omnivigil exec deploy/omnivigil-api -- \
  node node_modules/prisma/build/index.js migrate deploy --schema /app/prisma/schema.prisma
```

## Verification

- `GET /health` and `GET /ready`
- `GET /metrics` (Prometheus text; no tenant labels)
- `GET /openapi.json` reports `"openapi": "3.1.0"`
- Create a tenant, enqueue `engine: orchestrated`, confirm findings include `complianceMappings`
