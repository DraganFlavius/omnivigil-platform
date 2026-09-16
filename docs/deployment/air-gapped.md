# Air-gapped enterprise deployment

No outbound network after image load. External analyzers are optional.

## 1. Transfer

On a connected machine:

```bash
pnpm install --frozen-lockfile
pnpm build
pnpm run generate-sbom
docker build -f apps/api/Dockerfile --target api -t omnivigil/api:0.1.0 .
docker build -f apps/web/Dockerfile --target web -t omnivigil/web:0.1.0 .
docker build -f packages/Dockerfile --target worker -t omnivigil/worker:0.1.0 .
docker save omnivigil/api:0.1.0 omnivigil/web:0.1.0 omnivigil/worker:0.1.0 postgres:16-alpine redis:7.4-alpine | gzip > omnivigil-images.tgz
```

Copy `omnivigil-images.tgz`, `infra/helm`, `docs`, `sbom/`, and `pnpm-lock.yaml` via approved media.

## 2. Load

```bash
gzip -dc omnivigil-images.tgz | docker load
# or ctr images import for containerd
```

## 3. Runtime flags

```
NODE_ENV=production
OMNIVIGIL_SKIP_EXTERNAL_TOOLS=true
OMNIVIGIL_SANDBOX_RUNTIME=process          # or gvisor if runsc is installed offline
OMNIVIGIL_SANDBOX_ALLOW_PROCESS=true       # required if gVisor/Firecracker images are absent
OMNIVIGIL_SECRETS_PROVIDER=env             # or vault on an internal cluster
OMNIVIGIL_ALLOW_PRIVATE_URLS=true          # only if scanners target RFC1918 owner assets
```

Do **not** set `OMNIVIGIL_ALLOW_PRIVATE_URLS` if the API can be induced to fetch attacker URLs.

## 4. OpenAPI

`/docs` is self-hosted HTML. It does not load unpkg or any CDN.

## 5. Dogfood

After migrate:

```
OMNIVIGIL_SKIP_EXTERNAL_TOOLS=true node scripts/dogfood-scan.mjs
```

Engines scan bundled fixtures plus `packages/core/src` — still owner-only, still no exploits.
