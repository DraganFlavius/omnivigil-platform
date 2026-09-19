# Production-shaped compose

Compose file: `docker-compose.prod-sim.yml` (env: `.env.compose`, never commit it).

## Up

```bash
cp .env.compose.example .env.compose
docker compose -f docker-compose.prod-sim.yml --env-file .env.compose up --build
```

Fresh Postgres volume runs `scripts/compose/init-app-role.sh` (LOGIN `omnivigil_app`, NOBYPASSRLS). Wipe `omnivigil_prod_pg` if the role is missing on an old volume.

## Migrate

`migrate` uses `MIGRATE_DATABASE_URL` (table owner `omnivigil`) → `prisma migrate deploy`, then exits. The migrate image runs as uid `65532` (Dockerfile `USER`), not root. API/worker never use the owner URL; compose sets `user: "65532:65532"` for api and worker. Engine-child defaults to host spawn as that same uid; set `OMNIVIGIL_SANDBOX_RUNTIME=runsc` (Linux + runsc installed) for gVisor. Windows/Darwin host runtime remains RESIDUAL.

## Health

```bash
curl -sf http://127.0.0.1:8080/health
curl -sf http://127.0.0.1:3000/login >/dev/null
```

Web BFF uses `OMNIVIGIL_INTERNAL_API_URL=http://api:8080` (compose DNS). Browser talks to `:3000` only.

## Login

Open `http://localhost:3000/login`, register or sign in. Serving DB role is `omnivigil_app`.

Validate without Docker: `./scripts/compose-prod-check.sh` and `pnpm prod:check --env .env.compose.example --allow-missing-engine-child`.
