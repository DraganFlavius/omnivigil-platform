# OmniVigil API / scan worker
# Multi-stage: deps (pnpm fetch) → build → distroless non-root runtime.
# .env files are excluded by .dockerignore and are never COPY'd. Secrets are
# injected at runtime (Kubernetes Secret / Secrets Store CSI / env).

FROM node:24-bookworm-slim AS tooling
WORKDIR /opt/toolchains
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 python3-venv rustc cargo ca-certificates \
  && rm -rf /var/lib/apt/lists/*
# Analyzer toolchains stay in this unused stage and never reach the runtime.

FROM node:24-bookworm-slim AS base
WORKDIR /app
ENV PNPM_HOME=/usr/local/share/pnpm
ENV PNPM_STORE_DIR=/pnpm/store
ENV PATH="${PNPM_HOME}:${PATH}"
RUN corepack enable && corepack prepare pnpm@11.17.0 --activate

FROM base AS deps
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/*
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml* .npmrc turbo.json ./
COPY apps/api/package.json apps/api/package.json
COPY apps/web/package.json apps/web/package.json
COPY packages ./packages
RUN find packages -type f ! -name package.json -delete
RUN --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    pnpm fetch --frozen-lockfile
RUN --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    pnpm install --offline --frozen-lockfile

FROM deps AS build
COPY . .
# Defense in depth: never ship local dotenv files even if dockerignore is bypassed.
RUN rm -f .env .env.* apps/api/.env apps/web/.env \
  && pnpm --filter @omnivigil/api... build \
  && pnpm --filter @omnivigil/api prisma:generate

FROM node:24-bookworm-slim AS migrate
WORKDIR /app
ENV NODE_ENV=production
ENV HOME=/tmp
RUN useradd --uid 65532 --user-group --create-home --home-dir /tmp/omnivigil omnivigil
COPY --from=build --chown=65532:65532 /app/apps/api/prisma ./prisma
COPY --from=build --chown=65532:65532 /app/apps/api/package.json ./package.json
COPY --from=build --chown=65532:65532 /app/node_modules ./node_modules
COPY --from=build --chown=65532:65532 /app/apps/api/node_modules ./apps/api/node_modules
USER 65532:65532
CMD ["node", "node_modules/prisma/build/index.js", "migrate", "deploy", "--schema", "/app/prisma/schema.prisma"]

FROM gcr.io/distroless/nodejs24-debian12:nonroot AS api
WORKDIR /app
ENV NODE_ENV=production
ENV OMNIVIGIL_SANDBOX_WORKDIR=/tmp/omnivigil
COPY --from=build --chown=65532:65532 /app/apps/api/dist ./dist
COPY --from=build --chown=65532:65532 /app/apps/api/prisma ./prisma
COPY --from=build --chown=65532:65532 /app/apps/api/package.json ./package.json
COPY --from=build --chown=65532:65532 /app/node_modules ./node_modules
COPY --from=build --chown=65532:65532 /app/apps/api/node_modules ./apps/api/node_modules
COPY --from=build --chown=65532:65532 /app/packages ./packages
USER 65532:65532
EXPOSE 8080
CMD ["dist/main.js"]

FROM api AS worker
CMD ["dist/worker.js"]
