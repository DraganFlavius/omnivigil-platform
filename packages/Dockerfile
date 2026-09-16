# OmniVigil engine worker image (blockchain + traditional engines + orchestrator).
# Python/Rust analyzer toolchains exist only in the `tooling` stage and are not
# copied into the distroless runtime. Build:
#   docker build -f packages/Dockerfile --target worker -t omnivigil/worker:0.1.0 .

FROM node:24-bookworm-slim AS tooling
WORKDIR /opt/toolchains
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 python3-venv rustc cargo ca-certificates \
  && rm -rf /var/lib/apt/lists/*
# Not copied into runtime. Sandbox images that need Slither/Aderyn extend this stage.

FROM node:24-bookworm-slim AS base
WORKDIR /app
ENV PNPM_HOME=/usr/local/share/pnpm
ENV PATH="${PNPM_HOME}:${PATH}"
RUN corepack enable && corepack prepare pnpm@11.17.0 --activate

FROM base AS deps
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/*
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml* .npmrc ./
COPY apps/api/package.json apps/api/package.json
COPY apps/web/package.json apps/web/package.json
COPY packages ./packages
RUN find packages -type f ! -name package.json -delete
RUN pnpm install --frozen-lockfile

FROM deps AS build
COPY . .
RUN pnpm --filter @omnivigil/api... build \
  && pnpm --filter @omnivigil/api prisma:generate

FROM gcr.io/distroless/nodejs24-debian12:nonroot AS worker
WORKDIR /app
ENV NODE_ENV=production
ENV OMNIVIGIL_SANDBOX_WORKDIR=/tmp/omnivigil
ENV OMNIVIGIL_SKIP_EXTERNAL_TOOLS=true
COPY --from=build --chown=65532:65532 /app/apps/api/dist ./dist
COPY --from=build --chown=65532:65532 /app/apps/api/prisma ./prisma
COPY --from=build --chown=65532:65532 /app/apps/api/package.json ./package.json
COPY --from=build --chown=65532:65532 /app/node_modules ./node_modules
COPY --from=build --chown=65532:65532 /app/apps/api/node_modules ./apps/api/node_modules
COPY --from=build --chown=65532:65532 /app/packages ./packages
USER 65532:65532
CMD ["dist/worker.js"]
