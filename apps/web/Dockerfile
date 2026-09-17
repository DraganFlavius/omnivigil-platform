# OmniVigil Next.js dashboard.
# Multi-stage: pnpm fetch → standalone build → distroless Node 24 non-root.
# .env files are excluded by .dockerignore and stripped before the image ships.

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
ENV NEXT_TELEMETRY_DISABLED=1
RUN rm -f .env .env.* apps/api/.env apps/web/.env \
  && pnpm --filter @omnivigil/core build \
  && pnpm --filter @omnivigil/reporting build \
  && pnpm --filter @omnivigil/web build

FROM gcr.io/distroless/nodejs24-debian12:nonroot AS web
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=3000
ENV HOSTNAME=0.0.0.0
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=build --chown=65532:65532 /app/apps/web/.next/standalone ./
COPY --from=build --chown=65532:65532 /app/apps/web/.next/static ./apps/web/.next/static
USER 65532:65532
EXPOSE 3000
CMD ["apps/web/server.js"]
