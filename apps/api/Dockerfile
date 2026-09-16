FROM node:20-alpine AS base
WORKDIR /app
RUN corepack enable

FROM base AS deps
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml* .npmrc ./
COPY apps/api/package.json apps/api/package.json
COPY apps/web/package.json apps/web/package.json
COPY packages ./packages
RUN find packages -type f ! -name package.json -delete
RUN pnpm install --frozen-lockfile

FROM deps AS build
COPY . .
RUN pnpm --filter @omnivigil/api... build

FROM node:20-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV OMNIVIGIL_SANDBOX_WORKDIR=/tmp/omnivigil
RUN addgroup -S -g 65532 omnivigil && adduser -S -u 65532 -G omnivigil omnivigil \
  && mkdir -p /tmp/omnivigil && chown -R omnivigil:omnivigil /tmp/omnivigil
COPY --from=build /app/apps/api/dist ./dist
COPY --from=build /app/apps/api/prisma ./prisma
COPY --from=build /app/apps/api/package.json ./package.json
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/apps/api/node_modules ./apps/api/node_modules
COPY --from=build /app/packages ./packages
USER 65532:65532
EXPOSE 8080
CMD ["node", "dist/main.js"]
