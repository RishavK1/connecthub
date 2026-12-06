# Official Node24 image, resolved and pinned by manifest digest on 2026-12-05.
FROM node:24-bookworm@sha256:9a870218441ce75f25e49dff2ab2a8eefd47004b77da810b4b51986adf4cffcc AS checked
WORKDIR /app
ENV CI=true
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc ./
COPY scripts/pnpm scripts/bootstrap-pnpm.py scripts/install-policy.json ./scripts/
COPY apps/api/package.json ./apps/api/package.json
COPY apps/web/package.json ./apps/web/package.json
COPY packages/config/package.json ./packages/config/package.json
COPY packages/contracts/package.json ./packages/contracts/package.json
COPY packages/database/package.json ./packages/database/package.json
COPY packages/integration-core/package.json ./packages/integration-core/package.json
COPY packages/integrations/package.json ./packages/integrations/package.json
COPY packages/test-fixtures/package.json ./packages/test-fixtures/package.json
RUN ./scripts/pnpm install --frozen-lockfile --ignore-scripts
COPY . .
RUN ./scripts/pnpm typecheck && ./scripts/pnpm test

FROM checked AS dependencies
RUN ./scripts/pnpm --filter @connecthub/api... install --prod --frozen-lockfile --ignore-scripts

FROM node:24-bookworm@sha256:9a870218441ce75f25e49dff2ab2a8eefd47004b77da810b4b51986adf4cffcc AS runtime
WORKDIR /app
ENV NODE_ENV=production APP_MODE=live-test API_BIND_HOST=0.0.0.0
COPY --from=dependencies --chown=node:node /app/node_modules ./node_modules
COPY --from=dependencies --chown=node:node /app/apps/api ./apps/api
COPY --from=dependencies --chown=node:node /app/packages ./packages
COPY --from=dependencies --chown=node:node /app/package.json ./package.json
COPY --from=dependencies --chown=node:node /app/infra/aws/rds-global-bundle.pem ./infra/aws/rds-global-bundle.pem
USER node
EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD node -e "fetch('http://127.0.0.1:4000/health/ready').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "apps/api/src/main.ts"]
