# GT Log Server (formerly GT Edge Observability and Audit Server)
# Debian slim (glibc) because the embedded DuckDB engine ships glibc builds for linux/amd64 and linux/arm64.
FROM node:22-bookworm-slim
LABEL org.opencontainers.image.title="GT Log Server" org.opencontainers.image.description="GT Log Server (formerly GT Edge Observability and Audit Server)"
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY src ./src
COPY scripts ./scripts
# The DuckDB extensions (httpfs, iceberg, avro) are fetched once at build time for this image's platform and loaded
# from disk; the running server never downloads code.
# --soft: a failed download must not fail the whole build (0.6.1); the script does not load the native DuckDB library.
# 0.6.4: the DB-IP Lite country database (CC BY 4.0, db-ip.com) for the offline Deployment country suggestion.
RUN node scripts/fetch-dbip.js --soft
RUN node scripts/fetch-duckdb-extensions.js --soft && mkdir -p vendor/duckdb-extensions && chmod -R a-w vendor
COPY migrations ./migrations
COPY public ./public
COPY client ./client
USER node
EXPOSE 8088
HEALTHCHECK --interval=30s --timeout=6s --start-period=30s CMD ["node", "scripts/healthcheck.js"]
CMD ["node", "src/server.js"]
