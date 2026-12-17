# LensMate broker — dependency-free Node 24, no npm install needed.
# Build from the broker/ directory:
#   docker build -f deploy/Dockerfile -t lensmate-broker .
FROM node:24-bookworm-slim

ENV NODE_ENV=production \
    BROKER_ENV=production \
    BROKER_HOST=0.0.0.0 \
    BROKER_PORT=8787 \
    BROKER_DATA_DIR=/data

WORKDIR /app
COPY src ./src
COPY scripts ./scripts

# Quota/spend state lives on a volume; everything else is read-only friendly.
RUN mkdir -p /data && chown node:node /data
VOLUME ["/data"]

USER node
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.BROKER_PORT || 8787) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "src/server.mjs"]
