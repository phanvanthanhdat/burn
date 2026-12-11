# syntax=docker/dockerfile:1
FROM node:20-alpine

WORKDIR /app

# Create non-root runtime user and persistent data volume directory
RUN addgroup -S bessforge && adduser -S bessforge -G bessforge \
  && mkdir -p /app/data \
  && chown -R bessforge:bessforge /app

COPY --chown=bessforge:bessforge package.json ./
COPY --chown=bessforge:bessforge src ./src
COPY --chown=bessforge:bessforge public ./public
COPY --chown=bessforge:bessforge sdk ./sdk
COPY --chown=bessforge:bessforge bin ./bin

USER bessforge

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=4125 \
    BESSFORGE_DATA_FILE=/app/data/bessforge-state.json

EXPOSE 4125
VOLUME ["/app/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:4125/readyz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "src/server.js"]
