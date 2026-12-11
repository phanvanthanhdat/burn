FROM node:20-alpine

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=4126 \
    ROBOSECFORGE_DATA_FILE=/data/robosecforge-state.json

RUN addgroup -S robosec && adduser -S -G robosec -u 10001 robosec \
    && mkdir -p /app /data \
    && chown -R robosec:robosec /app /data

WORKDIR /app

COPY --chown=robosec:robosec package.json ./
COPY --chown=robosec:robosec src ./src
COPY --chown=robosec:robosec sdk ./sdk
COPY --chown=robosec:robosec bin ./bin
COPY --chown=robosec:robosec public ./public

USER robosec

EXPOSE 4126

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:4126/livez').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "src/server.js"]
