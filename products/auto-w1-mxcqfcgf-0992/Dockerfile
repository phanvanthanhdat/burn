FROM node:20-alpine

WORKDIR /app

COPY package.json ./
COPY src ./src
COPY public ./public
COPY sdk ./sdk
COPY bin ./bin
COPY README.md ./

RUN addgroup -S solarsec && adduser -S solarsec -G solarsec \
  && mkdir -p /app/data \
  && chown -R solarsec:solarsec /app

USER solarsec

ENV NODE_ENV=production
ENV PORT=4292
ENV SOLARSEC_DATA_DIR=/app/data

EXPOSE 4292

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 4292) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "src/server.js"]
