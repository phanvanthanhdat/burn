FROM node:20-alpine

WORKDIR /app
COPY package.json ./
COPY src ./src
COPY public ./public
COPY sdk ./sdk
COPY bin ./bin

RUN addgroup -S subseasec && adduser -S subseasec -G subseasec \
    && mkdir -p /app/data \
    && chown -R subseasec:subseasec /app

USER subseasec

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4128

EXPOSE 4128

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:4128/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "src/server.js"]
