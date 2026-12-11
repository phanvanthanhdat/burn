FROM node:20-alpine

WORKDIR /app
COPY package.json ./
COPY src ./src
COPY public ./public
COPY sdk ./sdk
COPY bin ./bin

RUN addgroup -S rigsec && adduser -S rigsec -G rigsec \
  && mkdir -p /app/data \
  && chown -R rigsec:rigsec /app

USER rigsec
EXPOSE 4134

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4134
ENV RIGSECFORGE_DATA_FILE=/app/data/rigsecforge.json

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:4134/api/v1/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "src/server.js"]
