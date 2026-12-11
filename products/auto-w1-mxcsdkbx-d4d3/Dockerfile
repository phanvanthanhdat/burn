FROM node:20-alpine

WORKDIR /app
COPY package.json ./
COPY src ./src
COPY public ./public
COPY sdk ./sdk
COPY bin ./bin

RUN addgroup -S lngsf && adduser -S lngsf -G lngsf \
  && mkdir -p /app/data \
  && chown -R lngsf:lngsf /app

USER lngsf
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4132
ENV LNGSECFORGE_DATA_FILE=/app/data/lngsecforge-state.json

EXPOSE 4132
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:4132/api/v1/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "src/server.js"]
