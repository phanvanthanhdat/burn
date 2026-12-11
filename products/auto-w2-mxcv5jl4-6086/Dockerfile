FROM node:20-alpine

WORKDIR /app
COPY package.json ./
COPY src ./src
COPY public ./public
COPY sdk ./sdk
COPY bin ./bin

RUN addgroup -S dsf && adduser -S dsf -G dsf \
  && mkdir -p /app/data \
  && chown -R dsf:dsf /app

USER dsf
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4186
ENV DSF_STORE_PATH=/app/data/dronesecforge-state.json

EXPOSE 4186
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:4186/api/v1/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "src/server.js"]
