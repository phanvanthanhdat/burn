FROM node:18-alpine

WORKDIR /app
COPY package.json ./
COPY src ./src
COPY public ./public
COPY sdk ./sdk
COPY bin ./bin

RUN addgroup -S hydrosec && adduser -S hydrosec -G hydrosec \
  && mkdir -p /app/data \
  && chown -R hydrosec:hydrosec /app

USER hydrosec
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4135
ENV HYDROSECFORGE_DATA_FILE=/app/data/hydrosecforge-state.json

EXPOSE 4135
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:4135/api/health || exit 1

CMD ["node", "src/server.js"]
