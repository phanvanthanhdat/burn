FROM node:20-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY public ./public
COPY sdk ./sdk
COPY bin ./bin
RUN mkdir -p /app/data && chown -R node:node /app
USER node
ENV PORT=4136
ENV HOST=0.0.0.0
ENV CCUSSECFORGE_DATA_FILE=/app/data/ccussecforge-state.json
EXPOSE 4136
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:4136/health || exit 1
CMD ["node", "src/server.js"]
