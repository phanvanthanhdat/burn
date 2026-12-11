FROM node:18-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY public ./public
COPY sdk ./sdk
COPY bin ./bin
RUN mkdir -p /app/data && chown -R node:node /app
USER node
ENV NODE_ENV=production
ENV PORT=4160
ENV HOST=0.0.0.0
EXPOSE 4160
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD wget -qO- http://127.0.0.1:4160/health || exit 1
CMD ["node", "src/server.js"]
