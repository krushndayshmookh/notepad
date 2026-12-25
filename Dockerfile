# syntax=docker/dockerfile:1
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

FROM node:22-alpine
ENV NODE_ENV=production PORT=3000 HOST=0.0.0.0
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json server.js oidc.js index.html app.js manifest.json sw.js ./
COPY vendor ./vendor
COPY icons ./icons
USER node
EXPOSE 3000
CMD ["node", "server.js"]
