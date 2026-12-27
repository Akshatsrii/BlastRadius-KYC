FROM node:22-slim AS ui-build
WORKDIR /ui
COPY client/package*.json ./
RUN npm ci
COPY client ./
RUN npm run build

FROM node:22-slim
WORKDIR /app
ENV NODE_ENV=production
ENV HOST=0.0.0.0
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
COPY --from=ui-build /ui/dist ./client/dist
RUN node -e "const { getWorker, closeWorker } = require('./ocr'); getWorker().then(() => closeWorker())"
CMD ["node", "server.js"]
