FROM node:22-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund && npm cache clean --force
COPY server.js proxy.js ./
USER node
EXPOSE 3000
CMD ["node", "server.js"]
