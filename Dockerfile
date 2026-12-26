FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
USER node
HEALTHCHECK --interval=30s --timeout=3s CMD node src/cli.js --help > /dev/null || exit 1
ENTRYPOINT ["node", "src/cli.js"]
