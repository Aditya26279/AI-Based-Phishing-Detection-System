FROM node:24-alpine
WORKDIR /app
ENV HOST=0.0.0.0 PORT=8080
COPY --chown=node:node package.json ./
COPY --chown=node:node src ./src
COPY --chown=node:node data/model.json ./data/model.json
USER node
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=4s CMD ["node", "-e", "fetch('http://127.0.0.1:' + process.env.PORT + '/health').then(r => { if (!r.ok) process.exitCode = 1 }).catch(() => { process.exitCode = 1 })"]
CMD ["node", "src/cli.js", "serve"]
