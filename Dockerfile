FROM node:24.22.3-bookworm-slim
ENV NODE_ENV=production STATE_DIR=/var/lib/bastion
WORKDIR /opt/bastion
COPY --chown=node:node package.json ./
COPY --chown=node:node src ./src
COPY --chown=node:node public ./public
COPY --chown=node:node config ./config
COPY --chown=node:node scripts ./scripts
RUN mkdir -p /var/lib/bastion && chown node:node /var/lib/bastion && chmod 700 /var/lib/bastion
USER node
EXPOSE 8080 9090
CMD ["node", "src/main.js"]
