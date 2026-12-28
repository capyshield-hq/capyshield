# Base images are pinned by digest (Dependabot keeps them current); the tag shows which release.
FROM ghcr.io/capyshield-hq/capyshield:v0.6.0@sha256:494168f46c3886e6af80b46b3de833d566ecae97d42ee774931ac9e12fd80b74 AS capyshield

FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33
COPY --from=capyshield /usr/local/bin/capyshield /usr/local/bin/capyshield
WORKDIR /app
COPY . .
RUN capyshield guard --config capyshield.yaml -- npm ci --omit=dev
# Every process started from this image runs behind the egress guard.
ENTRYPOINT ["capyshield", "guard", "--config", "/app/capyshield.yaml", "--"]
CMD ["node", "server.js"]
