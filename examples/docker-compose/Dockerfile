# Base images are pinned by digest (Dependabot keeps them current); the tag shows which release.
FROM ghcr.io/capyshield-hq/capyshield:v0.4.2@sha256:4415bfe2463913e8307f226ba917094f0e349208236b76a9b85e82e39c719872 AS capyshield

FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33
COPY --from=capyshield /usr/local/bin/capyshield /usr/local/bin/capyshield
WORKDIR /app
COPY . .
RUN capyshield guard --config capyshield.yaml -- npm ci --omit=dev
# Every process started from this image runs behind the egress guard.
ENTRYPOINT ["capyshield", "guard", "--config", "/app/capyshield.yaml", "--"]
CMD ["node", "server.js"]
