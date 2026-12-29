# Base images are pinned by digest (Dependabot keeps them current); the tag shows which release.
FROM ghcr.io/capyshield-hq/capyshield:v0.6.1@sha256:c17e3c3f62a1c53ffa41d5af51ced0c0a19383a149bc8be7baa6997b0da014b5 AS capyshield

FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33
COPY --from=capyshield /usr/local/bin/capyshield /usr/local/bin/capyshield
WORKDIR /app
COPY . .
RUN capyshield guard --config capyshield.yaml -- npm ci --omit=dev
# Every process started from this image runs behind the egress guard.
ENTRYPOINT ["capyshield", "guard", "--config", "/app/capyshield.yaml", "--"]
CMD ["node", "server.js"]
