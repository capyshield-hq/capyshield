# Base images are pinned by digest (Dependabot keeps them current); the tag shows which release.
FROM ghcr.io/capyshield-hq/capyshield:v0.2.0@sha256:e9e41c6548047282980c6eb9d6ecee3d0c1ce882032c7875a141d4516865cbae AS capyshield

FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
COPY --from=capyshield /usr/local/bin/capyshield /usr/local/bin/capyshield
WORKDIR /app
COPY . .
RUN capyshield guard --config capyshield.yaml -- npm ci --omit=dev
# Every process started from this image runs behind the egress guard.
ENTRYPOINT ["capyshield", "guard", "--config", "/app/capyshield.yaml", "--"]
CMD ["node", "server.js"]
