FROM rust:1-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p capyshield

FROM alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
LABEL org.opencontainers.image.title="capyshield" \
      org.opencontainers.image.description="One security layer for your code, dependencies, infrastructure and AI agents: egress guard, secret scanning, OpenVEX reachability, auto-run detection, and CI, container, Kubernetes and MCP audits" \
      org.opencontainers.image.authors="CapyShield HQ <support@capyshield.com>" \
      org.opencontainers.image.source="https://github.com/capyshield-hq/capyshield" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN apk add --no-cache ca-certificates
COPY --from=build /src/target/release/capyshield /usr/local/bin/capyshield
RUN addgroup -g 10001 capyshield && adduser -D -u 10001 -G capyshield capyshield
USER 10001:10001
ENTRYPOINT ["capyshield"]
