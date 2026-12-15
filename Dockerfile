FROM rust:1-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p capyshield

FROM alpine:3@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
LABEL org.opencontainers.image.title="capyshield" \
      org.opencontainers.image.description="One security layer for your code, dependencies, infrastructure and AI agents: egress guard, secret scanning, OpenVEX reachability, and CI, container, Kubernetes and MCP audits" \
      org.opencontainers.image.authors="CapyShield HQ <support@capyshield.com>" \
      org.opencontainers.image.source="https://github.com/capyshield-hq/capyshield" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN apk add --no-cache ca-certificates
COPY --from=build /src/target/release/capyshield /usr/local/bin/capyshield
ENTRYPOINT ["capyshield"]
