<div align="center">

<img src="https://raw.githubusercontent.com/capyshield-hq/capyshield/main/docs/public/assets/logo.png" alt="CapyShield logo" width="110">

# CapyShield

**One security layer for your code, dependencies, infrastructure, and AI agents.**

Egress guard, secret scanning, CVE reachability (OpenVEX), and CI, container, Kubernetes and MCP audits,<br>
in one static Rust binary. Runs locally. No account, no telemetry.

[![CI](https://github.com/capyshield-hq/capyshield/actions/workflows/ci.yml/badge.svg)](https://github.com/capyshield-hq/capyshield/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/capyshield-hq/capyshield/badge)](https://scorecard.dev/viewer/?uri=github.com/capyshield-hq/capyshield)
[![Release](https://img.shields.io/github/v/release/capyshield-hq/capyshield?logo=github&color=24292f)](https://github.com/capyshield-hq/capyshield/releases)
[![crates.io](https://img.shields.io/crates/v/capyshield?logo=rust&logoColor=white&color=b7410e)](https://crates.io/crates/capyshield)
[![PyPI](https://img.shields.io/pypi/v/capyshield?logo=python&logoColor=white&color=3572a5)](https://pypi.org/project/capyshield/)
[![npm](https://img.shields.io/npm/v/capyshield?logo=npm&color=cb3837)](https://www.npmjs.com/package/capyshield)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/capyshield-hq/capyshield/blob/main/LICENSE)

[Docs](https://docs.capyshield.com) · [Install](https://docs.capyshield.com/installation) · [Quickstart](https://docs.capyshield.com/quickstart) · [Commands](#commands) · [Configuration](https://docs.capyshield.com/configuration) · [CI & agents](https://docs.capyshield.com/integrations)

<img src="https://raw.githubusercontent.com/capyshield-hq/capyshield/main/docs/public/demos/agent.gif" alt="Without CapyShield the agent sends the prod DB password (HTTP 200); with capyshield guard the same request is blocked (HTTP 403, exit code 2)" width="860">

</div>

---

## Why

The easiest ways to lose a credential today don't involve your own code: install scripts from hundreds of packages you didn't write, and AI agents that read untrusted text and can be prompt-injected into sending your `.env` to a stranger. Meanwhile, vulnerability scanners flag every CVE in your lockfile, whether your code can reach it or not.

CapyShield is one static Rust binary that:

- **Guards egress.** Wraps any command (`npm install`, `cargo build`, a coding agent, an MCP server), records every outbound connection, and blocks secret leaks and hosts you haven't allowed.
- **Cuts CVE noise.** Checks each Trivy, Grype or OSV-Scanner finding against your lockfiles and production imports, and writes **OpenVEX** so scanners hide what your code never reaches.
- **Audits your repo offline.** Secrets, GitHub Actions workflows, Dockerfiles and compose files, Kubernetes manifests, MCP configs and SBOMs, in one `capyshield scan my-app/`.

It runs entirely on your machine: no account, no API key, no telemetry. See [what it found on a real project](https://docs.capyshield.com/why), the [privacy and security model](https://docs.capyshield.com/security), and [how it works](https://docs.capyshield.com/how-it-works).

## Installation

CapyShield ships as one self-contained binary for **Linux** (x86_64, arm64; glibc and musl) and **macOS** (Apple Silicon, Intel, universal).

| Method | Command |
|---|---|
| **uv** (run without installing) | `uvx capyshield watch -- npm install` |
| **uv** (install as a tool) | `uv tool install capyshield` |
| **pipx / pip** | `pipx install capyshield` or `pip install capyshield` |
| **npm** (run without installing) | `npx capyshield watch -- npm install` |
| **npm** (install) | `npm install -g capyshield` or `npm install -D capyshield` |
| **Cargo** | `cargo install capyshield --locked` |
| **Homebrew** (coming soon) | `brew install capyshield-hq/tap/capyshield` |
| **Docker** | `docker run --rm -v "$PWD:/src" -w /src ghcr.io/capyshield-hq/capyshield:latest --help` |
| **Prebuilt binaries** | [GitHub Releases](https://github.com/capyshield-hq/capyshield/releases), with a SHA-256 checksum and SLSA build provenance for every archive |
| **GitHub Actions** | `uses: capyshield-hq/capyshield/action@ef9a07fba5bbb936e4d5f2284510c11ace84bd3c # v0.4.1` (pin the commit; the `version` input picks the binary, default `latest`) |

More install details, including how to update and release verification, are in the [installation guide](https://docs.capyshield.com/installation).

## Quickstart

No install needed: run it straight from PyPI or npm.

```bash
uvx capyshield watch -- npm install      # or: npx capyshield watch -- npm install
```

The full loop, once installed:

```bash
# 1. Audit a project folder: secrets, workflows, containers, k8s, MCP configs, SBOM.
capyshield scan my-app/               # or: capyshield scan .  (current folder, the default)

# 2. See what a command talks to. Zero config, nothing blocked.
capyshield watch -- npm install

# 3. Turn what you saw into a policy, then enforce it (exit 2 on violation).
capyshield watch --emit-policy capyshield.yaml -- npm ci
capyshield guard --config capyshield.yaml -- npm ci

# 4. Triage CVEs by reachability, emit OpenVEX, and hand it back to your scanner.
trivy fs --format json -o trivy-report.json my-app/
capyshield vex --input trivy-report.json --repo my-app/ --output release.openvex.json
trivy fs --vex release.openvex.json my-app/
```

`capyshield init` writes a documented `capyshield.yaml`, a `.capyshield/vex-rules.yaml`, and a local root CA for HTTPS inspection.

## Commands

Run `capyshield <command> --help` for every flag. Each command links to its docs page.

| Command | What it does | Exit on `--fail-on` |
|---|---|---|
| [`scan [PATH]`](https://docs.capyshield.com/commands/scan) | Run every offline audit below on a folder at once | `9` |
| [`watch -- <cmd>`](https://docs.capyshield.com/commands/egress-guard) | Zero-config egress audit; nothing is blocked | |
| [`guard -- <cmd>`](https://docs.capyshield.com/commands/egress-guard) | Enforce `capyshield.yaml` egress policy | `2` on blocked egress |
| [`vex`](https://docs.capyshield.com/commands/vex) | Triage a Trivy, Grype or OSV-Scanner report by reachability, emit OpenVEX | `3` |
| [`actions`](https://docs.capyshield.com/commands/actions) | Audit `.github/workflows` for unpinned actions, token exposure and script injection | `4` |
| [`pq`](https://docs.capyshield.com/commands/post-quantum) | Post-quantum TLS readiness of a command's connections or of hosts, with a CycloneDX CBOM | `5` |
| [`secrets`](https://docs.capyshield.com/commands/secrets) | Scan files, staged changes or Git history for secrets (values redacted) | `6` |
| [`container`](https://docs.capyshield.com/commands/container) | Audit Dockerfiles, compose files or a local image | `7` |
| [`k8s`](https://docs.capyshield.com/commands/kubernetes) | Audit Kubernetes manifests (no cluster contact) | `8` |
| [`report`](https://docs.capyshield.com/commands/report) | Unified report as terminal, JSON, SARIF or self-contained HTML | `9` |
| [`agent`](https://docs.capyshield.com/commands/agent) | Set up, scan and run AI coding agents and MCP servers under an egress policy | `10` |
| [`sbom`](https://docs.capyshield.com/commands/sbom) | CycloneDX or SPDX SBOM from lockfiles | |
| `init` · `presets` | Write starter config and a local CA · list host presets for `egress.allow_presets` | |

Exit code `1` means an internal error or invalid configuration. Otherwise `watch`, `guard` and `pq` pass through the wrapped command's exit code. Full table: [exit codes](https://docs.capyshield.com/how-it-works#exit-codes).

## Examples

[`examples/`](https://github.com/capyshield-hq/capyshield/tree/main/examples) has a ready-to-copy GitHub Actions workflow, a Docker Compose setup, a Claude Code / MCP setup, deliberately insecure fixtures for every scanner, and [real output from every command](https://github.com/capyshield-hq/capyshield/tree/main/examples/sample-output).

## Open source & CapyShield Cloud

This repository is the complete, standalone data plane, free under Apache 2.0. [CapyShield Cloud](https://capyshield.com) adds team features on top: a multi-project dashboard with history, team VEX rules and egress policy pulled by the CLI, domain scans, and a trust portal with an evidence pack and customer share links. Only results sync, and only with `--sync`: `vex`, `guard`, `pq` and (CLI 0.4.1+) the offline scanners `scan`, `secrets scan`, `container scan`, `k8s scan`, `agent mcp scan`, `sbom generate` and `report generate`, from CI or your laptop (one project per git remote, `--project` overrides); see the [Cloud docs](https://docs.capyshield.com/cloud/sync/).

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](https://github.com/capyshield-hq/capyshield/blob/main/CONTRIBUTING.md) for the crate layout, development setup, pre-commit hooks and how to re-record the demo GIFs, and the [local development guide](https://docs.capyshield.com/local-development). Report vulnerabilities privately as described in [SECURITY.md](https://github.com/capyshield-hq/capyshield/blob/main/SECURITY.md).

## License

[Apache License 2.0](https://github.com/capyshield-hq/capyshield/blob/main/LICENSE)
