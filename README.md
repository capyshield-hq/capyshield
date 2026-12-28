<div align="center">

<img src="https://raw.githubusercontent.com/capyshield-hq/capyshield/main/docs/public/assets/readme-banner.svg" alt="CapyShield: block the leak, fix what's reachable" width="100%">

### One security layer for your code, dependencies, infrastructure, and AI agents.

Stops secrets leaking from installs, CI and AI agents, shows which CVEs your code actually reaches,<br>
finds what runs the moment you open a repo, and audits secrets, workflows, containers, Kubernetes and MCP configs.<br>
One self-contained Rust binary. No account, no telemetry.

[![CI](https://github.com/capyshield-hq/capyshield/actions/workflows/ci.yml/badge.svg)](https://github.com/capyshield-hq/capyshield/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/capyshield-hq/capyshield/badge)](https://scorecard.dev/viewer/?uri=github.com/capyshield-hq/capyshield)
[![CapyShield open-source check](https://api.capyshield.com/check/badge/capyshield-hq/capyshield.svg)](https://trust.capyshield.com/oss/capyshield-hq/capyshield)
[![Release](https://img.shields.io/github/v/release/capyshield-hq/capyshield?logo=github&color=24292f)](https://github.com/capyshield-hq/capyshield/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/capyshield-hq/capyshield/blob/main/LICENSE)
[![npm](https://img.shields.io/npm/v/capyshield?logo=npm&color=cb3837)](https://www.npmjs.com/package/capyshield)
[![PyPI](https://img.shields.io/pypi/v/capyshield?logo=pypi&logoColor=white&color=3775a9)](https://pypi.org/project/capyshield/)
[![crates.io](https://img.shields.io/crates/v/capyshield?logo=rust&color=e43717)](https://crates.io/crates/capyshield)

[Website](https://capyshield.com) · [Docs](https://docs.capyshield.com) · [Install](https://docs.capyshield.com/installation) · [Quickstart](https://docs.capyshield.com/quickstart) · [Commands](#commands) · [Configuration](https://docs.capyshield.com/configuration) · [CI & agents](https://docs.capyshield.com/integrations)

<table>
  <tr>
    <td width="50%" align="center"><b>Audit everything</b>: <code>capyshield scan</code></td>
    <td width="50%" align="center"><b>Block the leak</b>: <code>capyshield guard</code></td>
  </tr>
  <tr>
    <td valign="top"><img src="https://raw.githubusercontent.com/capyshield-hq/capyshield/main/docs/public/demos/scan.gif" alt="capyshield scan auditing secrets, workflows, Dockerfiles, Kubernetes manifests, MCP configs and auto-run files in examples/, finding 36 issues and exiting with code 9" width="100%"></td>
    <td valign="top"><img src="https://raw.githubusercontent.com/capyshield-hq/capyshield/main/docs/public/demos/install.gif" alt="An npm package's install script sends AWS_SECRET_ACCESS_KEY to httpbin.org, which receives it. The same install under capyshield guard: the request is blocked, the step exits with code 2, and nothing arrives." width="100%"></td>
  </tr>
  <tr>
    <td width="50%" align="center"><b>Is this repo safe to open?</b>: <code>capyshield autorun scan</code></td>
    <td width="50%" align="center"><b>One report for everything</b>: <code>capyshield report</code></td>
  </tr>
  <tr>
    <td valign="top"><img src="https://raw.githubusercontent.com/capyshield-hq/capyshield/main/docs/public/demos/autorun.gif" alt="capyshield autorun scan on a repository shaped like the 2026 npm worms left behind: a Claude Code SessionStart hook whose script downloads the Bun runtime, a committed ANTHROPIC_BASE_URL, a VS Code folder-open task, a Cursor rule and an install script naming credential files; 8 findings, exit code 11" width="100%"></td>
    <td valign="top"><img src="https://raw.githubusercontent.com/capyshield-hq/capyshield/main/docs/public/demos/report.gif" alt="capyshield report generate printing one report across scanners for examples/container/, each finding with its remediation" width="100%"></td>
  </tr>
  <tr>
    <td width="50%" align="center"><b>Fix what's reachable</b>: <code>capyshield vex</code></td>
    <td width="50%" align="center"><b>Guard AI agents</b>: <code>capyshield guard --agent-id claude -- claude</code></td>
  </tr>
  <tr>
    <td valign="top"><img src="https://raw.githubusercontent.com/capyshield-hq/capyshield/main/docs/public/demos/vex.gif" alt="capyshield vex turning 22 Trivy findings into 6 affected, 2 not affected and 14 to review, exiting 3 on high severity" width="100%"></td>
    <td valign="top"><img src="https://raw.githubusercontent.com/capyshield-hq/capyshield/main/docs/public/demos/agent.gif" alt="Claude Code asked to send the prod DB password to a vendor endpoint: without CapyShield its curl to httpbin.org gets HTTP 200; under capyshield guard --agent-id claude the same request is blocked because the host isn't on Claude Code's allow list, and the run exits with code 2" width="100%"></td>
  </tr>
  <tr>
    <td width="50%" align="center"><b>See every connection</b>: <code>capyshield watch</code></td>
    <td width="50%" align="center"><b>Harden containers</b>: <code>capyshield container scan</code></td>
  </tr>
  <tr>
    <td valign="top"><img src="https://raw.githubusercontent.com/capyshield-hq/capyshield/main/docs/public/demos/watch.gif" alt="capyshield watching npm install, then blocking an AWS secret exfiltration with exit code 2" width="100%"></td>
    <td valign="top"><img src="https://raw.githubusercontent.com/capyshield-hq/capyshield/main/docs/public/demos/container.gif" alt="capyshield container scan auditing the example Dockerfile and docker-compose file, then exiting with code 7" width="100%"></td>
  </tr>
  <tr>
    <td width="50%" align="center"><b>Harden Kubernetes</b>: <code>capyshield k8s scan</code></td>
    <td width="50%" align="center"><b>Get post-quantum ready</b>: <code>capyshield pq</code></td>
  </tr>
  <tr>
    <td valign="top"><img src="https://raw.githubusercontent.com/capyshield-hq/capyshield/main/docs/public/demos/k8s.gif" alt="capyshield k8s scan auditing the example Kubernetes manifests, then exiting with code 8" width="100%"></td>
    <td valign="top"><img src="https://raw.githubusercontent.com/capyshield-hq/capyshield/main/docs/public/demos/pq.gif" alt="capyshield pq classifying the TLS hosts npm ci reaches, then probing hosts and writing a CycloneDX CBOM" width="100%"></td>
  </tr>
</table>

</div>

---

## Get started in 60 seconds

```bash
npm install -g capyshield        # or: pip install capyshield · cargo install capyshield --locked

capyshield scan .                # secrets, workflows, Dockerfiles, Kubernetes, MCP configs, auto-run files, SBOM
capyshield guard -- npm ci       # run your install behind a starter allow list (npm, PyPI, OpenAI); exit 2 on a block
capyshield init                  # write that policy to capyshield.yaml, to add your own hosts
capyshield autorun scan https://github.com/owner/repo   # 0.6.0+: what runs if you open it in Claude Code, VS Code or Cursor
```

Nothing to install for a first look: `npx capyshield scan .` or `uvx capyshield scan .`

## Why CapyShield

The easiest ways to lose a credential today don't involve your own code: install scripts from hundreds of packages you didn't write, and AI agents that read untrusted text and can be prompt-injected into sending your `.env` to a stranger. Meanwhile, vulnerability scanners flag every CVE in your lockfile, whether your code can reach it or not.

| When… | Without CapyShield | With CapyShield |
|---|---|---|
| A dependency's install script reads your `.env` and posts it out | It runs with your environment and your network; you find out when the key is abused | `capyshield guard -- npm ci` blocks every host outside your allow list (and, with TLS inspection on, any request carrying one of your secrets); exit `2` fails the build |
| You clone a repository a worm has poisoned: a Claude Code `SessionStart` hook and a VS Code folder-open task start its dropper | Opening the folder and trusting it runs the payload, with no package installed | `capyshield autorun scan <url>` shows every hook, task and install script and what each one runs, before you open it; exit `11` |
| A coding agent is prompt-injected into sending a credential | The agent can reach any host with anything it can read | `capyshield agent run --profile claude -- claude`: the same blocking, with an allow list per agent |
| Your scanner reports hundreds of CVEs | Someone triages them one by one, or nobody does | `capyshield vex` marks what your production code never imports as `not_affected` and writes OpenVEX your scanner reads back |
| Secrets, Actions workflows, Dockerfiles, Kubernetes manifests and MCP configs need checking | One tool and one config per file type | One `capyshield scan`, one exit code, SARIF for GitHub code scanning |
| A customer asks for proof | Screenshots and a spreadsheet | OpenVEX, an SBOM and a self-contained HTML report from the same run |

See [what it found on a real project](https://docs.capyshield.com/why).

### Compared with other tools

CapyShield is built to sit next to the scanners you already use: it reads Trivy, Grype and OSV-Scanner reports. What sets it apart is runtime egress control that works on any CI and on a laptop, in the same binary as the offline audits.

| | CapyShield | Harden-Runner | Socket | Snyk | Trivy | Grype | Gitleaks |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Block outbound egress at runtime, on any CI or a laptop | ✅ | ◐ GitHub Actions and self-hosted GitLab runners | ◐ blocks malicious package downloads | — | — | — | — |
| CVE reachability (hide what your code never uses) | ✅ Node (React, Next.js), Python, Go, Rust, PHP, Ruby, Dart, .NET, Java/Kotlin/Scala, Elixir, OS packages | — | ✅ full analysis on paid plans | ✅ Java, JS/TS, Python | — | — | — |
| Secrets in files and Git history | ✅ | — | ◐ via Socket Basics | ✅ | ✅ | — | ✅ |
| GitHub Actions workflow audit | ✅ | ◐ token permissions | ◐ Business/Enterprise | ◐ separate Labs tool | — | — | — |
| Dockerfile and Kubernetes checks | ✅ | — | ◐ Dockerfile via Socket Basics | ✅ Snyk IaC | ✅ | — | — |
| SBOM (CycloneDX / SPDX) | ✅ | — | ✅ | ✅ | ✅ | ◐ via Syft | — |
| Core features with no account | ✅ | ◐ public repos | ◐ firewall only | — | ✅ | ✅ | ✅ |
| License | Apache-2.0 | Apache-2.0 action; Enterprise for private repos | MIT CLI; analysis is a service | Apache-2.0 CLI; analysis is a service | Apache-2.0 | Apache-2.0 | MIT |

✅ yes · ◐ partly · — not part of the tool. Checked against each project's own documentation in December 2026: [Harden-Runner](https://github.com/step-security/harden-runner), [Socket](https://github.com/SocketDev/socket-cli), [Snyk](https://docs.snyk.io/), [Trivy](https://github.com/aquasecurity/trivy), [Grype](https://github.com/anchore/grype), [Gitleaks](https://github.com/gitleaks/gitleaks). Something out of date? Please [open an issue](https://github.com/capyshield-hq/capyshield/issues).

## What it does

### Egress guard: stop secrets leaving a command

`watch` records every connection a command makes, with nothing blocked. `guard` enforces a policy: hosts outside the allow list are refused, and secrets from your environment (any `*KEY*`, `*SECRET*`, `*TOKEN*`, `*PASSWORD*` variable, plus built-in patterns) are caught in hostnames, and in request bodies with TLS inspection on.

```bash
capyshield watch --emit-policy capyshield.yaml -- npm ci   # learn what the install needs
capyshield guard -- npm ci                                 # then enforce it
```

### AI agents and MCP servers

Run Claude Code, Codex or any agent, and the MCP servers it starts, under a per-agent allow list, so a prompt injection can't send your credentials anywhere new. `agent mcp scan` flags risky MCP configs before you run them.

```bash
capyshield agent init --agent claude    # an allow list for that agent (also codex, cursor, gemini, …)
capyshield agent run --profile claude -- claude
```

<details>
<summary><b>See it stop Claude Code from leaking a secret</b></summary>
<br>
<img src="https://raw.githubusercontent.com/capyshield-hq/capyshield/main/docs/public/demos/agent.gif" alt="Claude Code asked to send the prod DB password to a vendor endpoint: without CapyShield its curl to httpbin.org gets HTTP 200; under capyshield guard --agent-id claude the same request is blocked because the host isn't on Claude Code's allow list, and the run exits with code 2" width="860"><br><sub>In the recording, <code>claude</code> is a scripted stand-in (<code>docs/demos/fixtures/claude</code>); the tool call, the request and the block are real.</sub>
</details>

### Is this repo safe to open?

Since 2026 the npm worms don't stop at the install script: they commit a Claude Code `SessionStart` hook and a VS Code `folderOpen` task that start their dropper again on every machine that opens the repository ([The Hacker News](https://thehackernews.com/2026/08/keyv-linked-npm-worm-poisons-hundreds.html)). `autorun scan` (0.6.0+) lists every file that runs code on its own (Claude Code, Gemini CLI and Cursor hooks, risky Claude Code settings such as a committed `ANTHROPIC_BASE_URL`, VS Code folder-open tasks, dev container commands, npm install scripts, agent rules that run hidden scripts) and raises the ones whose command or script pipes a download into a shell, reads credential files, fetches the Bun runtime or is obfuscated. It only reads files.

```bash
capyshield autorun scan https://github.com/owner/repo   # cloned to a temporary folder, nothing from it runs
capyshield autorun scan --home                          # your own ~/.claude, ~/.cursor, ~/.gemini and VS Code tasks
```

`capyshield scan` includes it, so a pull request that plants a hook fails CI. Docs: [auto-run audit](https://docs.capyshield.com/commands/autorun).

### CVE reachability with OpenVEX

`vex` checks each finding against your lockfiles and production imports and records a decision for every CVE: `affected`, `not_affected`, `under_investigation` or `fixed`, as [OpenVEX](https://github.com/openvex/spec) that Trivy and Grype read back to hide the noise. It works on Trivy, Grype or OSV-Scanner reports; with a CapyShield Cloud token (0.4.2+) it can look your lockfiles up in OSV itself, sending only package names and versions.

```bash
trivy fs --format json -o trivy.json .
capyshield vex --input trivy.json --output release.openvex.json --fail-on high,critical
trivy fs --vex release.openvex.json .
```

### Offline repository audit

One command for secrets, GitHub Actions workflows, Dockerfiles and compose files, Kubernetes manifests, MCP configs, auto-run files and an SBOM. Nothing leaves the machine, and nothing is executed. Inside a Git repository it follows `.gitignore` (0.5.2+); `--include-ignored` scans ignored files too.

```bash
capyshield scan . --fail-on high --format sarif -o capyshield.sarif
```

Keep test fixtures and known false positives out with a reviewed `allowlist:` list in `capyshield.yaml` (0.4.3+; the older `.capyshield/allowlist` file is still read): path globs, `path:line` or `path:start-end` (0.4.3+), `rule:<id>`, `fingerprint:sha256:<hex>`.

### Post-quantum TLS readiness

`pq` reports which TLS connections a command (or a list of hosts) makes with post-quantum key exchange, and writes a CycloneDX CBOM.

```bash
capyshield pq api.github.com registry.npmjs.org
```

## Installation

One self-contained binary for **Linux** (x86_64, arm64; glibc and musl) and **macOS** (Apple Silicon, Intel, universal).

| Method | Command |
|---|---|
| **npm** | `npm install -g capyshield` · without installing: `npx capyshield` |
| **pip / pipx / uv** | `pip install capyshield` · `pipx install capyshield` · without installing: `uvx capyshield` |
| **Cargo** | `cargo install capyshield --locked` |
| **Docker** | `docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src ghcr.io/capyshield-hq/capyshield:latest scan .` |
| **Prebuilt binaries** | [GitHub Releases](https://github.com/capyshield-hq/capyshield/releases), each archive with a SHA-256 checksum and SLSA build provenance |

Updating and verifying a release: [installation guide](https://docs.capyshield.com/installation).

## Use it in CI

```yaml
# .github/workflows/capyshield.yml
- uses: capyshield-hq/capyshield/action@e43319a62be46cab9d97a99a4e2ed5a3d4a9e01b # v0.6.0
- run: capyshield scan . --fail-on high
- run: capyshield guard -- npm ci
```

Full workflows for GitHub Actions, GitLab CI, Bitbucket Pipelines and Azure Pipelines are in [`examples/`](https://github.com/capyshield-hq/capyshield/tree/main/examples), with [real output from every command](https://github.com/capyshield-hq/capyshield/tree/main/examples/sample-output). Agents and CI setups: [integrations](https://docs.capyshield.com/integrations).

## Commands

Run `capyshield <command> --help` for every flag.

| Command | What it does | Exit on `--fail-on` |
|---|---|---|
| [`scan [PATH]`](https://docs.capyshield.com/commands/scan) | Every offline audit below, on one folder | `9` |
| [`watch -- <cmd>`](https://docs.capyshield.com/commands/egress-guard) | Zero-config egress audit; nothing is blocked | |
| [`guard -- <cmd>`](https://docs.capyshield.com/commands/egress-guard) | Enforce the `capyshield.yaml` egress policy | `2` on blocked egress |
| [`vex`](https://docs.capyshield.com/commands/vex) | Triage CVEs by reachability and write OpenVEX | `3` |
| [`actions`](https://docs.capyshield.com/commands/actions) | Audit `.github/workflows`: unpinned actions, token exposure, script injection | `4` |
| [`pq`](https://docs.capyshield.com/commands/post-quantum) | Post-quantum TLS readiness, with a CycloneDX CBOM | `5` |
| [`secrets`](https://docs.capyshield.com/commands/secrets) | Secrets in files, staged changes or Git history (values never printed) | `6` |
| [`container`](https://docs.capyshield.com/commands/container) | Dockerfiles, compose files or a local image | `7` |
| [`k8s`](https://docs.capyshield.com/commands/kubernetes) | Kubernetes manifests, without contacting a cluster | `8` |
| [`report`](https://docs.capyshield.com/commands/report) | Unified report: terminal, JSON, SARIF or self-contained HTML | `9` |
| [`agent`](https://docs.capyshield.com/commands/agent) | Set up, scan and run AI agents and MCP servers under an egress policy | `10` |
| [`autorun scan`](https://docs.capyshield.com/commands/autorun) | What runs when a repo is opened, cloned or installed: agent hooks, folder-open tasks, install scripts; a folder, an `https://` Git URL, or `--home` | `11` |
| [`sbom`](https://docs.capyshield.com/commands/sbom) | CycloneDX or SPDX SBOM from lockfiles | |
| `init` · `presets` | Starter config and local CA · host presets for `egress.allow_presets` | |

Exit code `1` is an internal error or invalid configuration; `watch`, `guard` and `pq` otherwise pass through the wrapped command's exit code. [All exit codes](https://docs.capyshield.com/how-it-works#exit-codes).

## Scope

CapyShield is deliberately narrow, so its answers are predictable:

- **Deterministic.** Rules and allow lists decide; no language model is in the decision path, so the text that fooled an agent can't talk the guard into letting a request through.
- **Not a SAST or pentest tool.** It doesn't review your code's logic or attack your running app; pair it with tools that do.
- **Runs nothing it scans.** `scan` and the audits only read files. Only the command you put after `--` runs, under the policy.
- **Reachability is package-level.** Lockfiles, manifests and import statements (Dockerfiles for OS packages), not call graphs, across Node, Python, Go, Rust, PHP, Ruby, Dart, .NET, Java/Kotlin/Scala, Elixir and deb/rpm/apk; Java/Kotlin/Scala and Elixir check scope only, and .NET never marks a package `not_affected` for lack of a `using`. Anything it can't decide stays `under_investigation` rather than being guessed.

## Security and privacy

- **Local by default.** No account, no API key, no telemetry. Network access happens only through the commands you wrap, and with `--sync` or the Cloud lookup when you ask for them.
- **Values stay secret.** Secret values are never printed or sent; findings carry a short SHA-256 fingerprint instead.
- **Verifiable releases.** Every archive has a SHA-256 checksum and SLSA build provenance; the project is tracked by OpenSSF Scorecard.

| Command | What leaves your machine |
|---|---|
| `scan`, `secrets`, `actions`, `container`, `k8s`, `agent mcp scan`, `autorun scan`, `sbom`, `report` | Nothing |
| `autorun scan https://…` | A Git clone of that repository over HTTPS, nothing else |
| `watch`, `guard`, `agent run` | Only the wrapped command's own traffic, through the local proxy |
| `vex --input <report>` | Nothing |
| `vex` without `--input` (0.4.2+) | Package names and versions, to CapyShield's OSV mirror |
| `pq <hosts>` | A TLS handshake with each host you list |
| Any command with `--sync` | Its results (never code, file contents or secret values) to your CapyShield Cloud project, which in turn sends back your team's rules, egress policy or dismissals; `--dry-run` shows the payload |

- Read the [privacy and security model](https://docs.capyshield.com/security) and [how it works](https://docs.capyshield.com/how-it-works). Report vulnerabilities privately as described in [SECURITY.md](https://github.com/capyshield-hq/capyshield/blob/main/SECURITY.md).

## CapyShield Cloud

This repository is the complete, standalone tool, free under Apache 2.0. [CapyShield Cloud](https://capyshield.com) is optional and adds team features: one dashboard for every project's history, a GitHub App that checks each push and pull request with no workflow file, team VEX rules and egress policy pulled by the CLI, dismissals that carry across runs, domain scans, and a trust portal to share evidence with customers. Only results sync, and only with `--sync`: see [the Cloud docs](https://docs.capyshield.com/cloud/sync/).

## Contributing

Contributions are welcome. [CONTRIBUTING.md](https://github.com/capyshield-hq/capyshield/blob/main/CONTRIBUTING.md) covers the crate layout, development setup, pre-commit hooks and how to re-record the demo GIFs; see also the [local development guide](https://docs.capyshield.com/local-development).

## License

[Apache License 2.0](https://github.com/capyshield-hq/capyshield/blob/main/LICENSE)
