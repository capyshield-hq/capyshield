# Contributing to capyshield

Thanks for helping! Bug reports, new secret patterns, lockfile formats and docs fixes are all welcome.

## Development

```bash
cargo build                 # debug build, binary at target/debug/capyshield
cargo test                  # all tests, in each crate's tests/ folder (no network needed)
cargo build --release       # optimized static-ish binary
```

Rust stable (edition 2024) is required.

### Pre-commit hooks

```bash
pip install pre-commit          # or: brew install pre-commit
rustup component add rustfmt clippy
pre-commit install              # run hooks on every commit
pre-commit run --all-files      # run them on demand
```

The hooks run `cargo fmt`, `cargo clippy -D warnings`, gitleaks, typos, actionlint and basic file hygiene checks. CI runs the same hooks, plus a gitleaks scan of the full git history.

CI also runs security scanners on every PR, on `main` and weekly: zizmor (workflow security), cargo-deny (`deny.toml`: advisories, licenses, crate sources), osv-scanner (`Cargo.lock`), trivy (Dockerfile misconfigurations), CodeQL (Rust and Actions) and OpenSSF Scorecard. Pin new actions to a full commit SHA with the tag as a comment (`uses: owner/action@<sha> # v1`). To ignore an advisory, add it with a reason to both `deny.toml` and `osv-scanner.toml`; Dockerfile findings go in `.trivyignore`. If a test needs a fake credential, mark its line with `// gitleaks:allow`. The only C dependency is AWS-LC, through `aws-lc-rs`, rustls's crypto provider. It's there for post-quantum key exchange (`ring` has no ML-KEM) and builds with the system C compiler (Alpine: `musl-dev`). `tls_negotiates_post_quantum_key_exchange` in `crates/capyshield-proxy/tests/proxy.rs` fails if a dependency change drops it.

## Where things live

| Crate | Responsibility |
|---|---|
| `capyshield-policy` | `capyshield.yaml` schema, validation, host glob matching |
| `capyshield-scanner` | Builtin patterns (`src/patterns.rs`), ENV fingerprints, entropy, PII |
| `capyshield-proxy` | Forward proxy, SNI parsing, MITM CA, policy decisions, event log |
| `capyshield-reach` | Manifest, lockfile, Dockerfile and import parsing for Node.js, Python, Go, Rust, PHP, Ruby, Dart, .NET, Java/Kotlin/Scala, Elixir and OS packages |
| `capyshield-vex` | Trivy/Grype/OSV-Scanner ingestion, triage, OpenVEX output |
| `capyshield-pq` | Post-quantum categories, the TLS probe, table/Markdown/CycloneDX CBOM output |
| `capyshield-sync` | Optional cloud client |
| `capyshield` (`crates/capyshield-cli`) | CLI wiring, terminal output, exit codes, and the file scanners: `actions`, `secrets`, `container`, `k8s`, `agent`, `sbom`, `report` (`src/<module>.rs`; shared finding/SARIF helpers in `src/scan.rs`) |

The [How it works](https://docs.capyshield.com/how-it-works) page (`docs/content/docs/how-it-works.mdx`) has diagrams of every decision path: the process wrapper, CONNECT/SNI/MITM, request inspection, the scanner pipeline, post-quantum readiness, and VEX triage. Their Mermaid sources live in [`docs/diagrams/`](docs/diagrams/). If you change one of those flows, update and re-render its diagram in the same PR.

## Adding a secret pattern

Add a row to `crates/capyshield-scanner/src/patterns.rs`:

```rust
("vendor_token", &["vtok_"], r"\bvtok_[A-Za-z0-9]{32}\b"),
```

- The id is snake_case and unique (a test enforces this).
- Every match must contain at least one keyword (ASCII case-insensitive); keywords drive the Aho-Corasick prefilter.
- Regexes run on bytes with Unicode disabled; no look-around.
- Prefer a distinctive prefix over generic `key = value` heuristics, and add a positive case to `detects_known_formats` when the format is common.

## Demo GIFs

The terminal demos in the README and on the docs site are scripted in `docs/demos/*.tape` and rendered with [VHS](https://github.com/charmbracelet/vhs):

```bash
brew install vhs
cargo build --release
vhs docs/demos/watch.tape   # writes docs/public/demos/watch.gif
vhs docs/demos/install.tape # README hero: an install script's leak, then the same install under guard
vhs docs/demos/agent.tape   # Claude Code without and with guard (fixtures/claude is a scripted stand-in)
vhs docs/demos/autorun.tape # what runs when examples/autorun/ is opened or installed (its scripts only print)
vhs docs/demos/vex.tape     # VEX demo; uses the trimmed Trivy report in docs/demos/fixtures/
vhs docs/demos/pq.tape      # post-quantum readiness demo
# also: scan, container, k8s, sbom and report tapes
```

- **What runs off-camera:** a hidden setup block puts `target/release` on `PATH`, uses a throwaway `HOME` (with a CA from `capyshield init`) and a fresh npm cache, and exports AWS's documented fake `EXAMPLE` key. No personal paths or real secrets appear.
- **Network:** the recording makes real requests to `registry.npmjs.org` and `httpbin.org`.
- **Keep a tape under ~25 seconds,** hidden setup included: VHS 0.12 with ttyd 1.7.7 drops the recording at about 30 seconds of wall-clock time (`use of closed network connection`).
- **When to re-record:** whenever the terminal output of the recorded command changes. Check a few frames before committing, for example `ffmpeg -sseof -0.2 -i docs/public/demos/watch.gif -frames:v 1 last.png`.
- **Size:** keep each GIF under the 512 KB `check-added-large-files` limit.

## Fuzzing

`fuzz/` holds [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for the parsers that read untrusted input: TLS handshakes (`tls_hello`), scanner reports and VEX rules (`scanner_report`), `capyshield.yaml` (`policy`), the secret scanner (`secret_scan`) and the reachability manifest, lockfile, Dockerfile and import parsers (`reach_manifest`). It is its own workspace, so the normal build never compiles it. CI runs each target for two minutes weekly and on PRs that touch these parsers.

```bash
rustup toolchain install nightly && cargo install cargo-fuzz --locked
cp Cargo.lock fuzz/                                   # same dependency versions as the main build
cd fuzz && cargo +nightly fuzz run tls_hello -- -max_total_time=60
```

A crash saves its input under `fuzz/artifacts/<target>/`; add it as a regression test in the crate's `tests/` folder when you fix it.

## Packaging

The same native binary is distributed through several channels. All of them are built by `.github/workflows/release.yml` on a `v*` tag:

| Channel | Source |
|---|---|
| GitHub Releases, Docker (GHCR, optional Docker Hub) | `Cargo.toml`, `Dockerfile` |
| Homebrew | Not automated yet: needs the `capyshield-hq/homebrew-tap` repo and a formula-bump step |
| crates.io | workspace crates (`cargo publish --workspace`) |
| PyPI (`uvx`, `pip`) | `pyproject.toml` (maturin `bindings = "bin"`) |
| npm (`npx`) | `npm/`. Test it locally with `node npm/publish.mjs <version> <dir-with-release-tarballs>`, which packs `.tgz` files into `npm/dist/`. |

## Pull requests

- Keep changes focused and covered by a test when they change behavior.
- Tests live in each crate's `tests/` folder (no inline `#[cfg(test)]` modules). They test the public API; the binary's pure helpers live in `crates/capyshield-cli/src/lib.rs` for that reason.
- `cargo test` and `pre-commit run --all-files` must pass.
- CI also scans this repository with the CLI it just built (`capyshield scan . --fail-on high`). New test data with fake secrets or risky config goes under a `tests/` folder or into `allowlist:` in `capyshield.yaml` with a comment saying why.
- Never commit real credentials, not even revoked ones; use obviously fake values like `AKIAIOSFODNN7EXAMPLE`.
- By contributing you agree that your work is licensed under the Apache License 2.0.

Security issues go through [SECURITY.md](SECURITY.md), not public issues or PRs.
