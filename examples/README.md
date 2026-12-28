# Examples

| Directory | What it shows |
|---|---|
| [`github-actions/`](github-actions/) | Guard `npm ci` in CI, audit the workflows themselves, and gate releases on reachable CVEs with OpenVEX output (from Trivy, or no scanner at all) |
| [`gitlab-ci/`](gitlab-ci/), [`bitbucket/`](bitbucket/), [`azure-pipelines/`](azure-pipelines/) | The same offline `scan` gate (and optional `--sync`) on GitLab CI, Bitbucket Pipelines and Azure Pipelines, plus the scanner-free dependency check (`vex`, CLI 0.4.2+) |
| [`docker-compose/`](docker-compose/) | Bake capyshield into an app image so every container run is guarded |
| [`sample-output/`](sample-output/) | Real output from every command: terminal captures, egress reports, an emitted policy, OpenVEX, the VEX summary and a redacted sync payload |
| [`claude-code/`](claude-code/) | Wrap Claude Code and MCP servers so prompt-injected agents can't leak `.env` secrets |
| [`secrets/`](secrets/) | Secret scanning over files, staged changes and history, with an allowlist (also `allowlist:` in `capyshield.yaml` for `scan`) and a baseline |
| [`sbom/`](sbom/) | CycloneDX and SPDX SBOMs generated offline from `Cargo.lock` and `package-lock.json` |
| [`container/`](container/) | A deliberately insecure Dockerfile and compose file for `capyshield container` |
| [`k8s/`](k8s/) | Insecure and hardened Kubernetes manifests for `capyshield k8s` |
| [`agent/`](agent/) | A risky `.mcp.json` for `capyshield agent mcp scan` |
| [`autorun/`](autorun/) | A repository that runs code when opened or installed, for `capyshield autorun scan` (its scripts only print) |
| [`report/`](report/) | The unified report in terminal, JSON, SARIF and self-contained HTML form |
