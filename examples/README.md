# Examples

| Directory | What it shows |
|---|---|
| [`github-actions/`](github-actions/) | Guard `npm ci` in CI, audit the workflows themselves, and gate releases on reachable CVEs with OpenVEX output |
| [`docker-compose/`](docker-compose/) | Bake capyshield into an app image so every container run is guarded |
| [`sample-output/`](sample-output/) | Real output from every command: terminal captures, egress reports, an emitted policy, OpenVEX, the VEX summary and a redacted sync payload |
| [`claude-code/`](claude-code/) | Wrap Claude Code and MCP servers so prompt-injected agents can't leak `.env` secrets |
