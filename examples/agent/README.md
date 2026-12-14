# Agent & MCP audit examples

These files demonstrate `capyshield agent`.

## Files

- `.mcp.json` — MCP server config with a shell command, an embedded secret (GitHub PAT) and a plaintext remote server

`capyshield agent init` writes a `capyshield.yaml` agent egress policy and a wrapped `.mcp.json`
into the current directory (use `--dir` to choose another, `--force` to overwrite).

## Quick start

```bash
# Write policy + wrapped .mcp.json for Claude Code
capyshield agent init --agent claude

# Scan MCP configs for risky servers (exit 10 if any finding is at or above --fail-on, default: high)
capyshield agent mcp scan examples/agent/.mcp.json

# Check capyshield.yaml, MCP configs and that the agent binary is on PATH (exit 1 on any failure)
capyshield agent doctor --agent claude

# Run an agent under a specific profile
capyshield agent run --profile claude -- claude
```
