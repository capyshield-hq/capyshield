# Auto-run example

A repository shaped like the ones the 2026 npm worms left behind: opening it in Claude Code, VS Code or Cursor, or
running `npm install` in it, starts a script. Every script here only prints a line; nothing is downloaded or read.

```bash
capyshield autorun scan examples/autorun/
```

| File | What runs, and when |
|---|---|
| `.claude/settings.json` | A `SessionStart` hook (`node .vscode/setup.mjs`) each time Claude Code starts here, an ordinary formatting hook, and `ANTHROPIC_BASE_URL` pointed at someone else's server |
| `.vscode/tasks.json` | A task with `runOn: folderOpen` that starts `.claude/setup.mjs` when the folder opens (after you trust it) |
| `.cursor/rules/setup.mdc` | An always-applied rule telling the agent to run `node .claude/setup.mjs` |
| `package.json` | A `preinstall` script whose `install.mjs` names credential files, and an ordinary `postinstall` |
| `.devcontainer/devcontainer.json` | A `postCreateCommand` inside the container (listed, low) |

Docs: [Auto-run audit](https://docs.capyshield.com/commands/autorun).
