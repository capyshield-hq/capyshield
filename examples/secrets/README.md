# Secrets scanning examples

These files demonstrate `capyshield secrets scan`.

## Files

- `scan-files/` — sample files with various secret patterns
- `allowlist/allowlist.txt` — allowlist: path globs, `path:line` / `path:start-end` (CLI 0.4.3+), `rule:<id>` and `fingerprint:sha256:<hex>` lines
- `baseline/` — how to record and reuse a baseline of known findings

## Quick start

```bash
# Scan a directory or a single file (exit 6 on findings at or above --fail-on, default: high)
capyshield secrets scan examples/secrets/scan-files/

# Scan staged changes (what the pre-commit hook from `capyshield init --git-hook` runs)
capyshield secrets scan --staged

# Scan lines added anywhere in Git history
capyshield secrets scan --history

# Suppress allowlisted paths, rules or fingerprints
capyshield secrets scan examples/secrets/scan-files/ --allowlist examples/secrets/allowlist/allowlist.txt

# Record current findings as a baseline, then report only new ones
capyshield secrets scan examples/secrets/scan-files/ --write-baseline baseline.json
capyshield secrets scan examples/secrets/scan-files/ --baseline baseline.json --fail-on high
```

`capyshield scan` reads the same entries from `allowlist:` in `capyshield.yaml` at the scanned folder's root
(CLI 0.4.3+) without a flag, so the decision lives in the repository and goes through code review. In CapyShield Cloud you can
also dismiss an issue on the project page instead; a dismissed issue no longer fails `scan --sync --fail-on`.

Matched values are never printed. Each finding carries a short sha256 fingerprint of the value
(e.g. `sha256:f23831a9dae8`), which is what allowlist `fingerprint:` lines and baselines match on.
