# Unified report example

This file demonstrates `capyshield report generate`.

## Quick start

```bash
# Full aggregation across secrets/actions/container/k8s/agent/autorun/SBOM
capyshield report generate --format terminal

# HTML report
capyshield report generate --format html --output report.html

# JSON report (machine-readable)
capyshield report generate --format json --output report.json

# SARIF (GitHub code scanning)
capyshield report generate --format sarif --output results.sarif

# Exit 9 if any finding is at or above --fail-on (default: high)
capyshield report generate --fail-on critical

# Same checks, one command (terminal, json or sarif)
capyshield scan . --fail-on critical
```

## Generated example reports

Generated against the whole `examples/` tree (36 findings: 8 critical, 19 high, 6 medium, 3 low — secrets/container/k8s/agent/autorun; exit 9 expected). Regenerate from the repo root:

```bash
capyshield report generate --format json --output examples/report/report.json examples/
capyshield report generate --format html --output examples/report/report.html examples/
capyshield report generate --format sarif --output examples/report/results.sarif examples/
capyshield report generate --format terminal examples/ > examples/report/report-terminal.txt  # exits 9
```

| File | Format |
|---|---|
| `report.json` | Machine-readable JSON report |
| `report.html` | Self-contained HTML report (search, severity/module filters, light/dark themes, JSON export with report metadata) |
| `results.sarif` | SARIF 2.1.0 for GitHub code scanning |
| `report-terminal.txt` | Terminal output, with remediation advice |

Secret values are never shown in these files; secret findings carry sha256 fingerprints only.
