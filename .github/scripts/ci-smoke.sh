#!/usr/bin/env bash
# Smoke test of the release binary, shared by ci.yml (Linux) and ci-macos.yml (macOS).
# The examples are deliberately vulnerable: each scan must fail with its module's exit code
# (6 secrets, 7 container, 8 k8s, 9 scan, 10 agent).
set -euo pipefail

B=./target/release/capyshield
"$B" --version
"$B" watch -- curl -sS -o /dev/null https://example.com

expect() {
  want=$1
  shift
  set +e
  "$@" >/dev/null
  got=$?
  set -e
  [ "$got" -eq "$want" ] || { echo "::error::$* exited $got, want $want"; exit 1; }
}
expect 6 "$B" secrets scan --fail-on critical examples/secrets/scan-files/
expect 7 "$B" container scan --fail-on critical examples/container/
expect 8 "$B" k8s scan --fail-on critical examples/k8s/
expect 10 "$B" agent mcp scan --fail-on critical examples/agent/.mcp.json
expect 9 "$B" scan examples/ --fail-on critical
expect 0 "$B" scan examples/k8s/clean.yaml --fail-on critical
expect 0 "$B" k8s scan --fail-on critical examples/k8s/clean.yaml
expect 0 "$B" sbom generate --format cyclonedx --output "$RUNNER_TEMP/sbom.cdx.json" examples/sbom/
expect 0 "$B" report generate --fail-on critical examples/report/
