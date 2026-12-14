# Kubernetes audit examples

These files demonstrate `capyshield k8s scan`.

## Files

- `all.yaml` — sample manifest with hostNetwork, privileged container, overly-permissive RBAC, secret with embedded value
- `clean.yaml` — minimal manifest with NetworkPolicy (satisfies missing-policy check)

## Quick start

```bash
# Scan all manifests together (PATH defaults to the current directory)
capyshield k8s scan examples/k8s/

# Exit 8 only on critical findings (default: high and above)
capyshield k8s scan examples/k8s/ --fail-on critical

# The NetworkPolicy in clean.yaml satisfies the missing-networkpolicy check for every
# workload in the same scan; scanning all.yaml alone reports it
capyshield k8s scan examples/k8s/all.yaml

# JSON or SARIF output
capyshield k8s scan examples/k8s/ --format json > findings.json
```
