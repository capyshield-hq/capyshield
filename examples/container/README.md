# Container audit examples

These files demonstrate `capyshield container scan`.

## Files

- `Dockerfile` — deliberately bad: latest tag, root user, curl|bash, secret file copy, secret in ENV
- `.env` — secret file to copy
- `docker-compose.yml` — privileged, host network, risky caps, host path volume

## Quick start

```bash
# Scan the directory (finds all rules)
capyshield container scan examples/container/

# Or scan a single Dockerfile
capyshield container scan examples/container/Dockerfile

# Inspect an already-pulled local image (needs Docker; no registry is contacted)
capyshield container scan --image myimage:tag

# Exit 7 if any finding is at or above --fail-on (default: high)
capyshield container scan examples/container/ --fail-on critical
```
