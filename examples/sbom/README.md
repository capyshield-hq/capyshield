# SBOM examples

These files demonstrate `capyshield sbom generate`.

## Files

- `Cargo.lock` — Rust lockfile
- `package-lock.json` — Node.js lockfile
- `sbom.cdx.json` — CycloneDX output example (generated)
- `sbom.spdx.json` — SPDX output example (generated)

## Quick start

```bash
# From the examples/sbom directory (reads every supported lockfile in it, not subdirectories)
capyshield sbom generate --format cyclonedx --output sbom.cdx.json
capyshield sbom generate --format spdx --output sbom.spdx.json

# Or point at a directory; without --output the SBOM goes to stdout
capyshield sbom generate examples/sbom/ > sbom.cdx.json
```

Supported lockfiles: `Cargo.lock`, `package-lock.json`, `poetry.lock`, `requirements.txt` (exact `==` pins only) and `go.mod`.

## Generated output

`sbom.cdx.json` follows CycloneDX 1.6 schema with `components` array and `dependencies` array using `dependsOn` references keyed by purl.

`sbom.spdx.json` follows SPDX 2.3 with `spdxVersion`, `packages`, and `relationships`.

Run `capyshield sbom generate --help` for all options.
