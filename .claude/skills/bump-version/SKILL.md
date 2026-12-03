---
name: bump-version
description: Bump the capyshield release version (Cargo workspace, internal crate deps, Cargo.lock, npm package). Use when the user asks to bump, set, or change the capyshield version, or to prepare a release.
---

# Bump the capyshield version

`Cargo.toml` is the source of truth: `release.yml` fails unless the `v*` tag matches it, crates.io publishes it, and PyPI reads it via `dynamic = ["version"]` in `pyproject.toml`. Don't edit any of those three places separately.

Set `OLD` and `NEW` to bare semver values, with no `v` prefix. Ask the user if `NEW` isn't clear.

## 1. Cargo workspace

The `[workspace.package] version` and every internal `capyshield-*` dependency in the root `Cargo.toml` carry the version. Member crates use `version.workspace = true`, so leave them alone.

```bash
sed -i '' "s/\"$OLD\"/\"$NEW\"/g" Cargo.toml   # macOS sed; on Linux use: sed -i
cargo update --workspace --offline              # rewrites the capyshield-* entries in Cargo.lock
```

## 2. npm package

In `npm/capyshield/package.json`, set `version` and all four `@capyshield/*` entries under `optionalDependencies` to `NEW`. Its current value might be `0.0.0` instead of `OLD`. `npm/publish.mjs` overwrites these at publish time anyway, but the repo copy should still match.

## 3. Verify

```bash
git grep -n "$OLD" -- ':!Cargo.lock'   # should only print unrelated hits, such as third-party versions
cargo check -q
git diff --stat                         # expect Cargo.toml, Cargo.lock, npm/capyshield/package.json
```

## 4. Ship

Commit as `chore(release): bump version to $NEW`, using the `create-pr` skill if the user wants a PR. After it merges, push a tag to publish. Only do this when the user asks, because it triggers a real release to crates.io, PyPI, npm and GitHub:

```bash
git tag v$NEW && git push origin v$NEW
```

## 5. After the tag exists: README action pin

`README.md` pins the GitHub Action to a commit SHA with a `# vX.Y.Z` comment (two places). The SHA only exists after tagging, so do this in a follow-up PR:

```bash
sha=$(git rev-list -n1 v$NEW)
grep -n 'capyshield/action@' README.md   # update both lines to @$sha # v$NEW
```

Don't touch `OpenVEX v0.2.0`. That's the spec version, not ours.
