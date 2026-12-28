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

## 3. Refresh the examples and version claims

Regenerate the outputs that print the version or show changed behaviour, from a build of this tree (`cargo build`, then put `target/debug` first on `PATH`):

- `examples/report/*`: run the four commands in `examples/report/README.md`, then update the finding counts in that README if they changed.
- `examples/sample-output/*`: rerun the commands in its `README.md` table and "How they were produced" section. Keep the files unedited apart from the shortened absolute paths that README mentions.

Then turn every "CLI releases after $OLD" (or similar wording for unreleased behaviour) in `docs/` and `README.md` into `CLI $NEW+`:

```bash
grep -rn "releases after" docs/content README.md
```

## 4. Verify

```bash
git grep -n "$OLD" -- ':!Cargo.lock'   # should only print unrelated hits, such as third-party versions
cargo check -q
git diff --stat                         # expect Cargo.toml, Cargo.lock, npm/capyshield/package.json, examples/, docs/
```

## 5. Ship

Commit as `chore(release): bump version to $NEW`, using the `create-pr` skill if the user wants a PR. After it merges, push a tag to publish. Only do this when the user asks, because it triggers a real release to crates.io, PyPI, npm and GitHub:

```bash
git tag v$NEW && git push origin v$NEW
```

## 6. Release notes

`release.yml` creates the GitHub release with `--generate-notes`, a plain list of merged PRs. Once the release exists, prepend a short highlights section (what users get, any behaviour change or new exit code) and keep the generated list below it:

```bash
gh release view v$NEW --json body -q .body > notes.md   # outside the repo, or delete it afterwards
# write the highlights at the top of notes.md
gh release edit v$NEW --notes-file notes.md
```

## 7. After the tag exists: pins

The GitHub Action is pinned to the tag's commit SHA (with a `# vX.Y.Z` comment) and the Docker image to a tag and digest. Neither exists before the release, so update them in a follow-up PR. List every pin:

```bash
git grep -n "capyshield/action@\|capyshield:v[0-9]" -- ':!*.lock'
```

Today that is one line in `README.md`, the GitHub Actions row in `docs/content/docs/installation.mdx` (its `vX.Y.Z` example further down stays generic), `docs/content/docs/integrations.mdx`, `examples/github-actions/capyshield.yml` and `examples/docker-compose/Dockerfile`.

```bash
sha=$(git rev-list -n1 v$NEW)                                              # action pins: @$sha # v$NEW
docker buildx imagetools inspect ghcr.io/capyshield-hq/capyshield:v$NEW   # Dockerfile: :v$NEW@<Digest>
```

If a hosted scanner runs a pinned CLI, update the hosted scanner's pinned CLI to `$NEW` as well.

Don't touch `OpenVEX v0.2.0`. That's the spec version, not ours.
