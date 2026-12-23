# Post-quantum readiness demo for the README. Render from the repo root (needs network):
#   cargo build --release && vhs docs/demos/pq.tape
# Output: docs/public/demos/pq.gif

Output docs/public/demos/pq.gif

Set Shell "bash"
Set FontSize 14
Set Width 1280
Set Height 620
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 25ms

# Off-camera setup: local binary on PATH, a throwaway HOME (so no personal paths show up),
# and a throwaway project with a lockfile and an empty npm cache (so real registry traffic shows).
Hide
Type `export PATH="$PWD/target/release:$PATH" HOME="$(mktemp -d)" PS1='$ '`
Enter
Type `cd "$(mktemp -d)" && echo '{"dependencies":{"left-pad":"1.3.0"}}' > package.json`
Enter
Type `npm install --package-lock-only --no-audit --no-fund >/dev/null 2>&1; export npm_config_cache="$(mktemp -d)" && clear`
Enter
Sleep 2.5s
Show

# 1. Real traffic: is npm ci protected against harvest-now-decrypt-later?
Type "# Which TLS connections does npm ci make, and are they post-quantum?"
Sleep 600ms
Enter
Type "capyshield pq -- npm ci --no-audit --no-fund"
Sleep 400ms
Enter
Sleep 5s

Enter

# 2. Probe hosts directly and write a CycloneDX 1.6 CBOM for auditors.
Type "# Probe hosts directly and write a CycloneDX CBOM"
Sleep 600ms
Enter
Type "capyshield pq --cbom cbom.json github.com example.com pypi.org"
Sleep 400ms
Enter
Sleep 4s
Type "clear && head -20 cbom.json"
Sleep 400ms
Enter
Sleep 3s
