# SBOM demo. Render from the repo root (offline):
#   cargo build --release && vhs docs/demos/sbom.tape
# Output: docs/public/demos/sbom.gif
# Uses the example lockfiles in examples/sbom/; the SBOM is written to a throwaway dir off-camera.

Output docs/public/demos/sbom.gif

Set Shell "bash"
Set FontSize 14
Set Width 1280
Set Height 560
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms

Hide
Type `export PATH="$PWD/target/release:$PATH" HOME="$(mktemp -d)" PS1='$ ' && D="$(mktemp -d)" && cp -r "$PWD/examples/sbom" "$D/" && cd "$D" && clear`
Enter
Show

Type "# Generate a CycloneDX SBOM from the example lockfiles"
Sleep 600ms
Enter
Type `capyshield sbom generate --output sbom.cdx.json sbom/`
Sleep 400ms
Enter
Sleep 1.5s
Type `jq -r '"\(.bomFormat): \(.components | length) components"' sbom.cdx.json`
Sleep 400ms
Enter
Sleep 2s
