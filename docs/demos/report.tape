# Unified report demo. Render from the repo root (offline):
#   cargo build --release && vhs docs/demos/report.tape
# Output: docs/public/demos/report.gif
# Aggregates secrets/container/agent/SBOM findings over examples/container/ with remediation advice.

Output docs/public/demos/report.gif

Set Shell "bash"
Set FontSize 12
Set Width 1280
Set Height 720
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms

Hide
Type `export PATH="$PWD/target/release:$PATH" HOME="$(mktemp -d)" PS1='$ ' && clear`
Enter
Show

Type "# One report across scanners, with remediation advice"
Sleep 600ms
Enter
Type "capyshield report generate --format terminal examples/container/"
Sleep 400ms
Enter
Sleep 3.5s
Type `echo "exit code: $?"`
Sleep 400ms
Enter
Sleep 2s
