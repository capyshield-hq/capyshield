# Whole-repo scan demo. Render from the repo root (offline):
#   cargo build --release && vhs docs/demos/scan.tape
# Output: docs/public/demos/scan.gif
# Scans the deliberately vulnerable examples/ (secrets, workflows, Dockerfiles, Kubernetes, MCP configs, auto-run files) in one pass.

Output docs/public/demos/scan.gif

Set Shell "bash"
Set FontSize 12
Set Width 1280
Set Height 620
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms

Hide
Type `export PATH="$PWD/target/release:$PATH" HOME="$(mktemp -d)" PS1='$ ' && clear`
Enter
Show

Type "# Secrets, workflows, Dockerfiles, Kubernetes, MCP configs and auto-run files in one pass"
Sleep 600ms
Enter
Type "capyshield scan examples/"
Sleep 400ms
Enter
Sleep 3s
Type `echo "exit code: $?"`
Sleep 400ms
Enter
Sleep 2.5s
