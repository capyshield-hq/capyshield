# Container audit demo. Render from the repo root (offline):
#   cargo build --release && vhs docs/demos/container.tape
# Output: docs/public/demos/container.gif
# Uses the example Dockerfile and docker-compose.yml in examples/container/ (secret in ENV, curl|bash, privileged service).

Output docs/public/demos/container.gif

Set Shell "bash"
Set FontSize 14
Set Width 1280
Set Height 620
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms

Hide
Type `export PATH="$PWD/target/release:$PATH" HOME="$(mktemp -d)" PS1='$ ' && clear`
Enter
Show

Type "# Audit the example Dockerfile and compose file"
Sleep 600ms
Enter
Type "capyshield container scan examples/container/"
Sleep 400ms
Enter
Sleep 2.5s
Type `echo "exit code: $?"`
Sleep 400ms
Enter
Sleep 2s
