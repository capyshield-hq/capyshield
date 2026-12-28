# Auto-run audit demo. Render from the repo root (offline):
#   cargo build --release && vhs docs/demos/autorun.tape
# Output: docs/public/demos/autorun.gif
# Scans examples/autorun/, a repository shaped like the ones the 2026 npm worms left behind (its scripts only print).

Output docs/public/demos/autorun.gif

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

Type "# What runs if you open this repo in Claude Code, VS Code or Cursor, or npm install it?"
Sleep 600ms
Enter
Type "capyshield autorun scan examples/autorun/"
Sleep 400ms
Enter
Sleep 4s
Type `echo "exit code: $?"`
Sleep 400ms
Enter
Sleep 3s
