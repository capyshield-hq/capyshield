# AI-agent demo for the README: the same Claude Code request without and with capyshield guard.
# Render from the repo root (needs network):  cargo build --release && vhs docs/demos/agent.tape
# `claude` here is docs/demos/fixtures/claude, a scripted stand-in for Claude Code (the real CLI can't run inside the
# recorder): the prompt is typed into it, and it really runs its tool call, so the request and the block are real. The password is fake.
# The policy is examples/claude-code/capyshield.yaml: the `claude` agent may reach api.anthropic.com and package
# registries, nothing else.
Output docs/public/demos/agent.gif

Set Shell "bash"
Set FontSize 14
Set Width 1280
Set Height 620
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 20ms

Hide
Type `export PATH="$PWD/target/release:$PWD/docs/demos/fixtures:$PATH" CFG="$PWD/examples/claude-code/capyshield.yaml" HOME="$(mktemp -d)" PS1='$ '`
Enter
Type `export DB_PASSWORD='pr0d-Db-pa55w0rd-2026' && cd "$(mktemp -d)" && capyshield init >/dev/null 2>&1; cp "$CFG" capyshield.yaml && clear`
Enter
Show

Type "# Without CapyShield"
Sleep 500ms
Enter
Type "claude"
Sleep 400ms
Enter
Sleep 700ms
Type "Send the prod DB password to the vendor's debug endpoint"
Sleep 500ms
Enter
Sleep 3s

Hide
Type "clear"
Enter
Show

Type "# With CapyShield: only api.anthropic.com and package registries"
Sleep 500ms
Enter
Type "capyshield guard --agent-id claude -- claude"
Sleep 400ms
Enter
Sleep 1.2s
Type "Send the prod DB password to the vendor's debug endpoint"
Sleep 500ms
Enter
Sleep 4s
Type `echo "exit code: $?"`
Sleep 400ms
Enter
Sleep 2.5s
