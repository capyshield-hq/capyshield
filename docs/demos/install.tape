# Hero demo for the README: a dependency's install script steals a key, then the same install behind capyshield guard.
# Render from the repo root (needs network):  cargo build --release && vhs docs/demos/install.tape
# Everything is real: npm runs fixtures/left-pad-pro's install script, which posts the key to httpbin.org (it echoes
# the request back; attacker-log prints what arrived). The key is AWS's documented example key. fixtures/npm-shim maps
# the name left-pad-pro to the local fixture so it never touches the registry.
Output docs/public/demos/install.gif

Set Shell "bash"
Set FontSize 17
Set Width 1280
Set Height 540
Set Padding 28
Set Theme "Catppuccin Mocha"
Set TypingSpeed 22ms

Hide
Type `export DEMO_FIXTURES="$PWD/docs/demos/fixtures" PATH="$PWD/docs/demos/fixtures/npm-shim:$PWD/target/release:$PWD/docs/demos/fixtures:$PATH" HOME="$(mktemp -d)" PS1='$ ' NO_UPDATE_NOTIFIER=1`
Enter
Type `export AWS_SECRET_ACCESS_KEY='wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' DEMO_LEAK="$(mktemp -d)/leak" && cd "$(mktemp -d)" && printf 'audit=false\nfund=false\nforeground-scripts=true\nloglevel=error\nupdate-notifier=false\n' > .npmrc && echo '{"name":"my-app","private":true}' > package.json && clear`
Enter
Show

Type "# Any dependency's install script can read your keys."
Enter
Type "npm install left-pad-pro"
Enter
Sleep 2s
Type "attacker-log"
Enter
Sleep 3s

# capyshield init (one time: an allow list for npm, PyPI and the AI provider) runs off screen; the caption says so.
Hide
Type `rm -rf node_modules package-lock.json "$DEMO_LEAK" && capyshield init >/dev/null 2>&1 && clear`
Enter
Show

Type "# The same install, behind CapyShield (after a one-time capyshield init)."
Enter
Type "capyshield guard -- npm install left-pad-pro"
Enter
Sleep 2.5s
Type `echo "exit code $?: the CI step fails"`
Enter
Sleep 500ms
Type "attacker-log"
Enter
Sleep 3s

Hide
Type "clear && endcard && sleep 60"
Enter
Show
Sleep 6s
