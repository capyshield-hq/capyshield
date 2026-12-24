# Kubernetes audit demo. Render from the repo root (offline):
#   cargo build --release && vhs docs/demos/k8s.tape
# Output: docs/public/demos/k8s.gif
# Uses the example manifests in examples/k8s/ (privileged container, hostNetwork, wide RBAC, embedded secret).

Output docs/public/demos/k8s.gif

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

Type "# Audit the example Kubernetes manifests"
Sleep 600ms
Enter
Type "capyshield k8s scan examples/k8s/"
Sleep 400ms
Enter
Sleep 2.5s
Type `echo "exit code: $?"`
Sleep 400ms
Enter
Sleep 2s
