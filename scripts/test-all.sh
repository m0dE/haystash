#!/usr/bin/env bash
# Everything: unit + property + system tests, stress suite, and the browser end-to-end test.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")/.."
cargo test --workspace
cargo run --release -p haystash-stress -- "$@"
if command -v node >/dev/null && { [ -x /usr/bin/chromium ] || [ -n "${CHROME:-}" ]; }; then
  (cd scripts && [ -d node_modules/playwright-core ] || npm i --no-save --silent playwright-core@1)
  DIR=$(mktemp -d); PORT=7399
  cargo run --release -p casefile -- --port $PORT --data "$DIR" --node-ports 7396,7397,7398 > "$DIR/server.log" 2>&1 &
  SERVER=$!; trap 'kill $SERVER 2>/dev/null || true' EXIT
  for _ in $(seq 1 120); do curl -sf localhost:$PORT/api/config >/dev/null && break; sleep 1; done
  sleep 2
  node scripts/e2e-browser.mjs http://localhost:$PORT
else
  echo "Skipping browser end-to-end test (needs node and chromium)."
fi
