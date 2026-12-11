#!/usr/bin/env bash
# The hotel example against a real store on this machine.
#
#   scripts/dev.sh           build, start the store, run the example, leave the store running
#                            (Ctrl-C stops it)
#   scripts/dev.sh --smoke   the same, then stop; exit 0 if the example ended well, 1 if not
#
# What runs: one store on 127.0.0.1:7800 keeping its objects in .dev/store (plain files), and
# the example in crates/hotel, which keeps each front desk's files under .dev/hotel.
set -euo pipefail

cd "$(dirname "$0")/.."
SMOKE=0
case "${1:-}" in
  --smoke) SMOKE=1 ;;
  "") ;;
  *) echo "usage: scripts/dev.sh [--smoke]"; exit 2 ;;
esac

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
BIN="$CARGO_TARGET_DIR/debug"
DATA=.dev
URL=http://127.0.0.1:7800

cargo build -q -p haystash-store -p haystash-hotel
rm -rf "$DATA"
mkdir -p "$DATA/store"

"$BIN/haystash-store" --data "$DATA/store" --key-file "$DATA/store.key" --listen 127.0.0.1:7800 \
  >"$DATA/store.log" 2>&1 &
STORE=$!
trap 'kill $STORE 2>/dev/null || true; wait $STORE 2>/dev/null || true' EXIT

for _ in $(seq 50); do
  curl -fsS "$URL/v1/info" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -fsS "$URL/v1/info" >/dev/null || { echo "the store did not start; see $DATA/store.log"; exit 1; }

RESULT=0
"$BIN/haystash-hotel" demo --store "$URL" --dir "$DATA/hotel" || RESULT=1

# What the store was left holding: nothing a person can read.
if grep -rIl -e "Lovelace" -e "Turing" -e "Hopper" "$DATA/store" >/dev/null 2>&1; then
  echo "FAIL: a guest's name is readable in the store's files"
  RESULT=1
else
  echo "ok: no guest's name is in any of the store's $(find "$DATA/store" -type f | wc -l) files."
fi

if [ "$SMOKE" = 1 ]; then
  [ "$RESULT" = 0 ] && echo PASS || echo FAIL
  exit "$RESULT"
fi
echo
echo "The store is still running at $URL (objects in $DATA/store, log in $DATA/store.log)."
echo "Ctrl-C stops it."
wait "$STORE"
