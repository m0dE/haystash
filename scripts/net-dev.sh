#!/usr/bin/env bash
# The hotel example on a local Haystash network (prototype, local only).
#
#   scripts/net-dev.sh           build, start everything, print the URLs; Ctrl-C stops it all
#   scripts/net-dev.sh --smoke   the same, make one booking, wait until the front desks show
#                                it, print PASS or FAIL, stop, exit 0 or 1
#
# What runs (all on 127.0.0.1, ports 7700-7799, data and logs under .net-dev/):
#   devnet launcher   relays 7701 7702, coordinator 7710, gate 7711, escrow 7712, anchors 7720+
#   demo platform     7750 (availability, mock channel manager, booking fetcher, gate, grant desk)
#   front desk 1      7761 (the property's first device; device API on 7771)
#   front desk 2      7762 (joins through front desk 1 with the approval code; device API 7772)
set -euo pipefail

cd "$(dirname "$0")/.."
SMOKE=0
case "${1:-}" in
  --smoke) SMOKE=1 ;;
  "") ;;
  *) echo "usage: scripts/net-dev.sh [--smoke]"; exit 2 ;;
esac

export PATH="$HOME/.cargo/bin:$PATH" CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/app/data/home/worktrees/ticket-ad10cb4a/target}"
BIN="$CARGO_TARGET_DIR/debug"
DATA=.net-dev
PROPERTY=harbour-view
PLATFORM=http://127.0.0.1:7750
DESK1=http://127.0.0.1:7761
DESK2=http://127.0.0.1:7762

PIDS=()
stop_all() {
  local p
  for p in "${PIDS[@]:-}"; do
    [ -n "$p" ] && kill "$p" 2>/dev/null || true
  done
  for p in "${PIDS[@]:-}"; do
    [ -n "$p" ] && wait "$p" 2>/dev/null || true
  done
  PIDS=()
}
trap stop_all EXIT
trap 'echo; echo "stopping"; exit 130' INT TERM

# wait_until SECONDS WHAT PID COMMAND...: poll COMMAND every half second.
wait_until() {
  local secs=$1 what=$2 pid=$3
  shift 3
  local end=$((SECONDS + secs))
  until "$@" >/dev/null 2>&1; do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "FAIL: $what exited; see its log under $DATA/"
      return 1
    fi
    if [ "$SECONDS" -ge "$end" ]; then
      echo "FAIL: $what not ready after ${secs}s; see its log under $DATA/"
      return 1
    fi
    sleep 0.5
  done
}

desk_ready() { curl -sf "$1/api/state" | grep -q '"phase":"ready"'; }

echo "building (debug)"
cargo build -p haystash-devnet -p haystash-demo-pms --bins

rm -rf .net-dev
mkdir -p "$DATA"

echo "starting the devnet (relays, coordinator, storage nodes, gate, escrow)"
"$BIN/haystash-devnet" --data "$DATA/devnet" >"$DATA/devnet.log" 2>&1 &
PIDS+=($!)
DEVNET=$!
wait_until 30 "devnet relays" "$DEVNET" curl -sf http://127.0.0.1:7701/v1/relay
wait_until 30 "devnet coordinator" "$DEVNET" curl -sf http://127.0.0.1:7710/v1/info
# The launcher prints "ready" once the coordinator's node list holds every storage node.
wait_until 90 "devnet node list" "$DEVNET" grep -q '^ready' "$DATA/devnet.log"

echo "starting the demo platform"
"$BIN/haystash-demo-pms" platform --data "$DATA/platform" --listen 127.0.0.1:7750 \
  --relay http://127.0.0.1:7701 --relay http://127.0.0.1:7702 \
  --coordinator http://127.0.0.1:7710 --escrow http://127.0.0.1:7712 \
  --platform-id plat-0 --platform-key-file "$DATA/devnet/plat-0.key" \
  --escrow-enroll-token "$(cat "$DATA/devnet/enroll.token")" \
  >"$DATA/platform.log" 2>&1 &
PIDS+=($!)
wait_until 30 "platform" "$!" curl -sf "$PLATFORM/"

echo "starting front desk 1 (creates the property's space, lists the booking fetcher)"
"$BIN/haystash-demo-pms" frontdesk --data "$DATA/desk-1" --listen 127.0.0.1:7761 \
  --platform "$PLATFORM" --property "$PROPERTY" --device-port 7771 \
  >"$DATA/desk-1.log" 2>&1 &
PIDS+=($!)
wait_until 60 "front desk 1" "$!" desk_ready "$DESK1"

echo "starting front desk 2 (joins through front desk 1 with the approval code)"
"$BIN/haystash-demo-pms" frontdesk --data "$DATA/desk-2" --listen 127.0.0.1:7762 \
  --platform "$PLATFORM" --property "$PROPERTY" --join-from "$DESK1" --device-port 7772 \
  >"$DATA/desk-2.log" 2>&1 &
PIDS+=($!)
wait_until 60 "front desk 2" "$!" desk_ready "$DESK2"

BOOK_JSON='{"property":"harbour-view","room_type":"double","from":"2030-03-14","to":"2030-03-16","guest":{"name":"Ada Lovelace","email":"ada@example.test","phone":"+44 20 7946 0000","notes":"late arrival"}}'

cat <<EOF

haystash demo (prototype, local only, not audited)
  front desk 1   $DESK1
  front desk 2   $DESK2
  platform       $PLATFORM   (availability: $PLATFORM/availability/$PROPERTY?from=2030-03-14)
  devnet         relays http://127.0.0.1:7701 http://127.0.0.1:7702, coordinator http://127.0.0.1:7710
  logs           $DATA/*.log

Make a booking (the channel manager's part):
  curl -s -X POST $PLATFORM/mock/channel/book -H 'content-type: application/json' \\
    -d '$BOOK_JSON'

EOF

if [ "$SMOKE" = 0 ]; then
  echo "running; Ctrl-C stops everything"
  wait
  exit 0
fi

echo "smoke: booking once"
ANSWER=$(curl -s -X POST "$PLATFORM/mock/channel/book" -H 'content-type: application/json' -d "$BOOK_JSON")
echo "  platform answered: $ANSWER"
REF=$(printf '%s' "$ANSWER" | sed -n 's/.*"ref":"\([^"]*\)".*/\1/p')
if [ -z "$REF" ]; then
  echo "FAIL: the platform did not accept the booking"
  exit 1
fi
if grep -rqs "Ada Lovelace" "$DATA/platform" "$DATA/platform.log"; then
  echo "FAIL: the guest's name is on the platform's disk"
  exit 1
fi

seen() { curl -sf "$1/api/bookings" | grep -q "\"ref\":\"$REF\""; }
END=$((SECONDS + 60))
OK1=0
OK2=0
while [ "$SECONDS" -lt "$END" ]; do
  seen "$DESK1" && OK1=1
  seen "$DESK2" && OK2=1
  [ "$OK1" = 1 ] && [ "$OK2" = 1 ] && break
  sleep 0.5
done
echo "  booking $REF at front desk 1: $([ $OK1 = 1 ] && echo yes || echo no)"
echo "  booking $REF at front desk 2: $([ $OK2 = 1 ] && echo yes || echo no)"
if [ "$OK1" = 1 ] && [ "$OK2" = 1 ]; then
  echo "PASS"
  exit 0
fi
echo "FAIL"
exit 1
