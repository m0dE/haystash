#!/usr/bin/env bash
# Stress-test the hosted network from a temporary load generator in the same metro, then delete
# the load generator. The full report lands in docs/STRESS_REPORT_HOSTED.md.
#
#   ./deploy/digitalocean/loadtest.sh [--quick] [--keep]
source "$(dirname "$0")/lib.sh"
ARGS=(); KEEP=0
for a in "$@"; do [ "$a" = --keep ] && KEEP=1 || ARGS+=("$a"); done
[ -f "$STATE/network.json" ] || { echo "Run up.sh first." >&2; exit 1; }

name=$(name_of "$LOADGEN")
if [ -z "$(ip_of "$name")" ]; then
  KEY_ID=$(doctl compute ssh-key list --format ID,Name --no-header | awk -v n="$DO_KEY_NAME" '$2==n {print $1}')
  log "Creating load generator $name ($LOADGEN_SIZE, billed hourly)"
  doctl compute droplet create "$name" --region "$(region_of "$LOADGEN")" --size "$LOADGEN_SIZE" --image "$IMAGE" \
    --ssh-keys "$KEY_ID" --tag-names "$TAG" --wait --format ID --no-header >/dev/null
fi
LG=$(ip_of "$name")
cleanup() { [ $KEEP = 1 ] || { log "Deleting the load generator"; doctl compute droplet delete "$name" --force; }; }
trap cleanup EXIT

# The nodes rate-limit per IP; exempt the load generator for the duration (rolling restart).
log "Exempting $LG from node rate limits"
for ip in $(jq -r '.hosts[]' "$STATE/control.json"); do
  on "$ip" "grep -q '$LG' /etc/haystash-node.env || sed -i 's/^HAYSTASH_RATE_EXEMPT=.*/&,$LG/' /etc/haystash-node.env; systemctl restart haystash-node"
  for _ in $(seq 1 30); do on "$ip" "curl -sf http://127.0.0.1:7401/v1/health >/dev/null" && break; sleep 1; done
done

log "Uploading the stress suite"
(cd "$ROOT" && cargo build --release -q -p haystash-stress)
wait_ssh "$LG"
jq --arg key /root/control_ed25519 '.key = $key' "$STATE/control.json" > "$STATE/control.remote.json"
put "$LG" "$ROOT/target/release/haystash-stress" "$STATE/network.json" "$STATE/control.remote.json" "$CONTROL_KEY" /root/
on "$LG" "chmod 600 /root/control_ed25519; ulimit -n 65536; cd /root && ./haystash-stress --network network.json --control control.remote.json --out report.md ${ARGS[*]:-}" | tee "$STATE/loadtest.log" || true
put_back() { scp -q "${SSH_OPTS[@]}" "root@$LG:/root/report.md" "$ROOT/docs/STRESS_REPORT_HOSTED.md"; }
put_back && log "Report: docs/STRESS_REPORT_HOSTED.md"

log "Removing the load generator's rate-limit exemption"
for ip in $(jq -r '.hosts[]' "$STATE/control.json"); do
  on "$ip" "sed -i 's/,$LG//' /etc/haystash-node.env; systemctl restart haystash-node"
  for _ in $(seq 1 30); do on "$ip" "curl -sf http://127.0.0.1:7401/v1/health >/dev/null" && break; sleep 1; done
done
