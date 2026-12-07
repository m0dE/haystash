#!/usr/bin/env bash
# Create (or update) the earlier design's storage network on DigitalOcean: 4 storage nodes.
# Idempotent: re-running it deploys the current build with a rolling restart, one node at a time.
#
#   ./deploy/digitalocean/up.sh
#
# Needs: an authenticated doctl, cargo. Writes deploy/digitalocean/.state/ (secrets, the public
# registry network.json, and control.json listing the nodes for the control key).
source "$(dirname "$0")/lib.sh"

doctl account get >/dev/null || { echo "doctl isn't authenticated (doctl auth init)" >&2; exit 1; }

# ---- infrastructure -----------------------------------------------------------------------
KEY_ID=$(doctl compute ssh-key list --format ID,Name --no-header | awk -v n="$DO_KEY_NAME" '$2==n {print $1}')
if [ -z "$KEY_ID" ]; then
  log "Registering SSH key $DO_KEY_NAME"
  KEY_ID=$(doctl compute ssh-key import "$DO_KEY_NAME" --public-key-file "$DEPLOY_KEY.pub" --format ID --no-header)
fi

create() { # create <name:region> <size>
  local name region; name=$(name_of "$1"); region=$(region_of "$1")
  if [ -z "$(ip_of "$name")" ]; then
    log "Creating $name ($2 in $region)"
    doctl compute droplet create "$name" --region "$region" --size "$2" --image "$IMAGE" \
      --ssh-keys "$KEY_ID" --tag-names "$TAG" --enable-monitoring --wait --format ID --no-header >/dev/null
  fi
}
for n in "${NODES[@]}"; do create "$n" "$NODE_SIZE"; done

if ! doctl compute firewall list --format Name --no-header | grep -qx "$TAG"; then
  log "Creating cloud firewall $TAG (inbound 22, 80, 443 only)"
  doctl compute firewall create --name "$TAG" --tag-names "$TAG" \
    --inbound-rules "protocol:tcp,ports:22,address:0.0.0.0/0,address:::/0 protocol:tcp,ports:80,address:0.0.0.0/0,address:::/0 protocol:tcp,ports:443,address:0.0.0.0/0,address:::/0 protocol:icmp,address:0.0.0.0/0,address:::/0" \
    --outbound-rules "protocol:tcp,ports:all,address:0.0.0.0/0,address:::/0 protocol:udp,ports:all,address:0.0.0.0/0,address:::/0 protocol:icmp,address:0.0.0.0/0,address:::/0" >/dev/null
fi


# ---- build --------------------------------------------------------------------------------
log "Building release binaries"
(cd "$ROOT" && cargo build --release -q -p haystash-node)

# ---- nodes --------------------------------------------------------------------------------
IPS=(); HOSTS=()
for n in "${NODES[@]}"; do ip=$(ip_of "$(name_of "$n")"); IPS+=("$ip"); HOSTS+=("$(host_of "$ip")"); done

for i in "${!NODES[@]}"; do
  name=$(name_of "${NODES[$i]}"); ip=${IPS[$i]}
  log "Installing $name ($ip)"
  wait_ssh "$ip"
  put "$ip" "$ROOT/target/release/haystash-node" "$HERE/remote/haystash-node-ctl" "$HERE/remote/node-setup.sh" "$HERE/../caddy.sh" "$CONTROL_KEY.pub" /root/
  on "$ip" "mv /root/control_ed25519.pub /root/control.pub && bash /root/node-setup.sh $name ${HOSTS[$i]}"
done

# Each node made its own signing key on first start; the registry pins them.
log "Collecting node keys and writing the registry"
IDS=(); KEYS=()
for ip in "${IPS[@]}"; do
  for _ in $(seq 1 30); do h=$(on "$ip" "curl -sf http://127.0.0.1:7401/v1/health" || true); [ -n "$h" ] && break; sleep 1; done
  IDS+=("$(echo "$h" | jq -r .node)"); KEYS+=("$(echo "$h" | jq -r .key)")
done
EPOCH=$(secret epoch_seed); TOKEN=$(secret cluster_token)
jq -n --argjson replicas "$REPLICAS" --arg epoch "$EPOCH" \
  --argjson hosts "$(printf '%s\n' "${HOSTS[@]}" | jq -R . | jq -s .)" \
  --argjson keys "$(printf '%s\n' "${KEYS[@]}" | jq -R . | jq -s .)" \
  '{nodes: [range(0; $hosts|length) as $i | {url: ("https://" + $hosts[$i]), key: $keys[$i]}], replicas: $replicas, epoch_seed: $epoch}' \
  > "$STATE/network.json"
jq -n --arg key "$CONTROL_KEY" --argjson hosts "$(printf '%s\n' "${IPS[@]}" | jq -R . | jq -s .)" '{hosts: $hosts, key: $key}' > "$STATE/control.json"
cp "$STATE/network.json" "$HERE/network.json"   # the public registry (no secrets) for apps

registry=$(IFS=,; echo "${IDS[*]}")
for i in "${!NODES[@]}"; do
  ip=${IPS[$i]}
  peers=$(for j in "${!HOSTS[@]}"; do if [ "$j" != "$i" ]; then printf 'https://%s,' "${HOSTS[$j]}"; fi; done | sed 's/,$//')
  log "Configuring $(name_of "${NODES[$i]}") and restarting it (rolling: the others keep serving)"
  on "$ip" "umask 077; cat > /etc/haystash-node.env" <<EOF
HAYSTASH_REGISTRY=$registry
HAYSTASH_REPLICAS=$REPLICAS
HAYSTASH_EPOCH_SEED=$EPOCH
HAYSTASH_PEERS=$peers
HAYSTASH_CLUSTER_TOKEN=$TOKEN
HAYSTASH_RATE=200
EOF
  on "$ip" "systemctl restart haystash-node"
  for _ in $(seq 1 30); do on "$ip" "curl -sf http://127.0.0.1:7401/v1/health >/dev/null" && break; sleep 1; done
done


# ---- wait for HTTPS everywhere ------------------------------------------------------------
log "Waiting for TLS certificates"
mapfile -t HOSTS < <(jq -r '.nodes[].url | sub("^https://"; "")' "$STATE/network.json")
for h in "${HOSTS[@]}"; do
  for _ in $(seq 1 60); do curl -sf "https://$h/v1/health" -o /dev/null 2>/dev/null && break; sleep 3; done
done

log "Alerting (uptime checks, disk/memory/CPU)"
"$HERE/monitoring.sh"

log "Done"
for h in "${HOSTS[@]}"; do echo "  Node:            https://$h/v1/health"; done
