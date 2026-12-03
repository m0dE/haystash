#!/usr/bin/env bash
# Delete everything this deployment created (droplets tagged haystash-network, the haystash-network
# firewall and the deploy SSH key). Asks first unless --yes. Stored data is lost.
source "$(dirname "$0")/lib.sh"
mapfile -t DROPLETS < <(doctl compute droplet list --tag-name "$TAG" --format Name --no-header)
echo "This deletes: ${DROPLETS[*]:-no droplets}, firewall $TAG, SSH key $DO_KEY_NAME, and the data-* uptime checks and alerts."
if [ "${1:-}" != "--yes" ]; then read -r -p "Type delete to continue: " ok; [ "$ok" = delete ] || exit 1; fi
[ ${#DROPLETS[@]} -gt 0 ] && doctl compute droplet delete --tag-name "$TAG" --force
FW=$(doctl compute firewall list --format ID,Name --no-header | awk -v n="$TAG" '$2==n {print $1}')
[ -n "$FW" ] && doctl compute firewall delete "$FW" --force
KEY=$(doctl compute ssh-key list --format ID,Name --no-header | awk -v n="$DO_KEY_NAME" '$2==n {print $1}')
[ -n "$KEY" ] && doctl compute ssh-key delete "$KEY" --force
for id in $(doctl monitoring uptime list --format ID,Name --no-header | awk '$2 ~ /^data-(node-[0-9]+|app)$/ {print $1}'); do
  doctl monitoring uptime delete "$id" --force
done
for id in $(doctl monitoring alert list --format UUID,Description --no-header | awk '/haystash-network:/ {print $1}'); do
  doctl monitoring alert delete "$id" --force
done
echo "Deleted."
