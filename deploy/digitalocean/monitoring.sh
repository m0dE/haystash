#!/usr/bin/env bash
# Alerting for the hosted network (idempotent; up.sh runs it). Emails the DigitalOcean account
# owner when:
#   - a node's or the app's HTTPS endpoint is down for 2 minutes (checked from 2 regions)
#   - a TLS certificate is within 14 days of expiring
#   - any haystash-network droplet's disk is >80%, memory >90% or CPU >90% for a sustained window
source "$(dirname "$0")/lib.sh"
EMAIL=$(doctl account get --format Email --no-header)

uptime() { # uptime <name> <url>
  local id
  id=$(doctl monitoring uptime list --format ID,Name --no-header | awk -v n="$1" '$2==n {print $1}')
  if [ -z "$id" ]; then
    id=$(doctl monitoring uptime create "$1" --target "$2" --type https --regions us_east,us_west --format ID --no-header)
    doctl monitoring uptime alert create "$id" --name "$1 down" --type down --threshold 1 --comparison greater_than --period 2m --emails "$EMAIL" >/dev/null
    doctl monitoring uptime alert create "$id" --name "$1 certificate expiring" --type ssl_expiry --threshold 14 --comparison less_than --period 2m --emails "$EMAIL" >/dev/null
    echo "  uptime check + alerts: $1 → $2"
  fi
}
i=0
for url in $(jq -r '.nodes[].url' "$STATE/network.json"); do i=$((i + 1)); uptime "haystash-node-$i" "$url/v1/health"; done
uptime "haystash-app" "https://$(host_of "$(ip_of "$(name_of "$APP")")")/"

resource() { # resource <metric type> <value> <window> <description>
  doctl monitoring alert list --format Description --no-header | grep -qxF "$4" && return 0
  doctl monitoring alert create --type "$1" --compare GreaterThan --value "$2" --window "$3" \
    --tags "$TAG" --emails "$EMAIL" --description "$4" >/dev/null
  echo "  alert: $4"
}
resource v1/insights/droplet/disk_utilization_percent 80 10m "haystash-network: disk above 80%"
resource v1/insights/droplet/memory_utilization_percent 90 10m "haystash-network: memory above 90%"
resource v1/insights/droplet/cpu 90 30m "haystash-network: CPU above 90% for 30 minutes"
