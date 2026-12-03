#!/usr/bin/env bash
# What's running, what it costs, and whether every node answers over HTTPS.
source "$(dirname "$0")/lib.sh"
doctl compute droplet list --tag-name "$TAG" --format Name,Region,SizeSlug,PublicIPv4,Status
prices=$(doctl compute size list --format Slug,PriceMonthly --no-header)
total=$(doctl compute droplet list --tag-name "$TAG" --format SizeSlug --no-header |
  awk -v p="$prices" 'BEGIN { n = split(p, l, "\n"); for (i = 1; i <= n; i++) { split(l[i], f, " "); price[f[1]] = f[2] } } { t += price[$1] } END { printf "%.2f", t }')
echo "Monthly cost of these droplets: \$$total"
[ -f "$STATE/network.json" ] && for url in $(jq -r '.nodes[].url' "$STATE/network.json"); do
  printf '%-48s %s\n' "$url" "$(curl -s -m 5 "$url/v1/stats" | jq -c '{up: .uptime_s, ops: .store.ops, streams: .store.streams, accepted, rejected}' 2>/dev/null || echo unreachable)"
done
