#!/usr/bin/env bash
# Runs as root ON a server (Debian or Ubuntu). Makes sure Caddy is 2.10 or newer, from Caddy's
# own apt repository, then reloads it. Caddy 2.10+ offers and prefers the hybrid post-quantum key
# exchange X25519MLKEM768 by default; the distribution packages are older and offer only classical
# key exchange. Idempotent: does nothing but the reload when Caddy is already there.
# Keeps the existing /etc/caddy/Caddyfile. Shared by the deploy scripts (deploy/digitalocean/up.sh
# for the storage network, and the production server's setup and deploy).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
keyring=/usr/share/keyrings/caddy-stable-archive-keyring.gpg
list=/etc/apt/sources.list.d/caddy-stable.list

caddy_version() {
  command -v caddy >/dev/null || { echo none; return; }
  caddy version 2>/dev/null | awk '{print $1}' | sed 's/^v//'
}
caddy_ok() {
  command -v caddy >/dev/null && [[ -f "$list" ]] &&
    dpkg --compare-versions "$(caddy_version)" ge 2.10 2>/dev/null
}

if ! caddy_ok; then
  echo "caddy: installing Caddy 2.10+ from Caddy's apt repository (was: $(caddy_version))"
  apt-get update -q
  apt-get install -yq curl gpg ca-certificates >/dev/null
  curl -fsSL https://dl.cloudsmith.io/public/caddy/stable/gpg.key | gpg --dearmor --yes -o "$keyring"
  curl -fsSL https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt >"$list"
  chmod o+r "$keyring" "$list"
  apt-get update -q
  # Upgrades a distribution caddy in place (the repository's version is higher). confold: keep
  # our /etc/caddy/Caddyfile, never stop at a config-file question.
  apt-get install -yq -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold caddy >/dev/null
  caddy_ok || {
    echo "caddy: still not 2.10+ from Caddy's repository (have $(caddy_version))" >&2
    exit 1
  }
fi
systemctl enable caddy >/dev/null 2>&1
systemctl reload caddy 2>/dev/null || systemctl restart caddy
echo "caddy: $(caddy_version) (offers X25519MLKEM768)"
