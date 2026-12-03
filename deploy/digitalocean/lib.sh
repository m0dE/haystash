# Shared settings for the DigitalOcean deployment. Sourced by the scripts in this directory.
# Everything this deployment creates is named data-* and tagged $TAG, so nothing else in the
# account is ever touched.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
STATE="$HERE/.state"            # secrets and generated files; never committed
mkdir -p "$STATE" && chmod 700 "$STATE"

TAG="haystash-network"
IMAGE="ubuntu-24-04-x64"
# Four nodes in two New York datacenters: one metro (low write latency) but two facilities.
NODES=(haystash-node-1:nyc1 haystash-node-2:nyc3 haystash-node-3:nyc1 haystash-node-4:nyc3)
NODE_SIZE="s-2vcpu-4gb"         # $24/mo each
APP="haystash-app:nyc3"
APP_SIZE="s-2vcpu-2gb"          # $18/mo
LOADGEN="haystash-loadgen:nyc3"
LOADGEN_SIZE="s-4vcpu-8gb"      # hourly; exists only while a load test runs
REPLICAS=3

DEPLOY_KEY="$STATE/deploy_ed25519"      # full root access (provisioning)
CONTROL_KEY="$STATE/control_ed25519"    # forced command: stop | start | scan only
DO_KEY_NAME="haystash-network-deploy"

[ -f "$DEPLOY_KEY" ] || ssh-keygen -q -t ed25519 -N '' -C haystash-network-deploy -f "$DEPLOY_KEY"
[ -f "$CONTROL_KEY" ] || ssh-keygen -q -t ed25519 -N '' -C haystash-network-control -f "$CONTROL_KEY"
secret() { # secret <name>: a random value created once and kept in .state
  [ -f "$STATE/$1" ] || (umask 077; head -c 24 /dev/urandom | base64 | tr -d '/+=' > "$STATE/$1")
  cat "$STATE/$1"
}

SSH_OPTS=(-i "$DEPLOY_KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$STATE/known_hosts" -o ConnectTimeout=15)
on() { local ip=$1; shift; ssh "${SSH_OPTS[@]}" "root@$ip" "$@"; }
put() { local ip=$1; shift; scp -q "${SSH_OPTS[@]}" "${@:1:$#-1}" "root@$ip:${!#}"; }

name_of() { echo "${1%%:*}"; }
region_of() { echo "${1##*:}"; }
ip_of() { doctl compute droplet list --tag-name "$TAG" --format Name,PublicIPv4 --no-header | awk -v n="$1" '$1==n {print $2}'; }
host_of() { echo "$(echo "$1" | tr . -).sslip.io"; }   # public DNS for an IP, so TLS certificates work
log() { printf '\033[1m==> %s\033[0m\n' "$*"; }

wait_ssh() {
  for _ in $(seq 1 60); do on "$1" true 2>/dev/null && return 0; sleep 5; done
  echo "SSH to $1 never came up" >&2; return 1
}
