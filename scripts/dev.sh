#!/usr/bin/env bash
# Run the whole monorepo locally with one command: a 5-node Haystash devnet, the Key Gate, and one
# web server for the site, docs, todo example, browser SDK and the Casefile demo SaaS.
#   http://localhost:7300/                 site      http://localhost:7300/docs            docs
#   http://localhost:7300/todo/            todo      http://localhost:7300/casefile/       Casefile
#   http://localhost:7300/casefile/admin   Casefile platform console
# State lives in ./.haystash (override with HAYSTASH_DEV_DIR). The browser SDK (packages/haystash-js/pkg)
# is prebuilt; rebuild it with ./scripts/build-wasm.sh.
# Anything still listening on the web port or the devnet node ports (e.g. a previous run that didn't
# shut down) is stopped first. Set DEV_KEEP_PORTS=1 to skip that and fail instead.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")/.."

port="${PORT:-7300}"
node_ports="7311,7312,7313,7314,7315" # casefile's default --node-ports
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  case "${args[i]}" in
    --port) port="${args[i + 1]:-$port}" ;;
    --node-ports) node_ports="${args[i + 1]:-$node_ports}" ;;
  esac
done

# PIDs of processes listening on TCP port $1, one per line.
listeners() {
  if command -v lsof >/dev/null 2>&1; then
    lsof -nP -t -iTCP:"$1" -sTCP:LISTEN 2>/dev/null || true
  elif command -v ss >/dev/null 2>&1; then
    ss -Htlnp "sport = :$1" 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 || true
  elif command -v fuser >/dev/null 2>&1; then
    fuser -n tcp "$1" 2>/dev/null | tr -s ' ' '\n' | grep -E '^[0-9]+$' || true
  fi
}

free_ports() {
  local pids=() p pid
  for p in "$@"; do
    for pid in $(listeners "$p"); do
      [[ "$pid" == "$$" || " ${pids[*]:-} " == *" $pid "* ]] && continue
      echo "dev.sh: stopping pid $pid ($(ps -o comm= -p "$pid" 2>/dev/null || echo '?')), it holds port $p" >&2
      pids+=("$pid")
    done
  done
  ((${#pids[@]})) || return 0
  kill -TERM "${pids[@]}" 2>/dev/null || true
  for _ in $(seq 50); do # up to ~5s for a graceful exit
    kill -0 "${pids[@]}" 2>/dev/null || return 0
    sleep 0.1
  done
  kill -KILL "${pids[@]}" 2>/dev/null || true
  sleep 0.2
}

# Build before freeing the ports so a running server keeps serving during a (possibly long) compile.
cargo build --release -p casefile
if [[ "${DEV_KEEP_PORTS:-0}" != 1 ]]; then
  free_ports "$port" ${node_ports//,/ }
fi
exec cargo run --release -p casefile -- --port "$port" --data "${HAYSTASH_DEV_DIR:-$PWD/.haystash}" --web "$PWD" "$@"
