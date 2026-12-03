#!/usr/bin/env bash
# Run Haystash DB locally: the private Postgres from scripts/pg-dev.sh, then the haystash-db server
# (Key Gate, data API, admin API, console) on http://127.0.0.1:${PORT:-7400}/console/.
#   scripts/db-dev.sh                 build and run; Ctrl-C stops the server
# Postgres stays up (scripts/pg-dev.sh stop stops it). The server uses database "haystash_dev" on
# that cluster (override with DATABASE_URL) and keeps its secrets in .haystash-db/dev (override with
# HAYSTASH_DATA_DIR). The admin token is printed at every start; the service key only at the first
# start, by the server itself (only its hash is kept; rotate it in the console to get a new one).
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")/.."

port="${PORT:-7400}"
data_dir="${HAYSTASH_DATA_DIR:-.haystash-db/dev}"

if [[ -z "${DATABASE_URL:-}" ]]; then
  base="$(scripts/pg-dev.sh start)"
  base="${base%/*}"
  psql "$base/postgres" -Atqc "SELECT 1 FROM pg_database WHERE datname = 'haystash_dev'" | grep -q 1 ||
    psql "$base/postgres" -qc "CREATE DATABASE haystash_dev" >/dev/null
  DATABASE_URL="$base/haystash_dev"
fi

cargo build -q -p haystash-db
bin="target/debug/haystash-db"

DATABASE_URL="$DATABASE_URL" PORT="$port" HAYSTASH_DATA_DIR="$data_dir" "$bin" &
pid=$!
stop() {
  trap - EXIT INT TERM
  if kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
}
trap stop EXIT
trap 'stop; exit 130' INT
trap 'stop; exit 143' TERM

url="http://127.0.0.1:$port"
for _ in $(seq 1 120); do
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "db-dev: the server stopped during startup (see above)" >&2
    exit 1
  fi
  curl -fsS "$url/health" >/dev/null 2>&1 && break
  sleep 0.5
done
curl -fsS "$url/health" >/dev/null || { echo "db-dev: the server did not answer on $url" >&2; exit 1; }

echo
echo "Haystash DB is running"
echo "  Console:     $url/console/"
echo "  API:         $url  (data API /v1, Key Gate /gate)"
echo "  Admin token: $(cat "$data_dir/admin.token")"
echo "  Data:        $data_dir"
echo "Ctrl-C stops the server."
wait "$pid"
