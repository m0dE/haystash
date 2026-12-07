#!/usr/bin/env bash
# Run Haystash DB locally: the private Postgres from scripts/pg-dev.sh, then the haystash-db server
# (Key Gate, data API, admin API, console, and the example journal) on
# http://127.0.0.1:${PORT:-7400}/console/.
#   scripts/db-dev.sh                 build and run; Ctrl-C stops the server
# Postgres stays up (scripts/pg-dev.sh stop stops it). The server connects as its own role,
# "haystash_server" (HAYSTASH_DEV_ROLE): an ordinary role that can create roles, not the
# cluster's superuser, as in production. It uses database "haystash_dev" (HAYSTASH_DEV_DB) owned
# by that role, or DATABASE_URL when set, and keeps its secrets in .haystash-db/dev
# (HAYSTASH_DATA_DIR). The example apps are on (HAYSTASH_EXAMPLES=1): http://127.0.0.1:7400/journal/
# and /offline-notes/ (apps/site/offline-demo/README.md).
# The admin token is printed at every start; the service key only at the first start, by the
# server itself (only its hash is kept; rotate it in the console to get a new one).
# With HAYSTASH_OWN_SIGNIN_DEMO=1 the own-sign-in demo (scripts/own-signin-demo.sh) is started too,
# on http://127.0.0.1:${DEMO_PORT:-7410}/, and stopped with the server. Its first start ROTATES
# this dev server's service key (see that script); leave it off if you use that key elsewhere.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")/.."

port="${PORT:-7400}"
data_dir="${HAYSTASH_DATA_DIR:-.haystash-db/dev}"
db="${HAYSTASH_DEV_DB:-haystash_dev}"
role="${HAYSTASH_DEV_ROLE:-haystash_server}"
plain_name='^[a-z_][a-z0-9_]*$'
[[ "$db" =~ $plain_name && "$role" =~ $plain_name && "$role" != haystash ]] || {
  echo "db-dev: HAYSTASH_DEV_DB and HAYSTASH_DEV_ROLE must be lower-case names (letters, digits, _), and the role not \"haystash\"" >&2
  exit 2
}

if [[ -z "${DATABASE_URL:-}" ]]; then
  base="$(scripts/pg-dev.sh start)"
  base="${base%/*}"
  sql() { psql "$base/postgres" -v ON_ERROR_STOP=1 -Atqc "$1"; }
  [[ -n "$(sql "SELECT 1 FROM pg_roles WHERE rolname = '$role'")" ]] ||
    sql "CREATE ROLE $role LOGIN CREATEROLE NOSUPERUSER" >/dev/null
  owner="$(sql "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '$db'")"
  if [[ -z "$owner" ]]; then
    sql "CREATE DATABASE $db OWNER $role" >/dev/null
  elif [[ "$owner" != "$role" ]]; then
    echo "db-dev: database $db is owned by $owner, and the server now runs as $role." >&2
    echo "db-dev: start afresh with another database and data directory, e.g." >&2
    echo "db-dev:   HAYSTASH_DEV_DB=${db}2 HAYSTASH_DATA_DIR=$data_dir-2 $0" >&2
    echo "db-dev: (or drop $db and remove $data_dir)" >&2
    exit 1
  fi
  # pg-dev.sh trusts connections from 127.0.0.1: no password.
  DATABASE_URL="${base/\/\/haystash@/\/\/$role@}/$db"
fi

cargo build -q -p haystash-db
bin="target/debug/haystash-db"

DATABASE_URL="$DATABASE_URL" PORT="$port" HAYSTASH_DATA_DIR="$data_dir" HAYSTASH_EXAMPLES=1 "$bin" &
pid=$!
demo_pid=
stop() {
  trap - EXIT INT TERM
  if [[ -n "$demo_pid" ]] && kill -0 "$demo_pid" 2>/dev/null; then
    kill -TERM "$demo_pid" 2>/dev/null || true
    wait "$demo_pid" 2>/dev/null || true
  fi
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
echo "  Example app: $url/journal/"
echo "  Offline notes: $url/offline-notes/  (set up with apps/site/offline-demo/setup.mjs)"
echo "  API:         $url  (data API /v1, Key Gate /gate)"
echo "  Admin token: $(cat "$data_dir/admin.token")"
echo "  Data:        $data_dir"
if [[ "${HAYSTASH_OWN_SIGNIN_DEMO:-}" == 1 ]]; then
  demo_port="${DEMO_PORT:-7410}"
  HAYSTASH_DATA_DIR="$data_dir" HAYSTASH_URL="$url" PORT="$demo_port" scripts/own-signin-demo.sh &
  demo_pid=$!
  echo "  Own-sign-in demo: http://127.0.0.1:$demo_port/  (starting; it says so below if it cannot)"
fi
echo "Ctrl-C stops the server."
wait "$pid"
