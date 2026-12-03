#!/usr/bin/env bash
# A private Postgres for development and tests. It never touches any other Postgres on the machine.
#   scripts/pg-dev.sh start    start (creating it on first use) and print the DATABASE_URL
#   scripts/pg-dev.sh url      print the DATABASE_URL
#   scripts/pg-dev.sh stop     stop it
#   scripts/pg-dev.sh reset    stop it and delete its data
# Lives in ${HAYSTASH_PG_DIR:-/tmp/haystash-pg} on port ${HAYSTASH_PG_PORT:-54329}, user "haystash",
# trust authentication on 127.0.0.1 only. Postgres refuses to run as root, so as root this runs
# it as the "postgres" OS user.
set -euo pipefail
dir="${HAYSTASH_PG_DIR:-/tmp/haystash-pg}"
port="${HAYSTASH_PG_PORT:-54329}"
url="postgres://haystash@127.0.0.1:${port}/haystash"

bin="${HAYSTASH_PG_BIN:-}"
if [[ -z "$bin" ]]; then
  if command -v pg_ctl >/dev/null 2>&1; then
    bin="$(dirname "$(command -v pg_ctl)")"
  else
    bin="$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1 || true)"
  fi
fi
if [[ -z "$bin" || ! -x "$bin/pg_ctl" ]]; then
  echo "pg-dev: Postgres binaries not found. Install Postgres 14+ or set HAYSTASH_PG_BIN." >&2
  exit 1
fi

as_pg() {
  if [[ "$(id -u)" == "0" ]]; then
    (cd /tmp && runuser -u postgres -- "$@")
  else
    "$@"
  fi
}
running() { as_pg "$bin/pg_ctl" -D "$dir/data" status >/dev/null 2>&1; }

case "${1:-start}" in
  start)
    if [[ ! -f "$dir/data/PG_VERSION" ]]; then
      mkdir -p "$dir"
      [[ "$(id -u)" == "0" ]] && chown postgres:postgres "$dir"
      as_pg "$bin/initdb" -D "$dir/data" -U haystash --auth=trust -E UTF8 >/dev/null
    fi
    if ! running; then
      as_pg "$bin/pg_ctl" -D "$dir/data" -l "$dir/log" -w \
        -o "-p $port -c listen_addresses=127.0.0.1 -c unix_socket_directories=$dir -c max_connections=200" start >/dev/null
    fi
    psql "postgres://haystash@127.0.0.1:${port}/postgres" -Atqc \
      "SELECT 1 FROM pg_database WHERE datname='haystash'" | grep -q 1 ||
      psql "postgres://haystash@127.0.0.1:${port}/postgres" -qc "CREATE DATABASE haystash" >/dev/null
    echo "$url"
    ;;
  url) echo "$url" ;;
  stop) running && as_pg "$bin/pg_ctl" -D "$dir/data" -m fast -w stop >/dev/null || true ;;
  reset)
    running && as_pg "$bin/pg_ctl" -D "$dir/data" -m fast -w stop >/dev/null || true
    rm -rf "$dir"
    ;;
  *) echo "usage: $0 start|url|stop|reset" >&2; exit 2 ;;
esac
