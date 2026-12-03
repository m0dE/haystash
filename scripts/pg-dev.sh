#!/usr/bin/env bash
# A private Postgres for development and tests. It never touches any other Postgres on the machine.
#   scripts/pg-dev.sh start    start (creating it on first use) and print the DATABASE_URL
#   scripts/pg-dev.sh url      print the DATABASE_URL
#   scripts/pg-dev.sh stop     stop it
#   scripts/pg-dev.sh reset    stop it and delete its data
# Lives in ${HAYSTASH_PG_DIR:-/tmp/haystash-pg} on port ${HAYSTASH_PG_PORT:-54329}, user "haystash",
# trust authentication on 127.0.0.1 only. Postgres refuses to run as root, so as root this runs
# it as the "postgres" OS user.
#
# Two alternatives, same port, user, authentication and URL:
#   HAYSTASH_PG_IMAGE=postgres:17   the cluster is a Docker container named haystash-pg-dev from
#                                   that image (to test another Postgres version); reset removes it.
#   HAYSTASH_PG_EXTERNAL=1          someone else runs it (CI's service container): start, stop and
#                                   reset do nothing; start and url print the URL.
set -euo pipefail
dir="${HAYSTASH_PG_DIR:-/tmp/haystash-pg}"
port="${HAYSTASH_PG_PORT:-54329}"
url="postgres://haystash@127.0.0.1:${port}/haystash"
usage() { echo "usage: $0 start|url|stop|reset" >&2; exit 2; }

if [[ "${HAYSTASH_PG_EXTERNAL:-}" == "1" ]]; then
  case "${1:-start}" in
    start | url) echo "$url" ;;
    stop | reset) ;;
    *) usage ;;
  esac
  exit 0
fi

if [[ -n "${HAYSTASH_PG_IMAGE:-}" ]]; then
  name=haystash-pg-dev
  # Ready once it answers over TCP: on first start the image initialises its data with a
  # temporary server that listens on the Unix socket only.
  ready() { docker exec "$name" pg_isready -q -h 127.0.0.1 -U haystash -d haystash >/dev/null 2>&1; }
  case "${1:-start}" in
    start)
      current="$(docker inspect -f '{{.Config.Image}}' "$name" 2>/dev/null || true)"
      if [[ -n "$current" && "$current" != "$HAYSTASH_PG_IMAGE" ]]; then
        echo "pg-dev: container $name runs $current, not $HAYSTASH_PG_IMAGE." >&2
        echo "pg-dev: remove it first: HAYSTASH_PG_IMAGE=$current $0 reset" >&2
        exit 1
      fi
      if [[ -z "$current" ]]; then
        docker run -d --name "$name" -p "127.0.0.1:${port}:5432" \
          -e POSTGRES_USER=haystash -e POSTGRES_DB=haystash -e POSTGRES_HOST_AUTH_METHOD=trust \
          "$HAYSTASH_PG_IMAGE" -c max_connections=200 >/dev/null
      else
        docker start "$name" >/dev/null
      fi
      for _ in $(seq 1 120); do
        ready && break
        sleep 0.5
      done
      if ! ready; then
        echo "pg-dev: $name is not ready after 60 s; see: docker logs $name" >&2
        exit 1
      fi
      echo "$url"
      ;;
    url) echo "$url" ;;
    stop) docker stop "$name" >/dev/null 2>&1 || true ;;
    reset) docker rm -f "$name" >/dev/null 2>&1 || true ;;
    *) usage ;;
  esac
  exit 0
fi

bin="${HAYSTASH_PG_BIN:-}"
if [[ -z "$bin" ]]; then
  if command -v pg_ctl >/dev/null 2>&1; then
    bin="$(dirname "$(command -v pg_ctl)")"
  else
    bin="$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1 || true)"
  fi
fi
if [[ -z "$bin" || ! -x "$bin/pg_ctl" ]]; then
  echo "pg-dev: Postgres binaries not found. Install Postgres 15+ or set HAYSTASH_PG_BIN." >&2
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
  *) usage ;;
esac
