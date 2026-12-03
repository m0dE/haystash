#!/usr/bin/env bash
# FOR A DEVELOPER MACHINE ONLY. Runs the own-sign-in demo (apps/own-signin) next to a running
# Haystash DB dev server (scripts/db-dev.sh), on http://127.0.0.1:${PORT:-7410}/.
#   scripts/db-dev.sh                  in one terminal
#   scripts/own-signin-demo.sh         in another; Ctrl-C stops the demo
# Settings: HAYSTASH_DATA_DIR (the dev server's data directory, default .haystash-db/dev),
# HAYSTASH_URL (default http://127.0.0.1:7400), PORT (default 7410).
#
# It uses the admin token the dev server keeps in its data directory to make sure table
# `entries` exists (access owner, `title text`, `body text` locked; left alone if it exists),
# and to get a service key for the demo: $HAYSTASH_DATA_DIR/demo-service.key if that file still
# works, otherwise it ROTATES the dev server's service key (the old one stops working) and saves
# the new one there (mode 600). No secret is printed. It never touches Postgres.
set -euo pipefail
cd "$(dirname "$0")/.."

data_dir="${HAYSTASH_DATA_DIR:-.haystash-db/dev}"
url="${HAYSTASH_URL:-http://127.0.0.1:7400}"
url="${url%/}"
port="${PORT:-7410}"
key_file="$data_dir/demo-service.key"
say() { echo "own-signin-demo: $*" >&2; }

ok=
for _ in $(seq 1 120); do
  if curl -fsS "$url/health" >/dev/null 2>&1; then ok=1; break; fi
  sleep 0.5
done
[[ -n "$ok" ]] || { say "no Haystash DB server answered on $url/health within 60 s (start it with scripts/db-dev.sh)"; exit 1; }

[[ -r "$data_dir/admin.token" ]] || { say "no admin token in $data_dir (set HAYSTASH_DATA_DIR to the server's data directory)"; exit 1; }
admin_token="$(cat "$data_dir/admin.token")"
out="$(mktemp)"
trap 'rm -f "$out"' EXIT

# call HEADER_NAME SECRET METHOD PATH [BODY]: the status; the answer is in $out. The secret goes
# to curl on its standard input, so it is in no command line.
call() {
  local args=(-sS -o "$out" -w '%{http_code}' -K - -X "$3" "$url$4")
  [[ $# -ge 5 ]] && args+=(-H 'content-type: application/json' --data-binary "$5")
  printf 'header = "%s: %s"\n' "$1" "$2" | curl "${args[@]}"
}

status="$(call x-admin-token "$admin_token" GET /admin/whoami)"
[[ "$status" == 200 ]] || { say "the admin token in $data_dir is not accepted by $url ($status): is HAYSTASH_DATA_DIR the data directory of the server on $url?"; exit 1; }

status="$(call x-admin-token "$admin_token" GET /admin/tables/entries)"
if [[ "$status" == 404 ]]; then
  status="$(call x-admin-token "$admin_token" POST /admin/tables \
    '{"name":"entries","access":"owner","columns":[{"name":"title","type":"text"},{"name":"body","type":"text","locked":true}]}')"
  [[ "$status" == 201 ]] || { say "could not create table entries ($status): $(cat "$out")"; exit 1; }
  say "created table entries (title readable, body locked)"
elif [[ "$status" != 200 ]]; then
  say "could not look up table entries ($status)"; exit 1
fi

service_key=
if [[ -s "$key_file" ]]; then
  service_key="$(cat "$key_file")"
  [[ "$(call apikey "$service_key" GET '/v1/rows/entries?limit=1')" == 200 ]] || service_key=
fi
if [[ -z "$service_key" ]]; then
  say "rotating the dev server's service key for the demo (the old key stops working); it is kept in $key_file"
  status="$(call x-admin-token "$admin_token" POST /admin/keys/rotate '{}')"
  [[ "$status" == 200 ]] || { say "could not rotate the service key ($status)"; exit 1; }
  service_key="$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).key)' "$out")"
  (umask 077 && printf '%s\n' "$service_key" >"$key_file")
  chmod 600 "$key_file"
fi
rm -f "$out"
trap - EXIT

export HAYSTASH_SERVICE_KEY="$service_key" HAYSTASH_URL="$url" PORT="$port"
exec node apps/own-signin/server.mjs
