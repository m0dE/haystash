#!/usr/bin/env bash
# Run every Haystash DB test, in order, stopping at the first failure; print a summary at the end.
#   scripts/test-db.sh                      everything
#   scripts/test-db.sh --rust-only          the Rust suites and the packages/db/pkg check
#   scripts/test-db.sh --node-only          the Node and browser suites
#   scripts/test-db.sh --no-browser         everything but the browser suites (console and the e2e-console, e2e-offline, e2e-offline-notes, e2e-own-signin, e2e-passkey suites)
#   scripts/test-db.sh --only core,gate     only the named suites (combines with the flags above)
#   scripts/test-db.sh --pg-image postgres:17
#                                           the haystash-db Rust tests against that Postgres image,
#                                           run in Docker as scripts/pg-dev.sh's cluster (port 54329
#                                           must be free: scripts/pg-dev.sh stop), removed afterwards
# Suites, in order: core gate sdk db-wasm db pkg node-db cli agent-demo console e2e-db e2e-offline e2e-offline-notes e2e-console e2e-own-signin e2e-passkey
# The cli and agent-demo suites need their npm dependencies installed (npm ci in packages/cli, apps/agent-demo).
# A suite whose files do not exist yet fails as MISSING, unless ALLOW_MISSING=1.
# Postgres comes from scripts/pg-dev.sh (port 54329). CARGO_BUILD_JOBS defaults to 2. The browser
# suites need playwright-core and Chromium (/usr/bin/chromium, or CHROME=...).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"

ALL=(core gate keeper sdk db-wasm db pkg node-db cli agent-demo console e2e-db e2e-offline e2e-offline-notes e2e-console e2e-own-signin e2e-passkey)
RUST=" core gate keeper sdk db-wasm db pkg "
BROWSER=" console e2e-offline e2e-offline-notes e2e-console e2e-own-signin e2e-passkey "
NEEDS_PG=" db cli agent-demo e2e-db e2e-offline e2e-offline-notes e2e-console e2e-own-signin e2e-passkey "
# migrate-demo: apps/migrate-demo against a private mongod (needs mongod, and npm ci in packages/cli
# and apps/migrate-demo). Runs last.
ALL+=(migrate-demo)
NEEDS_PG+="migrate-demo "

usage() { sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

rust_only=0 node_only=0 no_browser=0 only="" pg_image=""
while (($#)); do
  case "$1" in
    --rust-only) rust_only=1 ;;
    --node-only) node_only=1 ;;
    --no-browser) no_browser=1 ;;
    --only) only="${2:?--only needs a list of suites}"; shift ;;
    --only=*) only="${1#--only=}" ;;
    --pg-image) pg_image="${2:?--pg-image needs an image, e.g. postgres:17}"; shift ;;
    --pg-image=*) pg_image="${1#--pg-image=}" ;;
    -h | --help) usage ;;
    *) echo "test-db: unknown option $1" >&2; usage ;;
  esac
  shift
done
if ((rust_only && node_only)); then
  echo "test-db: --rust-only and --node-only exclude each other" >&2
  exit 2
fi
if [[ -n "$pg_image" && -z "$only" ]]; then only=db; fi
for s in ${only//,/ }; do
  [[ " ${ALL[*]} " == *" $s "* ]] || { echo "test-db: no suite named $s" >&2; usage; }
done

# Why a suite is not selected (empty: it runs).
skip_reason() {
  local s="$1"
  if [[ -n "$only" && ",$only," != *",$s,"* ]]; then echo "not run (--only)"; return; fi
  if ((rust_only)) && [[ "$RUST" != *" $s "* ]]; then echo "not run (--rust-only)"; return; fi
  if ((node_only)) && [[ "$RUST" == *" $s "* ]]; then echo "not run (--node-only)"; return; fi
  if ((no_browser)) && [[ "$BROWSER" == *" $s "* ]]; then echo "not run (--no-browser)"; return; fi
  if [[ -n "$pg_image" && "$s" != db ]]; then echo "not run (--pg-image)"; return; fi
}

# The files a suite needs; it is MISSING while any is absent.
has_tests() { compgen -G "$1/*.test.mjs" >/dev/null || compgen -G "$1/*.test.js" >/dev/null; }
present() {
  case "$1" in
    core | gate | keeper | sdk | db-wasm | db) [[ -f "crates/$1/Cargo.toml" ]] ;;
    pkg) [[ -x scripts/build-db-wasm.sh && -d packages/db/pkg ]] ;;
    node-db) has_tests packages/db/test ;;
    cli) has_tests packages/cli/test ;;
    agent-demo) has_tests apps/agent-demo/test ;;
    migrate-demo) has_tests apps/migrate-demo/test ;;
    console) [[ -f apps/console/test.mjs ]] ;;
    e2e-db) [[ -f scripts/e2e-db.mjs ]] ;;
    e2e-offline) [[ -f scripts/e2e-offline.mjs ]] ;;
    e2e-offline-notes) [[ -f scripts/e2e-offline-notes.mjs ]] ;;
    e2e-console) [[ -f scripts/e2e-console.mjs ]] ;;
    e2e-own-signin) [[ -f scripts/e2e-own-signin.mjs ]] ;;
    e2e-passkey) [[ -f scripts/e2e-passkey.mjs ]] ;;
  esac
}

# packages/db/pkg must be exactly what scripts/build-db-wasm.sh makes from the source.
pkg_check() {
  scripts/build-db-wasm.sh || return 1
  local extra
  extra="$(git ls-files --others --exclude-standard -- packages/db/pkg)"
  if ! git diff --exit-code --stat -- packages/db/pkg || [[ -n "$extra" ]]; then
    [[ -n "$extra" ]] && echo "not committed: $extra"
    echo "packages/db/pkg does not match a fresh build: run scripts/build-db-wasm.sh and commit the result."
    return 1
  fi
}

run_suite() {
  case "$1" in
    core | gate | keeper | sdk | db-wasm | db) cargo test -p "haystash-$1" ;;
    pkg) pkg_check ;;
    node-db) node --test packages/db/test/ ;;
    cli) node --test packages/cli/test/ ;;
    agent-demo) node --test apps/agent-demo/test/ ;;
    migrate-demo) node --test apps/migrate-demo/test/ ;;
    console) node apps/console/test.mjs ;;
    e2e-db) node scripts/e2e-db.mjs ;;
    e2e-offline) node scripts/e2e-offline.mjs ;;
    e2e-offline-notes) node scripts/e2e-offline-notes.mjs ;;
    e2e-console) node scripts/e2e-console.mjs ;;
    e2e-own-signin) node scripts/e2e-own-signin.mjs ;;
    e2e-passkey) node scripts/e2e-passkey.mjs ;;
  esac
}

names=() results=() times=()
record() { names+=("$1") results+=("$2") times+=("$3"); }
now() { local t="${EPOCHREALTIME:-$(date +%s)}"; echo "${t/,/.}"; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }'; }

summary() {
  echo
  printf '%-18s %-24s %8s\n' suite result seconds
  printf '%-18s %-24s %8s\n' ------------------ ------------------------ --------
  local i
  for i in "${!names[@]}"; do
    printf '%-18s %-24s %8s\n' "${names[$i]}" "${results[$i]}" "${times[$i]}"
  done
}

finish() {
  # Record every suite not reached, so nothing is left out of the table.
  local s seen
  for s in "${ALL[@]}"; do
    seen=0
    for n in "${names[@]}"; do [[ "$n" == "$s" ]] && seen=1; done
    ((seen)) || record "$s" "$(skip_reason "$s" || true)" ""
  done
  for i in "${!results[@]}"; do [[ -z "${results[$i]}" ]] && results[i]="not run (stopped)"; done
  summary
  exit "$1"
}

if [[ -n "$pg_image" ]]; then
  export HAYSTASH_PG_IMAGE="$pg_image"
  port="${HAYSTASH_PG_PORT:-54329}"
  scripts/pg-dev.sh reset
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "test-db: port $port is in use (the local pg-dev cluster? stop it: scripts/pg-dev.sh stop)" >&2
    exit 1
  fi
  trap 'scripts/pg-dev.sh reset' EXIT
fi

need_pg=0
for s in "${ALL[@]}"; do
  [[ -z "$(skip_reason "$s")" && "$NEEDS_PG" == *" $s "* ]] && present "$s" && need_pg=1
done
if ((need_pg)); then
  echo "== postgres: scripts/pg-dev.sh start${pg_image:+ ($pg_image)}"
  t="$(now)"
  if scripts/pg-dev.sh start; then
    record postgres ok "$(since "$t")"
  else
    record postgres FAIL "$(since "$t")"
    finish 1
  fi
fi

for s in "${ALL[@]}"; do
  reason="$(skip_reason "$s")"
  if [[ -n "$reason" ]]; then
    record "$s" "$reason" ""
    continue
  fi
  if ! present "$s"; then
    if [[ "${ALLOW_MISSING:-}" == "1" ]]; then
      echo "== $s: MISSING (allowed by ALLOW_MISSING=1)"
      record "$s" "MISSING (allowed)" ""
      continue
    fi
    echo "== $s: MISSING (its files do not exist yet; ALLOW_MISSING=1 lets the run go on)"
    record "$s" MISSING ""
    finish 1
  fi
  echo "== $s"
  t="$(now)"
  if run_suite "$s"; then
    record "$s" ok "$(since "$t")"
  else
    record "$s" FAIL "$(since "$t")"
    finish 1
  fi
done
finish 0
