#!/usr/bin/env bash
# Runs the desktop app (apps/desktop) against a local arg-server and PostgreSQL, for trying it
# by hand. Everything lives in one directory (default target/dev-desktop, which git ignores):
# the PostgreSQL cluster, the server's key, the server's log and the app's profile. They persist
# between runs, so an account made in one run can be unlocked in the next. --reset deletes them.
#
# The server writes sign-up codes to its log (DESIGN section 4.2); this script prints them as
# they appear. Quitting the app stops the server and PostgreSQL.
#
# It also builds the browser extension and prints where it is. To use it, turn the browser on in
# Arg under Settings, Browsers, load the extension there and connect it (apps/extension/README.md).
# With another --dir, Arg runs beside the default one, and browsers do not reach it.
#
# --smoke runs the app's end-to-end smoke test (apps/desktop/src/smoke.rs) against the same
# server instead of opening the app: sign-up, an item, sync, lock, restart, unlock, and the
# breach check over TLS. It uses this Mac's Secure Enclave and a temporary profile.
#
# Needs: Homebrew PostgreSQL (initdb, pg_ctl, createdb on PATH, or PG_BIN), cargo, npm.
# Usage: scripts/dev-desktop.sh [--reset] [--smoke] [--dir DIR]
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
dir="$root/target/dev-desktop"
reset=0
smoke=0
while [ $# -gt 0 ]; do
    case "$1" in
        --reset) reset=1; shift ;;
        --smoke) smoke=1; shift ;;
        --dir) dir=$2; shift 2 ;;
        -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
PG_BIN="${PG_BIN:-$(dirname "$(command -v initdb)")}"
export PATH="$HOME/.cargo/bin:$PATH" CARGO_INCREMENTAL=0

if [ "$reset" = 1 ] && [ -d "$dir" ]; then
    echo "deleting $dir"
    rm -rf "$dir"
fi
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
# Unix-socket paths are limited to about 100 bytes.
sock="$dir/s"
if [ ${#sock} -gt 90 ]; then
    echo "$sock is too long for a Unix socket; pass a shorter --dir" >&2
    exit 1
fi
mkdir -p "$sock"

echo "== building the UI, the server and the app"
(cd "$root/apps/desktop/ui" && { [ -d node_modules ] || npm ci --ignore-scripts; } && npm run build)
(cd "$root" && cargo build -q -p arg-server -p arg-host)
(cd "$root/apps/desktop" && cargo build -q)
if [ "$smoke" = 0 ]; then
    echo "== building the browser extension"
    "$root/scripts/ci/extension-wasm.sh" >/dev/null
    (cd "$root/apps/extension" && { [ -d node_modules ] || npm ci --ignore-scripts; } && npm run -s build)
fi

server_pid=
tail_pid=
cleanup() {
    if [ -n "$tail_pid" ]; then
        pkill -P "$tail_pid" 2>/dev/null || true
        kill "$tail_pid" 2>/dev/null || true
        wait "$tail_pid" 2>/dev/null || true
    fi
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    "$PG_BIN/pg_ctl" -D "$dir/pg" -m fast stop >/dev/null 2>&1 || true
}
trap cleanup EXIT

if [ ! -d "$dir/pg" ]; then
    "$PG_BIN/initdb" -D "$dir/pg" -U arg --auth=trust -E UTF8 --no-locale >/dev/null
fi
# LC_ALL=C: on macOS the server refuses to start without a valid locale (as in
# scripts/ci/with-postgres.sh).
LC_ALL=C "$PG_BIN/pg_ctl" -D "$dir/pg" -l "$dir/pg.log" -w \
    -o "-k $sock -c listen_addresses=''" start >/dev/null
"$PG_BIN/createdb" -h "$sock" -U arg arg 2>/dev/null || true

: >"$dir/server.log"
ARG_DATABASE_URL="postgres://arg@localhost/arg?host=$sock" \
    ARG_KEY_FILE="$dir/server.key" ARG_LISTEN=127.0.0.1:8443 \
    "$root/target/debug/arg-server" 2>>"$dir/server.log" &
server_pid=$!

pk=
for _ in $(seq 1 100); do
    pk=$(sed -n 's/.*"server_s_pk":"\([0-9a-f]*\)".*/\1/p' "$dir/server.log" | head -n 1)
    [ -z "$pk" ] || break
    kill -0 "$server_pid" 2>/dev/null || { cat "$dir/server.log" >&2; exit 1; }
    sleep 0.1
done
[ -n "$pk" ] || { echo "the server printed no key" >&2; cat "$dir/server.log" >&2; exit 1; }
echo "== server running (log: $dir/server.log); sign-up codes appear below"
(tail -n 0 -f "$dir/server.log" | grep --line-buffered 'sign-up code') &
tail_pid=$!

if [ "$smoke" = 1 ]; then
    cd "$root/apps/desktop"
    ARG_SERVER=http://127.0.0.1:8443 ARG_SMOKE_PK="$pk" ARG_SMOKE_LOG="$dir/server.log" \
        ARG_SMOKE_HOST="$root/target/debug/arg-host" \
        cargo test -q smoke -- --ignored --nocapture
    exit $?
fi
echo "== extension for Chrome, Edge, Brave and Vivaldi: $root/target/extension/chromium"
echo "== extension for Firefox: $root/target/extension/firefox/manifest.json"
# One Arg runs per socket, and a second start only brings the first one forward.
[ "$dir" = "$root/target/dev-desktop" ] || export ARG_HOST_SOCKET="$dir/host.sock"
ARG_SERVER=http://127.0.0.1:8443 ARG_SERVER_PK="$pk" ARG_DATA_DIR="$dir/profile" \
    "$root/target/debug/arg-desktop" || true
