#!/usr/bin/env bash
# Runs arg-server from this Mac on the LAN, over TLS 1.3 with a development certificate
# (docs/m2/DESIGN.md section 6; DECISIONS.md M2-03), and the cross-machine drills against it
# (docs/m2/cross-machine.md).
#
# Usage: deploy/lan.sh [MODE] [options]
#   (no mode)     serve until Ctrl-C, and print how to start the app here and on another machine
#   --kit         write the configuration and pack the kit for the other machine; no server
#   --drill       serve, run this machine's half of the drills, stop
#   --rehearse    both halves on this machine, on loopback only; asks nothing
# Options:
#   --run N       (--drill, --rehearse) attempt number; use the same one on both machines
#   --ip IP       the LAN address (default: the address of the default route's interface)
#   --port N      default 8443
#   --dir DIR     state: CA, keys, database, logs, results (default target/lan, which git ignores)
#   --software-keys   (--drill, --rehearse) keys in memory instead of the chip, to try the scripts
#   --reset       delete DIR first; the other machine then needs a new kit
#
# In every mode but --rehearse the server is reachable by anyone on your network while it runs.
# It holds test accounts only. macOS asks once whether arg-server may accept connections.
# Needs: Homebrew PostgreSQL (or PG_BIN), cargo, openssl; for --kit also npm and zip.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
dir="$root/target/lan"
mode=serve run=1 ip='' port=8443 reset=0 wait_s=30 keys=''
while [ $# -gt 0 ]; do
    case "$1" in
        --kit | --drill | --rehearse) mode=${1#--}; shift ;;
        --run) run=$2; shift 2 ;;
        --ip) ip=$2; shift 2 ;;
        --port) port=$2; shift 2 ;;
        --dir) dir=$2; shift 2 ;;
        --software-keys) keys=--software-keys; shift ;;
        --reset) reset=1; shift ;;
        -h | --help) sed -n '2,23p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
export PATH="$HOME/.cargo/bin:$PATH" CARGO_INCREMENTAL=0

if [ "$reset" = 1 ] && [ -d "$dir" ]; then
    [ -f "$dir/arg-lan" ] || { echo "$dir was not made by this script; not deleting it" >&2; exit 1; }
    echo "deleting $dir"
    rm -rf "$dir"
fi
mkdir -p "$dir/kit" "$dir/results"
touch "$dir/arg-lan"
chmod 700 "$dir"
dir=$(cd "$dir" && pwd)

if [ "$mode" = rehearse ]; then
    ip=127.0.0.1 wait_s=6
elif [ -z "$ip" ]; then
    if [ "$(uname -s)" = Darwin ]; then
        iface=$(route -n get default 2>/dev/null | sed -n 's/.*interface: //p')
        ip=$(ipconfig getifaddr "${iface:-en0}" || true)
    else
        ip=$(ip route get 192.0.2.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
    fi
    [ -n "$ip" ] || { echo "no LAN address found; pass --ip" >&2; exit 1; }
fi
url="https://$ip:$port"

"$root/deploy/dev-ca.sh" "$dir/ca" "$ip"
cp "$dir/ca/ca.pem" "$dir/kit/ca.pem"

echo "== building arg-server"
(cd "$root" && cargo build -q --locked -p arg-server)
[ "$mode" = serve ] || (cd "$root" && cargo build -q --locked -p arg-server --example lan_drill)

server_pid=''
PG_BIN="${PG_BIN:-$(dirname "$(command -v initdb)")}"
# Unix-socket paths are limited to about 100 bytes.
sock="$dir/s"
[ ${#sock} -le 90 ] || { echo "$sock is too long for a Unix socket; pass a shorter --dir" >&2; exit 1; }
cleanup() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    "$PG_BIN/pg_ctl" -D "$dir/pg" -m fast stop >/dev/null 2>&1 || true
}
trap cleanup EXIT
mkdir -p "$sock"
[ -d "$dir/pg" ] || "$PG_BIN/initdb" -D "$dir/pg" -U arg --auth=trust -E UTF8 --no-locale >/dev/null
# LC_ALL=C: on macOS PostgreSQL refuses to start without a valid locale.
LC_ALL=C "$PG_BIN/pg_ctl" -D "$dir/pg" -l "$dir/pg.log" -w \
    -o "-k $sock -c listen_addresses=''" start >/dev/null
"$PG_BIN/createdb" -h "$sock" -U arg arg 2>/dev/null || true

# --kit needs the server only for its public key, so it stays on loopback.
listen="$ip:$port"
[ "$mode" != kit ] || listen=127.0.0.1:$port
: >"$dir/server.log"
ARG_DATABASE_URL="postgres://arg@localhost/arg?host=$sock" \
    ARG_LISTEN="$listen" ARG_TLS_CERT="$dir/ca/server.pem" ARG_TLS_KEY="$dir/ca/server.key" \
    ARG_KEY_FILE="$dir/server.key" ARG_METRICS_LISTEN=127.0.0.1:9464 \
    ARG_DEV_MAIL_FILE="$dir/mail.log" ARG_DEV_RECOVERY_WAIT_S=$wait_s \
    "$root/target/debug/arg-server" 2>>"$dir/server.log" &
server_pid=$!
pk=''
for _ in $(seq 1 100); do
    pk=$(sed -n 's/.*"event":"start".*"server_s_pk":"\([0-9a-f]*\)".*/\1/p' "$dir/server.log" | head -n 1)
    [ -z "$pk" ] || break
    kill -0 "$server_pid" 2>/dev/null || { cat "$dir/server.log" >&2; exit 1; }
    sleep 0.1
done
[ -n "$pk" ] || { echo "the server did not start" >&2; cat "$dir/server.log" >&2; exit 1; }

# The drill's identity stays the same until --reset, so a kit packed earlier keeps working.
conf="$dir/kit/drill.conf"
id=$(sed -n 's/^id=//p' "$conf" 2>/dev/null || true)
[ -n "$id" ] || id=$(openssl rand -hex 4 | tr a-f A-F)
cat >"$conf" <<CONF
# Written by deploy/lan.sh. Test accounts on a development server; nothing here is secret.
server=$url
ca=ca.pem
server_pk=$pk
deployment=arg-dev-m1
id=$id
CONF

drill() {
    "$root/target/debug/examples/lan_drill" "$1" --conf "$conf" --run "$run" \
        --server-log "$dir/server.log" --mail "$dir/mail.log" --out "$dir/results/$2" $keys
}
stamp=$(date +%Y%m%d-%H%M%S)
case "$mode" in
    kit)
        "$root/scripts/hw/make-m2-kit.sh" "$dir/kit"
        ;;
    rehearse)
        drill rehearse "rehearsal-$stamp.txt"
        ;;
    drill)
        echo "== serving $url"
        # Chip keys work only while the screen is unlocked, so the display stays awake. It does
        # not stop you from locking the screen yourself.
        if command -v caffeinate >/dev/null; then
            caffeinate -di -w $$ &
        fi
        drill first "first-$stamp.txt"
        echo "results: $dir/results/first-$stamp.txt"
        ;;
    serve)
        cat <<TEXT
== serving $url  (Ctrl-C stops it)
   log:           $dir/server.log
   sign-up codes: $dir/mail.log
   metrics:       http://127.0.0.1:9464/metrics
The app on this Mac (build it first with scripts/dev-desktop.sh):
   ARG_SERVER=$url ARG_SERVER_CA=$dir/kit/ca.pem ARG_SERVER_PK=$pk ARG_DATA_DIR=$dir/profile target/debug/arg-desktop
The app on the Windows PC: scripts\\hw\\windows-m2.ps1 -OpenApp, in the folder of the kit.
TEXT
        wait "$server_pid"
        ;;
esac
