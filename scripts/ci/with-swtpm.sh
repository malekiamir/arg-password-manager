#!/usr/bin/env bash
# Runs one command against a throwaway swtpm (TPM 2.0 simulator), then stops it and deletes its
# state. Linux only. CI uses it for the gated test of spikes/linux-tpm:
#
#   ARG_TEST_TPM=1 scripts/ci/with-swtpm.sh -- cargo test -p arg-spike-linux-tpm --test tpm_probe
#
# The command sees TCTI=swtpm:host=127.0.0.1,port=PORT (the variable the probe reads, after
# --tcti and TPM2TOOLS_TCTI; spikes/linux-tpm/README.md). swtpm runs with the same flags as
# spikes/linux-tpm/run-with-swtpm.sh: --tpm2, not-need-init and startup-clear, state in a
# temporary 0700 directory, bound to 127.0.0.1 only. No EK certificates are provisioned here;
# run-with-swtpm.sh covers those.
#
# Needs: swtpm and swtpm_ioctl (Debian/Ubuntu packages swtpm and swtpm-tools).
# Usage: scripts/ci/with-swtpm.sh [--port N] -- COMMAND [ARG...]
# Exit status: the command's, or 2 if swtpm could not be started.

set -euo pipefail

port=2321
while [ $# -gt 0 ]; do
    case "$1" in
        --port) port=$2; shift 2 ;;
        --) shift; break ;;
        -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1 (put the command after --)" >&2; exit 2 ;;
    esac
done
[ $# -gt 0 ] || { echo "no command given" >&2; exit 2; }
case "$port" in ''|*[!0-9]*) echo "--port needs a number" >&2; exit 2 ;; esac
[ "$(uname -s)" = Linux ] || { echo "with-swtpm.sh runs on Linux only" >&2; exit 2; }
for cmd in swtpm swtpm_ioctl; do
    command -v "$cmd" >/dev/null || { echo "missing $cmd: install swtpm and swtpm-tools" >&2; exit 2; }
done

ctrl_port=$((port + 1))
tmp=$(mktemp -d "${TMPDIR:-/tmp}/arg-ci-swtpm.XXXXXX")
chmod 700 "$tmp"
mkdir "$tmp/state"
pidfile="$tmp/swtpm.pid"

cleanup() {
    if [ -f "$pidfile" ]; then
        pid=$(cat "$pidfile")
        swtpm_ioctl --tcp "127.0.0.1:$ctrl_port" -s >/dev/null 2>&1 || true
        for _ in $(seq 1 50); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        kill "$pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

swtpm socket --tpm2 \
    --tpmstate dir="$tmp/state" \
    --server type=tcp,port="$port",bindaddr=127.0.0.1 \
    --ctrl type=tcp,port="$ctrl_port",bindaddr=127.0.0.1 \
    --flags not-need-init,startup-clear \
    --pid file="$pidfile" \
    --log file="$tmp/swtpm.log",level=1 \
    --daemon

up=0
for _ in $(seq 1 50); do
    if swtpm_ioctl --tcp "127.0.0.1:$ctrl_port" -c >/dev/null 2>&1; then up=1; break; fi
    sleep 0.1
done
if [ "$up" != 1 ]; then
    echo "swtpm did not come up; its log:" >&2
    cat "$tmp/swtpm.log" >&2 || true
    exit 2
fi
echo "swtpm $(swtpm --version 2>&1 | head -n 1) listening on 127.0.0.1:$port"

export TCTI="swtpm:host=127.0.0.1,port=$port"
set +e
"$@"
rc=$?
set -e
exit "$rc"
