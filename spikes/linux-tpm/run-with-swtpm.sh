#!/usr/bin/env bash
# Runs arg-linux-tpm-probe against throwaway swtpm instances. Linux only. See README.md.
#
# Packages (package names [unverified per release]; check with apt-cache / dnf info):
#   Debian, Ubuntu: sudo apt install swtpm swtpm-tools libtss2-dev pkg-config build-essential
#                   (libtss2-dev pulls in the TCTI libraries, including libtss2-tcti-swtpm)
#   Fedora:         sudo dnf install swtpm swtpm-tools tpm2-tss-devel pkgconf-pkg-config gcc
#   Both:           Rust 1.100 or later (rustup), as the workspace's rust-version says.
#   Optional:       tpm2-tools (manual inspection), jq (prints each report's summary).
#
# What it does:
#   1. Makes a temporary directory with two swtpm state directories, A and B.
#   2. Provisions A with EK certificates (swtpm_setup --create-ek-cert, local CA under a
#      temporary XDG_CONFIG_HOME), unless --no-ek-cert.
#   3. Starts swtpm A on 127.0.0.1:PORT (control channel PORT+1) and runs the probe with
#      --keep --tpm-shutdown --include-identifiers (a throwaway virtual TPM identifies nothing).
#   4. Seals one hpke-core cross-OS message (`seal`) to the kept DK_enc's public key. Stops A
#      and starts it again on the same state: a TPM Reset, like a reboot. Runs
#      `reload --expect same --open` on the files from step 3. Expected: blobs load and work,
#      the record opens, the message opens inside the TPM (its tampered copy does not), saved
#      contexts do not load.
#   5. Starts a fresh B (new seeds) and runs `reload --expect other` on the same files: the
#      copy test. Expected: TPM2_Load refuses every blob and the record.
#   6. Stops swtpm and deletes the temporary directory (unless --keep-temp).
# Reports go to OUT_DIR (default: current directory):
#   arg-linux-tpm-swtpm-probe.json, arg-linux-tpm-swtpm-reboot.json, arg-linux-tpm-swtpm-copy.json
#
# Usage: spikes/linux-tpm/run-with-swtpm.sh [--port N] [--out-dir DIR] [--probe PATH]
#                                           [--no-ek-cert] [--keep-temp]
#   --probe PATH   use an already built arg-linux-tpm-probe instead of `cargo run`

set -euo pipefail

port=2321
out_dir=$PWD
probe_bin=
ek_cert=1
keep_temp=0

while [ $# -gt 0 ]; do
    case "$1" in
        --port) port=$2; shift 2 ;;
        --out-dir) out_dir=$2; shift 2 ;;
        --probe) probe_bin=$2; shift 2 ;;
        --no-ek-cert) ek_cert=0; shift ;;
        --keep-temp) keep_temp=1; shift ;;
        -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [ "$(uname -s)" != Linux ]; then
    echo "run-with-swtpm.sh runs on Linux only (the probe needs the tpm2-tss libraries)." >&2
    exit 2
fi
for cmd in swtpm swtpm_ioctl; do
    command -v "$cmd" >/dev/null || { echo "missing $cmd: install swtpm and swtpm-tools" >&2; exit 2; }
done
if [ "$ek_cert" = 1 ] && ! command -v swtpm_setup >/dev/null; then
    echo "missing swtpm_setup (package swtpm-tools); use --no-ek-cert to skip EK certificates" >&2
    exit 2
fi
case "$port" in ''|*[!0-9]*) echo "--port needs a number" >&2; exit 2 ;; esac
ctrl_port=$((port + 1))
mkdir -p "$out_dir"
out_dir=$(cd "$out_dir" && pwd)

script_dir=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/arg-linux-tpm-swtpm.XXXXXX")
chmod 700 "$tmp"
mkdir "$tmp/state-A" "$tmp/state-B" "$tmp/xdg"
work="$tmp/work"   # the probe creates it (it must not exist yet)
pidfile="$tmp/swtpm.pid"

stop_swtpm() {
    if [ -f "$pidfile" ]; then
        local pid
        pid=$(cat "$pidfile")
        # Graceful shutdown through the control channel; swtpm >= 0.8 also sends
        # TPM2_Shutdown itself before exiting (swtpm(8), --flags disable-auto-shutdown).
        swtpm_ioctl --tcp "127.0.0.1:$ctrl_port" -s >/dev/null 2>&1 || true
        for _ in $(seq 1 50); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        kill "$pid" 2>/dev/null || true
        rm -f "$pidfile"
    fi
}

cleanup() {
    stop_swtpm
    if [ "$keep_temp" = 1 ]; then
        echo "kept temporary directory: $tmp"
    else
        rm -rf "$tmp"
    fi
}
trap cleanup EXIT

start_swtpm() { # $1 = state directory, $2 = log name
    swtpm socket --tpm2 \
        --tpmstate dir="$1" \
        --server type=tcp,port="$port",bindaddr=127.0.0.1 \
        --ctrl type=tcp,port="$ctrl_port",bindaddr=127.0.0.1 \
        --flags not-need-init,startup-clear \
        --pid file="$pidfile" \
        --log file="$tmp/$2.log",level=1 \
        --daemon
    for _ in $(seq 1 50); do
        if swtpm_ioctl --tcp "127.0.0.1:$ctrl_port" -c >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.1
    done
    echo "swtpm did not come up; log: $tmp/$2.log" >&2
    return 1
}

tcti="swtpm:host=127.0.0.1,port=$port"

probe() { # arguments for the probe
    if [ -n "$probe_bin" ]; then
        "$probe_bin" "$@"
    else
        (cd "$script_dir/../.." && cargo run -j 4 -q -p arg-spike-linux-tpm --bin arg-linux-tpm-probe -- "$@")
    fi
}

summary() { # $1 = report file
    if command -v jq >/dev/null; then
        jq '{summary, steps: [.steps[] | {id, name, status}]}' "$1"
    else
        echo "(install jq to print the summary; the report is $1)"
    fi
}

if [ -z "$probe_bin" ]; then
    echo "== building the probe"
    (cd "$script_dir/../.." && cargo build -j 4 -p arg-spike-linux-tpm --bin arg-linux-tpm-probe)
fi

if [ "$ek_cert" = 1 ]; then
    echo "== provisioning swtpm state A with EK certificates (swtpm_setup)"
    # Configuration files for swtpm_setup and swtpm-localca go to the temporary XDG directory,
    # so nothing is written under ~/.config.
    XDG_CONFIG_HOME="$tmp/xdg" swtpm_setup --create-config-files skip-if-exist || true
    XDG_CONFIG_HOME="$tmp/xdg" swtpm_setup --tpm2 --tpmstate "$tmp/state-A" \
        --create-ek-cert --overwrite --logfile "$tmp/swtpm_setup.log" ||
        { echo "swtpm_setup failed (see $tmp/swtpm_setup.log); continuing without EK certificates" >&2; }
fi

status=0

echo "== 1/3 probe on swtpm A"
start_swtpm "$tmp/state-A" swtpm-A-1
probe --tcti "$tcti" --keep --tpm-shutdown --include-identifiers --work-dir "$work" \
    --out "$out_dir/arg-linux-tpm-swtpm-probe.json" >/dev/null || status=1
summary "$out_dir/arg-linux-tpm-swtpm-probe.json"
stop_swtpm

echo "== sealing a cross-OS message to the kept DK_enc (software only)"
xos_dir="$tmp/xos"
open_args=()
if [ -f "$work/dk_enc.public-key.hex" ] &&
    probe seal --to-file "$work/dk_enc.public-key.hex" --out "$xos_dir"; then
    open_args=(--open "$xos_dir")
else
    echo "seal failed or no dk_enc.public-key.hex (step 9 did not run?); reload without --open" >&2
    status=1
fi

echo "== 2/3 reload after restarting swtpm A (TPM Reset, as after a reboot)"
start_swtpm "$tmp/state-A" swtpm-A-2
# ${a[@]+"${a[@]}"}: an empty array under `set -u` on bash before 4.4.
probe reload "$work" --expect same ${open_args[@]+"${open_args[@]}"} --tcti "$tcti" --tpm-shutdown \
    --include-identifiers --out "$out_dir/arg-linux-tpm-swtpm-reboot.json" >/dev/null || status=1
summary "$out_dir/arg-linux-tpm-swtpm-reboot.json"
stop_swtpm

echo "== 3/3 copy test: reload on a fresh swtpm B"
start_swtpm "$tmp/state-B" swtpm-B
probe reload "$work" --expect other --tcti "$tcti" --tpm-shutdown --include-identifiers \
    --out "$out_dir/arg-linux-tpm-swtpm-copy.json" >/dev/null || status=1
summary "$out_dir/arg-linux-tpm-swtpm-copy.json"
stop_swtpm

echo "== reports in $out_dir: arg-linux-tpm-swtpm-{probe,reboot,copy}.json"
exit "$status"
