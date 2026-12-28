#!/usr/bin/env bash
# Runs the in-webview checks on one build, debug or release, of the Tauri spike
# (spikes/tauri-shell/README.md, sections 4 and 10) or, with --product desktop, of the desktop
# app (apps/desktop, DECISIONS.md M-03). CI runs it on both builds.
#   1. --self-test                     must exit 0 and print "SELFTEST PASS" (every CSP, IPC and
#                                      ACL check passed);
#   2. --self-test --negative-control  must exit 1 and print "NEGATIVE CONTROL OK" (the harness
#                                      failed exactly the checks the planted leaks break).
# The app's exit codes: 0 pass; 1 a check failed (with --negative-control: exactly the planted
# leaks were caught); 2 no verdict; 3 its own watchdog (--timeout-ms, default 30000); 4 the
# negative control caught the wrong set; 64 bad arguments. The exit code alone is not trusted:
# a wrapper that fails (xvfb-run cannot start Xvfb, for example) can also exit 1.
#
# The app's watchdog starts only once its windows exist, so a webview that never initializes
# would hang. Every run therefore gets an outer limit (--limit, default 120 s): coreutils
# `timeout -k 10` on Linux and Windows (exit 124, or 137 after the KILL), a perl alarm on macOS
# (exit 142).
#
# Build first, in spikes/tauri-shell: cargo build --locked [--release]
#
# Needs a display. On Linux the binaries run under `xvfb-run -a` (package xvfb), and the desktop app
# with a window manager (package openbox): it minimises its window, which only such a program can do.
# macOS and Windows runners have a desktop session. On Windows run it from Git Bash (the default `bash` on
# hosted runners); its /usr/bin/timeout must be GNU coreutils (on windows-2025 it is), otherwise
# the run has no outer limit and says so.
#
# Usage: scripts/ci/tauri-selftest.sh [--product spike|desktop] [--bin-dir DIR] [--out-dir DIR]
#                                     [--limit SECONDS]
#   --product NAME     spike (default): arg-spike-tauri-shell;
#                      desktop: arg-desktop, built in apps/desktop into the root target/
#   --bin-dir DIR      where the binaries are (default: spikes/tauri-shell/target/debug, or
#                      target/debug for desktop; CI also passes target/release)
#   --out-dir DIR      where the logs go (default: a new temporary directory, printed at the end)
#   --limit SECONDS    outer time limit per run (default 120)
# Exit status: 0 if both checks behaved as expected, 1 otherwise.

set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
product=spike
bin_dir=
out_dir=
limit=120
while [ $# -gt 0 ]; do
    case "$1" in
        --product) product=$2; shift 2 ;;
        --bin-dir) bin_dir=$2; shift 2 ;;
        --out-dir) out_dir=$2; shift 2 ;;
        --limit) limit=$2; shift 2 ;;
        -h|--help) sed -n '2,34p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
case "$product" in
    spike) [ -n "$bin_dir" ] || bin_dir="$root/spikes/tauri-shell/target/debug" ;;
    desktop) [ -n "$bin_dir" ] || bin_dir="$root/target/debug" ;;
    *) echo "--product is spike or desktop" >&2; exit 2 ;;
esac
case "$limit" in
    ''|*[!0-9]*) echo "--limit needs a whole number of seconds" >&2; exit 2 ;;
esac
[ -n "$out_dir" ] || out_dir=$(mktemp -d "${TMPDIR:-/tmp}/arg-tauri-selftest.XXXXXX")
mkdir -p "$out_dir"

exe=
wrap=()
case "$(uname -s)" in
    Linux)
        wrap=(xvfb-run -a)
        # shellcheck disable=SC2016 # the inner shell expands it
        if [ "$product" = desktop ]; then wrap+=(sh -c 'openbox & exec "$@"' sh); fi
        wrap+=(timeout -k 10 "$limit")
        ;;
    # alarm survives exec, so the app itself receives SIGALRM. `or die` keeps a failed exec
    # from ending perl with status 0.
    Darwin) wrap=(perl -e 'alarm shift; exec { $ARGV[0] } @ARGV or die "exec $ARGV[0]: $!\n"' "$limit") ;;
    MINGW*|MSYS*|CYGWIN*)
        exe=.exe
        # The full path on purpose: a bare `timeout` can resolve to Windows' own timeout.exe,
        # a different program (it pauses a batch file), which would reject these arguments
        # with exit 1, the negative control's expected code.
        if [[ "$(/usr/bin/timeout --version 2>/dev/null)" == *'GNU coreutils'* ]]; then
            wrap=(/usr/bin/timeout -k 10 "$limit")
        else
            echo "warning: no GNU coreutils /usr/bin/timeout; the runs below have no outer limit" >&2
        fi
        ;;
esac
if [ "$product" = desktop ]; then
    app="$bin_dir/arg-desktop$exe"
    if [ ! -x "$app" ]; then
        echo "missing $app. Build apps/desktop/ui (npm ci, npm run build), then in apps/desktop" >&2
        echo "  cargo build --locked [--release]" >&2
        exit 1
    fi
else
    app="$bin_dir/arg-spike-tauri-shell$exe"
    if [ ! -x "$app" ]; then
        echo "missing $app. In spikes/tauri-shell run" >&2
        echo "  cargo build --locked [--release]" >&2
        exit 1
    fi
fi

status=0
check() { # name, expected exit code, verdict line (ERE), binary, args...
    local name=$1 want=$2 verdict=$3 bin=$4; shift 4
    local log="$out_dir/$name.log"
    echo "== $name: $(basename "$bin") $*"
    ${wrap[@]+"${wrap[@]}"} "$bin" "$@" >"$log" 2>&1
    local code=$?
    # The verdict lines; the full JSON stays in the log.
    grep -E '^(startup:|SELFTEST|NEGATIVE CONTROL)' "$log" || tail -n 20 "$log"
    case "$code" in
        124|137|142) echo "== $name: stopped by the outer limit of $limit s" ;;
    esac
    if [ "$code" != "$want" ]; then
        echo "== $name: exit $code, expected $want (log: $log)"
        status=1
    elif ! grep -Eq "$verdict" "$log"; then
        echo "== $name: exit $code, but no line matches '$verdict' (log: $log)"
        status=1
    else
        echo "== $name: exit $code and verdict line as expected"
    fi
}

check self-test 0 '^SELFTEST PASS: ' "$app" --self-test
check negative-control 1 '^NEGATIVE CONTROL OK: ' "$app" --self-test --negative-control

echo "logs in $out_dir"
exit "$status"
