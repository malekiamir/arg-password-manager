#!/usr/bin/env bash
# Runs the libFuzzer targets in fuzz/ (docs/m1/DESIGN.md section 8.4) with AddressSanitizer and
# SanitizerCoverage on a pinned nightly toolchain. The flags are the ones cargo-fuzz 0.12
# passes; calling cargo directly saves pinning one more tool.
#
# Each target starts from a copy of fuzz/corpus/<target> (the committed corpus is never
# written) and runs for --time seconds. Inputs that crash go to OUT/artifacts/<target>/;
# the grown corpus goes to OUT/corpus/<target>/. To keep a crash as a regression test, copy it
# into fuzz/corpus/<target>/: crates/arg-fuzz/tests/corpora.rs then replays it on stable.
#
# Usage: scripts/ci/fuzz.sh [--time SECONDS] [--out DIR] [TARGET...]   (default: all, 600 s)
# Environment: ARG_FUZZ_TOOLCHAIN (default below), the nightly to use; it must be installed.
# Exit status: 0 if no target found a failure, 1 otherwise.
set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
toolchain=${ARG_FUZZ_TOOLCHAIN:-nightly-2026-12-01}
time=600
out=
targets=()
while [ $# -gt 0 ]; do
    case "$1" in
        --time) time=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
        -*) echo "unknown argument: $1" >&2; exit 2 ;;
        *) targets+=("$1"); shift ;;
    esac
done
# By default every file in fuzz/fuzz_targets, so that a new target cannot be forgotten here.
[ ${#targets[@]} -gt 0 ] || for f in "$root"/fuzz/fuzz_targets/*.rs; do targets+=("$(basename "$f" .rs)"); done
[ -n "$out" ] || out=$(mktemp -d "${TMPDIR:-/tmp}/arg-fuzz.XXXXXX")
mkdir -p "$out"

host=$(rustc "+$toolchain" -vV | sed -n 's/^host: //p')
[ -n "$host" ] || { echo "toolchain $toolchain is not installed" >&2; exit 2; }
export RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares --cfg fuzzing -Zsanitizer=address"
# Debug assertions and overflow checks come from [profile.release] in fuzz/Cargo.toml.
# --target keeps build scripts and proc macros uninstrumented. Cargo reads fuzz/.cargo/config.toml
# (target-dir) only when run from inside fuzz/.
(cd "$root/fuzz" && cargo "+$toolchain" build --locked --release --target "$host" --bins) || exit 1
bin_dir="$root/target/fuzz/$host/release"

status=0
for t in "${targets[@]}"; do
    [ -x "$bin_dir/$t" ] || { echo "no target $t" >&2; status=1; continue; }
    mkdir -p "$out/corpus/$t" "$out/artifacts/$t"
    cp "$root/fuzz/corpus/$t/"* "$out/corpus/$t/" 2>/dev/null || true
    echo "== $t: $time s"
    if "$bin_dir/$t" -max_total_time="$time" -timeout=10 -rss_limit_mb=2048 \
        -artifact_prefix="$out/artifacts/$t/" -print_final_stats=1 \
        "$out/corpus/$t" >"$out/$t.log" 2>&1; then
        echo "== $t: ok ($(ls "$out/corpus/$t" | wc -l | tr -d " ") corpus entries)"
    else
        echo "== $t: FAILED (log: $out/$t.log; artifacts: $out/artifacts/$t)"
        tail -n 30 "$out/$t.log"
        status=1
    fi
done
echo "output in $out"
exit "$status"
