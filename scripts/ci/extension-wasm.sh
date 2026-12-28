#!/usr/bin/env bash
# Builds the browser extension's WebAssembly module (crates/arg-channel-wasm) to
# target/extension/arg_channel.wasm, then runs crates/arg-channel-wasm/tests/vectors.mjs on it:
# what it imports and exports, and docs/spec/vectors/08-extension/ (docs/m3/DESIGN.md section 10,
# work package 2). The file it leaves is the one the extension ships.
#
# Needs cargo with the target wasm32-unknown-unknown, and Node 20 or later. No network once the
# crates are fetched.
#
# Usage: scripts/ci/extension-wasm.sh

set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
target=wasm32-unknown-unknown
out=target/extension

# Panic messages carry source paths. Without the remapping the shipped module would name the
# directories of whoever built it, and would differ from one machine to the next. On Windows the
# compiler does not write paths as this shell does.
native() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else printf '%s\n' "$1"; fi; }
home=$(native "$HOME")
cargo_home=$(native "${CARGO_HOME:-$HOME/.cargo}")
arg=$(native "$root")
export RUSTFLAGS="--remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$arg=/arg"

cargo rustc --locked -p arg-channel-wasm --lib --crate-type cdylib --profile extension \
    --target "$target"
mkdir -p "$out"
cp "target/$target/extension/arg_channel_wasm.wasm" "$out/arg_channel.wasm"

if grep -a -q -F -e "$home" -e "$arg" "$out/arg_channel.wasm"; then
    echo "the module names a directory of this machine" >&2
    exit 1
fi
node crates/arg-channel-wasm/tests/vectors.mjs "$out/arg_channel.wasm" docs/spec/vectors/08-extension
