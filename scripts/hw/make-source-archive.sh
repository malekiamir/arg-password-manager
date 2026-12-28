#!/usr/bin/env bash
# Packs what the WP8 hardware runs build (docs/m1/hardware-runs.md) into one zip to copy to the
# test machine: the root Cargo workspace and the run scripts. The Tauri spike, the desktop app,
# fuzz/ and the docs are left out, because the runs do not need them. Files are taken from the
# working tree as git sees it (tracked and new, never ignored).
#
# Usage: scripts/hw/make-source-archive.sh   -> target/wp8/arg-wp8-src.zip
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
out=target/wp8/arg-wp8-src.zip
mkdir -p target/wp8
rm -f "$out"
git ls-files -co --exclude-standard -- \
    Cargo.toml Cargo.lock rust-toolchain.toml crates xtask scripts/hw docs/m1/hardware-runs.md \
    spikes/hpke-core spikes/macos-se spikes/windows-pcp spikes/linux-tpm |
    grep -v '/out/' | zip -q -X -@ "$out"
echo "$out: $(unzip -Z1 "$out" | wc -l | tr -d ' ') files, $(du -h "$out" | cut -f1)"
