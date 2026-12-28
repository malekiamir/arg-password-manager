#!/usr/bin/env bash
# Packs what the M2 cross-machine drills need on the other machine (docs/m2/cross-machine.md)
# into one zip: the root Cargo workspace, the desktop app with its UI already built (so the
# other machine needs no Node.js), the run scripts, and m2/ with the server's address, its
# public key and the development CA's certificate. The M1 WP8 run works from the same folder.
# The Tauri spike stays out: the drills do not need it. Source files are taken from the working
# tree as git sees it: tracked and new, never ignored.
#
# Usage: scripts/hw/make-m2-kit.sh CONF_DIR   -> target/lan/arg-m2-kit.zip   (deploy/lan.sh --kit)
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
conf=$(cd "$1" && pwd)
cd "$root"
out="$root/target/lan/arg-m2-kit.zip"
mkdir -p "$(dirname "$out")"
rm -f "$out"
echo "== building the UI"
(cd apps/desktop/ui && { [ -d node_modules ] || npm ci --ignore-scripts; } && npm run build >/dev/null)
git ls-files -co --exclude-standard -- \
    Cargo.toml Cargo.lock rust-toolchain.toml crates xtask scripts/hw apps/desktop \
    docs/m1/hardware-runs.md docs/m2/cross-machine.md \
    spikes/hpke-core spikes/macos-se spikes/windows-pcp spikes/linux-tpm |
    grep -v '/out/' | zip -q -X -@ "$out"
find apps/desktop/ui/dist -type f | zip -q -X -@ "$out"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/arg-kit.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/m2"
# Exactly these two: the CA's key never leaves this machine.
cp "$conf/drill.conf" "$conf/ca.pem" "$tmp/m2/"
(cd "$tmp" && zip -q -X -r "$out" m2)
echo "$out: $(unzip -Z1 "$out" | wc -l | tr -d ' ') files, $(du -h "$out" | cut -f1)"
