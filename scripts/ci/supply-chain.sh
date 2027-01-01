#!/usr/bin/env bash
# Dependency policy checks for the five Cargo workspaces in this repository, and for the npm packages:
#   1. cargo deny: advisories, bans, licenses and sources, against deny.toml (one file for both);
#   2. cargo vet: every third-party crate is audited (by us or an imported audit set) or exempted;
#   3. cargo audit: RustSec advisories against the whole Cargo.lock (plan section 7 lists it);
#   4. npm: known vulnerabilities in the packages of the desktop UI and of the browser extension.
# The root workspace's vet store is supply-chain/; the Tauri spike's is supply-chain/tauri-shell/;
# the desktop app's (apps/desktop, WP6) is supply-chain/desktop/; the fuzz targets' (fuzz/, WP7) is
# supply-chain/fuzz/; the differential tests' (tests/differential, WP7) is
# supply-chain/differential/. The last two never ship, but their crates run in CI.
#
# cargo deny and cargo audit read the same RustSec database but not the same crates. cargo deny
# checks only the targets in deny.toml [graph] (the seven shipping triples); cargo audit reads every
# package in the lockfile, including crates that build only for Android or iOS.
# `--deny warnings` makes unmaintained, unsound and yanked crates fail, as deny.toml does.
# An advisory ignored in deny.toml must also be added to the cargo audit commands below as
# `--ignore RUSTSEC-YYYY-NNNN`, or cargo audit keeps failing on it. Today that is RUSTSEC-2026-0752
# (zbus, until 2027-01-22), for the three workspaces that have zbus. cargo audit knows no end date,
# so remove it here when deny.toml's entry goes.
# One more advisory is ignored for cargo audit alone: RUSTSEC-2026-0543, "chrono is unmaintained"
# (2026-09-14). chrono is in the Tauri and desktop lockfiles only as an optional dependency of
# serde_with that nothing turns on, so no target builds it (`cargo tree --target all -e all -i
# chrono` prints nothing). If that ever changes, cargo deny reports it. Remove the ignore when
# serde_with drops chrono.
#
# Run from anywhere; needs cargo, cargo-deny 0.22.3, cargo-vet 0.10.4 and cargo-audit 0.23.0 on
# PATH (scripts/ci/install-tools.sh). Network: cargo deny and cargo audit fetch the RustSec
# advisory database (cargo audit also reads the crates.io index for its yanked check; it has not
# been run on the development Mac); cargo vet --locked uses imports.lock and fetches nothing. npm
# sends the names and versions in the lockfiles to its registry and installs nothing.
# Exit status: 0 if every check passed, 1 otherwise (all checks run either way).
#
# Usage: scripts/ci/supply-chain.sh [deny|vet|audit|npm]...   (default: all four)

set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root" || exit 1
tauri=spikes/tauri-shell/Cargo.toml
desktop=apps/desktop/Cargo.toml
fuzz=fuzz/Cargo.toml
differential=tests/differential/Cargo.toml

what=("$@")
[ ${#what[@]} -gt 0 ] || what=(deny vet audit npm)

status=0
run() { # label, command...
    local label=$1; shift
    echo "== $label"
    echo "+ $*"
    if "$@"; then
        echo "== $label: ok"
    else
        echo "== $label: FAILED"
        status=1
    fi
}

for w in "${what[@]}"; do
    case "$w" in
        deny)
            # Root: the MPL-2.0 exceptions in deny.toml exist for the Tauri graph only, so
            # "exception not encountered" is expected here and silenced.
            run "cargo deny (root workspace)" \
                cargo deny --locked --workspace --config deny.toml \
                check --show-stats -A license-exception-not-encountered
            run "cargo deny (Tauri spike workspace)" \
                cargo deny --locked --manifest-path "$tauri" --workspace --config deny.toml \
                check --show-stats -A advisory-not-detected
            run "cargo deny (desktop app workspace)" \
                cargo deny --locked --manifest-path "$desktop" --workspace --config deny.toml \
                check --show-stats
            # The two test workspaces use none of the license exceptions except libfuzzer-sys's.
            run "cargo deny (fuzz workspace)" \
                cargo deny --locked --manifest-path "$fuzz" --workspace --config deny.toml \
                check --show-stats -A license-exception-not-encountered
            run "cargo deny (differential tests workspace)" \
                cargo deny --locked --manifest-path "$differential" --workspace --config deny.toml \
                check --show-stats -A license-exception-not-encountered -A advisory-not-detected
            ;;
        vet)
            run "cargo vet (root workspace)" \
                cargo vet check --locked --store-path supply-chain
            run "cargo vet (Tauri spike workspace)" \
                cargo vet check --locked --manifest-path "$tauri" \
                --store-path supply-chain/tauri-shell
            run "cargo vet (desktop app workspace)" \
                cargo vet check --locked --manifest-path "$desktop" \
                --store-path supply-chain/desktop
            run "cargo vet (fuzz workspace)" \
                cargo vet check --locked --manifest-path "$fuzz" \
                --store-path supply-chain/fuzz
            run "cargo vet (differential tests workspace)" \
                cargo vet check --locked --manifest-path "$differential" \
                --store-path supply-chain/differential
            ;;
        audit)
            run "cargo audit (root workspace)" \
                cargo audit --file Cargo.lock --deny warnings --ignore RUSTSEC-2026-0752
            run "cargo audit (Tauri spike workspace)" \
                cargo audit --file spikes/tauri-shell/Cargo.lock --deny warnings --ignore RUSTSEC-2026-0543
            run "cargo audit (desktop app workspace)" \
                cargo audit --file apps/desktop/Cargo.lock --deny warnings \
                --ignore RUSTSEC-2026-0543 --ignore RUSTSEC-2026-0752
            run "cargo audit (fuzz workspace)" \
                cargo audit --file fuzz/Cargo.lock --deny warnings --ignore RUSTSEC-2026-0752
            run "cargo audit (differential tests workspace)" \
                cargo audit --file tests/differential/Cargo.lock --deny warnings
            ;;
        npm)
            for d in apps/desktop/ui apps/extension; do
                run "npm audit ($d)" npm --prefix "$d" audit --package-lock-only
            done
            ;;
        *) echo "unknown check: $w (deny, vet, audit or npm)" >&2; exit 2 ;;
    esac
done

exit "$status"
