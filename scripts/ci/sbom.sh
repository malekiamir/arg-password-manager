#!/usr/bin/env bash
# CycloneDX SBOMs (JSON, spec 1.6) for the three Cargo workspaces: one file per workspace package.
#
#   OUT_DIR/root/arg-spike-hpke-core.cdx.json, ...                 (root workspace, 4 packages)
#   OUT_DIR/tauri-shell/arg-spike-tauri-shell.cdx.json             (Tauri spike workspace, 1 package)
#   OUT_DIR/desktop/arg-desktop.cdx.json                           (desktop app workspace, 1 package)
#
# The fuzz targets (fuzz/) and the differential tests (tests/differential) are workspaces of their
# own that never ship, so they get no SBOM; scripts/ci/supply-chain.sh still checks them.
#
# The desktop UI's npm packages (apps/desktop/ui/package-lock.json) are not covered: `npm sbom`
# writes CycloneDX 1.5. A JavaScript SBOM comes with the per-artifact SBOMs (M5).
#
# Scope: every dependency for every target (`--target all`) with every feature on, including
# build dependencies. This is a superset of what any one binary ships: per-artifact SBOMs are
# a release task (plan section 7, "SBOM"; M5). Dev-dependencies are not listed.
#
# cargo-cyclonedx 0.5.10 always writes next to each package's Cargo.toml and refuses a path in
# --override-filename, so this script runs it on a temporary copy of the sources (no target/,
# no out/) and leaves the working tree untouched. The copy's absolute path appears in bom-ref
# values; it is replaced by "/arg" so the output does not depend on, or reveal, where the
# repository was checked out. With SOURCE_DATE_EPOCH set, two runs give identical files.
#
# It fails if Cargo.lock changed, if a workspace has fewer or more SBOM files than packages
# (`cargo metadata --no-deps`), or if a crates.io component has no SHA-256.
#
# Needs cargo, cargo-cyclonedx 0.5.10 (scripts/ci/install-tools.sh), rsync and python3.
# Usage: scripts/ci/sbom.sh [OUT_DIR]     (default: target/sbom under the repository root)

set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
out=${1:-$root/target/sbom}
mkdir -p "$out"
out=$(cd "$out" && pwd)

tmp=$(mktemp -d "${TMPDIR:-/tmp}/arg-sbom.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
src="$tmp/src"
mkdir "$src"
# Sources only. Excluding .git keeps the copy small; the SBOM does not read it.
rsync -a --exclude target --exclude out --exclude .git --exclude node_modules --exclude '*.cdx.json' \
    --exclude '*.cdx.xml' \
    "$root/" "$src/"
src_physical=$(cd "$src" && pwd -P)

gen() { # label, manifest path relative to the repository root
    local label=$1 manifest=$2
    echo "== $label ($manifest)"
    (cd "$src" && cargo cyclonedx --manifest-path "$manifest" --format json --spec-version 1.6 \
        --all-features --target all -q)
    # cargo-cyclonedx reads Cargo.lock but has no --locked flag: refuse an SBOM that does not
    # describe the committed lockfile.
    local lock
    lock="$(dirname "$manifest")/Cargo.lock"
    if ! cmp -s "$root/$lock" "$src/$lock"; then
        echo "$lock changed while generating the SBOM; run cargo with --locked and fix the lockfile" >&2
        exit 1
    fi
    mkdir -p "$out/$label"
    local f produced=0 members
    while IFS= read -r -d '' f; do
        mv "$f" "$out/$label/"
        produced=$((produced + 1))
    done < <(find "$src/$(dirname "$manifest")" -name '*.cdx.json' -not -path '*/target/*' -print0)
    # Exactly one SBOM per workspace package: a package that silently produced none fails.
    members=$(cargo metadata --no-deps --format-version 1 --manifest-path "$src/$manifest" |
        python3 -I -c 'import json, sys; print(len(json.load(sys.stdin)["workspace_members"]))')
    if [ "$produced" != "$members" ]; then
        echo "$label: $produced SBOM files for $members workspace packages" >&2
        exit 1
    fi
    echo "$label: $produced SBOM files, one per workspace package"
}

gen root Cargo.toml
gen tauri-shell spikes/tauri-shell/Cargo.toml
gen desktop apps/desktop/Cargo.toml

python3 -I - "$out" "$src" "$src_physical" <<'EOF'
import json, pathlib, sys

out, prefixes = pathlib.Path(sys.argv[1]), sorted(set(sys.argv[2:]), key=len, reverse=True)

def scrub(v):
    if isinstance(v, str):
        for p in prefixes:
            v = v.replace(p, "/arg")
        return v
    if isinstance(v, list):
        return [scrub(x) for x in v]
    if isinstance(v, dict):
        return {k: scrub(x) for k, x in v.items()}
    return v

files = sorted(out.glob("*/*.cdx.json"))
if not files:
    sys.exit("no SBOM was produced")
for f in files:
    bom = scrub(json.loads(f.read_text()))
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.6":
        sys.exit(f"{f}: not a CycloneDX 1.6 document")
    comps = bom.get("components", [])
    # An empty list means a broken SBOM, except for a crate that has no dependencies.
    if not comps and f.name != "arg-memscan.cdx.json":
        sys.exit(f"{f}: no components")
    # A crates.io component (a cargo purl without qualifiers) must carry the SHA-256 from
    # Cargo.lock; docs/m0/ci.md section 3.4 promises it.
    no_hash = [c["name"] for c in comps
               if c.get("purl", "").startswith("pkg:cargo/") and "?" not in c["purl"]
               and not c.get("hashes")]
    if no_hash:
        sys.exit(f"{f}: crates.io components without a SHA-256: {', '.join(sorted(no_hash))}")
    f.write_text(json.dumps(bom, indent=2, ensure_ascii=False) + "\n")
    main = bom["metadata"]["component"]
    print(f"{f.relative_to(out)}: {main['name']}, {len(comps)} components, "
          "every crates.io component has a SHA-256")
EOF
echo "SBOMs in $out"
