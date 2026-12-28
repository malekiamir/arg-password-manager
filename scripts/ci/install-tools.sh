#!/usr/bin/env bash
# Installs the supply-chain tools CI uses, from their official GitHub release archives, after
# checking each archive against a SHA-256 hash written in this file. Nothing is built from source
# and nothing is run before its hash matches.
#
#   Tool             Version  Release page
#   cargo-deny       0.22.3   https://github.com/EmbarkStudios/cargo-deny/releases/tag/0.22.3
#   cargo-vet        0.10.4   https://github.com/mozilla/cargo-vet/releases/tag/v0.10.4
#   cargo-cyclonedx  0.5.10   https://github.com/CycloneDX/cyclonedx-rust-cargo/releases/tag/cargo-cyclonedx-0.5.10
#   actionlint       1.7.12   https://github.com/rhysd/actionlint/releases/tag/v1.7.12
#   cargo-audit      0.23.0   https://github.com/rustsec/rustsec/releases/tag/cargo-audit%2Fv0.23.0
#
# Where the hashes come from (read 2026-12-08): each one equals both the checksum file published
# next to the archive in the same release (.sha256, sha256.sum or checksums.txt) and the
# `digest` field the GitHub releases API reports for the asset. Exception: the cargo-audit
# release publishes no checksum file, so its two hashes rest on the API `digest` alone, checked
# against `shasum -a 256` of the archives downloaded on 2026-12-08 (equal; the binaries were not
# extracted or run). docs/m0/ci.md, "Tool pins", says how to bump a version.
#
# Platforms: Linux x86_64 (CI runners) and macOS arm64 (the development Mac). Others exit 2.
#
# Usage: scripts/ci/install-tools.sh [--bin-dir DIR] [--archives DIR] [TOOL...]
#   --bin-dir DIR    where the binaries go (default: $HOME/.cargo/bin)
#   --archives DIR   take archives already downloaded into DIR instead of downloading them;
#                    they are hash-checked the same way
#   TOOL             any of cargo-deny cargo-vet cargo-cyclonedx actionlint cargo-audit
#                    (default: all five)

set -euo pipefail

bin_dir="${HOME}/.cargo/bin"
archives=
tools=()
while [ $# -gt 0 ]; do
    case "$1" in
        --bin-dir) bin_dir=$2; shift 2 ;;
        --archives) archives=$2; shift 2 ;;
        -h|--help) sed -n '2,27p' "$0"; exit 0 ;;
        -*) echo "unknown option: $1" >&2; exit 2 ;;
        *) tools+=("$1"); shift ;;
    esac
done
[ ${#tools[@]} -gt 0 ] || tools=(cargo-deny cargo-vet cargo-cyclonedx actionlint cargo-audit)

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) platform=linux-x86_64 ;;
    Darwin-arm64) platform=macos-arm64 ;;
    *) echo "no pinned archive for $(uname -s)-$(uname -m)" >&2; exit 2 ;;
esac

# Prints: URL SHA256 PATH-OF-BINARY-INSIDE-THE-ARCHIVE
pin() { # $1 = tool
    case "$1-$platform" in
        cargo-deny-linux-x86_64) echo \
            https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz \
            f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c \
            cargo-deny-0.22.3-x86_64-unknown-linux-musl/cargo-deny ;;
        cargo-deny-macos-arm64) echo \
            https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-aarch64-apple-darwin.tar.gz \
            be9bf38764d7b87998a27cd1897e507161bd6ac18fca12609cb292b6853ba4c9 \
            cargo-deny-0.22.3-aarch64-apple-darwin/cargo-deny ;;
        cargo-vet-linux-x86_64) echo \
            https://github.com/mozilla/cargo-vet/releases/download/v0.10.4/cargo-vet-x86_64-unknown-linux-gnu.tar.xz \
            e367f8ac156208711511274abab0c309e19ed0f11ef2bbe8a7b0294f824cb032 \
            cargo-vet-x86_64-unknown-linux-gnu/cargo-vet ;;
        cargo-vet-macos-arm64) echo \
            https://github.com/mozilla/cargo-vet/releases/download/v0.10.4/cargo-vet-aarch64-apple-darwin.tar.xz \
            6d48b1201757543faeeff70936fbae4b2e5b9287084e7f5b152252c202a73210 \
            cargo-vet-aarch64-apple-darwin/cargo-vet ;;
        cargo-cyclonedx-linux-x86_64) echo \
            https://github.com/CycloneDX/cyclonedx-rust-cargo/releases/download/cargo-cyclonedx-0.5.10/cargo-cyclonedx-x86_64-unknown-linux-gnu.tar.xz \
            2e4ef64a53c0a38d4b7d805c593b5f47ecd29821e98d81e484d03abaa0edb95f \
            cargo-cyclonedx-x86_64-unknown-linux-gnu/cargo-cyclonedx ;;
        cargo-cyclonedx-macos-arm64) echo \
            https://github.com/CycloneDX/cyclonedx-rust-cargo/releases/download/cargo-cyclonedx-0.5.10/cargo-cyclonedx-aarch64-apple-darwin.tar.xz \
            4c39e13494d51c9d7f63e2923e7afdb5648a7a806a9ed7684dbe3786d2e2d1da \
            cargo-cyclonedx-aarch64-apple-darwin/cargo-cyclonedx ;;
        actionlint-linux-x86_64) echo \
            https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz \
            8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 \
            actionlint ;;
        actionlint-macos-arm64) echo \
            https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_darwin_arm64.tar.gz \
            aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f \
            actionlint ;;
        cargo-audit-linux-x86_64) echo \
            https://github.com/rustsec/rustsec/releases/download/cargo-audit/v0.23.0/cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz \
            4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811 \
            cargo-audit-x86_64-unknown-linux-musl-v0.23.0/cargo-audit ;;
        cargo-audit-macos-arm64) echo \
            https://github.com/rustsec/rustsec/releases/download/cargo-audit/v0.23.0/cargo-audit-aarch64-apple-darwin-v0.23.0.tgz \
            84101204e5b8013c9a8d7251766aebdef3e7fa1a3ef040cde44d65b48b8c4056 \
            cargo-audit-aarch64-apple-darwin-v0.23.0/cargo-audit ;;
        *) return 1 ;;
    esac
}

sha256() {
    if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

work=$(mktemp -d "${TMPDIR:-/tmp}/arg-ci-tools.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$bin_dir"

for tool in "${tools[@]}"; do
    read -r url want inner < <(pin "$tool") || { echo "unknown tool: $tool" >&2; exit 2; }
    file="$work/$(basename "$url")"
    if [ -n "$archives" ]; then
        found=$(find "$archives" -name "$(basename "$url")" -type f | head -n 1)
        [ -n "$found" ] || { echo "$(basename "$url") not found under $archives" >&2; exit 1; }
        cp "$found" "$file"
    else
        curl --proto '=https' --tlsv1.2 -sSfL --retry 3 -o "$file" "$url"
    fi
    got=$(sha256 "$file")
    if [ "$got" != "$want" ]; then
        echo "SHA-256 mismatch for $(basename "$url"): expected $want, got $got" >&2
        exit 1
    fi
    mkdir "$work/x-$tool"
    tar -xf "$file" -C "$work/x-$tool"
    install -m 0755 "$work/x-$tool/$inner" "$bin_dir/$tool"
    echo "installed $tool -> $bin_dir/$tool (sha256 of archive $got)"
done
