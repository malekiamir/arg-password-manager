#!/usr/bin/env bash
# Puts a private copy of Firefox into target/firefox, for the tests of the browser extension
# (docs/DECISIONS.md, M3-10). It is the oldest version that Arg supports. Nothing is installed: the
# copy runs only with throwaway profiles, and deleting the folder removes it.
#
# The version and its checksum are fixed here. The checksum comes from Mozilla's SHA256SUMS of that
# release, and macOS checks Mozilla's signature.
#
# Usage: scripts/get-firefox.sh        (macOS only: elsewhere, set ARG_TEST_FIREFOX to a Firefox)

set -euo pipefail

version=153.9.0esr
sum=123e1a3c0da93281fb1e79d68102055861591c7ba05c1ee7322711aa16ef9b6e
team=43AQ936H96

root=$(cd "$(dirname "$0")/.." && pwd)
app="$root/target/firefox/Firefox.app"

if [ "$(uname)" != Darwin ]; then
    echo "only for macOS: set ARG_TEST_FIREFOX to the path of a Firefox" >&2
    exit 1
fi
if [ "$(cat "$root/target/firefox/version" 2>/dev/null)" = "$version" ]; then
    echo "$app is there already ($version)"
    exit 0
fi

work=$(mktemp -d)
cleanup() {
    hdiutil detach -quiet "$work/volume" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

image=${1:-}
if [ -z "$image" ]; then
    image="$work/firefox.dmg"
    curl --fail --silent --show-error --location --output "$image" \
        "https://archive.mozilla.org/pub/firefox/releases/$version/mac/en-US/Firefox%20$version.dmg"
fi
echo "$sum  $image" | shasum -a 256 --check --quiet

mkdir "$work/volume"
hdiutil attach -quiet -nobrowse -readonly -mountpoint "$work/volume" "$image"
rm -rf "$root/target/firefox"
mkdir -p "$root/target/firefox"
cp -R "$work/volume/Firefox.app" "$app"
codesign --verify --deep --strict \
    -R="anchor apple generic and certificate leaf[subject.OU] = \"$team\"" "$app"
echo "$version" >"$root/target/firefox/version"
echo "$app ($version)"
