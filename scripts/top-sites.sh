#!/usr/bin/env bash
# The login pages of 30 real sites (docs/m3/DESIGN.md section 9.3): Arg fills a made-up login in
# Chrome, and a check reads which fields hold it. No form is sent and no account is used. By hand
# only, never in CI: it visits other people's sites. docs/m3/TOP_SITES.md has the results.
#
# Most sites are done without a window, in three browsers side by side. Some turn such a browser away
# and get one with a window, for about two minutes. On a Mac this waits until nobody has touched the
# keyboard and the mouse for a minute: what is typed could land in that window, and a click elsewhere
# closes Arg's popup.
#
# Needs what scripts/ci/extension-browser.sh needs, and the extension that it has built.
#
# Usage: scripts/top-sites.sh                       all sites but those that ask about robots
#        scripts/top-sites.sh "GitHub,Steam"        these, without a window
#        ARG_TEST_WINDOW=1 scripts/top-sites.sh X   these, with a window
# What it finds, and pictures of the pages, go to target/top-sites.

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
[ -f target/extension/chromium/manifest.json ] || {
    echo "Build the extension first: scripts/ci/extension-browser.sh" >&2
    exit 1
}
out="$root/target/top-sites"
rm -rf "$out"
mkdir -p "$out"

# One browser. $1 names its files, $2 the sites.
visit() {
    mkdir "$out/$1"
    ARG_TOP_SITES="$2" ARG_TOP_SITES_RESULT="$out/$1/result.jsonl" ARG_TEST_PICTURES="$out/$1" \
        scripts/ci/with-postgres.sh cargo test --locked -q -p arg-host --test extension -- \
        --ignored --nocapture the_extension_in_chrome >"$out/$1/log" 2>&1 || true
    grep -E '^chromium: |panicked' "$out/$1/log" | cut -c 1-300
}

# Until nobody has touched this Mac for a minute.
rest() {
    [ "$(uname -s)" = Darwin ] || return 0
    echo "Waiting until the keyboard and the mouse have rested for a minute."
    while [ "$(ioreg -r -c IOHIDSystem -d 1 | awk -F'= ' '/"HIDIdleTime"/ { print int($2 / 1e9); exit }')" -lt 60 ]; do
        sleep 5
    done
}

cargo test --locked -q -p arg-host --test extension --no-run
if [ $# -gt 0 ]; then
    [ -z "${ARG_TEST_WINDOW:-}" ] || rest
    visit some "$1"
else
    for part in 1 2 3; do
        visit "part-$part" "$part/3" &
    done
    wait
    rest
    ARG_TEST_WINDOW=1 visit window 1/1
fi
echo "$(cat "$out"/*/log | grep -c '^chromium: ok  *top site: ') sites filled correctly"
