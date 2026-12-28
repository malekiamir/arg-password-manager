#!/usr/bin/env bash
# Builds the browser extension and tests it (docs/m3/DESIGN.md section 9.1): the type check, the
# message format against the spec's vectors, and the built extension in Chrome and in Firefox, side by
# side, with the real helper, the app's end, a server and PostgreSQL behind it. The browsers get
# throwaway profiles and reach nothing outside this computer.
#
# Needs what scripts/ci/extension-wasm.sh and scripts/ci/with-postgres.sh need, Chrome, Firefox (on
# macOS from scripts/get-firefox.sh), openssl, and npm with network access or a filled cache. The
# variables that the browser tests take are listed in apps/extension/test/browser/run.mjs.
#
# Usage: scripts/ci/extension-browser.sh

set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

scripts/ci/extension-wasm.sh
(
    cd apps/extension
    [ -d node_modules ] || npm ci --ignore-scripts
    npm run check
    npm test
    npm run build
)
scripts/ci/with-postgres.sh cargo test --locked -p arg-host --test extension -- --ignored --nocapture
