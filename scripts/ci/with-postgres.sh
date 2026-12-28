#!/usr/bin/env bash
# Runs a command against a throwaway PostgreSQL cluster created in a temporary directory, never
# against an existing database, and removes the cluster afterwards. The command sees
# ARG_TEST_DATABASE_URL (a Unix-socket URL; loopback TCP on Windows) and ARG_REQUIRE_DB=1, so the arg-server tests fail
# instead of skipping.
#
# Usage: scripts/ci/with-postgres.sh cargo test -p arg-server
# PG_BIN overrides the directory holding initdb and pg_ctl.
set -euo pipefail

PG_BIN="${PG_BIN:-$(dirname "$(command -v initdb)")}"
# Unix-socket paths are limited to about 100 bytes, so the cluster lives under /tmp.
dir="$(mktemp -d /tmp/argpg.XXXXXX)"
cleanup() {
    "$PG_BIN/pg_ctl" -D "$dir/data" -m immediate stop >/dev/null 2>&1 || true
    rm -rf "$dir"
}
trap cleanup EXIT

"$PG_BIN/initdb" -D "$dir/data" -U arg --auth=trust -E UTF8 --no-locale >/dev/null
case "$(uname -s)" in
MINGW* | MSYS* | CYGWIN*)
    # Windows (Git Bash on the CI runner, docs/DECISIONS.md M-11): no Unix socket, so the
    # cluster listens on loopback TCP only, on a port given by ARG_PG_PORT or 54329.
    port="${ARG_PG_PORT:-54329}"
    "$PG_BIN/pg_ctl" -D "$dir/data" -l "$dir/log" -w \
        -o "-c listen_addresses=127.0.0.1 -p $port -c fsync=off -c max_connections=200" start >/dev/null
    "$PG_BIN/createdb" -h 127.0.0.1 -p "$port" -U arg arg_test
    export ARG_TEST_DATABASE_URL="postgres://arg@127.0.0.1:$port/arg_test"
    ;;
*)
    # LC_ALL=C: on macOS the server refuses to start without a valid locale ("postmaster
    # became multithreaded during startup").
    LC_ALL=C "$PG_BIN/pg_ctl" -D "$dir/data" -l "$dir/log" -w \
        -o "-k $dir -c listen_addresses='' -c fsync=off -c max_connections=200" start >/dev/null
    "$PG_BIN/createdb" -h "$dir" -U arg arg_test
    export ARG_TEST_DATABASE_URL="postgres://arg@localhost/arg_test?host=$dir"
    ;;
esac
export ARG_REQUIRE_DB=1
"$@"
