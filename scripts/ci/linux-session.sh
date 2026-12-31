#!/usr/bin/env bash
# What Arg learns from a Linux desktop, asked of the real services: logind, about a login session
# that this script opens; GNOME's mutter without a monitor; and an X server without one. The tests
# are the ignored ones of crates/arg-platform/tests/lock_events.rs. Then Arg keeps keys in GNOME's
# real keyring (secret_service_items of tests/linux.rs).
#
# For CI machines. It needs sudo without a password, mutter, gdbus, dbus-run-session, xvfb-run and
# gnome-keyring-daemon.
#
# Usage: scripts/ci/linux-session.sh

set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
user=$(id -un)

# A file of tests as one program that needs no cargo where it runs.
program() {
    cargo test --locked -p arg-platform --test "$1" --no-run --message-format=json |
        sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -n 1
}
tests=$(program lock_events)
keyring=$(program linux)
test -x "$tests"
test -x "$keyring"
export tests keyring

# Runs one test, and fails if there is none of that name.
one() {
    "$tests" --ignored --exact --nocapture "$1" | tee /dev/stderr | grep -c '1 passed' >/dev/null
}
# For the shells below. Not all programs in between would pass on an exported function.
one=$(declare -f one)

echo "== logind: $(loginctl --version | head -n 1)"
# A session as a display manager opens it, without a screen.
sudo systemd-run --quiet --unit=arg-session --uid="$user" --property=PAMName=login \
    --setenv=XDG_SESSION_CLASS=user --setenv=XDG_SESSION_TYPE=x11 sleep 600
trap 'sudo systemctl stop arg-session' EXIT
session=
for _ in $(seq 100); do
    session=$(loginctl show-user "$user" --property=Display --value 2>/dev/null || true)
    [ -z "$session" ] || break
    sleep 0.1
done
[ -n "$session" ] || { echo "logind knows no session of $user" >&2; exit 1; }
loginctl show-session "$session"
# Desktops start programs through the user's service manager. Those are in no session, and logind
# finds the session of their user. This job's own programs belong to no user in its eyes.
XDG_RUNTIME_DIR="/run/user/$(id -u)" systemd-run --user --quiet --wait --pipe --collect \
    --setenv=tests="$tests" bash -euo pipefail -c "$one; one logind_says_that_the_screen_locks"

echo "== GNOME: $(mutter --version)"
# Neither an X server nor another desktop may answer instead.
# shellcheck disable=SC2016 # the inner shell expands these
env -u DISPLAY -u WAYLAND_DISPLAY XDG_RUNTIME_DIR="$(mktemp -d)" dbus-run-session -- bash -euo pipefail -c "$one"'
    mutter --headless --wayland --no-x11 --virtual-monitor 1280x720 >"$XDG_RUNTIME_DIR/log" 2>&1 &
    mutter=$!
    trap "kill $mutter" EXIT
    gdbus wait --session --timeout 30 org.gnome.Mutter.IdleMonitor || {
        cat "$XDG_RUNTIME_DIR/log" >&2
        exit 1
    }
    one somebody_knows_when_input_came
'

echo "== X11: an X server without a monitor"
env -u WAYLAND_DISPLAY -u XDG_SESSION_TYPE xvfb-run -a bash -euo pipefail -c \
    "$one; one somebody_knows_when_input_came"

echo "== Secret Service: $(gnome-keyring-daemon --version | head -n 1), new and unlocked"
# shellcheck disable=SC2016 # the inner shell expands these
env -u DISPLAY -u WAYLAND_DISPLAY HOME="$(mktemp -d)" XDG_RUNTIME_DIR="$(mktemp -d)" \
    ARG_TEST_SECRET_SERVICE=1 dbus-run-session -- bash -euo pipefail -c '
    printf password | gnome-keyring-daemon --unlock --components=secrets --daemonize >/dev/null
    "$keyring" --exact --nocapture secret_service_items | tee /dev/stderr | grep -c "1 passed" >/dev/null
'
