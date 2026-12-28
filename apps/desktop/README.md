# Arg desktop app (M1 to M3)

The Tauri 2 shell around `arg-core` (docs/m1/DESIGN.md §9, WP6). It is its own Cargo workspace
(it shares `target/` with the root through `.cargo/config.toml`), so the root workspace builds
without Tauri.

- `src/`: the shell. `commands.rs` holds the M1 commands the window may call (DESIGN §5) and
  `account.rs` the M2 ones (docs/m2/DESIGN.md §5: devices, adding a device, password, kit,
  recovery, offline and quick unlock, export, deletion, notices), and `browsers.rs` the M3 ones
  (docs/m3/DESIGN.md §7: turning browsers on, connecting them, the list of fills, limits).
  `window.rs` closes the window without ending Arg, and lets only one Arg run. `net.rs` holds the
  transport to Arg's server and the push stream, `breach.rs` the breach check's, `push.rs` the push
  loop, `system.rs` the clipboard, lock events and timer, and `selftest.rs` the self-test verdict.
- `capabilities/main.json`: the allow-list, exactly the 72 commands of the three designs (M1 and M2
  §5, M3 §7). `build.rs` puts app commands under the ACL (spike README F-1).
- `ui/`: the webview, TypeScript and Preact bundled by esbuild into `ui/dist`, which the binary
  embeds. It is untrusted: it holds no keys and gets secrets only on an explicit reveal.

## Build

```sh
cd apps/desktop/ui
npm ci            # installs from package-lock.json; install scripts are off (.npmrc)
npm run check     # type check
npm run build     # writes ui/dist
cd ..
CARGO_INCREMENTAL=0 cargo build
```

Build `ui/dist` before `cargo build`: the binary embeds whatever is there.

## Self-test (DECISIONS.md M-03)

```sh
../../target/debug/arg-desktop --self-test                      # exit 0: every check passed
../../target/debug/arg-desktop --self-test --negative-control   # exit 1: planted leaks caught
```

It opens a window on an empty profile in a temporary directory and needs no server. It prints
each check as JSON, then `SELFTEST PASS` or `SELFTEST FAIL`.

## Run against a local server

M1 has only the development deployment `arg-dev-m1`, so only debug builds run the app.

The quick way, from the repository root: `scripts/dev-desktop.sh`. It builds everything, starts
PostgreSQL and the server with their data in `target/dev-desktop`, prints sign-up codes, and
opens the app. `--smoke` runs the end-to-end smoke test (src/smoke.rs) instead of opening the
app; `--reset` starts from scratch. It also builds the browser extension:
`apps/extension/README.md` says how to connect a browser.

By hand:

1. Start PostgreSQL and the server (from the repository root):

   ```sh
   ARG_DATABASE_URL=postgres://... ARG_KEY_FILE=/path/outside/the/repo/arg-server.key \
     cargo run -p arg-server
   ```

   Its first log line has the public key as `"server_s_pk":"<hex>"`.

2. Start the app with that key:

   ```sh
   ARG_SERVER_PK=<hex> ../../target/debug/arg-desktop
   ```

   Optional: `ARG_SERVER` (default `http://127.0.0.1:8443`), `ARG_DATA_DIR` (default the app
   data directory), `ARG_DEPLOYMENT_ID` (default `arg-dev-m1`).

   A second start brings the first Arg forward and ends. To run two side by side, give the second
   one its own `ARG_DATA_DIR` and an `ARG_HOST_SOCKET`, a path for its connection with browsers.

3. Sign up. The server writes the sign-up code to standard error instead of sending email.

**A server on the LAN** speaks HTTPS with a development certificate. Give the app its address as
`ARG_SERVER=https://<IP>:<port>` and the authority's certificate as `ARG_SERVER_CA=<ca.pem>`, the
only authority the app then trusts for it. `deploy/lan.sh` starts such a server and prints both.

The breach check during sign-up sends a hash prefix to api.pwnedpasswords.com over its own TLS
connection.

## Platform notes

- macOS: the clipboard and lock events go through the Swift shim in `arg-platform`.
- Windows and Linux: the clipboard uses `arboard` (X11 on Linux, so Wayland sessions go through
  XWayland). Where lock events cannot be had, the app falls back to the idle timer and a sleep
  detector, and the settings screen says so. It also says so where Linux does not tell when the
  computer was last used: that is so with KDE and others on Wayland.
- Closing the window: macOS keeps Arg in the Dock, Windows in the notification area. Linux minimises
  the window, because not every desktop has a place for icons.
- Arg does not work with browsers from Snap or Flatpak (DECISIONS.md M3-06). The Firefox and the
  Chromium that Ubuntu offers are Snaps.
