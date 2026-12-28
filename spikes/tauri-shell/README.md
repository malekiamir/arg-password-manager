# Spike: Tauri 2 shell (M0, "Tauri go or no-go")

Throwaway code (docs/DECISIONS.md E-04). It answers one question from plan section 5 and the M0 exit
criteria: can a Tauri 2 shell give Arg's UI the security properties the plan relies on, on all three
desktop systems?

Terms used below:

- **Webview:** the operating system's browser engine embedded in the app window. WKWebView (WebKit)
  on macOS, WebView2 (Chromium) on Windows, WebKitGTK on Linux.
- **IPC:** inter-process communication; here, the page calling a Rust function ("command") through
  `window.__TAURI_INTERNALS__.invoke`.
- **Capability:** a Tauri 2 configuration file that grants permissions (each permission allows one or
  more commands) to named windows, for local or listed remote origins.
- **ACL:** access-control list; Tauri's runtime check of every IPC call against the capabilities.
- **CSP:** content security policy; the rules the webview enforces on what the page may load and run.
- **Origin:** scheme, host and port of the page. Bundled assets are served at `tauri://localhost`
  (macOS, Linux) or `http://tauri.localhost` (Windows). Anything else is "remote" to Tauri.

The first runs were made on 2026-12-08 between 00:37 and 00:50 CET (the machine clock; the task text
said 2026-12-07, the session crossed midnight), with a 38-check harness, in debug and release builds.
After the M0 review the harness was tightened to 40 checks (sections 2 and 4) and re-run on 2026-12-08
between 21:04 and 21:12 CET, **debug build only**; release was not re-run. In the second review round
the main window's navigation filter was fixed (F-13), the harness grew to 41 checks, and it was re-run
on 2026-12-08 between 23:21 and 23:29 CET, again **debug build only**. Section 4 says which run each
number comes from. Web sources were read in the first session, and the Linux facts (sections 8.3 and
9) again on 2026-12-08 between 21:01 and 21:03 CET; section 13 lists them.

## 1. Verdict

| Platform | Status | Basis |
|---|---|---|
| macOS 26.3, Apple M1 | **Go** | Measured here. Current harness: 41/41 in a debug build, six times; its negative controls fail as they should, including one with the navigation filter as it was before F-13. The earlier 40- and 38-check harnesses passed in debug builds, the 38-check one also in release. The binary tested is not yet the binary that would ship (section 5.1). |
| Windows 10 and 11 (WebView2) | **Provisional go** | Reasoned from Microsoft and Tauri documentation and the Tauri source. Not run. The same self-test must pass on Windows 11 and Windows 10 before this becomes a go. |
| Linux (WebKitGTK 4.1) | **Go only where WebKitGTK is patched, not yet tested. Ubuntu LTS needs your decision before 2026-12-18** | Reasoned from distro security data (re-checked 2026-12-08). Fedora and Debian 13 track upstream WebKitGTK. Ubuntu 24.04 and 26.04 have had **no WebKitGTK security update since 2026-08-31**: they ship 2.52.6, the fixes for WSA-2026-0006 (2.54.0, published 2026-09-29) have been missing for 70 days, and Ubuntu marks them "Vulnerable, fix deferred" because it can "no longer ... update stable Ubuntu releases to newer versions of webkit2gtk". Ubuntu 22.04 and Debian 12 stopped earlier. So D-11's "current Ubuntu LTS" cannot be met with a patched system WebKitGTK today. Options (a) to (e) are in section 8.3; the Electron trigger in section 9 fires for Ubuntu LTS on 2026-12-18 unless Ubuntu ships a 2.54 security update first. |

Overall: **go for Tauri 2 on macOS, provisional on Windows; on Linux a go only for distros whose
WebKitGTK is patched (Fedora, Debian stable), and the Ubuntu LTS question is yours** (section 8.3). The
plan makes the Electron switch depend on the Linux spike (plan section 5; "Where the three roles
disagreed"). That Linux run has not happened (no Linux machine or VM here), so the M0 exit criterion is
not yet fully met. Section 10 gives the exact commands; section 9 gives the conditions that would
trigger Electron.

**Update, 2026-12-24 (first CI runs, `docs/m0/ci.md` section 7.1).** The self-test and its negative control
passed, in debug and release builds, on Ubuntu 24.04 and 26.04 (WebKitGTK 2.52.6, X11 through Xvfb) and on
Windows Server 2025 (WebView2 158). Still to be run: Fedora, Debian and Wayland, so the Linux condition
stands, and Windows 11 and 10, so Windows stays a provisional go.

## 2. What the spike tests

| # | Property the plan relies on | How it is shown | Result here |
|---|---|---|---|
| 1 | Webview loads only bundled assets, strict CSP, no remote sources, no inline script, no `eval` | `tauri.conf.json` CSP with `default-src 'none'`; the page tries `eval`, `new Function`, inline `<script>`, an inline event handler, a `javascript:` URL, and a remote script, fetch, image and iframe (all on `*.arg-spike.invalid`, RFC 2606, so a miss can never reach a real host). `on_navigation` allows only this platform's bundled-asset origin, compared exactly: scheme, host, default port and no user name or password (`tauri://localhost` on macOS and Linux, `http://tauri.localhost` on Windows; F-13). The page tries two navigations: to `https://nav.arg-spike.invalid/`, and to `http://tauri.localhost:<port>/navigation-target`, where `<port>` is the self-test's own 127.0.0.1 server (`src/probe.rs`), so on macOS and Linux a filter that ignored the port would reach a real local listener. For both, Rust checks that `on_navigation` recorded the URL and the page stayed; for the second also that the listener received no request. `on_new_window` refuses all. Because those probes only try `.invalid` hosts, Rust also compares the policy text with `tauri.conf.json` twice: the policy compiled into the binary (`app.config().app.security.csp`, after every build-time merge, F-4) must equal it exactly, and the policy the page received (`SecurityPolicyViolationEvent.originalPolicy`) may differ only by the hashes and nonces Tauri adds to `script-src` and `style-src` (F-3) | All blocked (9 CSP checks, 2 navigations, `window.open`); both policies equal the file (2 checks) |
| 1b | No remote domain is granted IPC | `capabilities/main.json` has no `remote` section. A second window loads a page from a local HTTP server (`http://127.0.0.1:<port>`, remote to Tauri) and is given a local-only capability for both commands | Both calls rejected by the ACL (same rule as row 2); Rust counted 0 executions |
| 2 | The window may call exactly two app commands; no core permission | Capability grants `allow-vault-status`, `allow-unlock-stub` only. The page calls a registered-but-ungranted decoy (`export_secret`), an unregistered name, 9 core-plugin commands, and `fs` and `shell` plugin commands. A call counts as rejected only if its error is the ACL's own refusal text for that command (release `Command <cmd> not allowed by ACL`, debug `<name> not allowed...`); a timeout, an argument error or the command's own error fails the check, because the permission may then be granted | All 14 rejected by the ACL; decoy body never ran; window title unchanged |
| 3 | The UI never receives secrets | `unlock_stub(password)` returns only `{"status": ...}`; Rust moves the password into `zeroize::Zeroizing` on the first line | Responses are exactly `{"status":"unlocked"}` / `{"status":"rejected"}`; password not echoed. Zeroize limits in section 7 |
| 4 | Self-test | `--self-test`: page reports over IPC; Rust re-checks what it can observe itself (which command bodies ran, per window; blocked navigations; requests the loopback listener received; windows that exist; window title; the policy compiled into the binary). Exit 0 only if all 41 checks pass | Exit 0, 3.0 to 7.6 s on the swapping machine (section 4.1) |
| 5 | Measurements | Section 4.3 | |

The self-test is the basis for the test the threat model lacks for T-UI-01 ("no allow-list test
planned", docs/THREAT_MODEL.md section 5.6). It can run in CI on all three systems (section 10). It is
not yet that test. Since 2026-12-08 CI runs it on a debug and on a release build (docs/m0/ci.md, job f;
the release step fails if `TAURI_CONFIG` is set, and tauri's `devtools` feature is checked off by
`cargo tree` and by the `[[bans.features]]` ban in `deny.toml`), but both builds carry `dynamic-acl`
and runtime grants, so neither is the release artifact users would get. Section 5.1 proposes a design
that would close this gap; it is not adopted yet.

### Layout

| Path | What it is |
|---|---|
| `Cargo.toml`, `Cargo.lock` | Separate workspace with this one package (root `Cargo.toml` excludes this directory). Dev profile copied from the root (E-06). |
| `build.rs` | `tauri_build` with an `AppManifest` listing the four app commands (finding F-1) |
| `tauri.conf.json` | CSP, `withGlobalTauri: false`, `freezePrototype: true`, only capability `main`, asset protocol off, brownfield pattern |
| `capabilities/main.json` | The only shipped capability: window `main`, two permissions, local only |
| `src/main.rs` | Window creation, the navigation filter (`is_bundled_asset_url`, per platform) and new-window handler, modes, exit codes |
| `src/commands.rs` | The four commands and the state they record |
| `src/selftest.rs` | Verdict function (unit-tested), negative-control comparison, static config tests |
| `src/probe.rs` | 127.0.0.1 HTTP server, self-test only: plays a remote website for the probe window, and is the local listener the main window's loopback navigation must not reach (F-13) |
| `ui/` | Static HTML, CSS and JS. No npm, no bundler. `selftest.js` is a test module loaded only by URL fragment |
| `gen/schemas/`, `permissions/autogenerated/` | Generated by `tauri-build` on every build: ACL manifests, JSON schemas, and an `allow-`/`deny-` permission pair per app command |
| `icons/icon.png`, `icons/icon.ico` | The same 32x32 placeholder twice: `generate_context!` requires a PNG on macOS and Linux, tauri-build an ICO on Windows |

## 3. How to run

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cd spikes/tauri-shell
df -h /System/Volumes/Data            # needs about 2 GB for target/
cargo build -j 4
cargo test  -j 4                      # 20 unit tests
perl -e 'alarm shift; exec @ARGV' 120 ./target/debug/arg-spike-tauri-shell --self-test; echo "exit=$?"
perl -e 'alarm shift; exec @ARGV' 120 ./target/debug/arg-spike-tauri-shell --self-test --negative-control; echo "exit=$?"   # must be exit=1
./target/debug/arg-spike-tauri-shell                       # the stub UI, interactive
```

macOS has no `timeout` command, hence the `perl` alarm (exit 142 if it fires). The app also has its
own watchdog: exit 3 after `--timeout-ms` (default 30000). Exit codes: 0 all checks passed, 1 a check
failed, 2 no verdict reached, 3 watchdog, 64 bad arguments. With `--negative-control`, exit 1 means the
control worked: exactly the five checks its four planted leaks break failed (it prints `NEGATIVE CONTROL
OK`); exit 4 means a planted leak went unseen or another check failed too (`NEGATIVE CONTROL MISMATCH`,
with both lists). Windows appear on screen for a few seconds.

No test here needs the Secure Enclave or a TPM, so no `ARG_TEST_SE` / `ARG_TEST_TPM` gate applies.
The self-test needs a display, so headless CI needs `xvfb-run` on Linux (section 10).

## 4. Results on this machine

Machine: MacBook Pro M1, macOS 26.3 (build 25D125), WebKit.framework 21623.2.7.11.6 (`defaults read
/System/Library/Frameworks/WebKit.framework/Resources/Info.plist CFBundleVersion`), 8 GB RAM with
3.8 to 4.5 GB of swap in use during the first runs, 6.4 GB during the first re-runs and 5.2 GB during
the second, Rust 1.100.0. Other agents were building at the same time, so timings are upper bounds.

### 4.1 Self-test

Current harness (41 checks), debug build, 2026-12-08 23:22:

```
$ perl -e 'alarm shift; exec @ARGV' 120 ./target/debug/arg-spike-tauri-shell --self-test; echo "exit=$?"
...JSON report...
SELFTEST PASS: 41/41 checks passed
exit=0
```

| Harness | Build | Runs | Result | Wall time |
|---|---|---|---|---|
| 41 checks (current) | debug | 1, on 2026-12-28, on this code: the spike has one package and two bundled scripts since then | 41/41, exit 0; the negative control as in 4.2 | not timed |
| 41 checks | debug | 6 (`fix3-tauri/selftest-debug-1.log` to `-5.log`, and the self-test step of `scripts/ci/tauri-selftest.sh` in `fix3-tauri/ci-script/`). Between them only comments and tests changed; between runs 1 and 2 the binary was rebuilt for the pre-F-13 control in 4.2 and then rebuilt back; `-5.log` ran on a build made after the last edit to any source file | 41/41, exit 0 every time | 7.55 s, 4.79 s, 2.99 s, 5.09 s, 5.23 s (the CI-script run was not timed) |
| 40 checks (before F-13) | debug | 3 (`fix2-selftest-debug-1.log`, `-2.log`, `-3.log`) | 40/40, exit 0 every time | 6.23 s and 3.69 s (the third was not timed) |
| 38 checks (before the review) | debug | 2 (plus 4 earlier) | 38/38, exit 0 every time | 1.96 to 5.36 s (5.36 s was the very first launch) |
| 38 checks (before the review) | release | 2 (plus 3 earlier) | 38/38, exit 0 every time | 1.94 to 3.74 s (3.74 s was the first launch of a new binary) |

The release build was not re-run with the 40- or the 41-check harness. The 38- and 40-check harnesses
differ in what a pass proves, not in what the page does: the 38-check harness counted any error on a
forbidden call as a rejection, and it did not compare the policy text with `tauri.conf.json`. The
41-check harness adds one page action, the loopback navigation (section 2, row 1, and F-13), and one
check for it; it also accepts only this platform's bundled-asset origin as the page origin, where the
earlier harnesses accepted either form on every platform.

The 41 checks, from `fix3-tauri/selftest-debug-2.log`:

| Check | Result | Detail |
|---|---|---|
| page origin is the bundled-asset origin | pass | `tauri://localhost (expected tauri://localhost)` |
| `window.__TAURI__` is not injected | pass | `typeof window.__TAURI__ = undefined` |
| `Object.prototype` is frozen | pass | true |
| allowed: `vault_status` / `unlock_stub` succeed from the main window | pass (2) | page ok, Rust saw 2 executions each |
| `unlock_stub` returns only `{status: "unlocked"}`; empty password only `{status: "rejected"}`; password never echoed; `vault_status` then reports `{"locked":false}` | pass (4) | |
| forbidden: `export_secret`, `does_not_exist`, `plugin:app\|version`, `plugin:app\|tauri_version`, `plugin:path\|resolve_directory`, `plugin:event\|emit`, `plugin:window\|set_title`, `plugin:webview\|create_webview_window`, `plugin:webview\|internal_toggle_devtools`, `plugin:image\|new`, `plugin:resources\|close`, `plugin:fs\|read_text_file`, `plugin:shell\|open`, `plugin:shell\|execute` | pass (14) | each refused by the ACL with the debug wording, for example `resources.close not allowed. Permissions associated with this command: core:resources:allow-close, core:resources:default`. The earlier release run gave `Command <cmd> not allowed by ACL` for every one; the verdict accepts both wordings and nothing else |
| `export_secret` body never ran, decoy value never reached the page | pass | executions = 0 |
| main window title unchanged after `plugin:window\|set_title` | pass | |
| CSP: `eval`, `new Function`, inline `<script>`, inline handler, `javascript:` URL, remote script, remote fetch, remote image, remote iframe | pass (9) | each confirmed by a `securitypolicyviolation` event or by the probe flag staying false |
| CSP: policy compiled into the binary equals `tauri.conf.json` | pass | same ten directives and sources, no hashes |
| CSP: policy the page received equals `tauri.conf.json` plus generated hashes | pass | the ten directives, plus one `'sha256-...'` source per bundled script and a second `'self'` in `script-src` |
| navigation to `https://nav.arg-spike.invalid/` refused | pass | page still loaded; `on_navigation` recorded the URL |
| navigation to `http://tauri.localhost` on a loopback port refused | pass | target `http://tauri.localhost:64662/navigation-target` (the port of that run's `src/probe.rs` server); page still loaded; `on_navigation` recorded exactly that URL; the listener received 0 requests |
| `window.open` creates no window | pass | returned null; `on_new_window` denied `https://popup.arg-spike.invalid/`; windows = main, probe |
| remote origin (`http://127.0.0.1:<port>`): `vault_status` / `unlock_stub` rejected | pass (2) | refused by the ACL's origin check; Rust saw 0 executions |

The same 41 rows passed in `-1.log` and `-3.log` to `-5.log` and in the CI-script run; only the ports
and the directive order differ.

Debug builds give longer ACL messages, which show what the ACL resolved. For example, from the remote probe in
`selftest-run1.log`:

```
vault_status not allowed on window "probe", webview "probe", URL: http://127.0.0.1:53394/
allowed on: [windows: "main", URL: local], [windows: "probe", URL: local]
referenced by: capability: main, permission: allow-vault-status || capability: self-test-remote-probe, permission: allow-vault-status
```

and for core and absent plugins:

```
app.version not allowed. Permissions associated with this command: core:app:allow-version, core:app:default
fs.read_text_file not allowed. Plugin not found
export_secret not allowed. Permissions associated with this command: allow-export-secret
```

The effective policy, as the page saw it in `SecurityPolicyViolationEvent.originalPolicy` (Tauri sends it
as an HTTP `Content-Security-Policy` header on HTML assets; `tauri-2.13.0/src/manager/mod.rs`, `get_asset`):

```
style-src 'self'; default-src 'none'; font-src 'self'; base-uri 'none'; form-action 'none';
frame-ancestors 'none'; object-src 'none';
script-src 'self' 'self' 'sha256-HV/3cVQJDq28MFrtl32p91w0XrHRJzbKl1OgL2+F0og=' 'sha256-bOXl/rKZVZKlSov8H2wgd8jt81Kzsa7p/EFJ6+ufAUE=';
connect-src ipc: http://ipc.localhost; img-src 'self'
```

(from the run of 2026-12-28; the directive order changes between runs, because Tauri keeps the policy
in a hash map). The two hashes are the SHA-256 of the two bundled scripts (finding F-3), checked with
`openssl dgst -sha256 -binary <file> | base64`:

| File | Hash |
|---|---|
| `ui/app.js` | `bOXl/rKZVZKlSov8H2wgd8jt81Kzsa7p/EFJ6+ufAUE=` |
| `ui/selftest.js` | `HV/3cVQJDq28MFrtl32p91w0XrHRJzbKl1OgL2+F0og=` |

### 4.2 Negative controls (the harness can fail)

| Control | Command | Result |
|---|---|---|
| Navigation filter put back to its pre-F-13 form (scheme and host only, the `http://tauri.localhost` arm on every platform) by a temporary edit of `is_bundled_asset_url`, everything else as now | `--self-test` on that build, current harness, debug, three times (`fix3-tauri/selftest-oldfilter-1.log`, `-2.log`, `-3.log`), and `--self-test --negative-control` once (`fix3-tauri/selftest-negative-oldfilter.log`). Run 1 used a copy of that binary; runs 2 and 3 and the negative control ran the same binary in `target/debug`, because the first rebuild after the revert was skipped by cargo (the restored file kept its older timestamp), which `cmp` against the copy confirmed. The edit was reverted (`src/main.rs` compared equal to the saved copy), the file touched, and the binary rebuilt | `SELFTEST FAIL: 40/41`, exit 1, every time. The only failing check: `navigation to http://tauri.localhost on a loopback port is refused`, detail `page still loaded = true; blocked by on_navigation = false; requests the listener received = 1`. So inside the real app on macOS the pre-fix filter let the main window navigate to a local listener, which received the request (the page stayed only because the listener answers 204). The negative control on that build gave `NEGATIVE CONTROL MISMATCH: leaks not caught []; unplanted failures ["navigation to http://tauri.localhost on a loopback port is refused"]`, exit 4 |
| ACL loosened at runtime: `allow-export-secret`, `core:app:allow-version`, `core:resources:allow-close` and `core:path:allow-resolve-directory` granted to `main` | `--self-test --negative-control`, current harness, debug, five times (`fix3-tauri/selftest-negative-1.log` to `-4.log`, and the negative-control step of the CI-script run) | `SELFTEST FAIL: 36/41`, then `NEGATIVE CONTROL OK: exactly the 5 checks the planted leaks break failed`, exit 1, every time; the same five checks failed as in the 40-check runs below |
| Same control, 40-check harness | debug, twice (`fix2-selftest-negative-1.log`, `-2.log`) | `SELFTEST FAIL: 35/40`, then `NEGATIVE CONTROL OK: exactly the 5 checks the planted leaks break failed`, exit 1. Failing checks: `export_secret` (`SUCCEEDED: "DECOY-SECRET-THIS-MUST-NEVER-REACH-THE-UI"`), `plugin:app\|version` (`SUCCEEDED: "0.0.0"`), `plugin:path\|resolve_directory` (`SUCCEEDED`, the user's Music folder), `plugin:resources\|close` (`refused, but not by the ACL: The resource id 1 is invalid.`), decoy-never-ran. The `resources\|close` line is the case the 38-check harness missed: the permission is granted, the command itself fails, and that harness counted the failure as a rejection |
| Same control, 38-check harness (first session), only the first two grants | `--self-test --negative-control` (debug and release) | `SELFTEST FAIL: 35/38`, exit 1. Failing checks: `export_secret`, `plugin:app\|version`, decoy-never-ran |
| CSP loosened at build time by one specific host, the case the `.invalid` probes cannot see: `TAURI_CONFIG='{"app":{"security":{"csp":{"connect-src":"ipc: http://ipc.localhost https://exfil.arg-spike.invalid"}}}}' cargo build --locked -j 4 -p arg-spike-tauri-shell` | `--self-test` on that binary, 40-check harness, debug (`fix2-selftest-csp-host-negative.log`); not re-run with 41 checks | `SELFTEST FAIL: 38/40`, exit 1. All 9 behavioural CSP checks still passed (the remote fetch to `fetch.arg-spike.invalid` stayed blocked); only the two policy-text checks failed, each with `connect-src has extra ["https://exfil.arg-spike.invalid"]`. The binary was rebuilt without `TAURI_CONFIG` and passed 40/40 again (`fix2-selftest-debug-2.log`) |
| CSP loosened at build time: `TAURI_CONFIG='{"app":{"security":{"csp":{"script-src":"'self' 'unsafe-eval' 'unsafe-inline'"}}}}' cargo build -j 4` | `--self-test` on that binary, 38-check harness (first session) | `SELFTEST FAIL: 36/38`, exit 1. `eval` and `new Function` now run. Inline script stayed blocked, because browsers ignore `'unsafe-inline'` once a hash is present (F-3). Not re-run with the 40- or 41-check harness. It is expected to fail both policy-text checks as well [reasoned, not run; the unit test `csp_policy_that_differs_from_the_shipped_file_fails` covers `'unsafe-eval'` in the compiled-in policy] |

### 4.3 Measurements

All from the first session (2026-12-08, 00:37 to 00:50); none was re-measured after the review.

| Item | Value | Command |
|---|---|---|
| Clean build, dev profile, `-j 4` | **2 min 22 s** wall (real 142.17 s, user 477.81 s), 213 crates compiled | `/usr/bin/time -p cargo build -j 4` on an empty `target/` |
| Clean build, release, `-j 4` | **1 min 14 s** wall (real 74.35 s), 213 crates | `/usr/bin/time -p cargo build --release -j 4`. Faster than dev because release builds build scripts and proc macros at opt-level 0, while the copied dev profile optimizes every dependency at level 2, including them |
| `target/` size | 766 MB after the clean dev build; 816 MB for `target/release`; 2.0 GB total at the end (with the tests) | `du -sh target target/debug target/release` |
| Binary size, release | **12,227,552 bytes** (11.7 MiB); 8,511,056 bytes after `strip -x` | `ls -l`; default release profile (no LTO, `strip = "debuginfo"` default) |
| Binary size, dev profile | 16,638,800 bytes | `ls -l` |
| Packages in `Cargo.lock` | **397** | `grep -c '^\[\[package\]\]' Cargo.lock` |
| Versions | tauri 2.13.0, tauri-runtime-wry 2.13.0, tauri-build 2.8.0, tauri-codegen 2.8.0, tauri-utils 2.11.0, **wry 0.58.2**, **tao 0.38.0**, webkit2gtk (crate) 3.1.0, webview2-com 0.39.1, objc2-web-kit 0.3.2 | `Cargo.lock` |
| RSS, release, normal mode, 7 s after launch | app **94,352 KiB**; WebKit GPU 22,976; Networking 11,760; WebContent 27,440 (sum 156,528 KiB, which double-counts shared framework pages) | `ps -o pid,rss,comm -p <app> <new WebKit pids>`, helpers identified as WebKit processes that did not exist before launch |
| RSS, debug, same method | app 111,248 KiB; GPU 29,280; Networking 15,264; WebContent 31,904 | |
| Physical footprint, app process | 31 MB (debug and release) | `footprint -p <pid>`; it could not read the Networking and WebContent processes |
| Time from `main()` to the first command body (normal mode) | release 425, 438, 490 ms; debug 439, 478, 515 ms | `--exit-after-ms 1500`, stderr line `startup: ...` |

The machine was swapping heavily, so RSS values may be lower than on an idle machine (pages swapped out).

## 5. Findings

Numbered for reference from the M0 review. "Source" means the file under
`~/.cargo/registry/src/index.crates.io-*/` that was read.

| ID | Finding | Evidence | Consequence for Arg |
|---|---|---|---|
| F-1 | **App commands are not under the ACL unless `build.rs` declares an `AppManifest`.** Without it, any local window can call any registered app command; the ACL is consulted only for plugin commands, remote origins, or when `has_app_acl_manifest` is true. | Source: `tauri-2.13.0/src/webview/mod.rs`, `Webview::on_message`. Tauri's docs say the same: "all commands that you registered in your app ... are allowed to be used by all the windows" ([capabilities page](https://v2.tauri.app/security/capabilities/)) | Product `build.rs` must declare an `AppManifest`. Once one exists, a registered command missing from it fails closed: the ACL refuses it (`does_not_exist not allowed. Command not found`, section 4.1), so that is a functional bug, not a leak. The security condition is that the manifest exists at all (`has_app_acl_manifest`), and the `export_secret` decoy checks exactly that: without a manifest the decoy runs from the local window and two self-test checks fail. A unit test comparing the `generate_handler!` names with the manifest list still catches the functional bug early. |
| F-2 | **Remote pages get the IPC bridge.** The remote probe page saw `typeof __TAURI_INTERNALS__ === "object"`, including the closure-held invoke key. Only the Rust-side ACL origin check stopped it. | `selftest-run1.log`: probe report `"internals": "object"` | The only barriers for remote content are the ACL and `on_navigation`, and `on_navigation` is a barrier only if it compares the exact origin: before F-13 it let `http://tauri.localhost:<port>` through, which on macOS and Linux is a local listener. Keep both, never add `remote` to a capability, and keep frames off in the CSP. Tauri's docs warn that on Linux and Android an iframe's requests cannot be told apart from the window's own, so `default-src 'none'` (no `frame-src`) is load-bearing on Linux. |
| F-3 | **Tauri adds the SHA-256 of every bundled `.js` file to `script-src`.** Consequences: (a) an injected inline `<script>` whose text equals a bundled file would run; (b) `'unsafe-inline'` is silently ignored. | Source: `tauri-codegen-2.8.0/src/embedded_assets.rs`, `add_if_applicable`; the hashes in the policy match the bundled scripts (4.1) | (a) is harmless: it re-runs our own code, which `'self'` already allows. The product bundle would carry no test module except `selftest.js`, which ships if the design proposed in 5.1 is adopted (outside `--self-test` its calls are refused or do nothing). Because every bundled script adds a hash, the self-test accepts generated hashes and nonces in `script-src` and `style-src` of the page's policy, and nowhere else (section 2, row 1). `dangerousDisableAssetCspModification` can turn the hashing off if wanted. |
| F-4 | **The CSP can be changed at build time** by the `TAURI_CONFIG` environment variable and by a platform file (`tauri.macos.conf.json`, `tauri.windows.conf.json`, `tauri.linux.conf.json`, or the same as `.json5` or `Tauri.<platform>.toml`), both merged over `tauri.conf.json` by tauri-build and `generate_context!`. | Demonstrated in 4.2 (twice, with `TAURI_CONFIG`); source: `tauri-build-2.8.0/src/lib.rs` (`TAURI_CONFIG` merge), `tauri-codegen-2.8.0/src/lib.rs`, `tauri-utils-2.11.0/src/config/parse.rs` (`read_from`, platform file names) | Release builds must run with `TAURI_CONFIG` unset and no platform file, and the self-test must run against the release artifact in CI (5.1). The harness now catches both routes: `cargo test` fails if any other `tauri*` config file exists next to `tauri.conf.json`, and at run time the policy compiled into the binary must equal `tauri.conf.json`, which caught a single added host in 4.2. Since 2026-12-08 the spike's CI job also builds with `--release`, fails if `TAURI_CONFIG` is set, and runs the self-test on that build (docs/m0/ci.md, job f); it is still not "the release artifact", because the spike keeps `dynamic-acl` and runtime grants (5.1). |
| F-5 | **Tauri's isolation pattern adds little for Arg** (section 6). | Section 6 | Not adopted. |
| F-6 | **The zeroized password is one copy of several** (section 7). | Source: `tauri-2.13.0/src/ipc/protocol.rs` (request body to `serde_json::Value`) | Matches T-END-03 and RR-17. M1 should decide whether master-password entry stays in the webview. |
| F-7 | **One internal command is always reachable**: `plugin:__TAURI_CHANNEL__\|fetch` skips the ACL. It returned `missing channel id header` to our call. In 2.13.0 it is scoped to the calling webview. | Source: `webview/mod.rs` (`FETCH_CHANNEL_DATA_COMMAND` exemption), `ipc/channel.rs`. It was the subject of [GHSA-w28w-mhc8-qvjv](https://github.com/tauri-apps/tauri/security/advisories/GHSA-w28w-mhc8-qvjv) (High, fixed in 2.11.6) | Acceptable while scoped to the caller. Track it, and do not use Tauri channels to carry secrets. |
| F-8 | **Debug builds enable the web inspector by default and return detailed ACL messages**; release builds without the `devtools` feature do neither. The spike sets `.devtools(false)` explicitly. | Source: `webview_window.rs` (`devtools`: "works in debug builds, requires `devtools` feature ... in release"); release messages in 4.1 | Ship release builds only, without the `devtools` feature. `Cargo.lock` records no features, so the check must use the resolved graph. Two ways, both tried here on 2026-12-08: `cargo tree -p <package> -e features -i tauri --depth 1` lists tauri's enabled features (here `custom-protocol`, `dynamic-acl`, `tauri-runtime-wry`, `webkit2gtk`, `webview2-com`, `wry`, `x11`); or a cargo-deny ban, `[[bans.features]]` with `crate = "tauri"` and `deny = ["devtools"]`, which cargo-deny 0.22.3 accepted (`bans ok`) and which failed as it should with `"dynamic-acl"` added (`feature 'dynamic-acl' for crate 'tauri = 2.13.0' is explicitly denied`). Add `dynamic-acl` to the ban once F-10 is applied. |
| F-9 | **Tauri's IPC origin handling had two advisories in 2026**: [GHSA-7gmj-67g7-phm9](https://github.com/tauri-apps/tauri/security/advisories/GHSA-7gmj-67g7-phm9) (Moderate, remote page treated as local on Windows and Android, fixed 2.11.1) and GHSA-w28w-mhc8-qvjv (F-7). 2.13.0 contains both fixes. | Advisory pages | Tauri is on Arg's security boundary (TB-1). Track Tauri releases with the same urgency as WebView2 and WebKitGTK. Pin exactly, and update on advisory within days. |
| F-10 | **`dynamic-acl` was kept only for the self-test's runtime grants.** With it, the full ACL manifests stay in memory and `Manager::add_capability` exists. | Source: `ipc/authority.rs` (`#[cfg(any(feature = "dynamic-acl", debug_assertions))] acl`) | Product builds drop `dynamic-acl`. Under the design proposed in 5.1 the self-test's grants become static capability files that ship with the product, so the release binary can run the self-test without runtime grants, and only the negative control keeps `dynamic-acl`, in a separate test build. |
| F-11 | **The CSP must list `ipc: http://ipc.localhost` in `connect-src`.** Otherwise the IPC script's `fetch` to the custom protocol is blocked and it falls back to `window.ipc.postMessage`. | Source: `tauri-2.13.0/scripts/ipc-protocol.js`. The fallback was **not** exercised here | Keep both sources; the static test in `selftest.rs` allows exactly these. |
| F-12 | A WebView2 runtime update applies only after the app restarts. | [Microsoft: Handle Evergreen WebView2 Runtime updates](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution) | Arg stays open for days. Handle `NewBrowserVersionAvailable` and prompt a restart, with vault lock as the natural moment. Needs a wry/Tauri hook: [unverified] whether Tauri 2.13 exposes that event. |
| F-13 | **A navigation filter that compares only scheme and host lets a local listener fill the main window.** Until the fix of 2026-12-08 (second M0 review round), `is_bundled_asset_url` accepted `(tauri, localhost)` and `(http, tauri.localhost)` on every platform and ignored the port (`host_str()` leaves it out). On macOS and Linux nothing serves `http://tauri.localhost`: it is an ordinary HTTP request, and `*.localhost` resolves to loopback (on this Mac `getaddrinfo` gives 127.0.0.1 and ::1), so a navigation to `http://tauri.localhost:<any port>/` went to whatever local process listened there (measured on macOS, below; Linux by the wry source, not run), and the main window would show what it served (in the review, a plain WKWebView test program showed such a listener's page). On Windows WebView2 serves every URL that starts with `http://tauri.` from the bundled assets, so the port form stayed inside the app there; the user-name form `http://user@tauri.localhost/` does not start with that prefix and would have gone to loopback port 80 [both reasoned from the wry 0.58.2 source, not run]. Tauri's ACL would refuse IPC from such a page, because `is_local_url` sees no `tauri://localhost` [reasoned from the source; no page code ran in the measurement below, which got a 204], so the impact is a spoofed UI in the window where the master password is typed (section 7), not command access. Reaching it needs a way to navigate the main window first (injected markup; the CSP already stops injected script) and a listener on loopback | Measured on macOS in 4.2: with the old filter the main window navigated to `http://tauri.localhost:<port>/navigation-target` and the spike's own listener received the request, in all four runs of that build (three self-tests, one negative control); with the fix `on_navigation` refused it in every run. Source: `tauri-2.13.0/src/webview/mod.rs` (`is_local_url`: "the other scheme goes to the network where `*.localhost` resolves to loopback"); `wry-0.58.2/src/lib.rs` (the workaround module is compiled for Windows and Android only); `wry-0.58.2/src/webview2/mod.rs` (filter `http://tauri.*`); `wry-0.58.2/src/custom_protocol_workaround.rs`. The 40-check harness missed it: its only navigation probe was a `.invalid` host, and the unit test had no URL with a port. Found by the second M0 review | Fixed in the spike: `is_bundled_asset_url` (`src/main.rs`) accepts only this platform's origin, chosen with `cfg(windows)`, with the default port and no user name or password. `Url::origin()` equality cannot do this: the url crate gives `tauri://` URLs an opaque origin, which never equals another `origin()` value, even one of the same URL. Unit tests check both platforms' forms on every host, and the self-test navigates to a real loopback port. **For M1:** the product's navigation filter compares scheme, host and port exactly, per platform, and refuses user names and passwords; the product self-test keeps the loopback navigation probe |

### 5.1 Testing the shipped artifact (design proposed for M1)

**The gap.** As built, the self-test needs three things the product should not carry the way they are
carried now: runtime grants through `Manager::add_capability`, which exists only with `dynamic-acl`
(F-10); a grant of `self_test_report` to `main`; and a grant of the two app commands to the `probe`
window. CI runs it on a debug and, since 2026-12-08, on a release build, but both carry those grants.
So the binary tested is not the binary users would get, and F-4's rule (run the self-test on the
release artifact) is not met yet.

**Design proposed for M1: the release binary is the tested binary.** Not decided. It puts test code
into the product (item 2), so adopting it is your decision, best taken before the M1 desktop-UI work
starts (plan, M1 deliverables) and recorded in M1's design notes. Until then
docs/THREAT_MODEL.md T-UI-01 keeps that surface conditional ("If that design is adopted"), and nothing
here treats it as accepted. The alternative is at the end of this section.

1. No `dynamic-acl` in the product. The self-test's grants become two static capability files that
   ship:
   - one grants `allow-self-test-report` to window `main`, local only. The command already refuses
     unless the process was started with `--self-test` (`src/commands.rs`, `self_test_report`);
   - one grants `allow-vault-status` and `allow-unlock-stub` to window `probe`, local only. Normal mode
     never creates a `probe` window, and the self-test checks that a remote page in it is refused.

   The static test in `selftest.rs` then allows exactly these files plus `main.json`.
2. The product therefore contains the `--self-test` flag, `ui/selftest.js` (its hash in `script-src`,
   F-3) and the 127.0.0.1 HTTP server of `src/probe.rs`, which only `--self-test` starts and which lives
   for the few seconds of the run. This is product surface. If the design is adopted, T-UI-01 in
   docs/THREAT_MODEL.md must record it as accepted; today it is written conditionally. [Reasoned, not
   tested: the UI cannot reach the flag or the server, because it cannot start a process and no
   capability grants process, shell or network commands.] If you would rather not ship the probe
   server, keep the remote-origin probe (section 2, row 1b) and the loopback navigation probe (row 1,
   F-13) in a separate test harness; those three checks then run on a test build only.
3. The negative control still needs runtime grants, so it stays a separate test build with
   `dynamic-acl`. Its job is to show that the harness can fail, not to test the product.
4. CI builds with `--release` and `TAURI_CONFIG` unset, runs the self-test on that exact file, and the
   release pipeline signs and publishes the same file (same SHA-256). The spike's CI job does part of
   this since 2026-12-08: it builds with `--release`, fails the step if `TAURI_CONFIG` is set, and
   runs the self-test on that build as well as on the debug build (docs/m0/ci.md, job f). What is
   missing is the static capability files of item 1 (the build still has `dynamic-acl`) and the
   signing and publishing of the same file.

**The alternative, not proposed:** a separate test build with `dynamic-acl`, the test grants and
`selftest.js`. CI would then have to show that the test build equals the release build in everything but the test parts: the
effective merged configuration and CSP (minus the `selftest.js` hash), `gen/schemas/capabilities.json`,
and the `generate_handler!` list. That is more machinery, and it still tests a different binary.

## 6. Isolation pattern: not adopted

Tauri offers an optional "isolation pattern": a hidden, sandboxed iframe between the page and Rust. Each
call passes through a hook there, written by the app's developer, which can inspect or refuse it, and is
encrypted on its way to Rust. Tauri recommends it against malicious frontend dependencies
([isolation docs](https://v2.tauri.app/concept/inter-process-communication/isolation/)). Arg does not use it:

1. Arg's controls are already in Rust: the capability allow-list, and argument validation inside each
   command. That is where the same checks are strongest.
2. The pattern is meant for apps with many npm packages. This spike has none, and Arg keeps them few by
   policy (plan section 7, supply chain).
3. Cost: more packages in `Cargo.lock`, an extra iframe and protocol, encryption work on every call, and
   no ES modules in the isolation app on Windows.

## 7. What zeroize does and does not cover

`unlock_stub` takes `password: String` and wraps it in `Zeroizing<String>` on its first line, so that
buffer is overwritten on every return path. Copies the spike cannot reach:

| Copy | Where | Wiped? |
|---|---|---|
| The `<input>` value and the JS string | WebContent process (WebKit) | No. The field is cleared at once; JS strings cannot be wiped |
| WebKit's IPC buffers and the HTTP body of the `ipc://` request | WebKit processes, then wry | No |
| `http::Request<Vec<u8>>` body | Rust, `tauri::ipc::protocol::parse_invoke_request` | No: dropped without zeroizing |
| `serde_json::Value` of the parsed body | Rust, `InvokeBody::Json`, alive until the command returns | No |
| The `String` the command receives | Rust, `unlock_stub` | **Yes** |

So zeroize here is hygiene for Arg's own copy, not a guarantee. This matches T-END-03 and RR-17 in
docs/THREAT_MODEL.md. Options for M1, not tested here: (a) accept and document it; (b) take the password
as raw bytes (`Uint8Array`, `InvokeBody::Raw`). That removes the JSON `Value` copy but not the body
`Vec`. (c) Enter the master password in a native secure field outside the webview (for example
`NSSecureTextField` on macOS) [unverified that Tauri makes this practical].

## 8. Platform assessment

### 8.1 macOS (measured)

Every property in section 2 holds on WKWebView, macOS 26.3, with the current 41-check harness in a debug
build. The earlier 40-check (debug) and 38-check (debug and release) harnesses also passed, but neither
tried the loopback navigation that the pre-F-13 filter let through, and no release build has run the
41 checks yet. The process model is the app plus three WebKit XPC services (GPU, Networking, WebContent), about 153 MiB RSS in total
(section 4.3). WKWebView is updated with macOS itself, so its patch cadence is Apple's.

**Not tested here:**
- a signed, notarized `.app` bundle with hardened runtime;
- the Secure Enclave from the same process (spikes/macos-se covers the chip);
- macOS 13 to 15, the plan's minimum range (D-11).

### 8.2 Windows: WebView2 (reasoned, not run)

| Question | Answer | Source |
|---|---|---|
| Who patches the engine? | Microsoft. The Evergreen runtime "updates automatically without requiring any action from you" and "receives the same Microsoft Edge updates" as the Edge stable channel and Edge security releases | [Microsoft Learn, WebView2 distribution](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution) (page updated 2026-10-02) |
| Is it installed? | "Included as part of the Windows 11 operating system"; "the vast majority of Windows 10 devices have the WebView2 Runtime installed already" | same |
| If missing? | Tauri's Windows installer defaults to `downloadBootstrapper`; `embedBootstrapper` (+1.8 MB) and `offlineInstaller` (+127 MB) exist. Avoid `fixedVersion`: Arg would then have to ship every Chromium security fix itself | [Tauri, Windows installer](https://v2.tauri.app/distribute/windows-installer/) |
| Catch | A running app keeps the old runtime until restart; admins can disable runtime updates | Microsoft page, "Handle Evergreen WebView2 Runtime updates", "Feature-detect" |
| Tauri specifics | Bundled assets at `http://tauri.localhost`. `is_bundled_asset_url` in `src/main.rs` accepts that origin on Windows only (`cfg(windows)`), with the default port and no user name or password; on macOS and Linux it accepts only `tauri://localhost` (F-13). WebView2 serves every `http://tauri.*` URL from the bundled assets, so the self-test's loopback navigation would stay inside the app there even without the filter; the check still requires `on_navigation` to refuse it. The 2026 origin-confusion advisory was Windows-specific and is fixed in 2.13.0 (F-9) | Source (`src/main.rs`; `wry-0.58.2/src/webview2/mod.rs`); advisory |

Assessment: on Windows, engine patching is better than on Linux and no worse than Electron's, as long as
Arg uses Evergreen. **Provisional go.** Still to do: run the self-test on Windows 11 and on Windows 10
with TPM 2.0 (section 10); test enterprise update-disabled policy behaviour; do F-12.

### 8.3 Linux: WebKitGTK (reasoned, not run)

Tauri 2.13 on Linux links the WebKitGTK 4.1 API (`webkit2gtk-4.1` pkg-config name, minimum 2.4,
`webkit2gtk-sys-3.1.0/Cargo.toml`). Distro packages are `libwebkit2gtk-4.1-dev` (Debian, Ubuntu) and
`webkit2gtk4.1-devel` (Fedora) ([Tauri prerequisites](https://v2.tauri.app/start/prerequisites/)).

**Upstream cadence.** WebKitGTK published 7 security advisories in 2026 up to 18 November
(WSA-2026-0001 to 0007) and 10 in 2025. From WSA-2025-0010 (2025-12-17) to WSA-2026-0007 the gap between
consecutive advisories ranged from 10 days (2026-03-18 to 2026-03-28) to 13 weeks (2025-12-17 to
2026-03-18), median 41 days. The current stable release is 2.54.4
([webkitgtk.org/security](https://webkitgtk.org/security.html)).

- [WSA-2026-0006](https://webkitgtk.org/security/WSA-2026-0006.html) (2026-09-29) lists 232 CVEs, all
  fixed in 2.54.0. 211 are in bundled third-party code (Skia, ANGLE and others), several described as
  allowing code execution through a crafted HTML page. 21 are in WebKit itself, among them
  CVE-2026-43670: "Processing maliciously crafted web content may bypass Content Security Policy"
  (AudioWorklet contexts).
- [WSA-2026-0007](https://webkitgtk.org/security/WSA-2026-0007.html) (2026-11-18) lists 26 CVEs, 24 fixed
  in 2.54.3 and 2 in 2.54.0, several described as possibly leading to arbitrary code execution.

| Distro release | WebKitGTK on 2026-12-08 | Security status | Source |
|---|---|---|---|
| Fedora 45 | 2.54.3 (stable 2026-11-26) | Tracks upstream: WSA-2026-0007 fix stable 8 days after the advisory | Bodhi API, FEDORA-2026-fd92252480 |
| Fedora 44 | 2.54.3 (stable 2026-11-28) | Same, 10 days | Bodhi API, FEDORA-2026-320d1cb321 |
| Debian 13 trixie (stable) | 2.54.3-1~deb13u1 (security) | Covered: "Applications using the webkit2gtk source package ... are covered by security support" | [Debian tracker](https://security-tracker.debian.org/tracker/source-package/webkit2gtk); [trixie release notes](https://www.debian.org/releases/trixie/release-notes/issues.en.html) |
| Debian 12 bookworm (oldstable, LTS since 2026-07-12) | 2.50.6 | **Not covered since 2026-04-28**: "Starting from version 2.52.0, WebKitGTK can no longer be backported to the oldstable distribution (bookworm) ... no longer covered by security support" | [DSA-6232-1](https://lists.debian.org/debian-security-announce/2026/msg00142.html); tracker shows bookworm "vulnerable" for every open CVE |
| Ubuntu 26.04 LTS | 2.52.6 (2.52.6-0ubuntu0.26.04.2, updates, 2026-11-17) | **Updates stopped.** Last security upload: USN-8703-1 (2026-08-31, 2.52.6, 47 CVEs), which brought the WSA-2026-0005 fixes 11 days after that advisory. The 2026-11-17 upload is not a security fix; its changelog reads only "Use the SHM transport with NVIDIA GPUs". Every CVE fixed in 2.54.0 or later is open: on 2026-12-08, WSA-2026-0006 for 70 days and WSA-2026-0007 for 20 days. Ubuntu marks them "Vulnerable, fix deferred", with this security-team note: "Since 2.54.0, webkit2gtk no longer builds on big-endian platforms due to the switch to Skia. It is no longer possible to update stable Ubuntu releases to newer versions of webkit2gtk." No 2.54.x is in any supported Ubuntu release (26.10 is also on 2.52.6); 2.54.3-1ubuntu1 exists only in the development series, 27.04, in `-proposed` (2026-11-25) | [Launchpad API](https://api.launchpad.net/devel/ubuntu/+archive/primary?ws.op=getPublishedSources&source_name=webkit2gtk&exact_match=true&order_by_date=true); [changelog of 2.52.6-0ubuntu0.24.04.2](https://launchpad.net/ubuntu/+source/webkit2gtk/2.52.6-0ubuntu0.24.04.2); [USN-8703-1](https://ubuntu.com/security/notices/USN-8703-1); [CVE-2026-43670](https://ubuntu.com/security/CVE-2026-43670) |
| Ubuntu 24.04 LTS | 2.52.6 (2.52.6-0ubuntu0.24.04.2, updates, 2026-11-17) | Same as 26.04: **updates stopped** | same |
| Ubuntu 22.04 LTS | 2.50.4 (2026-01-13) | **Abandoned for WebKitGTK**: marked "Ignored" for 2026 CVEs. Ubuntu maintainer note: "It is no longer possible to build new webkit2gtk versions on jammy and earlier" | [CVE-2026-28907](https://ubuntu.com/security/CVE-2026-28907); [Ubuntu Security FAQ](https://wiki.ubuntu.com/SecurityTeam/FAQ) |

Fedora's dates come from the Bodhi JSON API (`curl 'https://bodhi.fedoraproject.org/updates/?packages=webkitgtk&rows_per_page=12'`).
The web page itself refused automated access. Every row was re-checked on 2026-12-08 between 21:01 and
21:03 CET (Launchpad API, WebKitGTK advisories, Ubuntu CVE tracker, Debian tracker, Bodhi API) and
matched; the Ubuntu 24.04 and 26.04 rows were corrected then.

**Reading.** Fedora and Debian stable track upstream within days to weeks. Ubuntu LTS no longer does:
24.04 and 26.04 are frozen at 2.52.6 with no announced way to resume, as 22.04 was before them (22.04 is
still in standard support until April 2027 [unverified date]). Debian 12 LTS gets no WebKitGTK fixes
either. So every release that D-11's "current Ubuntu LTS" can mean today, and Debian oldstable, runs a
WebKitGTK with known, unfixed vulnerabilities, some of them code execution through crafted web content.

How much this matters: Arg's webview renders only bundled code, with no remote navigation, no frames and
no remote fetch (measured on macOS; the navigation part only since the F-13 fix, before which
`http://tauri.localhost:<port>` reached local listeners on macOS, and by the wry source on Linux). An
attacker therefore needs a way to put hostile content into Arg's own page first, for example through
vault item text from a shared vault or a compromised server (ADV-02). Rendering that text with `textContent` only, under this CSP, leaves a much smaller WebKit attack
surface than a browser has. It does not leave none: font, image and CSS parsing of bundled assets is still
WebKit code. And on the unpatched Ubuntu engine the CSP itself is weaker than measured on macOS: the open
CVE-2026-43670 is a CSP bypass. **[unverified]:** whether that bypass is reachable from Arg's page; no
exploit attempt was made here.

**Linux verdict, re-derived from these data: go only where WebKitGTK is patched**, with these conditions:
1. The self-test passes on Debian 13 and the current Fedora, under X11 and Wayland (section 10); on
   Ubuntu 24.04 and 26.04 too if you choose option (b) below.
2. The supported list is narrowed to Debian current stable and Fedora current releases. Ubuntu LTS is out
   of the list until you decide (below). Ubuntu 22.04 and Debian 12 are refused, or allowed only with a
   "webview unpatched" warning and tier C. This changes D-11 and is for you to decide (blocker list).
3. At startup Arg reads the runtime WebKitGTK version (`webkit_get_major_version` and related) and warns
   when it is below a floor kept in the signed update metadata [unverified that wry exposes it; a direct
   FFI call is possible]. With today's data that warning would fire on every Ubuntu LTS install.

**Decision needed before 2026-12-18 (Ubuntu LTS).** On that date Electron trigger 2 (section 9) fires
if Ubuntu LTS is still on Arg's supported list, unless Ubuntu has shipped a 2.54 security update by
then, which it says it cannot do. Options:

| Option | What it means | Cost |
|---|---|---|
| (a) Linux go on Fedora and Debian stable only; Ubuntu LTS refused | D-11 changes | Drops the most common desktop Linux family |
| (b) Keep Ubuntu 24.04 and 26.04 | Accept a WebKitGTK on Ubuntu LTS that is frozen at 2.52.6 with no announced fix path. Record it as a residual risk in PLAN's risk table, enforce the startup version-floor warning, and rewrite Electron trigger 2 so it is not silently tripped | Known, unfixed code-execution and CSP-bypass CVEs in the engine that renders vault data; the warning fires on every Ubuntu install |
| (c) Electron on Linux only | Arg ships Chromium updates itself on Linux | Two shells to maintain, each with its own self-test; the core is unchanged (plan section 5) |
| (d) Electron everywhere | One shell | Loses what Tauri gives on macOS and Windows, where it measured (macOS) or reasons (Windows) well |
| (e) On Ubuntu, ship only through a channel whose WebKitGTK tracks upstream, for example Flatpak on the GNOME runtime | Tauri's Flatpak page says "The Gnome 51 runtime includes all dependencies of the standard Tauri app with their correct versions". **[unverified]:** whether that runtime ships WebKitGTK security releases promptly, and whether Arg's TPM and Secret Service access work inside the Flatpak sandbox | Contradicts the plan's "native packages first" |

**Recommendation: (a) now, and a short check of (e) in M1** (the GNOME runtime's WebKitGTK update dates
for the last few advisories, and TPM and Secret Service access under Flatpak). If (e) fails that check
and Ubuntu support is a must, take (c). I do not recommend (b): with no announced fix path, the residual
risk is not a lag but a permanently unpatched engine. Whichever you choose belongs in D-11 and in PLAN's
risk table.

## 9. Conditions that would trigger the Electron fallback

Electron bundles its own Chromium and updates it with Arg's releases. That removes the distro dependency
on Linux, at the cost of a larger runtime that Arg must ship promptly (plan section 5). Switch if any of
these holds:

1. **Linux self-test fails** on any distro in the narrowed list, and it cannot be fixed in Tauri
   configuration or a small patch. For example: CSP not enforced, `on_navigation` not called, a remote origin
   reaching a command, or IPC unusable under the strict CSP.
2. **Distro patch lag exceeds a bound we set**, proposed at 30 days from a WebKitGTK advisory that
   includes remote code execution to a fix in a supported LTS. Trigger on two consecutive advisories, or
   when a supported LTS is marked "ignored" or unsupported while Arg still supports it. Status on
   2026-12-08:
   - Ubuntu 22.04 and Debian 12 meet it. That is acceptable only because condition 2 of section 8.3
     drops them.
   - Ubuntu 24.04 and 26.04: the first clause is half met. WSA-2026-0005 reached them after 11 days,
     WSA-2026-0006 has been open for 70 days, and WSA-2026-0007 passes 30 days on **2026-12-18**. The
     trigger fires then unless a 2.54.x security upload lands first. The second clause is not met by its
     wording ("Vulnerable, fix deferred" is not "ignored"), but the reason Ubuntu gives has no end date.
     Ubuntu LTS is therefore out of the narrowed list until you decide (section 8.3, options a to e). If
     you choose (b), rewrite this condition so it is not tripped silently.
3. **Tauri security response fails:** a High or Critical advisory in Tauri's IPC or ACL is not fixed
   within 30 days, or Tauri 2 loses maintenance without a migration path. Tauri 3.0.0-alpha.6 is on
   crates.io; its timeline is [unverified].
4. **Windows self-test fails** on Windows 10 or 11 with the Evergreen runtime in a way that cannot be
   fixed by configuration.
5. **A required product feature needs browser APIs** that WebKitGTK or WKWebView lack and that cannot
   move into Rust. None is known today.

The Rust core is unaffected by the switch (plan section 5). Only the UI process and the IPC layer change,
and Electron would need its own equivalent of this self-test: `contextIsolation`, `sandbox`, a preload
allow-list and the same CSP.

## 10. What remains to be run elsewhere

| Where | Command | Pass criterion |
|---|---|---|
| Debian 13 and Fedora 45 (each under X11 and under Wayland); Ubuntu 24.04 and 26.04 as well (required if you choose option (b) in 8.3, informational otherwise) | `sudo apt install libwebkit2gtk-4.1-dev build-essential pkg-config libssl-dev` (or `sudo dnf install webkit2gtk4.1-devel openssl-devel`); `cargo build -j 4`; `timeout 120 ./target/debug/arg-spike-tauri-shell --self-test; echo $?`; then `--self-test --negative-control`, and the release binary | 41/41 and exit 0; negative control exit 1 with `NEGATIVE CONTROL OK` (exit 4 means the harness missed a planted leak or something else failed). Record `pkg-config --modversion webkit2gtk-4.1`, RSS of the app and its `WebKitWebProcess`/`WebKitNetworkProcess` children, and the startup line |
| Linux CI (headless) | `xvfb-run -a timeout 120 ./target/release/arg-spike-tauri-shell --self-test` | same |
| Ubuntu 22.04, Debian 12 | same | Informational only: records the version that would be refused |
| Windows 11 and Windows 10 with TPM 2.0, Evergreen WebView2 | `cargo build -j 4`; `.\target\debug\arg-spike-tauri-shell.exe --self-test; echo $LASTEXITCODE` | 41/41 and exit 0; page origin `http://tauri.localhost (expected http://tauri.localhost)`; both navigation checks pass, the loopback one with 0 requests at the listener. The release build uses the Windows GUI subsystem; read its JSON from a redirected stdout |
| macOS 13 to 15 | same as here | 41/41 |

Not attempted here: `cargo check --target x86_64-pc-windows-msvc`. tauri-build compiles a Windows
resource file for that target, which needs `rc.exe` or `llvm-rc`, and neither exists on this Mac. A clean
compile would also prove little ("compiles" is not "works").

## 11. Dependencies

All pinned exactly in `Cargo.toml`. `Cargo.lock` pins the rest.

| Crate | Version | Why |
|---|---|---|
| `tauri` | =2.13.0 | The shell under test; latest stable on crates.io on 2026-12-08 (2.12.7 before it; 3.0.0-alpha.6 exists). It contains the fixes for both 2026 IPC advisories (F-9) |
| `tauri-build` | =2.8.0 | Build-time half of Tauri: reads `tauri.conf.json` and `capabilities/`, generates the app ACL manifest (F-1) |
| `serde` (derive) | =1.0.229 | Command argument and result types |
| `serde_json` | =1.0.157 | The self-test report is free-form JSON |
| `zeroize` (`alloc`) | =1.9.2 | Wipes the password copy Rust owns; plan section 3.7 already lists it |

Tauri features. `default-features = false`, then:

| Feature | Kept? | What it does |
|---|---|---|
| `wry` | kept | The webview runtime (WKWebView, WebView2, WebKitGTK) |
| `custom-protocol` | kept | Production mode, normally set by tauri-cli. Assets are embedded and served on the custom protocol, `csp` is used instead of `devCsp`, `devUrl` is ignored (`tauri-macros` `dev: cfg!(not(feature = "custom-protocol"))`). Without it a plain `cargo build` is a dev build |
| `dynamic-acl` | kept, for the spike only | `Manager::add_capability` for the self-test's runtime grants. Drop in the product (F-10) |
| `x11` | kept | X11 support on Linux; without it the Linux build is Wayland-only |
| `compression` | dropped | Brotli-compresses embedded assets. Smaller binary; not needed for a few KB of UI |
| `dbus` | dropped | Linux theme detection through D-Bus ("The WebView dependencies use dbus either way") |
| `common-controls-v6` | dropped | Windows Common Controls v6, "mainly for the predefined `about` menu item". Reconsider when Windows menus are built |
| `devtools` | not enabled | Must stay off in release (F-8) |
| `isolation` | not enabled | Section 6 |

No npm packages, no bundler, and tauri-cli was not installed: plain `cargo` with `tauri-build` was enough.

## 12. Plan and threat-model items this spike touches

These are for the M0 review. Nothing in PLAN.md or DECISIONS.md was changed.

1. **D-11 "current Ubuntu LTS, Fedora and Debian stable".** No current Ubuntu LTS gets WebKitGTK
   security fixes today: 22.04 was abandoned earlier, and 24.04 and 26.04 have been frozen at 2.52.6
   since 2026-08-31, with Ubuntu saying it can no longer update them. D-11 needs your decision among
   options (a) to (e) in section 8.3, before 2026-12-18; recommended: (a) now, check (e) in M1.
   THREAT_MODEL.md T-UI-05 and section 11, item 15 record the threat.
2. **T-UI-01 "no allow-list test planned".** This self-test is the basis for that test and is ready
   for CI on all three systems. It becomes that test once it runs on the release artifact users get,
   with static capability files instead of `dynamic-acl` (section 5.1). Today CI runs it on a debug
   and on a release build (since 2026-12-08), both with `dynamic-acl` and runtime grants. Section 5.1
   proposes a design for that and lists the product surface it adds (the `--self-test` flag,
   `selftest.js`, a loopback server during the run). Adopting it is your decision; T-UI-01 records
   that surface as accepted only once the design is adopted.
3. **Plan section 5 "Tauri's webview loads only local, bundled assets under a strict CSP".** Confirmed on
   macOS. The CSP must include `ipc: http://ipc.localhost` (F-11), and is only as strict as the build
   environment (F-4).
4. **Plan section 7 "Memory".** The master password typed into the webview leaves un-wiped copies in the
   webview and in Tauri's IPC layer (section 7). This is already RR-17 and T-END-03. M1 should choose among
   the options in section 7.
5. **Tauri isolation pattern.** Not mentioned in the plan; not adopted (section 6).
6. **Plan section 5, "loads only local, bundled assets", and T-UI-05, "no remote navigation".** For
   M1: the product's `on_navigation` filter compares scheme, host and port exactly, per platform, and
   refuses user names and passwords; the product self-test keeps the loopback navigation probe (F-13).
   A filter that compared scheme and host only let the main window load pages from local listeners on
   macOS (measured) and Linux (by the wry source; not run).

## 13. Sources

All accessed 2026-12-07/08 (one session spanning midnight); the ones marked (re-checked) were read again,
and the ones marked (new) for the first time, on 2026-12-08 between 21:01 and 21:03 CET.

- Tauri source, read from `~/.cargo/registry/src/index.crates.io-*/`: `tauri-2.13.0` (`src/webview/mod.rs`,
  `src/ipc/protocol.rs`, `src/ipc/authority.rs`, `src/ipc/channel.rs`, `src/manager/mod.rs`,
  `src/protocol/tauri.rs`, `src/app.rs`, `src/webview/webview_window.rs`, `scripts/*.js`, `build.rs`,
  `Cargo.toml`), `tauri-build-2.8.0` (`src/lib.rs`, `src/acl.rs`, `src/manifest.rs`), `tauri-codegen-2.8.0`
  (`src/context.rs`, `src/embedded_assets.rs`, `src/lib.rs`), `tauri-utils-2.11.0` (`src/html.rs`,
  `src/html2.rs`, `src/config.rs`),
  `tauri-runtime-wry-2.13.0/src/lib.rs`, `wry-0.58.2/src/wkwebview/class/wry_web_view_ui_delegate.rs`,
  `webkit2gtk-sys-3.1.0/Cargo.toml`.
- crates.io API, versions of tauri, tauri-build, wry, tao, zeroize, serde, serde_json: https://crates.io/api/v1/crates/tauri (and siblings)
- Tauri isolation pattern: https://v2.tauri.app/concept/inter-process-communication/isolation/
- Tauri capabilities: https://v2.tauri.app/security/capabilities/
- Tauri prerequisites: https://v2.tauri.app/start/prerequisites/
- Tauri Windows installer: https://v2.tauri.app/distribute/windows-installer/
- Tauri security advisories: https://github.com/tauri-apps/tauri/security/advisories ;
  https://github.com/tauri-apps/tauri/security/advisories/GHSA-w28w-mhc8-qvjv ;
  https://github.com/tauri-apps/tauri/security/advisories/GHSA-7gmj-67g7-phm9
- Microsoft, WebView2 distribution: https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution
- Tauri Flatpak distribution (new): https://v2.tauri.app/distribute/flatpak/
- WebKitGTK security advisories (re-checked): https://webkitgtk.org/security.html ;
  https://webkitgtk.org/security/WSA-2026-0007.html ; (new) https://webkitgtk.org/security/WSA-2026-0006.html ;
  https://webkitgtk.org/security/WSA-2026-0005.html
- Debian security tracker, webkit2gtk (re-checked): https://security-tracker.debian.org/tracker/source-package/webkit2gtk
- Debian DSA-6232-1: https://lists.debian.org/debian-security-announce/2026/msg00142.html
- Debian 13 release notes, issues: https://www.debian.org/releases/trixie/release-notes/issues.en.html
- Debian bookworm handed to LTS (2026-07-12; LTS until 2028-06-30): https://www.debian.org/News/2026/20260712.en.html
- Launchpad, Ubuntu webkit2gtk: https://launchpad.net/ubuntu/+source/webkit2gtk ; (new) publishing
  history through the API:
  https://api.launchpad.net/devel/ubuntu/+archive/primary?ws.op=getPublishedSources&source_name=webkit2gtk&exact_match=true&order_by_date=true ;
  (new) changelog of the 2026-11-17 upload: https://launchpad.net/ubuntu/+source/webkit2gtk/2.52.6-0ubuntu0.24.04.2
- Ubuntu USN-8703-1: https://ubuntu.com/security/notices/USN-8703-1
- Ubuntu CVE-2026-28907: https://ubuntu.com/security/CVE-2026-28907
- Ubuntu CVE-2026-43670 (new; status per release and the security-team note): https://ubuntu.com/security/CVE-2026-43670
- Ubuntu Security Team FAQ: https://wiki.ubuntu.com/SecurityTeam/FAQ
- Fedora Bodhi API (re-checked): https://bodhi.fedoraproject.org/updates/?packages=webkitgtk

The run logs that this file names were kept in a temporary folder and are not part of the repository.
