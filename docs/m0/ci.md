# M0: CI and supply chain

M0 deliverable "CI with dependency policy and SBOM" (plan section 10). It implements the parts of plan section 7, "Supply chain", that CI can carry in M0; section 9 lists every item of that section as done, deferred or blocked. Written 2026-12-08; revised the same day after review round 2.

**Status.** The workflow ran for the first time on 2026-12-24, after the first push to the private GitHub repository (DECISIONS M2-25, M2-31): 15 of 20 jobs passed. After the fixes, all 20 passed the same evening. Section 7.1 says what that showed, what failed and why. Since 2026-12-28 the workflow runs in the public repository (M3-69). The rest of this document was written before these runs. Everything marked "validated" below was run on the development Mac (MacBook Pro M1, macOS 26.3, Rust 1.100.0) on 2026-12-08; section 7 says which checks were re-run after the round-2 fixes.

**Result.** The policy checks pass on both workspaces (re-run 2026-12-08 at 21:27 and 21:36 CET, the second time after every round-2 change to these files). The one real finding, three RustSec advisories against `serde_json` 1.0.154 in the root workspace, is fixed: the spike manifests now pin 1.0.157 (section 8, F-1).

Terms used below:

| Term | Meaning |
|---|---|
| CI | Continuous integration: GitHub Actions runs the jobs in `.github/workflows/ci.yml` on every push to `main`, on every pull request, on demand, and once a day. |
| Hosted runner | A virtual machine GitHub provides for one job and then discards. Labels such as `ubuntu-24.04` name the image. |
| cargo-deny | A tool that checks the dependency graph against `deny.toml`: security advisories, banned crates, licenses and where crates come from. |
| RustSec | The Rust security advisory database (github.com/rustsec/advisory-db) that cargo-deny and cargo-audit read. |
| cargo-audit | RustSec's own checker. It reads a `Cargo.lock` and reports every package in it that has an advisory, for every target. |
| cargo-vet | A tool that requires every third-party crate version to be audited by someone we trust, or to be explicitly exempted. Its state is in `supply-chain/`. |
| Audit, import, exemption | An audit is a signed-off review of one crate version (or of the diff between two versions) against a criterion such as `safe-to-deploy`. An import is another organization's published list of audits that we choose to trust. An exemption is our own record that a crate is accepted without an audit, for now. |
| SBOM | Software bill of materials: a machine-readable list of every component in a build. |
| CycloneDX | The SBOM format used here (JSON, specification 1.6). |
| SHA pinning | Referring to a GitHub Action by its full 40-character commit hash instead of a tag, because a tag can be moved to other code. |
| swtpm | A software TPM 2.0 simulator (libtpms inside). It lets CI run TPM code with no TPM chip. |

## 1. What CI runs

| Job | Runner image | What it does | Fails when |
|---|---|---|---|
| (a) `lint` | `ubuntu-24.04`, `macos-15`, `windows-2025` | Root workspace: `cargo fmt --all --check`; `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`. macOS selects Xcode 26.2 and prints its Swift version; Linux installs `libtss2-dev` and prints the installed versions (`dpkg-query -W`) | Unformatted code; any clippy warning; Xcode 26.2 missing from the image |
| (b) `test` | Same three | Root workspace: `cargo test --locked --workspace --all-features`. Chip tests skip themselves because `ARG_TEST_SE` and `ARG_TEST_TPM` are unset (the step refuses to run if either is set). Same Xcode and package steps as (a). Since M3 WP11 it then does what only a machine that nobody uses can do: on all three systems a program of a second user tries to reach Arg; on Linux `scripts/ci/linux-session.sh` runs the lock tests in a login session of its own, with GNOME's window manager and an X server, and then keeps keys in GNOME's real keyring; on Windows the last step locks the screen | Any test failure; Xcode 26.2 missing |
| (c) `linux-tpm-swtpm` | `ubuntu-24.04` | Installs `libtss2-dev`, `swtpm`, `swtpm-tools`. Runs the gated test `ARG_TEST_TPM=1 cargo test -p arg-spike-linux-tpm --test tpm_probe` against a throwaway swtpm (`scripts/ci/with-swtpm.sh`). Then runs `spikes/linux-tpm/run-with-swtpm.sh`: the probe; one cross-OS message sealed to the kept `DK_enc` (`arg-linux-tpm-probe seal --to-file WORK/dk_enc.public-key.hex --out DIR`); a simulated reboot with `reload --expect same --open DIR`; a copy to a second swtpm with `reload --expect other`. Checks the three reports with `scripts/ci/check-probe-reports.py linux-swtpm` and uploads them | The gated test fails, which includes a probe that did not reach the TPM or create an SRK (`summary.tpm_reachable`, `summary.srk_created`); or any pass criterion of manual test L1 fails (docs/m0/manual-tests.md): a step ends in `error`, local unlock is not 6/6, the SRK name is not as `--expect` says (`srk_name_as_expected`), key files do not survive the restart, the reboot's cross-OS message does not open in the TPM (`xos_messages_opened_in_tpm`), a copy item is not refused by TPM2_Load (`refused_by_tpm2_load`; a `*_refusal_inconclusive` check fails too), or key files load on the second swtpm |
| (d) `windows-pcp-probe` | `windows-2025` | Builds `arg-windows-pcp-probe` (release), runs it, checks the report with `check-probe-reports.py windows`, uploads it. A "no TPM" report is the expected result and passes | Probe exit code not 0, an unfinished report, or a step with status `error`. Those mean the probe itself is broken, not that the runner lacks a TPM |
| (e) `supply-chain` | `ubuntu-24.04` | Installs cargo-deny, cargo-vet, cargo-audit, cargo-cyclonedx and actionlint from pinned release archives with SHA-256 checks (`scripts/ci/install-tools.sh`). Runs actionlint on the workflow, and shellcheck on `scripts/ci/*.sh` and on `spikes/linux-tpm/run-with-swtpm.sh` (job c runs it). Runs `scripts/ci/supply-chain.sh`: cargo deny, cargo vet and cargo audit (`--deny warnings`), both workspaces. Generates SBOMs with `scripts/ci/sbom.sh`, which fails unless each workspace package has one and every crates.io component has its SHA-256. Then checks with `git status --porcelain --untracked-files=all` that nothing above changed or added a file in either lockfile, `deny.toml` or `supply-chain/`. Uploads the SBOMs as the artifact `sbom-cyclonedx` (kept 90 days). Also runs daily at 05:17 UTC | Any of those |
| (f) `tauri-shell` | `ubuntu-24.04`, `ubuntu-26.04`, `macos-15`, `windows-2025` | Tauri spike workspace: fmt; clippy `-D warnings`; `cargo test`; a check that tauri's `devtools` feature is off (`cargo tree --target all -e features -i tauri`, written to a file, then grepped; README F-8). Then twice, for a debug and for a release build: `cargo build` (`--release` the second time, in a step that fails if `TAURI_CONFIG` is set at all; README F-4), then `scripts/ci/tauri-selftest.sh`: the in-webview self-test (must exit 0 and print `SELFTEST PASS`, 41/41 today) and the negative control (must exit 1 and print `NEGATIVE CONTROL OK`; the app's exit 4, "NEGATIVE CONTROL MISMATCH", means a planted leak was missed or another check failed), each under an outer limit of 120 s. macOS selects Xcode 26.2. Linux installs `libwebkit2gtk-4.1-dev`, prints the WebKitGTK, GTK and libsoup versions, and runs the app under `xvfb-run`. Uploads the logs (`debug/` and `release/`). Timeout 60 minutes | Any of those |
| (c2) `server-postgres` | `ubuntu-24.04` | The tests of `arg-server`, `arg-core` and `arg-host` with a throwaway cluster of the image's own PostgreSQL (`scripts/ci/with-postgres.sh`), and the lock scans | Any test failure, or a skipped test |
| `container` | `ubuntu-24.04` | Builds the server's container image, starts it with `deploy/compose.yaml`, asks it over TLS, and stops it | It does not build, answer or stop cleanly |
| `drill-windows` | `windows-2025` | The tests of `arg-core` with PostgreSQL and software keys, among them the no-plaintext drill (`docs/m1/DESIGN.md` section 8.5) | Any test failure |
| (g) `desktop` | `ubuntu-24.04`, `ubuntu-26.04`, `macos-15`, `windows-2025` | The desktop app's own workspace: the UI from its lockfile, fmt, clippy, tests, and the self-test with its negative control on a debug and a release build. On Linux the app runs under Xvfb with the small window manager openbox, because without one a window cannot be minimised | Any of those |
| (h) `fuzz` | `ubuntu-24.04` | The ten fuzz targets: 24 seconds each on a push, 8 minutes each on Mondays and by hand | A crash |
| (i) `differential` | `ubuntu-24.04` | The cryptography of `arg-crypto` against aws-lc-rs | A difference |
| (j) `clipboard` | `ubuntu-24.04`, `macos-15`, `windows-2025` | The real clipboard | Any test failure |
| (k) `extension` | `ubuntu-24.04`, `windows-2025` | The browser extension in the image's Chrome and Firefox (`scripts/ci/extension-browser.sh`), with the real helper, the app's end, a server and PostgreSQL. On Windows also the tests of `arg-host` and `arg-connect` | Any test failure |

Choices that apply to every job:

| Choice | Why |
|---|---|
| `permissions: contents: read` at the top, nothing more anywhere | No job writes to the repository, comments, or publishes. Uploading artifacts needs no token permission. |
| Actions pinned by commit SHA, with tag comments | `actions/checkout` v7.0.1 = `3d3c42e5aac5ba805825da76410c181273ba90b1`; `actions/upload-artifact` v7.0.2 = `cf430e030ddbb5b0abf93d22962f4752f3646cd9`. Both resolved on 2026-12-08 with `git ls-remote https://github.com/actions/<repo> 'refs/tags/<tag>*'`. Neither tag has a peeled `^{}` line, so both are lightweight tags and the SHA is the commit. Release notes read the same day (GitHub releases API): checkout v7.0.1 published 2026-07-20, upload-artifact v7.0.2 published 2026-10-07; both run on Node 24 (`action.yml` at those SHAs). These are the only third-party actions. |
| `persist-credentials: false` on every checkout | The job token is not left in `.git/config` for later steps to read. No step pushes. |
| `concurrency`: one group per pull request, one group per run otherwise, `cancel-in-progress: true` | Only a newer push to the same pull request cancels the older run. Runs on `main`, scheduled runs and manual runs are never cancelled or replaced: each has its own group (`run-<run id>`). With a shared group per branch, the 05:17 UTC run would cancel a push run on `main` and then skip every job but (e), leaving that commit untested, and a third quick push would replace a second one still waiting. |
| No caches | A poisoned cache would reach every later build. CI is slower instead. Revisit with a read-only cache once there is a protected default branch. |
| No marketplace actions for tools | Each one is more third-party code holding the job token. Tools come from release archives checked against hashes written in `scripts/ci/install-tools.sh`. |
| `--locked` on every cargo command | CI never changes a lockfile. A lockfile that does not match `Cargo.toml` fails the build. |
| Toolchain from `rust-toolchain.toml` | `rustup toolchain install --no-self-update` with no argument installs the active toolchain, which is the pinned 1.100.0 (rustup 1.29.3 `--help`: "or by default the active toolchain"). The images ship Rust 1.100.1 and rustup 1.29.3 (runner-images READMEs, read 2026-12-08). |
| Runner images by version, never `-latest` | A version label fixes the OS release, not the image. GitHub rebuilds the images regularly (preinstalled tools, the default Xcode; the Rust 1.100.1 on the images shows it, and the macos-15 image read in round 2 was built on 2026-11-30), and apt packages come from the Ubuntu archive at run time. So results can still change without a change here. Only Rust is pinned (`rust-toolchain.toml`) and Xcode on macOS (next row); everything else is recorded, not pinned: the Linux legs print their package versions (`dpkg-query -W`, and `pkg-config --modversion` in job f). `macos-15` is the oldest Apple-silicon image GitHub lists (macOS 14 is no longer in the runner-images README), closest to D-11's macOS 13 minimum. `windows-2025` is the newest Windows image. `ubuntu-24.04` is the release the Linux spikes were written against (tpm2-tss 4.0.1; manual test machine S1), although `ubuntu-latest` now means 26.04. `ubuntu-26.04` runs only the Tauri job, because spikes/tauri-shell/README.md section 8.3 (condition 1) requires the self-test on both current Ubuntu LTS releases. Both ship WebKitGTK 2.52.6 today; they differ in the base system (GTK, GLib, libsoup, Xvfb), and their WebKitGTK can diverge. |
| `DEVELOPER_DIR=/Applications/Xcode_26.2.app/Contents/Developer` on the macOS legs of (a), (b) and (f) | The `macos-15` image's default is Xcode 16.4 (Swift 6.1), so `xcrun swiftc` in `spikes/macos-se/build.rs` would compile the Swift shim with a compiler it has never been built with. This Mac builds it with Command Line Tools 26.2 (Swift 6.2.3); Xcode 26.2 is the matching release on the image (macos-15-arm64 README, image 20261130.0572.1, lists 26.0.1, 26.1.1, 26.2 and 26.3) [reasoned: the step prints `xcrun swiftc --version`, so the first run confirms it]. If a later image drops Xcode 26.2, the step fails with a message instead of silently changing compilers; pick the 26.x release that matches the development Mac and update all three steps. |
| Daily scheduled run of the supply-chain job only | Advisories arrive without any change in this repository. The `serde_json` advisories of 2026-12-06 are an example. |
| Weekly scheduled run of the fuzz job only | Eight minutes for each of the ten targets, 80 minutes in all. With the eight targets of before M3 WP9 it was ten minutes each. It was nightly until GitHub's price per minute was looked up (DECISIONS M2-31). |
| A run by hand can do one job | `gh workflow run ci.yml --ref BRANCH -f only=extension`, with the name of any job. Without `only` it runs all of them |
| macOS jobs in every run | GitHub's standard runners are free for a public repository, macOS included (section 1.1). In the private repository these jobs ran only on request, because a macOS minute cost ten times a Linux one (DECISIONS M2-31, M3-69). |

### 1.1 CI must cost nothing (DECISIONS M2-33, M3-69)

GitHub does not charge a public repository for its standard runners, on Linux, Windows or macOS (https://docs.github.com/en/actions/reference/runners/github-hosted-runners, read 2026-12-28). Larger runners always cost money: their labels name a size, such as `macos-15-xlarge`. No job may use one.

Until 2026-12-28 the repository was private. There each minute counted against the $12 a month that GitHub's free plan includes, and pushes were planned around that. Section 7.1 shows what the first two runs cost.

### 1.2 Linux packages

Checked on packages.ubuntu.com on 2026-12-08. A snapshot only: CI installs whatever the archive has on the day and prints it.

| Package | Ubuntu 24.04 | Ubuntu 26.04 | Used by |
|---|---|---|---|
| `libtss2-dev` | 4.0.1-7.1ubuntu5.1. Depends on every TCTI library, including `libtss2-tcti-swtpm0t64` | not checked | jobs (a), (b), (c) |
| `swtpm`, `swtpm-tools` | 0.7.3-0ubuntu5 | not used | job (c) |
| `libwebkit2gtk-4.1-dev` | 2.52.6-0ubuntu0.24.04.1 | 2.52.6-0ubuntu0.26.04.1 (re-read in the evening; the 24.04 page timed out then). The spike README, section 8.3, reads Launchpad and gives revision `.2` in `-updates` since 2026-11-17 for both releases; the upstream version, 2.52.6, is the same either way | job (f) |
| `xvfb` | preinstalled (2:21.1.12-1ubuntu1.9, runner image README) | 2:21.1.22-1ubuntu1 | job (f) |

Ubuntu confines `/usr/bin/swtpm` with AppArmor. The noble profile (`debian/usr.bin.swtpm` on git.launchpad.net, branch `ubuntu/noble`, read 2026-12-08) allows `/tmp/** rwk` and `owner @{HOME}/** rwk`, so swtpm state under `/tmp` or the runner workspace is permitted.

Tauri's prerequisites page lists more Debian packages (`libxdo-dev`, `libssl-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`; https://v2.tauri.app/start/prerequisites/, read 2026-12-08). The spike's `Cargo.lock` contains no `libxdo`, `openssl`, appindicator or `rsvg` crate, so job (f) installs only `libwebkit2gtk-4.1-dev` (which brings GTK 3 and libsoup 3). If the first run proves this wrong, add the missing package and record why.

## 2. What CI cannot cover

Hosted runners are virtual machines. GitHub documents no Secure Enclave, TPM, Touch ID or Windows Hello for them, and none is assumed. `windows-2025` runners expose no virtual TPM either (section 7.1).

Tests that never run in CI:

| Test | Gate | What it needs | Where it is run by hand |
|---|---|---|---|
| `spikes/macos-se/tests/se.rs`, all 14 tests: `t0_availability_and_suite`, `t1_rust_seals_cryptokit_se_opens`, `t2_rust_seals_se_raw_z_external_z_opens_same_plaintext`, `t2b_interop_cryptokit_software_sender`, `t3_se_signs_rust_verifies_after_low_s`, `t4_tampering_fails_on_every_path`, `t5_blob_on_disk_is_not_a_usable_private_key`, `t5b_blob_public_key_is_not_authenticated_until_use`, `t6_local_unlock_needs_password_and_se_key`, `t7_no_entitlements_or_profile_needed`, `t8_gated_key_creation_does_not_prompt`, `t9_errors_are_reported`, `t10_every_shim_call_runs_in_an_autorelease_pool`, `t11_cross_os_files_and_touchid_commands_on_keys_without_acl`. The crate's 10 unit tests (among them `local_unlock::tests::inner_layer_binds_header`, `each_inner_layer_binds_header_alone`, `tampered_header_fails_at_outer_layer`, `state::tests::files_are_user_only` and `state::tests::public_key_hex_parsing`) run in job (b) | `ARG_TEST_SE=1` (each test begins with `require_se!()`; without the variable it prints "skipped" and passes) | A Mac with a Secure Enclave | `ARG_TEST_SE=1 cargo test -p arg-spike-macos-se -- --test-threads=1` (spikes/macos-se/README.md) |
| `spikes/windows-pcp/tests/tpm_probe.rs`: `probe_runs_against_the_real_tpm` | `ARG_TEST_TPM=1` | Windows with TPM 2.0 | docs/m0/manual-tests.md, "Windows TPM probe", tests W1 to W6 on machines M1 to M7 |
| `spikes/linux-tpm/tests/tpm_probe.rs`: `probe_runs_against_a_tpm` against a **real** TPM | `ARG_TEST_TPM=1` | Linux with TPM 2.0 | docs/m0/manual-tests.md, "Linux TPM probe", tests L2 to L6 on machines H1 to H6. CI runs the same test against swtpm only (job c) |

Manual procedures CI cannot replace (all in docs/m0/manual-tests.md):

| Section | Tests | Why not in CI |
|---|---|---|
| macOS Secure Enclave | A (Touch ID-gated local-unlock key, including the external-Z open with `touchid-unlock --external-z`, `touchid-load`, and variant BIO for `.biometryCurrentSet`), B and U1 (copy the blobs to another Mac or another user), C (is the Touch ID ACL bound to the key) | Needs a Secure Enclave, a person at Touch ID, a second Mac |
| Windows TPM probe | W1 (standard user), W2 (elevated), W3 (interrupted run), W4 (key persistence and the copy test, through `reopen`), W5 (Hyper-V VM clone), W6 (device keys during a TPM lockout, lab only) on Intel PTT, AMD fTPM, discrete TPM, Pluton, Hyper-V vTPM, Windows 10 and 11 | Needs real TPMs; hosted runners have none (or an unknown virtual one); W4 and W5 need a second machine or a VM clone |
| Linux TPM probe | L2 (normal user, real TPM), L3 (user without TPM access), L4 (reboot), L5 (copy to another machine), L6 (VM clone); L1 on Fedora (S2) and on tpm2-tss 3.x (S3) | Needs real TPMs, reboots, a second machine, other distributions. L1 on Ubuntu 24.04 (S1) is what job (c) automates |
| Cross-OS seal-and-open matrix | X: a message sealed on each system opens inside the chip on each (`seal`; `open-xos`, `reopen --open`, `reload --open`) | Needs the three chips at once |
| Tauri shell | T1: the self-test on the desktops CI does not cover (Debian, Fedora, Wayland, Windows 10) | No such hosted images; Wayland needs a real session |

Other gaps, by platform:

| Gap | Reason |
|---|---|
| macOS 13 and 14, Intel and T2 Macs | No such Apple-silicon image; Intel images exist (`macos-15-intel`) but are not in the matrix |
| Windows 10, Arm64 Windows, Arm64 Linux | Not in the matrix. Arm64 images exist (`windows-11-arm`, `ubuntu-24.04-arm`) and can be added once the x64 jobs are green. The Tauri self-test on Windows 10 is manual test T1 |
| Fedora, Debian (Tauri self-test) | GitHub has no such images; a container job could add them later. Until then they are manual runs: docs/m0/manual-tests.md, test T1 (commands in spikes/tauri-shell/README.md section 10; Debian 13 and Fedora 45, each under X11 and Wayland) |
| Wayland | `xvfb-run` is X11 only. Manual: test T1 |
| The Tauri artifact users would get | Job (f) now self-tests a release build, but the spike still carries `dynamic-acl` and runtime grants, so that build is not the product binary (README section 5.1). Closing this is M1 work |
| macOS runner and the Secure Enclave spike's Swift build | `build.rs` calls `xcrun swiftc`. The `macos-15` image's default Xcode is 16.4 (Swift 6.1; image README, 20261130.0572.1) and its Command Line Tools are 16.4; it also has Xcode 26.0.1 to 26.3. Jobs (a), (b), (f) and (g) select Xcode 26.2 (section 1), which built it on 2026-12-28 |

## 3. Dependency policy

### 3.1 cargo-deny (`deny.toml`)

One file serves both workspaces. `scripts/ci/supply-chain.sh` runs it on each.

| Section | Setting | Effect |
|---|---|---|
| `[graph]` | `targets` = the seven triples Arg ships for (x86_64 and aarch64 of Windows MSVC, macOS, Linux GNU; since M3 `wasm32-unknown-unknown`, for the browser extension); `all-features = true` | Crates that only build for Android, iOS or Redox are not checked by cargo-deny (cargo-audit checks them for advisories, below). Every optional feature is checked, so turning one on later cannot bring in an unchecked crate |
| `[advisories]` | Vulnerabilities always fail (cargo-deny 0.22); `unmaintained = "all"`, `unsound = "all"`, `yanked = "deny"`, `unused-ignored-advisory = "deny"`; what `ignore` holds is in section 6 | Every advisory kind fails, for direct and transitive crates. An ignore needs a reason and an expiry date, and a stale ignore fails the run. The same ignore must be passed to the cargo audit runs in `supply-chain.sh` that it concerns (`--ignore`), or cargo audit keeps failing |
| `[licenses]` | Allow-list below; MPL-2.0 for five named crates only; `confidence-threshold = 0.93`; build dependencies checked, dev-dependencies not | A license not on the list fails |
| `[licenses.private] ignore = true` | Our own `publish = false` crates are skipped | They carry no license until D-08's license is chosen. Remove this then |
| `[bans]` | `multiple-versions = "warn"`; `wildcards = "deny"`; `openssl`, `openssl-sys`, `native-tls` denied; `[[bans.features]]` denies tauri's `devtools` feature | Duplicate versions are reported, not fatal (Tauri has several). `*` version requirements fail. A second TLS and crypto stack through OpenSSL fails (plan section 3.7: rustls with AWS-LC). A build that turns on the web inspector in release fails (spikes/tauri-shell/README.md, F-8); job (f) checks the same with `cargo tree` on each system |
| `[sources]` | `unknown-registry = "deny"`, `unknown-git = "deny"`, only crates.io allowed | A git dependency or another registry fails: neither has crates.io's lockfile checksums |

A draft listed ten ignores, RUSTSEC-2024-0411 to -0420 (gtk-rs GTK 3 bindings unmaintained, in Tauri's Linux stack). advisory-db withdrew all ten on 2026-08-14 because gtk-rs unarchived the bindings (`crates/gtk/RUSTSEC-2024-0415.md`, `withdrawn = "2026-08-14"`, advisory-db commit `c12b32d9`, read 2026-12-08). cargo-deny reports nothing for a withdrawn advisory, so none of them is in the list.

cargo-audit (`scripts/ci/supply-chain.sh audit`) reads the same RustSec database but checks every package in each `Cargo.lock`, with no target pruning, so it also covers crates that build only for other targets (in the Tauri lockfile, for example, `jni`, `jni-sys` and `ndk`). `--deny warnings` turns its unmaintained, unsound and yanked warnings into failures, as `deny.toml` does. It was not run on this Mac (it is deliberately not installed here). As a stand-in, cargo deny's advisory check was run with the `[graph] targets` line removed: `advisories ok` for both workspaces (2026-12-08), so cargo audit is expected to pass too [reasoned: the two tools may still differ in details such as the yanked check].

### 3.2 Licenses

The open-source core's license is not chosen yet (DECISIONS D-08). The allow-list contains only permissive licenses that can sit under any likely choice: MIT, Apache-2.0, MPL-2.0, GPL-3.0 or AGPL-3.0. It is also the smallest set through which every crate in the dependency graphs passes: on 2026-12-08, removing any one entry made `cargo deny check licenses` fail for at least one workspace. ISC, BSL-1.0 and CDLA-Permissive-2.0 were added on 2026-12-10 for the desktop app (WP6), the third workspace. A new license therefore always reaches a reviewer. Other licenses do occur in the graphs (`cargo deny list -l license`), but only as OR-alternatives, so those crates pass through an allowed one: 0BSD (`adler2`, "0BSD OR MIT OR Apache-2.0"), CC0-1.0 and MIT-0 (`dunce`, "CC0-1.0 OR MIT-0 OR Apache-2.0"), and Unlicense (`memchr`, `aho-corasick` and four more, "Unlicense OR MIT").

| License | Kind | Compatibility (FSF license list, https://www.gnu.org/licenses/license-list.html, read 2026-12-08) | Where it occurs |
|---|---|---|---|
| MIT | Permissive | "compatible with the GNU GPL" (Expat) | Most crates |
| Apache-2.0 | Permissive with a patent grant | "compatible with version 3 of the GNU GPL … not compatible with GPL version 2" | Most crates, usually as "MIT OR Apache-2.0" |
| Apache-2.0 WITH LLVM-exception | Apache-2.0 plus an exception that only removes conditions | Same as Apache-2.0 (the exception adds permissions) [reasoned, not looked up] | Root workspace: `target-lexicon` |
| BSD-3-Clause | Permissive | "compatible with the GNU GPL" (Modified BSD) | Root workspace (for example `subtle`) |
| Zlib | Permissive | "compatible with the GPL" | Tauri graph (`foldhash`) and alternatives elsewhere |
| Unicode-3.0 | Permissive data license | The FSF lists its predecessor (Unicode data files agreement) as "compatible with all versions of the GPL" [unverified for version 3 itself] | ICU crates in the Tauri graph; `unicode-ident` |
| ISC | Permissive | "compatible with the GNU GPL" [quoted from memory, not re-read on 2026-12-10] | Desktop app (WP6): `rustls-webpki`, `untrusted`, `aws-lc-rs`, `aws-lc-sys` (rustls, for the breach check's TLS) |
| BSL-1.0 | Permissive | Boost Software License: "compatible with the GNU GPL" [quoted from memory, not re-read on 2026-12-10] | `clipboard-win`, `error-code` (through `arboard`, the Windows clipboard in `arg-platform`) |
| CDLA-Permissive-2.0 | Permissive data license (attribution only, no copyleft) | Not on the FSF list [unverified]; it covers data (Mozilla's root-certificate list), not code | Desktop app: `webpki-roots` |
| **MPL-2.0** | **Weak copyleft (per file)** | "Section 3.3 provides indirect compatibility" with GPL 2.0+, LGPL 2.1+, AGPL 3+ | **Allowed only for** `cssparser`, `cssparser-macros`, `selectors`, `dtoa-short` (through `dom_query`, used by `tauri-utils` and `wry`) and `option-ext` (through `dirs`, used by `tauri` and `wry`). `cargo tree -e normal` shows them in the runtime graph, not only at build time, so they ship in the Tauri binary |
| NCSA | Permissive (BSD-style, attribution only) | University of Illinois/NCSA license: "compatible with the GNU GPL" [quoted from memory, not re-read on 2026-12-10] | **Allowed only for** `libfuzzer-sys` (LLVM's libFuzzer sources), in the fuzz workspace (`fuzz/`, M1 WP7). Never shipped. A per-crate exception rather than a global allow, so a shipping crate under NCSA still reaches a reviewer |

Copyleft flags:
- **MPL-2.0 is copyleft at file level.** Changes to those crates' files must be published under MPL-2.0. Using them unmodified only requires telling users where their source is. All five are Tauri dependencies, not core crates.
- **GPL, LGPL and AGPL are not allowed anywhere.** Each would constrain the core's license choice or the closed server (D-08). Crates offering them as one alternative pass through a permissive one; for example `r-efi` is "MIT OR Apache-2.0 OR LGPL-2.1-or-later".
- **Caveat:** if the core were licensed GPL-2.0-only, Apache-2.0 would be incompatible (FSF, above) and this list would need redoing. GPL-2.0-or-later, GPL-3.0, AGPL-3.0, MPL-2.0, MIT and Apache-2.0 work with it as it is.
- Not checked: the licenses of non-Rust code linked at build time, such as WebKitGTK and GTK (LGPL) through the Linux system libraries, and tpm2-tss (BSD-2-Clause [unverified]). cargo-deny sees only crates. The release SBOM (M5) must cover these.

### 3.3 cargo-vet (`supply-chain/`)

| Store | Workspace | Third-party crates | Fully audited by imports | Exempted |
|---|---|---|---|---|
| `supply-chain/` | Root | 112 | 12, plus 1 partially audited (`serde_json` 1.0.157, below) | **99** |
| `supply-chain/tauri-shell/` | Tauri spike | 409 | 73 | **336** |

Counts from `cargo vet check --locked` on 2026-12-08, after `cargo vet init`, ten imports and `cargo vet prune`; root re-run at 21:27 CET after the F-1 bump ("Vetting Succeeded (12 fully audited, 1 partially audited, 99 exempted)"). `serde_json` 1.0.157 counts as partially audited: our exemption is for 1.0.149, and Mozilla's imported delta audits 1.0.149→1.0.150 and 1.0.150→1.0.157 cover the rest (`imports.lock`). Criteria: cargo-vet's defaults, `safe-to-deploy` for crates that ship and `safe-to-run` for dev-only crates. Our own `audits.toml` files are empty: no crate has been audited by us yet.

Imports: all nine entries of cargo-vet's registry (https://raw.githubusercontent.com/mozilla/cargo-vet/main/registry.toml at commit `a9bde859`, read 2026-12-08), plus the Zcash Foundation's set, which the registry does not list (the registry's `zcash` entry is zcash/rust-ecosystem).

| Import | URL | Audits used, root / Tauri |
|---|---|---|
| mozilla | https://raw.githubusercontent.com/mozilla/supply-chain/main/audits.toml | 15 / 94 + 4 wildcard |
| google | https://raw.githubusercontent.com/google/supply-chain/main/audits.toml | 8 / 26 |
| bytecode-alliance | https://raw.githubusercontent.com/bytecodealliance/wasmtime/main/supply-chain/audits.toml | 4 / 43 + 3 wildcard |
| isrg | https://raw.githubusercontent.com/divviup/libprio-rs/main/supply-chain/audits.toml | 21 / 8 |
| zcash | https://raw.githubusercontent.com/zcash/rust-ecosystem/main/supply-chain/audits.toml | 1 / 9 |
| zcash-foundation | https://raw.githubusercontent.com/ZcashFoundation/zebra/main/supply-chain/audits.toml | 0 / 1 |
| embark-studios | https://raw.githubusercontent.com/EmbarkStudios/rust-ecosystem/main/audits.toml | 0 / 9 |
| fermyon | https://raw.githubusercontent.com/fermyon/spin/main/supply-chain/audits.toml | 0 / 0 |
| actix | https://raw.githubusercontent.com/actix/supply-chain/main/audits.toml | 0 / 0 |
| ariel-os | https://raw.githubusercontent.com/ariel-os/ariel-os/main/supply-chain/audits.toml | 0 / 0 |

Every import is a trust decision: an audit by any of these organizations counts as ours. Fermyon, actix and ariel-os contribute nothing today and can be dropped to shrink the set of trusted auditors. That is for the M1 review to decide. `imports.lock` pins the audits as fetched, and CI uses `--locked`, so a change upstream reaches us only when someone runs `cargo vet` without `--locked` and the change is reviewed.

The 12 root crates fully audited: `chacha20` 0.10.2, `cpufeatures` 0.3.1, `fiat-crypto` 0.3.0, `num-derive` 0.4.2, `num-traits` 0.2.19, `pkg-config` 0.3.34, `quote` 1.0.47, `rand_core` 0.10.1, `rayon-core` 1.13.0, `subtle` 2.6.1, `windows-link` 0.2.1, `zeroize` 1.9.1. The other 99, including the crates that ARG-S1 rests on (`hpke`, `p256`, `ecdsa`, `chacha20poly1305`, `argon2`, `hkdf`, `sha2`), are exempted, not audited. Reducing the root exemptions is M1 work. The cryptographic crates come first, because plan section 3.7 says "M0 includes confirming the audited versions and pinning them".

cargo-vet gotchas found here:
- Global options go **after** the subcommand: `cargo vet check --manifest-path … --store-path …`. Placed before `init` or `import`, cargo-vet 0.10.4 printed its usage and did nothing.
- `cargo vet init --store-path DIR` refuses an existing directory, even an empty one ("already initialized").
- `cargo vet --store-path DIR --locked` (no subcommand, so `check`) pointed at an empty directory wrote an empty `config.toml` there, then failed with "created with an incompatible version of cargo-vet (0.4)".

### 3.4 SBOM

`scripts/ci/sbom.sh OUT_DIR` writes one CycloneDX 1.6 JSON file per workspace package: `OUT_DIR/root/` (4 files) and `OUT_DIR/tauri-shell/` (2 files). Scope: every target (`--target all`), every feature, build dependencies included, dev-dependencies excluded. That is a superset of any single binary; per-artifact SBOMs are a release task (plan section 7, M5). Every crates.io component carries the SHA-256 from `Cargo.lock`. The script enforces both properties: it fails if a workspace yields more or fewer files than it has packages (`cargo metadata --no-deps`, `workspace_members`), and if any crates.io component (a `pkg:cargo/` purl without qualifiers) has no hash.

cargo-cyclonedx 0.5.10 always writes next to each package's `Cargo.toml` and refuses a path in `--override-filename` ("Illegal characters in custom prefix string: /"). The script therefore runs it on a temporary copy of the sources and leaves the working tree untouched. It refuses to finish if the copy's `Cargo.lock` changed, and it replaces the copy's absolute path in `bom-ref` values with `/arg`. With `SOURCE_DATE_EPOCH` set (CI uses the commit time), output is byte-identical between runs. The SBOMs were not validated against the CycloneDX JSON schema.

## 4. How to add or update a dependency

1. Ask whether it is needed. Plan section 7: "few dependencies by policy". Prefer a crate already in the graph.
2. Add it to the crate's `Cargo.toml` pinned exactly (`version = "=x.y.z"`), with `default-features = false` and only the features you need. Write one line in the crate's README, "Dependencies", saying why.
3. Build once so `Cargo.lock` updates. Review the lockfile diff: every new crate in it is a new dependency too.
4. Run `scripts/ci/supply-chain.sh deny` (and `audit` where cargo-audit is installed; CI always runs it). Then:
   - advisory: pick a version without it. An `ignore` entry needs a reason, an expiry date and a reviewer, is listed in section 6, and must also be added to the cargo audit commands in `supply-chain.sh` that it concerns, as `--ignore`;
   - unknown license: if it is permissive and fits section 3.2, add it to `allow` with a line in section 3.2; if it is copyleft, add a per-crate `exceptions` entry only after review, never a global allow;
   - source: only crates.io. Git dependencies are refused;
   - duplicate: a warning; avoid it where you can.
5. Run `scripts/ci/supply-chain.sh vet`. A new or changed crate fails until it is covered. In order of preference:
   1. an imported audit already covers it (run `cargo vet suggest` to see);
   2. audit it yourself: `cargo vet inspect CRATE VERSION`, or for an update `cargo vet diff CRATE OLD NEW`, then `cargo vet certify CRATE VERSION` (or `OLD NEW`), which records the audit under your name in `audits.toml`;
   3. as a last resort, exempt it with `cargo vet add-exemption CRATE VERSION`, or run `cargo vet regenerate exemptions` and review the diff. Say why in the pull request.

   For the Tauri spike put `--manifest-path spikes/tauri-shell/Cargo.toml --store-path supply-chain/tauri-shell` after the subcommand.
6. Optionally run `scripts/ci/sbom.sh /tmp/sbom` and look at the new components.
7. Changes to `deny.toml`, `supply-chain/` or a lockfile need review by a second person (plan section 7, "two-person review"). Nothing enforces this yet: `.github/CODEOWNERS` lists those paths with every rule commented out, because the repository does not exist (E-05) and the owners must be real GitHub accounts that only you can name. Section 9 lists the settings that make it binding.

Worked example, the `serde_json` update (F-1), rehearsed on a scratch copy of the root workspace on 2026-12-08 and later applied to the real workspace by the spike owners (section 8, F-1):
- Bumping `=1.0.154` to `=1.0.157` in the three manifests changes two lines of `Cargo.lock`, the version and the checksum (`debc07d7…`); cargo deny then passes for both workspaces.
- `cargo vet` then fails with `serde_json:1.0.157 missing ["safe-to-deploy"]`.
- `cargo vet regenerate exemptions` moves the exemption to 1.0.149 and then passes ("12 fully audited, 1 partially audited, 99 exempted").
- `cargo vet explain-audit serde_json 1.0.157` shows the chain: our exemption for 1.0.149, then Mozilla's delta audits 1.0.149→1.0.150 (Ben Dean-Kawamura) and 1.0.150→1.0.157 (Jan-Erik Rediger), which `cargo vet regenerate exemptions` added to `supply-chain/imports.lock`.
- On the real workspace (2026-12-08): `serde_json` is `=1.0.157` in `spikes/hpke-core` (now a normal dependency, for its `xos` module), `spikes/windows-pcp` and `spikes/linux-tpm`; `cargo vet check --locked --store-path supply-chain` reports "Vetting Succeeded (12 fully audited, 1 partially audited, 99 exempted)", and `scripts/ci/supply-chain.sh` exits 0 for both workspaces. These `supply-chain/` and `Cargo.lock` changes still need the second-person review of item 7.

## 5. Tool pins

`scripts/ci/install-tools.sh` installs these for Linux x86_64 (CI) and macOS arm64 (this Mac). Each hash equals both the checksum file in the same release and the `digest` field of the GitHub releases API (read 2026-12-08). Exception: cargo-audit's release publishes no checksum file, so its hashes rest on the API `digest` alone; both were checked against `shasum -a 256` of the archives downloaded on 2026-12-08 (equal). Those archives were listed (`tar -tzvf`), not extracted, and the binary was not run.

| Tool | Version | Linux x86_64 archive SHA-256 | macOS arm64 archive SHA-256 |
|---|---|---|---|
| cargo-deny | 0.22.3 (2026-12-03) | `f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c` (musl) | `be9bf38764d7b87998a27cd1897e507161bd6ac18fca12609cb292b6853ba4c9` |
| cargo-vet | 0.10.4 (2026-11-18) | `e367f8ac156208711511274abab0c309e19ed0f11ef2bbe8a7b0294f824cb032` | `6d48b1201757543faeeff70936fbae4b2e5b9287084e7f5b152252c202a73210` |
| cargo-cyclonedx | 0.5.10 (2026-11-10) | `2e4ef64a53c0a38d4b7d805c593b5f47ecd29821e98d81e484d03abaa0edb95f` | `4c39e13494d51c9d7f63e2923e7afdb5648a7a806a9ed7684dbe3786d2e2d1da` |
| actionlint | 1.7.12 (2026-03-30) | `8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8` | `aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f` |
| cargo-audit | 0.23.0 (2026-11-10, the newest cargo-audit release on 2026-12-08) | `4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811` (musl) | `84101204e5b8013c9a8d7251766aebdef3e7fa1a3ef040cde44d65b48b8c4056` |

cargo-deny, cargo-vet and cargo-cyclonedx are installed in `~/.cargo/bin` on this Mac. Their binaries are byte-identical to the ones extracted from the verified archives (`shasum -a 256`, 2026-12-08). cargo-audit and actionlint are not installed here.

To bump a tool: download the new archive and its published checksum file (cargo-audit has none: say so), compare both with the API's `digest`, and update the URL, hash and inner path in `install-tools.sh`, and this table. To bump an action: run `git ls-remote https://github.com/actions/<repo> 'refs/tags/<tag>*'`, take the `^{}` SHA if the tag is annotated, read the release notes and `action.yml` at that SHA, and replace the SHA and comment everywhere in `ci.yml`.

`scripts/ci/actionlint.yaml` declares `ubuntu-26.04`, because actionlint 1.7.12 predates that runner label. The label itself is in the runner-images README.

## 6. Known exceptions

| Item | Where | Status |
|---|---|---|
| Advisory ignores | `deny.toml` `[advisories] ignore`, and `--ignore` on the cargo audit commands in `scripts/ci/supply-chain.sh` | One: RUSTSEC-2026-0752 (`zbus`) in the root, desktop and fuzz workspaces, until 2027-01-22 (DECISIONS M3-87). The lists must stay equal; cargo audit knows no end date. RUSTSEC-2026-0543 is ignored for cargo audit alone, see the script |
| MPL-2.0 for five crates | `deny.toml` `[licenses] exceptions` | Tauri spike only; see section 3.2 |
| NCSA for `libfuzzer-sys` | `deny.toml` `[licenses] exceptions` | Fuzz workspace only (M1 WP7); see section 3.2 |
| Duplicate versions (warnings) | cargo deny `bans` | Root: `syn` 2.0.119 and 3.0.10. Tauri (shipping targets): `base64`, `getrandom`, `miniz_oxide`, `syn`, `system-deps`, `windows-link`, `windows-sys` |
| cargo-vet exemptions | `supply-chain/config.toml`, `supply-chain/tauri-shell/config.toml` | 99 and 336, generated by `cargo vet init` (the root's `serde_json` entry moved to 1.0.149 by `cargo vet regenerate exemptions`, F-1); not reviewed one by one |
| `ubuntu-26.04` declared to actionlint | `scripts/ci/actionlint.yaml` | Remove when actionlint knows the label |
| Root run silences `license-exception-not-encountered` | `scripts/ci/supply-chain.sh` | The MPL exceptions exist for the Tauri graph only |
| Xcode chosen by path | `DEVELOPER_DIR` steps in jobs (a), (b), (f) of `ci.yml` | `/Applications/Xcode_26.2.app`; update when the development Mac's Swift moves or the image drops that Xcode |
| CODEOWNERS not in force | `.github/CODEOWNERS` | Every rule commented out until the repository exists and you name two owners (section 9) |
| What CI uploads is public | Every job with an upload | Reports, logs and SBOMs hold nothing secret. A crash that the fuzz job finds is public at once: acceptable while nobody uses Arg, to be changed before the beta (DECISIONS M3-69) |

One file serving two workspaces has a consequence: an advisory ignore needed by only one of them fails the other run as "advisory was not encountered" (`unused-ignored-advisory = "deny"`). If that happens, add `-A advisory-not-detected` to the other run in `supply-chain.sh`, as the Tauri spike and the differential tests have it since 2027-01-01. Do not relax the setting for both.

## 7. Validated on this Mac (2026-12-08)

Two sessions on the same day. Rows without a label are from the first session, before review round 2; the spike sources changed after it (the round-2 spike fixes), so the rows for jobs (a), (b) and (f) describe the code as it was then, and the spike READMEs record their own re-runs. Rows labelled **round 2** were run in the evening, after those fixes, on the files as they are now.

| Check | Command | Result |
|---|---|---|
| Tool archives | `shasum -a 256` of each archive against its `.sha256`/`sha256.sum`/`checksums.txt` and the API `digest` | All 8 match |
| Installer | `scripts/ci/install-tools.sh --archives <downloads> --bin-dir <scratch>` | Installs the four tools; output binaries identical to `~/.cargo/bin`. One byte appended to an archive: "SHA-256 mismatch …", exit 1, nothing installed. Unknown tool: exit 2. The download path (`curl`) was not exercised here |
| cargo deny, Tauri | `cargo deny --locked --manifest-path spikes/tauri-shell/Cargo.toml --workspace --config deny.toml check -s` | `advisories ok`, `bans ok` (7 duplicate warnings), `licenses ok`, `sources ok`; exit 0 |
| cargo deny, root | `cargo deny --locked --workspace --config deny.toml check -s -A license-exception-not-encountered` | **`advisories FAILED: 3 errors`**: RUSTSEC-2026-0649, -0650, -0659 on `serde_json` 1.0.154. `bans ok` (1 warning), `licenses ok`, `sources ok` (finding F-1) |
| cargo deny, root, after the F-1 bump (scratch copy) | Same, on a copy with `serde_json` `=1.0.157` | All four `ok` |
| cargo vet | `scripts/ci/supply-chain.sh vet` | Root: "Vetting Succeeded (12 fully audited, 100 exempted)". Tauri: "Vetting Succeeded (73 fully audited, 336 exempted)" |
| No side effects | SHA-256 of every `supply-chain/` file and `cmp` of both lockfiles before and after `supply-chain.sh` | Unchanged |
| SBOM | `SOURCE_DATE_EPOCH=1765152000 scripts/ci/sbom.sh <dir>`, twice, with different `TMPDIR` | 6 files (hpke-core 59 components, linux-tpm 102, macos-se 71, windows-pcp 79, the Tauri spike 409). Every crates.io component has a SHA-256. `diff -r`: identical. No local path in the output. No file left in the working tree |
| Workflow | `actionlint -config-file scripts/ci/actionlint.yaml .github/workflows/ci.yml` (1.7.12, from the verified archive) | No findings. Without the config: one, the `ubuntu-26.04` label. shellcheck is not installed on this Mac, so actionlint's shellcheck pass and the `shellcheck` step ran only in CI's design, not here. PyYAML is not installed; actionlint parsed the YAML |
| Script syntax | `bash -n` on every `scripts/ci/*.sh` (bash 3.2.57); `python3 -m py_compile` on the checker | OK |
| Report checker | `check-probe-reports.py` on hand-made reports: a passing L1 set, a failing set (an `error` step, local unlock 5/6, a copy check `false`, missing checks), a missing directory, a Windows "no TPM" report, a partial Windows report, exit code 1 | Exit 0, 1, 1, 0, 1, 1 as intended. Re-run on 2026-12-08 after the checker gained `srk_name_as_expected`, `xos_messages_opened_in_tpm`, the per-item `outcome` and the `*_refusal_inconclusive` rule: a passing set and a failing set (reboot without `xos_messages_opened_in_tpm`; copy with `local_unlock_record_refusal_inconclusive` false and outcome `inconclusive`) gave exit 0 and 1. **Never run on a real probe report** |
| Job (a) on macOS | `cargo fmt --all --check`; `cargo clippy -j 4 --locked --workspace --all-targets --all-features -- -D warnings` | Exit 0; exit 0 |
| Job (a), type-level for Windows and Linux | The same clippy with `--target x86_64-pc-windows-msvc`, and with `--target x86_64-unknown-linux-gnu` using `spikes/linux-tpm/ci-stub-pkgconfig` | Exit 0 both. This is not a Windows or Linux run |
| Job (b) on macOS | `cargo test -j 4 --locked --workspace --all-features` | Exit 0. 109 tests passed: hpke-core 42, linux-tpm 23, macos-se 18 (12 of them the skipped Secure Enclave tests), windows-pcp 26. First session: the spikes have since grown (their READMEs give hpke-core 52, linux-tpm 29 unit tests, macos-se 14 Secure Enclave and 10 unit tests, windows-pcp 35 unit tests, each probe also with its gated test); not re-run here |
| Job (f) on macOS | On a copy of `spikes/tauri-shell` (no `target/`): fmt; clippy `-D warnings` (2 min 14 s); `cargo build -p arg-spike-tauri-shell` (1 min 22 s); `cargo test`; `scripts/ci/tauri-selftest.sh` | All exit 0. Tests: 10 passed. Self-test "SELFTEST PASS: 38/38 checks passed", exit 0; negative control "SELFTEST FAIL: 35/38", exit 1 |
| Jobs (c) and (d) | — | **Not run**: they need Linux with swtpm and Windows |
| **Round 2.** cargo deny and cargo vet, both workspaces (21:27 CET; again at 21:36, same results) | `scripts/ci/supply-chain.sh deny vet`, with the `devtools` ban now in `deny.toml` | Exit 0. Root (advisory-db `35cac1c`): `advisories ok`, `bans ok` (1 warning, duplicate `syn`), `licenses ok` (118 notes), `sources ok`. Tauri: all four `ok` (7 duplicate warnings). cargo vet: root "Vetting Succeeded (12 fully audited, 1 partially audited, 99 exempted)", Tauri "Vetting Succeeded (73 fully audited, 336 exempted)". SHA-256 of every `supply-chain/` file, both lockfiles and `deny.toml`, before and after: unchanged |
| **Round 2.** cargo audit | — | **Not run**: cargo-audit is deliberately not installed on this Mac. Stand-in: `cargo deny … check advisories` with a copy of `deny.toml` whose `[graph] targets` line was removed (so no target pruning), both workspaces: `advisories ok`, exit 0 |
| **Round 2.** cargo-audit archives | GitHub releases API for `cargo-audit/v0.23.0`; download of the Linux musl and macOS arm64 archives; `shasum -a 256`; `tar -tzvf` | Both hashes equal the API `digest`; the release has no checksum asset; inner path `cargo-audit-<triple>-v0.23.0/cargo-audit`. Nothing extracted or run |
| **Round 2.** Installer, cargo-audit | `install-tools.sh --archives <dir> --bin-dir <scratch> cargo-audit` on the macOS archive with one byte appended; then an unknown tool name | "SHA-256 mismatch … expected 84101204…4056", exit 1, nothing installed; unknown tool: exit 2. The success path for cargo-audit was not exercised here (it would install it) |
| **Round 2.** `devtools` ban and check | cargo deny `check bans` with the `[[bans.features]]` entry; `cargo tree --locked --offline --workspace --target all -e features -i tauri` on a scratch copy of `spikes/tauri-shell`, before and after adding `"devtools"` to tauri's features | cargo deny: `bans ok` for both workspaces; on the copy with `devtools`: `error[feature-banned]: feature 'devtools' for crate 'tauri = 2.13.0' is explicitly denied`. cargo tree: no `devtools` line on the real manifests; `tauri feature "devtools"` found on the copy, so job (f)'s grep fails it |
| **Round 2.** License allow-list is minimal | For each of the six allowed licenses, `cargo deny check licenses` on both workspaces with that one entry removed | Every removal fails at least one workspace (BSD-3-Clause only the root, Zlib only the Tauri spike, the other four both) |
| **Round 2.** SBOM | `SOURCE_DATE_EPOCH=1765152000 scripts/ci/sbom.sh <dir>`, three times (the last at 21:36), with different `TMPDIR`; then the script's Python check on a copy with the hashes of one crates.io component removed | "root: 4 SBOM files, one per workspace package". hpke-core 67 components, linux-tpm 102, macos-se 79, windows-pcp 79, the Tauri spike 409; "every crates.io component has a SHA-256". `diff -r`: identical. No local path. Doctored copy: exit 1, "crates.io components without a SHA-256: aead" |
| **Round 2.** `tauri-selftest.sh`, logic | Fake binaries in a scratch directory: correct verdicts; the right exit codes without verdict lines (as when `xvfb-run` fails with exit 1); a hang with `--limit 3`; a missing binary; `--limit 2x` | Exit 0; exit 1 (both "no line matches"); exit 1 with "stopped by the outer limit of 3 s" after exit 142 from the perl alarm; exit 1 with the per-package build hint; exit 2 |
| **Round 2.** `tauri-selftest.sh`, real app | `--bin-dir` pointing at the debug `arg-spike-tauri-shell` built at 21:12 by the Tauri spike's fix | Self-test "SELFTEST PASS: 40/40 checks passed", exit 0; negative control "SELFTEST FAIL: 35/40" and "NEGATIVE CONTROL OK: exactly the 5 checks the planted leaks break failed", exit 1; 9.1 s in all. The release build was not run here |
| **Round 2.** Workflow | `ruby -ryaml` (Ruby 2.6.10) loading `ci.yml` and printing the concurrency block and every job's steps | Parses; six jobs, step lists as intended, no job-level `concurrency`. actionlint and shellcheck are not installed on this Mac, so neither ran on the changed workflow or scripts; job (e) runs both |
| **Round 2.** Script syntax | `bash -n` on every `scripts/ci/*.sh` (bash 3.2.57); `python3 -I -m py_compile` on the unchanged checker; `tomllib` load of `deny.toml` | OK |

### 7.1 First runs on GitHub (2026-12-24)

Both runs were without the macOS jobs. The cost is worked out from GitHub's prices for private repositories (a Linux minute $0.006, a Windows one $0.010, read 2026-12-24), with each job rounded up to a full minute.

| Run | Commit | Passed | Time | Runner minutes | Cost |
|---|---|---|---|---|---|
| 51645167387 | `fbef345` | 15 of 20 jobs | 20 min | 131 Linux, 63 Windows | $1.42 |
| 51650492103, with the fixes below | `a5661c2` | **All 20 jobs** | 31 min | 136 Linux, 98 Windows | $1.80 |

Shown for the first time, by the first run unless a row says otherwise:

| What | Where | Result |
|---|---|---|
| Recovery, enrollment and removal with the device keys in a TPM | Linux, swtpm | 12 tests passed. A removed device had wiped itself 210 ms after the removal began |
| The Linux TPM probe (manual test L1, automated) | Linux, swtpm | Passed. The TPM's shared secret opens the HPKE message, 16 of 16 signatures verify, local unlock passes 6 of 6 checks, the keys work after a restart, and a second TPM refuses both device keys and the local-unlock record |
| `arg-core` and `arg-server` against PostgreSQL, with the no-plaintext drill and the lock scan | Linux | 94 tests passed |
| `arg-core` against PostgreSQL, software keys: the no-plaintext drill, the hostile server, recovery, enrollment, removal, offline unlock | Windows | 54 tests passed, 1 failed (below); in the second run all 55 passed |
| The in-window self-test and its negative control, debug and release builds | Ubuntu 24.04 and 26.04: WebKitGTK 2.52.6, X11 through Xvfb | Spike 41 of 41, desktop app 59 of 59. Each negative control failed exactly its 5 planted checks |
| The same self-test, second run | Windows Server 2025, WebView2 158 | Spike 41 of 41, desktop app 59 of 59, negative controls as above |
| The workspace's tests, second run, including keys protected with DPAPI | Windows | 299 passed. The TPM tests skip themselves: the runner has no TPM |
| The real clipboard | Linux (X11) and Windows | Passed |
| The server's container: builds, starts, answers over TLS, stops cleanly | Linux | Passed |
| Eight fuzz targets for 30 seconds each; the differential tests | Linux | No crash; 3 of 3 passed |
| The Windows TPM probe | Windows | Ran to the end and reported no TPM, as expected |

What failed in the first run. One cause is in the workflow file, two are in tests, and one is a file that the apps lacked and need to build on Windows:

| Job | Cause | Fix |
|---|---|---|
| supply chain | actionlint also passes the workflow's own commands to shellcheck, which had four findings. On the Mac, actionlint had run without shellcheck. The job stopped there, so cargo deny, vet, audit and the SBOMs did not run | The commands are corrected, and actionlint now runs on the Mac with shellcheck too |
| tests (windows-2025) | `arg-memscan`'s own test ran on Windows, where the memory scan does not exist. The tests after it did not run | The test is built for Linux and macOS only |
| No-plaintext drill on Windows | One test deleted a copied profile while a client still had its database open, and Windows does not allow that. The product closes the database before it wipes a device, and the wipe tests passed | The test closes that client first |
| Tauri spike (windows-2025), desktop app (windows-2025) | Tauri needs an `.ico` file to build for Windows, and there was only the `.png` | `icon.ico` added, with the same placeholder picture |

The tests now run with `--no-fail-fast`, so one run shows every failing test. The fixes passed on the Mac: the changed tests, both self-tests, and lint for the three systems. The desktop app and the spike were linted for Windows there for the first time, with stand-ins for the C and resource compilers. The second run then passed.

Still never run in CI then: the macOS jobs, and anything that needs a real security chip.

### 7.2 First run in the public repository (2026-12-28)

Run 52358964463, commit `df6ae2e`, with the macOS jobs for the first time: 25 jobs, of which 23 passed. It cost nothing.

- **The macOS jobs passed,** all five of them, with Xcode 26.2 selected as planned: lint in 2.9 minutes, tests in 4.7, the clipboard in 1.3, the Tauri spike in 6.8 and the desktop app in 10.6.
- **The desktop app failed on both Ubuntu releases,** in one check of its self-test: closing the window must minimise it on Linux (M3 WP10). Xvfb alone has no window manager, and without one nothing can be minimised. The job now starts openbox beside the app.

### 7.3 The extension on Windows and Linux (M3 WP11, 2026-12-28 to 2027-01-01)

Single jobs, started by hand on the branch `m3`. The first round, commit `5f35afa`:

| Job | Run | Result |
|---|---|---|
| lint | 52398453818 | Passed on all three systems |
| supply chain | 52398458274 | Passed |
| desktop app | 52398444874 | Passed on all four images, with 74 of 74 checks in the self-test, so the window manager is what was missing in section 7.2 |
| tests | 52398440503 | Passed on macOS and Windows; failed on Ubuntu |
| extension | 52398449588 | Failed on Ubuntu and Windows |

What failed, and why. Two of the four causes were faults of Arg:

| Where | Cause | Fix |
|---|---|---|
| extension on Windows | **A fault of Arg.** A connection too many must be told "busy". Arg wrote that and closed at once, and Windows then takes back what the other end has not read yet | Arg waits up to one second for the other end to close (08 section 3.2, item 3). A new test shows it on every system |
| extension on Ubuntu, Firefox | **A fault of Arg.** Firefox uses Ctrl+Shift+X itself, so Arg's shortcut did nothing. Two tests also pressed Ctrl+Shift+Y, which opens Firefox's downloads there, in front of everything that came after | Other shortcuts in Firefox (DECISIONS M3-76), and the tests press the ones that the build has. They now put the cursor in a field first, as you would, which shows the fault on a Mac too |
| extension on Ubuntu, Chrome | GitHub's image lets everybody write to `/opt`, where Chrome is. Arg rightly does not take such a program for the real Chrome | The job takes that right away before the tests |
| tests on Ubuntu | `linux-session.sh` hands a bash function to a script that `xvfb-run` starts. `xvfb-run` is written for another shell, which drops the function, so the X11 part did not start | The script gets the function's text |

The second round, commit `6a6d139`, on 2026-12-28:

| Job | Run | Result |
|---|---|---|
| lint | 52401805896 | Passed on all three systems |
| tests | 52401797066 | Passed on macOS and Ubuntu, the X11 part included; one test failed on Windows |
| extension | 52401801141 | Firefox passed on both systems. In Chrome three tests failed on Windows and four on Ubuntu |

All three causes were in the tests:

| Where | Cause | Fix |
|---|---|---|
| extension in Chrome, both systems | Chrome looks for shortcuts only if a key that a test sends has the system's own number, and the tests gave one only on a Mac | They always give one |
| extension in Chrome, Ubuntu | A test left Chrome's question about access open, because nothing can press its buttons. On Linux Chrome then opened no popup | The tests play the question, and check what Arg asks for. In Firefox they still press the real one |
| tests on Windows | The new test of the last words expected that writing to a closed connection fails at once. Windows takes one more write | That check is gone. The test still shows that the last words arrive, and that Arg does not wait longer than it should |

The third round, commit `0796e0f`, on 2026-12-31:

| Job | Run | Result |
|---|---|---|
| tests | 52991318345 | Passed on all three systems. The program of a second user is turned away on each of them, Ubuntu's login service, GNOME and X11 answer as Arg expects, and Windows says that its screen locks |
| extension | 52991314379 | Passed: 37 of 37 in Chrome 158 and Firefox 161 on Ubuntu, and in Chrome 159 and Firefox 162 on Windows |

On the same commit nine of the other jobs passed too. `supply-chain` did not (run 52992876099), through no change of ours: RUSTSEC-2026-0740 about `zbus` had been published two days before. The update is DECISIONS M3-78.

The fourth round, commit `622e4b2`, on 2026-12-31: every job except the fuzzing, whose code had not changed. All passed except one part of one:

| Job | Run | Result |
|---|---|---|
| tests | 52995644137 | Passed on all three systems, on Ubuntu now also with GNOME's real keyring (46.1) |
| supply chain | 52995648168 | Passed |
| extension | 52995652116 | Passed on Windows, and in Firefox on Ubuntu. In Chrome on Ubuntu 31 tests passed and 6 failed, although the third round had passed there |

| Where | Cause | Fix |
|---|---|---|
| extension on Ubuntu, Chrome | **A fault of Arg**, which shows only sometimes. Chrome does not ask again for access that you agreed to before, and may then say yes before it has registered Arg's script. Arg's page looked too early, and said that the question about saving was off for all sites although it was on. The other five failures followed from this one. Arg's background part had the same fault: it could open Arg's popup for no reason, or give the access back | Both wait for the registration. The test now makes the registration slow, so that it shows both faults every time |

The fifth round, commit `44931f2`, on 2026-12-31. The extension job ran twice, because the last fault had shown only sometimes:

| Job | Run | Result |
|---|---|---|
| tests, lint, supply chain | 53000096130, 53000100347, 53000104493 | Passed |
| extension | 53000087361 | Passed on Ubuntu, and in Chrome on Windows. In Firefox on Windows 8 tests failed |
| extension | 53000091696 | Passed in Chrome on both systems. In Firefox one test failed on each |

| Where | Cause | Fix |
|---|---|---|
| Firefox on Windows, 8 tests | **A fault of Arg**, and the most serious one here: a login could get lost, and Arg did not ask whether to save it. The browser had put Arg's background part to sleep, and the page that sent the login was gone before it was awake. In the tests Firefox does that after 1 second, otherwise after 30. The other seven failures followed from this one. Tried on a Mac with the background asleep: Firefox lost 25 of 25 logins from a frame, and Chrome 2 of 4 from a normal page | DECISIONS M3-79: a script keeps the background part awake while you are at a login form. A new test puts it to sleep before the login is typed. I ran it once without the fix: it failed in Firefox and passed in Chrome, where the fault depends on timing |
| Firefox on Windows, the saved versions of a login | The test counted them before Arg had sent the last one to the server. Arg answers before that, on purpose | The test's app sends it first |
| Firefox on Ubuntu, "Create and fill" | Probably the test's click: nothing happened after it. I could not repeat it with this button. Under load on a Mac "Update" once showed the same | The tests now check that a click arrives, press again if it did not, and write that into the log. If it hit something else, they fail and say what |

The sixth round, commit `0a194c3`, on 2026-12-31: tests (53009888930) and lint (53009894054) passed on all three systems. The extension job ran twice (53009881643, 53009885341). It passed on Ubuntu, and in Firefox on Windows. In Chrome on Windows the new test failed both times, because Chrome did not let it put Arg's background part to sleep, and five failures followed from that. I could not repeat it on a Mac. Since then the test tries again until the background part sleeps, and writes into the log how often it had to.

The seventh round, commit `b3ed159`, with that change to the tests only:

| Job | Run | Result |
|---|---|---|
| extension, twice | 53011348990, 53011352617 | Passed: 38 of 38 in Chrome 158 and Firefox 161 on Ubuntu, and in Chrome 159 and Firefox 162 on Windows, in both runs. No test needed a second try to put the background part to sleep, and every click in Firefox arrived the first time. So why Chrome on Windows refused before is still open |

## 8. Findings and open questions

| ID | Finding | Action |
|---|---|---|
| F-1 | **Fixed.** `serde_json` 1.0.154, then pinned `=1.0.154` in `spikes/hpke-core`, `spikes/windows-pcp` and `spikes/linux-tpm`, had RUSTSEC-2026-0649 (`RawValue` from `Map` skips validation; patched in ≥ 1.0.157), RUSTSEC-2026-0650 (stack overflow through `RawValue` nesting; ≥ 1.0.157) and RUSTSEC-2026-0659 (undefined behaviour: deserializing JSON text straight into a map with `bool` keys builds a non-UTF-8 `String` when a key starts with a non-ASCII character; patched in ≥ 1.0.156), all published 2026-12-06. CI would have failed on the root workspace | Done on 2026-12-08 by the round-2 spike fix: all three manifests pin `=1.0.157`, `Cargo.lock` has 1.0.157 (two lines changed), the root vet store's exemption moved to 1.0.149 and `imports.lock` gained Mozilla's two delta audits up to 1.0.157 (section 4, worked example). Round-2 re-run, section 7: cargo deny and cargo vet pass on both workspaces. The `supply-chain/` and `Cargo.lock` changes still need the second-person review of section 4, item 7 |
| F-2 | **Closed.** Plan section 7 lists `cargo-audit` in CI as well as cargo-deny. The first version of this file left it out and offered to amend the plan instead; its stated reason (this session's permission system refused to run the downloaded binary) was about the session, not the product. The two tools are not equivalent here: cargo-deny's advisory check is pruned to the six shipping targets (`deny.toml` `[graph]`), while cargo-audit reads every package in the lockfile, including crates that build only for other targets (`jni`, `jni-sys`, `ndk` in the Tauri lockfile) | cargo-audit 0.23.0 is now in job (e), as the plan asks: installed by `install-tools.sh` (pinned by the API `digest`; the release has no checksum file) and run by `supply-chain.sh audit` with `--deny warnings` on both lockfiles. Not run on this Mac; the stand-in in section 7 suggests it passes. Any future advisory ignore must be mirrored there (section 6) |
| F-3 | `spikes/tauri-shell/README.md` lists `libssl-dev` (and Tauri's page lists `libxdo-dev` and others) for Linux. The spike's lockfile has no `openssl` crate, and `deny.toml` bans it | Job (f) installs only `libwebkit2gtk-4.1-dev`. The README could drop `libssl-dev` (spike owner's call) |
| F-4 | **Closed.** The Tauri spike had a second package. Building both at once changed the features of the first | The spike has one package since 2026-12-28 |
| F-5 | **Closed.** The runner images ship Rust 1.100.1; DECISIONS E-02 pins 1.100.0 | rust-lang/rust `RELEASES.md` (read 2026-12-08): "Version 1.100.1 (2026-11-27)" has one entry, "library: fix regression where some types were not inferred as having `Iterator` impls". Neither a security nor a miscompilation fix, and the pinned 1.100.0 builds both workspaces, so E-02 stays. CI installs 1.100.0 regardless (section 1) |
| F-6 | 99 of 112 root crates and 336 of 409 Tauri crates are exempted, not audited (`serde_json`, partially audited, rests on an exemption too). That includes the cryptographic crates of ARG-S1 | M1: audit or import audits for `hpke`, `p256`, `ecdsa`, `elliptic-curve`, `chacha20poly1305`, `argon2`, `hkdf`, `sha2` first, in line with plan section 3.7 |
| F-7 | Five imports contribute no audit today (fermyon, actix, ariel-os for both stores; zcash-foundation and embark-studios for the root). Each import widens who we trust | Decide at the M1 review whether to keep only imports that are used |
| F-8 | The SBOMs cover Rust crates only. The system libraries the Linux builds link (WebKitGTK, GTK, libsoup, tpm2-tss) and the Swift shim are not listed, and their licenses are not checked | Release SBOM work in M5 |
| F-9 | GitHub does not document whether hosted Windows runners expose a virtual TPM, or whether WebView2 is installed on `windows-2025`. It was also unclear whether the Tauri release build, which uses the Windows GUI subsystem, writes its verdict into the redirected log, and whether Git Bash's `/usr/bin/timeout` there is GNU coreutils | **Closed** by the two runs of 2026-12-24: no virtual TPM (TBS answers `TBS_E_TPM_NOT_FOUND`, and the Platform Crypto Provider does not open); WebView2 158 is installed; the release build's verdict reaches the log; `timeout` is GNU coreutils |
| F-10 | **Closed.** CI first ran on 2026-12-24 (section 7.1). Job (f) needs 19 of its 60 minutes on Linux and 26 on Windows, the desktop job up to 31 | The macOS jobs ran on 2026-12-28 (section 7.2) |

## 9. Plan section 7 coverage

Every item of plan section 7, "Supply chain", with its status in M0. "Blocked on E-05" means it needs the GitHub repository, which waits for your approval (DECISIONS E-05).

| Plan item | Status | Where, or what remains |
|---|---|---|
| Lockfiles committed | Ready; blocked on E-05 | Both `Cargo.lock` files exist and every cargo command in CI uses `--locked`. Nothing can be committed until the repository exists |
| `cargo-vet` in CI | Done | Job (e), `supply-chain.sh vet`; section 3.3 |
| `cargo-deny` in CI | Done | Job (e), also daily; section 3.1 |
| `cargo-audit` in CI | Done | Job (e), `supply-chain.sh audit` (F-2) |
| Dependencies vendored or mirrored | Not done; the plan sets no milestone | CI fetches from crates.io, protected by the lockfile checksums and cargo-vet. Needed at the latest for M5's hermetic build (next rows). Proposed: decide at the M1 review between `cargo vendor` into the repository and a private mirror |
| Few dependencies by policy | Done, as a process | Section 4, step 1; each spike README says why each dependency is there |
| npm from the lockfile, install scripts off | Not applicable in M0 | No JavaScript dependencies: the Tauri spike uses no npm packages. Applies once the UI (M1) or the extension (M3) has any |
| Updates by bot after a cooling-off period | Not done; blocked on E-05 | A bot needs the repository. Proposed at creation: `.github/dependabot.yml` for `cargo` (both workspaces) and `github-actions`, with a cooldown of at least 7 days. Each update then runs this CI, cargo vet included, so it cannot merge without an audit or an exemption. Until then, pins go stale unless someone bumps them (section 5) |
| SBOM, CycloneDX, Rust and JavaScript, with every release | Partly | Rust SBOMs per workspace on every CI run (section 3.4). Per-release and per-artifact SBOMs, JavaScript, and the system libraries: M5 (F-8) |
| Reproducible builds | Partly | Toolchain pinned (E-02); Xcode pinned in CI; SBOMs byte-identical with `SOURCE_DATE_EPOCH`. Hermetic container, path remapping and an independent rebuilder: M5 deliverable "reproducible build" |
| Build provenance (SLSA level 3 as the target) | Not done; deferred to the release pipeline (M5) | M0 builds no artifact for anyone; provenance belongs to the signed release builds of M5 |
| CI actions pinned by hash | Done | Section 1 |
| Short-lived CI credentials | Done | The only credential is each job's own `GITHUB_TOKEN`, read-only (`contents: read`) and not kept in `.git/config`. No stored secrets |
| Protected branches with two-person review | Blocked on E-05 | Settings below. `.github/CODEOWNERS` is prepared with every rule commented out |
| Signed commits | Blocked on E-05 | Settings below |
| Hardware security keys for every maintainer | Blocked on E-05; not a CI item | An organization setting, below |

Settings to apply when the repository is created, for `main` (a ruleset or classic branch protection):

1. Require a pull request before merging, with at least one approval: the author and one reviewer make the two-person review. Dismiss stale approvals on new commits, and require approval of the most recent push, so nobody adds code after the review.
2. Require review from Code Owners, once `.github/CODEOWNERS` names two real owners and its rules are uncommented. Without this setting the file does nothing.
3. Require these status checks, with the branch up to date: `fmt and clippy (ubuntu-24.04)`, `fmt and clippy (macos-15)`, `fmt and clippy (windows-2025)`, the three `tests (…)` jobs, `Linux TPM spike against swtpm`, `Windows TPM probe (no TPM expected)`, `supply chain (deny, vet, audit, SBOM)`, and the four `Tauri spike (…)` jobs.
4. Require signed commits.
5. Block force pushes and deletion of `main`, with no bypass, administrators included.
6. Repository and organization: default `GITHUB_TOKEN` permissions read-only; allow only the actions this workflow uses (`actions/checkout`, `actions/upload-artifact`); require two-factor authentication, with security keys for maintainers (plan section 7, "hardware security keys").

## 10. Files

| Path | Purpose |
|---|---|
| `.github/workflows/ci.yml` | The workflow |
| `.github/CODEOWNERS` | Owners of the policy files; every rule commented out until the repository exists (section 9) |
| `deny.toml` | cargo-deny policy for both workspaces |
| `supply-chain/` | cargo-vet store for the root workspace (`config.toml`, `audits.toml`, `imports.lock`) |
| `supply-chain/tauri-shell/` | cargo-vet store for the Tauri spike workspace |
| `scripts/ci/install-tools.sh` | Pinned, hash-checked tool installer |
| `scripts/ci/supply-chain.sh` | cargo deny, cargo vet and cargo audit on both workspaces |
| `scripts/ci/sbom.sh` | CycloneDX SBOMs for both workspaces, with the file-count and hash checks |
| `scripts/ci/with-swtpm.sh` | Runs one command against a throwaway swtpm (job c) |
| `scripts/ci/check-probe-reports.py` | Pass criteria for the swtpm and Windows probe reports (jobs c and d) |
| `scripts/ci/tauri-selftest.sh` | Self-test and negative control of the Tauri spike and the desktop app, on a debug or release build, each run under an outer time limit |
| `scripts/ci/actionlint.yaml` | actionlint configuration (the `ubuntu-26.04` label) |

## 11. Sources (all read 2026-12-08)

- cargo-deny configuration reference: https://embarkstudios.github.io/cargo-deny/checks/cfg.html and the advisories, bans, licenses and sources pages under it.
- Release pages and GitHub releases API: https://github.com/EmbarkStudios/cargo-deny/releases/tag/0.22.3, https://github.com/mozilla/cargo-vet/releases/tag/v0.10.4, https://github.com/CycloneDX/cyclonedx-rust-cargo/releases/tag/cargo-cyclonedx-0.5.10, https://github.com/rhysd/actionlint/releases/tag/v1.7.12, https://github.com/rustsec/rustsec/releases (cargo-audit 0.23.0), and in round 2 https://api.github.com/repos/rustsec/rustsec/releases/tags/cargo-audit/v0.23.0 (asset digests; published 2026-11-10) with the README and CHANGELOG inside the downloaded archive.
- Rust release notes: https://raw.githubusercontent.com/rust-lang/rust/main/RELEASES.md, "Version 1.100.1 (2026-11-27)" (round 2, F-5).
- cargo-vet registry: https://raw.githubusercontent.com/mozilla/cargo-vet/main/registry.toml (commit `a9bde85910409be3d2d61e6f6ff6ba7a521f0412`).
- RustSec advisory-db, local clone made by cargo-deny at commit `c12b32d91533e8987f841fbe08cb8b77da0058fb`: `crates/serde_json/RUSTSEC-2026-0649.md`, `-0650.md`, `-0659.md`, `crates/gtk/RUSTSEC-2024-0415.md`.
- actions/checkout and actions/upload-artifact: `git ls-remote` output, releases API, `action.yml` at the pinned SHAs.
- Runner images: https://github.com/actions/runner-images README (main at `71925ecf21a93e5ecd3d4410d5312b2affb36ea8`), `images/ubuntu/Ubuntu2404-Readme.md`, `Ubuntu2604-Readme.md`, `images/macos/macos-15-arm64-Readme.md`, `images/windows/Windows2025-VS2026-Readme.md`. Round 2 re-read `images/macos/macos-15-arm64-Readme.md` on main (image version 20261130.0572.1) for the Xcode table: 16.4 is the default; 26.0.1, 26.1.1, 26.2 and 26.3 are installed at `/Applications/Xcode_<version>.app`.
- Ubuntu packages: https://packages.ubuntu.com/noble/ (`swtpm`, `swtpm-tools`, `libtss2-dev`, `libwebkit2gtk-4.1-dev`), https://packages.ubuntu.com/resolute/ (`libwebkit2gtk-4.1-dev`, `xvfb`; `libwebkit2gtk-4.1-dev` re-read in round 2, the noble page returned HTTP 504 then); swtpm AppArmor profile: https://git.launchpad.net/ubuntu/+source/swtpm/plain/debian/usr.bin.swtpm?h=ubuntu/noble.
- Tauri prerequisites: https://v2.tauri.app/start/prerequisites/.
- FSF license list: https://www.gnu.org/licenses/license-list.html.
- actionlint documentation in the 1.7.12 archive: `docs/checks.md` (shellcheck integration).
