# M1 design: core and personal vault

Approved on 2026-12-09 with the recommended answer to every decision in section 11 (`docs/DECISIONS.md`, M-01 to M-07).

It applies `docs/PLAN.md` section 10 (M1), `docs/DECISIONS.md`, and specification v0.2 (`docs/spec/`, changes in `docs/spec/CHANGES.md`). Where it disagrees with them, they win. Spec references read "02 §3.2" for section 3.2 of `docs/spec/02-auth-unlock.md`.

## 1. Goal and exit criteria

**Goal (plan):** a single-user, single-device product on the real cryptography.

| Exit criterion (plan) | How M1 shows it |
|---|---|
| All vectors pass | `cargo test` runs the RFC 9180, RFC 9106 and RFC 9807 vectors, the Wycheproof files for ECDSA P-256, ECDH P-256 and the two ChaCha20-Poly1305 AEADs, and the spec vectors M1 writes (§8.2) |
| Fuzzers run in CI | The targets of §8.4 run nightly in CI; their corpora replay in every `cargo test` |
| A test proves no plaintext reaches disk | The drill of §8.5, on all three systems |
| Design-review findings folded into specification v0.2 | Done on 2026-12-09 for the M0 review's own findings (v0.2). The external reviewers have not been engaged (D-10). If they have not reported by the end of M1, the M1 report says this criterion is still open |

M1 also carries work that the M0 decisions assigned to it:

| Task | Source |
|---|---|
| Repeat the `opaque-ke` 5.0.0-pre.0 checks as unit tests; the OPAQUE module is not accepted before they pass | 02 §2.2 |
| Measure unlock time on the slowest supported machine, and decide on `argon2`'s `parallel` feature | Plan §3.2; 02 §6.4, question 2 |
| Check Ubuntu through Flatpak on the GNOME runtime | P-14, D-11 |
| Test a TPM sealed object through TBS on Windows, with the TBS throttle | 07 §3.5; OQ-63 |
| Reconsider SQLCipher against plain SQLite with Arg's own AEAD | E-08 |
| Verify TPM and CNG signature formats | OQ-54 |
| Ship the UI self-test in the product, or keep it in a test build | OQ-82 (§11, decision 3) |

## 2. Scope

| In M1 | Later |
|---|---|
| Sign-up (06 §3.1), including the Recovery Kit and its confirmation, the device-list genesis with the device and the kit, the device wrap and the kit wrap | Using the kit to recover (06 §3.8): M2 |
| Online unlock (02 §3.2, 01 §3.2) with a `full` session; lock and auto-lock | Local unlock, the offline window, quick unlock (02 §3.8–3.10): M2 |
| Personal vault (05): create, read, edit and delete items; history (D-20); tombstones; login, TOTP and note items with URLs, tags and custom fields | Sharing, rosters, checkpoints, grants: M4 |
| Sync to the minimal server: pull and compare-and-swap push (05 §3.5–3.8), with edits queued while the server is unreachable | Second device, enrollment, revocation, account-key rotation: M2 |
| Encrypted local cache (05 §2.10, §3.13) | Password change (02 §3.6) and account deletion (06 §3.17): M2 |
| Import: generic CSV, Bitwarden (unencrypted JSON and CSV), 1Password (1PUX and CSV) | Export (05 §3.17): M2, before any beta |
| Password generator; master-password policy with strength estimate and breach check (02 §3.1, step 1) | Browser extension: M3 |
| TOTP codes | Passkeys, attachments: later |
| Clipboard rules and auto-lock (plan §7) | Signed updates (TUF), code signing, packaging: M5 |
| Minimal server for login and storage, run locally | EU infrastructure, email delivery, monitoring: M2 |

Each cut keeps M1 to one device. M1 writes only formats that the v0.1 protocol defines, so M2 can build on M1's data. The exception is a format that the external review changes before formats freeze.

## 3. Repository layout

```
crates/
  arg-proto      Arg encoding (00 §4), identifiers, label registry, statement envelope,
                 hash chains, error codes, and the 01–07 structures M1 uses. No I/O.
  arg-crypto     ARG-S1: Derive, AEAD, HPKE seal and external-Z open, ECDSA,
                 OPAQUE suite ArgS1 (02 §2.2), Argon2id. No platform code.
  arg-platform   Chip keys behind one trait: macOS Secure Enclave (Swift shim),
                 Windows Platform Crypto Provider, Linux ESAPI, tier C keystores,
                 and a software backend for tests only.
  arg-core       The client: sign-up, unlock, lock, keys (01), device list (03 subset),
                 vault (05), cache, sync, import, generator, TOTP, clipboard, auto-lock.
                 Exposes the command API of §5. No UI code.
  arg-server     Minimal server: axum, tokio, sqlx on PostgreSQL (plan §5).
apps/desktop     Tauri 2 shell and UI; its own workspace (E-01).
fuzz/            cargo-fuzz targets; its own workspace (needs nightly).
xtask/           Generates the spec vectors into docs/spec/vectors/.
spikes/          Frozen. Code moves into crates only after review (E-04).
```

Rules for every crate:

1. `#![forbid(unsafe_code)]` everywhere except `arg-platform` and the SQLCipher binding. Each `unsafe` block there carries a safety comment, and its FFI shims run under Miri or a sanitizer in CI (plan §9).
2. `arg-proto` and `arg-crypto` are shared by client and server, so both ends parse and verify with the same code (plan §5).
3. Dependencies are pinned with `=` where the spec names a version (E-07, E-08) and are audited or exempted in `cargo vet` with a reason.

**What moves from the spikes:**

| Spike | Reused after review | Left behind |
|---|---|---|
| `hpke-core` | External-Z HPKE open, the HPKE suite wrapper, low-S ECDSA, the RFC 9180 fixture and negative tests | Cross-OS file format (stays a test tool) |
| `macos-se` | The Swift shim and its autorelease-pool rule (07 §3.1), blob storage | CLI, local-unlock prototype (M2 redoes it per 02 §3.8) |
| `windows-pcp` | Key creation, `OpaqueKeyBlob` parsing, ECDH and byte-order handling | Probe steps and reports |
| `linux-tpm` | ESAPI templates, TCTI choice, DA settings reader | Probe steps and reports |
| `tauri-shell` | CSP, navigation filter, command allow-list, self-test harness | The stub unlock page and its commands |

## 4. Client core

### 4.1 States

`Locked` → `Unlocking` → `Unlocked` → `Locked`. In `Locked` the core holds no account key, vault key, item key, cache key or decrypted data, and accepts only sign-up, unlock, settings and status commands. Every lock trigger runs 01 §3.10 (zeroization) and closes the cache.

### 4.2 Sign-up

06 §3.1, steps 1 to 10, with 01 §3.1 for the keys. Step 11 pins the device list's anchor and head, but creates no local-unlock record until M2. In M1 the server writes the sign-up code to its own log instead of sending email.

### 4.3 Unlock

1. OPAQUE login with the device signature (02 §3.2). The `server_s_pk` pin and `DEPLOYMENT_ID` are compiled in; M1 uses a development deployment whose id and key are rejected by release builds.
2. Open the device wrap: HPKE through the chip, then the inner box under `KEK_mp`, then key confirmation (01 §3.2).
3. Open the cache key (05 §3.13, "Opening"), key the database, pull, verify (05 §3.4), and build the in-memory index.

Wrong password, unknown account and an unverifiable server all show one message (02 §2.2: `AuthFailed`).

### 4.4 Vault

Writes follow 05 §3.2: item plaintext padded (05 §2.3), sealed under a fresh item key, item key wrapped under the vault key, and a vault-log entry signed by `DK_sig` with the counter persisted first (00 §7.5). Pushes use compare-and-swap; a conflict is rebased by 05 §3.7. History keeps 32 versions and tombstones 30 days (D-20). Titles, URLs and the search index exist only in memory (05 §3.13, "Never stored").

### 4.5 Memory

- Secrets are held in zeroizing types that have no `Debug` or `Display` and never cross a crate boundary as plain byte vectors.
- Pages holding the account key, vault keys and item keys are locked against swap.
- Core dumps are off: `RLIMIT_CORE = 0` on macOS and Linux, and Windows Error Reporting dumps are excluded for the process.
- Release builds refuse debugger attach where the system allows it. This only deters someone with administrator rights (plan §7).
- Nothing secret reaches logs. Logging uses an allow-list of fields, and a test checks the log output of the §8.5 drill.

### 4.6 Auto-lock

Triggers: idle (10 minutes by default), sleep, screen lock, user switch and quit. Idle means that nobody has touched the computer (M3-04, built in M3 WP10). M1 counted input to Arg only, so that typing elsewhere did not keep Arg open. That stays as a setting, and it is the rule where the system does not say when it was last touched. Filling from a browser counts as use of Arg.

| System | Source of sleep and screen-lock events | Source of the last input |
|---|---|---|
| macOS | `NSWorkspace` sleep and session notifications, and the screen-lock distributed notification, through the Swift shim | `CGEventSource` |
| Windows | `WTSRegisterSessionNotification` (lock, user switch) and `WM_POWERBROADCAST` (sleep) | `GetLastInputInfo` |
| Linux | logind over D-Bus: `PrepareForSleep`, `PrepareForShutdown`, the session's `Lock` signal, and its properties `LockedHint` (GNOME, KDE and Cinnamon set it when they lock) and `Active` (user switch). `ActiveChanged` of the screen lockers of MATE and Xfce, on the session's bus (M3-72) | GNOME's `org.gnome.Mutter.IdleMonitor`, or X11's screen saver extension. None for KDE and others on Wayland (M3-73) |

If a system's events cannot be subscribed to, the core falls back to the idle timer and shows that in settings. If they end later, Arg locks (M3-53).

### 4.7 Clipboard

The core writes the clipboard itself, so a copied secret never passes through the webview. It marks the content as concealed on each system:

| System | Mechanism |
|---|---|
| macOS | Pasteboard types `org.nspasteboard.ConcealedType` and `org.nspasteboard.TransientType` |
| Windows | Formats `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory` = 0 and `CanUploadToCloudClipboard` = 0 |
| Linux | MIME type `x-kde-passwordManagerHint` = `secret`, on Wayland and X11 |

After 30 seconds the core clears the clipboard, but only if its content is still Arg's. It checks this with the macOS change count, the Windows sequence number, or ownership on Linux. On X11 any application can read the clipboard (plan §7), and the settings screen says so.

### 4.8 Generator, master-password policy and TOTP

- **Generator:** characters drawn from the OS generator by rejection sampling. Passphrases use the EFF long word list (7,776 words, CC BY 3.0, credited in the About box).
- **Master-password policy:** NFKD, at least 12 characters, a `zxcvbn` estimate, and the breach check of 02 §3.1, step 1. The breach check is a padded range query to a service compiled into the client, sent over a connection separate from Arg's. The sign-up screen names the service.
- **TOTP:** RFC 6238 within 05 §2.2's ranges, with `otpauth://` URIs parsed in the core. The UI receives only the code and the seconds left.

### 4.9 Import

1. The user picks a file in the system dialog. The core reads it; the webview never sees its contents.
2. Parsers enforce size limits: 50 MiB per file and 100,000 items.
3. Each record maps to `ItemRecordV1`. A field without a place there becomes a custom field, hidden if it was secret in the source.
4. A summary reports imported, skipped and changed records.
5. Arg then reminds the user that the export file is unencrypted and should be deleted. Arg cannot erase it securely.

## 5. The command API (the UI's allow-list)

The webview is untrusted (plan §4). It can call only the commands below, which are the Tauri allow-list. No command returns a key, a raw ciphertext, a file's contents or a path the core read.

| Command | State | Returns |
|---|---|---|
| `status` | Any | Locked or unlocked, account email, device tier, server reachability |
| `signup_begin(email)` | Locked, no account | Nothing; the server sends the code |
| `signup_kit()` | During sign-up | The Recovery Kit text, once, for display and printing |
| `signup_confirm_kit(groups)` | During sign-up | Pass or fail |
| `check_password(pw)` | During sign-up | Strength estimate and breach result |
| `signup_finish(code, pw)` | During sign-up | Nothing; the core is then unlocked |
| `unlock(pw)`, `lock()` | Locked; unlocked | Nothing |
| `list_items(query)` | Unlocked | Summaries: id, type, title, username, first URL's host, tags, whether a TOTP exists |
| `get_item(id)` | Unlocked | The item, with each secret field (05 §2.2, rule 6) replaced by a "present" flag |
| `reveal_field(id, field)` | Unlocked | One secret value, after an explicit user action |
| `copy_field(id, field)` | Unlocked | Nothing; the core writes the clipboard |
| `totp_code(id)` | Unlocked | Code and seconds left |
| `save_item(draft)`, `delete_item(id)`, `restore_item(id)` | Unlocked | Id and version |
| `item_history(id)`, `restore_version(id, version)` | Unlocked | Version list; id and version |
| `generate(options)` | Any | A generated password or passphrase |
| `import(format)` | Unlocked | Summary (the core opens the file dialog) |
| `settings_get()`, `settings_set(values)` | Any | Settings within policy bounds |

The master password is typed into the webview, which cannot be reliably zeroed (02 §5.3, item 4). A native password field is OQ-62, not in M1.

The shell keeps the spike's controls: bundled assets only, a strict CSP, no remote navigation, frames or fetch, the exact-match navigation filter, one window, and a capabilities file that lists exactly the commands above. Tauri's isolation pattern is not used (`spikes/tauri-shell/README.md` §6).

## 6. Minimal server

The specification leaves transport out of scope (00 §1.2). M1 defines a minimal one:

- **Protocol:** HTTPS through rustls. Request and response bodies are Arg-encoded structures with media type `application/vnd.arg.v1`.
- **Errors:** 00 §10 codes, with no free text.

| Endpoint | Purpose | Spec |
|---|---|---|
| `POST /v1/signup/code` | Request a sign-up code; the answer is the same for known addresses | 02 §4.4; 06 §3.1, step 2 |
| `POST /v1/register/start`, `/finish` | OPAQUE registration, staged | 02 §3.1 |
| `POST /v1/login/start`, `/finish` | OPAQUE login and `LoginHello`, which give a session | 02 §3.2, §2.5 |
| `POST /v1/signup/commit` | Commit genesis, device wrap and vault genesis atomically, in the `staged_confirmation` session | 06 §3.1, step 10 |
| `GET /v1/devices/{user}` | Device-list entries after a sequence number | 03 §4.3 |
| `GET /v1/wraps/{device}` | Key-wrap statements for this device | 01 §4 |
| `GET /v1/vaults/{vault}/log?after=` | Vault-log entries and blobs | 05 §4.3 |
| `POST /v1/vaults/{vault}/log` | Compare-and-swap append | 05 §4.2 |
| `POST /v1/session/end` | Logout | 02 §3.4 |

- **Authentication:** session requests carry 02's request MAC and sequence number (02 §2.5).
- **Rate limits:** in-memory token buckets for the 02 §4.3 rules that apply to one device.
- **Storage:** PostgreSQL with one table per object kind: accounts, OPAQUE records (active and staged), sign-up tokens, sessions, device-list entries, key-wrap statements, vault-log entries and blobs.
- **Server keys:** the OPAQUE server key and OPRF seed come from a file in M1. A KMS or HSM follows in M2 (plan §4).
- **Running it:** locally, with PostgreSQL from Homebrew on this Mac and a service container in CI.

## 7. Platform work

| System | M1 work | Who runs it |
|---|---|---|
| macOS | Secure Enclave backend (07 §3.1, E-09), tier B. Tier C Keychain backend for Macs without a Secure Enclave. Lock events and clipboard | Tested on this Mac |
| Windows | Platform Crypto Provider backend, from the spike. Tier C DPAPI. Lock events and clipboard | CI builds and lints it. You run the platform test binary on a Windows PC, plus the TBS sealed-object test of 07 §3.5 (§9, WP8) |
| Linux | ESAPI backend over `/dev/tpmrm0`; tier C Secret Service; lock events and clipboard | CI runs it against swtpm. You run it on a machine with a real TPM 2.0 |
| Ubuntu | The Flatpak check (P-14): build the app on the GNOME runtime, run the UI self-test, record the WebKitGTK version, test TPM access from inside the sandbox | CI builds it and runs the self-test. The TPM part needs your Linux machine |

**Unlock time:** M1 measures Argon2id (64 MiB, t = 3, p = 4) with and without `parallel` on this Mac and on the slowest supported machine you can run it on. The proposed target is an unlock under 1.5 s there. The costs themselves cannot change without a new suite (02 §6.4, question 2).

## 8. Testing

### 8.1 Known-answer tests

- RFC 9180 (the spike's fixture) for HPKE.
- RFC 9106 for Argon2id.
- RFC 9807 C.1.5, C.1.6 and C.2.3 for OPAQUE.
- Wycheproof for ECDSA P-256 with SHA-256, ECDH P-256, ChaCha20-Poly1305 and XChaCha20-Poly1305. The vector files are vendored with their licence.

### 8.2 Spec vectors

`xtask` generates them, they are checked in under `docs/spec/vectors/`, and tests confirm that the code reproduces them byte for byte:

| File | Vectors in M1 |
|---|---|
| 00 §11 | The conventions themselves |
| 01 §6.3 | Derivations KD-1 to KD-5; device, kit and vault-key wraps; generation 1 |
| 02 §6.2 | Items 1 to 5 (items 6 to 8 belong to local unlock and recovery: M2) |
| 03 §6.3 | Device-list genesis and possession signatures |
| 05 §6.3 | All except moves between vaults and anything shared |
| 06 §6.3 | Sign-up and the Recovery Kit |

Every vector file has negative cases: a changed context, key version, signature, padding or length must fail with the spec's error code.

### 8.3 Property tests

`proptest` covers:
- encoding round trips and strict decoding (00 §4.3);
- wrap and unwrap;
- padding;
- vault-log chain invariants.

### 8.4 Fuzzing

One target per decoder family:
- top-level Arg structures;
- vault-log verification;
- the CSV, Bitwarden and 1PUX importers;
- `otpauth://` URIs;
- server request decoding.

CI runs each target for 10 minutes a night (weekly since 2026-12-24, DECISIONS M2-31) on a pinned nightly toolchain. Every `cargo test` replays the corpora on the stable toolchain.

### 8.5 No plaintext on disk (exit criterion)

1. A test drives the core through the command API: sign-up, ten items with canary strings in every field type (title, username, password, URL, notes, tags, TOTP seed, custom fields), an import, sync, lock and quit.
2. It then scans the profile directory, the temporary directory, the logs, and a dump of the server database.
3. It looks for each canary as UTF-8, UTF-16LE, base64, hex and lowercase. Any match fails the test.

The test runs on all three systems in CI with the software chip backend, and on this Mac with the Secure Enclave.

### 8.6 Plan §9 rows added by P-12

| Row | M1 test |
|---|---|
| UI command allow-list | The Tauri self-test, extended to the §5 list: every other command and IPC route is refused |
| Clipboard | Per system, where the CI runner has a clipboard: concealed types set, cleared after 30 s, not cleared if the user copied something else |
| Lock | On Linux CI, a child process runs the core, unlocks, then locks. The parent reads the child's memory (`/proc/<pid>/mem`) and searches it for the account key and keys derived from it, which a test build reports before locking; none may be found. The webview is outside this test (plan §7) |
| Differential cryptography | ECDH, ECDSA and HKDF through RustCrypto and `aws-lc-rs` on the same inputs; CI only, because `aws-lc-rs` is heavy to build |
| Updater, reproducible build | M5 |

### 8.7 Every work package

Each work package (§9) ends with these checks passing:
- `cargo fmt`;
- `cargo clippy -D warnings` on macOS, and the Windows and Linux cross checks;
- tests;
- `cargo deny` and `cargo vet`.

## 9. Work packages, in order

| WP | Content | Done when |
|---|---|---|
| 1 | `arg-proto`, `arg-crypto`: encoding, labels, envelope, chains, ARG-S1 primitives, OPAQUE suite | §8.1 vectors and the 02 §2.2 "M1 test" rows pass; property tests pass |
| 2 | `arg-platform`: Secure Enclave, software and keystore backends; Windows and Linux backends ported | SE tests pass here; Windows and Linux lint clean; swtpm job passes in CI |
| 3 | `arg-server`: schema, registration, login, sessions, storage, compare-and-swap | Integration tests against PostgreSQL pass |
| 4 | `arg-core`: sign-up, unlock, lock, cache | Sign-up and unlock work end to end against the server; 01, 02, 03 and 06 vectors pass |
| 5 | `arg-core`: vault, sync, history, generator, TOTP, import, clipboard, auto-lock | 05 vectors pass; drill §8.5 passes headless |
| 6 | Desktop app: shell, screens, allow-list, self-test | The app runs on this Mac; the self-test passes; drill §8.5 passes |
| 7 | CI: fuzzing, lock scan, clipboard tests, differential tests | All jobs green |
| 8 | Runs that need you: Windows (platform tests, TBS sealed object), Linux (real TPM, Flatpak TPM access), the slow machine | Results recorded in `docs/m1/REPORT.md` |
| 9 | M1 report | Then stop for your review |

**Screens in WP6:**
- sign-up, with kit display, printing and confirmation;
- unlock;
- item list with search;
- item view and editor;
- generator;
- import;
- settings (auto-lock, clipboard, offline-window placeholder, device tier and its reasons).

## 10. This machine

| Need | Estimate |
|---|---|
| Workspace build (development profile, no debug info, E-06) | 2 to 3 GB |
| Desktop app build | About 1.5 GB (the spike took 1.1 GB) |
| PostgreSQL data, vectors, Wycheproof | Under 200 MB |

Free space today: 3.1 GB, with 5 of 6 GB of swap in use.

Deleting the spikes' build output would free 1.7 GB: `target/` is 565 MB and `spikes/tauri-shell/target/` is 1.1 GB. Claude built both, and they rebuild on demand. Even with that deleted, WP1 needs about 8 GB more free space, and WP6 about 10 GB. Builds stop if free space falls under 3 GB.

## 11. Decisions for your review

Decided on 2026-12-09: you chose the recommended option of each, recorded as M-01 to M-07 in `docs/DECISIONS.md`. Item 7 waits for you to name the machines.

1. **Scope cuts (§2):** local unlock, password change, recovery with the kit and export move to M2, as the plan's M2 list already partly says. Recommended: accept.
2. **UI stack:**
   - (a) TypeScript with Preact, built by esbuild. Preact and TypeScript have no runtime dependencies. Installs come from the lockfile with install scripts off.
   - (b) Plain TypeScript, no framework.
   - (c) Svelte.

   Recommended: (a). It is small and keeps the dependency count low, and it will scale to the M4 sharing screens and the M6 admin console where (b) would not.
3. **Self-test in the shipped app (OQ-82):** ship it behind a `--self-test` flag, as `spikes/tauri-shell/README.md` §5.1 designs it, so the allow-list can be checked on every user's system. Alternatively, keep it in a separate test build. Recommended: ship it.
4. **Arg encoding:** hand-written `Encode` and `Decode` traits with a small `macro_rules!` macro, or `tls_codec` derive macros (00 §4.1). Recommended: hand-written. It avoids a procedural macro, gives full control over strict decoding (00 §4.3), and is a few hundred lines.
5. **Commits:** work on a local branch `m1`, with one commit per work package. Nothing is pushed (E-05). Recommended: yes.
6. **Disk space (§10):** free about 8 GB before WP1, and about 10 GB before WP6.
7. **Your runs (WP8):** which Windows PC, Linux machine with a TPM, and slowest machine you can use, and when.
