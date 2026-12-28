# M2 design: accounts, sync and devices

Approved on 2026-12-13 with the recommended answer to every decision in section 11 (`docs/DECISIONS.md`, M2-01 to M2-11).

It applies `docs/PLAN.md` section 10 (M2), `docs/DECISIONS.md` (including the M1 review, M-09 to M-14), the M1 report (`docs/m1/REPORT.md`) and specification v0.2 (`docs/spec/`). Where it disagrees with them, they win. Spec references read "06 §3.4" for section 3.4 of `docs/spec/06-lifecycle.md`.

## 1. Goal and exit criteria

**Goal (plan):** several devices per user, with binding and revocation that hold.

| Exit criterion (plan) | How M2 shows it |
|---|---|
| The malicious-server suite passes for substitution, rollback and freeze | The suite of §8.2: a hostile server and a hostile transport attack every M2 flow, and each attack must end in the spec's error code or in a documented residual risk (decision 4 for freeze) |
| Revocation takes effect within seconds online | A test removes device T while T is online with a push connection. The server refuses T in the same transaction as the removal; T must show `DeviceNotActive`, verify its removal and wipe itself within 5 seconds on loopback and on your LAN |
| A recovery drill succeeds on each OS | The Recovery Kit drill of §8.3: on this Mac with the Secure Enclave; on Linux in CI against swtpm; on Windows in CI with software keys (M-11) and on your PC with the Platform Crypto Provider |

M2 also carries work from M1:

| Task | Source |
|---|---|
| The no-plaintext drill on Windows in CI, with PostgreSQL | M-11 |
| Locked key pages, core dumps off, debugger refusal | DESIGN M1 §4.5; M-09 |
| A redacting `Debug` for plaintext types (`ItemRecordV1`, `TotpParams`, the key-commit inputs) | M1 report §6 |
| The spec vectors M1 deferred that personal accounts reach (§8.1) | M1 report §6 |
| Spec v0.3: the M1 notes and this design's decisions | M1 report §6; M-13 |
| TLS on the server; sessions in PostgreSQL; pending-device alerts; refresh and step-up | M1 report §5 |
| System lock events on Windows and Linux | M1 report §5 |
| The Windows WP8 run, when you do it | M-12 |

## 2. Scope

| In M2 | Later |
|---|---|
| Personal accounts with up to 64 devices | Families, businesses, rosters, invites, checkpoints: M4 (decision 1) |
| New-device login and enrollment (02 §3.3; 06 §3.4) in SAS mode | QR mode with a camera: with the mobile apps (decision 2) |
| Device list for one user: add, remove, replace kit, recovery reset (03 §3.2) | Designations, designee recovery, admin approval, barring, roster notices: M4 |
| Account-key generations: rotation, the chain walk, wrap requests (01 §3.3–3.6; 06 §3.4.7, §3.6) | Credential activation and tier A (07 §3.8, §3.16): M6 with attestation enforcement (decision 1) |
| Revocation with re-registration, personal-vault fences and rotation; wipe on removal (06 §3.5, §3.14; 05 §3.15) | Device-bound grants and their re-keying: M4 |
| Password change and same-password re-registration (02 §3.6–3.7); session refresh and step-up (02 §3.4–3.5) | |
| Recovery Kit replacement and recovery with the kit (06 §3.7, §3.8, §3.10; 02 §3.13) | Emergency access: later (plan) |
| Local unlock on all three systems (02 §3.8–3.9; 07 §3.5); quick unlock on macOS (02 §3.10; decision 6) | Quick unlock on Windows and Linux: no chip-gated presence key exists (07 §3.6) |
| Export (05 §3.17) and account deletion (06 §3.17) | |
| Server: TLS, sessions in PostgreSQL, push channel, notifications (06 §3.15) with email behind an interface, the enrollment and recovery relays, rate limits (02 §4.3; 06 §4.2), new-device alerts (02 §4.5) | KMS or HSM for server keys, an email provider, a hosted monitoring service: with the cloud deployment (decision 3) |
| A deployable server: container image, configuration, metrics, structured logs; run from this Mac on your LAN | Cloud deployment in an EU region: when you choose a provider and D-10 is confirmed, by M5 at the latest (decision 3) |

Device tiers in M2 are B (hardware, unattested) and C (keystore). Nothing in M2 claims tier A. (Corrected 2026-12-24: the design had enrollment gather and store attestation evidence for M6 to verify; the build sends none, and M6 adds sending it and checking it together. DECISIONS.md M2-01.)

## 3. Repository changes

No new crates. The work lands in the M1 crates. (Amended in WP2: one new crate, `arg-secmem`, for locked key memory; DECISIONS.md M2-12.)

| Crate | Adds |
|---|---|
| `arg-proto` | 06 structures (enrollment request, QR payload for later, approval offer, SAS messages, handover, recovery hello and statements); 02 local-unlock record and quick-unlock box; device-list transitions beyond genesis; generation records after 1; fence notices (05 §2.7); step-up operations; redacting `Debug` |
| `arg-crypto` | Nothing new expected: SAS and local unlock use existing primitives |
| `arg-platform` | Local-unlock protectors (07 §3.5), `BK` on macOS (07 §3.6), key deletion (07 §3.13), Windows and Linux lock events, the process memory controls of §4.9 |
| `arg-core` | Generations and rotation, enrollment (both roles), revocation, recovery, local and quick unlock, password change, export, deletion, push handling, wipe |
| `arg-server` | §6 |
| `apps/desktop` | §5 commands and their screens |
| `deploy/` (new folder) | Container file, sample configuration, a script that runs the server on your LAN with a development certificate authority |

## 4. Client core

### 4.1 States

M1's `Locked`, `Unlocking`, `Unlocked`, plus:

| State | Meaning | Allowed |
|---|---|---|
| `Pending` | A new device waiting for its handover; holds `KEK_mp` in locked memory for at most 30 minutes (02 §3.3) | Show the SAS code entry; cancel |
| `LocallyUnlocked` | Unlocked from the local-unlock record or the quick-unlock box; no session (02 §3.9, step 8) | Read; edits queue; sync waits for an online unlock |
| `Recovering` | A recovery session with an open request and its waiting period (02 §3.13; 06 §3.8) | Show the end time; cancel; commit after the end time |
| `Wiped` | Removed in its own verified list (06 §3.14) | Show who removed it and when; sign up or enroll again |

### 4.2 Second device

New device N, then approver E, by 06 §3.4.1, §3.4.3, §3.4.4 and §3.4.5, in SAS mode:

1. N creates chip keys, logs in as a new device, submits its `EnrollmentRequest` with the commitment, and shows "Approve on your other device".
2. E sees the request through push, asks for the password, checks the request, and shows N's tier and the server-reported time, place and description, labelled as server-reported.
3. The SAS exchange: E shows six digits (D-24); the user types them on N.
4. N signs possession; E appends `add_device`, seals generation `n` to N and signs the handover; N verifies it, pins its state and opens its wrap.

Rules kept from the spec: fresh nonces each run, aborted runs never resume, at most three runs per account in 24 hours (06 §3.4.3, step 6; 06 §4.2), and no `KEK_mp` beyond the pending session.

### 4.3 Revocation and rotation

06 §3.5 and §3.6 for a personal account:

- **Step 0:** fresh password; reason; the introduced set I(T) with fingerprints; for "lost" and "compromised", remove I(T) and replace the kit in the same operation.
- **Step 1:** `remove_device`, then a fence notice to every personal vault before anything else is written to it.
- **Step 2:** the server ends T's sessions, deletes wraps to T and answers T only `DeviceNotActive`; R re-registers (02 §3.7), or changes the password for "lost" and "compromised".
- **Step 3:** generation `n+1`, committed with the re-registration in one transaction; personal vault keys rotate in the same operation.
- **Step 5:** for "lost" and "compromised", the items T could decrypt are listed as exposed. M2 shows the list; the rotation queue with prompts and owners is M4's (plan).
- **Step 6:** T wipes on verifying its own removal (06 §3.14).

Other devices destroy their local-unlock record and quick-unlock box on seeing the new generation, and ask for the password at the next online unlock (decision 5). A device missing a wrap sends a wrap request (06 §3.4.7).

### 4.4 Password change

02 §3.6: current password through a login, new password twice with the policy and breach check, staged registration, generation `n+1` under the new `KEK_mp`, one commit, then a new local-unlock record. Other sessions end.

### 4.5 Recovery Kit

- **Replacement** (06 §3.7): new kit confirmed as at sign-up, appended as `replace_recovery_kit` with generation `n+1`.
- **Recovery** (06 §3.8, §3.10; 02 §3.13): read the kit; create chip keys; optionally prove the password; send `RecoveryHello`; replay the device list from genesis; open the request. The waiting period is 24 hours with a password proof, else `T_kit` = 48 hours (D-22). Every device of the user is notified and can cancel. After the end time: a master password (decision 7), a new kit, generation `n+1`, the `recovery_reset`, adoption and fences for the personal vaults. The account ends with one device.
- The core never stores `RKS`. If the app quits during the waiting period, the user types the kit again.

### 4.6 Local and quick unlock

The record is refreshed at every online unlock and password change (02 §3.8) and opened only when the online attempt got no answer from the server (02 §3.9). The window `W` is 14 days by default (02 §2.9).

| System | Protector (07 §3.5) | Guess limit | Tier label |
|---|---|---|---|
| macOS | `chip_hpke` with a Secure Enclave `LK` behind user presence (Touch ID, or the login password) | One user-presence check, then offline Argon2id | B |
| Windows | `chip_hpke` with a Platform Crypto Provider `LK`, no access control (P-03 (a)). `tpm_sealed` stays off until the TBS test passes (07 §3.5; WP8) | None after one use of `LK` by any process of the user, then offline Argon2id | B, with the limit shown in settings |
| Linux | `tpm_sealed` with the DA guard (07 §3.5, step 3) | The TPM lockout, one failure short | B; C when the DA settings are weak (07 §3.10) |
| Any, tier C | OS keystore (07 §3.11) | None against a reader of the keystore | C |

Quick unlock (macOS only) keeps the account key sealed to `BK` in locked memory while Arg is locked. It is off by default, and switching it on shows 02 §3.10's costs.

### 4.7 Push and notifications

- While a session is live, the app keeps one push stream to the server (Server-Sent Events; DECISIONS.md M2-13).
- A push message names only what changed: device list, wraps, a vault, an enrollment or recovery request. The core then refreshes and verifies.
- A push is never trusted, and a missed one only delays the refresh.
- The notices of 06 §3.15 come from verified statements, never from the push itself.
- New-device logins (02 §4.5) are the one server-reported notice, labelled as such.

### 4.8 Export and account deletion

- **Export** (05 §3.17): the core writes the file chosen in the system dialog. It needs a fresh password and carries a warning that the file is unencrypted. The drill (§8.3) allows canaries only in that file.
- **Deletion** (06 §3.17) for a personal account:
  - offer an export first;
  - remove the other devices;
  - submit step-up `0x0006`;
  - wipe.

  With no organizations in M2, the server deletes the device list as well (06 §3.17, "What is kept").

### 4.9 Memory controls (M-09)

| Control | macOS | Windows | Linux |
|---|---|---|---|
| Key pages locked against swap | `mlock` on the arena holding keys | `VirtualLock` | `mlock` |
| No core dumps | `RLIMIT_CORE` = 0 | Process excluded from Windows Error Reporting dumps | `RLIMIT_CORE` = 0 and `PR_SET_DUMPABLE` = 0 |
| Debugger refusal, release builds only | `PT_DENY_ATTACH` | Not attempted; it only deters an administrator (plan §7) | `PR_SET_DUMPABLE` = 0 covers ptrace by other users' processes |

The lock scan (M-09) gains a check that a failed `mlock` is reported in settings, not ignored.

## 5. Command API additions

The webview stays untrusted. No command returns a key, the kit after sign-up, `KEK_mp`, a SAS commitment or a nonce.

| Command | State | Returns |
|---|---|---|
| `devices()` | Unlocked | Each device: name, tier and reasons, fingerprint, added by, added at, this device |
| `remove_device(id, reason, used_unlocked)` | Unlocked | The introduced set first, for confirmation; then the outcome |
| `enroll_begin()`, `enroll_status()`, `enroll_enter_code(digits)`, `enroll_cancel()` | New device | Progress; the SAS check result |
| `approve_requests()`, `approve_begin(id)`, `approve_confirm(id)` | Unlocked | Requests with tier and server-reported details; the six digits to show |
| `change_password(old, new)` | Unlocked | Outcome |
| `replace_kit()`, `replace_kit_confirm(groups)` | Unlocked | The new kit text, once |
| `recover_begin(kit_text)`, `recover_status()`, `recover_finish(new_password)`, `recover_cancel()` | No account on this device | End time; outcome |
| `cancel_recovery(id)` | Unlocked | Outcome |
| `local_unlock_settings()`, `set_offline_window(days)`, `set_quick_unlock(on)` | Unlocked | Current values and the guess limit for this device |
| `export()`, `delete_account()` | Unlocked, fresh password | Summary; outcome |
| `notices()` | Unlocked | Verified notices (06 §3.15) |

`unlock(pw)` keeps its name and picks online, local or quick unlock by 02 §3.9's rule.

## 6. Server

**Transport.** TLS 1.3 through rustls. On your LAN the certificate comes from a development certificate authority that `deploy/` creates and the app trusts only in development builds. Whether to pin the API host's TLS key is OQ-59 and stays open; the protocol does not depend on TLS for authenticity (02 §5.4).

**New endpoints** (bodies Arg-encoded, as in M1):

| Endpoint | Purpose | Spec |
|---|---|---|
| `POST /v1/session/refresh` | Epoch refresh, step-up `0x0003` | 02 §3.4 |
| `POST /v1/stepup/nonce` | Single-use request nonce | 02 §3.5 |
| `POST /v1/enroll/request`, `GET /v1/enroll/{id}`, `POST /v1/enroll/{id}/{message}` | Request, offer, SAS messages, possession, handover; relayed only between the pending session and the user's devices | 06 §3.4; 06 §4.2 |
| `POST /v1/devices/{user}/append` | Device-list compare-and-swap: `add_device`, `remove_device`, `replace_recovery_kit`, with generations and wraps | 03 §4.2; 01 §4 |
| `POST /v1/register/stage`, `/commit` | Staged re-registration and its commit with a generation (`0x0001`, `0x0002`) | 02 §3.6–3.7 |
| `POST /v1/wraps/request` | Wrap request, forwarded to the user's devices | 06 §3.4.7 |
| `POST /v1/recovery/hello`, `/open`, `/cancel`, `/commit` | Recovery session and request; commit `0x0008` | 02 §3.13; 06 §3.8, §3.10 |
| `POST /v1/account/delete` | Step-up `0x0006` | 06 §3.17 |
| `GET /v1/push` | Server-Sent Events stream (amended in WP3, DECISIONS.md M2-13; designed as a WebSocket); the request carries the session MAC | §4.7 |

**Storage.** M1's tables, plus sessions and epochs, used nonces, enrollment requests and their messages (30 minutes), handovers (fetched plus 24 hours), recovery requests and statements, and notification outbox rows. Sessions move from memory to PostgreSQL.

**Rate limits.** 02 §4.3's B1 to B7 and 06 §4.2's budgets:
- kit hellos: 5 per 24 hours per account;
- recovery opens: 3 per 30 days;
- SAS runs: 3 per 24 hours;
- enrollment requests: 3 open per account.

These are in PostgreSQL, so they survive a restart.

**Notifications.** An outbox table, sent by a worker. Push goes to the user's live connections. Email goes through an interface with two senders: a log sender for development, and SMTP for when a provider is chosen (decision 3).

**Server keys.** Still from a file, behind an interface that a KMS backend can implement later. `DEPLOYMENT_ID` and the pinned keys stay development values until the cloud deployment (OQ-58).

**Operations.**
- Health and readiness endpoints.
- Metrics in Prometheus format, served on a separate port bound to loopback.
- JSON logs with an allow-list of fields, checked by the drill.

**As built in WP3.**
- Sessions, step-up nonces, rate-limit events and the outbox are PostgreSQL tables. Session keys are stored sealed (XChaCha20-Poly1305 under a key derived from the server key file, bound to the session id and epoch), so a copy of the database alone cannot authenticate requests.
- Login challenges (120 s) and OPAQUE states waiting for KE3 (60 s) stay in memory: a restart drops only logins in progress.
- Rate-limit checks run in one transaction under PostgreSQL advisory locks on every counter involved, so concurrent requests, or several server processes, cannot overshoot a budget. B8 and the 06 §4.2 budgets are defined and get counted by the work packages that add their endpoints.
- A step-up travels in the `arg-step-up` header as hex of `Encode(StepUp)`, beside the request MAC. A refresh before the epoch is 6 hours old answers `RateLimited`; the session's 7-day total never grows.
- Alerts: a successful `pending_device` login, B4's third failed new-device login of the day, and B3's fifth failure of one enrolled device each queue a push and a mail, the failure kinds at most once a day. The app lists them with `GET /v1/alerts`. "Approximate location" is the client's /24 or /48 network block; there is no geolocation database.
- `GET /healthz` and `GET /readyz` exist. Metrics and JSON logs move to WP12 with the deployable server.
- TLS 1.3 only, through rustls with the AWS-LC provider, behind the crate feature `tls` (on by default). Without a certificate the binary still serves plain HTTP on loopback only, as in M1.

**As built in WP4.**
- Device lists replay past the genesis in the shared crate (`arg_proto::logs::DeviceList`): `add_device`, `remove_device`, `account_key_generation` and `replace_recovery_kit`, with 01's checks V-1 to V-6, the cover rules of 01 §3.5 and the checks of 01 §2.7 for kind `0x0001` wraps. The client, the server's commit and the server's vault append all run it; the vault log reads generations and exposure events from it instead of M1's single-generation stand-in. `recovery_designation`, `recovery_reset` and `device_activation` stop a replay with `InvalidTransition` until M4, WP7 and M6 build them.
- Generations in WP4 come only from re-registration: `change_password` (`0x0001`) and `reregister` (`0x0002`). `POST /v1/register/stage` starts the registration in a `full` session within B8, and `POST /v1/register/commit` takes the generation entry and one wrap per active device; the server requires a wrap for every active device. `POST /v1/devices/{user}/append` and manual rotation wait for WP5 and WP6, because a generation with an exposure reason must rotate the personal vault keys (05 §3.11), which is WP6's work (DECISIONS.md M2-15).
- After the commit the server ends every session of the account, the initiating device's own included (02 §3.4, item 5), so that device logs in again with the new password: one more Argon2id run. The personal vault key is then re-wrapped as an ordinary vault write that names the new list head (05 §3.11, items 2 and 3), and the cache key file is sealed under the new generation.
- Older generations open down the chain (01 §3.3) for the vault's owner wrap and the cache key file.
- A device that finds only an older generation's wrap sends `POST /v1/wraps/request`, which the server forwards as a `Wraps` push, and stays locked with `AwaitingWrap` (M2-15). `Core::answer_wrap_request` seals the current generation to the requester and stores it with `POST /v1/wraps`; acting on the push comes with WP6's push handling.
- `key_wraps` gains a `generation` column, so a re-registration deletes the wraps under the old `KEK_mp`.

**As built in WP5.**
- The enrollment relay is `POST /v1/enroll/request` (S1, from the `pending_device` session, bound to it by 02 §3.3, item 3), `GET /v1/enroll` (the open requests, for an approver), `GET /v1/enroll/{request}`, and `POST /v1/enroll/{request}/offer`, `/reveal`, `/possession` and `/cancel`. The server keeps the order S1, S2, S3, counts a SAS run at the first offer (3 per 24 hours), lets only the first approver send re-offers, and voids the possession signature at each re-offer. Rows live in an `enrollments` table for the pending session's 30 minutes, and a stored handover for 24 hours after approval.
- `POST /v1/devices/{user}/append` exists for `add_device` only, with step-up `0x0009`. One request carries the entry, the new device's kind `0x0001` wrap and the handover, all naming the new head, so the server stores them in one transaction. Only then does it upgrade the pending session to `full` and add the device to its login table. A stale head answers `conflict` with the newer entries; the approver replays, rechecks the request and re-offers (06 §3.4.4, step 2).
- Core commands: `enroll_begin(email, password)`, `enroll_status()`, `enroll_enter_code(digits)`, `enroll_cancel()` on the new device; `approve_requests()`, `approve_begin(id, password)`, `approve_status(id)`, `approve_confirm(id)`, `approve_cancel(id)` on the approver. Each returns at once with the run's progress; the app polls or acts on an `Enrollment` push (WP6). The new phase `Pending` holds `KEK_mp` for at most 30 minutes; locking ends the run.
- The approver's fresh password (06 §3.4.2, step 1) is a new login at `approve_begin`, which also satisfies step-up `0x0009`'s five-minute freshness rule. A run slower than that ends with `StepUpRequired` and starts again.
- The tier shown is derived from `key_storage` only (B for a chip, C for a keystore). M2 clients send no attestation, and none is verified before M6.
- 06 vectors: items 2 to 5 (`enrollment-request`, `enrollment-qr`, `approval-offer`, `sas`, `enrollment-handover`). Item 9's enrollment trace moves to WP10 with the other traces.

**As built in WP6.**
- `POST /v1/devices/{user}/append` also takes `remove_device`, in a `full` session with no step-up (a removal is never blocked, 03 §3.7.4). In the transaction that stores it, the server marks T inactive in its login table, deletes every wrap to T and ends the enrollment runs T approves. After the commit it closes T's push streams.
- T's sessions are kept as husks for 10 minutes. Every request on them is answered `DeviceNotActive`, except reading T's own device list, so that T can verify its removal before wiping (02 §3.2, C5). A re-registration ends the user's other sessions but keeps these husks.
- `POST /v1/register/commit` accepts reason `device_removed` while the list holds an uncovered removal.
- Vault logs accept a fence `notice` whose only subject is the owner. Every entry's signer must be active in the owner's list at the newest head the log has named, so a removed device is fenced once an entry names its removal (00 §8.6).
- Core commands:
  - `devices()`;
  - `removal_preview(id)`, which lists I(T) and whether the kit came from it;
  - `remove_device(id, reason, used_unlocked, password, new_password)`, which returns the removed devices, whether the generation and vault-key rotation committed, and for "lost" and "compromised" the exposed item ids;
  - `push_request()` and `on_push(data)`: the app holds the stream open, and each event or the stream's end prompts a vault sync, a check of the device's own list, and an answer to a wrap request.
- A new `Wiped` phase shows who removed the device and when, and survives a restart through a `removed` file in the data directory. Sign-up and enrollment start over from it.
- A removal left uncovered (self-removal, a failed rotation, or a kit that must first be replaced) is covered at the next password entry on an active device. `Status.rotation_pending` shows it until then.
- Timing test on loopback: T wiped itself 144 ms after `remove_device` began; the whole removal, including the re-registration, took 532 ms.

**As built in WP7.**
- Kit replacement is a `replace_recovery_kit` entry with generation `n+1`, sent through `POST /v1/devices/{user}/append` with step-up `0x000A`. Its reason is `device_removed` while the list holds an uncovered removal, else `recovery_kit_replaced`, so a replacement also covers a removal that needed a new kit (M2-17 (a)).
- Recovery session routes (02 §3.13): `POST /v1/recovery/hello`, `/nonce`, `/open`, `/cancel` (by the kit), `/stage` and `/commit`, and `GET /v1/recovery` (the request's state and end time) and `/v1/recovery/list` (U's device list). In a `full` session, `GET /v1/recovery/requests` lists U's requests and `POST /v1/recovery/requests/cancel` takes a cancel signed by the device.
- The server keeps sessions in `recovery_sessions` and requests in `recoveries` (state open, cancelled or committed, end time, the open and the cancel). A record staged in a recovery session carries the candidate key, so a normal re-registration never commits it and a recovery commits only its own.
- The commit runs 06 §3.10, step 7 in one transaction: the `recovery_reset` entry, N's kind `0x0001` wrap, the new login record, every other device inactive and every older wrap deleted, the request committed, and the session upgraded to `full`. Other sessions become husks, as in WP6. N then adopts the personal vault, fences the old devices and rotates the vault key.
- A device that finds a `recovery_reset` in its list wipes itself; the `Wiped` phase then says the account was recovered with the kit.
- Core commands:
  - `replace_kit()`, `replace_kit_challenge()` and `replace_kit_confirm(groups, password)`;
  - `recover_begin(kit_text, password)`, where the password is optional and shortens the wait to 24 hours; `recover_status()`; `recover_kit()`, `recover_kit_challenge()` and `recover_confirm_kit(groups)` for the new kit; `recover_finish(new_password)`; `recover_cancel()`;
  - `recovery_requests()` and `cancel_recovery(id, password)` on an unlocked device.
- A new `Recovering` phase holds the request. A restart continues it from a `recovering.arg` file that keeps N's chip key references and the request id; the kit must be entered again.
- Vectors: 02 item 8 (`recovery-session`), 06 items 6 and 7 for the kit path (`recovery-hello`, `recovery-statements`). The server's H1 nonce rule and its rule for recovery calls are functions in `arg_proto::lifecycle`, so the vectors run the server's own checks.

**As built in WP8.**
- The record (02 §2.7) lives in `local-unlock.arg`, its failure counter in `local-unlock.failures`, and the window and the quick-unlock switch in `local-unlock.settings`. It is written after every online unlock, password change, re-registration and recovery, and after sign-up. Its generation follows the device list: a newer generation seen at sync or push destroys an older record, and the next online unlock writes a new one.
- `unlock(pw)` opens the record only after `Unreachable` or `Server(Unavailable)`. The result is the `Unlocked` phase with `Status.offline`: the session has no server keys, every server call answers `Unreachable`, and edits wait in the queue until an online unlock.
- Protectors, chosen by the device's key storage: `chip_hpke` with an `LK` named `arg-{device}-lk-{record}` (Secure Enclave behind `.biometryCurrentSet` or `.userPresence`; Platform Crypto Provider on Windows); `tpm_sealed` on Linux, a sealed object under the SRK in a salted session, with the DA guard read before each unseal; the OS keystore at tier C. `tpm_sealed` stays off on Windows, as §4.6 says.
- `local_unlock_settings()` returns the window, whether a record exists, the guess limit (`TpmLockout`, `PresenceThenOffline`, `ChipThenOffline` or `None`), whether that limit makes local unlock tier C (weak DA settings or a keystore), and whether quick unlock is on and possible. `set_offline_window(0)` destroys the record.
- Quick unlock: locking seals the account key to a new `BK` behind user presence, in memory. `quick_unlock()` opens it once; `lock_with_password()`, quitting, a new generation and switching it off discard the box and delete its `BK`.
- Platform: `Backend` gains `seal`, `unseal` and `da_settings`; the software TPM simulates them with a lockout counter, so the core's tests cover `tpm_sealed` and the DA guard. `Error` gains `AuthFailed` (wrong authorization, or a failed Touch ID check) and `LockedOut`.
- Tests: `tests/local.rs` (5 tests), the offline queue in `tests/vault.rs`, the lock scan after local and quick unlock with the box held, and the no-plaintext drill with an offline unlock, an offline edit, a quick unlock and the password as a canary. On this Mac, `tests/macos.rs` creates `LK` and `BK` in the Secure Enclave and seals to them without a prompt. A further test opens with `LK` and needs a person to approve and cancel the Touch ID prompts. It is ignored unless `ARG_TEST_PRESENCE=1` is set.
- Vectors: 02 items 6 and 7 (`local-unlock-kdf`, `local-unlock-record`, `window-decisions`, `quick-unlock`).

**As built in WP9.**
- `export(password, path)` checks the password with a fresh login, pulls the vault, and writes the live items at their current versions to the path the user chose. The file uses Bitwarden's JSON layout, with Arg's details (every tag, URL match rules, field kinds, item kind) under `arg`; `docs/EXPORT_FORMAT.md` documents it. Arg's Bitwarden JSON import reads `arg`, so an export imports back without loss. The file is readable by the user only (mode 0600 on macOS and Linux). Export needs the server and answers `Unreachable` after a local unlock.
- `delete_account(password)`, after a fresh login: removes every other device with reason `retired` and no rotation, then sends step-up `0x0006` to `POST /v1/account/delete`. The server refuses with `Conflict` while another device is active; the client then removes the newcomer and tries again.
- In one transaction the server deletes the account's sessions, OPAQUE and staged records, email, wraps, personal vault logs and blobs, recovery sessions and requests, enrollment runs, queued notifications, sign-up codes, device rows, failure counts, the `(signer, counter)` records of its keys, the rate events keyed by the user, and the device list. Then it closes the account's push streams. Rate events keyed by network stay until their windows pass.
- The deleting device erases its keys, local-unlock record and settings, cache and profile, and returns to the no-account phase without a removal record. A wipe now also deletes the local-unlock settings.
- A removed device that had not verified its removal before the deletion cannot do so afterwards, because the list is gone. It keeps its encrypted cache, and no password opens it again (06 section 3.17, step 6).
- Tests: `tests/export_delete.rs` (the export's layout and a lossless round trip into a second account; deletion with a second device, after which every table but `rate_events` is empty and the address can sign up again). The no-plaintext drill now exports (the file holds the live items' canaries and nothing older) and deletes the account, after which the profile holds only the app's settings and the database no account rows.

**As built in WP10.**
- `tests/hostile.rs` runs every row of section 8.2. The hostile transport (`tests/common`) rewrites, withholds or replays the server's answers by path; it rewrites a request only for the hello, because session requests carry a MAC that a hostile server would simply not check. The hostile server is the real one with its database edited by the test: it stores a substituted request hash, keeps a removed device's session and wraps, or ends a waiting period at once.
- Results by row:
  1. A substituted `enc_pk` in an `add_device` entry gives `BadSignature`. A password change stops before it writes anything, so no wrap or entry is added.
  2. A request relayed to E with another key gives `EnrollmentMismatch` on N (E's offer names a request N never made). An offer relayed to N with another approver key gives `SasMismatch`, because the code covers the offer.
  3. A's wrap served to B gives `WrongRecipient`, and B's wrap with a changed signature gives `BadSignature`. B's handover replayed into N's run gives `EnrollmentMismatch`.
  4. and 5. After a kit replacement (generation 2, the password unchanged), the server serves the old list and A's kept generation-1 wrap, or the current list without its newest entry. Unlock gives `RolledBack`, and the local copy is left as it was. A vault head older than the handover's pin gives `RolledBack` on N.
  6. B, never told of T's `add_device`, unlocks and lists two devices while A lists three (OQ-11, decision 4).
  7. The server removes T but keeps its session and its generation-1 wrap, and serves T a list without the removal. No generation-2 wrap exists for T, and T's sync stops with `Pending` (the vault entries name a list head it was never served). T reads nothing written after the removal.
  8. The server ends the recovery waiting period at once, and the recovery commits; nothing on the client stops it (residual risk 7).
  9. A hello with a changed kit signature: the server refuses it with `Integrity`. A recovery open with a changed signature: A drops it from its list. A reset with a changed signature: A's sync gives `BadSignature` and A does not wipe; served intact, A verifies it and wipes.
- Fix found by row 4: a cache key file sealed under a newer generation than the account key just opened was treated as unreadable. The device deleted its cache, including its pins and any unsent edits, and rebuilt it from what the server served. Only a later check stopped the unlock, with `Pending`. Spec 05 section 3.13 (Opening, step 1) already refuses such a file. Unlock now answers `RolledBack` and changes nothing (M2-21 (c)).
- An old list served while the newest wrap names a newer head gives `Pending` at unlock, not `RolledBack`: the pin is inside the encrypted cache, which no wrap from the served list opens. The unlock still fails closed.
- Fuzz targets `lifecycle` (enrollment and recovery messages, the QR text), `local_unlock` (the record and its parts) and `push` (the binary message and an event's hex data, through the core's own parser). Their seeds come from the 06 and 02 vectors; the push seeds are built by hand, and a test checks that they decode.
- Vectors: `03-logs/code-fields.json` (item 13 for the code fields M2 reaches: 13 `Malformed` cases), `05-vault/export.json` (item 10 for the owner's own items) and eight more `vault-log-replay` cases (fence notices, and the owner's removed device before and after its fence). Moved to a later work package (M2-21 (g)): 03 items 3 and 10, 05 item 9, and 06 item 9's enrollment, revocation and kit-recovery traces.

## 7. Platform work and machines

| System | M2 work | Who runs it |
|---|---|---|
| macOS | Secure Enclave `LK` and `BK`, key deletion, memory controls | Tested on this Mac |
| Windows | PCP `LK`, key deletion, lock events (`WTSRegisterSessionNotification`, `WM_POWERBROADCAST`), memory controls | CI builds, lints and tests with software keys and PostgreSQL (M-11). Your PC runs the cross-machine drills (decision 9) |
| Linux | `tpm_sealed` protector with the DA guard, key deletion, logind lock events, memory controls | CI against swtpm. No real TPM machine (M-07) |

**Cross-machine drills (your PC and this Mac, on your LAN):**
1. Enroll the PC from the Mac.
2. Remove it.
3. Recover with the kit on the PC.
4. Unlock locally on the PC with the network off.

A kit like WP8's builds and runs them there.

## 8. Testing

### 8.1 Spec vectors

The vectors M1 deferred, limited to what personal accounts reach:

| File | Vectors in M2 |
|---|---|
| 01 §6.3 | Account-key chain, generation 2, rotation cover, removed-device `Unauthorized` |
| 02 §6.2 | Items 6 to 8: local-unlock KDF and record, window decisions, quick unlock, recovery session |
| 03 §6.3 | Item 3 (device-list replay), item 10 (fork evidence, fingerprint, rollback), item 13 (code fields) |
| 05 §6.3 | Fences and adoption for personal vaults; export |
| 06 §6.3 | Items 2 to 7 for the kit path and SAS mode; item 9's traces for enrollment, revocation and kit recovery |

Organization, roster, designee, grant and emergency cases wait for M4 and later. Every file has the negative cases of 00 §11, rule 6.

### 8.2 Malicious-server suite (exit criterion)

The suite has two parts:
- **a hostile transport** in the `arg-core` test harness, which rewrites, drops, replays or reorders server answers;
- **a hostile mode of the test server**, which signs nothing (it holds no user keys) but stores and serves whatever the attack needs.

| Attack | Expected result |
|---|---|
| Substituted key in a served device-list entry | Signature or chain failure (03 §3.1); nothing is sealed to the key |
| Substituted keys in a relayed enrollment request or offer | `EnrollmentMismatch` on E or N (06 §3.4.2, §3.4.4) |
| A wrap or handover the server made or replayed | Rejected by the signer and context checks (01 §2.7; 00 §7.4) |
| Device list, generation or vault head older than a pinned one | `RolledBack` (03 §3.1; 05) |
| New list entries or a new generation withheld from a device that has seen them | Detected against its pins |
| The same, withheld from a device that has not | Not detectable for a personal account (OQ-11): recorded as a residual risk with a test that documents it (decision 4) |
| Removed device T still served after the removal | T cannot open generation `n+1` or anything written after it; deletion itself is unverifiable (06 §3.5) |
| Recovery waiting period cut short | Residual risk 7: the waiting period rests on the server alone (06 §4.3); the test documents it |
| A forged `RecoveryHello`, open or reset | Rejected (02 §3.13, H1–H4; 06 §3.10) |

### 8.3 Drills

- **No plaintext on disk** (M1 §8.5): extended to a second device, local unlock, quick unlock, recovery and deletion. It runs on all three systems in CI (M-11) and on this Mac with the Secure Enclave. Only the export file may hold canaries.
- **Recovery** (exit criterion):
  1. Sign up on device A and write items.
  2. Lose A.
  3. Recover with the kit on N, which has new chip keys.
  4. Check the items, the single device, the new kit and the new generation.
  5. Bring A back online and check that it wipes.
- **Revocation timing** (exit criterion): as in §1, with the time recorded in the M2 report.

### 8.4 Fuzzing and lock scan

- New fuzz targets: enrollment and recovery messages, the local-unlock record, push messages.
- The lock scan extends to local unlock, quick unlock and the pending state.

### 8.5 Every work package

As in M1 §8.7: fmt, clippy on macOS with the Windows and Linux cross-checks, tests, deny and vet. CI runs once the private remote exists (M-10).

## 9. Work packages, in order

| WP | Content | Done when |
|---|---|---|
| 1 | Spec v0.3: the M1 notes, this design's decisions, OQ answers; the formats M2 adds marked provisional until the external review (decision 8) | v0.3 written and its changes listed in `docs/spec/CHANGES.md` |
| 2 | Carried hardening: memory controls (§4.9), redacting `Debug`, Windows drill in CI (M-11), Windows and Linux lock events | Lock scan and drill pass here; CI jobs written |
| 3 | Server: TLS, sessions in PostgreSQL, refresh, step-up, push, outbox, rate limits, new-device alerts | Server tests pass against PostgreSQL |
| 4 | Generations: chain walk, rotation, re-registration, password change, wrap requests | 01 vectors; password-change tests pass |
| 5 | Enrollment in SAS mode, both roles | Two cores enroll against the server; 06 items 2 to 5 pass |
| 6 | Revocation, fences, wipe | Revocation tests pass, including the timing test |
| 7 | Recovery Kit replacement and recovery | Recovery drill passes headless; 02 item 8 and 06 items 6 and 7 pass |
| 8 | Local and quick unlock, all three protectors | 02 items 6 and 7 pass; Secure Enclave tests pass here |
| 9 | Export and account deletion | Drill passes with export and deletion |
| 10 | Malicious-server suite; remaining vectors; new fuzz targets | §8.2 passes |
| 11 | Desktop app: commands and screens for §5; self-test extended | The app runs on this Mac; self-test and smoke test pass |
| 12 | Deployable server (`deploy/`) and runs that need you: the cross-machine drills with your PC (§7) | Results recorded in `docs/m2/REPORT.md` |
| 13 | M2 report | Then stop for your review |

**Screens in WP11:**
- devices, with tier, fingerprint and remove;
- add a device (new device and approver);
- change password;
- replace the Recovery Kit;
- recover with the kit;
- offline and quick-unlock settings;
- export;
- delete account;
- notices.

**As built in WP11.**
- **Commands:** `apps/desktop/src/account.rs` adds 33 commands, all in `capabilities/main.json`. Beyond the table in §5 they are the steps the core's flows need: `removal_preview`, `approve_status`, `approve_cancel`, `replace_kit_challenge`, `recover_kit`, `recover_kit_challenge`, `recover_confirm_kit`, `quick_unlock`, `lock_with_password` and `print_kit` (prints only the kit sheet, while recovering or unlocked). Commands that need a fresh password take it as an argument (`remove_device`, `approve_begin`, `replace_kit_confirm`, `cancel_recovery`, `export`, `delete_account`). `export` opens the system's save dialog from Rust, as `import` does. DECISIONS.md M2-22.
- **Notices:** the core had no `notices()`; WP11 adds it (`crates/arg-core/src/notices.rs`). It reads the verified device list (devices added and removed, kit replacements, recovery resets, generations), the recovery requests whose open verifies, and the server's alerts (`GET /v1/alerts`), which are labelled server-reported. An open recovery request, and a kit replacement made by another device after this one joined, are prominent. A test in `crates/arg-core/tests/revoke.rs` covers it.
- **Push:** the app holds one Server-Sent Events stream (`GET /v1/push`, M2-13) while unlocked online (`src/push.rs`). It opens the stream under the core's lock, so the request's sequence number goes first, and passes each event and the stream's end to `on_push`. The page sees the result through its 2-second `status` poll; it asks for notices every 60 seconds to show a banner for prominent ones.
- **Screens:** a start screen on a device with no account (create an account, add this device, recover with the kit; also after a wipe); Devices (tier, fingerprint, who added each, Remove with the preview, Add a device as approver); Notices; Account (change password, replace kit, export, delete); offline window and Touch ID unlock in Settings; Touch ID on the unlock screen and "Lock, password next time".
- **Self-test:** 59 checks, 9 more than before: nine M2 commands reach the core from the main window and get the core's own refusal on an empty profile; `change_password` and `export` carry the test password, so the echo check covers them. The negative control still fails exactly its 5 checks.
- **Smoke test:** `scripts/dev-desktop.sh --smoke` also opens the push stream and receives an event, then lists devices and notices, reads the offline settings, changes the password, exports and deletes the account, all over the app's own transport. The script now starts PostgreSQL with `LC_ALL=C`, as the CI script does.
- **Removal after another device's new generation:** the removal is appended, then the core answers `Conflict` because this device has not opened the newest generation; the rotation finishes at the next unlock with the password (WP6's `rotation_pending`). The app shows a banner for it.

**As built in WP12.**
- **Log:** one JSON object per line on standard error. The allow-list is the type `Field` in `crates/arg-server/src/log.rs`: a field exists only as a variant with a typed value, so no email, id, network address, body or error text can reach the log. A database failure is logged as its class or SQLSTATE, because the message can quote stored values. `tests/ops.rs`, the no-plaintext drill and the cross-machine drill check the output.
- **Metrics:** `GET /metrics` in the Prometheus format on `ARG_METRICS_LISTEN`, which must be a loopback address: requests and durations by route template, push streams, notifications, database errors and connections. There is no new dependency.
- **Stopping:** SIGINT and SIGTERM stop accepting, end the push streams and give open requests 5 seconds.
- **Development only:** the server starts only with an `arg-dev-` deployment id, since the only mail sender writes sign-up codes down (to standard error or `ARG_DEV_MAIL_FILE`). `ARG_DEV_RECOVERY_WAIT_S` shortens the recovery waiting period for the drills.
- **App:** `src/net.rs` speaks TLS 1.3 to `https://<IP>:<port>` and trusts only the certificate authority in `ARG_SERVER_CA`; plain HTTP still reaches loopback only. Release builds refuse the development deployment as before. The breach check's client moved to `src/breach.rs`.
- **`deploy/`:** `dev-ca.sh`, `lan.sh` (serve, pack the kit, drill, rehearse), the container file, a Compose file and sample settings. The container files are written but not built, because this Mac has no container tool; the CI job `container` builds, starts and stops them.
- **Drills:** `crates/arg-server/examples/lan_drill.rs` plays both machines and compiles the app's `src/net.rs`, so it tests the app's transport without a window or a Tauri build. The kit for the PC is `scripts/hw/make-m2-kit.sh` with `scripts/hw/windows-m2.ps1`; the runbook is `docs/m2/cross-machine.md`; results go into `docs/m2/REPORT.md`. DECISIONS.md M2-23.

**As built in WP13.** Writing the report meant comparing this design and the threat model with the code. The small gaps this found were closed in the same commit (DECISIONS.md M2-24); the larger ones are listed in `docs/m2/REPORT.md` section 6.
- **Clone alert (05 §3.13, a MUST; T-DEV-06):** the core compared only vault entries with the record of what this device signed. When a copy of the device added another device, the original listed it as its own doing, without a warning. The check now sits in the one function that stores accepted statements, so device-list entries, key wraps and handovers go through it too. The alert stays after a lock, and the app's banner leads to Devices.
- **Disk drill (§8.3):** a second test covers a new device and a recovery, scanned at four stages, with the kits and passwords among the canaries.
- **Lock scan (§8.4):** it now also covers a device waiting for approval (`KEK_mp`) and a recovery (the kit's private keys).
- **Recovery on Linux (exit criterion):** no CI job ran the core's flows with TPM keys. The swtpm job now runs the recovery, enrollment and removal tests that way. It passed in the first CI run, on 2026-12-24 (`docs/m0/ci.md` section 7.1).
- **Login budgets (T-DEV-02, T-NET-03):** a test shows that guesses from an enrolled device and from new devices are counted and limited separately.

## 10. This machine

| Need | Estimate |
|---|---|
| Root workspace builds with the new dependencies (WebSocket, server TLS) | About 1 GB more than today |
| Desktop app rebuilds | Within today's `target/` |

- **Free space:** 4.6 GB at the design review; 6.2 GB after Claude deleted its build caches `spikes/tauri-shell/target` and `target/fuzz` on 2026-12-13 (M2-10). Builds stop below 3 GB (M-06).
- **Before WP3:** you free about 3 GB more (M2-10).

## 11. Decisions

Decided on 2026-12-13: you chose the recommended option of each, recorded as M2-01 to M2-11 in `docs/DECISIONS.md`.

| # | Decision | Options | Recommendation |
|---|---|---|---|
| 1 | Scope | (a) Personal accounts only; organizations and designee recovery in M4; tier A and credential activation in M6 with attestation enforcement. (b) Also tier A in M2 | (a). The plan puts organizations in M4 and attestation enforcement in M6; tier B covers M4's fill-only rule |
| 2 | Enrollment mode on desktop | (a) SAS now (six digits typed on the new device); QR with a camera when the mobile apps come. (b) QR now through a webcam: a camera dependency and a macOS camera permission, and the QR secret would pass through the untrusted webview or a native camera module. (c) Both | (a). SAS is a commit-then-reveal comparison (06 §2.4) limited to 3 runs a day. A deviation from the plan's "enrollment by QR", recorded in DECISIONS |
| 3 | Hosting, email, KMS, monitoring | (a) The server runs from this Mac on your LAN for M2's drills; cloud, email provider and KMS come when you choose a provider and confirm D-10, by M5 at the latest. (b) Choose an EU provider now and deploy a staging server in M2 | (a). Nothing in M2's exit criteria needs the cloud, and D-10 is still open |
| 4 | Freeze of a personal account's device list (OQ-11) | (a) Accept for M2: a freeze is caught only against a device's pins; propose user-scoped checkpoints to the reviewers. (b) Design user-scoped checkpoints into v0.3 now | (a). (b) adds a format before the review |
| 5 | Every rotation asks every other device for the password (OQ-08) | (a) Accept, as the spec has it. (b) Keep `KEK_mp` to avoid the prompt | (a). Rotations are rare (removal, password change, recovery, kit replacement), and keeping `KEK_mp` weakens 01's model |
| 6 | Quick unlock | (a) macOS only, offline-only as v0.2 has it; OQ-09 (keeping session keys in the box) goes to the reviewers. (b) Leave quick unlock out of M2 | (a). It is small, and the spec defines it |
| 7 | Password after recovery (OQ-28) | (a) Any password that passes the policy, including the old one; the re-registration and new generation already cut off old wraps. (b) A new password required | (a), with the screen suggesting a new one |
| 8 | Formats and the external review (M-13) | (a) M2 implements v0.3, marked provisional; no real account exists before the beta, so a change after the review costs test data, not a migration. (b) Wait for the reviewers before WP4 | (a). Reviewers are not engaged yet (D-10) |
| 9 | Your Windows PC as M2's second machine | (a) Yes: cross-machine drills on your LAN with a run kit like WP8's. (b) CI only | (a). It is the only real PCP and the only cross-OS pair available |
| 10 | Disk | (a) I delete my two build caches (1.9 GB) now and you free about 3 GB more before WP3. (b) You free about 5 GB | (a) |
| 11 | Branch and commits | (a) As M1: branch `m2`, one commit per work package, nothing pushed until the private remote exists and you say so (M-10) | (a) |
