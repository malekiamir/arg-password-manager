# M2 report: accounts, sync and devices

Status on 2026-12-24: M2 is **reviewed**. You accepted every recommendation in section 8 (DECISIONS M2-25 to M2-30), and `m2` is merged into `main`. Work packages 1 to 13 were committed on the local branch `m2`, one commit each (M2-11). The private remote was created at the review, and `main` was first pushed to it on 2026-12-24 (M2-31). CI ran for the first time after the review. Its results are in section 4 and have changed the rows below that depended on it.

In one sentence: several devices per account work end to end on this Mac, from adding and removing devices to recovery and offline unlock, and the same tests pass in CI on Linux with a software TPM and on Windows with software keys, but the run with your Windows PC has not been done, so two of the three exit criteria are not yet shown on real Windows hardware.

## 1. Exit criteria (plan section 10, M2; DESIGN section 1)

| Criterion | Status | Evidence |
|---|---|---|
| The malicious-server suite passes for substitution, rollback and freeze | **Met** on this Mac, and in CI on Linux and Windows | Six tests cover the nine attacks of DESIGN 8.2 (`crates/arg-core/tests/hostile.rs`). Substituted keys and older data are refused. A freeze is caught by a device that has seen newer data. Two attacks cannot be stopped in this design, and their tests record that: hiding news from a device that never saw it (M2-04), and cutting the recovery waiting period short, which only the server enforces |
| Revocation takes effect within seconds online | **Met on one machine**; your LAN is pending | The server refuses a removed device in the same transaction as the removal. The device then checks the removal and wipes itself, 142 to 240 ms after the removal began, over six runs (limit 5 s). In CI: 210 ms on Linux with a software TPM, and within the limit on Windows |
| A recovery drill succeeds on each OS | **Met on all three systems**; on a real security chip only on macOS | Passes here with the Secure Enclave, and since 2026-12-24 in CI: on Linux with keys in a software TPM (swtpm), on Windows with software keys. Your PC's TPM is pending |

## 2. Tasks carried from M1 (DESIGN section 1)

| Task | Result |
|---|---|
| No-plaintext drill on Windows in CI (M-11) | Passed in the first CI run |
| Key memory locked, core dumps off, debugger refused (M-09) | Done in WP2 (`arg-secmem`, `arg-platform`). Tested on macOS and, in CI, on Linux. On Windows, CI runs the key-memory tests; the other two are built and linted only |
| Debug output that hides secrets | Done in WP2 |
| Spec vectors that M1 deferred | Mostly done: 50 files, 16 more than M1. Four groups remain (section 6) |
| Specification v0.3 | Done in WP1. What building M2 found since is listed in section 6 |
| TLS, sessions in PostgreSQL, new-device alerts, session refresh, step-up | Done in WP3 |
| System lock events on Windows and Linux | Written in WP2; built and linted only |
| The Windows run of M1 (M-12) | Pending; it fits into the same visit as M2's drills |

## 3. What M2 produced

| WP | Commit | Content |
|---|---|---|
| Design | `850a700` | `docs/m2/DESIGN.md` |
| 1 | `aa4de44` | Specification v0.3 |
| 2 | `befa0ed` | Hardening carried from M1 |
| 3 | `8bad81c` | Server: TLS 1.3, sessions in PostgreSQL, refresh, step-up, push, notifications, rate limits, new-device alerts |
| 4 | `9298f54` | Changing the account key: rotation, password change, wrap requests between devices |
| 5 | `a8abc36` | Adding a device, with a six-digit code |
| 6 | `3be5021` | Removing a device: key rotation, and the removed device wipes itself |
| 7 | `11a5d7c` | Replacing the Recovery Kit, and recovering with it |
| 8 | `a7c4418` | Offline unlock on all three systems; Touch ID unlock on macOS |
| 9 | `b8ec2ac` | Export and account deletion |
| 10 | `f9860f7` | Malicious-server suite, three fuzz targets, vectors |
| 11 | `e1617e3` | Desktop app: 33 commands and their screens |
| 12 | `7398e69` | Deployable server, cross-machine drills and the kit for your PC |
| 13 | the commit that adds this report | This report, and the gaps closed in section 5 |

Compared with `main`: 310 files changed, about 31,200 lines added and 1,300 removed, documents included.

To try it: `scripts/dev-desktop.sh` starts PostgreSQL, the server and the app on this Mac.

## 4. Checks

**Run on this Mac on 2026-12-24, on the final code:**
- workspace tests against PostgreSQL: 310 passed, 0 failed, 2 ignored. The two ignored tests write to your login keychain or ask for Touch ID, so they run only when asked;
- the lock scan: 3 tests passed;
- the desktop app: 17 tests passed, its self-test (59 of 59 checks), the negative control (it fails exactly its 5 planted checks) and the smoke test on the Secure Enclave;
- the recovery, enrollment and removal tests again with Secure Enclave keys (12 tests), and a rehearsal of the four drills over TLS;
- `cargo fmt`, and clippy with warnings denied on macOS, plus the Windows and Linux cross-checks;
- the 50 vector files, regenerated and compared byte for byte; the fuzz targets compile;
- `cargo vet` and `cargo deny` on all five workspaces, with the advisory list already on this Mac.

**In CI, on 2026-12-24, after the review** (`docs/m0/ci.md` section 7.1): the first run passed 15 of 20 jobs. The five failures were in tests, the workflow file and a missing icon file. After the fixes, all 20 jobs passed:
- Linux: all tests, recovery, enrollment and removal with keys in a software TPM, the lock scan, the clipboard, the server's container, and the app's self-test on Ubuntu 24.04 and 26.04;
- Windows Server 2025: all tests with software keys, the clipboard, and the app's self-test (59 of 59 checks, debug and release);
- the supply-chain checks and all eight fuzz targets.

**Still never run:**
- anything on a real Windows PC or real Linux hardware, so nothing with a real TPM;
- the lock events of Windows and Linux.

**Threat model.** 21 rows of its section 10 name M2 as their gate. Each has at least one test here. Not covered: the formal models, penetration tests and clones of virtual machines those rows also name; TPM lockout on real chips; signed policies, which come with M4; and the warning in the first row of section 6.

## 5. Gaps found while writing this report, and closed

I compared the design and the threat model with the code before writing this. The small gaps are fixed in WP13's commit (M2-24).

- **A bug: no warning when a copy of a device added another device.** The spec says a device must warn you when something signed with its key was not signed by it, because that means its profile was copied. The code checked only changes to the vault. A device added by the copy showed up as an ordinary notice, "added by this device". The code now checks the device list too, keeps the warning after a lock, and the app's banner leads to Devices. The new test failed before the fix and passes now. Across all core tests the warning appears only in the two that really copy a profile.
- **Four missing tests:**
  - no plaintext on disk after adding a second device and after a recovery;
  - no keys left in memory after locking while a device waits for approval, or during a recovery;
  - guesses from new devices do not use up the budget of a device that is already enrolled;
  - recovery, enrollment and removal with TPM keys on Linux (a CI step; it passed in the first run).
- **Found right after the review, fixed before the merge:** the CI fuzz job would have run only M1's five targets, not the three that WP10 added. It now takes every target in the folder. All eight ran here through the same script, for five seconds each.

## 6. Still open

| Open point | Effect today | Where I would put it |
|---|---|---|
| The warning after 24 hours of withheld data (03 §3.4; T-SRV-06) is not built | If the server holds back one change, the app stops there and refuses what follows, as it should. It does not tell the user, and may keep saying "Synced" (read from the code, not tested) | First work package of M3 |
| Four groups of vectors, deferred at your choice (M2-21 (g)): device-list replay, fork evidence, adoption, and the traces for enrollment, removal and recovery | The reviewers would get these parts of the spec without examples | The same work package, before the reviewers get the spec |
| Notes for the next spec version: M2-15 (d), M2-16 (c, d), M2-17 (b), M2-18 (a, f), M2-19 (j), M2-20 (g), M2-21 (b to d), M2-22 (d) | Spec and code differ on these points; the plan still says WebSocket (M2-13) | The same work package |
| A request with a wrong authentication code (MAC) answers `SessionExpired`, which spec v0.3 said M2 would change | The app logs in again, which is the right reaction | Keep it, and write it into the spec |
| The server cannot return the old statements a device needs to find its last signature number after losing its local database | The device skips far ahead instead, and the server refuses a number used twice | M5; the skip is safe |
| New devices send no proof of their chip, although M2-01 and DESIGN section 2 say it is stored | No device can reach tier A later without sending it then | M6, which checks the proof; correct M2-01 |
| No email is sent: only a development mailer exists | Alerts reach your devices but no inbox. The server refuses to start outside development | With the email provider (M2-03) |
| The copied-device warning ends when the app quits, and has no dismiss button | If the app is killed between rebuilding a damaged local database and its first download, it could also warn wrongly | M5 |
| Windows: whether a key is exempt from TPM lockout is not recorded | Waits for tests W1 and W6 | After the PC run |
| Linux: a TPM with an owner password, and the speed of a real TPM (OQ-84) | Untested: CI's software TPM has no owner password and is not a measure of speed | When a Linux machine with a TPM is available |
| Renaming a vault; clearing deletion markers after 30 days (optional in the spec) | Not built | M4 |

The deviations from the design are M2-12 to M2-24 in `docs/DECISIONS.md`, with reasons.

## 7. Cross-machine drills (WP12)

The runbook is `docs/m2/cross-machine.md`. The program is `crates/arg-server/examples/lan_drill.rs`: arg-core through the app's own network code, over TLS 1.3, on a throwaway account.

**Status on 2026-12-24: the run between this Mac and the Windows PC is pending.** Until it is done, two parts of the exit criteria are open: revocation within 5 seconds on the LAN, and the recovery drill on the PC's TPM through the Platform Crypto Provider.

| Drill | Rehearsal on this Mac, loopback | Mac and PC, LAN |
|---|---|---|
| 1. The second device enrolls with the six-digit code | Pass | Pending |
| 2. It is removed and wipes itself (limit 5 s) | Pass; wiped 142 to 240 ms after the removal began, over six runs | Pending |
| 3. It recovers with the Recovery Kit, and the first device wipes itself | Pass, also with both sides on the Secure Enclave | Pending |
| 4. It unlocks with the network off, edits, and syncs once back online | Pass with software keys and the network cut inside the program | Pending |
| Nothing on the second device's disk in plaintext (item password, title, master password) | Pass | Pending |
| The server's log holds only allowed fields, and no address, ID or secret | Pass | Pending |

What a rehearsal cannot show: another operating system, a TPM, a real network between the machines, and drill 4 with a real chip (on a Mac it asks for Touch ID).

## 8. Decisions

Decided on 2026-12-24: you accepted the recommendation of each (DECISIONS M2-25 to M2-30; M2-12 to M2-24 for the first row).

| # | Decision | Recommendation |
|---|---|---|
| 1 | Accept M2-12 to M2-24, the calls I made without asking | Accept. Worth reading first: M2-12 (a new crate with `unsafe` memory calls), M2-13 (push without WebSocket), M2-17 (b) (a removed device that stays locked keeps its encrypted cache) and M2-23 (c) (no network addresses in the server's log) |
| 2 | Create the private remote (M-10) | Yes, now. You adopted this at the M1 review; it needs your GitHub account. It is the biggest gap in the evidence: without it no Linux or Windows check has ever run. I push nothing until you say so |
| 3 | The PC run | One visit for both: M1's run (`docs/m1/hardware-runs.md`) and M2's drills (`docs/m2/cross-machine.md`, about 45 minutes) |
| 4 | External reviewers (D-10, M-13) | Engage them now, so that the review ends before M4 builds sharing on these formats. M-13 set this for before M2 fixed its formats; they stay provisional until then (M2-08) |
| 5 | The first three rows of section 6 | Make them the first work package of M3, so that the reviewers get a complete spec |
| 6 | Merge `m2` into `main` | After your review, as a local fast-forward |
| 7 | Next milestone | M3, the browser extension, in a new session. It needs disk space for test browsers: about 3 GB is free, and builds stop below that |

## 9. Limits of this report

- Everything marked "met" was shown on one Apple-silicon Mac or on GitHub's virtual machines, with both devices of an account on the same machine.
- The tests shorten the recovery waiting period. For a real user it is 48 hours, or 24 with the master password.
- No one outside this project has reviewed the code or the protocol.
- Section 5 shows that a requirement can be missed: I compared the code with the design's test plan and the threat model, not with every sentence of the spec.
