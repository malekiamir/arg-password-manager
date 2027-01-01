# M3 report: the browser extension

Status on 2027-01-01: M3 is built and **reviewed**. You accepted M3-81 to M3-87 and decided rows 1 to 3 and 5 of section 9 as recommended (DECISIONS M3-88, M3-89). `m3` goes into `main` once CI has passed on it. The rest of this report is as it was at the review.

In one sentence: Arg fills, saves and creates logins in Chrome and Firefox, in tests on this Mac and in CI on Windows and Linux, it filled 27 of 30 real websites correctly, and no way was found for a page to get a password it should not have, but nobody outside this project has checked that, so one of the three exit criteria stays open.

## 1. Exit criteria (plan section 10, M3; DESIGN section 1)

| Criterion | Status | Evidence |
|---|---|---|
| The clickjacking and frame suite passes | **Met** | Every attack of DESIGN section 9.2 ends as its row says. The browser tests, 42 in each browser, pass in Chrome and Firefox. The suite as it was in WP12 also passed in CI on Windows and Ubuntu; the four tests that WP13 added have run on this Mac only |
| Fill works on the agreed top-sites list | **Met, with nothing to spare** | 27 of 30 sites, the number agreed, and no password in a wrong field (`TOP_SITES.md`). On 17 of the 27 Arg filled only the user name, because the password comes on a second page that needs an account. PayPal, eBay and Reddit ask whether the visitor is a robot, and wait for you to try them by hand |
| An extension-specific security review is done | **Done by me, open until outsiders report** (M3-08) | `SECURITY_REVIEW.md`: seven faults found and fixed. I also wrote the code. No outside reviewer is engaged yet (M2-27) |

## 2. Tasks carried from M2 (DESIGN section 1)

| Task | Result |
|---|---|
| The warning after 24 hours of withheld data (M2-28) | Done in WP1 |
| The specification's test cases that M2 deferred (M2-28) | Done in WP1. What is left waits for M4 and M6 (`docs/spec/vectors/README.md`) |
| The specification's notes from M2 (M2-28) | Done in WP1, v0.4. It is at v0.12 now, with a new part 08 for the extension |
| Can the app check the extension's files? (P-10 (B)) | Answered in WP13: it could, but it should not. Two other measures start with the first version in a store (`STORE_UPDATES.md`) |

## 3. What M3 produced

| WP | Commit | Content |
|---|---|---|
| Design | `d7f7948` | `docs/m3/DESIGN.md` |
| 1 | `7fe0a78` | What M2 left: the 24-hour warning, test cases, specification v0.4 |
| 2 | `8e6f037` | The encrypted channel between extension and app, and its specification |
| 3 | `5d623ec` | The core answers a browser: addresses, limits, the list of fills; a lock no longer waits for the server |
| 4 | `79bc0f8` | The helper program between browser and app, and the check of who calls |
| 5 | `a3576c2` | The extension fills in Chrome |
| 6 | `8b37929` | Logins in steps, one-time codes, forms in frames and in shadow trees |
| 7 | `d5e71a0` | Saving, updating and creating logins; the optional automatic question |
| 8 | `1f34f83` | Firefox |
| 9 | `027398b` | The attack suite, and the scans of disk and memory |
| 10 | `191561e` | Arg's own screens: connecting a browser, limits, the list of fills, running in the background |
| 11 | `5f35afa` to `d76cf12` | Windows and Linux: nine commits, with what CI showed |
| 12 | `e9e0566` | 30 real websites |
| 13 | the commit that adds this report | Security review, the note on stores, this report |

The commits up to WP10 are in the private repository. The public one starts with a cleaned copy of the state after WP10, `df6ae2e` (M3-69).

Compared with the end of M2: 510 files changed, about 70,900 lines added and 7,200 removed, documents and test cases included.

To try it with your own browser: `apps/extension/README.md`. Arg is not for real passwords yet.

## 4. Checks

**On this Mac on 2027-01-01, on the final code:**
- workspace tests against PostgreSQL: 445 passed, 0 failed, 10 ignored. They include the scan of the app's memory after a lock. The ten are parts of other tests, run by scripts of their own, or ask for your Touch ID;
- the desktop app: 22 tests passed, its self-test (74 of 74 checks), the negative control (it fails exactly its 5 planted checks) and the smoke test on the Secure Enclave;
- the extension: 27 fast tests, and 42 in the browser, in Chrome 159 and Firefox 153.9 each. After every run the browser's folder and Arg's are searched for the test's passwords and codes. None was there;
- formatting; lints with warnings as errors on macOS, and for Windows and Linux for the four crates that deal with browsers; type checks of both TypeScript parts;
- `cargo deny` and `cargo vet` on all five workspaces, and `npm audit` on both npm projects. `cargo deny` passes with one exception that does not concern Arg (section 5).

**In CI** (`docs/m0/ci.md` sections 7.2 and 7.3):
- the extension's tests in Chrome and Firefox on Windows Server 2025 and Ubuntu 24.04, on WP12's commit: passed;
- all Rust tests and the lints on macOS, Windows and Linux, last on `0a194c3` of WP11: passed. No Rust code changed between that commit and WP12's;
- all jobs together ran last for the first public commit, `df6ae2e`. The merge into `main` starts such a run.

**The daily check on `main` is red** since a new advisory for a Linux library, `zbus`. The fix is on `m3` and reaches `main` with the merge.

**Never run:** the extension on a real Windows or Linux computer; Windows 10 and 11 (CI has a Windows Server); KDE, Xfce, Cinnamon, MATE and Wayland sessions; Edge and Brave anywhere; private windows; macOS 27. Vivaldi was only started and recognised, and has not filled anything yet.

## 5. Found in the last work package, and closed

**The security review** found seven faults. All have a test that fails without the fix. The three that weakened a protection:
- **A page could use up what the browser may ask of Arg.** Where the automatic question is on, one click let a page send some 340 requests in three seconds. Arg stops a browser at 200 in ten minutes, so nothing would have filled anywhere until you had answered in Arg's window. Now at most four typed logins in 30 seconds get through.
- **Your yes to one limit lifted another one too.** A hijacked extension could have changed a login so often within the hour that the real password was gone from its history. The limit on changes now has its own question.
- **Fills kept Arg unlocked.** A hijacked extension could have put off the automatic lock while you were away. A fill now counts only if somebody touched the computer within the last minute.

**macOS 27** can keep Arg out of the folders of Chrome, Edge and Brave until you allow it. Arg now says so, and where to allow it.

**`zbus` again.** A second advisory came out on 2026-12-31. It concerns programs that offer a service on Linux's message bus, and Arg offers none. The fixed version was one day old, so Arg keeps the old one, with an exception that ends on 2027-01-22 (M3-87).

## 6. What stays in memory after a lock

The design asked for a plain statement (DESIGN section 9.4). After a lock, the scan finds no password, no key of the vault and no key that encrypts the connection with a browser. It does find what the library for that connection, `snow`, does not wipe:
- the chaining key,
- the last key of the handshake,
- the pre-shared key.

**What that means:** somebody who recorded one connection between browser and Arg, and can later read Arg's memory, could open that recording and the passwords filled in it. Both need a program on your computer that runs as you, and such a program can do worse while Arg is unlocked. You accepted that in M3-59. To change it, we would need our own copy of `snow`.

In the browser, Arg cannot wipe what JavaScript has handled: a filled password, the pasted code and the extension's key can stay in the browser's memory for a while.

## 7. Still open

| Open point | Effect today | Where I would put it |
|---|---|---|
| No outside reviewer is engaged (M2-27, M3-08) | The protocol, the formats and the extension have been checked by nobody but me | Before M4 builds sharing on these formats |
| A login can get lost if you leave a filled form for over five minutes and then send it at once (M3-79, c) | Arg does not ask whether to save it. Nothing wrong is saved | Keep it: the cure is a script that is always awake |
| A field that is too short cuts a login, and Arg does not say so | The site refuses the login | M5 |
| A save from the browser waits up to 40 seconds if the server does not answer | The popup waits | M4 or M5 |
| A removed device's list of passwords to change leaves out items whose content the server withholds | You would not change those. The app does say that something is missing | M4, with the list for shared vaults |
| The `zbus` exception ends on 2027-01-22 | The daily check fails then, as it should | I update `zbus` then |
| A published version of Arg knows no extension yet; upload keys, the job that compares what stores deliver, and the list of npm packages are missing | Only developer builds work with the extension | M5, with the stores |
| Browsers from Snap and Flatpak | They do not reach Arg | After the launch, if users ask |
| Two groups of test cases for part 07 of the specification have code but no file | The reviewers get these without an example | With the package for the reviewers |
| What M2 left for later: email, proof of the chip, real TPMs, renaming a vault (`docs/m2/REPORT.md` section 6) | Unchanged | As listed there |

What Arg cannot protect against in a browser at all is in DESIGN section 4.7. The two that matter most: a program that runs as you can copy the extension's key, and a page can read what was filled into it.

## 8. What waits for you

1. **Try it by hand:** connect Chrome or Vivaldi for the first time, where macOS asks a question; fill in Vivaldi; close Arg's window and click its icon in the Dock; lock the screen while the window is closed; and the three sites PayPal, eBay and Reddit.
2. **The run with your Windows PC,** open since M1: `docs/m1/hardware-runs.md` and `docs/m2/cross-machine.md`. Without it, nothing of Arg has ever run on a real Windows computer.

## 9. Decisions

Decided on 2027-01-01 as recommended, except row 4: no outside reviewer is engaged yet.

| # | Decision | Recommendation |
|---|---|---|
| 1 | Accept M3-81 to M3-87, the calls I made in WP13 | Accept. Worth reading first: M3-82 (what your yes to a limit allows), M3-85 (Arg does not check the extension's files itself) and M3-87 (an exception in the supply-chain check) |
| 2 | Push WP13 to `m3` | Yes. The extension job then shows the new tests on Windows and Linux too. CI stays free |
| 3 | Merge `m3` into `main` | Yes, once CI has passed on `m3`. It also turns the daily check green again |
| 4 | Outside reviewers | Engage them before M4. They need the specification, the core and the extension. This costs money and is yours to start (D-10) |
| 5 | Next milestone | M4, family sharing. I would write its design first and stop for your review, as for M3. If the reviewers come later, M4 can begin with what does not depend on the formats, at the risk of doing parts twice |

## 10. Limits of this report

- I wrote the code, the tests, the review and this report. Section 5 shows that faults were left after twelve work packages that each ended with all tests passing.
- The browser tests use made-up pages. The 30 real sites were opened once, in Chrome, from one place, and sites change.
- The two fuzz targets for the extension, `channel` and `address`, have run for two minutes each. CI's weekly long run takes them along only after the merge into `main`.
- Nobody but the tests has used the extension yet.
