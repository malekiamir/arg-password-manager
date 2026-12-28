# M0 report: feasibility and specification

Date: 2026-12-08; decisions recorded 2026-12-09. Status: **M0 work is done on this Mac; your decisions are recorded (section 5).** No exit criterion that needs Windows, Linux or a second machine has been met yet, because none of that hardware was available here.

**Update, 2026-12-24:** the first CI runs ([ci.md](ci.md), section 7.1) passed the Tauri self-test on Ubuntu 24.04 and 26.04 and on Windows Server 2025, and the Linux probe against a software TPM, where a second TPM refused the copied keys. A software TPM does not count as hardware, so the first two criteria stay open, and so does the Windows question. The rest of this report is as it was.

## 1. Exit criteria (plan section 10, M0)

| Exit criterion | Status | What exists | What is missing |
|---|---|---|---|
| A key sealed on any of the three systems opens inside the chip on each | **Not met** | macOS: the Secure Enclave opens ARG-S1 HPKE messages sealed in software (automated tests, passing). Windows and Linux: probes that seal, open in the chip and open messages from other machines, built and type-checked only. Cross-OS procedure: test X in [manual-tests.md](manual-tests.md). | One hardware session per platform, then test X |
| The copy-the-files test fails as intended on each | **Not met** | Procedures: macOS test A (copy to a second Mac), Windows W4 (`reopen`, copy to a second PC), Linux L4/L5 (`reload`), VM-clone test | Runs on real machines. The VM-clone promise is restated (P-13, adopted) |
| Windows ECDH question answered or fallback chosen | **Open** | The Windows probe answers it in step 2. [manual-tests.md](manual-tests.md) says which machines and results decide it | One run of the probe on real Windows PCs |
| Tauri go or no-go | **Partly** | macOS: go, measured (self-test passes, negative control catches the planted leaks). Windows: provisional go, not run. Linux: go only where WebKitGTK gets security updates | Runs on Windows and Linux. Ubuntu LTS on hold, Flatpak check in M1 (P-14, adopted) |
| Specification with the external reviewers | **Ready, not sent** | Protocol specification v0.1 ([spec/](../spec/)), reviewed internally twice | Your choice of reviewers and budget (D-10) |

## 2. What M0 produced

- **Specification v0.1**, files 00–07 in [docs/spec/](../spec/): conventions, key hierarchy, login and unlock, signed device lists and rosters, sharing, vault log, device lifecycle, platform keys. [OPEN_QUESTIONS.md](../spec/OPEN_QUESTIONS.md) indexes every open question: 44 decisions for you, 14 for the external reviewers, 22 engineering questions for M1.
- **Threat model**: [THREAT_MODEL.md](../THREAT_MODEL.md).
- **Research**: [docs/research/](../research/) (libraries, platforms, landscape).
- **Spikes** in [spikes/](../../spikes/). They are throwaway code (E-04):
  - `hpke-core`: ARG-S1 HPKE with the open step split so the chip computes the shared secret; RFC 9180 vectors; a cross-OS message format.
  - `macos-se`: Secure Enclave keys through a Swift shim; local unlock.
  - `windows-pcp`: probe of the Windows TPM through the Platform Crypto Provider.
  - `linux-tpm`: probe of a Linux TPM through tpm2-tss.
  - `tauri-shell`: the Tauri 2 shell with an in-app self-test of its content-security policy, IPC and permissions.
- **CI**: [.github/workflows/ci.yml](../../.github/workflows/ci.yml), dependency policy (cargo-deny, cargo-vet, and cargo-audit in CI), SBOM, Tauri self-test. See [ci.md](ci.md). It has never run on GitHub, because the project has no repository yet.
- **Proposals to change the plan**: [plan-change-proposals.md](plan-change-proposals.md), P-01 to P-15. PLAN.md and DECISIONS.md were not edited; I checked them byte for byte against the copy from before the review.

## 3. Checks run on this Mac on 2026-12-08, after all fixes

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | pass |
| `ARG_TEST_SE=1 cargo test --workspace` | 145 tests pass, including 14 that use the Secure Enclave |
| Windows probe: clippy for `x86_64-pc-windows-msvc` and `x86_64-unknown-linux-gnu`, `-D warnings` | pass |
| Linux probe: clippy for `x86_64-unknown-linux-gnu` with the stub pkg-config, as its README documents | pass |
| `cargo deny` (root and Tauri workspaces, as in CI) | pass; serde_json moved to 1.0.157, which clears RUSTSEC-2026-0649, 0650 and 0659 |
| `cargo vet check --locked` (both workspaces) | pass: 12 + 73 crates fully audited, 1 partially audited, 99 + 336 exempted |
| Tauri: debug build, then `scripts/ci/tauri-selftest.sh` | pass: self-test passes, negative control fails as intended |

Not run here: cargo-audit (not installed on this Mac; CI installs it), any Windows or Linux execution, any Touch ID step, any second machine.

## 4. How the work was checked

Two review rounds, each with independent reviewers and then skeptical verifiers who tried to refute every finding:

| | Raw findings | After merging duplicates | Fixed | Deferred to you | Rejected or refuted |
|---|---|---|---|---|---|
| Round 1 (spec 00–06, threat model, research) | 195 | 101 | 88 | 13 | 0 |
| Round 2 (spec 07, M0 notes, spikes, CI) | 98 | 79 | 74 | 4 | 0 |
| Checks of the fixes (regressions, consistency, completeness, build) | 26 | 26 | 25 | 0 | 1 refuted |

A separate pass after each fix round applied the cross-file corrections (215 in all) and kept the label, code and error registries consistent.

## 5. Decisions and what is still open

### 5.1 Taken on 2026-12-09

You adopted the recommended option of every proposal, P-01 to P-15. `docs/PLAN.md` is amended in place (see its header note), and [DECISIONS.md](../DECISIONS.md) records each decision, the new engineering decisions E-07 to E-09 and the product defaults D-13 to D-25. The ones with the most effect:

- **P-14:** Linux on Fedora and Debian stable only, for now. Ubuntu LTS is on hold; M1 checks Flatpak on the GNOME runtime, and Electron on Linux follows only if that fails and Ubuntu is required (D-11).
- **P-15:** a remote on GitHub stays private until its content has been checked for publication (E-05).
- **P-03, P-05, P-07:** the local-unlock rules, macOS key storage (E-09) and the library choices (E-08).
- **Git repository:** Arg has its own local repository; nothing is pushed.

### 5.2 Still open

1. **Hardware runs** (needed to close M0). The steps are in [manual-tests.md](manual-tests.md); each needs a person at the machine:
   - Windows: probe W1–W3 on the PCs the Windows ECDH rule asks for, then W4 (persistence and copy) on two PCs.
   - Linux: L1–L5 on a machine with a TPM 2.0, and the copy test on a second one.
   - macOS: test A (Touch ID keys, `.biometryCurrentSet`, copy to a second Mac).
   - Cross-OS: test X, in the same sessions.

   Send back the JSON reports the runs write, and I will fold them into the specification and this report.
2. **External reviewers and budget** (D-10, now including Cyber Resilience Act conformity fees), the OPAQUE audit scope (E-08), and counsel's questions (landscape.md Q-1 to Q-4 and Q-7).
3. **The other decisions in [OPEN_QUESTIONS.md](../spec/OPEN_QUESTIONS.md) section 1** that no proposal covers. They can wait for M2–M4, or for the external review.

### 5.3 Spec follow-ups for M1 (specification v0.2)

The specs were written before these decisions and still mark them as open. In v0.2:

- **02:** move section 2.2 to `opaque-ke` 5.0.0-pre.0 and redo its checks (P-07). Close questions 1, 8, 11 and 14. Correct section 5.2's insider row (P-01).
- **07:**
  - Section 3.10, item 1: weak lockout settings label only the local-unlock record (P-03 (i)), and Windows' default lockout settings count as weak (P-03 (A)).
  - Section 3.5: Windows local unlock becomes a `chip_hpke` protector with a Platform Crypto Provider `LK` (`key_storage` `0x0001`, plus an `LK` row in section 3.1).
  - Close section 6.4, questions 2, 12 and 13.
- **THREAT_MODEL.md:**
  - L-08 (P-01);
  - RR-03's list (P-09);
  - the designee hand-over, following 06 (P-11);
  - V-COPY and T-DEV-01 (P-13);
  - T-UI-05's mitigation (P-14);
  - section 11, items 1, 8, 12, 14 and 15.
- **OPEN_QUESTIONS.md and manual-tests.md:** close the decided rows and the M0 exit-checklist row that waits on P-13.

## 6. Limits of this report

- The Windows and Linux code has been compiled and linted, never executed. Expect fixes after the first hardware run.
- Nothing here has been reviewed outside this process. The specification is v0.1 and is meant to change after the external review.
- The spikes are throwaway code. M1 starts the real core from the specification, not from them.
