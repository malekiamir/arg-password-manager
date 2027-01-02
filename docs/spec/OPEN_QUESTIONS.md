# Open questions in the v0.14 specification

Index updated 2027-01-02 for spec v0.14 (v0.13 and v0.12: 2027-01-01; v0.8 to v0.11: 2026-12-28; v0.7: 2026-12-26; v0.5 and v0.6: 2026-12-25; v0.4: 2026-12-24; v0.3: 2026-12-13; v0.2: 2026-12-09; first written for the M0 review, 2026-12-08, after review round 2). It lists every question still open in 00 to 08 and in `docs/THREAT_MODEL.md` section 11. Each question appears once, under the file and section that own it; "Also raised in" names the duplicates. Resolved questions are left out, and their ids are not reused (round 2 answered OQ-60 and OQ-68). The owning section is normative; where this index and it differ, the section wins.

Tags:
- **Decision for the user:** a product or plan choice. Where a plan-change proposal exists, it is named (`docs/m0/plan-change-proposals.md`, P-nn).
- **External review:** a protocol composition or trade-off for the external cryptographic review (plan section 3.7).
- **Engineering (M1):** a measurement, test or design detail to settle during M1.

"None" in the Recommendation column means the owning section gives none.

## 1. Decisions for the user (6)

> **2026-12-09:** the 26 questions decided at the M0 review (`docs/DECISIONS.md`, P-01 to P-15) and the one decided at the M1 design review (M-03) are in section 5, and the owning sections of spec v0.2 mark them decided.
>
> **2027-01-01:** nine more were decided with the design of M4 (M4-03 to M4-15). What is left here waits for M6 or for an audit firm.

| Id | Owner | Question | Recommendation | Also raised in |
|---|---|---|---|---|
| OQ-03 | 02 section 2.2 | Should the external review or the M4 code audit cover the unaudited `opaque-ke` and `voprf` P-256 paths (budget D-10)? | None | P-07; libraries.md section 17.2, decision 8 |
| OQ-14 | 03 section 6.5, question 11 | Should businesses give invitees a reduced roster view before they join? | None | |
| OQ-17 | 03 section 6.5, question 14 | May an Owner's own approved device approve that Owner's new device under policy `0x0002`? | Keep the rule as written (another Organizer or Owner approves) | |
| OQ-30 | 06 section 6.5, question 9 | What an admin's bar does: stop sealing to the user's `UEK` and rotate, keep the bar and reword the plan, or let admins sign `remove_device`? | (a) for businesses, with (b)'s plan wording for families | |
| OQ-31 | 06 section 6.5, question 12 | Missing Organizer, for v0.2: Adults sign freshness-only checkpoints, or an Organizer-succession entry signed by a quorum of Adults? | None for v0.1; the current prompt and exits need no protocol change | THREAT_MODEL section 11, item 5 |
| OQ-32 | 06 section 6.5, question 13 | A contractor active in one business needs a second account to join another. | None | |

## 2. External review (17)

| Id | Owner | Question | Recommendation | Also raised in |
|---|---|---|---|---|
| OQ-41 | 00 section 2.3 | Arg's own compositions of standard primitives, the first targets of the external review. | Review them first (plan section 3.7) | 07 section 1.4 (its compositions; 00 section 2.3, items 4 and 7) |
| OQ-42 | 01 section 6.5, question 7 | Admin recovery with two of n (plan section 3.6, M6) is not cryptographic here and needs its own design. | Defer to M6 as a new entry type | 03 section 6.5, question 7 |
| OQ-43 | 03 section 6.5, question 7 | Designee resets let another user's device sign entries in a user's list, with the hand-over of 06 section 3.9: confirm the composition. | None | THREAT_MODEL section 11, item 10 |
| OQ-44 | 03 section 6.5, question 1 | v0.1 has no fork resolution; the only exit is a new organization or identity. | v0.2: a `fork_resolution` entry signed by a quorum of Owners, plus an explicit repin | |
| OQ-45 | 03 section 6.5, question 3 | Partitioned admins and refused fences: gossip of checkpoints, KT, or checkpoints that commit to members' device-list heads? | The smaller step (`landscape.md` G-3, Q-6), which needs a label and does not stop a server that serves admins the old head | |
| OQ-46 | 05 section 6.5, question 11 | Vault heads in checkpoints would bound freezes for readers. | None | 03 section 6.5, question 2 |
| OQ-47 | 04 section 6.5, question 5 | Until the vault log names a removal or demotion, a removed device or demoted admin can still revoke grants that predate it. | None | |
| OQ-48 | 04 section 6.5, question 10 | The plan's "hash of the sealed key" (section 3.4, step 4) is met by signing the box itself: confirm. | None | |
| OQ-49 | 05 section 6.5, question 4 | Key commitment by SHA-256 of `IK` and `VK`, or an HKDF split into encryption key and commitment as 01's `AWK` does? | None | |
| OQ-50 | 05 section 6.5, question 5 | The `IK` wrap binds the serial, not the item version: confirm this refinement of the plan's "same binding". | None | |
| OQ-51 | 06 section 6.5, question 7 | Designee round trips: the designee acts at release and again to sign the reset; letting it create `AK_(n+1)` saves one but it learns the key. | None; the current text keeps two round trips | |
| OQ-78 | 07 section 6.4, question 15 | Seal the `EnrollmentRequest`'s `EkMaterial` to E's `DK_enc`, as later activations do (07 section 3.16), so that the server never sees EK data? N would first have to learn and authenticate E's key, which changes 06's enrollment order. | None | |
| OQ-52 | THREAT_MODEL section 11, item 13 | Identity provider as a trust anchor (AB-B5): does provider binding replace the invite secret? | None; for the M6 design | |
| OQ-53 | 01 section 6.5, question 2 | Re-registration forces account-key rotation, so a server OPAQUE key change rotates every account at its next login. | None | |
| OQ-09 | 02 section 6.4, question 13 | Keep the live session's keys in the quick-unlock box behind `BK`, or keep quick unlock offline-only? | (a) Keep them behind `BK` | |
| OQ-85 | 03 section 6.5, question 18 | What proves a fork? Until v0.12 two signatures did, so one member could stop a log for everyone. Since v0.13 a valid entry and somebody else who vouches for it are needed (M4-10, M4-16). | Confirm the new rule: what does a server gain by withholding the second entry or the witness? | THREAT_MODEL T-INS-08 |
| OQ-88 | 08 section 6.5, question 1 | The channel departs from Noise's advice twice: a pre-shared key with 128 bits of entropy instead of 256, valid for 2 minutes and once; and no padding. | Confirm both; the reasons are in 08 sections 2.1 and 6.5 | |

## 3. Engineering (22)

| Id | Owner | Question | Recommendation | Also raised in |
|---|---|---|---|---|
| OQ-54 | 00 section 14 | TPM2_Sign and CNG signature formats, and ciborium and minicbor behaviour, are [unverified]. | Verify in M1. TPM2_Sign: verified against swtpm in CI on 2026-12-24. CNG waits for the Windows run (M-12) | |
| OQ-56 | 05 section 6.5, question 8 | No compaction or pruning: vault logs and account-key generations grow forever; signed snapshots are a v0.2 topic. | None | 01 section 6.5, question 6 |
| OQ-57 | 02 section 6.4, question 2 | Enable `argon2` 0.6.0's `parallel` feature after timing slow hardware? | None | |
| OQ-58 | 02 section 6.4, question 3 | Fix `DEPLOYMENT_ID` and the pinned server keys before the first real registration; retention of retired server keys is open. | None | |
| OQ-59 | 02 section 6.4, question 4 | Pin the API host's TLS key too (residual risk 6)? | None | |
| OQ-61 | 02 section 6.4, question 7 | Can an application-password access control give enclave-enforced guess limits on macOS [unverified]? | None | |
| OQ-62 | 02 section 6.4, question 9 | A native password field instead of the webview (residual risk 4). | None | |
| OQ-63 | 02 section 6.4, question 15 | No M0 test measures the TBS throttle. If the M1 test of 07 section 3.5 shows that it applies, replace the consecutive failure cap on Windows by a cap within the lockout duration; the same test checks that `DK_sig` and `DK_enc` stay usable under the throttle. | As stated there | P-03; 07 section 6.4, question 6 |
| OQ-65 | 03 section 6.5, question 9 | Plan section 4 lists a server "checkpoint signing key", which this protocol never trusts for freshness: confirm it is for audit-log checkpoints. | None | |
| OQ-66 | 04 section 6.5, question 7 | `set<VaultRequirement; 40>` caps vault requirements at 40, while the 1,024-byte `PolicyValue` would allow 53. | None | |
| OQ-67 | 06 section 6.5, question 8 | Deferred wraps make an approved device wait for one of the user's devices to come online. | None | |
| OQ-69 | 07 section 6.4, question 6 | Windows: PCP ECDH, its byte order and a Z with a leading zero byte, the KDF routes, `noDA` on PCP keys, EK and claims as a standard user, the AK's scheme hash (a SHA-1 AK needs the TBS route), `TpmProperties` through TBS and `PCP_TPM12_IDACTIVATION` as a standard user (tests W1 to W3); copy and persistence (W4); device keys during a TPM lockout (W6, lab only). The TBS throttle and sealed objects through TBS are left to an M1 test. | Tests W1 to W4 and W6, then the M1 test; no `tpm_sealed` protector on Windows until then (07 section 3.5) | |
| OQ-70 | 07 section 6.4, question 7 | Which X.509 validator accepts the TCG EK profile, and is there a vetted software MakeCredential in Rust [unverified]? | None | |
| OQ-71 | 07 section 6.4, question 8 | Linux packaging of `/dev/tpmrm0` access (plan section 7). | None | |
| OQ-72 | 07 section 6.4, question 9 | Give TPM device keys an authValue held in the keystore? | None | |
| OQ-73 | 07 section 6.4, question 10 | Contents and upkeep of the vulnerable-firmware list. | None | |
| OQ-79 | 07 section 6.4, question 16 | DA margin: a TPM2_Startup after an unclean shutdown can add one failure, so should Arg stop its guesses at counter + 2 ≥ `max_auth_fail` (the linux-tpm probe's rule) instead of counter + 1? How real TPMs count it is [unverified]. | None; 07 section 3.5 keeps counter + 1 until decided | |
| OQ-80 | 07 section 6.4, question 17 | TPMs that hold an EK template or nonce in NV: create the EK from it and let the verifier accept that template, or keep them at tier B with a reason? | None; 07 section 3.7, step 4 keeps them at tier B until decided | |
| OQ-74 | 07 section 5.3, item 6 | Does stripping the Touch ID access control from a Secure Enclave blob remove the gate? | Manual test C | |
| OQ-83 | 07 section 6.4, question 18 | After a TPM clear, PCP keys may load and fail only when used, with a code 07 section 3.18 classes as temporary; the device then never reaches key loss (07 section 3.12). | Record the codes in the Windows run (M-12) and classify them | |
| OQ-84 | 07 section 6.4, question 19 | Linux: a non-empty owner authorization, and the latency of one TPM connection and SRK per operation, are untested. | CI's swtpm run (2026-12-24) has no owner authorization and says nothing about a real TPM's speed; test on a Linux machine with a TPM | |
| OQ-90 | 08 section 6.5, question 3 | Keep the extension's channel key as plain data in its own storage, or hold it as a key that scripts cannot export? The second does not stop a program that copies the profile, and the handshake would have to leave `snow`. | Keep it as it is | |

## 4. Counts

45 open questions: 6 decisions for the user, 17 for external review, 22 for engineering. 44 more were decided: 26 at the M0 review, 1 at the M1 design review, 3 at the M2 design review, 4 during M3 and 10 with the design of M4 (section 5). Merged duplicates are listed under "Also raised in".

## 5. Decided at the M0, M1 and M2 reviews, during M3 and with the design of M4 (44)

Decided on 2026-12-09: at the M0 review, when you adopted the recommended option of every proposal P-01 to P-15, and at the M1 design review (M-01 to M-07). Ids are not reused. On 2026-12-13, at the M2 design review, you chose the recommended option of M2-04, M2-05 and M2-07, which decide three more; OQ-09 moved to the external review (M2-06). On 2026-12-24, with M3's first work package, you decided OQ-86 and OQ-87. On 2027-01-01, with the design of M4, you decided the last ten of this table.

| Id | Owner | Question | Decision |
|---|---|---|---|
| OQ-02 | 02 section 6.4, question 1 | `opaque-ke` 5.0.0-pre.0 or 4.0.1 with a dated RUSTSEC-2026-0387 exception? | 5.0.0-pre.0 with the pins of 02 section 2.2, moving to 5.0.0 when it ships (P-07, E-08) |
| OQ-04 | 02 section 6.4, question 5 | Sign off `W_max` = 30 days and `N` = 7 days, which the plan does not set. | Defaults D-13 and D-14 (P-08) |
| OQ-05 | 02 section 6.4, question 8 | Quick unlock on Windows: none in v0.1, or one of three new compositions (Hello RSA signature, `RequestDeriveSharedSecretAsync`, WebAuthn PRF)? | None on Windows in v0.1; the plan is corrected (P-03) |
| OQ-07 | 02 section 6.4, question 11 | The plan's thief row says revocation "stops password unlock outright", but local unlock continues until `W` ends: reword, or shorten `W`? | The plan is reworded to the mechanism; `W` keeps its default (P-01) |
| OQ-10 | 02 section 6.4, question 14 | Local-unlock guess limit where an administrator can reset the TPM counter, and the Mac `.userPresence` fallback. | The chip limit is claimed only where the counter cannot be reset; 07's Mac choice with disclosure (P-03 (A)) |
| OQ-12 | 03 section 6.5, question 6 | Invites use an `arg:` link instead of the plan's `https://` URL fragment, and the plan's "link and a code" split form is undefined. | An `arg:` link or a QR code in v0.1 (P-08) |
| OQ-13 | 03 section 6.5, question 10 | Sign off maximum checkpoint ages (7 days, 72 hours) and invite expiry (7 days). | Defaults D-15 and D-16 (P-08) |
| OQ-20 | 04 section 6.5, question 1 | Vault-scope device binding has no wrap kind in v0.1, so flagged vaults are shared item by item. | An explicit v0.1 cut (P-08) |
| OQ-23 | 04 section 6.5, question 9 | Sign off sharing defaults: depth 3, External lifetime 30 days, due period 7 days, queue entries on every expiry, no re-share for Restricted members. | Defaults D-17, D-18 and D-19 (P-08) |
| OQ-25 | 05 section 6.5, question 7 | Sign off retention defaults (32 versions; tombstones kept 30 days). | Default D-20 (P-08) |
| OQ-26 | 05 section 6.5, question 10 | SQLCipher (outside the suite, OpenSSL on Windows and possibly Linux) with a per-system provider, or rows encrypted with ARG-S1? | SQLCipher for v0.1 without vendored OpenSSL, reconsidered in M1 (P-07, E-08); replaced on 2026-12-10 by plain SQLite with every value sealed under `CK` (M-08; 05 section 3.13) |
| OQ-27 | 06 section 6.5, question 1 | Kit waiting period: confirm 24 hours with password proof and `T_kit` (default 48 hours) without, P-C raising either. | Default D-22 (P-08) |
| OQ-29 | 06 section 6.5, question 6 | Short authentication string of six digits, or eight? | Six digits, default D-24 (P-08) |
| OQ-33 | 07 section 6.4, question 1 | Other clients check `root_id` and the activator's signature instead of full vendor chains in logs, against plan section 3.5: confirm, or put `ek` in `DeviceRecord`? | Tier A through credential activation; `ek` stays out of `DeviceRecord` (P-02 (a)) |
| OQ-34 | 07 section 6.4, question 2 | Weak dictionary-attack settings lower a TPM device's tier, which makes most Linux TPM devices tier B or C (the software label) although device keys are noDA: keep the downgrade and redefine tier C, label only the local-unlock record, or have Arg set lockoutAuth? | Weak settings label only the local-unlock record; 07 section 3.10 is updated (P-03 (i)) |
| OQ-35 | 07 section 6.4, question 3 | MDA cannot attest app keys: show App Attest as a separate "app-attested" mark in v0.2? | Macs stay tier B; an "app-attested" mark is a later option (P-02 (a)) |
| OQ-36 | 07 section 6.4, question 4 | Accept the activator rule of 07 section 3.9, step 7? With it, a sharer's own activation counts only for its local tier, not for 04's GV-8 or SD-3, and roster tier A is only as trustworthy as an organization's Organizers, Owners and Admins (07 section 5.3, item 12). | The activator rule stands (P-02 (a)) |
| OQ-37 | 07 section 6.4, question 5 | Vendor algorithms (RSA-OAEP for RSA EKs, RSA or P-384 chains) lie outside ARG-S1 and need a DECISIONS entry. | Recorded in `docs/DECISIONS.md`, "Cryptography outside ARG-S1" (P-07) |
| OQ-38 | 07 section 6.4, question 12 | Secure Enclave key storage: CryptoKit blobs through a Swift shim, or the data-protection keychain with a provisioning profile? | The blob option (P-05 (B), E-09) |
| OQ-76 | 07 section 6.4, question 13 | Windows local unlock in v0.1: 07 section 3.5 keeps it in the OS keystore (tier C, not chip-gated as D-03 says) until an M1 test shows a TBS sealed object. Use a `chip_hpke` protector with an `LK` in the PCP, keep the keystore and amend D-03 if the test fails, or offer none until it passes? | A `chip_hpke` protector with a PCP `LK`; the TBS sealed object stays the M1 target (P-03 (a)) |
| OQ-77 | 07 section 6.4, question 14 | Plan section 3.7 names CryptoKit's HPKE on macOS and makes chip-side HPKE a review target on Windows and Linux only, but 07 section 3.2.3 uses the external-Z path on macOS too. | Arg's external-Z path on every system; CryptoKit's HPKE as a test cross-check only (P-06 (a), E-07) |
| OQ-39 | THREAT_MODEL section 11, item 8 | Extension updates arrive through browser stores, outside TUF and the two-signer rule. | The gap is named, store accounts hardened, package hashes published; (B) was looked at in M3: no check by the app, two measures for M5 instead (P-10 (A), M3-85) |
| OQ-40 | THREAT_MODEL section 11, item 12 | No test layer covers the UI command allow-list, TUF rollback and freeze, clipboard rules or zeroization on lock; add them to plan section 9? | Six rows added to plan section 9 (P-12 (a)) |
| OQ-81 | THREAT_MODEL section 11, item 15 | Tauri on Ubuntu LTS (T-UI-05): Ubuntu 24.04 and 26.04 are frozen at WebKitGTK 2.52.6 with unfixed code-execution and CSP-bypass CVEs; D-11 names "current Ubuntu LTS". Decide before 2026-12-18, when the spike's Electron trigger 2 fires. | Fedora and Debian stable only; Ubuntu through Flatpak checked in M1; Electron on Linux only if that fails and Ubuntu is required (P-14 (a), D-11) |
| OQ-55 | 01 section 6.5, question 9 | `hpke` 0.15.1 uses RustCrypto `p256`, not AWS-LC: run KD-3 to KD-5 in the Rust core with one implementation on every platform. | `hpke =0.15.1` over RustCrypto in the core on every system (P-07, E-07) |
| OQ-75 | THREAT_MODEL section 11, item 14 | Client notices for other roster changes (roles, policies, designee sets) and a summary from verified state at each unlock. | Deferred past v0.1; the plan's rule G-10 says so (P-11 (a)) |
| OQ-82 | THREAT_MODEL section 11, item 16 | Self-test in the shipped binary (T-UI-01): adopt the design of `spikes/tauri-shell/README.md` section 5.1, which ships the `--self-test` flag, `selftest.js` and a loopback probe server, or keep the self-test in a separate test build? Decide before the M1 desktop-UI work. | Ship it behind `--self-test`, as the README designs it (M-03) |
| OQ-08 | 02 section 6.4, question 12 | Every account-key rotation asks every other device for the master password, Touch ID users included, because `KEK_mp` is not retained: intended? | Intended; `KEK_mp` is not kept (M2-05) |
| OQ-11 | 03 section 6.5, question 2 | A personal account outside any organization has no checkpoint, so a freeze of its device list has no bound: add user-scoped checkpoints that only warn? | Accepted for v0.1: a freeze is caught only against a device's pins; user-scoped checkpoints go to the external review as a proposal (M2-04) |
| OQ-28 | 06 section 6.5, question 2 | Require a new password after every recovery, even when the user remembers it? | No: any password that passes the policy, the old one included (M2-07; 06 section 3.10, step 1) |
| OQ-86 | 06 section 6.5, question 14 | Device records carry no name: keep names in the user's own vault, add a field to the record, or have none? | In an item of the user's own vault, which only their devices read (M3-20). Built: 05 section 2.2, rule 8 |
| OQ-87 | 06 section 6.5, question 15 | If the answer to a recovery's last step is lost, the user must recover again and wait again: let the new device log in and read what the answer carried? | Yes, with one more server call (M3-21). Built: 06 section 3.10, "A lost answer" |
| OQ-91 | 08 section 6.5, question 4 | The automatic "save this login?" question needs a request that leaves a typed login with the app for at most 5 minutes. | Built in M3 WP7: `offer`, `offers` and `settle` (08 section 3.7), with rule E-10 |
| OQ-89 | 08 section 6.5, question 2 | How is the program that starts the helper identified on Windows and Linux? | Built in M3 WP11: by the signature and the name of its file on Windows, and on Linux by a path that only the administrator can change (08 section 3.2, item 5; M3-71) |
| OQ-01 | 01 section 6.5, question 4 | Must kit replacement, designee removal and designee exposure all rotate the account key, and should a 04 end-of-access event also rotate what the old `UEK` reached? | (a): all three rotate the account key, with no 04 event (M4-15) |
| OQ-06 | 02 section 6.4, question 10 | Login handles for children without email (plan section 8). | Every account has an email address in M4; an alias of a parent's works. Names without an address are decided before the beta (M4-13) |
| OQ-15 | 03 section 6.5, question 12 | Account deletion keeps device lists with generation wraps and attestation evidence, which plan section 8 does not foresee: commit to them by hash so they can be erased, or amend the plan? | The list holds hashes; wrapped keys and evidence are kept beside it and erased with the account (M4-05). Built in M4 WP1 |
| OQ-16 | 03 section 6.5, question 13 | Should an admin device count its own checkpoint only alongside a recent one from another admin device? | In a family it warns and goes on; in a business its own checkpoints do not count (M4-11) |
| OQ-18 | 03 section 6.5, question 15 | Verifying a designee reset shows the designation's roster to members of the user's other organizations: accept, or allow designations in one organization only? | Accepted (M4-15) |
| OQ-19 | 03 section 6.5, question 16 | Should every verifier check `recovery_request`, which needs `recovery_reset` to embed the open (a format change)? | v0.1 stays as written (M4-15) |
| OQ-21 | 04 section 6.5, question 2 | Item-scope grantees replay the vault log and see the owner's log metadata: keep item-scope edit, drop it, or add a per-item sub-chain? | No edit for a single item; view and fill-only stay (M4-03) |
| OQ-22 | 04 section 6.5, question 4 | A leaver's grants end unless re-issued, while plan section 6 (offboarding, step 5) says shared items survive. | In shared vaults a Manager takes over what the leaver arranged; shares from the leaver's own vault end (M4-07) |
| OQ-24 | 04 section 6.5, question 11 | Device-bound grants open with `DK_enc` alone, so same-user malware can open them while Arg is locked: nested seal, a password-gated chip key, or accept? | (a): sealed twice, for the chip and inside that for the account key (M4-04) |
| OQ-64 | 03 section 6.5, question 5 | 07 section 3.14 keeps EK data out of device lists. A list kept after account deletion still holds per-device attestation evidence (blinded `ek_commit`, attestation key, certify statements): should `DeviceRecord` carry a hash of it so that the evidence can be erased? | Yes, with the mechanism of OQ-15 (M4-05). Built in M4 WP1 |
