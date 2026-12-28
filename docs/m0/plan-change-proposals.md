# M0: proposed changes to the plan and the decisions record

Written 2026-12-08 for the M0 review, round 1; updated the same day for round 2 (P-02, P-03, P-06, P-07, P-08; new P-13 to P-15). Not normative.

> **Status 2026-12-09: all fifteen proposals adopted with their recommended options.** `docs/PLAN.md` is amended and `docs/DECISIONS.md` records each one (section "M0 review decisions", E-05, E-07 to E-09, D-03, D-10, D-11, and the defaults D-13 to D-25). The "Meanwhile" notes below describe the specs as they stood before the decision; the spec follow-ups are listed in `docs/m0/REPORT.md` section 5.

Agents never edit `docs/PLAN.md` or `docs/DECISIONS.md`. Where the M0 research or the review (rounds 1 and 2) found one of them wrong, incomplete or contradicted by the specification, the change is proposed here for you to decide. Section 1 lists the proposals, most important first. Section 2 has one subsection per proposal: the review findings it answers (ids R1-nnn from round 1, R2-nnn from round 2), what the plan or the decisions record says now, what is wrong and the evidence, the options, the recommended option, and which spec files assume which option until you decide. Section 3 lists your decisions and the questions that wait for a measurement or for counsel; section 4 lists the spec changes needed whatever you decide. Every proposal stays open until you accept, change or decline it; the plan or the decisions record is then edited by you or at your request, and the spec files follow. Spec files also keep "Decision for the user" questions of their own; where one is the same decision as a proposal here, the proposal names it, so you decide it once.

"Plan" means `docs/PLAN.md`; its unnumbered parts are cited by heading ("The plan in brief", "Hard limits"). "02 section 3.9" means `docs/spec/02-auth-unlock.md` section 3.9. "[unverified]" marks a fact not checked against its source.

## 1. Summary

| ID | Proposal (findings) | What changes | Recommendation | Impact if declined |
|---|---|---|---|---|
| P-01 | Revocation and recovery promises (R1-006) | Thief row, Requirement 4, "The plan in brief", sections 3.2 and 3.5, residual risk 9 | Reword to the mechanisms of D-03 and D-05; no mechanism changes | The plan tells users that revoking a device stops password unlock and that only the Recovery Kit bypasses the chip; both are false |
| P-02 | Tier A attestation (R1-007) | Tier definitions, attestation rows, sections 3.5 and 8 | Tier A only through a live chip challenge run by someone other than the device's user; Macs stay tier B | The plan promises a tier that no implementation can deliver |
| P-03 | Local-unlock guess limit, weak lockout settings, Windows local unlock and Windows quick unlock (R1-008, R2-022, R2-008) | Section 3.2 and the thief row; D-03 if Windows local unlock is deferred or dropped | Claim the chip's limit only where the attacker cannot reset it; weak lockout settings label the local-unlock record, not the device's tier; Windows local unlock through a PCP-resident key; no Windows quick unlock in v0.1 | The plan states a guess limit that an administrator does not face, a Windows Hello unlock with no mechanism, a downgrade that puts most Linux TPM devices in tier C, the software tier, and a Windows local unlock that is not chip-gated |
| P-04 | Cyber Resilience Act, GDPR and other law (R1-038) | Sections 7, 8 and 10; D-10 | CRA conformity becomes a family-launch exit criterion and the budget is re-estimated | The family launch, about January 2028, falls after 11 December 2027 with no conformity work planned; the GDPR breach sentence stays wrong |
| P-05 | macOS key storage (R1-036, R1-037; same choice as R1-009; libraries.md section 17.2, decision 7) | Requirement 4 macOS row, sections 3.7 and 7 | The blob option: CryptoKit `dataRepresentation` blobs through a Swift shim, with the same-user exposure stated; not `security-framework` | Two research proposals that exclude each other stay in force, and nothing decides how a Mac keeps its keys |
| P-06 | Platform facts and minimum systems (R1-037) | Requirement 3 mode 3, Requirement 4 rows, sections 3.7 and 10; D-11 | Drop the RSA-OAEP fallback; keep macOS 13; Windows 10 21H2+ only until its consumer security updates end; mode 3 without Linux | The plan keeps a fallback that ARG-S1 forbids and supports Windows 10 past its security updates |
| P-07 | Libraries and software P-256 (R1-036, R2-014; libraries.md section 17.2) | Section 3 rule 4, sections 3.1 and 3.7; DECISIONS.md next to ARG-S1 | RustCrypto P-256 with differential tests; `opaque-ke` 5.0.0-pre.0 with its dependencies pinned; `snow =0.10.3` and standard Noise; SQLCipher without vendored OpenSSL; OPAQUE audit scope decided; the HPKE implementation and cryptography outside ARG-S1 recorded | The plan keeps a false reason for accepting P-256, and the OPAQUE version, which decides a known advisory, stays open |
| P-08 | Product defaults set in the specs (R1-033) | New DECISIONS.md entries | Accept the listed defaults, including the quick-unlock and device-cap policies the specs now define; only roster policy raises the offline window | About fifteen user-visible defaults ship without sign-off |
| P-09 | What the server sees (R1-035) | Section 4 list; section 8 minimization | Extend the list to what the specs expose | The list given to users omits, among others, which credentials are exposed and not yet rotated |
| P-10 | Extension updates outside the release controls (R1-034) | Section 2 (supply chain, residual risk 4); section 7 | Name the gap, harden store accounts, publish extension hashes; research a host-side check in M3 | The supply-chain promise silently excludes the component that handles every fill |
| P-11 | ETH paper scope, comparison table and landscape rules (R1-039) | "The plan in brief", sections 3, 3.1, 3.4, 3.6 to 3.8, 6, 11, sources | Correct the facts; describe the mechanisms the specs use | Wrong paper and vendor claims, in a table meant for publication |
| P-12 | Test layers in section 9 (R1-084; parts of R1-036 and R1-039) | New rows in section 9 | Add them | Several controls the plan claims keep no named test |
| P-13 | VM clones in the copy-the-files test (R2-004) | Section 9, "Copy-the-files test"; "How the plan gets verified" | Restate the promise: a VM clone that carries the virtual TPM's state is the same device, detected only by the counter and own-signature checks | The test cannot pass as written, so M0's copy-test exit cannot close |
| P-14 | Tauri on Ubuntu LTS and the Electron trigger (R2-001). **Dated: Electron trigger 2 fires on 2026-12-18** | D-11 ("current Ubuntu LTS"); the risk table; possibly the Electron or Tauri decision | Linux on Fedora and Debian stable only for now; check Flatpak on the GNOME runtime in M1; Electron on Linux only if that fails and Ubuntu is required | Arg supports a desktop whose webview has known, unfixed code-execution and CSP-bypass vulnerabilities, or the fallback trigger fires without a decision |
| P-15 | When the repository may become public (R2-049) | DECISIONS.md E-05 | Keep any GitHub remote private until its content has been checked for publication | The first push could publish working notes and experiments that are not meant for others |

## 2. Proposals

### 2.1 P-01: Revocation and recovery promises

**Findings:** R1-006 (high).

**The plan now**
- Section 2, Adversaries, thief row: "Revoking the device stops password unlock outright."
- "Hard limits", Requirement 4: "Every decryption path runs through a private key that cannot leave the chip. The one deliberate exception is the Recovery Kit, which restores a user's own data on a new device and never covers device-bound grants."
- The same promises recur in "The plan in brief" ("Opening a vault takes three things: the master password, a private key that cannot leave the device's security chip ..., and a rate-limited step from the server"), in section 3.2, "Why OPAQUE" ("A stolen device or a leaked blob cannot be attacked offline, and a revoked device stops getting answers"), in section 3.5, Revocation, step 2 ("Password guesses from that machine can then arrive only through the new-device path"), and in residual risk 9 and the last line of "What revocation does and doesn't do", which say only that the device keeps its cache.

**What is wrong**
1. Revocation stops the server path only. A revoked device kept offline can still open its local-unlock record with the password until the offline window `W` ends: 14 days by default (D-03), up to 30 days proposed (02 section 2.9). The record is destroyed only when the device learns from the server that it was removed (02 section 3.9). The window and clock checks run in the client, so a modified client or a rolled-back clock ignores them (02 sections 3.9 and 5.3, item 1; THREAT_MODEL.md RR-09).
2. The Recovery Kit is not the only exception. Organizer or admin recovery (on by default for families, D-05) seals the account key to each designee (01 section 3.8). After the waiting period a designee's device opens it without the user's chip (06 section 3.9), and a designee colluding with the server skips the wait (06 section 5.1, SC-02). Emergency contacts receive chosen vault keys (plan section 6). Plan section 3.6 and residual risk 7 say this; the headline sentences do not.
3. 02 section 5.2 ("Organizer, admin, insider: needs the member's password and device") and THREAT_MODEL.md L-08 repeat the overclaim.

**Options**
- (a) Reword the plan to the mechanisms, as below. D-03 and D-05 stay.
- (b) As (a), and shorten the default offline window, for example to 72 hours for businesses. D-03 already lets policy change the window; this changes the default of roster policy `0x0004` (03 section 2.4) and can be decided with P-08.
- (c) Keep the promises and change the mechanisms: no local unlock or a much shorter one, and designee recovery only by explicit opt-in. This reverses D-03 and D-05.

**Recommended: (a).** Suggested wording:
- Thief row: "Revoking the device stops password unlock through the server at once. A device kept offline can still unlock its local copy with the password until the offline window ends (14 days by default), and a modified client ignores the window." The guess-limit clause of the same row is in P-03.
- Requirement 4, first bullet: "... are useless on any other machine, except through a recovery path the user set up. Every other decryption path runs through a private key that cannot leave the chip. The deliberate exceptions are the recovery paths: the Recovery Kit, organizer or admin recovery, and (later) emergency access to chosen vaults. Each is loud and delayed (section 3.6), and none covers device-bound grants."
- Section 3.2, "Why OPAQUE": limit the last sentence to the device wrap and point to "Limits of local unlock".
- Section 3.5, Revocation, step 2: "... only through the new-device path, ..., or, while the device stays offline and the window lasts, against its local-unlock record."
- Residual risk 9 and the end of "What revocation does and doesn't do": "A revoked device that stays offline keeps its cache and, until the offline window ends, local unlock with the password. A modified client or a rolled-back clock ignores the window."
- "The plan in brief", first bullet: name the two bounded exceptions: local unlock skips the server step within the offline window, and the recovery paths skip the user's own chip. 04 section 6.5, question 11, option (c), would add device-bound items to the same bullet.

**Meanwhile:** 02 sections 3.9 and 5.3 and THREAT_MODEL.md RR-09 and L-06 describe the mechanism as it is. 01 section 3.8, 04 section 3.6 and 06 section 3.9 implement designee recovery per D-05. 02 section 6.4, question 11, and THREAT_MODEL.md section 11, item 1, wait for this decision. 02 section 5.2 and THREAT_MODEL.md L-08 need correcting whatever you decide (section 4.2).

### 2.2 P-02: Tier A attestation

**Findings:** R1-007 (high).

**The plan now**
- "Hard limits", tiers: "Tier A, hardware and attested: the server and other members have verified evidence that the key lives in a genuine chip." Remote attestation: "TPM yes, Mac partial". Windows and Linux rows: an endorsement-key certificate plus `TPM2_Certify`. macOS row: Managed Device Attestation.
- Section 3.5, enrollment step 1: "on a TPM, the endorsement certificate and a certified key; on a managed Mac, Managed Device Attestation." Then: "Attestation evidence is stored in the device-list entry and verified by other clients against vendor roots compiled into the client, so the server cannot raise a device's tier."
- Section 6: device-bound items are "verified only at tier A". Section 8: "We keep only what attestation needs."

**What is wrong**
1. A TPM's endorsement key (EK) can decrypt but not sign. `TPM2_Certify` is signed by an attestation key that the app creates, and nothing shows that this key sits in the TPM that owns the EK until someone runs credential activation: an interactive challenge that only that TPM can answer, whose result only the challenger learns. The one non-interactive alternative, a Microsoft AIK certificate, needs administrator rights once and exists only on Windows (platforms.md section 1, row 2, and section 3.2). Stored evidence therefore cannot be "verified by other clients" later.
2. Managed Device Attestation covers device properties and keys the OS creates for device management, not keys an app creates; App Attest (macOS 27+) covers only its own key. No unmanaged Mac app can prove that its key is in the Secure Enclave (platforms.md section 1, row 7; 07 section 3.15).
3. Tier A exists to hold against "a recipient who modified their own client before enrolling" (the tier B text). That person controls all of their devices, so a tier A verdict signed by one of their own devices proves nothing to anyone else (07 section 3.9, reason for steps 7.2 and 7.3).
4. Raw EK certificates in device lists would show a hardware identifier to every member who replays them (07 section 3.14).

**Options**
- (a) Tier A through credential activation run by someone other than the device's user. For other members, and for every rule they re-check (04 GV-8, `min_tier` and SD-3, and the sharer's own check before it seals, 04 section 3.3, step 4), only a roster `device_activation` signed by an Organizer, Owner or Admin device of another user counts: the shared tier (07 sections 2.2, rule 3, 3.9, step 7.3, and 3.17). An activation a verifier runs itself, for example a sharer's device checking a recipient's device, counts only for that verifier, and one by a device of the subject's own user only for that user's devices: the local tier, which serves display, a device's own eligibility gate (04 R-15) and E's enrollment gate. Device lists carry a commitment to the EK, not its certificate. Macs stay tier B; an "app-attested" mark (App Attest, macOS 27+) and keys certified through device management on managed Macs (platforms.md section 4.3) are later options.
- (b) Tier A on Windows only, through Microsoft AIK certificates: no live exchange, but an elevated installer step, no Linux path, and Macs at tier B.
- (c) No tier A in v0.1: every hardware device is tier B, and "tier A required" waits for M6.

**Recommended: (a).** It keeps "the server cannot raise a device's tier" and works on Windows and Linux. What it costs:
- Tiers are derived by each verifier and can differ between members (07 section 5.3, item 10).
- A family has no admin approval by default, so a member's device is tier A for other members only after an Organizer's device of another user has run activation with it and recorded it in the roster (07 sections 3.16 and 3.17). First devices and recovered devices have no activation and are tier B for everyone, their own user included, until one runs (07 section 3.16).
- A sharer's own activation changes only what the sharer's device displays. It does not let the sharer seal a grant that the shared tier would refuse, for example under a vault's `min_tier` A (04 section 3.3, step 4, and GV-8), and it never counts for other members (04 GV-8 and SD-3; 07 section 2.2, rule 3). A sharer who holds one of the roles of the next bullet can record its activation in the roster, where it counts for others. Letting any other sharer's activation count would need grants that carry the sharer's activation record, a change to 04 that belongs to this decision (07 section 6.4, question 4).
- A roster activation counts for other members only if a device of another user, holding the Organizer, Owner or Admin role, signed it (03 section 2.3, `device_activation`; 07 section 3.9, step 7.3). Roster tier A in an organization is therefore only as trustworthy as those roles (07 section 5.3, item 12).
- Plan text to change: the tier A definition ("a live challenge to the chip, run by someone other than the device's user"), the attestation column and OS rows, section 3.5, step 1, and the evidence paragraph, and section 8's device identifiers (a commitment kept; the certificate seen only during enrollment).

**Meanwhile:** 07 specifies option (a) (07 sections 2.2, 2.4, 2.5, 3.8, 3.9, 3.14 to 3.17) and asks the same questions (07 section 6.4, questions 1, 3 and 4). 03 defines the activation entries (03 sections 2.2 and 2.3), and 06 section 3.4.6, step 3, 06 section 5.1 (SC-08), 04 DEP-11, and THREAT_MODEL.md T-RCP-02 and RR-05 follow 07 since round 2 (section 4.2).

### 2.3 P-03: Local-unlock guess limit, weak lockout settings, Windows local unlock and Windows quick unlock

**Findings:** R1-008 (high); R2-022 (medium), the device tier under weak lockout settings; R2-008, Windows local unlock (07 section 6.4, question 13).

**The plan now**
- Section 3.2, Local unlock: "On Windows and Linux it is a TPM sealed object whose authorization is derived from the master password, behind the TPM's anti-hammering." And: "Unlocking with Touch ID or Windows Hello alone is a convenience that each user, or business policy, can switch on."
- Section 3.2, Limits of local unlock: "Windows TPM anti-hammering allows roughly 144 guesses a day (32 failures, one forgiven every 10 minutes)". And: "Enrollment reads the TPM's lockout settings and lowers the device's tier if they are weak. Tier C devices get a local wrap protected only by Argon2id and the OS keystore, labelled as such."
- "Hard limits", Requirement 4: "Tier C, software: OS keystore." D-04 excludes software-tier devices by default from device-bound and fill-only grants.
- Section 2, thief row: "guesses limited by the server (and by the chip for local unlock)".

**What is wrong**
1. Windows keeps the TPM's lockout authorization, the default since Windows 10 1703, so any administrator of the machine can reset the failure counter (platforms.md sections 1 and 3.3). So, possibly, can a thief who edits a system disk that has no BitLocker [unverified] (02 section 6.4, question 14). For them each guess costs one Argon2id run and one TPM operation on that machine, with no daily limit (07 section 3.5, guess limits).
2. Windows TPM Base Services may also throttle a standard user to 4 failed TPM authorizations per 480 minutes, shared with other apps; whether this applies to TPM 2.0 is [unverified]. If it does, four typos, still under 02's cap of 5, could block the user's TPM authorizations for 8 hours (platforms.md section 9, item 4; 02 section 3.12).
3. The Windows Hello keys open to apps are RSA-2048 signing keys, and a TPM key's UI policy shows a password or consent dialog, not Windows Hello. Quick unlock needs a chip key-agreement key gated by user presence (02 section 2.8), which Windows does not offer (platforms.md section 3.4; 07 section 3.6).
4. The Windows TPM sealed object needs raw TPM commands, which nothing has run yet. Until an M1 test passes, 07 section 3.5 has Windows clients keep local unlock in the OS keystore (tier C) where policy allows it.
5. Section 3.2's downgrade lowers the device's tier for a weakness that touches only the local-unlock record. 07 section 3.10, item 1, lowers it one level (A to B, B to C) and counts an empty lockout authorization as weak. That is the TCG reference and libtpms default, which the linux-tpm spike expects on most Linux machines that never ran Windows (spikes/linux-tpm/README.md, finding 1; how common it is, is [unverified]). Most Linux TPM devices would then be tier B, or tier C without activation (P-02). Yet on Linux `DK_sig`, `DK_enc` and the AK are created noDA (07 section 3.1), so the lockout settings change neither whether these keys can be extracted nor who can use them.
6. Everywhere else tier C means software keys: Requirement 4, the last sentence of section 3.2, 00 section 13 ("C: software"), 01 sections 3.10 and 5.5 (item 5: "On tier C devices `DK_enc` is a software key") and 04 DB-1. Tier C devices are excluded by default from device-bound and fill-only grants (D-04; 04 policy `0x0103`) and refused where an organization or vault sets a minimum tier (03 policy `0x0003`; 04 policy `0x0102`). The lockout settings are self-reported and never attested (07 section 2.3), so a modified client avoids the downgrade by reporting strong settings; only honest clients lose the tier.

**Options for the guess limit** (the same decision as 02 section 6.4, question 14)
- (A) Claim the chip's limit only where the device reports a counter the attacker cannot reset (Windows: BitLocker with an active TPM protector; Linux: lockout authorization set). Elsewhere local unlock is labelled tier C and follows the tier C policy, so a default Windows machine without BitLocker has tier C local unlock.
- (B) Keep the behaviour, qualify the plan's figure as holding against someone without administrator rights, and accept the rest as a residual risk.
- (C) No local unlock where the counter can be reset.

Under every option an administrator of the machine can still reset the counter (02 section 5.2).

**Options for the device tier under weak lockout settings** (the same decision as 07 section 6.4, question 2)
- (i) Weak settings label only the local-unlock record tier C (02 section 3.8, step 4) and are shown as a reason next to the device's tier, which follows key location and attestation alone. Section 3.2's rule becomes: "Enrollment reads the TPM's lockout settings; if they are weak, the local-unlock record is labelled tier C and the device's tier shows the reason." The linux-tpm spike's `src/da.rs` already works this way.
- (ii) Keep the downgrade, and redefine tier C as "software keys, or a TPM with weak lockout settings" in Requirement 4, Requirement 3's fallback sentence, the last sentence of section 3.2, D-04, 00 section 13, 01 sections 3.10 and 5.5, and 04 DB-1. Most Linux TPM devices are then excluded by default from device-bound and fill-only grants. If limit (A) is implemented through 07 section 3.10's weak-settings test, default Windows machines without BitLocker lose a tier too.
- (iii) Arg sets a random lockout authorization at enrollment where it is empty. This changes the whole machine: other TPM users and the user would need the value from Arg, and where Arg keeps it is a new custody decision.

**Options for Windows local unlock** (the same decision as 07 section 6.4, question 13; D-03 says "chip-gated local unlock")
- (a) A `chip_hpke` protector whose `LK` is an `ECDH_P256` key in the Platform Crypto Provider, the API that `DK_enc` already needs. The record is useless on another machine and, after one chip use, guessing is offline at Argon2id cost, as on the Mac; but there is no TPM anti-hammering. 07 section 2.6's `key_storage` gains `0x0001` and 07 section 3.1 an `LK` row. The TBS sealed object stays the M1 target.
- (b) Keep local unlock in the OS keystore (tier C, 07 section 3.5) until the M1 test of a TBS sealed object passes. If it fails, D-03 needs an amendment for Windows.
- (c) No Windows local unlock until that test passes. D-03 needs an amendment for Windows while it lasts.

Under (b) and (c) D-03 needs that amendment; under (a) the plan's "behind the TPM's anti-hammering" (section 3.2) needs qualifying for Windows.

**Options for Windows quick unlock** (the same decision as 02 section 6.4, question 8)
- (a) None on Windows in v0.1; the plan names Touch ID only.
- (b) Turn a Windows Hello signature into a wrap key (the KeePassXC pattern): a new composition for external review. The review reports that Microsoft documents these signatures as RSA-PSS, which is randomized, so the derived key might not repeat [unverified here]. It needs a measurement before it can be chosen.
- (c) A WebAuthn platform authenticator with the PRF extension, if a desktop app can reach it [unverified].

**Recommended: (A), (i), Windows local unlock (a) and quick unlock (a).** The "144 guesses a day" sentence needs qualifying under every option. (i) keeps tier C meaning software keys in every file and changes one plan sentence. Measuring how common an empty lockout authorization is needs no new work: manual test L2, step 8, records `lockout_auth_set` on machines H1 to H6 (`docs/m0/manual-tests.md`). The TBS throttle needs no decision yet: no M0 test measures it (`docs/m0/manual-tests.md`, test W6, step 2, and section "Recording results and closing M0", "M0 deliverables and platform probes", probe 4); 07 section 3.5 makes it part of the M1 test of the TBS sealed object (07 section 6.4, question 6), and if it applies, 02 section 6.4, question 15, replaces the consecutive-failure cap on Windows by a count over the throttle window that a success does not reset.

**Meanwhile:** 02 sections 2.7, 5.2 and 5.3 qualify the figure and wait on question 14. 07 section 3.10 does not count Windows' default lockout settings as weak, which is option (B) until you decide. 07 section 3.10, item 1, applies the plan's device-tier downgrade, but no other file redefines tier C; 07 section 6.4, question 2, and `docs/spec/OPEN_QUESTIONS.md` OQ-34 carry the device-tier decision, and the linux-tpm spike follows (i). 02 section 3.10 and 07 section 3.6 have no Windows quick-unlock key (option (a)). THREAT_MODEL.md RR-12 records the gap. 07 section 3.5 keeps Windows local unlock in the OS keystore, option (b), until you decide.

### 2.4 P-04: Cyber Resilience Act, GDPR and other law

**Findings:** R1-038 (medium).

**The plan now**
- Section 8, Cyber Resilience Act (CRA): class I; reporting since 11 September 2026; full obligations from 11 December 2027; "This is from memory and needs counsel's confirmation."
- Section 8, GDPR: "Arg is the controller for account and billing data and a processor for business customers"; "A breach of ciphertext alone may spare notifying individuals; it does not spare notifying the authority."
- Section 8, NIS2: whether Arg is in scope "needs a legal check". Section 10, M5: "Cyber Resilience Act paperwork". D-10: €250,000–400,000, "Open: assumed, not confirmed".

**What research found** (landscape.md sections 1.3 and 5, checked against the Official Journal texts)
1. The dates and class I are confirmed. A class I product may assess itself (module A) only if it applies harmonised standards, common specifications or a certification scheme in full; otherwise it needs a notified body (module B with C, or module H; CRA Art. 32(2)).
2. Reporting covers severe incidents as well as exploited vulnerabilities, with 24-hour, 72-hour and final deadlines.
3. Arg's backend is in scope as the product's remote data processing.
4. The support period is at least five years and its end date is shown at purchase; each security update stays available for 10 years; security updates are automatic by default, with an opt-out.
5. The family launch, about 13 months after 2026-11-26, falls around January 2028, after 11 December 2027. Conformity assessment, technical documentation and CE marking are therefore launch blockers. The M4 closed beta can run under the "unfinished software" rule (Art. 4(3)). Penalties reach €15 million or 2.5 % of worldwide turnover.
6. GDPR: a breach of properly encrypted data whose keys are safe may not need notifying to the authority (EDPB Guidelines 9/2022, para. 78), so the plan's sentence is wrong in law. In practice Arg's server holds plaintext metadata and OPAQUE records, so notifying the authority remains likely. Arg is the controller for all consumer and family data, not only for account and billing data. Missing: the processor's duty to tell business customers, the scope of Art. 8 and its per-country ages, a DPO assessment, and ePrivacy for extension storage.
7. NIS2 does not apply at launch, because Arg is a small enterprise, unless a member state designates it; it applies, as a cloud computing service, once Arg is medium-sized. The plan also omits the Product Liability Directive (EU) 2024/2853 and Chapter VI of the Data Act.

**Options**
- (a) Adopt landscape.md section 6, changes 16 to 22: CRA conformity as a family-launch (M5) exit criterion; notified-body work and technical documentation in M4 and M5, a placeholder until the lead time is known (landscape.md Q-2); conformity fees in section 10 and D-10; the M4 beta under Art. 4(3); automatic security updates, a published end of support and 10-year availability of security updates in section 7; an SBOM covering the backend and the extension; the GDPR, NIS2, Product Liability and Data Act text. Re-estimate D-10.
- (b) Launch the family product before 11 December 2027 to avoid the full obligations for that release. This is tight against "about 13 months", which the plan rates at plus or minus 40 percent, and the reporting duties apply anyway. Whether later releases then fall under the full obligations is a question for counsel.

**Recommended: (a)**, with landscape.md questions Q-1 to Q-4 and Q-7 sent to counsel. Several points (NIS2 classification, Art. 32(5) for open-source clients with a closed server, the Data Act) are interpretations for counsel, not facts.

**Meanwhile:** no spec file depends on this. `docs/m0/ci.md` section 3.4 produces SBOMs for the Rust workspaces only; the backend and the extension come later.

### 2.5 P-05: macOS key storage

**Findings:** R1-036 and R1-037, macOS parts. Review finding R1-009, against `docs/research/libraries.md` and `docs/research/platforms.md`, raises the same choice, which libraries.md section 17.2 now records as decision 7.

**The plan now**
- "Hard limits", macOS row: "Enclave keys need a keychain-access-group entitlement and a provisioning profile."
- Section 3.7, Secure Enclave row: "CryptoKit and Security.framework through a small Swift shim". Section 7, macOS signing row: "provisioning profile for the keychain access group". Section 11, risks: "Mac entitlements".

**What is wrong:** the two research notes propose changes that exclude each other.
- platforms.md section 1, row 5d, and section 8, change 7: CryptoKit keys kept as `dataRepresentation` blobs need no entitlement or profile (measured with unsigned binaries), but a blob is not bound to Arg: any process of the same user that can read the file can use the key.
- libraries.md section 9, as first written: reach the enclave from Rust through `security-framework`, with no Swift. Review finding R1-009 found that this crate keeps enclave keys only in the data-protection keychain, which needs the entitlement and a provisioning profile, and that no public API reloads a blob outside the keychain. Adopting both proposals leaves no way to keep a Mac's device keys across restarts. libraries.md sections 9 and 17.2 now present both options as decision 7 and recommend the blob option.

**Options**
Decision 7 of libraries.md section 17.2. The labels (A) and (B) used in review map to the keychain option and the blob option.
- (B) The blob option: CryptoKit through a small Swift shim, with keys as `dataRepresentation` blobs in user-only files. No entitlement or profile, consistent with platforms.md section 8, change 7; any process running as the user can use `DK_sig`, `DK_enc` and `LK`, including to open device-bound grants while Arg is locked (THREAT_MODEL.md T-END-02 and RR-13). The plan's entitlement sentence and its section 7 row change, and Requirement 4's malware row must say this.
- (A) The keychain option: `security-framework =3.7.0` with feature `OSX_10_15`, enclave keys in the data-protection keychain under Arg's access group. No Swift; the entitlement and the provisioning profile stay, so the plan's sentence stays true, and only code signed into Arg's access group can use the keys. It withdraws platforms.md section 8, change 7. Not yet tested.

Under either option HPKE opens use Arg's own path on every system (07 section 3.2.3), and the AutoFill credential provider (mode 3) and App Attest need a profile anyway (platforms.md section 8, change 7).

**Recommended: (B), the blob option, with the exposure stated; do not adopt `security-framework`** (libraries.md section 17.2, decision 7). The same-user exposure exists on Windows and Linux anyway and is better closed in the protocol: 04 section 6.5, question 11, option (a), adds a password factor to device-bound grants on every system (platforms.md section 9, problem 3). (A) is the only option on any system that ties key use to Arg's code signature (07 section 5.3, item 3), at the cost of an entitlement and a provisioning profile.

**Meanwhile:** 07 sections 2.1 and 3.1 and THREAT_MODEL.md T-END-02 assume (B), and 07 section 6.4, question 12, records decision 7 as open; libraries.md sections 9 and 17.2 recommend (B).

### 2.6 P-06: Platform facts and minimum systems

**Findings:** R1-037 (medium; platforms.md section 8, changes 1, 2, 6, 8 to 10 and 12 to 14).

**The plan now**
- "Hard limits", Windows row: "fallbacks are direct TPM commands or an RSA-OAEP key". Linux row: "Device permissions (`/dev/tpmrm0`, `tss` group) vary by distro". Recommendation: "the same cryptography and features everywhere".
- Section 3.7, HPKE row: "CryptoKit's HPKE on macOS, which accepts Secure Enclave keys directly"; review targets: "HPKE with chip-side key agreement on Windows and Linux".
- D-11: "Windows 11, and Windows 10 with TPM 2.0; macOS 13+ (Macs without a Secure Enclave run as tier C)".

**Corrections that need no choice** (07 already specifies each)
1. The RSA-OAEP fallback cannot be expressed in ARG-S1, whose device keys are P-256 (DECISIONS.md E-03; plan section 3.1, "One curve"). The fallback becomes `TPM2_ECDH_ZGen` through TPM Base Services (07 section 2.1, code `0x0002`); a machine where both paths fail runs at tier C. The M0 exit criterion "the Windows ECDH question is answered or the fallback chosen" stays open until probes 1 and 2 run on physical Intel, AMD, discrete and Pluton TPMs (platforms.md section 10).
2. The Pluton key storage provider is a preview with no key agreement; Pluton machines use the Platform Crypto Provider like any TPM (07 section 2.1).
3. Section 3.7, TPM row: the Platform Crypto Provider returns the shared secret little-endian (07 section 3.2.2); pin `tss-esapi` 7.7.0.
4. Linux: Arg's packages must grant access to `/dev/tpmrm0` (a udev `uaccess` rule or the `tss` group), which lets every process of the user drive the TPM. With an empty lockout authorization any such process can reset the failure counter or clear the TPM, which destroys Arg's keys. Section 3.2 should name an empty lockout authorization (`lockoutAuthSet` clear) as a weak setting, whatever P-03 decides weak settings lower: the local-unlock record only, or the device's tier too (07 sections 3.10 and 3.11; 07 section 6.4, question 8).
5. Residual risk 6: keep the sentence and point to THREAT_MODEL.md RR-06, which names the attacks (faulTPM on AMD firmware TPMs, TPM-Fail, discrete-TPM bus sniffing, the T2 boot ROM). TPM maker and firmware version are already recorded (07 section 3.14, item 5).
6. Mode 3, device passkeys (M7): feasible as a passkey provider on Windows 11 24H2+ (packaged app) and macOS 14+ (credential provider extension), not on Linux, which has no OS passkey interface. "The same ... features everywhere" does not hold for this mode, and section 7 should prefer MSIX packaging on Windows.
7. M8: post-quantum prototypes can start on Macs, whose Secure Enclave holds ML-KEM-768 and ML-DSA-65 keys on macOS 26.

**Decisions**
- **macOS minimum (D-11).** (a) Keep macOS 13+ and open HPKE with Arg's own external-Z path on every system: one code path, with CryptoKit's HPKE as a test cross-check only. Section 3.7's HPKE row changes, and macOS joins the review target "HPKE with chip-side key agreement". (b) Raise the minimum to macOS 14 and use CryptoKit's HPKE there: two code paths. Recommended: (a).
- **Windows 10 (D-11; plan section 11, decision 11).** ECC keys in the Platform Crypto Provider need Windows 10 21H2 or later, on one secondary source that probe 1 must confirm. Microsoft's consumer security updates for Windows 10 end on 12 October 2027, before the estimated family launch. (a) Support Windows 10 21H2+ during development and the beta, and drop it at the family launch if the launch falls after 12 October 2027. (b) Keep supporting it at launch, on a system without consumer security updates. Paid extended updates for businesses run longer [unverified here]. Recommended: (a). This changes an adopted decision; it is not a factual correction.
- **Mode 3 on Linux.** Defer it and say so in the plan (recommended), or research a browser-extension authenticator, which conflicts with section 7's extension hardening.

**Meanwhile:** 07 specifies corrections 1 to 4 and macOS option (a) (07 sections 2.1, 3.2.2, 3.2.3, 3.10 and 3.11). For Windows 10 it requires 21H2+ (07 section 2.1) and sets no end date.

### 2.7 P-07: Libraries and software P-256

**Findings:** R1-036 (medium; libraries.md section 17); R2-014 (low), the HPKE entry in the decisions record.

**The plan now**
- Section 3, rule 4: "Standard primitives from audited libraries."
- Section 3.1, "One curve": P-256 "keeps a FIPS suite within reach", and the security engineer "accepts the trade because the P-256 implementation comes from AWS-LC".
- Section 3.7: `opaque-ke` 4.x; "P-256, HKDF, SHA-2 in software: `aws-lc-rs`"; HPKE: "Choice made in M0 after reading the audit reports"; "Audit status moves, and I have not re-read each report." Section 11 lists "Current audit status of each library in section 3.7" as unchecked.

**What research found** (libraries.md sections 3, 5, 6 and 17.1)
1. OPAQUE and HPKE are built on RustCrypto `p256`, `hkdf` and `sha2`. `aws-lc-rs` can replace none of them and remains only under TLS and update verification, so the protocol's P-256 code is RustCrypto's. The `p256` and `ecdsa` crates state that they were never independently audited.
2. Neither Rust HPKE crate has a published audit. `opaque-ke` was audited at v0.5.0 (2021), `chacha20poly1305` in its 0.3 era (2020).
3. `opaque-ke` 4.0.1 pulls in `crypto-bigint` 0.5, which RUSTSEC-2026-0387 flags.
4. A FIPS suite (not in v1, D-09) would need `aws-lc-rs` with `fips` end to end and a FIPS-capable OPAQUE, which does not exist in Rust today.

**Decisions**
1. **Software P-256.** (A) RustCrypto for all protocol cryptography (`p256 =0.14.0`, `ecdsa =0.17.0`), with Wycheproof vectors, differential tests against `aws-lc-rs` (P-12) and `crypto-bigint` 0.7.9 or later (0.7.6 to 0.7.8 are yanked): one implementation. (B) Mixed: `aws-lc-rs` for ECDSA and ECDH, RustCrypto elsewhere: two implementations to keep consistent. (C) HPKE over AWS-LC: cannot serve the chip path, and OPAQUE stays on RustCrypto anyway. Recommended: (A).
2. **OPAQUE version** (the same decision as 02 section 6.4, question 1). 5.0.0-pre.0: no advisory and one `p256` version; but two pre-release crates (`opaque-ke`, `voprf`), an interface that may change before 5.0.0, code newer than any audit, and 02 section 2.2's checks to redo. 4.0.1: a dated exception for RUSTSEC-2026-0387, and two `p256` versions. Recommended: 5.0.0-pre.0, moving to 5.0.0 when it ships, with `voprf =0.6.0-pre.2`, `argon2 =0.6.0` and `p256 =0.14.0` pinned directly in Arg's manifest. Audit note: NCC Group audited v0.5.0 (2021; Ristretto255, scrypt); no targeted audit since.
3. **Extension channel.** The standard Curve25519 Noise suite, recorded as outside ARG-S1 (recommended), or a non-standard P-256 suite that no other implementation tests. Either way through `snow =0.10.3`, eligible from 2026-12-15, not 0.10.0 (RUSTSEC-2026-0626).
4. **Local database** (the same question as 05 section 6.5, question 10; libraries.md section 17.2, decision 5). SQLCipher through `rusqlite =0.42.0` and `libsqlite3-sys =0.40.0` with feature `bundled-sqlcipher`, whose AES-CBC and HMAC-SHA512 lie outside ARG-S1 and serve as defence in depth only, with the crypto provider chosen per system (CommonCrypto on macOS; an Arg-pinned OpenSSL on a supported series on Windows; the distribution's or an Arg-pinned OpenSSL on Linux); never `bundled-sqlcipher-vendored-openssl`, which builds OpenSSL 3.6.3, a series out of support (libraries.md section 10.1). Or plain SQLite with Arg's own AEAD on the metadata columns, which removes OpenSSL from the client. Recommended: SQLCipher for v0.1, recorded as outside ARG-S1, with the alternative reconsidered in M1; it should not be adopted silently through a crate feature.
5. **Audit scope for OPAQUE** (libraries.md section 17.2, decision 8): whether the external review or the M4 code audit also covers the `opaque-ke` 5.x and `voprf` 0.6 P-256 paths (OPRF P256-SHA256, 3DH, Argon2id KSF), which no audit has targeted. The budget is D-10.

The Windows TPM path (libraries.md section 17.2, question 4) is an engineering choice after tests W1 to W3 (07 section 6.4, question 6), not yours, unless it changes a plan promise.

**Text under the recommendations**
- Rule 4: "Standard primitives from pinned libraries whose audit status is recorded for each; unaudited ones are covered by Wycheproof vectors, differential tests and the M4 code audit."
- Section 3.1: software P-256 is RustCrypto's unaudited `p256`, used for OPAQUE, user and recovery keys and senders' one-time keys, while device keys stay in the chips; plus the FIPS qualifier of item 4.
- Section 3.7: the table of libraries.md section 17.2, with the Secure Enclave row from P-05 and the database row from decision 4; the review targets gain the OPAQUE key-stretching wrapper and the external-Z decapsulation on all three systems; the last paragraph and section 11's audit item become done (libraries.md section 17.1).
- DECISIONS.md, next to ARG-S1: the software P-256 implementation, the `opaque-ke` pin, the HPKE implementation, and one list of cryptography outside ARG-S1: TLS (rustls with AWS-LC), the Noise suite, SQLCipher's ciphers, and the TPM makers' attestation algorithms (07 section 6.4, question 5). The HPKE entry is a new engineering decision (the next free E number) that follows P-06's macOS decision. Under macOS option (a) it records, from libraries.md sections 17.1 and 17.2:
  - `hpke =0.15.1`, over RustCrypto `p256`, `hkdf`, `sha2` and `chacha20poly1305`, seals every box and opens boxes to software keys that the core derives or unwraps itself (user, group and Recovery Kit keys);
  - every open with a chip or keystore key (Platform Crypto Provider, ESAPI, Secure Enclave, tier C keystore) uses the external-Z composition of 07 section 3.2.3;
  - CryptoKit's HPKE serves only as a test cross-check;
  - neither Rust HPKE crate has a published audit (libraries.md sections 6.1 and 17.1).

  Under macOS option (b) the entry names CryptoKit's HPKE for Secure Enclave opens instead.

**Meanwhile:** 02 section 2.2 describes `opaque-ke` 4.0.1 and waits on 02 question 1. 00 sections 3.3 to 3.5 already name RustCrypto and keep the core's own key and signature checks, which stay needed because `p256` also accepts compressed points.

### 2.8 P-08: Product defaults set in the specs

**Findings:** R1-033 (medium).

**The plan and decisions now:** D-03 sets a "14-day offline window (policy can change the window)". Plan section 3.2: quick unlock is a convenience "each user, or business policy, can switch on". Section 6, sharing policies, include "maximum devices per user". Section 1: "invite members with a link and a code"; section 3.5: "a 128-bit secret in the URL fragment or a QR code". DECISIONS.md records no other default.

**What is wrong:** the specs set these defaults, and nobody has signed them off.

| Default | Value | Set in | Raised there |
|---|---|---|---|
| Offline window `W` | 14 days (D-03); at most 30 days | 02 section 2.9 | 02 section 6.4, question 5 |
| Quick unlock: maximum age `N` of the last password unlock | 7 days | 02 section 2.9 | 02 question 5 |
| Maximum checkpoint age | 7 days (family), 72 hours (business) | 03 section 2.4 | 03 section 6.5, question 10 |
| Invite expiry | 7 days, at most 30 | 03 section 3.9.1 | 03 question 10 |
| External members' maximum grant lifetime | 30 days | 04 section 2.8 | 04 section 6.5, question 9 |
| Rotation due period | 7 days | 04 section 2.8 | 04 question 9 |
| Re-share depth; queue entries on every expiry; no re-share for Restricted members | 3; yes; yes | 04 section 3.1 (GA-2) | 04 question 9 |
| Version history | 32 versions; tombstoned items kept 30 days | 05 | 05 section 6.5, question 7 |
| Designee waiting period, P-B | 48 hours (the plan's, for organizer recovery); range 1 to 30 days; also used for admin recovery | 06 section 2.10 | Not raised |
| Kit waiting period | 24 hours with password proof, else `T_kit` = 48 hours (24 hours to 7 days); minimum P-C = 0 | 06 section 2.10 | 06 section 6.5, question 1 (P-C not raised) |
| Emergency-access waiting period | 7 days (the plan's); range 1 to 90 days | 06 section 2.8 | Not raised |
| Short authentication string | 6 digits | 06 section 2.4 | 06 question 6 |
| Maximum active devices per user (policy `0x000D`) | 64, the protocol maximum; range 1 to 64 | 03 section 2.4; 06 section 3.4.6 | Not raised |

The two departures from the plan that round 1 found are fixed in the specs: 02 section 2.9 and 03 policy `0x0006` let roster policy forbid quick unlock or switch it on (owner-only in businesses), and 03 policy `0x000D`, checked at enrollment and at admin approval (06 section 3.4.6), is the plan's "maximum devices per user", at most the protocol limit of 64 active devices (03 section 3.2). Three smaller points are cuts or gaps: a user outside any organization may raise `W` to 30 days alone, while organization members stay capped by the roster's 14-day default (02 section 2.9; 03 section 2.4); device binding for flagged vaults works item by item only (04 section 6.5, question 1); and 03 uses an `arg:` link and leaves the plan's "a link and a code" undefined (03 question 6).

**Options**
- (a) Record the defaults in DECISIONS.md (D-13 onward, each citing its spec section, status Open until you accept it), with these choices: a user may lower `W`, and only roster policy, owner-only in businesses, raises it above 14 days; quick unlock and the device cap as 02 section 2.9, 03 section 2.4 and 06 section 3.4.6 now specify them; vault-scope device binding is an explicit v0.1 cut, which the label `arg/S1/hpke/vault-key-to-device` named in 04 question 1 could lift later; v0.1 invites are an `arg:` link or a QR code, and "and a code" leaves the user story until a split form is specified.
- (b) As (a), with individual values changed, for example an 8-digit code (06 question 6) or a lower maximum for `W`.
- (c) As (a), with the business-only items (device cap, quick unlock switched on by policy, External lifetime) deferred to M6; the policies that carry them (03 `0x000D`, value `0x0003` of 03 `0x0006`, 04 `0x0101`) then leave v0.1.

**Recommended: (a).**

**Meanwhile:** each spec uses the value in the table, and the quick-unlock and device-cap policies follow option (a).

### 2.9 P-09: What the server sees

**Findings:** R1-035 (medium).

**The plan now:** section 4: "What the server sees: account emails, organization structure, device public keys and attestation evidence, the sharing graph, padded ciphertext sizes, timestamps and IP addresses." Section 8 relies on it: "Minimization: email, device public keys and the metadata listed in section 4."

**What is wrong:** the specs also show the server, in plaintext, the following. Each SC-10 row accepts it under residual risk 3.
- Grant terms: permission, scope and expiry (04 section 5.1).
- Rotation-queue entries: which item, why (for example a removed device that may be compromised), which user and device were exposed, who must act, and how the entry was resolved, including "risk accepted" (04 sections 2.7 and 4.1). A server breach therefore yields each organization's exposed and unrotated credentials, by item id rather than by name.
- Recovery and emergency designations, requests, releases and cancellations, and recovery settings such as the kit waiting period (06 sections 4.1 and 5.1).
- Logins, enrollments and new-device logins (02 section 4.7).
- Item ids, counts and versions, edit frequency, and fetch patterns per device and vault (05 section 5.3).
- The reasons given for device removals, member removals and account-key rotations (03 sections 2.2 and 2.3; 01 section 5.1).
- Each device's key-storage class, TPM maker and firmware, and invites (03 section 5.1; 07 section 4).

**Options**
- (a) Extend section 4's list, and with it section 8's minimization sentence, to the categories above. Encrypting the rotation-queue cause, exposed-party fields and resolution stays an option for M6.
- (b) Encrypt the queue details in v0.1. This needs a key shared across an organization, which the plan avoids (section 3.1).

**Recommended: (a).** THREAT_MODEL.md RR-03 needs the same list whatever you decide (section 4.2).

**Meanwhile:** no spec depends on the choice.

### 2.10 P-10: Extension updates outside the release controls

**Findings:** R1-034 (medium).

**The plan now:** section 2, supply-chain row: "Pinned and reviewed dependencies, reproducible builds, quorum-signed releases". Residual risk 4 rests on "Offline keys, signing quorum, reproducible builds and a public release log". Section 7's update table covers the Windows, macOS and Linux apps, whose releases "need two maintainers with hardware keys to sign".

**What is wrong:** browser stores sign and deliver extension updates themselves, and browsers install them automatically [unverified per browser]. Arg's TUF update metadata, two-signer rule and transparency log do not cover them, so a compromised store account, a store insider or a store compelled by law could ship a malicious extension. The gesture and origin checks run inside the extension, so a malicious build could ask the core for items without a gesture and for any origin it claims, not only for the item being filled. THREAT_MODEL.md T-SUP-04, RR-04 and section 11, item 8, record the gap; 00 section 1.2 leaves the extension channel out of spec v0.1.

**Options**
- (A) Name the gap as a residual risk in sections 2 and 7; protect the store accounts with hardware keys, and with two-person publishing where a store offers it; publish each extension package's hash in the release transparency log, so that a store build that differs is detectable.
- (B) (A), and the native-messaging host refuses fills unless the installed extension's files match a hash in TUF-signed metadata. This works only where the host can read the unpacked extension; research in M3.
- (C) For businesses, install the extension through enterprise browser policy [unverified per browser].

**Recommended: (A) now, with (B) as an M3 research item.**

**Meanwhile:** no spec depends on the choice.

### 2.11 P-11: ETH paper scope, comparison table and landscape rules

**Findings:** R1-039 (medium; landscape.md section 6, changes 1 to 15, 23 and 24).

**The plan now**
- Section 3, introduction: the 2026 ETH Zurich analysis "broke Bitwarden, LastPass and Dashlane under a malicious-server model". "The plan in brief": "the main departure from the Bitwarden, 1Password and Keeper designs, and it answers the attack class published against them in 2026".
- Section 3.8: the comparison table; "All three vendors are changing their designs in response to the 2026 paper"; Arg's "Second secret" cell: "Chip-held non-exportable device key, plus the server's rate-limited step".

**What is wrong** (landscape.md sections 1.1, 1.2 and 4)
1. The full paper (IACR ePrint 2026/058) presents 31 attacks on Bitwarden, LastPass, Dashlane and 1Password; the USENIX version covers the first three. Keeper was not studied.
2. Six vendor cells of the table need correcting, two of them only in wording or precision, and Keeper's recovery cell needs completing. Bitwarden changed its design in November 2026.
3. Bitwarden shipped fixes; 1Password made no fix and lists public-key verification as future work; Keeper announced no change.
4. Arg's chip-held key exists only on tier A and B devices; tier C uses the OS keystore.
5. The rules the research derived from the paper (its gaps G-1 to G-10) are in the specs but not in the plan.

**Options**
- (a) Correct items 1 to 4 (landscape.md changes 1 to 3, 15, 23 and 24, with the table of landscape.md section 4.4 dated "re-checked 2026-11-28"), and describe the mechanisms the specs use for the rules:
  - G-1, Recovery Kit anchor (sections 3.1 and 3.6): the kit's possession signature names the real first device, so a restoring device checks the device list against the kit (03 sections 2.1 and 3.10; 01 section 3.7).
  - G-2, designee hand-over (section 3.6): the designee's device gives the recovering device authenticated anchors, as in enrollment (06 sections 2.3 and 3.9, step 7).
  - G-3, freeze (section 3.4, "Freshness"): fences and checkpoints bound a hidden device removal to the checkpoint age for organization members; users outside any organization have no bound (03 sections 3.6 and 3.7; 03 section 6.5, question 2; THREAT_MODEL.md RR-11).
  - G-4, sender binding (section 3.4, step 4; section 3.7's review targets): add "signed HPKE wraps" to the review targets (04 section 2.4).
  - G-5 to G-8 (section 3, rule 3 widened; a fail-closed rule; no network request derived from decrypted content; security dialogs that show only signed names): as 00 section 10.4 states them.
  - G-9 (sections 3.6 and 6): the account key is sealed only to individually designated people, and the user sees them (01 sections 3.4 and 3.8; 03 section 3.3).
  - G-10 (section 6): key fingerprints that members can compare, already in 03 sections 2.7 and 3.10; alerts on device-list changes, shown from verified state, are deferred (THREAT_MODEL.md section 11, item 14).
  - The section 9 tests are in P-12.
- (b) Adopt changes 4 to 6 literally: print the device-list anchor on the kit, and have checkpoints commit to every member's device-list head. This is format work the specs avoided.

**Recommended: (a).** THREAT_MODEL.md still calls the designee hand-over open; section 4.2 asks for it to follow 06.

**Meanwhile:** the specs implement (a).

### 2.12 P-12: Test layers in plan section 9

**Findings:** R1-084 (low), with the section 9 parts of R1-036 and R1-039.

**The plan now:** section 9 has no row that tests the UI command allow-list (section 2, STRIDE), the updater's protection against rollback and freeze (section 7), the clipboard rules (section 7) or zeroization on lock (section 7). Reproducible builds and the drills appear only in section 7 and as milestone exits (THREAT_MODEL.md section 0.4, X-* codes, and section 11, item 12; T-SUP-03: "no TUF attack test planned"). The malicious-server suite promises: "Each attack class from the 2026 paper becomes a permanent regression test."

**Proposed rows**
1. UI command allow-list: the webview can call nothing outside the list, and no command returns a fill-only secret (04 section 3.7, FO-1).
2. Updater: TUF rollback, freeze, mix-and-match and expired-metadata attacks, plus the TUF conformance tests in CI (libraries.md section 17.2).
3. Clipboard, on each system: cleared after 30 seconds if unchanged, kept out of clipboard history and cloud sync, and never reached by fill-only items.
4. Lock: a memory scan after locking finds no account key and nothing derived from it.
5. Differential tests: the same ECDH, ECDSA and HKDF inputs run through RustCrypto and `aws-lc-rs`, and the results compared (P-07).
6. Malicious-server suite: add "a frozen device list hides a revocation" and a Recovery Kit substitution test (G-1, G-3). The list of the paper's attacks stays in THREAT_MODEL.md section 6 and V-MAL.
7. The reproducible-build check and the drills (no plaintext on disk, revocation within seconds, recovery and restore, offboarding) as rows, not only as milestone exits.

**Options:** (a) add the rows; (b) leave section 9 as it is. **Recommended: (a).** No product decision or promise changes; only the assurance plan grows.

**Meanwhile:** none.

### 2.13 P-13: VM clones in the copy-the-files test

**Findings:** R2-004.

**The plan now**
- Section 9, "Copy-the-files test": "Clone the profile, database and keystore to a second machine and to a VM clone. It must not unlock, on all three systems, on every release."
- "How the plan gets verified": "a cloned profile does not unlock on a second machine or a VM clone". The M0 exit: "the copy-the-files test fails as intended on each".

**What is wrong**
1. A VM clone that carries the virtual TPM's state has the same TPM seeds. Its key files load, and the local-unlock record opens with the password. Manual test L1, stage 2/3 (a restart of the same swtpm state) shows this at the TPM level; stage 3/3 (a fresh swtpm) is the copy that fails as intended (`docs/m0/manual-tests.md`).
2. Hypervisors differ: VMware copies the virtual TPM when it clones [unverified for each version]; manual tests W5 (Hyper-V) and L6 record what each one does.
3. No client-side check can tell such a clone from the original. The counter and own-signature checks detect it only once the clone signs (00 section 7.5, note; 05 section 3.13), which THREAT_MODEL.md T-DEV-06 accepts ("Detected only when the clone signs").

**Options**
- (a) Restate the promise: "On a device with chip keys, a cloned profile does not unlock on a second machine, or on a VM clone that gets a new virtual TPM. A clone that carries the virtual TPM's state is the same device, detected only by the counter and own-signature checks (T-DEV-06). Tier C keystore devices behave as the "Copying files to another machine" row of the Requirement 4 table states." The "How the plan gets verified" line changes the same way.
- (b) As (a), and give virtual-TPM devices their own tier rules in spec 07, which says nothing about virtual TPMs today.
- (c) Keep the promise as written. It cannot pass.

**Recommended: (a).**

**Meanwhile:** manual tests L6 and W5 record both outcomes, neither is a probe failure, and the M0 exit checklist row stays "waiting for a decision" (`docs/m0/manual-tests.md`, "Open questions", item 1). THREAT_MODEL.md T-DEV-06 maps to an M2 counter and own-signature test, with the clone outcomes from L6 and W5. T-DEV-01's residual and the V-COPY definition (THREAT_MODEL.md section 0.4) name the clone that carries the virtual TPM's state; V-COPY is left as the plan's test until you decide.

### 2.14 P-14: Tauri on Ubuntu LTS and the Electron trigger

**Findings:** R2-001. Facts from `spikes/tauri-shell/README.md` section 8.3, re-checked there on 2026-12-08.

**The plan and decisions now**
- D-11: "current Ubuntu LTS, Fedora and Debian stable".
- Plan section 1, "Electron or Tauri": "Tauri 2, with the UI treated as untrusted. Electron stays the fallback if the M0 Linux spike fails". The risk table, "Linux parity" row: "Tiers, the Electron fallback, native packages first". Section 7, Linux: native `.deb` and `.rpm` packages first, Flatpak later.
- The spike README's section 9 sets the Electron triggers; trigger 2 is a distribution patch lag of more than 30 days for a WebKitGTK advisory that includes remote code execution.

**What is wrong**
1. Ubuntu 24.04 and 26.04 are frozen at WebKitGTK 2.52.6. The last security upload was USN-8703-1 on 2026-08-31.
2. On 2026-12-08, WSA-2026-0006 (fixed upstream in 2.54.0) has been unfixed on both for 70 days and WSA-2026-0007 for 20 days. Both include code-execution CVEs, and the open CVE-2026-43670 is a CSP bypass.
3. Ubuntu marks them "Vulnerable, fix deferred" and says: "It is no longer possible to update stable Ubuntu releases to newer versions of webkit2gtk."
4. So every release that D-11's "current Ubuntu LTS" can mean today runs an engine with known, unfixed vulnerabilities, and Electron trigger 2 fires on **2026-12-18**, when WSA-2026-0007 passes 30 days, if Ubuntu LTS is still on the supported list.

**Options** (`spikes/tauri-shell/README.md` section 8.3)
- (a) Linux go on Fedora and Debian stable only; Ubuntu LTS refused. Changes D-11 (Ubuntu LTS removed) and the risk table's "Linux parity" row (a narrower Linux list). Cost: drops the most common desktop Linux family.
- (b) Keep Ubuntu 24.04 and 26.04 and accept a WebKitGTK frozen at 2.52.6 with no announced fix path: record it as a residual risk in the plan's risk table, enforce a startup warning when the runtime WebKitGTK is below a floor kept in the signed update metadata, and rewrite Electron trigger 2 so it is not tripped silently. D-11 unchanged. Cost: known, unfixed code-execution and CSP-bypass CVEs in the engine that renders vault data; the warning fires on every Ubuntu install.
- (c) Electron on Linux only: Arg ships Chromium updates itself there. D-11 unchanged; the "Electron or Tauri" decision and the "Linux parity" row change to two shells. Cost: two shells to maintain, each with its own self-test; the core is unchanged (plan section 5).
- (d) Electron everywhere. Reverses the "Electron or Tauri" decision. Cost: loses what Tauri gives on macOS (measured) and Windows (reasoned).
- (e) On Ubuntu, ship only through a channel whose WebKitGTK tracks upstream, for example Flatpak on the GNOME runtime. D-11 changes to "Ubuntu through Flatpak"; contradicts section 7's "native packages first", and the risk table gains TPM and Secret Service access inside the Flatpak sandbox [both unverified, as is how promptly that runtime ships WebKitGTK security releases].

**Recommended: (a) now, a short check of (e) in M1** (the GNOME runtime's WebKitGTK update dates for the last few advisories, and TPM and Secret Service access under Flatpak), **and (c) if (e) fails that check and Ubuntu support is required. Not (b):** with no announced fix path the risk is not a lag but a permanently unpatched engine. Whichever you choose belongs in D-11 and in the plan's risk table.

**Meanwhile:** the spike README keeps Ubuntu LTS out of its narrowed Linux list until you decide. CI job (f) still runs the self-test on `ubuntu-24.04` and `ubuntu-26.04` (`docs/m0/ci.md` section 1), which tests Tauri there but does not make Ubuntu supported. THREAT_MODEL.md T-UI-05 records the unpatched-webview threat; its mitigation and residual follow this decision, and THREAT_MODEL.md section 11, item 15 points here.

### 2.15 P-15: When the repository may become public

**Findings:** R2-049.

**The decision now:** E-05: "Arg is not yet its own git repository. Creating it and the first commit wait for your approval at the end of M0." It says nothing about whether the repository is public.

**Proposed condition for E-05:** any GitHub remote stays private until its content has been checked for publication. A public copy leaves out working notes and experiments that are not meant for others.

**Options:** (a) add the condition to E-05 (recommended); (b) decide when the repository is created.

## 3. Open questions

### 3.1 Decisions for the user

Each line names the options; the proposal gives the evidence.

1. **Decision for the user: P-01, revocation and recovery promises.** (a) Reword; (b) reword and shorten the default offline window; (c) change the mechanisms, reversing D-03 and D-05. Recommended: (a).
2. **Decision for the user: P-02, tier A.** (a) Credential activation run by someone other than the device's user, counted for other members only when recorded in the roster by another user's Organizer, Owner or Admin device; (b) Windows AIK certificates only; (c) no tier A in v0.1. Recommended: (a).
3. **Decision for the user: P-03, guess limit, weak lockout settings, Windows local unlock and Windows quick unlock.** Limit (A), (B) or (C); device tier under weak lockout settings (i), (ii) or (iii); Windows local unlock (a), (b) or (c), with a D-03 amendment under (b) or (c); quick unlock (a), (b) or (c). Recommended: (A), (i), local unlock (a) and quick unlock (a).
4. **Decision for the user: P-04, CRA and law.** (a) Conformity as a launch criterion, budget re-estimated (D-10); (b) launch before 11 December 2027. Recommended: (a).
5. **Decision for the user: P-05, macOS key storage** (libraries.md section 17.2, decision 7). (B) the blob option, CryptoKit blobs through a Swift shim; (A) the keychain option, `security-framework` with the data-protection keychain. Recommended: (B).
6. **Decision for the user: P-06, minimum systems (D-11) and mode 3.** macOS 13 kept or raised to 14; Windows 10 dropped at launch or kept; Linux mode 3 deferred or researched. Recommended: keep 13; drop Windows 10 at a launch after 12 October 2027; defer Linux.
7. **Decision for the user: P-07, libraries.** Software P-256 (A), (B) or (C); `opaque-ke` 5.0.0-pre.0 or 4.0.1; Noise suite; local database and its provider; OPAQUE audit scope (decision 8, budget D-10). Recommended: (A), 5.0.0-pre.0, standard Noise through `snow =0.10.3`, SQLCipher for v0.1 without vendored OpenSSL.
8. **Decision for the user: P-08, product defaults.** (a), (b) or (c). Recommended: (a).
9. **Decision for the user: P-09, what the server sees.** (a) Extend the list; (b) encrypt queue details in v0.1. Recommended: (a).
10. **Decision for the user: P-10, extension updates.** (A), (B) or (C). Recommended: (A), with (B) researched in M3.
11. **Decision for the user: P-11, landscape corrections and rules.** (a) Describe the specified mechanisms; (b) adopt changes 4 to 6 literally. Recommended: (a).
12. **Decision for the user: P-12, section 9 rows.** Add them or not. Recommended: add.
13. **Decision for the user: P-13, VM clones in the copy test.** (a) Restate the promise; (b) restate it and add virtual-TPM tier rules to 07; (c) keep it. Recommended: (a).
14. **Decision for the user: P-14, Tauri on Ubuntu LTS, before 2026-12-18.** (a) Fedora and Debian stable only; (b) keep Ubuntu LTS with the risk recorded; (c) Electron on Linux only; (d) Electron everywhere; (e) Ubuntu only through Flatpak. Recommended: (a) now, check (e) in M1, (c) if (e) fails and Ubuntu is required; not (b).
15. **Decision for the user: P-15, when the repository may become public.** (a) Add the condition to E-05; (b) decide when the repository is created. Recommended: (a).

### 3.2 Questions that wait for a measurement or for counsel

1. Does the TBS throttle apply to TPM 2.0, and do device keys stay usable under it (the M1 test of 07 section 3.5, not M0; P-03)? Whether device keys stay usable during a TPM DA lockout is manual test W6 (M0, optional, lab only).
2. Does the Platform Crypto Provider agree P-256 keys on physical Intel, AMD, discrete and Pluton TPMs, and do ECC keys need Windows 10 21H2 (probes 1 and 2; P-06)?
3. Do keychain-held enclave keys created from Rust survive an app restart and a reboot (macOS spike; P-05)?
4. Is a Windows Hello signature repeatable enough to derive a key (only if P-03 quick-unlock option (b) is wanted)?
5. CRA Art. 32(5) for open-source clients with a closed server, harmonised standards and notified-body lead time, Art. 4(3) for the beta, NIS2 and Data Act scope, and the TOTP and gateway classes (landscape.md Q-1 to Q-4 and Q-7; P-04).
6. How each browser store delivers and installs extension updates (P-10).
7. How common is an empty lockout authorization on Linux machines (manual test L2, step 8, machines H1 to H6; P-03)? It weighs on device-tier option (ii) only.

## 4. Dependencies

### 4.1 Labels, error codes and test vectors

This file defines no labels, statement types, error codes or test vectors. P-08 names, without using, the label `arg/S1/hpke/vault-key-to-device` (Foreseen in 00 section 6.2, not used in v0.1), which 04 section 6.5, question 1, proposes for vault-scope device binding after v0.1.

### 4.2 Spec changes needed whatever you decide

These fix spec text that contradicts the plan as it stands, or another spec file; they do not wait for the decisions above.

| File and section | Change | Proposal |
|---|---|---|
| 02 section 5.2, "Organizer, admin, insider" row | Add that a recovery designee reaches the member's `AK` after the waiting period unless the member cancels, and without waiting if the server colludes (06 section 5.1, SC-02); an emergency contact gets the chosen vault keys after the waiting period | P-01 |
| THREAT_MODEL.md section 8, L-08 | Cover recovery designees and emergency contacts as well as the Recovery Kit | P-01 |
| 06 section 3.4.6, step 3; 06 section 5.1, SC-08; 04 DEP-11; THREAT_MODEL.md T-RCP-02 and RR-05 | Follow 07 sections 3.8 and 3.9: tier A needs credential activation run by the verifier (for its local tier only, 07 section 2.2, rule 3) or recorded in the roster by another user's Organizer, Owner or Admin device; a user's own devices count only for that user; the server's own derivation is a second line. Done in round 2 (2026-12-08), with 03's `device_activation` entries | P-02 |
| THREAT_MODEL.md section 9.2, RR-03 | List the metadata of P-09 | P-09 |
| THREAT_MODEL.md section 6, G-2 row; T-SRV-17; section 11, item 10 | The designee hand-over is defined (06 sections 2.3 and 3.9, step 7); its review stays open | P-11 |
| 02 section 6.4, questions 1, 8, 11, 14; 07 section 6.4, questions 1 to 5; THREAT_MODEL.md section 11, items 1, 3, 8, 12 | Name the proposal here that carries the same decision | P-01 to P-03, P-07, P-10, P-12 |

## 5. References

Read on 2026-12-08: `docs/PLAN.md`; `docs/DECISIONS.md`; `docs/THREAT_MODEL.md` sections 0.4, 5, 6, 8, 9.2 and 11; spec files 00 to 07 at the sections cited (several were being revised in round 1 while this file was written, so their wording may have moved on); `docs/research/platforms.md` sections 1, 3, 4, 7 to 10; `docs/research/libraries.md` sections 5, 9, 10, 12 and 17; `docs/research/landscape.md` sections 1, 4 to 7; `docs/m0/ci.md` section 3.4; review round 1 findings R1-006, R1-007, R1-008, R1-009, R1-033 to R1-039 and R1-084, with their verifiers' notes. For round 2, also: 07 sections 2.3, 3.1, 3.2.2, 3.2.3, 3.10 and 6.4; 02 sections 2.9 and 3.8; 03 section 2.4; 06 sections 2.4, 2.8, 2.10 and 3.4.6; `docs/m0/manual-tests.md` test L2; `spikes/linux-tpm/README.md` and `src/da.rs`; libraries.md section 6.1; `docs/spec/OPEN_QUESTIONS.md`; findings R2-014 and R2-022 with their verifiers' notes. For P-13 to P-15 and the round-2 additions to P-02 and P-03: plan sections 1, 7, 9, 11 and "How the plan gets verified"; DECISIONS.md D-03, D-11 and E-05; `docs/m0/manual-tests.md` tests L1, L6 and W5 and its "Open questions"; `spikes/tauri-shell/README.md` sections 6, 8.3 and 9; 07 sections 3.5, 3.9 and 6.4, questions 4 and 13; findings R2-001, R2-004, R2-008 and R2-049. For the corrected P-02 bullets: 07 sections 2.2, 3.8, 3.16, 3.17 and 5.3; 04 sections 2.8 and 3.3, GV-8, R-15 and SD-3. Web sources were read by the research notes on the dates they state and were not re-read here.
