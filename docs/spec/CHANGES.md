# Specification changes

## v0.14, 2027-01-02

What building several vaults of one's own showed (M4, work package 2). No format, label or code changed. No reviewer has read any version yet, and every format stays provisional until one has (M-13, M2-08).

| File | Change | Decision or source |
|---|---|---|
| 05 | Section 3.16: a vault that the server lists only some time after a recovery is unconfirmed. A removal first looks for vaults that only the removed device had, and a device that removes itself names them. Nothing takes the place of a closed first vault. Section 3.1: no new vault while a removal is not covered, and what a device does when nobody answers. Section 4.2: how the server takes a genesis that does not come with a sign-up | M4-22 to M4-25 |
| 06 | Section 3.5: the same for the order of a removal, and for self-removal | M4-23 |
| 00 to 04, 07, 08 | Header only | |
| `vectors/` | Unchanged | |
| `docs/THREAT_MODEL.md` | Unchanged | |
| `OPEN_QUESTIONS.md` | Header only: still 45 open | |

## v0.13, 2027-01-01

What M4, the family product, needs before its code (work package 1; `docs/m4/DESIGN.md` section 13). Two formats changed, the device list and the device-bound wrap. New are three labels, one statement type, one wrap kind and one error code. No reviewer has read any version yet, and every format stays provisional until one has (M-13, M2-08).

**Accounts made before this version no longer open.** Their device lists have the old form. Only test accounts existed (M4-05).

| File | Change | Decision or source |
|---|---|---|
| 00 | Sections 6.2 and 7.2: labels for the hash of device evidence, for fill reports and for the inner seal of device-bound keys; statement type `0x000D`. Section 8.4: a contradiction rejects a statement, and only a proven fork stops a log. Section 10: `Unsupported` | M4-04 to M4-06, M4-10 |
| 01 | Section 2.6: a generation record holds hashes of its two wraps, 136 and 168 bytes instead of 221 and 297. `AccountKeyWraps` holds the wraps. Sections 3.1 to 3.4 and 3.7 follow. Section 3.3: what a device does when the server keeps a link back. Sections 2.4 and 2.5: wrap kind `0x0012`, and a larger outer box. Section 6.5, question 4: closed | M4-04, M4-05, M4-15 |
| 02 | Section 6.4, question 10: closed | M4-13 |
| 03 | Section 2.1: a device record holds a hash of its evidence. Section 2.2: `Detached`, which travels beside an entry. Sections 4.1 to 4.3: how the server stores, checks, serves and erases it. Sections 2.7 and 3.8: what proves a fork, and what a contradiction does instead. Section 2.10: what a version without businesses and groups answers. Section 3.7.3: an organizer's device that hears nothing from the others. Section 3.9.4: the inviter confirms who accepted. Section 6.5, questions 5, 12, 13, 15 and 16: closed | M4-05, M4-10, M4-11, M4-15, M4-16, M4-20 |
| 04 | Section 2.1, C-7: no edit for a single item. Sections 2.4, 3.5 and 3.6: device-bound keys are sealed twice. Section 3.3: what the dialog proposes for a Restricted member. Section 3.7: the user name of a fill-only login can be seen and copied. Section 3.13: a Manager takes over what a leaver arranged in shared vaults. Section 3.14: fill reports. Section 6.5, questions 2, 4 and 11: closed | M4-03, M4-04, M4-06 to M4-08, M4-12 |
| 05 | Section 2.9: no writing right from an item-level grant. Section 3.13: the cache holds the links of the account-key chain, and a missing one never costs the cache. Section 3.16: several personal vaults, which was left open in v0.4. Section 5.3: what is sent about fills. Section 6.5, question 6: closed | M4-03, M4-05, M4-06, M4-21 |
| 06 | Sections 3.4.4, 3.6 and 3.8 follow 01 and 03. Section 3.13: what an organizer sees before removing somebody. Section 3.17: a deletion erases wrapped keys and evidence, also where the device list stays. Section 6.5, question 10: closed | M4-05, M4-07 |
| 07 | Section 2.3: `EvidenceHash`. Sections 3.8, 3.9, 3.14, 3.16 and 4 follow 03. Section 6.4, question 11: closed | M4-04, M4-05 |
| 08 | Header only | |
| `vectors/` | New: `03-logs/detached.json`. New cases in `01-keys/account-key-generation.json` and `ak-chain.json`. 22 files changed with the format of the device list | 01 section 6.3; 03 section 6.3 |
| `docs/THREAT_MODEL.md` | Status v0.13. T-END-02: closed by the second seal, and RR-13 withdrawn. T-INS-08: one member can no longer stop a log. RR-03: no evidence on the server after a deletion. Section 11, items 2, 7 and 9 | M4-04 to M4-06, M4-10 |
| `OPEN_QUESTIONS.md` | Ten questions closed: OQ-01, 06, 15, 16, 18, 19, 21, 22, 24 and 64. Now 45 open (6 for you, 17 for the external review, 22 engineering) | M4-03 to M4-15 |
| `docs/PLAN.md` | Section 3.1: how a device-bound item is sealed. Section 4: what the server sees. Section 10: the beta moves from M4 to M5 | M4-01, M4-04, M4-05 |

What the code has of this: everything about decision M4-05 (the device list, `Detached`, the key chain). The rest is text that the later work packages of M4 build, each with its test cases.

## v0.12, 2027-01-01

What the security review of the extension found (M3, work package 13; `docs/m3/SECURITY_REVIEW.md`). No format, label or code changed. No reviewer has read any version yet, and every format stays provisional until one has (M-13, M2-08).

| File | Change | Decision or source |
|---|---|---|
| 02 | Section 2.9: what a browser got counts as use of Arg only if somebody touched the computer within the last minute | M3-83 |
| 08 | Section 3.8, rules 1 and 3: a yes lifts the limits on logins and requests, never the one on changes, and a question stays as it is until it is answered. Section 3.7, "A typed login that waits", rule 3: which one makes room for a sixth. Section 3.9, E-10: at most four typed logins in 30 seconds. Section 3.2, item 1: macOS 27 may keep the app out of a browser's folder. Section 5.2, "A hijacked extension" and "A web page": follow these | M3-81 to M3-84 |
| 00, 01, 03 to 07 | Header only | |
| `vectors/` | Unchanged | |
| `docs/THREAT_MODEL.md` | Status v0.12. T-EXT-02: a page makes up logins. T-EXT-06: the limits after a yes, and keeping Arg open. T-SUP-04 and section 11, item 8: the answer to P-10 (B) | 08 sections 3.7 to 3.9; `docs/m3/STORE_UPDATES.md` |
| `OPEN_QUESTIONS.md` | Header only: still 55 open | |

## v0.11, 2026-12-28

The browser's way to Arg on Windows and Linux, as built (M3, work package 11). No format, label or code changed. No reviewer has read any version yet, and every format stays provisional until one has (M-13, M2-08).

| File | Change | Decision or source |
|---|---|---|
| 08 | Section 3.1, item 2: a Unix socket on Windows too, instead of a named pipe. Section 3.2, item 1: the registry on Windows, and browsers that share a place. Section 3.2, item 3: how A closes a connection. Section 3.2, items 5 and 6: who calls, on Windows and Linux. Section 3.9, E-6 and E-10: a script keeps the worker awake while the user is at a login form, and says which origin its message comes from. Section 6.5, question 2: closed | M3-70, M3-71, M3-74, M3-79 |
| 00 to 07 | Header only | |
| `vectors/` | Unchanged | |
| `docs/THREAT_MODEL.md` | Status v0.11. T-EXT-01 and T-EXT-05: the caller check on each system. T-DEV-04: when Arg on Linux locks | 08 section 3.2 |
| `OPEN_QUESTIONS.md` | OQ-89: closed. 55 open | 08 section 6.5 |

## v0.10, 2026-12-28

What Arg's own window needs for browsers and devices (M3, work package 10). Device names use the item format as it is. No format, label or code changed. No reviewer has read any version yet, and every format stays provisional until one has (M-13, M2-08).

| File | Change | Decision or source |
|---|---|---|
| 02 | Section 2.9: what counts as idle for the automatic lock | M3-04, M3-61 |
| 05 | Section 2.2, rule 8: the item that holds the names of the user's devices. Sections 3.17 and 6.3 follow | M3-20, M3-62 |
| 06 | Section 3.5: a removal shows ids, names and fingerprints. Section 6.5, question 14: built | M3-20 |
| 08 | Section 3.3, item 8: a second start of Arg asks the running one to come forward. Sections 2.3 and 3.1 follow. Section 3.2, item 1: when the app writes a browser's file. Section 3.4: closing Arg's window ends the code. Section 3.8, rule 4: the list of fills shows a login's present title | M3-63 to M3-66 |
| 00, 01, 03, 04, 07 | Header only | |
| `vectors/` | `05-vault/item-record.json`: an item with device names | 05 section 6.3 |
| `docs/THREAT_MODEL.md` | Status v0.10. T-DEV-04: use of the computer keeps Arg open. T-DEV-07: names of devices. T-EXT-07: a program can hold Arg's place | 02 section 2.9; 05 section 2.2; 08 section 3.3 |
| `OPEN_QUESTIONS.md` | Header only: still 56 open | |

## v0.9, 2026-12-28

One rule for the extension, found by the attack suite (M3, work package 9). No format, label or code changed. No reviewer has read any version yet, and every format stays provisional until one has (M-13, M2-08).

| File | Change | Decision or source |
|---|---|---|
| 08 | Section 3.9: E-11 is new. The popup page works only in the popup of E's button. Section 5.2, "Another extension": follows it | M3-56 |
| 00 to 07 | Header only | |
| `vectors/` | Unchanged | |
| `docs/THREAT_MODEL.md` | Status v0.9. T-EXT-02: another extension opens the popup page | 08 sections 3.9, 5.2 |
| `OPEN_QUESTIONS.md` | Header only: still 56 open | |

## v0.8, 2026-12-28

What saving, updating and creating logins from the browser needs, with the optional automatic question (M3, work package 7). Three requests are new; nothing else in the message format changed. No label or code changed. No reviewer has read any version yet, and every format stays provisional until one has (M-13, M2-08).

| File | Change | Decision or source |
|---|---|---|
| 08 | Sections 2.6 and 2.7: `offer`, `offers` and `settle`. Section 3.7: what A does with them, and how long a typed login waits. Section 3.8: how they count. Section 3.9: E-6 names the one message there is; E-9 and E-10 are new. Sections 3.10, 3.11, 5.2 and 5.3 follow. Section 6.5, question 4: closed | M3-49 to M3-52 |
| 00 to 07 | Header only | |
| `vectors/` | `08-extension/messages.json`: the three requests and their answers | 08 section 6.3 |
| `docs/THREAT_MODEL.md` | Status v0.8. T-EXT-02 and T-EXT-06: typed logins | 08 sections 3.9, 5.2 |
| `OPEN_QUESTIONS.md` | OQ-91: closed. 56 open | 08 section 6.5 |

## v0.7, 2026-12-26

The helper, the local connection and the caller check, as built on macOS (M3, work package 4). No format, label or code changed. No reviewer has read any version yet, and every format stays provisional until one has (M-13, M2-08).

| File | Change | Decision or source |
|---|---|---|
| 08 | Section 3.1, item 2: where the app listens. Section 3.2, item 2: the helper speaks after the extension and refuses an extension that is not Arg's. Section 3.2, item 5: how the calling program is found on macOS, what is recorded, and a browser that has updated itself. Section 3.4, rule 4: what answers an open question. Section 3.10, item 1: how soon a waiting connection ends. Section 6.5, question 2: settled for macOS | M3-35 to M3-38 |
| 00 to 07 | Header only | |
| `vectors/` | Unchanged | |
| `docs/THREAT_MODEL.md` | Status v0.7 | |
| `OPEN_QUESTIONS.md` | OQ-89: settled for macOS. Still 57 open | 08 section 6.5 |

## v0.6, 2026-12-25

What building the core's side of the channel settled (M3, work package 3), and the call that finishes a recovery whose last answer was lost. No format, label or code changed. The server has one more read call. No reviewer has read any version yet, and every format stays provisional until one has (M-13, M2-08).

| File | Change | Decision or source |
|---|---|---|
| 08 | Section 2.7: what `no_match`, `not_available` and `not_saved` cover. Section 3.6.4: which hosts resemble each other, exactly. Section 3.7: a change and its list entry are stored in one step; a fill does not wait for the server; the length of a created password. Section 3.8: a third limit, on changes of one login; what counts, and until when Arg asks. Section 3.10: a lock and a wipe end the connections first. Section 5.2: what the third limit does against a hijacked extension. Section 6.3, item 6 | M3-28 to M3-32 |
| 06 | Section 3.10: "A lost answer". Sections 3.8, 4.2 and 6.5, question 15 follow it | M3-21, M3-33 |
| 01 | Section 3.10, Z-5: a lock does not wait for the server | M3-28 |
| 05 | Section 3.17, rule 2: an export may leave a fill-only item out as a whole, and says how many | M3-29 |
| 00, 02, 03, 04, 07 | Header only | |
| `vectors/` | New: `08-extension/addresses.json` | 08 section 6.3 |
| `docs/THREAT_MODEL.md` | Status v0.6. T-EXT-06: the limit on changes | 08 section 3.8 |
| `OPEN_QUESTIONS.md` | Header only: still 57 open | |

## v0.5, 2026-12-25

A new part, 08, for the channel between the desktop app and the browser extension (M3, work package 2), and your two decisions of 2026-12-24. No format, label or code of files 00 to 07 changed. No reviewer has read any version yet, and every format stays provisional until one has (M-13, M2-08).

| File | Change | Decision or source |
|---|---|---|
| 08 (new) | The channel: pairing code, two Noise handshakes, frames, requests and answers, address rules, limits, rules for the extension, vectors | M3-01 to M3-04; M3-22 to M3-27 |
| 00 | Sections 1.1, 1.2, 1.5 and 12: file 08. Section 2.3, item 9: its compositions. Section 3.1: what lies outside the suite. Section 5: `pairing_id`. Sections 6.1 and 6.2: label class `noise` and four labels. Sections 10.2 and 10.3: 08's codes stay on the device | 08 |
| 01 | Section 3.10, Z-2: it said that no secret reaches the UI or the extension, which contradicts reveal, copy and fill. It now names the ways in which an item's secret fields may leave the core; for keys it is unchanged | 08 section 3.7; 04 section 3.7 |
| 04 | FO-1 and FO-2 point to 08 for the fill channel and the matching rules | 08 sections 3.6, 3.7 |
| 05 | Section 2.2: 08 section 3.6 says how a `UrlRule` is read | 08 section 3.6 |
| 06 | Section 6.5: question 14 (device names) and question 15 (a lost commit answer) decided. The sections that change with them follow when they are built in M3 | M3-20, M3-21 |
| 02, 03, 07 | Header only | |
| `vectors/` | New: `08-extension/`, with five files. `addresses.json` comes with the core's matching code | 08 section 6.3 |
| `docs/THREAT_MODEL.md` | Status v0.5. T-EXT-01 and T-EXT-02 rewritten for 08; new T-EXT-03 to T-EXT-08; P4, TB-2, AS-12 and T-SUP-04 say that the extension holds a channel key and no vault key | 08 section 5 |
| `OPEN_QUESTIONS.md` | OQ-86 and OQ-87 decided; OQ-88 to OQ-91 added. Now 57 open (15 for you, 17 for the external review, 25 engineering) | 08 section 6.5 |

## v0.4, 2026-12-24

Specification v0.3 updated with what building M2 found (`docs/m2/REPORT.md` section 6) and with M3's first work package (`docs/DECISIONS.md`, M2-28), before the external design review reads it. No reviewer has read any version yet, and every format stays provisional until one has (M-13, M2-08).

Wire formats, labels and codes are unchanged. The new text names codes for checks that had none, states rules that v0.3 left open and that M2 or M3 now implements, and corrects three rules that M2 implements differently (01 section 3.5, rule 5; 05 section 3.13, Opening, step 1; 06 section 4.1, handovers).

| File | Change | Decision or source |
|---|---|---|
| 00 | Section 10.2: the six codes that never leave the device | M2-19 (j) |
| 01 | Section 3.5, rule 5: whether a device T added is still active is judged once the covering generation's entry is applied | M2-15 (d) |
| 02 | Sections 2.11, 3.4 and 3.5: a wrong `tag` or a used sequence number is answered `SessionExpired`. Section 3.2, C11: a wrap that names a newer list than the server serves is `Pending`, not `RolledBack`. Section 3.9, step 6: a local record older than the cache is `LocalRecordInvalid` | M2 report; M2-21 (d); M3-19 |
| 03 | Section 2.1: a possession signature of the wrong form is `BadSignature`. Section 2.7: which heads a fingerprint takes, the fingerprint of a device, and how `ForkEvidence` is checked. Section 3.2: codes for designations and activations. Section 3.4: how a held log is recorded, so the warning after 24 hours is well defined. Section 5.3, item 7 and section 6.5, question 18: one member can stop a log for everyone (new, for the external review) | M1 vectors; M3-12, M3-17, M3-18 |
| 05 | Section 2.9: a genesis needs a signer that is active at the head it names. Section 3.5: what a broken-off pull leaves, that a held log does not stop an unlock, and what happens to an item whose content the server leaves out. Section 3.6: a write whose answer was lost. Section 3.7: several queued writes of one item; what a conflict mark does. Section 3.11, item 4: any device finishes an operation that was cut short. Section 3.13: a cache sealed under a newer generation gives `RolledBack` and is kept. Section 3.15: every removal gets its own fence. Section 3.16: the pin of an adopted vault | M2-21 (c); M3-12 to M3-15 |
| 06 | Section 3.4.3 and 3.4.5: what a changed offer, request or handover shows. Section 3.5, Steps 2 and 6: how a removed device verifies its removal. Sections 3.8 and 3.10: resuming a recovery; every old wrap goes. Section 3.15: a designation that another device added is shown prominently. Section 3.17: what else an account's deletion removes. Section 4.1: a handover stays 24 hours after the approval. Section 6.5, questions 14 (device names) and 15 (a lost commit answer) | M2-16 (c, d); M2-17 (b); M2-18 (e, f); M2-20 (g); M2-21 (b); M2-22 (d); M3-16, M3-17 |
| 04, 07 | Header only | |
| `vectors/` | New: `device-list-replay`, `fork-evidence`, `fingerprint` and `rollback` (03); `vault-adoption` (05); four traces (06). `vectors/README.md` lists what exists and what still waits for M4 and M6 | M2-21 (g) |
| `docs/THREAT_MODEL.md` | Status v0.4. T-SRV-02: the vault pin. New T-INS-08: false fork evidence; RR-14 names it | 03 section 5.3, item 7 |
| `OPEN_QUESTIONS.md` | OQ-85 to OQ-87 added. Now 55 open (16 for you, 16 for the external review, 23 engineering) | 03 section 6.5, question 18; 06 section 6.5, questions 14 and 15 |
| `docs/PLAN.md` | Section 4: Server-Sent Events deliver pushes, not a WebSocket | M2-13 |

Not changed, because these are implementation work rather than specification gaps:
- the client takes a vault pin from case 2 of 05 section 3.16 as confirmation. Only a test profile from before M3 that lost its cache can get there; M4, with several personal vaults, needs the full rule;
- the open points of `docs/m2/REPORT.md` section 6 that name M5 or M6;
- rosters, checkpoints, invites, grants, shared vaults and designee recovery come with M4, and attestation with M6. Until then the code refuses their statements.

## v0.3, 2026-12-13

Specification v0.2 updated with what building M1 found (`docs/m1/REPORT.md` section 6) and with the M2 design decisions (`docs/DECISIONS.md`, M-08 and M2-01 to M2-11). Every format stays provisional until the external design review has read it (M-13, M2-08); no reviewer has read any version yet.

Wire formats are unchanged. Two things are new: the local cache's record format (05 section 3.13, local storage only) and its label `arg/S1/aead/cache-record`. Four limits that v0.2 left unstated are now stated, and they match what M1 already enforces. One error-code conflict is settled.

| File | Change | Decision or source |
|---|---|---|
| 00 | Header: a format-status note (every format provisional until the review). Label registry: `arg/S1/aead/cache-record` | M2-08; M-08 |
| 01 | Section 2.4: the test codes `0xFF00`–`0xFFFE` are unregistered, so production decoders give `UnknownType`. Section 2.6: generation 0 is `Malformed` at decode, before V-1 | M1 (`arg-proto`) |
| 02 | Section 6.4: question 12 decided; question 13 moved to the external review | M2-05; M2-06 |
| 03 | Section 2.2: in `genesis`, 01's check V-4 runs first and gives `Malformed`, not `InvalidTransition` (01 V-4 and 03 named different codes). Section 6.5, question 2 decided | M1; M2-04 |
| 05 | Section 2.7: `metadata` boxes have M = 4,112 and `chain_wrap` M = 48, as section 2.6 gives. Section 2.9: `ItemVersionState` covers content versions only. Section 2.10: `CacheKeyFile.generation` is at least 1. Section 3.13: plain SQLite with every value sealed under `CK` (`CacheRecordContext`), replacing SQLCipher. Section 5.5, item 5 and section 6.5, question 10 follow | M-08; M1 (`arg-proto`) |
| 06 | Section 3.10, step 1 and the closing line: after recovery the user may keep the old password; the re-registration and the new generation still cut off old wraps. Section 6.5, question 2 decided | M2-07 |
| 07 | Sections 2.6 and 3.1: a Secure Enclave key reference is `SHA-256(blob) \|\| blob`, because CryptoKit aborts the process on some damaged blobs. Section 3.18: that mismatch is a lost result; rule 2 says which codes M1 recorded and notes the PCP-after-TPM-clear gap. Section 3.11: DPAPI roaming profiles and domain backup keys [unverified]. Section 6.4: questions 18 (PCP after a TPM clear) and 19 (Linux owner authorization, latency) | M1 (`arg-platform`) |
| 04 | Header only | |
| `docs/THREAT_MODEL.md` | Status v0.3. D1 is the SQLite cache with sealed values. Section 11, item 4 decided | M-08; M2-04 |
| `OPEN_QUESTIONS.md` | OQ-08, OQ-11 and OQ-28 decided (section 5); OQ-09 moves to the external review; OQ-83 and OQ-84 added; OQ-26's decision notes M-08. Now 52 open (15 for you, 15 for the external review, 22 engineering) | M2-04 to M2-07 |
| `docs/PLAN.md` | Amended in place, with a header note: the local cache (sections 3.3, 3.7 and the diagram), the password after recovery (section 3.6), and M2's deliverables (enrollment by SAS on desktop; the cloud region by M5) | M-08, M2-02, M2-03, M2-07 |

Not changed, because they are implementation work rather than specification gaps:
- `noDA` reporting from the Windows backend (07 section 3.1 already requires it);
- request-MAC failures that the M1 server answers with `SessionExpired`;
- the counter floor's missing fetch endpoint;
- `arg_proto::Error` lacking `UnsupportedSchema` and `BadPadding`, which 05 already defines.

M2 fixes these in code (`docs/m2/DESIGN.md`).

## v0.2, 2026-12-09

Specification v0.1 updated for the decisions of the M0 review: you adopted the recommended option of every proposal, P-01 to P-15 (`docs/DECISIONS.md`, "M0 review decisions"; `docs/m0/REPORT.md` section 5.3). No wire format, label or error code changed. Body text that says "v0.1" means the first protocol version, whose scope v0.2 does not change.

The external design review has not yet read v0.1 or v0.2. Its findings go into a later revision (plan section 10, M1 exit).

| File | Change | Decision |
|---|---|---|
| 02 | Section 2.2 moves to `opaque-ke =5.0.0-pre.0` (`default-features = false`, `argon2`, `std`) with Arg's own pins. The checks not yet repeated on 5.0.0-pre.0 are marked "M1 test", and the core's OPAQUE module is not accepted until they pass | P-07, E-08 |
| 02 | Section 2.7: the TPM protector claims the chip's guess limit only where 07 reports a counter the attacker cannot reset. The Secure Enclave row becomes "chip key agreement" and covers the Windows Platform Crypto Provider `LK` | P-03 (A), (a) |
| 02 | Section 3.8, step 4: weak lockout settings label only the record; the device's tier is unchanged | P-03 (i) |
| 02 | Section 5.2, thief row: revocation stops the server path at once, and a device kept offline keeps local unlock until `W` ends. Insider row: without a recovery role, password and device are needed; with one, the member's chip is not | P-01, P-03 |
| 02 | Section 5.3, items 1 and 3; section 6.4, questions 1, 5, 8, 11 and 14 marked decided | P-01, P-03, P-07, P-08 |
| 07 | Sections 2.1, 2.6, 3.1 and 3.5: Windows local unlock is a `chip_hpke` protector with an `LK` in the Platform Crypto Provider (`key_storage` `0x0001`, an `LK` row in 3.1). The TPM sealed object through TBS stays the M1 target | P-03 (a), D-03 |
| 07 | Section 3.10, item 1: Windows' default lockout settings count as weak unless BitLocker has an active TPM protector; weak settings no longer lower the device's tier | P-03 (A), (i) |
| 07 | Sections 5.2 and 5.3, item 5: who can guess locally on Windows in v0.1 | P-03 (a) |
| 07 | Section 6.4, questions 1 to 5, 12, 13 and 14 marked decided | P-02, P-03, P-05, P-06, P-07 |
| 01, 03, 04, 05, 06 | Open questions decided by a proposal are marked decided (01: 9; 03: 6, 10; 04: 1, 9; 05: 7, 10; 06: 1, 6) | P-07, P-08 |
| 00 | Header only | |
| `docs/THREAT_MODEL.md` | Status v0.2. V-COPY, T-DEV-01 and its traceability row: a VM clone that carries the virtual TPM's state is the same device. T-UI-05: Fedora and Debian stable only. RR-03: the full list of what the server sees. RR-12: the v0.1 guess limits. L-08: the plan names the recovery exceptions. Section 11, items 1, 3, 8, 12, 14 and 15 marked decided | P-01, P-03, P-09 to P-14 |
| `OPEN_QUESTIONS.md` | The 26 decided questions move to a new section 5; 54 stay open (20 for you, 14 for the external review, 20 for M1 engineering) | All |
| `docs/m0/manual-tests.md` | The VM-clone checklist row, tests L6 and W5, the local-unlock row and probes 10 to 13 follow the decisions | P-02, P-03, P-13 |

## v0.1, 2026-11-26 to 2026-12-08

First draft, written in M0 and revised after review rounds 1 and 2 (`docs/m0/REPORT.md` section 4).
