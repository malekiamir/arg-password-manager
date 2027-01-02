# 06. Account and device lifecycle

Arg protocol specification v0.14, file 06 of 09. 2027-01-02: a removal looks for vaults that only the removed device had (3.5) (`CHANGES.md`). v0.13, 2027-01-01: an account deletion erases wrapped keys and device evidence also where the device list stays (3.17); the order when a member leaves (3.13) (`CHANGES.md`). v0.12, 2027-01-01: unchanged except this line (`CHANGES.md`). v0.11, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.10, 2026-12-28: a removal shows the names of devices (3.5) (`CHANGES.md`). v0.9, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.8, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.7, 2026-12-26: unchanged except this line (`CHANGES.md`). v0.6, 2026-12-25: how a recovery goes on when the answer to its commit was lost (`CHANGES.md`). v0.5, 2026-12-25: section 6.5, questions 14 and 15 decided (`CHANGES.md`). v0.4, 2026-12-24: codes and server rules that building M2 settled; how a recovery resumes; two open questions (`CHANGES.md`). v0.3, 2026-12-13: a question decided at the M2 design review. v0.2, 2026-12-09: questions decided at the M0 review are marked (`CHANGES.md`). v0.1: draft for the M0 review, 2026-11-28.

This file is normative except paragraphs headed "Reason" or "Note". It uses the conventions of `00-overview.md` (cited as "00 section X.Y") and applies `docs/PLAN.md` ("Hard limits", sections 2, 3.5, 3.6, 6, 8) and `docs/DECISIONS.md` (ARG-S1, D-04, D-05, D-12). Where they disagree with this file, they win.

## 1. Purpose and scope

### 1.1 What this section owns

| Item | Where |
|---|---|
| Sign-up; Recovery Kit format and confirmation; organization creation; recovery designations | 2.1, 3.1–3.3 |
| Enrollment: request, QR, short authentication string (SAS), approval offer, handover (`0x0009`), admin approval, minimum tier | 2.2–2.5, 3.4 |
| Device revocation, wipe, account-key rotation flow | 3.5, 3.6, 3.14 |
| Recovery: kit replacement, Recovery Kit, designee, commit; recovery sessions and statements (`0x000A`) | 2.6, 2.7, 3.7–3.11 |
| Emergency access (`0x000B`, provisional); offboarding; notifications | 2.8, 3.12, 3.13, 3.15 |
| Re-founding a family; account deletion | 3.16, 3.17 |

### 1.2 What it relies on

00 (all conventions); 01 (sections 3.1–3.8, 3.10: keys, wraps, chain, generations, kit and designee wraps, zeroization); 02 (2.5.1, 3.1–3.3, 3.6–3.8, 4.3–4.5: session classes and step-ups, registration, logins, re-registration, local unlock, rate limits, alerts); 03 (2.1, 2.2, 3.2.1, 3.3, 3.5–3.7, 3.9.2, 3.10: entries, possession, designees, roster roles, fences, freshness, joining, bootstrap); 04 (3.3, 3.6, 3.9–3.13: sharing, device-bound grants, groups, revocation, end-of-access events, rotation queue, re-issue); 05 (vault genesis, key commitments, rotation writes, heads, ownership, export); 07 (chip keys, evidence, tiers, key deletion). Section 6.4 lists each assumption.

### 1.3 Terms

| Term | Meaning |
|---|---|
| Subject (U) | The user whose account a flow changes |
| New device (N) | A device with fresh chip keys, not yet in U's device list |
| Approver (E) | An active, unlocked device of U approving an enrollment |
| Designee (D) | An Organizer (family) or Recovery admin (business) named in both the roster and U's list (03 section 3.2.1) |
| Waiting period | Delay before a recovery or emergency request takes effect; server-enforced only (plan section 2, residual risk 7) |
| Fresh password | A master-password login (02 section 3.2) on the acting device within the last 5 minutes |

### 1.4 Where this section composes primitives

Review targets (00 section 2.3, item 6): (1) the commit-then-reveal SAS (2.4), modelled on ZRTP's hash commitment (RFC 6189 section 4.4.1.1); (2) a QR-carried secret used as an HMAC key (2.3); (3) `RK_sig` signing recovery statements and sessions (2.6, 2.7); (4) a designee sealing U's `AK_n` to a device not yet in U's list (2.7); (5) a truncated labelled hash used only as a typing checksum (2.1).

## 2. Data structures

Encoding per 00 section 4; statement payloads sit in a `SignedStatement` (00 section 7.1).

```
struct {
    Id         org_id;
    bytes[32]  roster_anchor;     // entry hash of the roster's seq 0
    HeadRef    roster_head;
} RosterPin;                      // 106 bytes
```

**Code fields** (00 section 4.2, rule 1): `EnrollmentRequest.purpose` and `mode` (2.2), `RecoveryHelloTBS.path` (2.6), `RecoveryOpen.path` and `RecoveryCancel.reason` (2.7). A value not listed is `Malformed`.

### 2.1 Recovery Kit

```
struct {
    u16        version;           // 0x0001: an ARG-S1 kit
    Id         user_id;
    bytes[32]  rks;               // RKS (01 K-14)
} RecoveryKitPayload;             // 50 bytes

kit_check = first 5 bytes of LH("arg/S1/hash/recovery-kit-checksum", Encode(RecoveryKitPayload))
kit_bytes = Encode(RecoveryKitPayload) || kit_check            // 55 bytes = 440 bits
```

**Text form:** `ARGK1-` then `kit_bytes` in Crockford Base32 (88 symbols, most significant bits first, no padding) as 22 groups of 4 joined by `-`. Encoders emit upper case. Decoders strip the prefix, accept either case, ignore hyphens and spaces, and read `I`, `L` as 1 and `O` as 0 (6.6). The printed QR code holds the same text.

**Decode checks, in order:** 88 valid symbols (`Malformed`); `kit_check` in constant time (`KitChecksumFailed`); `version = 0x0001` (`UnknownSuite`); non-zero `user_id` (`Malformed`).

**Reason for truncation.** The checksum only catches typing errors (2⁻⁴⁰ miss rate). Authenticity comes from the derived keys matching the active kit slot (01 section 3.7, step 3); 00's no-truncation rule covers key and statement hashes.

**Printed page:** title "Arg Recovery Kit"; email and creation date as hints; text form; QR code; and: "This kit is a key to your Arg data. Anyone who has it can take over your Arg account after a waiting period, unless one of your devices cancels. Arg cannot recover your account without it or another recovery path. Store it offline." The client MUST NOT upload the kit, put it in a vault or on the clipboard, or write it anywhere but a file or printer the user picks.

### 2.2 Enrollment request and QR

```
struct {
    u16           version;        // 0x0001
    u16           purpose;        // 0x0001 enrollment, 0x0002 recovery
    u16           mode;           // 0x0001 QR, 0x0002 SAS, 0x0003 none (kit recovery)
    Id            user_id;        // the account N asks to join (a claim)
    Id            request_id;     // Random(16)
    Id            device_id;      // Random(16)
    PublicKey     sig_pk;         // DK_sig, usage 0x0001
    PublicKey     enc_pk;         // DK_enc, usage 0x0002
    u16           key_storage;    // 07
    bytes<32768>  attestation;    // AttestationEvidence (07); empty if none
} EnrollmentRequest;

request_hash = LH("arg/S1/hash/enrollment-qr", Encode(EnrollmentRequest))   // never truncated

struct {
    u16        version;           // 0x0001
    Id         user_id;
    Id         request_id;
    bytes[32]  request_hash;
    bytes[32]  qr_secret;         // Random(32); only the offer_tag key
} EnrollmentQr;                   // 98 bytes
```

QR text: `arg://enroll#` plus lowercase hex of `Encode(EnrollmentQr)`. It is shown only on N's screen and never sent to a server.

### 2.3 Approval offer

```
struct {
    u16                  purpose;
    bytes[32]            request_hash;        // of the request as the approver received it
    Id                   subject_user_id;
    bytes[32]            subject_anchor;      // entry hash of seq 0 of U's list
    HeadRef              subject_head;        // approver's pinned head of U's list
    Id                   approver_user_id;    // = subject_user_id for enrollment
    bytes[32]            approver_anchor;
    Id                   approver_device_id;
    bytes[32]            approver_key_hash;   // KeyHash(0x0001, approver DK_sig)
    optional<RosterPin>  designation_org;     // present iff purpose = recovery
} ApprovalOffer;

offer_tag = Mac("arg/S1/mac/enrollment-offer", qr_secret, Encode(ApprovalOffer))   // QR mode
```

The offer travels via the server with `offer_tag` (QR) or `nonce_e` (SAS, 2.4). An authenticated offer supplies the anchors N pins.

**Reason.** 01's inner box binds only `user_id` and generation, not the device-list anchor (03's D1, which assumed it did, is withdrawn; 03 section 6.4). Without an authenticated anchor a server could show N a list of its own devices, to which N would later seal account keys. The QR reaches E optically, so `qr_secret` is shared by both devices and unknown to the server, as with invites (03 section 3.9).

### 2.4 Short authentication string

```
struct { bytes[32] request_hash; bytes[32] nonce_n; } SasCommitInput;
struct { bytes[32] request_hash; bytes[32] commit; ApprovalOffer offer; } SasContext;

nonce_n = Random(32) by N;  nonce_e = Random(32) by the approver
commit  = LH("arg/S1/hash/sas-commit", Encode(SasCommitInput))
okm     = Derive("arg/S1/kdf/sas", nonce_n, nonce_e, Encode(SasContext), 8)   // ikm nonce_n, salt nonce_e
sas     = (okm read as a big-endian unsigned integer) mod 1,000,000, shown as six digits, e.g. "042 917"
```

| # | From | Content | Rule |
|---|---|---|---|
| S1 | N | `EnrollmentRequest`, `commit` | — |
| S2 | Approver | `ApprovalOffer`, `nonce_e` | Only after S1; one S2 per `commit` |
| S3 | N | `nonce_n` | Only after S2; once |

**Reason.** N commits before seeing `nonce_e` and reveals after, so a relaying attacker must fix its values before learning either honest nonce: one guess per run, success 10⁻⁶ ("constrains the attacker to only one guess", RFC 6189 section 4.4.1.1). Failed runs are visible. The SAS is not secret.

### 2.5 Enrollment handover (type `0x0009`)

```
struct {
    Id                  new_device_id;
    bytes[32]           request_hash;
    set<RosterPin; 64>  rosters;           // every roster where U is active, as E pinned it
    set<HeadRef; 512>   vault_heads;       // E's pinned vault-log heads (05)
    bool                ak_wrap_deferred;  // admin approval pending (3.4.6)
} EnrollmentHandover;
```

Its observed head of U's list (00 section 7.6) is the head N pins.

### 2.6 Recovery session

```
struct {
    u16                  suite;
    u16                  path;             // 0x0001 kit, 0x0002 designee
    text<64>             server_identity;  // DEPLOYMENT_ID (02 section 2.1)
    Id                   user_id;
    Id                   device_id;        // recovering device
    PublicKey            candidate_key;    // its DK_sig
    optional<bytes[32]>  kit_key_hash;     // KeyHash(0x0004, RK_sig); iff path = kit
    bytes[32]            login_nonce;      // LoginChallenge (02 section 2.5.2)
    u64                  created_at;       // advisory
} RecoveryHelloTBS;

struct {
    RecoveryHelloTBS     tbs;
    bytes[64]            device_signature; // Sign(DK_sig, "arg/S1/sig/recovery-session", Encode(tbs))
    optional<bytes[64]>  kit_signature;    // Sign(RK_sig, same label and bytes); iff path = kit
} RecoveryHello;
```

Not a statement. It opens a session of class `recovery` (DEP-02-01) and carries the suite and a fresh server challenge (00 section 6.2).

### 2.7 Recovery statements (type `0x000A`)

```
enum { kit(0x0001), designee(0x0002), successor_handover(0x0003) } RecoveryPath;

struct {
    Id                   request_id;           // Random(16)
    Id                   subject_user_id;
    bytes[32]            subject_anchor;
    u16                  path;
    optional<bytes[32]>  device_request_hash;  // 2.2; absent iff successor_handover
    optional<RosterPin>  org;                  // designation's organization; absent iff kit
} RecoveryOpen;

struct { bytes[32] open; u16 reason; } RecoveryCancel;
    // open = StatementHash of the RecoveryOpen
    // reason: 0x0001 not the subject, 0x0002 resolved, 0x0003 other; advisory in meaning

struct {
    bytes[32]           open;
    KeyWrapBody         ak_release;   // 01 section 2.5, kind ak-to-recovered-device
    set<RosterPin; 64>  rosters;      // D's pins of rosters where U is active
} RecoveryRelease;

struct {
    u16  action;                      // 0x0001 open, 0x0002 cancel, 0x0003 release
    select (action) { case 0x0001: RecoveryOpen; case 0x0002: RecoveryCancel;
                      case 0x0003: RecoveryRelease; } body;
} RecoveryPayload;
```

**Kind ak-to-recovered-device** (`0x0010`, 01 section 2.4): wrapped `AccountKeyRef{U, n}`; wrapping `DeviceKeyRef{U, N's device_id, KeyHash(0x0002, N's enc_pk)}`; `HpkeSeal("arg/S1/hpke/ak-to-recovered-device", enc_pk, Encode(WrapContext), AK_n)`, 32 → 48 bytes; carried only in `RecoveryRelease`; N builds the expected context from its own request (01 section 2.3, rule 2).

**Kit counter.** The stateless kit key (00 section 7.5, rule 2) uses `max(c_list + 1, c_seen + 1, created_at)`: `c_list` is its highest counter in the verified list, `c_seen` its highest among recovery statements the server lists for U. The clock term stops a forgotten earlier use from repeating a counter (`Equivocation`).

### 2.8 Emergency-access statements (type `0x000B`)

Provisional: not in the family launch (plan section 1).

```
struct {
    Id         vault_id;
    bytes[32]  vault_anchor;          // vault-log anchor (05)
    u32        version;               // VK version sealed
    bytes[32]  box_hash;              // CiphertextHash of the box (below)
} EmergencyVaultKey;                  // 84 bytes

struct {
    Id                          contact_user_id;
    bytes[32]                   contact_anchor;
    u32                         contact_generation;   // m
    bytes[32]                   contact_uek_hash;     // KeyHash(0x0003, UEK_m)
    Id                          org_id;               // both are active members
    u64                         waiting_period;       // ms, 1 to 90 days; default 7 days
    optional<bytes[32]>         supersedes;           // designation replaced
    set<EmergencyVaultKey; 64>  vaults;
} EmergencyDesignate;

struct {
    u16  action;   // 0x0001 designate, 0x0002 withdraw, 0x0003 request, 0x0004 refuse, 0x0005 cancel
    select (action) {
        case 0x0001: EmergencyDesignate;
        case 0x0002: struct { bytes[32] designation; };
        case 0x0003: struct { bytes[32] designation; Id request_id; };
        case 0x0004: struct { bytes[32] request; };
        case 0x0005: struct { bytes[32] request; };
    } body;
} EmergencyPayload;
```

Box: `HpkeSeal("arg/S1/hpke/emergency-access", UEK_m, Encode(WrapContext{kind emergency-access `0x0011` (01 section 2.4), VaultKeyRef{vault_id, version}, UserKeyRef{contact, m, contact_uek_hash}}), VK_version)`, an `HpkeBox` with ciphertext M = 48. The boxes travel apart from the designation, which commits to each by `box_hash`, so the designation can reach the contact before release without its keys (3.12).

### 2.9 Statement-type rules (00 section 1.5, item 2)

| Type, action | Signer | Extra observed heads | Authorization (00 section 8.6) | Stale signer | Replay, supersession |
|---|---|---|---|---|---|
| `0x0009` | Active device of U | — | U's list at the head named | **Override:** judged at head named | Consumed once by the named device |
| `0x000A` open, kit | U's active kit | — | Pinned state (rule 3) | Default | `request_id` unique; one open request per subject (server) |
| `0x000A` open, designee or handover | Device of D | U's list head | 03 section 3.2.1 items 1–3 at pinned state; handover does not need U active | Default | As above |
| `0x000A` cancel | Kit or designee open: active device of U, or U's active kit. Designee or handover open: active device of its D, or of another designee of U in `org` | U's list head | Pinned state (rule 3); the server applies it in its current state on receipt (4.2) | Default; the closure is terminal | First valid cancel closes |
| `0x000A` release | Active device of D | As open | As open | Default | One per open |
| `0x000B` designate, withdraw, refuse | Owner's active device | Other party's list head | Owner's list, roster (rule 3); the server applies withdraw and refuse in its current state on receipt | Default; withdrawal and refusal are terminal | `supersedes` chain; others terminal |
| `0x000B` request, cancel | Contact's active device | Owner's list head | Contact's list, roster (rule 3) | Default | One open request per designation |

**Reason for the override.** A handover is a one-time bootstrap that a later removal must not undo.

**Cancels, withdrawals and refusals.** The server applies one when it receives it, if its signer is authorized in the server's current state. It also treats a designee open as closed, terminally, once its `recovery_started` (03 section 2.3) closes, that is, when D leaves `recovery_designees` or U stops being an active member (03 section 3.3). The closure is terminal: a later removal of the signer neither reopens the request nor calls for a re-issue (00 section 8.6; SC-11). A device signs one only after a fresh password or OS user presence, as for removal (3.5, Step 0). The subject cannot cancel a successor_handover: P-A was disclosed at join (3.3), and plan section 6 (offboarding, step 5) passes such vaults to a successor. After a cancel of a kit open, U's devices, on verifying it, MUST prompt kit replacement (3.7), because whoever opened it holds the kit and `AK_n` (3.8, step 5). After a cancel of an open that has a `RecoveryRelease`, they MUST rotate (3.6, reason manual), because N holds `AK_n`.

**Reason for the default rule here.** These statements deny the rightful party, and a user with no device has only the kit and designee paths. Judged at a named head, a device removed long ago could sign one naming an old head and close every request, indefinitely.

Besides `recovery_reset` (03), the kit key signs `RecoveryOpen`, `RecoveryCancel` (for any open of its subject) and `RecoveryHello` for its own subject; 03 section 3.2, check 2, covers device-list entries only.

### 2.10 Policies and settings requested

| Name (03 section 2.4 code) | Value | Owner-only | Default (family / business) | Enforced by |
|---|---|---|---|---|
| P-A Admin recovery (`0x0009`) | `bool` | Yes | n/a / false (D-05) | Members' clients (3.3) |
| P-B Designee waiting period (`0x000A`) | `u64` ms, 1 to 30 days | Yes | 172,800,000 (48 h) | Server |
| P-C Minimum kit waiting period (`0x000B`) | `u64` ms, 0 to 7 days | Yes | 0 | Server |

User setting `T_kit` (server-held): kit waiting period without password proof, 24 hours to 7 days, default 48 hours. With password proof the kit waiting period is 24 hours. P-C can raise either (3.8, step 7).

## 3. Procedures

Each procedure stops at the first failed check, reports at most `integrity` or `unsupported` to the server (00 section 10.3) and zeroizes its secrets (01 section 3.10). Section 4.2 summarizes signers and server enforcement per flow.

### 3.1 Sign-up (first device F)

1. Show that Arg cannot reset a password and that losing every recovery path loses the data (plan section 3.6); require acknowledgement.
2. The user enters an email; the server mails a sign-up code, answering identically for registered addresses (02 section 4.4). The code is 02's sign-up token: ≥128 random bits, single use, 24 hours. It proves the mailbox and limits abuse; it authenticates nothing.
3. 01 section 3.1, step 1: chip keys (07), `user_id`, `device_id`, kit `slot_id`. Gather attestation evidence (07). Without a chip, warn of tier C (D-04).
4. `RKS = Random(32)`; derive kit keys (01 section 3.7). Show the kit (2.1); offer print and save.
5. **Confirm:** hide the kit; draw three distinct group positions (of 22) with `Random`; the user types those groups from their copy; compare in constant time. After 3 failures, show the kit again with new positions. Sign-up MUST NOT continue unconfirmed.
6. The user picks a password; run 02 section 3.1, client steps 1–8, with the code, yielding `KEK_mp`.
7. 01 section 3.1, steps 3 and 5–9, with the `RKS` of step 4 here, never a new one (generation 1, device and kit wraps, self-check).
8. Possession (03 section 2.1): device, purpose 1, `introducer = KeyHash(0x0001, sig_pk)`; kit, signed with `RK_sig`, purpose 2, `introducer` = the device's key hash; both `prev = zeros(32)`. Zeroize `RKS` and kit private keys.
9. Sign the device-list genesis with generation 1's record (DEP-01-03; counter 1; no observed heads), the device-wrap statement (04 section 2.5, kind `0x0001`) observing it, and the personal vault genesis with `VK_1` (05).
10. Commit staged record and all step 9 statements atomically in the `staged_confirmation` session (02 section 3.1).
11. Pin own anchor and head (03 section 3.10); create the local-unlock record (02 section 3.8); zeroize `KEK_mp`.

Failure before step 10 commits nothing; the client says the shown kit is void. **Server:** checks the code (02 B7); stages and confirms (02); at commit checks `user_id` unused and verifies genesis (03), wrap (01 S-1) and vault genesis (05); stores atomically. It never receives the kit.

**Reason for kit first.** Printing can outlast the 10-minute staged record (02 section 3.4).

### 3.2 Creating a family or a business

Party: unlocked device C of U.

1. `org_id = Random(16)`. Submit the roster genesis (03 section 2.3): `org_kind` 1 or 2; `creator_anchor` = U's anchor; roles {Organizer} or {Owner}; chosen policies (business: `0x0002`, `0x0003`, P-A to P-C); observing U's list head. After the genesis commits, create the organization directory vault (05 section 3.1) and append `policy_set` `0x000C` naming it (03 sections 2.4 and 3.11).
2. Family: append `recovery_designees_set {U}` unless the organizer declines (D-05). Business with P-A: grant Recovery admin (`role_changed`) and append `recovery_designees_set`.
3. Sign a checkpoint (03 section 3.7.1); pin the roster. Members join by invite (03 section 3.9).
4. The client SHOULD prompt the creator to add a second Organizer (business: a second Owner), and say why: only an Organizer or Owner can appoint one, so if the last one disappears a family stops new sharing after `M` (03 section 3.7.4) and a business loses every Owner-only action, leaving only the exits of 3.16. It repeats the prompt whenever only one Organizer or Owner remains.

### 3.3 Recovery designations

Triggers: U joins an organization with designees; the designee set changes; a designee's generation advances (01 section 3.6); U changes consent; a designee's list gains an exposure event (01 section 3.6, rule 4: rotate with designee_exposed).

| Organization | Offer |
|---|---|
| Family | Per Organizer at join, pre-selected; declinable (D-05) |
| Business, P-A true | Required; shown before the invite acceptance is signed (plan section 3.6) |
| Business, P-A false | Not offered |

**Add** (designee D): (1) fresh password or OS user presence, and `Fresh` (03 section 3.7.4); (2) D is active and in `recovery_designees`; replay D's list to the newest head the roster names; (3) append `recovery_designation` add, observing the roster head; (4) seal `AK_n` to D's current `UEK_m` (kind `0x0005`, 01 section 3.8) observing U's, the roster's and D's heads; (5) tell the user: "D can open your account after a waiting period, without Arg."

**Remove** (consent withdrawn, or D leaves the set; 03 section 5.3, item 2): append `recovery_designation` remove, ask the server to delete D's wraps, and rotate (01 section 3.6, designee_removed; MUST, pending until the next password entry, with 01 section 3.5, rule 4, meanwhile).

**Separate accounts (D-12).** A client MUST NOT accept a business invite (03 section 3.9.2, step 2), or create a business (3.2), with an account that is active in any other organization or whose personal vault holds items. It MUST NOT accept any invite, or create any organization, with an account that is active in a business. Instead it offers a separate account on the same device: a new sign-up (3.1) with its own `user_id`, device keys and kit. Where P-A is true, the client labels that account's personal vault "work: reachable by recovery admins".

**Reason for separate accounts.** A designee's wrap opens `AK_n` (3.9), and through it every vault and group key sealed to the account's `UEK`s in every organization. Only separate accounts keep one organization's designees out of another organization's data and out of personal items (THREAT_MODEL ADV-03d, AB-B1).

### 3.4 Device enrollment

#### 3.4.1 New device N

1. Create chip keys and `device_id`; gather evidence (07).
2. New-device login (02 section 3.3). `AuthFailed`: stop. N holds `KEK_mp` for the 30-minute pending session only.
3. Submit the `EnrollmentRequest` (purpose 1, `user_id` from `LoginChallenge`); in SAS mode also `commit` (S1).
4. Display the `EnrollmentQr`, or "Approve on your other device" (SAS).

#### 3.4.2 Approver E, QR mode

1. Fresh password. E holds a confirmed current `AK_n`; a behind device (01 section 3.2, step 12) refuses.
2. Decode the QR (`Malformed`); `user_id` is E's own (`EnrollmentMismatch`).
3. Fetch the request by `request_id`; recompute `request_hash`. Mismatch: `EnrollmentMismatch`, warn of key substitution, abort.
4. Check `version`, purpose, `user_id`; both keys valid (00 section 3.4) and unseen in the list; `device_id` unseen; fewer than 64 active devices; evidence verified and tier derived without activation (07 sections 3.8, steps 1 to 4, and 3.9). Failure: abort with the 00, 03 or 07 code (07 section 2.8), including `EvidenceInvalid`.
5. Tier gate (3.4.6) before activation: `TierBelowPolicy`, show why, only for a device that cannot reach the minimum even after activation (its evidence has no `keys`, or it is tier C). The gate on N's local tier with the activation is 3.4.4, step 2.
6. Show tier and the server-reported time, place and description (labelled); the user confirms.
7. Refresh own list (03 section 3.5); send the offer (subject = approver = U; `subject_head` pinned) with `offer_tag`. If N's evidence has `keys`, E's signed `ActivationChallenge` (07 sections 2.5 and 3.8, step 5, with `subject_nonce` = `request_hash`) travels with the offer, but never with a re-offer (3.4.4, step 2).

#### 3.4.3 SAS mode (no camera)

1. E: 3.4.2 steps 1 and 4–6 on the relayed request; send offer and `nonce_e` (S2), with E's signed `ActivationChallenge` as in 3.4.2, step 7.
2. N: offer's `request_hash`, `purpose`, `subject_user_id` are its own (`EnrollmentMismatch`); send `nonce_n` (S3).
3. E: recompute `commit`, constant-time compare (`SasMismatch`).
4. Both compute `sas`. E displays it; the user types it on N, which compares in constant time. Mismatch: `SasMismatch`; N warns of interference and suggests the QR.
5. Match: N shows "Code accepted"; E asks the user to confirm N shows it, else aborts.
6. Fresh nonces per run; aborted runs never resume. Clients SHOULD refuse a fourth run per account in 24 hours.

In this mode an offer that was changed on its way shows as `SasMismatch`, because the two codes differ. A request that was changed shows as `EnrollmentMismatch` in step 2.

#### 3.4.4 Possession, add-device, wrap, handover

1. **N**, after authenticating the offer (QR: `offer_tag` with `qr_secret`, constant time, else `EnrollmentMismatch`; SAS: 3.4.3 step 5): fetch U's list; seq 0's hash equals `subject_anchor`; replay to `subject_head` (03 section 3.1); `approver_device_id` is active with `approver_key_hash`. Sign possession (purpose 1, `introducer = approver_key_hash`, `prev = subject_head.entry_hash`). If an `ActivationChallenge` came with the offer, N answers it only now, after authenticating the offer and replaying its list (07 section 3.8, steps 6 to 8), and returns the `ActivationResponse` with its possession signature. If `activator_sig` does not verify, N aborts (`ActivationFailed`) and warns of interference. If it verifies but another check of 07 section 3.8, step 6 or 7, fails (`ActivationFailed`), N still returns its possession signature, without an `ActivationResponse`. N answers at most one challenge per `request_hash`: once it has answered or refused one, it treats every later offer for that request as a re-offer (step 2), and a run that aborts after that point restarts at 3.4.1, step 3, with a new `EnrollmentRequest`.
2. **E:** check the `ActivationResponse` (07 section 3.8, steps 9 and 10; a missing or failed response leaves N at tier B and is shown, not fatal), build the evidence that `DeviceRecord.attestation_hash` names (07 section 3.8, step 11), and apply the tier gate of 3.4.6 to N's local tier, now derived with this activation (`TierBelowPolicy`: abort, show why). Then build the `DeviceRecord`, verify possession (`BadPossession`), append `add_device` with the evidence in its `Detached` (03 sections 2.2, 3.5) as step-up `0x0009` (02 section 2.5.1). The server also checks that what the record names belongs to N's request. On `conflict`: replay, recheck 3.4.2, send a re-offer (new tag in QR mode) without an `ActivationChallenge`. E keeps the first round's `ActivationRecord` (none if that activation failed or did not run) for the rebuilt evidence and its hash and for the tier gate, discards the refetched `EkMaterial` after the recheck (07 section 3.14, item 3), and expects no `ActivationResponse`. N accepts a re-offer only if only `subject_head` changed, it extends the authenticated chain and no `ActivationChallenge` comes with it (else `EnrollmentMismatch`), then re-signs possession.
3. **E,** unless deferred (3.4.6): take its inner box for generation `n` (memory, or its own device wrap's outer layer via `DK_enc`; 01 section 2.4, note) and seal it to N's `DK_enc` as kind `0x0001`, observing the head with `add_device`.
4. **E:** sign and submit the handover, observing that head.

#### 3.4.5 New device completes

1. The server upgrades N to `full` (02 section 3.3, step 4).
2. Verify the handover by 00 section 7.4, with U's list replayed from the authenticated `subject_anchor` to the handover's observed head as pinned state: signer is `approver_device_id`; `new_device_id`, `request_hash` are N's; `add_device` with N's exact keys is present. Failure: `EnrollmentMismatch`; reject, stay pending.
3. Per `RosterPin`: replay from its anchor; U active with `subject_anchor`. Failure: drop the pin; bootstrap per 03 section 3.10, step 3 (residual risk 8).
4. Pin own anchor and head, rosters, and vault heads. The vault heads stay minimums at every later unlock, also with a new cache (05 section 3.16): a log that ends before one is `RolledBack`.
5. Unless deferred, open the device wrap with `KEK_mp` (01 section 3.2), then 02 section 3.2 C10–C13; if `KEK_mp` expired, unlock online.

#### 3.4.6 Minimum tier and admin approval

**Minimum tier.** E MUST refuse a device whose local tier (07 sections 2.2 and 2.10), derived after the activation of 3.4.4, step 2, is below policy `0x0003` of any organization where U is active. Raising the minimum is not retroactive (07 section 2.10, item 3). Grants and vaults apply tiers too (04 GV-8, SD-3).

**Maximum devices.** E and every admin approver MUST refuse, in the same way, a device that would exceed policy `0x000D` (maximum active devices per user) of any organization where U is active; 64 stays the protocol maximum (03 section 3.2).

**Admin approval** (policy `0x0002` true in organization O):

1. E sets `ak_wrap_deferred` and seals no account key to N; rotations (3.6) skip N until approved.
2. The server notifies O's Organizers, Owners and Admins.
3. Admin device A picks U from its verified roster and shows U's identity fingerprint or directory name (03 section 3.11; a server-supplied `user_id` that does not match gives `EnrollmentMismatch`), replays U's list, checks the tier and policy `0x000D`, and shows tier, enrollment time and the device's fingerprint (03 section 2.7). To approve, it runs credential activation where N's evidence has `keys` (07 sections 3.16 and 3.8), and checks N's shared tier in O against policy `0x0003`, counting that activation (07 section 2.10; below it: `TierBelowPolicy`, and A does not approve). It then appends, each observing U's head, first a roster `device_activation` entry carrying its `ActivationRecord` if it has one (03 section 2.3; 07 section 3.17), then `device_status` approved, and signs a checkpoint. Otherwise it appends `device_status` barred. The activation entry goes first so that an approval interrupted between the two appends leaves N unapproved, never approved below policy, until an approver repeats this step.
4. When N is approved everywhere required, any unlocked active device of U seals its inner box to N (3.4.7).
5. Approval gives A no key (plan section 3.5).

**Barred devices:** in a business U's client MUST remove the device (3.5) at the next password entry; in a family it MUST prompt. Until removed the device still receives `AK`.

**Enforcement.** For user-level keys these controls rest on U's own client and the server withholding organization data; a modified client of U can still pass `AK` on (plan section 2, insider). They are cryptographic for device-bound grants (04), and other members' clients reject statements from unapproved devices (03 section 3.3, check 3).

#### 3.4.7 Missing wraps

An active device lacking a current-generation wrap (deferred, or behind per 01 section 3.2, step 12) sends a wrap request (`user_id`, `device_id`, generation): a transport message with no authority, forwarded to the user's other devices. An unlocked device with a confirmed current `AK_n` SHOULD seal its inner box to the requester (kind `0x0001`) if the requester is active, not barred, approved where required and tier-eligible.

### 3.5 Device revocation

Parties: remaining device R of U; server; other members' devices; removed device T.

**Step 0 (R).** Fresh password or OS user presence. Ask the reason (03 section 2.2: 1 retired, 2 lost, 3 compromised, 4 other) and whether someone else could have used T unlocked ("yes" means 2 or 3). Compute I(T) (01 section 3.5, rule 5): the devices added by T, transitively; the active kit if its introducer is T or a device in I(T); and `recovery_designation` adds signed by T or a device in I(T). Show I(T) with ids, names (05 section 2.2, rule 8) and fingerprints. For reasons 2 and 3, by default, in the same operation and before the covering generation: remove those devices, append designation removes, and replace the kit (3.7). For reasons 1 and 4, show I(T) and recommend the same. Re-issue live grants and resolves whose newest revision T signed, re-sign every revocation T signed that is not yet embedded in a vault log (04 section 3.13, item 1), and re-issue emergency designations T signed. The removal never waits for these: where an organization is not `Fresh`, 03 section 3.7.4 refuses them, so R goes on to Step 1 and re-issues once that organization is Fresh. Until then those grants and designations are not live, which fails safe (as 04 section 3.13, item 2).

**Step 1: signed removal (R).**
1. Look for personal vaults that R does not know yet (05 section 3.16): after the removal, a vault that only T had is lost. Then append `remove_device{T, reason}` (03 section 3.5). `LastDevice`: enroll another device first, or recover (3.8, 3.9).
2. Append `device_list_notice` to every roster where U is active before anything else concerning it (03 section 3.6).
3. Append a fence notice (05 section 2.7, reason `0x0001`, subjects {U}, naming U's list head that contains the removal) to every personal vault of U that R has adopted and to every vault where U holds edit or manage, before anything else to those vaults (05 section 3.15, item 1). It needs no password, so it never waits for Step 2.
4. An admin MAY also bar T (3.4.6); barring alone rotates nothing.

**Step 2: server, on commit.** End T's sessions and answer T only `DeviceNotActive`, with one exception: for up to 10 minutes each of those sessions may still read U's device list, so that T can verify its removal (Step 6). Delete every wrap to T (kinds `0x0001`, `0x000D`; 01 S-4, 04 SD-6); notify (3.15). The cache-key file never leaves T (05 section 2.10); T's wipe erases it (3.14).

**Step 2, re-registration (R).** Ask for the password now; if postponed, the rotation is pending (01 section 3.6, rule 3) and 01 section 3.5, rule 4 applies. For reasons 2 and 3, R SHOULD offer a password change (02 section 3.6) over same-password re-registration (02 section 3.7). Stage and confirm, then continue in the same operation.

**Step 3: rotation (R).** Run 3.6 (reason device_removed, X = {T}), committed with the re-registration: in one transaction the server activates the new OPAQUE record, deletes the old (01 S-5), appends the generation and stores wraps. Personal vault keys rotate in that operation. Shared vault and group keys reachable from `UEK_k`, `k ≤ n`, rotate on R at once where R manages them, else on each owner's or manager's device at its next online unlock (04 section 3.11, RO-1). A group key is rotated by `group_key_set` (03 sections 2.3, 3.3), signed by a device of a group member that may hold the seed (04 section 3.9).

**One operation for reasons 2 and 3.** R SHOULD do the removal, the covering generation (and the kit replacement where 01 section 3.5, rule 5, requires it) and the notices as one operation. Until the covering generation is fenced, other members seal nothing to U's `UEK` (03 section 3.7.4, third sender check), so the UI says that sharing with U is paused until then.

**Step 4: device-bound grants.** Each grantor device verifying the removal handles `device_unbound` (04 section 3.6): re-key, seal to remaining named devices, revise without T, open a queue entry. The server already deleted wraps to T.

**Step 5: exposure.** For reasons 2 and 3, queue entries (`device_removed_exposed`) cover every item T could decrypt: R opens them for U's personal items, owners and managers for shared items (04 RO-7). None for reasons 1 and 4.

**Step 6: T.** On `DeviceNotActive`, verify its own list; if removed, wipe (3.14). A T that was locked has no session left to read the list with. It shows `DeviceNotActive` and keeps its encrypted cache, like an offline T.

**Self-removal** is allowed (03), but the removed device MUST NOT create the covering generation; a remaining device does at its next password entry. The next device of U to come online appends the fences of Step 1, item 3. Before it removes itself, the device names the vaults that no other device is known to hold (05 section 3.16).

**Offline-device residual risk.** An offline removed device keeps its cache, `AK_n` in memory if it was unlocked, and its local-unlock record until `W` ends (02 section 3.9), without limit under a modified client (TPM anti-hammering or Touch ID still gate it, 02 section 2.7). Steps 2 and 3 protect only data written afterwards. Server deletion is unverifiable (plan section 3.5); the new generation is the cryptographic control.

### 3.6 Account-key rotation

Inputs: reason (01 `RotationReason`); removed set X (possibly empty); re-registration required for device_removed, recovered, registration_changed. Party: active device R with a confirmed current `AK_n` and `KEK_mp` from this unlock (01 section 3.4, P-1, P-2).

1. Refresh U's list and U's rosters; `n` is current; every exposure event to cover precedes the new record in chain order (01 section 3.5, rule 3).
2. If required, stage and confirm a registration (02 section 3.1) and use its `KEK_mp`.
3. 01 section 3.4 steps 1–9: `AK_(n+1)`, its record, and the `AccountKeyWraps` that the record names (`previous_wrap` and the kit wrap that every generation has); device wraps for every active device not in X, not awaiting approval and not barred in a business organization of U (3.4.6, 3.4.7), keys from the verified list; designee wraps as 01 section 3.4, step 7 (the user's active designation, D in the roster set, U an active member, D's anchor matching, with its skips); personal vault keys rotated (exposure reasons) or re-wrapped, as vault-log entries naming the new head (05 section 3.11). Re-wraps to holders of `AK_n` MAY proceed while not Fresh (03 section 3.7.4).
4. Submit: with re-registration, as step-up `0x0001` or `0x0002` in the confirmation session (02 sections 3.6, 3.7); otherwise append the generation (03 section 3.5), then wraps.
5. On any conflict: 01 section 3.4, step 12 (restart on the new head, or adopt a winning `n+1` and apply 01 section 3.5).
6. After commit: notices (03 section 3.6); designee wraps and vault writes (05); for reasons device_removed, recovered and manual, hand 04 what `UEK_k`, `k ≤ n`, reached (01 section 3.4, step 14).
7. Replace the local-unlock record (02 section 3.8); ask the server to delete generation-`n` designee wraps.

**Other devices of U**, on verifying the record: destroy local-unlock record and quick-unlock box (02 section 3.6); open the `n+1` wrap at the next online unlock; without one, send a wrap request (3.4.7).

**Retention.** Records are kept for the account's life (01 S-8); history is read down the chain; old device wraps MAY be deleted (01 S-7); old kit wraps stay in their records, so a replaced kit still opens generations up to its replacement (01 section 5.5).

### 3.7 Recovery Kit replacement

Active device R, fresh password: (1) new kit (2.1), confirmed (3.1 step 5); (2) its possession signed with the new `RK_sig` (purpose 2, `introducer` = R's key hash, `prev` = pinned head); (3) append one `replace_recovery_kit` carrying generation `n+1` (03 section 2.2; built as in 3.6), reason recovery_kit_replaced, or device_removed or manual inside a removal or compromise, as step-up `0x000A` (02 section 2.5.1); (4) zeroize; tell the user to destroy the old kit, which still opens history to date.

### 3.8 Recovery with the Recovery Kit

Parties: recovering device N; server; U's devices and designees (notified).

1. Read the kit (typed or scanned), decode (2.1), derive kit keys (01 section 3.7).
2. Create chip keys and evidence (07).
3. **Optional password proof:** a new-device login (02 section 3.3) with N's `DK_sig` as `candidate_key`.
4. Get `login_nonce` for the kit's `user_id`; send `RecoveryHello` (kit, both signatures).
5. Fetch U's list: 03 section 3.10 steps 1–3 (replay from genesis; kit keys are the active kit, else `KeyMismatch` (01 section 3.7, step 3; 03 section 3.10, step 2); roster anchors); fetch the newest generation's `AccountKeyWraps` in the same session (03 section 4.3); 01 section 3.7 steps 3–6, giving a confirmed `AK_n`. The server answers that call only to a session that the active kit has proven in step 4, before the waiting period: the kit could open the wrap all along, and the wait protects what comes after.
6. Build N's `EnrollmentRequest` (purpose 2, mode none); sign `RecoveryOpen` (kit) with `RK_sig`; submit. If U has an open request the user did not start, N MAY first cancel it with `RK_sig` in this session (2.9).
7. **Server:** verify; refuse if U has an open request; end time = now + `max(P-C of U's organizations, w)`, where `w` = 24 hours if this `candidate_key` completed a new-device login for U within 30 minutes, else `T_kit`; notify (3.15).
8. Wait; U's devices may cancel. N MUST NOT persist `RKS`; it MAY hold it in locked memory, else the user re-enters the kit.
9. After the end time: 3.10, with the kit as signer.

**After a restart.** N keeps the request's id and the references to its new keys, never the kit. Once the user enters the kit again, N continues the request (02 section 3.13, H4). If that request is over, because it was cancelled or because it was committed and the answer got lost, the kit starts a new one with new ids and keys: none may be used twice (03 section 3.2). In the second case the new kit is needed for that; 3.10, "A lost answer", has the shorter way.

### 3.9 Recovery by a designee

Parties: N; a device of designee D; server; U's devices.

1. **N:** chip keys; the user gives U's email; get `login_nonce` and `user_id` (fake for unknown emails, 02 section 4.4); send `RecoveryHello` (designee, device signature); submit an `EnrollmentRequest` (purpose 2, QR in person or SAS remotely, with D reading the code to U by voice).
2. **D:** fresh password; pick U from D's verified roster of O and show U's identity fingerprint or directory name (03 section 3.11); a server-supplied `user_id` that does not match gives `EnrollmentMismatch`; authenticate the request as in 3.4.2 or 3.4.3; then in D's pinned state check that U is active in organization O, D is in O's designees, U's list holds an active `recovery_designation` (O, D) with D's anchor (03 section 3.2.1), and `Fresh(O)`. Errors: `Unauthorized`, `Stale`. The offer names U as subject, D as approver, O as `designation_org`.
3. **D:** sign `RecoveryOpen` (designee) observing D's, O's and U's heads. While `Fresh(O)` (03 section 3.7.4), also append `recovery_started{subject_user_id = U, open = StatementHash(RecoveryOpen)}` to O's roster (03 sections 2.3 and 3.3). Submit the open as step-up `0x000B` (02 section 2.5.1).
4. **Server:** verify; end time = now + O's P-B; notify. U's devices, U's kit, D and U's other designees in O may cancel (2.9).
5. **Server, after the end time:** release the `0x0005` wrap for (U, D) to D's devices (01 S-3); notify D and N.
6. **D:** open `AK_n` of the current generation (01 section 3.8); an older-generation wrap only: stop, `NoKeyPath`. Check `Fresh(O)`. Seal `AK_n` to the request's `enc_pk`, sign `RecoveryRelease` with the open's heads, zeroize.
7. **N:** verify the release by 00 section 7.4 using the offer's anchors (U, D, O) replayed to the heads named; 03 section 3.2.1 items 1–3; `open` names N's `request_hash`. Open the box with `HpkeOpen` whose key agreement with `DK_enc` runs inside the chip (00 section 2.3, item 4; 07), with the expected context; 32 bytes; confirm against `UEK_n` (01 section 3.2, steps 8, 10). Pin the rosters as 3.4.5, step 3.
8. Run 3.10 with D as signer. D's device checks N's draft: device keys equal the approved request; possession `introducer` is D's key hash; `generation` = current + 1; `recovery_request` names the open; kit possession valid. If all hold, D signs the `recovery_reset` envelope (observing D's and O's heads, 03 section 2.8) without asking again: the human decision was step 2.

### 3.10 Recovery commit and post-recovery state

Party: N with a confirmed current `AK_n`; signer S is the kit or D.

1. A master password that passes the policy (02 section 3.1, step 1). It may be the old one, and the client suggests a new one (M2-07). Stage it in the `recovery` session and confirm it in a `staged_confirmation` login signed by N's `DK_sig` with `candidate_key` present (02 section 3.13); derive `KEK_mp`.
2. New Recovery Kit (2.1), confirmed (3.1 step 5). REQUIRED: the old kit is lost or was just typed into a new machine.
3. `AK_(n+1)` and record (01 section 3.4 steps 1–4, reason recovered), kit wrap to the new kit.
4. Possession for N's `DeviceRecord` and the new kit: `introducer` = S's key hash, `prev` = U's current head.
5. `recovery_reset` payload (03 section 2.2): device, record, new kit, `recovery_request` = the open's hash. Kit path: N signs with `RK_sig` (2.7 counter). Designee path: D signs (3.9 step 8).
6. N's kind `0x0001` wrap of `n+1` under the new `KEK_mp`.
7. Commit staged record, reset and wrap as step-up `0x0008` in that `staged_confirmation` session (02 section 3.13). The server, atomically: request open, uncancelled, past its end time and, for a designee open, its `recovery_started` still open (2.9) (else `WaitingPeriod` or `RequestClosed`); compare-and-swap the reset; activate the new record, delete the old; delete every stored wrap to U's devices, since the reset removes them all, and the `ak_release`; store N's wrap; end the removed devices' sessions as in 3.5, Step 2; upgrade that session to `full`. The answer gives N the login email and the ids of U's personal vaults, which N cannot read anywhere else yet.
8. N then: notices (03 section 3.6); re-signing of the revocations that removed devices signed and that are not yet embedded in a vault log (04 section 3.13, item 2), before the fences; adoption of U's personal vaults (05 section 3.16, case 4) and the fences of 05 section 3.15, item 1, before anything else to those vaults; designee wraps for `n+1`; personal vault key rotation (05); grant re-issue (04 section 3.13, item 2). Owners and managers rotate what `UEK_k` reached (04 section 3.11). If N stops before the end of this step, it goes on at its next unlock (05 section 3.11, item 4).
9. Zeroize; local-unlock record. Businesses requiring approval approve N after a notice (03 section 3.6, rule 2).

| Restored | Not restored |
|---|---|
| All generations via the chain; personal vaults; memberships; user-level grants, shared vault and group keys sealed to `UEK_k`; designations (re-sealed) | Device-bound grants (owners grant again, 04 section 3.6); old devices (removed, wiped, re-enroll with new keys); local-unlock and quick unlock; pending approvals; statements by removed devices until re-issued |

The account ends with a new OPAQUE registration (the password may be unchanged, M2-07), a new generation, a new kit and N as its only device (plan section 3.6).

**A lost answer.** N may not receive the answer to step 7. The account is then either recovered, with N as its only device, or unchanged, and N does not know which. So:

1. Before N sends the commit, it stores beside its request (3.8) the anchor of U's list and a mark that the commit is unanswered. It removes the mark when the server refuses the commit. The mark and the anchor are not secret.
2. While the mark is there, N asks the user for the master password chosen in step 1, and for no kit. N logs in as an enrolled device: a `full` login without `candidate_key` (02 section 3.2).
3. If the server answers `DeviceNotActive`, which it does before it looks at the password (02 section 3.2, S3), N is in no list, so nothing was committed. N removes the mark. If it still holds the kit's keys and the confirmed new kit, it repeats steps 1 to 7. Otherwise the user enters the kit again, and N continues the request (3.8).
4. If the login succeeds, N reads the login email and the vault ids with one more call, which any `full` session may make for its own account. N then does step 8. It checks the list from the stored anchor, its own wrap and the vault as it does after an answer that arrived.
5. The user may instead enter a kit (3.8).

A server that wrongly answers `DeviceNotActive` costs the user another recovery, which it can always do by refusing service. It learns nothing and changes nothing by it.

### 3.11 Quorum admin recovery (planned, M6)

In v0.1 each recovery admin holds a full designee wrap and acts alone after the waiting period; the UI MUST say so. M6, after review: (1) a roster entry fixing `k` of the designee set (03); (2) `AK_n` needing `k` designees, by nested HPKE over every `k`-subset (HPKE only; C(n, k) wraps, 15 for 2 of 6) or by threshold sharing from a vetted library (a new primitive); (3) a `RecoveryPayload` action `approve` from `k` designees before any release.

### 3.12 Emergency access (planned)

1. **Designate** (owner O, fresh password, Fresh organization): contact C (same organization), vaults, period; take C's `UEK_m` as 03 section 3.7.4 requires before wrapping to a member; seal each current vault key to it (2.8); sign `designate` with each box's `box_hash`. The server holds the boxes and MUST NOT deliver them before step 4.
2. **Keep current:** on a vault-key rotation or C's new generation, O re-issues with `supersedes`.
3. **Request** (C): the server notifies O's devices and email and starts the period. **Refuse** (O) closes it.
4. **Release:** after the period without refusal, the server delivers the boxes. C verifies the designation (O's list via its roster-bound anchor), checks each box against its `box_hash` (`HashMismatch`), opens it, checks the key against the vault log's `vk_commit` for that version (05 section 2.5, rule 2; `VaultKeyMismatch`), and reads the vault (05), which does not authorize C to write.
5. **Withdraw** (O): the server deletes the boxes; O SHOULD rotate those vault keys, since only the server withheld them.

Business break-glass needs 3.11's quorum and is not specified in v0.1.

### 3.13 Offboarding

Parties: admin device A (Organizer; Owner; or Admin over an in-scope subject); server; owners' and managers' devices; a successor.

1. **Server**, on "Remove member" from A: suspend leaver L's sessions and stop serving organization data to L's devices. Immediate, server-enforced.
2. **A:** first show what ends and what stays: the vaults that only L can open, which are lost (04 section 3.13, item 4), and what L shared from their own vault, which ends. Then a Manager's device, A's own if its user is one, takes over L's live grants in organization vaults and re-signs L's revocations not yet embedded in a vault log (04 section 3.13, item 3); the same applies when a member is demoted. Re-issued grants need `Fresh` (03 section 3.7.4); the removal in step 3 never waits for them.
3. **A:** pick L from the verified roster and show L's identity fingerprint or directory name (03 section 3.11); append `member_removed{L}` (03): L leaves groups (marked `needs_rotation`), designees and device statuses. Sign a checkpoint.
4. **Server:** delete every wrap to L's `UEK`s and devices in the organization (04 SD-6). Delete L's `0x0005` wraps to the organization's recovery admins 30 days after the removal, or later when a handover (step 7) opened within those 30 days closes.
5. **Groups:** `member_removed` marks L's groups `needs_rotation` (03). A device of a remaining member of each group keys it with `group_key_set` and seals the seed (04 section 3.9).
6. **Vaults and queue:** owners' and managers' devices rotate every vault key L could read and open `member_removed` entries for every item L could decrypt, assigned to item owners with due dates from policy `0x0104` (04 sections 3.11, 3.12), ordered client-side by sensitivity and last use.
7. **Succession** of organization vaults whose managers have all left (plan section 6, step 5; 05 DEP-8). An Owner (family: Organizer) picks a successor from the verified roster, shown with its identity fingerprint or directory name (03 section 3.11). The Owner (family: Organizer) signs a GA-4 grant (04 section 3.1) to the successor (vault scope, edit, `reshare = true`) and embeds it by `access_change`. Every `VK` seal to the successor, by a remaining holder or by the recovery admin, is kind `0x0009` carrying that grant's `grant_id`. If a remaining member holds the vault key, that member's device seals `VK` to the successor (04 section 3.3). If none holds it and P-A is true, a recovery admin signs `RecoveryOpen` (successor_handover, subject L); after P-B the server releases L's `0x0005` wrap; the admin's device opens L's `AK`, opens the vault keys sealed to L's `UEK`, seals them to the successor under that grant, and zeroizes. The successor's device then rotates each vault key (05 section 3.10; X-1 in 05 section 2.9). With P-A false such vaults are lost; the policy screen MUST say so.
8. **Report:** A's client compiles, from verified state, what L reached, what was rotated and what is outstanding (audit format outside v0.1).

**Leaver's designations.** L's devices append `recovery_designation` remove for every (O, D) and rotate (01 section 3.6, rule 5): at once in a family or in a business with P-A false; in a business with P-A true, once the window of step 4 has closed. The server keeps serving L's devices the roster up to and including `member_removed`, an exception to step 1, so that they can detect it.

Families: an Organizer removes a member, or the member leaves; steps 2–6 apply, and step 7 only through remaining holders (personal vaults belong to the member).

### 3.14 Wipe on removal

On finding itself removed or reset in its own verified list (never on the server's word, 02 section 3.2 C5), a device: (1) destroys its local-unlock record and protector, quick-unlock box and session keys; (2) deletes its cache and cache-key wraps (05); (3) deletes `DK_sig`, `DK_enc`, `LK`, `BK` where possible (07); (4) zeroizes memory and shows who removed it and when (signer's `created_at`). A modified client does not wipe (residual risk 9).

### 3.15 Notifications

The server MUST send these, without secrets (plan section 4). Clients never rely on them: a push prompts a refresh, and each client shows its own notice on verifying the statement.

| Event | Evidence | Server notifies | Client notice |
|---|---|---|---|
| New-device login | Server-observed (02 section 4.5) | U's devices; admins by policy | Labelled server-reported |
| Device added | `add_device` | U's devices and email; Organizers, Owners, Admins of U's organizations | Tier, approver, Remove action |
| Approval needed or given | Request; `device_status` | Admins; U's devices | Yes |
| Device removed | `remove_device` | U's devices (T too); grantors to T; admins | Yes |
| New generation | Record | U's devices | Password prompt if wrap missing |
| Kit replaced; designation changed | List entries | U's devices and email; the designee | Yes; for a `replace_recovery_kit` this device did not make, a prominent notice naming the introducing device, with the action "Replace kit and remove that device"; for a designation that another device added, a prominent notice naming that device, with the action "Remove that device" |
| Recovery opened | `0x000A` | U's devices and email; U's designees; Organizers, Owners, Admins | Prominent, end time, Cancel |
| Recovery cancelled, released, completed | `0x000A`, `recovery_reset` | As opened | Yes |
| Emergency request, refusal, release | `0x000B` | Owner's devices and email; contact | End time, Refuse |
| Member removed | `member_removed` | Leaver; members | Yes |

### 3.16 Re-founding a family

Only an Organizer signs a family's invites, role changes and checkpoints (03 sections 3.3, 3.7.1). If the only Organizer disappears for good, nobody can appoint another. After `M` the family is not `Fresh`: new sharing stops (03 section 3.7.4), while reads, removals, leaving and re-wraps continue. The client SHOULD show this as "Sharing paused: no organizer has been online for N days" and offer two exits:

1. **The Organizer's Recovery Kit**, used by whoever holds it (3.8). Until emergency access ships, this is the inheritance path (THREAT_MODEL AB-F4).
2. **Re-found**, with no protocol change. An Adult creates a new family (3.2) and invites the members (03 section 3.9). Each member re-creates the vaults and shares it wants in the new family, from keys it holds (04 section 3.3). It then leaves the old family (`member_removed`, reason left) and removes its designation of the missing Organizer (3.3), which rotates. What no remaining member can open is lost.

A business that loses its last Owner stays `Fresh` while Admins sign checkpoints, but loses every Owner-only action (03 section 3.3). It has the same exits, with a new business in place of a new family; under 3.3's separate-account rule, each member leaves the old business before creating or joining the new one, carrying items over by export (DEP-05-02).

### 3.17 Account deletion

Plan section 8: "deletion removes ciphertext and wrapped keys". Party: active device R of U, fresh password.

1. Offer a client-side export first (DEP-05-02), and tell the user that deletion is final.
2. Remove every recovery designation (3.3, with no rotation) and withdraw every emergency designation (3.12, step 5).
3. Leave every organization: append `member_removed{U}`, reason left (03 section 3.3); the organization continues with 3.13, steps 2 and 4–8. If U is its last Organizer or Owner (`LastOwner`), U first appoints another; if U is its only member, the server deletes its roster and vaults with the account.
4. Append `remove_device` for each other device of U (03 section 3.5); each wipes on verifying it (3.14). No rotation follows, because nothing is written to the account again.
5. Submit the deletion as step-up `0x0006` (02 section 2.5.1). The server, atomically: ends every session of U; deletes U's OPAQUE record and login email, the `AccountKeyWraps` of every generation and the attestation evidence of every device of U (03 section 4.1, item 3), every wrap to U's `UEK`s and devices, fill reports to and from U, U's `0x0005` wraps to designees, the emergency boxes U designated, U's personal vault logs and blobs, U's recovery and emergency statements, and `T_kit`. It also deletes what it kept to run the account: enrollment runs, queued notifications, sign-up codes for U's email, failure counts of U's devices, the counter records of U's keys, and rate-limit events recorded under U. Rate-limit events recorded under a network address stay until their window passes.
6. R wipes itself (3.14). A device that had not verified its removal before step 5 keeps its cache, as an offline removed device does (3.5). Server backups holding deleted data expire on the published schedule (plan section 8); restoring a backup MUST NOT restore a deleted account.

**What is kept.** The server keeps U's device list if any remaining roster names U, or if U's keys signed any statement the server still stores (03 section 4.1, item 1); only otherwise does it delete the list. It keeps the list byte-exact: rosters bind its anchor, other members verify U's past entries, grants and vault writes against it, and `StatementHash` covers whole payloads (00 sections 7.1, 8.1). The kept list holds U's ids, public keys, `key_storage` codes, designations, activation records, times and signatures, and only hashes of the wrapped account keys and of the attestation evidence, whose content step 5 has erased (01 section 2.6; 03 section 4.1, item 3). So no wrapped key of U stays on the server, not even one that U's Recovery Kit could open. What stays is personal data, because it says which devices an account had and when (plan section 8).

## 4. Server-side rules

### 4.1 What the server stores

Sign-up code hashes until used or expired; enrollment requests, offers, SAS messages and wrap requests for the 30-minute pending session; handovers for 24 hours after the approval (a fetch does not show that N stored it); recovery and emergency statements with end times for the account's life; each `ak_release` until commit or cancel (at most 7 days); emergency boxes until withdrawal; `T_kit`. Account deletion removes these (3.17). It never receives a kit, `RKS`, `qr_secret`, a password, `KEK_mp`, an inner box or `AK`.

### 4.2 Flows: signers and server enforcement

Statements are checked with the shared protocol crate as defence in depth; only waiting periods and cancellation depend on the server (4.3).

| Flow | Signed (signer) | Server checks | Server actions |
|---|---|---|---|
| Sign-up | Genesis, possessions (F, kit); wrap, vault genesis (F) | Code; `user_id` unused | Atomic commit |
| Organization | Genesis, designees, checkpoint (C) | 03 section 4.2 | Store |
| Designation | `recovery_designation`, `0x0005` wrap (U) | Validity | Hold wrap until release |
| Enrollment | Possession (N); `add_device`, `0x0001` wrap, handover (E); `device_activation`, `device_status` (A) | Pending session; ≤ 3 per account (02 B6); relay only between the request's session and `user_id`'s devices | Upgrade N on verified `add_device` |
| Revocation | Removal, notices, generation, wraps (R); grant revisions, queue entries (grantors, owners) | Validity | End sessions; delete wraps; refuse T; swap OPAQUE records at commit |
| Kit recovery | Hello, open, reset (kit); wrap, notices (N) | Active kit; both signatures; one open request; end time (3.8) | Notify; atomic commit (3.10); login email and vault ids again for a `full` session of that account |
| Designee recovery | Hello (N); open, release, reset (D); wrap, notices (N) | 02 section 4.4 for unknown emails; P-B; release `0x0005` only to the open's designee | Notify; atomic commit |
| Cancel | U's device or kit; D; another designee (2.9) | Signer authorized per 2.9 in the server's current state; a device's cancel only in that device's `full` session; a kit's only in a `recovery` session whose hello carries that kit's signature | Close request, terminally; notify |
| Emergency | `0x000B` (owner, contact) | One request per designation; period; no refusal; withdraw and refuse as for cancels | Deliver boxes only at release; delete on withdrawal |
| Offboarding | `member_removed`, `group_changed`, checkpoint (A); rotations, entries (owners) | Role (03) | Suspend; delete wraps (3.13 step 4) |
| Account deletion | Exits, removals (R) | Step-up `0x0006` | Delete (3.17) |

**Rate limits** (SHOULD): kit hellos 5 per 24 hours per `user_id`; designee hellos 3 per 24 hours per `user_id` and per `candidate_key`; recovery opens 3 per 30 days per subject; SAS runs 3 per 24 hours per account. A `recovery` session may make only the calls of 02 section 3.13.

### 4.3 What the server is never relied on for

Authenticity of any key, entry, offer, handover, release or designation; freshness, except for joiners and recovered devices (residual risk 8); deletions (the new generation is the control); notification delivery; tiers (07); admin approval of user-level keys (U's client). **Waiting periods and cancellation rest on the server alone** (residual risk 7).

## 5. Security considerations

### 5.1 Threat-model hooks

| ID | Defence | Residual |
|---|---|---|
| SC-01 Substitute keys | Full QR hash or committed SAS binds N's keys; authenticated offers bind anchors; designees seal only to authenticated keys; kit keys checked against the list | 10⁻⁶ per SAS run |
| SC-02 Inject wraps | Only active devices sign `add_device`; the server cannot make an inner box; releases need a designee signature, resets a `recovery_request` | Server with a stolen kit or a colluding designee skips the waiting period |
| SC-03 Roll back | Handover heads pinned; vault heads as minimums; generations never decrease (01) | Kit-recovered devices; rosters D does not follow |
| SC-04 Freeze | Fences, checkpoints (03) | As 03 section 5.1: a frozen device misses a removal or recovery for up to `M` in an organization; without bound for a user in none, or for an admin device that counts its own checkpoints. Personal-vault writes have no freeze bound, even inside organizations (05 section 2.8); `W` limits only offline local unlock (02 section 3.9) |
| SC-05 Fork | Statements name heads (00 section 8.5); N pins E's view | Hidden until a statement crosses the partition |
| SC-06 Withhold | A withheld removal or reset blocks later entries | Withheld cancels or notifications defeat the waiting period |
| SC-07 Reorder | Each side enforces SAS order; chains order entries | — |
| SC-08 Downgrade | Nothing negotiated; each verifier derives tiers itself (07 section 3.9). Tier A needs credential activation by that verifier, or a roster `device_activation` signed by another user's Organizer, Owner or Admin device (07 section 3.9, step 7); a user's own devices count only for that user. E gates enrollment on N's local tier after activation (3.4.4, step 2); an admin approver checks N's shared tier (3.4.6, step 3; 07 section 2.10) | Tier B is a client claim; roster tier A is only as trustworthy as the organization's Organizers, Owners and Admins (07 section 5.3, item 12) |
| SC-09 Swap | Offers, SAS contexts, releases, emergency boxes bind subject, request, device, generation or version; designations commit to their boxes by hash | — |
| SC-10 Metadata | Not prevented: enrollments, devices, recoveries, designees, contacts, timing | Accepted (residual risk 3) |
| SC-11 Replay | Single-use requests and nonces; `open` hashes; terminal cancels and refusals; possession bound to chain position | — |
| SC-12 Guess offline | A correct guess still needs an approver or recovery path; recovery always re-registers with a new password | As in 02 |

### 5.2 Other adversaries

1. **Thief at an unlocked device:** approval, kit replacement, designee actions and account deletion need a fresh password; removal and recovery cancels need password or user presence.
2. **Malicious designee or organizer:** can recover U after the waiting period, loudly; U's devices and kit can cancel. By design (plan section 3.6).
3. **Malicious admin:** approval gives no key; barring is visible; successor handover needs P-A, disclosed at join, and a waiting period.
4. **Emergency contact:** keeps released vault keys forever.
5. **Malware on E or N:** can approve or join while unlocked; chips stop key theft, not use.

### 5.3 Residual risks

1. Waiting periods, cancellation and notifications are server-enforced only (residual risk 7).
2. A stolen kit takes over the account after its waiting period (at least 24 hours) unless U's device cancels. The kit opens `AK_n` at once (3.8, step 5), so meanwhile only the server's withholding of ciphertext protects the data.
3. A revoked offline device keeps its cache (residual risk 9; 3.5).
4. Admin approval and minimum tier are not cryptographic for user-level keys.
5. Designee recovery fails without a current-generation designee wrap.
6. Kit-recovered devices trust the server for freshness (residual risk 8).
7. A barred device receives `AK` until U removes it.

## 6. Labels, errors, vectors, dependencies and open questions

### 6.1 Labels used

| Label | Class | Context | Purpose | Status |
|---|---|---|---|---|
| `arg/S1/hash/enrollment-qr` | hash | `EnrollmentRequest` | `request_hash` (enrollment and recovery) | Assigned (00) |
| `arg/S1/hash/sas-commit` | hash | `SasCommitInput` | SAS commitment | Assigned (00) |
| `arg/S1/kdf/sas` | kdf | `SasContext` | SAS digits | Assigned (00) |
| `arg/S1/sig/enrollment-handover` | sig | `StatementTBS` | `0x0009` | Assigned (00) |
| `arg/S1/sig/recovery-request` | sig | `StatementTBS` | `0x000A` | Assigned (00) |
| `arg/S1/sig/emergency-access-request` | sig | `StatementTBS` | `0x000B` | Assigned (00) |
| `arg/S1/hpke/emergency-access` | hpke | `WrapContext` | 2.8 | Assigned (00) |
| `arg/S1/hpke/ak-to-recovery-designee` | hpke | `WrapContext` (01) | Designee wraps (3.3, 3.9) | Assigned (00) |
| `arg/S1/hpke/ak-to-recovery-kit` | hpke | `WrapContext` (01) | Kit wraps | Assigned (00); owned by 01 and 06 |
| `arg/S1/sig/key-possession` | sig | `KeyPossessionTBS` (03) | Purposes 1, 2; none added | Assigned (00); owned by 03 |
| `arg/S1/sig/device-list-entry`, `arg/S1/sig/roster-entry`, `arg/S1/sig/key-wrap`, `arg/S1/sig/checkpoint` | sig | `StatementTBS` | Entries appended here | Assigned (00) |
| `arg/S1/mac/enrollment-offer` | mac | `ApprovalOffer` | `offer_tag` | Assigned (00) |
| `arg/S1/hash/recovery-kit-checksum` | hash | `RecoveryKitPayload` | `kit_check` | Assigned (00) |
| `arg/S1/sig/recovery-session` | sig | `RecoveryHelloTBS` | Recovery sessions | Assigned (00) |
| `arg/S1/hpke/ak-to-recovered-device` | hpke | `WrapContext` | Designee release | Assigned (00) |

Labels requested: none; every label above is in 00 section 6.2.

### 6.2 Error codes added

`EnrollmentMismatch` (QR hash, offer tag, request, re-offer or handover inconsistent); `SasMismatch` (commitment or code); `KitChecksumFailed`; `TierBelowPolicy`; `WaitingPeriod` (end time not reached); `RequestClosed` (cancelled, refused, withdrawn or used).

### 6.3 Test vectors to provide in M1

In `docs/spec/vectors/06-lifecycle/`, each with 00 section 11 rule 6 negatives:

1. `recovery-kit.json`: payload, checksum, text; `i`/`l`/`o`, hyphens, lower case; bad checksum, 87 or 89 symbols, `U`, version 2.
2. `enrollment-request.json`, `enrollment-qr.json`: encodings, `request_hash`, QR text; an unlisted `purpose` and `mode` (`Malformed`).
3. `approval-offer.json`: both purposes, `offer_tag`, swapped anchor; a re-offer carrying an `ActivationChallenge` (`EnrollmentMismatch`).
4. `sas.json`: commitment, `okm`, digits, including an `okm` with its top bit set; wrong reveal, reveal from another run, swapped roles.
5. `enrollment-handover.json`: wrong `new_device_id`; head without `add_device`.
6. `recovery-hello.json`: both paths; kit signature over another nonce; an unlisted `path` (`Malformed`).
7. `recovery-statements.json`: three opens, cancels by device, kit and designee, release with fixed `ikmE`; kit counter; release by a non-designee; cancel by a removed device naming an old head; cancel of a handover by its subject; an unlisted `RecoveryOpen.path` and `RecoveryCancel.reason` (`Malformed`).
8. `emergency-access.json`: two-vault designation, supersession, refusal; a box that does not match its `box_hash`.
9. Traces with state digests (00 section 11, rule 8) over `LifecycleTraceState`: sign-up, enrollment (with a re-offer after `conflict` that reuses the first activation), admin approval, revocation, kit recovery, designee recovery, account deletion.

```
struct {
    Id         request_id;
    Hash       open;              // StatementHash of the RecoveryOpen
    Id         subject_user_id;
    u16        path;              // RecoveryPath
    Timestamp  end_time;          // the server's
    u16        status;            // 0x0001 open, 0x0002 closed, 0x0003 released, 0x0004 committed
} RecoveryRequestState;

struct {
    optional<DeviceListState>        subject_list;        // U's list (03 section 3.1); absent once deleted (3.17)
    set<RosterState; 64>             rosters;             // every roster where U is active (03 section 3.1)
    set<HeadRef; 512>                vault_heads;         // pinned vault-log heads (05)
    set<RecoveryRequestState; 64>    recovery_requests;   // the server's view (2.7, 2.9, 4.2)
    u16                              session_class;       // the acting device's session (02 section 2.5.1);
                                                          // 0x0000 none
} LifecycleTraceState;
```

### 6.4 Dependencies on other sections

| ID | On | Assumption |
|---|---|---|
| DEP-00-01 | 00 | Met: types `0x0009`–`0x000B` are Assigned with 6.1's labels, `0x000A` named "Recovery statement" and `0x000B` "Emergency-access statement"; 6.1's labels are in 00 section 6.2 |
| DEP-01-01 | 01 | Met (01 section 2.4): wrap kinds ak-to-recovered-device `0x0010` and emergency-access `0x0011` (contexts 2.7, 2.8) |
| DEP-01-02 | 01 | Met (01 sections 2.4, 2.7, 3.4 step 6): kind `0x0001` is signed only by the user's active devices here (01 section 2.7's kit and designee cases unused); 01 section 3.4 step 6 skips devices awaiting approval |
| DEP-01-03 | 01, 03 | Met (03 sections 2.2 and 3.2): 03's `genesis`, `account_key_generation`, `replace_recovery_kit` and `recovery_reset` carry 01's `AccountKeyGeneration` and reason codes |
| DEP-02-01 | 02 | Met (02 section 2.5.1: class `recovery` `0x0004`, `pending_device` reads; 02 section 3.13, including the kit-signed cancel): session class `recovery` (2.6, 4.2) |
| DEP-02-02 | 02 | Met (02 section 3.1, server step 1, S3, and section 3.13, commit step-up `0x0008`): registration staged in a `recovery` session once its request can commit, committed with the reset |
| DEP-02-03 | 02 | Met (02 section 2.5.1): step-ups `0x0009` (approve enrollment), `0x000A` (replace the Recovery Kit) and `0x000B` (designee `RecoveryOpen`) |
| DEP-03-01 | 03 | Met (03 sections 2.4, 3.7.4): P-A to P-C (`0x0009`–`0x000B`); 03 section 3.7.4 lists designee opens, releases and emergency designations as "MUST refuse", cancels, refusals, withdrawals as "MUST NOT" |
| DEP-03-02 | 03 | Met (03 section 3.10): 03 section 3.10's new-device row rests on the authenticated offer (2.3), not D1 |
| DEP-03-03 | 03 | Met (03 section 2.2): every `recovery_reset` carries a new kit and a request |
| DEP-03-04 | 03 | Met (03 sections 3.9.2, 3.7.4): 03 section 3.9.2, step 2, applies 3.3's separate-account rule (D-12); 03 section 3.7.4 points stale families to 3.16 |
| DEP-04-01 | 04 | Sections 3.6, 3.9–3.13 and RO-1 to RO-7 as cited |
| DEP-04-02 | 04, 05 | Met by 04 GA-4 (04 section 3.1; 05 section 3.4, EM-3): a business Owner or family Organizer may grant management of an organization vault whose managers have all left, so succession (3.13 step 7) has an authorized signer |
| DEP-04-03 | 04 | Met (04 section 3.13, item 1): a removal goes first when the organization is not Fresh, with re-issue once it is (3.5, Step 0) |
| DEP-05-01 | 05 | Personal vault genesis at sign-up; rotation and `rewrap_vault_key` after a generation (05 section 3.11); heads usable as minimums; 05 DEP-8 is met by 3.1, 3.12, 3.13 and 3.14 |
| DEP-05-02 | 05 | Met (05 sections 3.17, 2.5 rule 2): a user-started, client-side export in a documented format, excluding fill-only secrets (04 FO-1, FO-4), offered before deletion (3.17); 05 section 2.5, rule 2, also covers keys from emergency-access boxes (3.12) |
| DEP-07-01 | 07 | Evidence binds `user_id`, `device_id` and both keys without a server nonce; tiers; chip-key deletion |
| DEP-07-02 | 07 | Activation in enrollment and approval: N answers one challenge per `request_hash` (07 section 3.8, step 6; met); E keeps its `ActivationRecord` until `add_device` commits and reuses it after a re-offer (07 section 3.8, step 11; 3.4.4, step 2); 07 section 3.17 orders the admin's roster activation entry before `device_status` approved (3.4.6, step 3) |

### 6.5 Open questions

1. *Decided 2026-12-09 (P-08 (a): default D-22, as applied here.)* **Kit waiting period.** Plan section 3.6 requires one ("loud: notifications, a waiting period, an audit entry"). This file applies the M0 review's recommended option: 24 hours with password proof, `T_kit` (24 hours to 7 days, default 48 hours) without, P-C raising either. The alternatives were immediate recovery with password proof (plan section 3.6 reworded) and a uniform 48 hours.
2. *Decided 2026-12-13 (M2-07: no; any password that passes the policy, the old one included, section 3.10, step 1.)* **New password after every recovery** (plan section 3.6), even if the user remembers it.
3. *Resolved:* `group_key_set` (03 sections 2.3, 3.3; 04 section 3.9) rotates a group key without a membership change (3.5, step 3; 3.13, step 5).
4. *Resolved:* 03 withdrew D1 (03 section 6.4); the authenticated offer supplies the anchor (2.3).
5. *Resolved:* 03 section 2.2 embeds 01's `AccountKeyGeneration` (DEP-01-03).
6. *Decided 2026-12-09 (P-08 (a): six digits, default D-24.)* **SAS length:** six digits (10⁻⁶ per run); eight would cost little.
7. **Designee round trips:** D acts at release and again to sign the reset. Letting D create `AK_(n+1)` saves one, but D learns it and N must keep a kit across the wait.
8. **Deferred wraps** make an approved device wait for one of U's devices to come online.
9. **Decision for the user: what an admin's bar does.** The plan has the owner or admin sign a revocation followed by a rotation that "is not optional" (plan, "What revocation does", items 1–2; section 3.5, Revocation, step 1). Here an admin can only bar (3.4.6). The barred device keeps `AK` until U's own client removes it: in a business at the next password entry, in a family only after a prompt the user may decline. Until then it can open every new organization key sealed to U's `UEK` that reaches it, for example through a compromised server or stolen server data. Options:
   - (a) In a business organization O: while U has a device that is barred in O, could ever hold `AK` (approved in O, or O needs no approval) and is not yet removed from U's list, O's managers and group admins would seal no new vault keys or group seeds to U's `UEK`. They would treat the bar as an end-of-access event (04 section 3.11) and rotate what U's `UEK` reached, opening queue entries only if the bar says the device may be compromised, which needs a reason field on `device_status` barred (03). Wrapping resumes once U's list shows `remove_device` and a newer generation, fenced into O's roster. Changes 03 (org-eligibility, sender checks), 04 (R-11, RO-4, section 3.11) and 05 (section 5.5). Cost: a rogue admin can force rotations and cut a member off by barring (THREAT_MODEL AB-B1).
   - (b) Keep this file and reword the plan for admin bars; list "a barred device keeps `AK` until its user removes it" as a plan residual risk and in THREAT_MODEL section 9.2.
   - (c) Let admins sign `remove_device` in members' lists. Not recommended: admins could then forge device lists.

   Under (a) and (b) the plan's wording changes: a bar is server-enforced at once, and the account-key rotation always comes from the user's own device. Recommended: (a) for businesses, with (b)'s wording for families. Independent of the choice, U's own rotations already skip devices barred in a business (3.6, step 3).
10. *Decided 2027-01-01 (M4-05): the entries hold hashes, and the content beside them is erased (3.17; 03 sections 2.2 and 4.1).* **Account deletion keeps device lists** byte-exact. Until v0.12 they held the wrapped account keys and the attestation evidence.
11. *Resolved:* 04 GA-4 gives succession authority (DEP-04-02).
12. **Missing Organizer.** 3.2 step 4 and 3.16 apply the M0 review's recommended option, which needs no protocol change. For v0.2: let Adults sign checkpoints for freshness only, with no membership power, or add an Organizer-succession entry signed by a quorum of Adults after a long wait (a new trust path).
13. **Separate accounts** (3.3) also mean that a contractor active in one business needs another account to join a second one.
14. *Decided 2026-12-24 (M3-20: option (a), an item in the user's own personal vault) and built on 2026-12-28 (05 section 2.2, rule 8).* **Device names.** A `DeviceRecord` carries no name, so a client can show only an id, the key storage and the key's fingerprint. Options: (a) names in an item of the user's own personal vault, which only their own devices read; (b) a field in `DeviceRecord`, which the server and every member who replays the list would read; (c) none. Recommendation: (a), which changes no signed format.
15. *Decided 2026-12-24 (M3-21: yes, as proposed) and built on 2026-12-25 (3.10, "A lost answer").* **A lost commit answer.** If N does not receive the answer to 3.10, step 7, the account is recovered but N does not know it. The user must then recover again with the new kit, waiting period included (3.8). Proposal: N, whose key is now in the list, logs in as an enrolled device (02 section 3.2) and reads the login email and vault ids that the lost answer carried, which needs one more server call.

### 6.6 References

Accessed 2026-11-28; copies in the session scratchpad, `downloads/*-06lifecycle/`.

| Reference | Fact relied on | Status |
|---|---|---|
| RFC 6189 sections 4.4.1.1, 7, https://www.rfc-editor.org/rfc/rfc6189.txt (SHA-256 `dc7bee3d…637bc7`) | Commitment "constrains the attacker to only one guess"; SAS compared, not secret | Verified |
| Crockford Base32, https://www.crockford.com/base32.html | Symbols; `I`, `L` → 1, `O` → 0; hyphens ignored; upper-case output | Verified |
| `docs/PLAN.md`, `docs/DECISIONS.md`, `docs/THREAT_MODEL.md`, spec files 00–05 | As cited | Read |
| Vaudenay, "Secure Communications over Insecure Channels Based on Short Authenticated Strings", CRYPTO 2005 | General SAS model | [unverified]: download blocked |
