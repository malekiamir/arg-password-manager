# 03. Device lists, rosters and freshness

Arg protocol specification v0.14, file 03 of 09. 2027-01-02: unchanged except this line (`CHANGES.md`). v0.13, 2027-01-01: what travels beside a device-list entry and who gets it (2.2, 4.1, 4.3), what proves a fork (2.7, 3.8), what a version does not support (2.10), an organizer who hears nothing from the others (3.7.3), and the question before somebody joins (3.9.4) (`CHANGES.md`). v0.12, 2027-01-01: unchanged except this line (`CHANGES.md`). v0.11, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.10, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.9, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.8, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.7, 2026-12-26: unchanged except this line (`CHANGES.md`). v0.6, 2026-12-25: unchanged except this line (`CHANGES.md`). v0.5, 2026-12-25: unchanged except this line (`CHANGES.md`). v0.4, 2026-12-24: checks and codes for fingerprints, fork evidence, designations and activations; how a held log is recorded; a question for the external review (`CHANGES.md`). v0.3, 2026-12-13: an error-code order fixed; a question decided at the M2 design review. v0.2, 2026-12-09: questions decided at the M0 review are marked (`CHANGES.md`). v0.1: draft for the M0 review, 2026-11-26; revised 2026-12-08 after review round 1.

This file is normative except paragraphs headed "Reason" or "Note". It uses the conventions of `00-overview.md` (cited as "00 section X.Y") and applies `docs/PLAN.md` sections 3.1, 3.4, 3.5 and 6 and suite ARG-S1 (`docs/DECISIONS.md`, E-03). Where this file contradicts the plan, DECISIONS.md or 00, those win and this file has a bug.

## 1. Purpose and scope

### 1.1 What this section owns

| Item | Where |
|---|---|
| **Device list** (log kind and statement type `0x0001`) | 2.2, 3.2 |
| **Roster** (log kind and statement type `0x0002`), roles, policies | 2.3, 2.4, 3.3 |
| Validation state machine; invalid logs | 3.1, 3.4 |
| **Fences**, which carry device removals into rosters | 3.6 |
| **Checkpoints** (`0x0003`), freshness, refusal when stale | 2.5, 3.7 |
| Fork detection and evidence | 2.7, 3.8 |
| **Invites**, acceptance (`0x000C`), confirmation MACs | 2.6, 3.9 |
| Bootstrap of pinned heads; fingerprints | 3.10 |
| Organization directory; names in security dialogs | 2.9, 3.11 |
| Server storage and compare-and-swap appends | 4 |

### 1.2 What it relies on

This file relies on these sections:

- 00 for the envelope, verification order, heads, authorization state and encoding.
- 01 for the account-key generation record and its checks (01 section 2.6), key generation and wrap contexts.
- 02 for session authentication.
- 04 for wraps and grants.
- 05 for vault-log fences, and for the vault that holds the organization directory.
- 06 for the flows that append these entries: sign-up, enrollment offers and handovers, revocation, rotation and recovery requests.
- 07 for `key_storage`, attestation evidence and tiers.

Every assumption about those sections is listed in 6.4.

### 1.3 Terms

- **Active device:** a device whose `add_device` (or genesis or reset) entry is in the device list and which no later entry removed.
- **Org-eligible device:** an active device of an active member that passes 3.3, check 3: not barred in the roster and, when the roster requires device approval, approved or implicitly approved, unless its user is the only Organizer (family) or Owner (business).
- **Authorization state** `A(E)`: the states of the logs in `R(E)` at the heads 00 section 8.6 selects for entry `E`.
- **Fresh:** an organization passes the freshness test of 3.7.3 at the local time `now`.
- **In-scope subject** (business only): a member whose roles are all in {Member, External, Vault manager, Auditor}.

## 2. Data structures

All structures use 00 section 4. Every log entry is a `SignedStatement` whose `payload` is the `Encode` of the structure below. Anchors are written as `Hash`: the entry hash of seq 0 of the named log.

### 2.1 Shared structures

```
struct {
    Id            device_id;
    PublicKey     sig_pk;          // DK_sig, usage 0x0001
    PublicKey     enc_pk;          // DK_enc, usage 0x0002
    u16           key_storage;     // code field: KeyStorage, 07 section 2.1
    optional<Hash> attestation_hash; // EvidenceHash of the AttestationEvidence (07 section 2.3);
                                   // absent if none
    Signature     possession;      // over KeyPossessionTBS, purpose 0x0001
} DeviceRecord;

struct {
    Id            slot_id;         // the kit's signer_device_id
    PublicKey     sig_pk;          // usage 0x0004
    PublicKey     enc_pk;          // usage 0x0005
    Signature     possession;      // over KeyPossessionTBS, purpose 0x0002
} RecoveryKitRecord;

struct {
    u16           suite;           // 0x0001
    u16           purpose;         // 0x0001 device, 0x0002 Recovery Kit
    Id            user_id;         // the device list's log_id
    Id            slot_id;         // device_id or kit slot_id
    PublicKey     sig_pk;
    PublicKey     enc_pk;
    Hash          introducer;      // signer_key_hash of the entry that introduces these keys
    Hash          prev;            // chain.prev of that entry
} KeyPossessionTBS;
```

`possession = Sign(private key of sig_pk, "arg/S1/sig/key-possession", Encode(KeyPossessionTBS))`.

1. In a genesis entry, `prev = zeros(32)`. The first device's `introducer` is its own `KeyHash(0x0001, sig_pk)`. The kit's `introducer` is the first device's key hash.
2. `KeyPossessionTBS` is the only structure signed under `arg/S1/sig/key-possession`. 06 MAY register more `purpose` codes. It MUST NOT sign another structure under this label.
3. A verifier checks `possession` with the record's own `sig_pk`. Failure: `BadPossession`. A signature that 00 section 3.5 refuses for its form (high-S, or `r` or `s` outside `[1, n−1]`) is `BadSignature`, as in every signed structure (00 section 11, rule 6).

**Reason.** The possession signature binds a key pair to one user, one slot and one chain position. A server therefore cannot lift a published key or kit record into another list or into a forged genesis. The chain position stands in for the "fresh challenge" that 00 section 6.2 asks for (00 section 6.2, exception).

### 2.2 Device-list entries (statement type `0x0001`, log kind `0x0001`, `log_id = user_id`)

```
enum { genesis(0x0001), add_device(0x0002), remove_device(0x0003),
       account_key_generation(0x0004), recovery_designation(0x0005),
       replace_recovery_kit(0x0006), recovery_reset(0x0007),
       device_activation(0x0008) } DeviceListEntryType;

select (DeviceListEntryType) {
    case genesis:                struct { DeviceRecord first_device;
                                          RecoveryKitRecord recovery_kit;
                                          AccountKeyGeneration record; }   // generation 1 (01)
    case add_device:             struct { DeviceRecord device; }
    case remove_device:          struct { Id device_id; u16 reason; }  // advisory: 0x0001 retired,
                                                                       // 0x0002 lost, 0x0003 compromised,
                                                                       // 0x0004 other
    case account_key_generation: struct { AccountKeyGeneration record; }
    case recovery_designation:   struct { u16 action;                  // 0x0001 add, 0x0002 remove
                                          Id org_id; Hash roster_anchor;
                                          Id designee_user_id; Hash designee_anchor; }
    case replace_recovery_kit:   struct { RecoveryKitRecord recovery_kit;
                                          AccountKeyGeneration record; }
    case recovery_reset:         struct { DeviceRecord device;
                                          AccountKeyGeneration record;
                                          RecoveryKitRecord recovery_kit;
                                          Hash recovery_request; }     // StatementHash of a 0x000A open (06)
    case device_activation:      struct { Id device_id;
                                          bytes<256> activation; }     // Encode(ActivationRecord), 170 bytes
                                                                       // (07 sections 2.5, 3.17)
} DeviceListPayload;
```

`device_id` and `slot_id` values share one namespace within a list and are never reused. The genesis fixes the user's suite (00 section 3.2). The suite is the genesis envelope's `suite` field.

**What travels beside an entry.** An entry names wrapped keys and attestation evidence only by hash. Their content is sent beside it, unsigned, because the signed hash authenticates it:

```
struct {
    optional<AccountKeyWraps>  wraps;      // 01 section 2.6; present iff the entry carries a record
    optional<bytes<32768>>     evidence;   // Encode(AttestationEvidence) (07); present iff the entry's
                                           // DeviceRecord has an attestation_hash
} Detached;
```

An entry brings at most one generation and one device, so one `Detached` is enough. Whoever accepts both together checks, in order: each part is present if and only if the entry names it (`Malformed`); the wraps against the record (01 section 2.6); `EvidenceHash(evidence) = attestation_hash` (`HashMismatch`). `evidence` of zero bytes is `Malformed`. The validity of a log never depends on a `Detached`: a verifier without it accepts the same entries.

**Reason.** An entry can never be changed or erased, and other members keep a user's list after the account is gone. What must be erasable therefore stays outside (4.1, item 3; M4-05). The `activation` of `device_activation` stays inside: it holds no key, and it is what other members judge the device by. Whether it must be erasable is decided with attestation (M6).

`AccountKeyGeneration` is 01's record, embedded unchanged (01 section 2.6): 136 bytes in a genesis, 168 bytes otherwise. Its `reason` is 01's `RotationReason`. The entry types accept these reasons:

| Entry | Reasons |
|---|---|
| `genesis` | sign_up |
| `recovery_reset` | recovered |
| `replace_recovery_kit` | recovery_kit_replaced; device_removed or manual when the replacement is part of a removal or a suspected compromise (01 section 3.5, rule 5) |
| `account_key_generation` | device_removed, registration_changed, designee_removed, manual, designee_exposed |

A registered reason in another entry type gives `InvalidTransition`, except in `genesis`, where 01's check V-4 runs first and gives `Malformed`; an unregistered one is `Malformed` (01 section 2.6). The reason is normative, not advisory: 05 section 2.9 (X-2, X-3, X-5) and the exposure marking of 3.3 read it to tell an exposure reason from registration_changed.

### 2.3 Roster entries (statement type `0x0002`, log kind `0x0002`, `log_id = org_id`)

```
enum { genesis(0x0001), invite_issued(0x0002), invite_revoked(0x0003),
       member_joined(0x0004), member_removed(0x0005), role_changed(0x0006),
       group_created(0x0007), group_changed(0x0008), group_deleted(0x0009),
       policy_set(0x000A), recovery_designees_set(0x000B), device_status(0x000C),
       device_list_notice(0x000D), recovery_started(0x000E),
       group_key_set(0x000F), device_activation(0x0010) } RosterEntryType;

struct { u16 policy_code; bytes<1024> value; } PolicyValue;
struct { PublicKey group_pk; u32 key_version; } GroupKey;      // group_pk usage 0x0006

select (RosterEntryType) {
    case genesis:                struct { u16 org_kind;               // 0x0001 family, 0x0002 business
                                          Hash creator_anchor;
                                          set<u16; 4> creator_roles;
                                          set<PolicyValue; 32> policies; }
    case invite_issued:          struct { Id invite_id; set<u16; 4> roles;
                                          Timestamp expires_at; bytes[32] org_tag; }
    case invite_revoked:         struct { Id invite_id; }
    case member_joined:          struct { Id invite_id; Id user_id; Hash member_anchor;
                                          bytes<4096> acceptance; }   // a SignedStatement, type 0x000C
    case member_removed:         struct { Id user_id; u16 reason; }   // advisory: 0x0001 removed,
                                                                      // 0x0002 left
    case role_changed:           struct { Id user_id; set<u16; 4> roles; }
    case group_created:          struct { Id group_id; optional<GroupKey> key;   // absent: unkeyed
                                          set<Id; 1024> members; }
    case group_changed:          struct { Id group_id; set<Id; 1024> add; set<Id; 1024> remove;
                                          optional<GroupKey> new_key; }
    case group_deleted:          struct { Id group_id; }
    case policy_set:             struct { PolicyValue policy; }
    case recovery_designees_set: struct { set<Id; 16> designees; }
    case device_status:          struct { Id user_id; Id device_id; Hash sig_key_hash;
                                          u16 status; }               // 0x0001 approved, 0x0002 barred
    case device_list_notice:     struct { set<Id; 15> subjects; }
    case recovery_started:       struct { Id subject_user_id; Hash open; }  // open: StatementHash of
                                                                      // the designee's RecoveryOpen (06)
    case group_key_set:          struct { Id group_id; GroupKey key; }     // 04 section 3.9
    case device_activation:      struct { Id user_id; Id device_id; Hash sig_key_hash;
                                          bytes<256> activation; }    // Encode(ActivationRecord), 170 bytes
                                                                      // (07 sections 2.5, 3.17)
} RosterPayload;
```

Roster entries contain no human text. Organization, group and member display names are kept in the organization directory (2.9, 3.11).

In both `device_activation` entries, `activation` MUST decode strictly as 07's `ActivationRecord` (170 bytes; otherwise `Malformed`). This file checks only its key hashes (3.2, 3.3). Whether a valid entry counts towards a tier is 07 section 3.9, step 7's decision, and never changes the log's validity (07 section 3.17).

### 2.4 Roles and policies

**Roles** (`u16`, registry owned by 03):

| Code | Role | Kind | Class |
|---|---|---|---|
| `0x0001` | Organizer | Family | Base |
| `0x0002` | Adult | Family | Base |
| `0x0003` | Restricted member | Family | Base |
| `0x0101` | Owner | Business | Base |
| `0x0102` | Admin | Business | Base |
| `0x0103` | Recovery admin | Business | Additive |
| `0x0104` | Auditor | Business | Additive |
| `0x0105` | Vault manager | Business | Additive |
| `0x0106` | Member | Business | Base |
| `0x0107` | External | Business | Base |

A valid role set holds exactly one base role of the organization's kind. Business sets MAY add additive roles, except for External members. Vault and grant rights are defined in 04 and 05, not here.

**Policies** (`policy_code` registry owned by 03; each value is `Encode` of the owner's type):

| Code | Policy | Value | Owner | Owner-only | Default (family / business) |
|---|---|---|---|---|---|
| `0x0001` | Maximum checkpoint age | `u64` ms, 3,600,000 to 2,592,000,000 | 03 | Yes | 604,800,000 (7 days) / 259,200,000 (72 h) |
| `0x0002` | Device approval required | `bool` | 03 | Yes | false / false |
| `0x0003` | Minimum device tier | `u16` tier (07 section 2.2); values and enforcement in 07 section 2.10: checked at enrollment on the local tier and at admin approval on the shared tier; not retroactive | 07 | Yes | none |
| `0x0004` | Offline window | `u64` ms, 0 to 2,592,000,000 (02 section 2.9) | 02 | Yes | 1,209,600,000 (14 days) |
| `0x0005` | Local unlock allowed on tier C | `bool` | 02 | Yes | true / true |
| `0x0006` | Quick unlock | `u16`: `0x0001` the user decides, `0x0002` forbidden, `0x0003` switched on for every eligible device (02 section 3.10) | 02 | Yes | `0x0001` / `0x0001` |
| `0x0007` | Maximum age of the last master-password unlock for quick unlock (`N`) | `u64` ms, 3,600,000 to 2,592,000,000, and at most the offline window | 02 | Yes | 604,800,000 (7 days) |
| `0x0008` | Maximum idle auto-lock | `u64` ms, 60,000 to 14,400,000 | 02 | Yes | 600,000 (10 minutes) / 600,000 (10 minutes) |
| `0x0009` | Admin recovery (P-A) | `bool` | 06 | Yes | not applicable / false |
| `0x000A` | Designee waiting period (P-B) | `u64` ms, 86,400,000 to 2,592,000,000 | 06 | Yes | 172,800,000 (48 h) |
| `0x000B` | Minimum kit waiting period (P-C) | `u64` ms, 0 to 604,800,000 | 06 | Yes | 0 |
| `0x000C` | Organization directory (3.11) | `struct { Id vault_id; Hash vault_anchor; }` | 03 | Yes | none |
| `0x000D` | Maximum active devices per user | `u16`, 1 to 64 | 06 (section 3.4.6) | Yes | 64 / 64 |
| `0x0100`–`0x01FF` | Sharing policies | defined there | 04 | defined there | defined there |
| `0x0200`–`0x02FF` | Reserved for 05 (retention) | — | 05 | — | — |

An absent policy takes its default. An unregistered code makes the entry invalid (`Malformed`, 00 section 10.2). "Owner-only" means that in a business, only an Owner may set the policy. Policy `0x000D` is enforced at enrollment (06 section 3.4.6); 64 stays the protocol maximum of 3.2.

**Reason for the defaults.** The maximum age bounds how long a hidden removal can go unnoticed (3.7). Families depend on one or two organizer laptops, so 7 days keeps sharing working through a week away. Businesses have several admins, so 72 hours covers a weekend.

### 2.5 Checkpoints (statement type `0x0003`, not a log entry)

```
struct { Id org_id; } CheckpointPayload;
```

`observed_heads` holds exactly two heads: the signer's device-list head and the roster head of `org_id`. The checkpoint asserts: "at `created_at`, by the signer's clock, this admin device had verified the roster up to this head."

### 2.6 Invites

```
struct { u16 version; Id org_id; Id invite_id; bytes[16] secret; } InviteToken;   // version 0x0001

struct { Id org_id; Id invite_id; } InviteKdfContext;

struct {
    Id org_id; Hash roster_anchor; Id invite_id;
    Id inviter_user_id; Hash inviter_anchor;
    set<u16; 4> roles; Timestamp expires_at;
} InviteOrgMacInput;

struct {
    Id org_id; Hash roster_anchor; Id invite_id;
    Id joiner_user_id; Hash joiner_anchor; HeadRef joiner_head;
    u32 uek_generation; Hash uek_key_hash;       // KeyHash(0x0003, UEK at that generation)
    Hash device_key_hash;                        // KeyHash(0x0001, accepting device's DK_sig)
    bytes[32] org_tag;
} InviteJoinerMacInput;

struct {                                         // payload of statement type 0x000C
    Id org_id; Hash roster_anchor; Id invite_id;
    Hash joiner_anchor; u32 uek_generation; bytes[32] joiner_tag;
} InviteAcceptance;
```

```
K_inv      = Derive("arg/S1/kdf/invite-mac-key", secret, "", Encode(InviteKdfContext), 32)
org_tag    = Mac("arg/S1/mac/invite-org",    K_inv, Encode(InviteOrgMacInput))
joiner_tag = Mac("arg/S1/mac/invite-joiner", K_inv, Encode(InviteJoinerMacInput))
```

The text form of a token is `arg://join#` followed by the lowercase hex of `Encode(InviteToken)` (100 characters). A QR code carries the same string. Tags are 32 bytes and are never truncated. They are compared in constant time.

### 2.7 Fingerprints and fork evidence

```
struct { u16 kind; HeadRef head; } FingerprintInput;
    // kind 0x0001 user identity (device-list anchor), 0x0002 organization identity
    // (roster anchor), 0x0003 log state (any head)
Fingerprint = LH("arg/S1/hash/fingerprint", Encode(FingerprintInput))   // 32 bytes

struct {
    u16          kind;     // 0x0001 conflicting entries, 0x0002 equivocation,
                           // 0x0003 contradicted observed head
    bytes<65536> first;    // a SignedStatement
    bytes<65536> second;   // a SignedStatement
} ForkEvidence;
```

A fingerprint is shown as 64 hex characters in 16 groups of 4, or as a QR code, and is never shortened. `ForkEvidence` is not signed. It is self-verifying because it holds only signed statements and no secrets (00 section 10.3).

Kinds `0x0001` and `0x0002` are made only from the anchor (`seq = 0`) of a device list and of a roster. Any other head is `Malformed`. A single device is shown by its own key hash, `KeyHash(0x0001, sig_pk)`, in the same form. That is never shortened either, because an attacker can make keys until a shortened one matches.

**Checking `ForkEvidence`** (3.8, step 5), in order:

1. Decode strictly (`Malformed`).
2. `first` passes 00 section 7.4, steps 1 to 5, and then `second` does, each with its signer's key taken from the receiver's own verified state. This holds for a genesis entry too: a genesis by a key the receiver does not know is `UnknownSigner`.
3. The two differ in `StatementHash` and contradict each other as the kind says (`Malformed`):
   - `0x0001`: both are entries of one log at one `seq`;
   - `0x0002`: both have the same `signer_key_hash` and the same `signer_counter`;
   - `0x0003`: `first` names a head of a log, and `second` is an entry of that log at that `seq` with another entry hash.

**What the evidence proves.** Evidence that passes is either a *proven fork* or a *contradiction*. The receiver first brings its own view of the log up to date. The evidence proves a fork if one of its statements is an entry `E′` that is not on the receiver's verified chain, and:

4. `E′` is valid at its position: its `prev` is the entry hash that the receiver verified for `seq − 1` (for `seq = 0`, it is a valid genesis of that `log_id`), and it passes the replay of 3.1 (05 section 3.4 for a vault log) on the receiver's state after `seq − 1`; and
5. somebody else vouches that the server had accepted it. Either its signer could stop the log anyway: an Organizer, Owner or Admin in a roster, a Manager in an organization vault (04 section 1.3), or the user in their own device list and personal vault. Or a statement by another user names `E′`, in `observed_heads` or as `chain.prev`. The receiver may hold that statement already, from evidence of kind `0x0003`.

Everything else is a contradiction. It names one signer: of `first` for kind `0x0003`, of both statements for kind `0x0002`, and of `E′` for kind `0x0001`. What follows from each is in 3.8.

**Reason for item 5.** A valid signature shows what somebody wrote, not that the server took it. Whoever loses a race for a `seq` keeps a valid entry that was never part of the log, and every member may write some entry, such as a notice (3.3), at any past position too. Without item 5, each member could make a fork out of nothing.

### 2.8 Statement-type rules (00 section 1.5, item 2)

| Type | Required `observed_heads` beyond 00 section 7.6 | Logs in `R(S)` (00 section 8.6) | Stale signer | Replay, supersession |
|---|---|---|---|---|
| `0x0001` signed by the user's device or kit | `recovery_designation`: roster head of `org_id`, which a verifier that does not follow that roster MAY ignore (00 section 8.5, rule 3). An entry carrying a record: the head of each designee's list that 01 section 3.4, step 7, used (01 section 2.7) | The list (rule 1) | Default | Unique position; later entries change state |
| `0x0001` `recovery_reset` by a designee | Designee's list head; roster head of the designation | The list (rule 1); designee's list and roster (rule 2) | Default | As above |
| `0x0002` | `member_joined`: joiner's list head. `device_status`, `recovery_started`, `device_activation`: subject's head. Notice: each subject's head. | Roster (rule 1); signer's list (rule 2) | Default, plus fences (3.6) | As above |
| `0x0003` | Exactly the two of 2.5 | Signer's list and roster (rule 3) | Default | Per signer key, the highest counter, and also the highest-counter one not dated beyond `now + T_skew` when accepted (3.7.2) |
| `0x000C` | Joiner's list head; roster head it verified | Joiner's list | **Override:** judged at the head it names | Single use |

**Reason for the override.** An acceptance is embedded in a roster entry. A later device removal must not invalidate the roster backwards in time.

### 2.9 Organization directory entries

```
struct {
    u16        kind;     // 0x0001 member (id = user_id), 0x0002 group (id = group_id),
                         // 0x0003 organization (id = org_id)
    Id         id;
    text<256>  name;
    text<256>  email;    // members only; empty otherwise
} DirectoryEntry;
```

A `DirectoryEntry` is the content of one item in the organization's directory vault (05), which policy `0x000C` names. Its use is defined in 3.11.

### 2.10 What a version does not support

A version may implement only a part of the registered codes. Such a code is known, so it is not `Malformed`, and a signer who uses it does nothing wrong. A version MUST answer as follows, and MUST NOT skip the entry or guess its effect:

1. An entry or statement that passes 00 section 7.4, steps 1 to 8, and uses a registered code that the version does not implement gives `Unsupported`, before any role rule or precondition.
2. A log stops before such an entry, as in 00 section 10.1, rule 5. What was verified before stays usable for reading and filling. Nothing is appended to the log, and nothing is signed whose authorization depends on it. The user is told that the family uses something that needs a newer Arg. It is no sign of an attack and gives no alert; the report to the server is `unsupported` (00 section 10.3).
3. The server applies the same rule to what it is sent, and refuses it. So an old client meets such an entry only after somebody used a newer client on a newer server.

The first version with organizations (M4) supports families only. It answers `Unsupported` to:

- a roster genesis with `org_kind = 0x0002` (business);
- the roster entries `group_created`, `group_changed`, `group_deleted`, `group_key_set`, `device_status` and `device_activation`;
- every policy other than `0x000C` (organization directory), in a genesis or a `policy_set`; the others keep their defaults (2.4);
- a grant to a group, and the wrap kinds `0x000A` and `0x000B` (04 section 2.4);
- emergency-access statements (06 section 2.8).

A role of the other kind of organization is not `Unsupported` but wrong in any version (2.4).

## 3. Procedures

### 3.1 Validation state machine

A verifier validates a log by replaying it from its anchor. Replay is deterministic: the result depends only on the log's entries and on the other logs at the heads that 00 section 8.6 selects. It never depends on time, server responses or local policy.

```
Replay(log):
  S ← EMPTY
  for each entry E in seq order:
    r ← Envelope(E, S)              # 00 section 7.4 steps 1–8; own-list signers resolved from S
    if r = Pending: hold the log at E.seq − 1; fetch what is missing; retry later
    if r is an error: stop the log at E.seq − 1; return r
    A ← AuthState(E)                # 00 section 8.6
    r ← CommonSignerChecks(E, S, A) then Authorize(E, S, A)     # 3.2 or 3.3
    if r is an error: stop; return r
    S' ← Apply(E, S)                # payload checks and state change; may fail
    if S' is an error: stop; return S'.error
    Commit(E, S')                   # 00 section 7.4 step 11, one transaction
    S ← S'
```

What the state holds:

- **Device-list state:** devices (keys, `key_storage`, attestation, the latest `device_activation` record, active or removed); active and retired kits; generations, each with its record (01 section 2.6); designations; every key hash and slot id seen.
- **Roster state:** org kind and suite; members (anchor, roles, status, implicitly approved devices, and `named`: the greatest `seq` of the member's device list that any roster entry has named, as in 00 section 8.6, rule 2); invites (roles, expiry, inviter, open, used or revoked); groups (key and version, or unkeyed; members; `needs_rotation`; deleted); policies; designees; device statuses; the latest `device_activation` record per device; open recoveries (subject, `open`, designee); every id and key hash seen.

As structures (00 section 4.4), for the state digests of replay vectors (00 section 11, rule 8). Unordered collections are sets; nothing else is digested.

```
struct { DeviceRecord record; Hash introducer;          // signer_key_hash of the introducing entry
         u64 added_seq; optional<u64> removed_seq;
         optional<bytes<256>> activation; } DeviceState;  // latest device_activation, if any
struct { RecoveryKitRecord record; Hash introducer;
         u64 added_seq; optional<u64> retired_seq; } KitState;        // retired_seq absent: active
struct { Id org_id; Hash roster_anchor; Id designee_user_id; Hash designee_anchor;
         u64 added_seq; optional<u64> removed_seq; } DesignationState;

struct {
    Id                                  user_id;
    u16                                 suite;
    HeadRef                             head;
    set<DeviceState; 65536>             devices;
    set<KitState; 65536>                kits;
    list<AccountKeyGeneration; 1048576> generations;   // in generation order
    set<DesignationState; 65536>        designations;
} DeviceListState;

struct { Id user_id; Hash anchor; set<u16; 4> roles;
         u16 status;                                    // 0x0001 active, 0x0002 removed
         set<Id; 64> implicitly_approved; u64 named; } MemberState;
struct { Id invite_id; set<u16; 4> roles; Timestamp expires_at; Id inviter_user_id;
         u16 status; } InviteState;                     // 0x0001 open, 0x0002 used, 0x0003 revoked
struct { Id group_id; optional<GroupKey> key;           // absent while unkeyed
         set<Id; 1024> members; bool needs_rotation; bool deleted; } GroupState;
struct { Id user_id; Id device_id; Hash sig_key_hash; u16 status; } DeviceStatusState;
struct { Id user_id; Id device_id; Hash sig_key_hash;
         bytes<256> activation; } DeviceActivationState;   // latest roster device_activation
struct { Id subject_user_id; Hash open; Id designee_user_id; } OpenRecovery;

struct {
    Id                              org_id;
    u16                             org_kind;
    u16                             suite;
    HeadRef                         head;
    set<MemberState; 65536>         members;
    set<InviteState; 65536>         invites;
    set<GroupState; 65536>          groups;
    set<PolicyValue; 512>           policies;          // policies set; absent codes take defaults
    set<Id; 16>                     designees;
    set<DeviceStatusState; 65536>   device_statuses;
    set<DeviceActivationState; 65536> device_activations;
    set<OpenRecovery; 65536>        open_recoveries;
    set<Id; 1048576>                ids_seen;
    set<Hash; 1048576>              key_hashes_seen;
} RosterState;
```

Key hashes and slot ids seen in a device list are those of `devices`, `kits` and `generations`.

### 3.2 Device-list transitions

Common checks, in order:

1. The signer is the first device (genesis only), an active device of this list, the active kit, or an authorized designee (3.2.1). Error: `Unauthorized`.
2. The Recovery Kit key signs only `recovery_reset`. A designee signs only `recovery_reset`. Error: `Unauthorized`.
3. An entry that carries a record (`genesis`, `account_key_generation`, `replace_recovery_kit`, `recovery_reset`) passes 01 section 2.6, checks V-1 to V-6, in order, and its reason is one that 2.2 accepts for the entry type. For `recovery_reset`, this file extends V-6 to a designee authorized by 3.2.1. V-5 is judged against the kit that is active once the entry is applied; for `genesis`, `replace_recovery_kit` and `recovery_reset` that is the kit the entry introduces.

| Entry | Who may sign | Preconditions on `S` | Effect |
|---|---|---|---|
| `genesis` | The device in `first_device`, self-signed | `seq = 0`; `log_id = signer_user_id`; `signer_device_id = first_device.device_id`; `signer_key_hash = KeyHash(0x0001, first_device.sig_pk)`; both possessions valid (2.1); five public keys (the device's two, the kit's two, `UEK_1`) pairwise distinct; `observed_heads` empty | Device active; kit active; generation 1 |
| `add_device` | Active device | Id and keys never seen (00 section 3.4, item 4); possession valid; fewer than 64 active devices | Device active |
| `remove_device` | Active device, including itself | Target active; at least one active device remains (`LastDevice`) | Target removed, permanently |
| `account_key_generation` | Active device | Check 3 | New current generation |
| `recovery_designation` | Active device | Add: no active designation for (`org_id`, designee), fewer than 16 active, designee ≠ this user. Remove: the designation is active. | Designation added or removed |
| `replace_recovery_kit` | Active device | Slot id and keys never seen; possession valid; check 3 | Old kit retired; new kit active; new current generation, sealed to the new kit |
| `recovery_reset` | Active kit, or authorized designee (3.2.1) | New device valid as for `add_device`; new kit valid as for `replace_recovery_kit`; check 3 | Every device removed; new device active; new generation; kit replaced |
| `device_activation` | Active device other than `device_id` | `device_id` active; the record's `sig_key_hash` and `enc_key_hash` equal `KeyHash` of that device's keys (07 section 3.17) | The record replaces any earlier one for that device |

Failures of preconditions that are not otherwise named give `Duplicate` for a reused id or key, and `InvalidTransition` otherwise. A skipped or repeated generation gives 01's `GenerationOutOfOrder` (V-1). Two entry types fix their codes here:

- `recovery_designation`: every failed precondition is `InvalidTransition`. A removal names all four fields of the active designation it ends.
- `device_activation`, in order: signed by the device it names (`Unauthorized`); `activation` is not an `ActivationRecord` of 170 bytes (`Malformed`); `device_id` is not active, or the key hashes differ (`InvalidTransition`).

**Signer-side checks for `recovery_designation` add.** At its pinned heads the signing device checks that the roster head it names for `org_id` lies on the roster whose anchor is `roster_anchor`, and that the designee is an active member in that roster's `recovery_designees` whose list anchor is `designee_anchor` (06 section 3.3). Verifiers do not repeat these checks, because a reset re-checks both (3.2.1, items 2 and 3). A verifier of the user's list therefore needs that roster and the designee's list only when a designee reset occurs.

**`recovery_request`.** Its signer checks what it references (kit path: the recovering device; designee path: the designee's device, 06 section 3.9, step 8), and so does the server at commit (06 section 3.10, step 7). Other verifiers rely on 3.2.1, item 4, for designee resets, and otherwise treat it as a commitment kept for audit: a client that holds the open SHOULD compare it and warn on a mismatch. List validity never depends on a non-log statement (3.1).

#### 3.2.1 Designee authorization

Signer user `D` may sign a `recovery_reset` in user `U`'s list only if all of these hold, checked in order:

1. `S` has an active designation (`org_id`, `D`). The entry's `observed_heads` contains `D`'s device-list head and the roster head of that `org_id`.
2. The signing device is active in `D`'s list at `A(E)`, and that list's anchor equals `designee_anchor`.
3. The roster at `A(E)` has the anchor `roster_anchor`. In it, `D` is an active member in `recovery_designees`, and `U` is an active member.
4. In that roster, a `recovery_started` signed by a device of `D` for subject `U` with `open = recovery_request` is open (3.3).
5. 06 defines what `recovery_request` must reference and the waiting period, which the server enforces (plan section 2, residual risk 7).

Failure: `Unauthorized`. Items 1 to 3 also define a valid designation where other sections seal or release to a designee (01 sections 2.7, 3.4; 06 section 2.9). A designee needs both the user's consent (in `U`'s list) and the organization's designation (in the roster), so neither an admin nor a stolen user device can create one alone. Because item 4 requires a `recovery_started`, which the roster authorizes at its own position, a designee removed before starting a recovery cannot sign a valid reset by naming an older roster head. Quorum recovery (M6) will be a new entry type.

A verifier that does not follow the designation's roster or `D`'s list fetches them for this check from `roster_anchor` and `designee_anchor` (4.3), with the device lists of that roster's signers, each up to the heads the reset and those logs name.

`U`'s devices that verify a `recovery_started` for `U` MUST alert the user as for an opened recovery (06 section 3.15). When `D` leaves `recovery_designees`, or `U` leaves the organization, `U`'s devices MUST append the designation removal that 01 section 3.6, rule 5, requires, at the time that rule sets. That entry names the newer roster head, so every later entry of `U`'s list is judged at a head where `D`'s recovery is closed (00 section 8.6, rule 2). If it cannot be committed, they alert as in 3.6, rule 5.

### 3.3 Roster transitions

Common checks for `seq ≥ 1`, in order. Each failure gives `Unauthorized`.

1. `signer_user_id` is an active member in `S`.
2. The signing device is active in the signer's device list at `A(E)`.
3. The device is not barred in `S`. If policy `0x0002` is true, the device must be approved or implicitly approved, whatever the signer's roles, unless the signer is the only Organizer (family) or Owner (business) in `S`. With checks 1 and 2 this is org-eligibility (1.3). `device_list_notice` is exempt from this check.
4. The role rule in the table below.

| Entry | Family signer | Business signer | Preconditions | Effect |
|---|---|---|---|---|
| `genesis` | Creator | Creator | `seq = 0`; `creator_roles` = {Organizer} or {Owner}; `creator_anchor` = anchor of the signer's list; policy codes unique and values valid; `observed_heads` = signer's list head | Creator is an active member; devices active at the named head are implicitly approved |
| `invite_issued` | Organizer | Owner; Admin if `roles` are in scope | `invite_id` new; valid role set; envelope `created_at < expires_at ≤ created_at + 2,592,000,000` (30 days) | Invite open |
| `invite_revoked` | Organizer | Owner, Admin, or the inviter | Invite open | Invite revoked |
| `member_joined` | The inviter, who must still be allowed to issue that invite | Same | Invite open (`InviteClosed`); envelope `created_at ≤ expires_at`; user not an active member; acceptance valid (3.9.4, `InviteMismatch`); `member_anchor` = acceptance's `joiner_anchor`; joiner head in `observed_heads` equals the acceptance's | Active member with the invite's roles; invite used; devices active at that head implicitly approved |
| `member_removed` | Organizer, or the member themselves | Owner; Admin over an in-scope subject; or the member themselves | Subject active; at least one Organizer or Owner remains (`LastOwner`) | Removed; dropped from groups (each marked `needs_rotation`), from designees and from device statuses |
| `role_changed` | Organizer | Owner; Admin if old and new sets are in scope | Subject active; valid, different set; `LastOwner` | Roles replaced. A member who loses Organizer (family) or Recovery admin (business) leaves the designees. A member whose base role becomes External leaves every group, and each such group is marked `needs_rotation`, as for `member_removed`. |
| `group_created` | Organizer | Owner, Admin | `group_id` new; members active and none of base role External; a present `key` is new, has `key_version = 1`, and only if the signer is in `members` | Group created, keyed if `key` is present, otherwise unkeyed |
| `group_changed` | Organizer | Owner, Admin | Group live; `add` are active non-members of the group, none of base role External; `remove` are group members; disjoint; `add`, `remove` and `new_key` not all empty; `new_key` only if the signer is a group member after the entry, and then new, with `key_version` = current + 1, or 1 if unkeyed (`GenerationGap`) | Applied. A new key clears `needs_rotation`. A non-empty `remove` without `new_key` marks the group `needs_rotation` |
| `group_deleted` | Organizer | Owner, Admin | Group live | Deleted; id never reused |
| `policy_set` | Organizer | Owner; Admin for codes that are not owner-only | Code registered; value valid | Policy set |
| `recovery_designees_set` | Organizer | Owner | Each designee is active and holds Organizer (family) or Recovery admin (business) | Designees replaced |
| `device_status` | Organizer | Owner; Admin over an in-scope subject | Subject active; device active in the subject's list at the named head; `sig_key_hash` matches; status changes; an approval of a device of an Organizer (family) or Owner (business) is signed by a different Organizer or Owner | Status set |
| `device_list_notice` | Any member | Any member | Each subject is or was a member; a head for each subject is in `observed_heads` | None, apart from fencing (3.6) and exposure marking (below) |
| `recovery_started` | A designee | A designee | Signer in `recovery_designees`; subject an active member other than the signer; the subject's list at the named head holds an active designation (this `org_id`, signer) whose `roster_anchor` is this roster's anchor and whose `designee_anchor` is the signer's anchor in this roster; `open` never seen in this roster (`Duplicate`) | Recovery open for (subject, `open`, signer), until the signer leaves `recovery_designees` or the subject stops being an active member |
| `group_key_set` | An active member of the group | An active member of the group | Group live, and unkeyed or marked `needs_rotation`; key new; `key.key_version` = current + 1, or 1 if unkeyed (`GenerationGap`) | Key set; clears `needs_rotation` |
| `device_activation` | Organizer, never a device of `user_id` | Owner, or Admin over an in-scope subject; never a device of `user_id` | `signer_user_id ≠ user_id`; subject active; device active in the subject's list at the named head; `sig_key_hash` matches; the record's `sig_key_hash` and `enc_key_hash` equal `KeyHash` of that device's keys (07 section 3.17). No "status changes" rule | The record replaces any earlier one for that device |

Organizers and Owners act on everyone. Admins act only on in-scope subjects, so they cannot create, demote or bar Owners, Admins or Recovery admins.

**Exposure marking.** After applying an entry `E`, for each member `X` whose device list `E` names in `observed_heads` at a `seq` above `X`'s `named` (3.1): if `X`'s list holds, after `named` and up to the newly named head, a `remove_device`, a `recovery_reset`, or any entry whose record has reason manual, every live group containing `X` is marked `needs_rotation`. Then `named` takes the new `seq`. The first head named for `X` marks nothing. These events match the reasons for which 01 section 3.4, step 14, hands group keys to 04 (device_removed, recovered, manual); a generation with reason device_removed or recovered follows or is an entry already listed, so one exposure marks once. The rule depends only on the logs, so every verifier marks the same groups.

**Group keying.** Only a device of a group member draws or holds a group seed (04 sections 2.6, 3.9), so an admin who is not a member creates a group unkeyed and removes members without a new key. While a live group is unkeyed or marked `needs_rotation`, a device of an active member of the group that verifies this MUST, at its next opportunity, append `group_key_set` (an admin who is a member MAY instead put `new_key` in its `group_changed`). It seals the new seed only as 3.7.4 allows, so a member whose exposure is not yet covered receives it later, once its covering generation is fenced (04 section 3.9, "Add members"). Concurrent keying is serialized by the roster: the first committed `group_key_set` wins, and a later one fails `GenerationGap` or finds the mark cleared.

**Note.** A removed admin signs nothing that verifies afterwards, except 04 grant revocations, which are judged at the heads they name until the vault log names the removal or demotion (04 section 2.9, "Bound on the revocation override"). The reasons:

- Roster entries are authorized at `seq − 1`, where the admin is already gone.
- Non-log statements are authorized at the verifier's pinned roster (00 section 8.6, rule 3).
- Device removals reach the roster through fences (3.6), once a notice or another entry naming the new head is committed. A server that refuses the fence is detected by the removing user's devices (3.6, rule 5).

Keybase team sigchains make the same per-link authority check (6.6).

### 3.4 What makes a log invalid

The log stops at the last valid entry if any entry:

1. fails any step of 00 section 7.4 (decode, suite, type, signer, signature, equivocation, chain);
2. is a genesis at `seq ≠ 0`, or is not a genesis at `seq = 0`;
3. fails a common check or the role rule (3.2, 3.3);
4. breaks a precondition (reused id or key, generation or version gap, last device, last owner, missing rotation, closed invite, bad MAC, bad possession);
5. carries an unlisted value in a code field: entry type, role, policy code, status, reason, `recovery_designation.action`, `genesis.org_kind`, `key_storage` or possession `purpose` (`Malformed`, 00 sections 4.2 and 10.2; 00 section 10.1, rule 5);
6. names an observed head that contradicts a verified chain (`Fork`).

`Pending` is not invalidity. The log is held at `seq − 1`, and after 24 hours the user is told that data may be withheld. A stopped log is reported to the user, and to the server only as 00 section 10.3 allows. An invalid entry means a signer and the server both misbehaved, or a client has a bug, because honest signers verify before sending and an honest server rejects invalid appends.

**Recording a held log.** The client stores, for each held log, the `seq` it waits for and when, by its own clock, an answer of the server first and last left it waiting there. A lock or a restart keeps the record.

1. The 24 hours run from the first such answer to the last. A device that gets no answer, for example offline, never warns.
2. Only passing that `seq` ends the wait. A server that shows an entry and then serves the log without it is withholding it.
3. If the clock went back, the time starts again.

An invalid entry is reported at once. In both cases the valid entries before it are accepted and take effect.

### 3.5 Appending an entry (any signer)

1. Fetch and replay the log after the pinned head (3.1). On any error, stop.
2. Check the preconditions and role rule against that state. A signer that is no longer authorized MUST NOT append.
3. Apply the freshness rule (3.7.4).
4. Sign with `chain` from the pinned head (00 section 7.3), and submit as a compare-and-swap append (4.2).
5. On `conflict`, verify the returned entries and repeat from step 2. Sign again with a new counter and `prev`, and never resend the old bytes. For `account_key_generation`, 01 section 3.4, step 12, applies instead: the signer discards the record and its wraps and recomputes them on the new head; it never re-signs a record computed at an older head.
6. On success, commit. After a roster entry, admin devices sign a checkpoint (3.7.1).

### 3.6 Fences: device-list notices

00 section 8.6, rule 2, judges a roster signer at the newest head of its device list that the roster names. Until the roster names a head containing a removal, the removed device can sign roster entries that name an older head. Notices close that gap.

1. After `U`'s list gains `remove_device`, `account_key_generation`, `replace_recovery_kit`, a `recovery_designation` remove or `recovery_reset`, a device of `U` MUST append a `device_list_notice` naming `U` to every roster where `U` is active. It does so before signing anything else that concerns that organization, except rotations, revocations, removals and vault writes: these name `U`'s new list head and so fence the change themselves (00 section 8.6, Fencing), and they MUST NOT wait for the notice.
2. Other member devices that see such an entry without a notice SHOULD append one. Admin devices MUST do so before signing a checkpoint, and before approving a device after a reset.
3. Notices confer no authority, so any member may append one.
4. A fresh roster head therefore commits to every fenced removal and account-key generation, which 3.7.4 and the transitive fencing of vault logs (05 section 2.9) rely on.
5. If a notice that rule 1 requires is not committed within `M`/4 of the change while the device is online, or if `U`'s device verifies a roster entry beyond the roster head it had pinned when the change committed that is signed by a device `U`'s own list has removed, the device MUST alert the user. The alert names the organization and says that its members may still share with the removed device. The device keeps the refused submission or the offending entries as evidence, exportable as 3.8, step 4, allows; it keeps retrying; and it recommends comparing log-state fingerprints (2.7, kind `0x0003`) with an Organizer, Owner or Admin out of band.

### 3.7 Checkpoints and freshness

#### 3.7.1 Signing (admin device)

1. Check that the device is org-eligible and belongs to an active Organizer, Owner or Admin.
2. Replay the roster and the device's own list to the newest served heads. Stop if a fork is recorded or an entry is `Pending`. Append the notices that 3.6 requires.
3. Sign a checkpoint (2.5) with `created_at` from the local clock, and submit it. If the local clock is earlier than the `created_at` of this device's previous checkpoint, warn the user about the clock and still sign: the higher counter replaces the earlier checkpoint (3.7.2).
4. Sign when online and the newest own checkpoint is older than `M`/4, and after each own roster entry. Sign at most one per organization per device every 10 minutes.

#### 3.7.2 Accepting (any member device)

1. Run 00 section 7.4 steps 1 to 6.
2. Check that `observed_heads` holds exactly the two heads of 2.5. Otherwise: `Malformed`.
3. Check the heads (00 section 8.5). A newer roster head means `Pending`: fetch, replay and retry. A contradiction is a `Fork` (3.8).
4. Check that the signer is an active Organizer, Owner or Admin with an org-eligible device at the pinned roster. Otherwise: `Unauthorized`.
5. Commit. Per signer key, keep the checkpoint with the highest `signer_counter`, and also the highest-counter one whose `created_at ≤ now + T_skew` when it was accepted (often the same one). A checkpoint dated beyond `now + T_skew` never displaces one that was not.

#### 3.7.3 Freshness test

`Fresh(org, now)` holds if and only if an accepted checkpoint `c` exists that is still authorized at the pinned roster, with `now − c.created_at ≤ M` and `c.created_at ≤ now + T_skew`. `M` is policy `0x0001` in the pinned roster state. `T_skew` is defined in 00 section 9. In a family, an admin device's own checkpoints count.

**An admin device that hears nothing from the others.** If the pinned roster lists another org-eligible admin device, of any user, and no checkpoint of another admin device meets the conditions above, an admin device cannot tell a quiet family from a server that holds it apart. Then:

- in a family, it warns its user: "This computer has heard nothing from the family's other organizers for 7 days", with the number of days of `M` and the advice to ask one of them to open Arg. Sharing goes on (M4-11). **Reason:** an old laptop in a drawer would otherwise stop the sharing of a whole family;
- in a business, its own checkpoints do not count, so the organization is not Fresh for it (built with M6).

The warning comes at most once a day, and ends when such a checkpoint arrives or the roster lists no other admin device.

Freshness uses only the local clock (00 section 9, rule 4). Re-delivering an old checkpoint gains the server nothing. A checkpoint dated in the future counts only once `now` has reached `created_at − T_skew`, and it is judged at the verifier's pinned roster, so a compromised admin device can sign future-dated checkpoints in advance (5.3, item 6).

#### 3.7.4 Refusal when stale

| Statement | When not Fresh |
|---|---|
| Key wraps (`0x0004`) and grants (`0x0005`) to another member or a group, AK wraps to a recovery designee, `invite_issued`, `member_joined`, `group_created`, a `group_changed` that adds members, a `role_changed` that adds a role, a `recovery_designees_set` that adds a designee, `device_status` approved, a `recovery_designation` add, `recovery_started`; from 06: a designee's or successor-handover `RecoveryOpen`, a `RecoveryRelease`, an emergency `designate` | MUST refuse with `Stale` |
| `member_removed`, `invite_revoked`, `device_status` barred, a `group_changed` that adds no members (removals, a new key, or both), `group_key_set`, revocations (04), `remove_device`, notices, checkpoints; from 06: `RecoveryCancel`, emergency withdrawals, refusals and cancels | MUST NOT refuse |
| Re-wraps of a rotated key to parties that held the previous version | MAY proceed. SHOULD refresh first and warn. |

**Note.** A family whose only Organizer has disappeared stays not Fresh; clients show "Sharing paused" and offer 06 section 3.16 (the Organizer's Recovery Kit, or re-founding). A business with Admins stays Fresh but loses every Owner-only action.

Before wrapping to member `R` or to one of `R`'s devices, the sender MUST also check three things. First, it has replayed `R`'s device list at least to the newest head of that list named anywhere in the pinned roster. Second, the target is org-eligible and the wrap uses `R`'s current UEK generation at that head. Third, `R`'s list at that head holds no exposure event that no generation covers (01 section 3.5, rules 3 and 5; in practice a `remove_device` awaiting its generation), apart from a `recovery_designation` remove, for which this check is a SHOULD. While one does, the sender MUST NOT seal any key to a `UEK` of `R`: that seal waits, the rest of the operation proceeds for every other recipient, and the sender seals to `R`'s covering generation once it verifies it (3.6), as a re-wrap under the table above.

**Reason.** Refusing to share while stale bounds a freeze to `M`, relative to the signers' views and clocks, once removals are fenced in the roster (3.6; 5.3, items 1, 5 and 6). Removals and rotations must never be blocked, because blocking them only helps the party being removed. Rotating with a possibly stale membership view never gives a removed member more than not rotating would. A removed device holds its user's current `AK`, so nothing new is sealed to that user's `UEK` until a generation the device never held covers the removal.

### 3.8 Fork detection and response

Two members whose views differ find out the first time either verifies any statement from the other, because every statement names the heads its signer saw (00 sections 7.6 and 8.5). This is SUNDR's fork consistency (OSDI 2004): to keep hiding changes, the server must keep the two partitioned from then on.

Detection points:

1. A served entry at a pinned `seq` with a different hash, including in a conflict response (4.2).
2. An observed head that contradicts a verified chain (00 section 8.5, rule 1).
3. Two statements with the same signer key and counter (00 section 8.4).
4. A user compares fingerprints of kind `0x0003` out of band and finds that they differ.

The statement that shows the contradiction is rejected in every case, and the pinned head does not move. What follows depends on what the evidence proves (2.7).

**A proven fork.** The server took two different entries for the same place, and showed different histories to different people. In order:

1. Store `ForkEvidence` without moving the pinned head, in one transaction.
2. Mark the log forked. Append nothing to it, and sign nothing whose authorization depends on it. For a roster, that covers wraps, grants, roster entries and checkpoints. For another user's list, it covers wraps to that user. Verified data stays readable.
3. Alert the user, showing both heads' fingerprints.
4. Send the evidence to the server for every member, or every follower of the list, and offer it for export as a file or QR code.
5. v0.1 resolves forks only by hand (6.5, question 1).

**A contradiction.** It may come from the server, or from the one member whom it names, who can make any number of them. The log goes on. In order:

1. Store `ForkEvidence`, in one transaction: at most one for each (signer, log), the first.
2. Warn the user. The warning names the member and the device, says that either this member's Arg or the server is not telling the truth, and recommends comparing log-state fingerprints (2.7, kind `0x0003`) in person or by phone.
3. For kind `0x0003`, ask the server for the other history, from the first entry that differs, at once and then at each synchronization for `M`. If it comes and proves a fork (2.7), continue above. If not, the warning says that the server does not show it.
4. Send and offer the evidence as for a proven fork. The member it names, if honest, holds the other history: their device adds the first entry that differs, as evidence of kind `0x0001`.
5. No checkpoint of that signer counts for freshness (3.7.3) while its newest statement contradicts the verified chain.

**On receiving evidence,** check it as 2.7 says, and respond to what it proves for a log that this device follows. Invalid evidence is dropped.

**Reason (M4-10).** If every contradiction stopped the log, each member could stop a family's sharing for good with one false statement, a Restricted member included. With this rule, a server that forks a log and withholds the second entry causes a warning and no stop. It gains little by that: the two partitions reject each other's statements from then on, so neither takes anything from the other, and without a checkpoint that agrees with its own chain a device stops sharing after `M` (3.7.4), except an admin device, which warns (3.7.3). The external review is asked to confirm this (6.5, question 18).

### 3.9 Invites and first contact

#### 3.9.1 Inviter device

1. Check the role rule (3.3) and that the organization is Fresh.
2. Generate `secret = Random(16)` and `invite_id = Random(16)`. Derive `K_inv`, and compute `org_tag` from the pinned anchor and the inviter's anchor.
3. Append `invite_issued` (3.5). `expires_at` defaults to now + 7 days and MUST NOT be later than now + 30 days.
4. Keep `secret` encrypted at rest until the invite closes. It MAY be stored as an item in the inviter's personal vault (05), so the inviter's other devices can finish the join.
5. Hand over the token in person as a QR code, or as a link through the inviter's own messaging. The client MUST NOT send it to any Arg server, email or push channel.

#### 3.9.2 Joiner device

1. Read the token from an `arg:` link, a paste or a QR code. Check that `version = 0x0001` and that the ids are non-zero. Otherwise: `Malformed`.
2. Use an existing account that 06 section 3.3 (Separate accounts, D-12) allows for this organization, or create one (06 section 3.1).
3. Replay the roster of `org_id` from its genesis. The genesis hash is the candidate anchor `A`.
4. Check that the invite is open. Recompute `org_tag` with `A`, and compare in constant time. On failure: `InviteMismatch`. Pin nothing, and tell the user the invite could not be verified.
5. Check expiry on the local clock (`Expired`). Show the organization's fingerprint and the inviter's identity fingerprint (2.7, kind `0x0001`, from `inviter_anchor`, which `org_tag` authenticates); label any inviter name as unverified (3.11). Ask the user to confirm.
6. Pin `A` and the served head. Freshness comes from the server here (plan section 2, residual risk 8).
7. Sign and submit an `InviteAcceptance` carrying `joiner_tag`.

#### 3.9.3 Server

The server stores the acceptance against the open invite and notifies the inviter. It cannot check the tag.

The server keeps at most one acceptance for each invite, the first, and never replaces it. A second device that uses the same token gets `InviteClosed`.

#### 3.9.4 Inviter device completes the join

1. Decode the acceptance (00 section 7.4 steps 1 to 3). Check that `org_id` and `roster_anchor` match, and that the invite is open and unexpired.
2. Replay the joiner's list from `joiner_anchor` to the named head. Check that the signer is active there and that the signature verifies.
3. Check that the named roster head agrees with the pinned roster (00 section 8.5) and contains the invite.
4. Recompute `joiner_tag` and compare in constant time. On failure: `InviteMismatch`. Reject, warn the inviter of possible key substitution, and recommend revoking the invite.
5. **Ask the inviter.** Show the name they gave when they made the invite, the role, and the joiner's identity fingerprint (2.7, kind `0x0001`), which the joiner's Arg shows too. Say that whoever held the link could accept, and wait for a yes. On a no, append `invite_revoked` and go to step 7. Without an answer, nothing happens until the invite expires.
6. Check that the organization is Fresh. Append `member_joined` with the acceptance's exact bytes, then sign a checkpoint. If the roster names a directory (policy `0x000C`), write the joiner's directory entry with the name and email of the person who received the token (3.11).
7. Zeroize the secret.

**Reason for step 5.** The tags prove that the joiner's device held the secret, not that the right person did. The link may have been read or forwarded on its way. Only the inviter can ask the person "was that you?", and after `member_joined` a stranger would already see the family.

Other verifiers check embedded acceptances as in steps 2 and 3. They cannot check the tag. A client MAY defer these checks for a member until it wraps to that member, uses the entry as an anchor (3.10), or signs a checkpoint. Deferring does not change the result, because the head is fixed (2.8).

**Reason for MACs in both directions.** The secret is the only thing the inviter and the joiner share that the server lacks, and neither side knows the other's keys yet.

- `org_tag` stops the server from showing the joiner a forged organization with its own genesis and admin keys.
- `joiner_tag` stops the server from answering the invite with its own device list. The server knows `invite_id`, but not the secret.
- Putting `org_tag` inside the joiner's input binds the two directions together.
- Guessing the secret offline from stored tags costs about 2^128 operations.

**Reason for the `arg:` scheme.** RFC 3986 section 3.5 says the fragment is "dereferenced solely by the user agent". If the link opened an `https://` page served by Arg, the server's scripts could read the fragment (6.5, question 6).

**Reason a truncated hash is never used.** Every hash and tag that confirms a key is 32 bytes. Against a `t`-bit comparison, the server could generate keys until one matched, at about 2^t work: around 2^40 for 10 hex digits. Short human comparisons use 06's commit-then-reveal code, whose commitment prevents that search.

### 3.10 Sources of pinned heads (bootstrap)

| Party | Anchor from | Heads from | Trusts the server for freshness? |
|---|---|---|---|
| Sign-up device | Its own genesis | Itself | No |
| Organization creator | Its own roster genesis | Itself | No |
| New device by enrollment (06) | Own list: `subject_anchor` of the approval offer, authenticated by `offer_tag` or the SAS (06 sections 2.3, 2.4, 3.4.4). Rosters: the handover's `RosterPin`s (06 section 2.5). | The offer's `subject_head`, then the enrollment handover (`0x0009`), signed by the approving device | No |
| Device recovered with the Recovery Kit | Own list: kit match (step 2 below). Rosters: the embedded acceptance (step 3). | The server | Yes, plan section 2, residual risk 8 |
| Device recovered by a designee | Own list and the designation's roster: the authenticated offer (06 sections 2.3, 3.9). Other rosters: the `RecoveryRelease` pins (06 section 2.7); rosters the designee does not pin: step 3 below. | The offer and the release; the server for rosters the designee does not pin | Only for rosters the designee does not pin |
| Joiner | Roster: `org_tag` (3.9.2) | The server | Yes, residual risk 8 |
| Any member, for another member | `creator_anchor` or `member_anchor` in the roster; grants and wraps (04, 05) | Observed heads, notices and checkpoints | No, beyond `M`, once the change is fenced in the roster (3.6). A server that refuses the fence is detected only by that member's own devices (3.6, rule 5; 5.3, item 5). |

A device MUST NOT pin its own list's anchor from the server alone, or on the strength of `KEK_mp`: the inner box binds only the user and the generation (01 section 2.4, kind `0x0002`).

Recovery Kit bootstrap:

1. Derive the kit keys (01) and get `user_id` (06). Replay the device list from its genesis. A forged genesis fails, because the kit's possession signature names the real first device (2.1).
2. Check that the derived keys are the **active** kit at the served head (01 section 3.7, step 3). Otherwise: `KeyMismatch`, meaning a wrong or replaced kit, or a stale view.
3. For each organization the server lists, replay its roster. Accept its anchor only if the user is the creator, or if the user's `member_joined` embeds an acceptance signed by one of the user's verified devices and naming that `roster_anchor`.
4. Pin the served heads, and require Fresh before any wrap.

Clients SHOULD let users compare fingerprints out of band for every member and organization.

### 3.11 Names in security dialogs and the organization directory

Rosters and device lists bind keys to `user_id`s, not to people. Names and the email-to-`user_id` map that the server supplies (02) are not authenticated, so this section fixes where names come from.

**Directory.** An organization's directory is an organization vault (05) that policy `0x000C` names by `vault_id` and anchor; its creator sets the policy after the vault genesis (06 section 3.2). Each item holds one `DirectoryEntry` (2.9). Every member has view access, and Organizers, Owners and Admins have edit access (04). The device that completes a join writes the joiner's entry (3.9.4, step 6). A client uses an entry only if:

1. the vault-log write that last set it is valid (05) and was signed by a device of an Organizer (family) or an Owner or Admin (business) at that write's authorization state; and
2. its `id` names a member, group or the organization of this roster.

**Dialogs.** Wherever a user picks or confirms another member, including a share recipient, a group member, a recovery designee, a designee-recovery subject, an emergency contact, a device approval and an offboarding target, the client MUST:

1. take the member from its own verified roster, never as a `user_id` the server supplies with a request;
2. show the member's identity fingerprint (2.7, kind `0x0001`) or a local petname that the user bound to it;
3. take names only from a directory entry used as above, or from a local petname; and
4. label any other name or email, including one the server maps to a `user_id`, as unverified.

**Reason for signing names.** 00 section 5, rule 6, requires a section that signs a name or email to justify it. Names and emails appear only inside encrypted vault items, so the server never reads them (00 section 4.3, rule 5). They are signed so that a security dialog shows a name bound by an Organizer, Owner or Admin device rather than by the server (`docs/research/landscape.md`, G-8).

## 4. Server-side rules

### 4.1 Storage

1. The server stores the exact bytes of each entry by (`log_kind`, `log_id`, `seq`). It never modifies, reorders or deletes single entries. A roster is deleted only with its organization. The server MUST keep every device list that a stored roster names, or whose keys signed any statement it still stores (log entries, embedded acceptances, grants, revocations, queue entries, wraps), for as long as those are stored, including after the account is deleted: otherwise no new device, joiner or recovered device could replay them (00 section 7.4, step 4). Account deletion (06 section 3.17) removes the OPAQUE record, handle map, wraps, ciphertext and sessions, not those lists. Members keep their pinned copies.
2. It also keeps, at least, the checkpoints that 3.7.2, step 5, keeps per signer key, judged by its own clock; invite status; pending acceptances; and fork evidence.
3. It stores each `Detached` (2.2) apart from its entry: the `AccountKeyWraps` by (`user_id`, `generation`), the evidence by (`user_id`, `device_id`). Account deletion erases both, in the same transaction and also where item 1 makes it keep the list. A kept list then holds the user's ids, public keys, `key_storage` codes, designations, activation records, times, signatures, and hashes of what is gone. It holds no wrapped key and no evidence.

### 4.2 Compare-and-swap append

The statement's `chain` field is the precondition. The server, in order:

1. Decodes the statement and checks its size (00 section 4.3).
2. Checks that `log_id` is unused (genesis) or that the log exists (any other entry).
3. Checks `chain.seq = head.seq + 1` and `chain.prev = head.entry_hash`. Otherwise it returns `conflict` with the newer entries.
4. Checks that the session's device is the signer, or that the entry is a `recovery_reset` committed by step-up `0x0008` in the `staged_confirmation` session of a recovery commit (02 section 3.13).
5. Runs this file's validation with the shared protocol crate, as defence in depth, and checks the `Detached` against a device-list entry (2.2). It refuses an entry with a part too many, too few or changed: a wrap missing now would be missing at the next recovery.
6. Stores the entry and its `Detached` atomically, advances the head and notifies subscribers.

The server never holds two entries at one `seq` and never assigns a protocol identifier.

### 4.3 Reads and delivery

The server serves log ranges in `seq` order, heads, checkpoints and fork evidence. It lets an invitee read a roster only for an open `invite_id`. It rate-limits invite lookups and enforces invite expiry and single use.

What an entry names by hash, it serves apart from the entry and to few:

| Content | To | Call |
|---|---|---|
| `AccountKeyWraps` of the user's own generations above a given one, by rising generation, at most 1,024 | A `full` session of the same user (02 section 2.5.1). A `pending_device` session reads the list and gets no wrapped key | `GET /v1/account/wraps?after=<generation>`, answered with `AccountKeyWrapsList` |
| `AccountKeyWraps` of the newest generation only | A recovery session that the user's active Recovery Kit has proven (06 section 3.8) | `GET /v1/recovery/wraps` |
| Attestation evidence | Nobody, until other clients verify it (M6, tier A; 07 section 3.9) | — |

Nobody else gets any of them, also not a member who follows the list.

To a user who follows a device list holding a designee `recovery_reset`, the server serves the designation's roster from `roster_anchor`, the designee's list from `designee_anchor`, and the device lists of that roster's signers, each up to the heads the reset and those logs name (3.2.1). This shows that organization's roster to members of the user's other organizations (5.1, SC-10).

### 4.4 Never relied on

No property depends on the server for authenticity, role checks, freshness, completeness, `log_id` uniqueness (anchors are pinned) or invite expiry (backed by `created_at ≤ expires_at`). Picking the winner of concurrent appends is ordering, not authority.

### 4.5 Adding key transparency later

A key-transparency (KT) log (draft-ietf-keytrans-architecture-12) would commit to each user's and organization's current `HeadRef`. With consistency proofs (RFC 9162 section 2.1.4) and auditors, anyone comparing tree heads would see a fork. Adding it needs no format change:

1. **Phase 1:** proofs travel in transport, and clients check that the committed head equals or extends their pinned head. Nothing signed changes.
2. **Phase 2:** once every supported client knows a KT `log_kind`, statements MAY name a tree head in `observed_heads` as a `HeadRef` (`seq` = tree size, `entry_hash` = root). Older clients reject unknown kinds (00 section 10.1, rule 5), so phase 2 waits for a minimum client version.

## 5. Security considerations

### 5.1 Threat-model hooks

| ID | Defence in this section | Residual |
|---|---|---|
| SC-01 Substitute keys | Keys enter only through signed entries resolved from pinned state. Possession binds them to user, slot and position. Invite MACs confirm joiners and organizations. Own-list anchors come from the kit match or an authenticated offer, never from `KEK_mp` (3.10). Dialogs pick members from the verified roster and show fingerprints (3.11). No truncated hashes. | First contact depends on the token not reaching the server. Directory names are as honest as the Organizers, Owners and Admins who write them |
| SC-02 Inject | Each entry is authorized at its position. Acceptances need `joiner_tag`. Designee resets need consent in both logs and a `recovery_started` that the roster authorizes at its own position. | Admins can do what their role allows, visibly. A designee removed after starting a recovery (5.3, item 2) |
| SC-03 Roll back | Pinned heads and `RolledBack`; offer and handover heads for new devices | Kit-recovered devices, joiners, and rosters a designee does not pin trust served freshness |
| SC-04 Freeze | Checkpoints, maximum age `M`, refusal when stale, `Pending`, fence alerts (3.6, rule 5) | Up to `M`, relative to the signers' views and clocks, once a removal is fenced in the roster; not bounded for an admin device that counts its own checkpoints (6.5, question 13), for a member kept fresh by future-dated checkpoints (5.3, item 6), or for personal accounts outside an organization (6.5, question 2). A refused fence is detected only by the removing user's devices (5.3, item 5) |
| SC-05 Fork | CAS, observed heads, checkpoints, evidence, fingerprints | A partition stays hidden until a statement crosses it, or until KT (4.5). A server that then withholds the second entry causes a warning, not a stop (3.8) |
| SC-06 Withhold | A withheld `Detached` stops only what needs it, and never changes the log (2.2; 01 section 3.3). A withheld entry blocks every later one. Notices carry removals into rosters; rotations and vault writes naming the new head do too, and never wait for the notice (3.6). | Withholding the newest entries is a freeze. Withholding a notice hides a removal from other members until 3.6, rule 5, alerts the removing user |
| SC-07 Reorder | `seq`, `prev` and counters fix order. Signers re-check after a conflict. | The server picks the winner of concurrent appends |
| SC-08 Downgrade | Suite fixed by genesis. Tiers derived by verifiers (07). Policies signed, and owner-only where they weaken security. | None known |
| SC-09 Swap | Chain links, possession, MAC inputs and acceptances each bind their context. | None known |
| SC-10 Metadata | Not prevented. The server sees members, roles, groups, devices, `key_storage`, attestation evidence (TPM endorsement certificates, which identify hardware, only in enrollment requests: 07 section 3.14), timing and invites. Members see of each other's devices only the key storage, the activation records and a hash of the evidence. Names and emails in the directory are encrypted (3.11). | Accepted (plan section 2, residual risk 3). A designee reset also shows the designation's roster to members of the user's other organizations (4.3; 6.5, question 15) |
| SC-11 Replay | De-duplication, unique positions, single-use invites, dated checkpoints | None known |
| SC-12 Guess passwords | Not applicable. Invite secrets and kits are random. | — |

### 5.2 Other adversaries

1. **Malicious admin:** cannot forge members' device lists or consent. Business Admins cannot touch Owners, Admins or Recovery admins, or weaken owner-only policies. Every action is signed and visible.
2. **Thief with an unlocked device:** can add or remove devices and leave organizations. This is residual. Re-authentication before these actions belongs to 06.
3. **Malware or a cloned VM:** can sign while the device is unlocked. A cloned TPM state shows up as `Equivocation` only if both copies sign before either pulls the other's statements (00 section 7.5, Note); otherwise the own-signature check (05 section 3.13) alerts.
4. **Sole Organizer or Owner:** under the device-approval policy, the devices of the only Organizer (family) or Owner (business) need no approval (3.3, check 3), so a device that enters that account, for example by recovery, acts at once. Any other Organizer's or Owner's new device needs another one's approval.

### 5.3 Residual risks

1. Freshness is relative to admin devices' views. A server that partitions admins from each other can keep a member stale until the partition is crossed.
2. A designee removed after appending a `recovery_started` for a user can still sign a reset that names a roster head from before the removal, until one of the user's devices appends an entry that names a newer head (3.2.1). Clients MUST append a designation removal when a designee loses that status. A designee removed before starting cannot.
3. A fork stops writing to the affected log until it is resolved by hand.
4. Large business rosters cost every member a replay of all signers' device lists. Acceptance checks may be deferred (3.9.4).
5. A server that refuses a member's fence (3.6) hides the removal from the organization's other members for as long as it refuses: they keep sharing with the member's current `UEK`, and the removed device keeps roster authority. Only the member's own devices detect it (3.6, rule 5; plan section 2, residual risk 8).
6. A compromised admin device can sign checkpoints dated in the future. A server that froze a member before that device's removal can release them one by one and keep the member Fresh until the last such date plus `M`.
7. One member can cause warnings that name them, by naming a head that never existed or by signing an entry for a place that is taken (2.7, 3.8). That stops no log, and an Organizer can remove them. Two things still stop a log: an Organizer, Owner, Admin or Manager who signs a second valid entry for one `seq` and gives it away, and two members who work together. The evidence names them, and the stop ends only by hand (6.5, question 1). The server can keep such an entry from a lost race and show it later; it can deny service in simpler ways.
8. Whoever gets an invite link before the right person can accept in their place. The inviter's question (3.9.4, step 5) is the only thing between them and the family.

### 5.4 Where this section composes primitives

This section composes primitives in four places, all of them review targets (00 section 2.3): possession signatures (2.1), the invite KDF and MACs (2.6), cross-log authorization with fences (3.1 to 3.6), and checkpoints (3.7).

## 6. Registries, vectors, dependencies, open questions

### 6.1 Labels used

| Label | Class | Context or input | Purpose | Status |
|---|---|---|---|---|
| `arg/S1/sig/device-list-entry` | sig | `StatementTBS` | Device-list entries | Assigned |
| `arg/S1/sig/roster-entry` | sig | `StatementTBS` | Roster entries | Assigned |
| `arg/S1/sig/checkpoint` | sig | `StatementTBS` | Checkpoints | Assigned |
| `arg/S1/sig/invite-acceptance` | sig | `StatementTBS` | Type `0x000C` | Assigned (00) |
| `arg/S1/sig/key-possession` | sig | `KeyPossessionTBS` | Possession signatures | Assigned (00), shared with 06 |
| `arg/S1/kdf/invite-mac-key` | kdf | `InviteKdfContext` | `K_inv` | Assigned (00) |
| `arg/S1/mac/invite-org` | mac | `InviteOrgMacInput` | `org_tag` | Assigned (00) |
| `arg/S1/mac/invite-joiner` | mac | `InviteJoinerMacInput` | `joiner_tag` | Assigned (00) |
| `arg/S1/hash/fingerprint` | hash | `FingerprintInput` | Fingerprints | Assigned (00) |
| `arg/S1/hash/statement`, `arg/S1/hash/public-key` | hash | 00 | Entry hashes, key hashes | Assigned (00) |
| `arg/S1/aead/org-metadata` | aead | — | Not used: names live in the directory, a 05 vault (3.11) | Retired (00 section 6.2) |

Labels requested: none; every label above is in 00 section 6.2.

### 6.2 Error codes added

| Code | Meaning |
|---|---|
| `BadPossession` | A key-possession signature fails |
| `InviteMismatch` | An invite MAC does not verify |
| `InviteClosed` | The invite is unknown, used or revoked |
| `LastOwner` | No Organizer or Owner would remain |
| `LastDevice` | No active device would remain |
| `GenerationGap` | A group key version is not the previous value + 1. Account-key generations use 01's `GenerationOutOfOrder` |
| `RotationRequired` | A wrap targets a group that is unkeyed or marked `needs_rotation` |
| `InvalidTransition` | The payload contradicts the state, for example removing a non-member, or a reason the entry type does not accept (2.2) |
| `RecoveryKitMismatch` | Withdrawn: the kit check (3.10, step 2) uses 01's `KeyMismatch` |
| `Unsupported` | A registered code that this version does not implement (2.10) |

### 6.3 Test vectors to provide in M1 (`docs/spec/vectors/03-logs/`)

Each file also carries the negative vectors of 00 section 11, rule 6.

1. `key-possession.json`: device and kit records; a record lifted into another list.
2. `device-list-genesis.json`: a genesis carrying generation 1's record; wrong introducer, duplicate key, non-empty observed heads, a record with another reason or another kit's `recovery_key_hash`.
3. `device-list-replay.json`: every entry type, with a state digest of `DeviceListState` (3.1; 00 section 11, rule 8) after each step; signing by a removed device, last device, generation gap (`GenerationOutOfOrder`), kit signing `add_device`; a `replace_recovery_kit` whose record is sealed to the old kit (`WrongRecipient`); a reason the entry type does not accept; a `recovery_reset` without a new kit (`Malformed`); a `device_activation` signed by the device it names, one whose record names other key hashes (`InvalidTransition`), one whose `activation` is not 170 bytes (`Malformed`), and a second one that replaces the first.
4. `designee-reset.json`: designation removed, designee demoted at the named head; no `recovery_started`; a `recovery_started` closed by the designee's removal; a designee removed before starting who names an older roster head; a verifier that does not follow the roster.
5. `roster-replay.json`: every entry type, with a state digest of `RosterState` (3.1; 00 section 11, rule 8) after each step; an unkeyed `group_created` keyed by `group_key_set`; a removal by an admin who is not a member, which marks the group, then `group_key_set` by a member; a `group_key_set` by a non-member and a second `group_key_set` for the same version (rejected); a `group_changed` carrying `new_key` by a signer who is not a member after it (rejected); an External named in `group_created` or `group_changed` add (rejected); a `role_changed` to External that drops the member from its groups; exposure marking by a notice and by another entry naming a newer head; a `device_activation` and a later one for the same device that replaces it.
6. `roster-authorization.json`: removed admin signs, Admin grants Owner, last owner removed, removal without rotation, unapproved device, an unapproved Owner device, an Owner approving its own device, a sole Owner's new device, an invite expiring more than 30 days after `created_at`, a `device_activation` signed by a device of its subject's user, and one by an Admin over an Owner.
7. `fence.json`: a removed device's roster entry before and after a notice.
8. `checkpoint.json`: acceptance; freshness at several `now` values and beyond `T_skew`; a future-dated checkpoint that does not displace a qualifying one.
9. `invite.json`: token, `K_inv`, both tags, acceptance; wrong anchor, swapped `invite_id`, truncated tag.
10. `fork-evidence.json`, `fingerprint.json` and `rollback.json`. With rosters (M4 WP3), `fork-evidence.json` also gives what each piece of evidence proves (2.7, items 4 and 5): two valid entries; an entry by a member without the right; another `prev`; a member's valid notice at a taken place, alone and then with another user's statement that names it; a contradicted head alone, and then with its entry.
11. `sender-checks.json`: traces of 3.7.4: a seal refused while a removal is uncovered and made after the covering generation is fenced; a group seed sealed to an uncovered generation (rejected).
12. `directory-entry.json`: encodings of each kind; an entry last written by a Member's device (unverified).
13. `code-fields.json`: one negative vector (`Malformed`) per code field, each with an unlisted value: device-list and roster entry types, `remove_device.reason`, `recovery_designation.action`, `genesis.org_kind`, role, policy code, `device_status.status`, `member_removed.reason`, `key_storage`, possession `purpose`, `FingerprintInput.kind`, `ForkEvidence.kind`, `InviteToken.version`.
14. `detached.json`: a genesis with its wraps and evidence; a device without evidence; an entry that names nothing. Rejected: a part missing, a part that is not named, evidence of zero bytes (`Malformed`); other evidence (`HashMismatch`). The checks of the wraps are in `01-keys/account-key-generation.json`.
15. `unsupported.json` (M4 WP3): each item of 2.10.

### 6.4 Dependencies on other sections

| ID | Assumption | Owner |
|---|---|---|
| D1 | Withdrawn: `KEK_mp` binds no device-list anchor (01 section 2.4, kind `0x0002`). Enrolled and designee-recovered devices anchor their own list through 06's authenticated approval offer (3.10; D7) | — |
| D2 | The UEK public keys announced here are those derived from `AK_n` | 01 |
| D3 | The Recovery Kit yields `user_id` and both key pairs; its slot is the active slot whose key hashes match (01 section 3.7, step 3). Kit counters follow 00 section 7.5. | 01, 06 |
| D4 | Sessions resolve devices from the verified device list. The server stops serving removed devices. | 02 |
| D5 | Wraps and grants name the recipient's device-list head and the roster head, apply 3.7.4, including its third sender check, and refuse groups that are unkeyed or marked `needs_rotation`; only a device of a group member draws a group seed (`group_key_set`) | 04 |
| D6 | Vault logs fence removed devices (00 section 8.6) | 05 |
| D7 | The approval offer carries the subject's anchor and head, authenticated by `offer_tag` or the SAS; the handover carries every roster's anchor and head; the `RecoveryRelease` carries the designee's roster pins. 06 defines recovery requests and waiting periods, sequences removal, notice and rotation, has the designee append `recovery_started` with its `RecoveryOpen`, and checks each reset's `recovery_request` at signing and commit. | 06 |
| D8 | `key_storage` codes are exactly those listed in `KeyStorage` (07 section 2.1); its hardware and keystore ranges classify listed codes and list no others, so 07 section 3.9 sees only listed codes (3.4, item 5). `AttestationEvidence` of at most 32,768 bytes, its `EvidenceHash` (07 section 2.3), and tier codes. `ActivationRecord` is 170 bytes and carries `sig_key_hash` and `enc_key_hash` (07 section 2.5); the two `device_activation` entries are 07 section 3.17's request, and whether one counts towards a tier is 07 section 3.9's decision. Policy `0x0003` as 07 section 2.10 | 07 |
| D9 | Statement type `0x000C` is 03's, as foreseen | 00 |
| D10 | `AccountKeyGeneration`, `AccountKeyWraps` with its check, `RotationReason` and checks V-1 to V-6 as in 01 section 2.6; for `recovery_reset`, V-6 admits a designee authorized by 3.2.1; a kit replacement is one `replace_recovery_kit` entry carrying its generation | 01 |
| D11 | The directory is an organization vault whose items carry a `DirectoryEntry` (2.9), with view access for every member and edit access for Organizers, Owners and Admins | 05, 04 |
| D12 | 00 section 8.3, rule 5, lists as anchor sources the kit match (3.10), the authenticated offer and release (06), and a `recovery_designation` in a verified list, from which a verifier of a designee reset takes the designation's roster and the designee's list (3.2.1, 4.3) | 00 |

### 6.5 Open questions

1. **Fork resolution.** v0.1 has none. The only exit is a new organization or identity. Proposal for v0.2: a `fork_resolution` entry signed by a quorum of Owners, plus an explicit user action to repin.
2. *Decided 2026-12-13 (M2-04: accepted for v0.1; a freeze is caught only against a device's pins, and user-scoped checkpoints go to the external review as a proposal.)* **Personal accounts outside any organization** have no checkpoint, so a freeze of their own device list has no bound. One option: user-scoped checkpoints from the user's other devices, producing warnings only.
3. **Partitioned admins (5.3, item 1) and refused fences (5.3, item 5).** Going further needs gossip of checkpoints between members, or KT. A smaller step (`docs/research/landscape.md`, G-3 and Q-6): checkpoints that also commit to members' device-list heads, so that a member's device can compare its own head. On its own this does not stop a server that serves admins the old head, and it needs a label.
4. *Resolved.* Display names are resolved by the organization directory (2.9, 3.11). `arg/S1/aead/org-metadata` is unused and retired (00 section 6.2); a later directory format registers its own label.
5. *Decided 2027-01-01 (M4-05): `DeviceRecord` carries a hash, and the evidence travels beside the entry (2.2, 4.1).* **Attestation evidence kept after account deletion.** Device lists never held endorsement-key (EK) data (07 section 3.14). Since v0.13 they hold no evidence at all, so none remains after a deletion.
6. *Decided 2026-12-09 (P-08 (a): an `arg:` link or a QR code in v0.1; the plan's split form is not used.)* **Invite links.** The plan's "URL fragment" in an `https://` link would reach scripts the server serves, so this file uses `arg:`. The plan's "a link and a code" split form is not defined here.
7. **Designee resets** let another user's device sign entries in a user's list. 06 and the external review should confirm this composition. Quorum is deferred to M6 as a new entry type.
8. *Resolved:* 00 section 6.2 states the exception for embedded possession signatures, which use their chain position in place of a fresh challenge.
9. **Plan section 4** lists a server "checkpoint signing key". This file never trusts server signatures for freshness. The key is presumably for audit-log checkpoints, and the integrator should confirm.
10. *Decided 2026-12-09 (P-08 (a): defaults D-15 and D-16.)* **Defaults** need product sign-off: maximum checkpoint ages of 7 days and 72 hours, and an invite expiry of 7 days.
11. **Invitee roster access.** An invitee can read the roster before joining (4.3). Businesses may want a reduced view.
12. *Decided 2027-01-01 (M4-05): the record commits to both wraps by hash (01 section 2.6), and they travel beside the entry, only to the user's own devices (2.2, 4.3).* **Wraps kept after account deletion.** A kept list would have held each generation's wrapped keys, against plan section 8 ("deletion removes ciphertext and wrapped keys").
13. *Decided 2027-01-01 (M4-11): in a family, it warns and goes on; in a business, its own checkpoints do not count (3.7.3).* **Admin devices' own checkpoints.** They counted without any condition, so a frozen admin device was never stale and never knew it.
14. **Decision for the user: approving Organizer and Owner devices.** Under policy `0x0002`, 3.3 now requires approval of every role's devices, and an approval of an Organizer's or Owner's device by a different Organizer or Owner; only a sole one is exempt (5.2, item 4). Two points: (a) whether an Owner's own approved device may instead approve that Owner's new device, which is faster but drops the separation of duties of plan section 6; (b) while the other Owners are unreachable, the new device waits, and the Owner's approved devices still act. Recommendation: keep the rule as written.
15. *Decided 2027-01-01 (M4-15, OQ-18: (a), accept).* **Roster exposure through designee resets.** Verifying a designee reset needs the designation's roster, so members of the user's other organizations read it (4.3; 5.1, SC-10). Options: (a) accept; (b) allow designations only while the user is active in one organization, which removes designee recovery for users in several families. Recommendation: (a).
16. *Decided 2027-01-01 (M4-15, OQ-19: v0.1 stays as written).* **Checking `recovery_request`.** Verifiers check it only for designee resets, through `recovery_started` (3.2). For every verifier to check it, `recovery_reset` would embed the open's bytes, judged at the head they name as acceptances are (2.8), with `request_id` and `mode` so that `request_hash` can be recomputed: a format change. Recommendation: keep v0.1 as written, since waiting periods rest on the server anyway (plan section 2, residual risk 7).
17. *Resolved:* a device of any member of a group keys it with `group_key_set` (2.3, 3.3); an admin who is not a member creates groups unkeyed and removes members without a new key, which marks the group (04 section 3.9).
18. **External review: false fork evidence.** *Option (a) is in force since v0.13 (M4-10; 2.7, 3.8); the reviewers are asked to confirm it.* A real fork leaves two entries at one `seq` whose signers both had rights in the log there, and the member who names the second head holds its entry. Options: (a) only two such entries mark a log forked; a contradicted head alone rejects the statement, warns about its signer and the server, and asks for the entry it names; (b) the rule until v0.12, which reported every fork but let one member stop a log. v0.13 adds item 5 of 2.7 to (a), because a member without other rights can still sign valid notices for a place that is taken (M4-16). To confirm: what a server gains by withholding the second entry or the witness, when the user sees a warning and not a stopped log.

### 6.6 References (accessed 2026-11-26)

| Reference | Fact relied on | Status |
|---|---|---|
| RFC 3986 section 3.5, https://www.rfc-editor.org/rfc/rfc3986.html | The fragment is separated before dereference and handled "solely by the user agent" | Verified |
| RFC 9162 section 2.1.4, https://www.rfc-editor.org/rfc/rfc9162.html | Consistency proofs "prove the append-only property"; Experimental status | Verified |
| draft-ietf-keytrans-architecture-12, https://datatracker.ietf.org/doc/draft-ietf-keytrans-architecture/ | KT log of keys; fork detection needs out-of-band help, third-party auditing or contact monitoring | Verified |
| Li, Krohn, Mazières, Shasha, "Secure Untrusted Data Repository (SUNDR)", OSDI 2004, https://www.usenix.org/legacy/event/osdi04/tech/li_j.html | Fork consistency | Verified (abstract) |
| Keybase Book, https://book.keybase.io/docs/teams/sigchain and https://book.keybase.io/docs/teams/details | Links carry a sequence number and previous hash; an "admin" pointer names the signer's authority; admins rotate keys on removal | Verified |
| RFC 2104, RFC 5869 | HMAC, HKDF | By name; not re-read |
