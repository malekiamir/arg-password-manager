# 04. Key wraps, grants and sharing

Arg protocol specification v0.14, file 04 of 09. 2027-01-02: unchanged except this line (`CHANGES.md`). v0.13, 2027-01-01: device-bound keys are sealed twice (2.4), no edit for a single login (C-7), a Manager takes over what a leaver arranged (3.13), and fill reports (3.14) (`CHANGES.md`). v0.12, 2027-01-01: unchanged except this line (`CHANGES.md`). v0.11, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.10, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.9, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.8, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.7, 2026-12-26: unchanged except this line (`CHANGES.md`). v0.6, 2026-12-25: unchanged except this line (`CHANGES.md`). v0.5, 2026-12-25: FO-1 and FO-2 point to 08 (`CHANGES.md`). v0.4, 2026-12-24, and v0.3, 2026-12-13: unchanged except this line. v0.2, 2026-12-09: questions decided at the M0 review are marked (`CHANGES.md`). v0.1: draft for the M0 review, 2026-11-28; revised 2026-12-08 after review round 1.

This file is normative except paragraphs headed "Reason" or "Note". It applies `docs/PLAN.md` ("Hard limits", sections 3.1, 3.4, 3.5 and 6) and suite ARG-S1 (`docs/DECISIONS.md`, E-03), using the conventions of 00-overview.md ("00 section X.Y"). Where it contradicts the plan, DECISIONS.md or 00, those win and this file has a bug.

## 1. Purpose and scope

### 1.1 What this file owns

| Item | Where |
|---|---|
| Key-wrap statement (type `0x0004`); wrap kinds `0x0009`–`0x000D` and their associated data; key class `0x0011` | 2.4, 2.5 |
| Grant (`0x0005`): permissions, scopes, device-bound grants, expiry, re-share | 2.1, 2.2, 3.1 |
| Root grant of an organization vault; succession | 2.10, 3.1 |
| Grant revocation (`0x0006`) | 2.3, 3.10 |
| Rotation-queue entry (`0x0007`) and the queue's data model | 2.7, 3.12 |
| Group key pairs and their rotation (roster entries are 03's) | 2.6, 3.9 |
| Sharing policies, roster codes `0x0100`–`0x0104` | 2.8 |
| Key-version monotonicity; audit events of sharing | 3.2, 3.14 |

### 1.2 What it relies on

| File | What 04 uses |
|---|---|
| 00 | Functions, encoding, labels, envelope, verification order, observed heads, authorization state, time, errors |
| 01 | Key refs, `WrapContext`, `KeyWrapBody` (2.3–2.5); rules for kinds `0x0001`, `0x0005` in key-wrap statements (2.7); chain walk (3.3); rotation triggers (3.6); vault-key rules (3.9) |
| 02 | Sessions that identify the device |
| 03 | Members, anchors, roles, groups and their keying, org-eligible devices, `Fresh` and refusal when stale (3.7), `remove_device` reasons |
| 05 | Vault owner, `root_grant_id`, `VK` versions, IK serials and `ItemKeyRef`, key commitments, vault writes, embedding by `access_change`, `needs_rotation` and `rekey_required` |
| 06 | Ordering of device removal, offboarding and recovery |
| 07 | Tiers; `HpkeOpen` whose key agreement with `DK_enc` runs inside the chip (00 section 2.3, item 4; 07) |

Assumptions are listed in 6.4.

### 1.3 Terms

| Term | Meaning |
|---|---|
| Object | An item (`vault_id`, `item_id`) or a vault (`vault_id`) |
| Object key | `IK` of an item or `VK` of a vault, with its version: the IK serial `ik_serial` (05 section 1.3) or the vault-key version (01 section 3.9) |
| Owner | Of a personal vault only: the user that 05's vault state names (`owner_id`, 05 section 2.1), owner of every object in it. An organization vault has no owner user |
| Root holder | Of an organization vault: the user who signed its genesis, while the root grant (2.10) is live |
| Manager | The owner of a personal vault; in an organization vault, the root holder or a user covered by a live vault-scope grant with permission edit and `reshare = true`. Being a Manager is 05's `manage` permission |
| Live, covers, effective permission | Section 3.1 |
| End-of-access event | An event after which a party that held an object key must not receive later versions (3.11) |
| Wrapped means delivered | A key sealed to a party counts as delivered to it |

Sharing exists only between members of one organization (plan section 6). A user with no organization cannot share.

## 2. Data structures

All structures use 00 section 4. Each statement type here is a `SignedStatement` (00 section 7.1) whose `payload` is `Encode` of the structure given. None is a log entry.

### 2.1 Permissions, scopes and recipients

```
enum { view(0x0001), edit(0x0002), fill_only(0x0003) } Permission;
    // rank: fill_only < view < edit; codes are not ranks; edit includes view

struct { Id vault_id; Id item_id; } ItemObject;
struct { Id vault_id; } VaultObject;
struct {
    u16  scope_kind;                       // 0x0001 item, 0x0002 vault
    select (scope_kind) { case 0x0001: ItemObject; case 0x0002: VaultObject; } object;
} GrantScope;

struct { Id user_id; Hash anchor; } UserRecipient;   // anchor: recipient's device-list anchor
struct { Id group_id; } GroupRecipient;              // a group of GrantPayload.org_id
struct {
    u16  recipient_kind;                   // 0x0001 user, 0x0002 group
    select (recipient_kind) { case 0x0001: UserRecipient; case 0x0002: GroupRecipient; } recipient;
} GrantRecipient;
```

Structural constraints, checked at decode. Error: `InvalidGrant`.

| Rule | Constraint |
|---|---|
| C-1 | `device_bound` requires item scope, a user recipient and 1 to 16 `devices`; otherwise `devices` is empty |
| C-2 | A group recipient requires vault scope, `device_bound = false` and `reshare = false` |
| C-3 | `fill_only` requires `reshare = false` |
| C-4 | `device_bound` requires `reshare = false` |
| C-5 | `revision ≥ 1`; `key_version ≥ 1`; `expires_at`, if present, exceeds the envelope's `created_at` |
| C-6 | Every `devices` entry has the recipient's `user_id` |
| C-7 | `edit` requires vault scope. A single item is shared as view or fill-only |

**Reason.** C-7 (M4-03): with an edit right for one item, another person's device would write into a vault of which it sees only one entry, and a personal vault would have writers other than its owner. People who edit together use a shared vault. C-1: the registry has a device label only for item keys, and the plan binds only items to devices (plan section 3.1; open question 1). C-2: no label seals an item key to a group, a group key reaches every member device, and re-share through a group would let every member re-share.

### 2.2 Grant (statement type `0x0005`)

```
struct {
    Id                     grant_id;        // Random(16), by the granting device
    u32                    revision;        // 1 at creation, +1 per re-issue
    Id                     org_id;
    GrantScope             scope;
    GrantRecipient         recipient;
    u16                    permission;      // Permission
    bool                   reshare;
    bool                   device_bound;
    set<DeviceKeyRef; 16>  devices;         // 01 section 2.3; key_hash = KeyHash(0x0002, DK_enc)
    optional<Timestamp>    expires_at;
    u32                    key_version;     // object-key version at issue (KV-4)
    optional<Id>           authority;       // grant_id of the delegating grant; absent iff GA-1 or GA-4
} GrantPayload;
```

Revision rules:

1. Revision 1 creates `grant_id`; a second revision 1 is `Duplicate`.
2. Revision `k+1` supersedes `k`. It keeps `org_id`, `scope`, `recipient`, `permission`, `reshare` and `device_bound`, and MAY change `devices`, `expires_at`, `key_version` (never lower), `authority` and the signer. Otherwise: `InvalidGrant`. A permission change is a revocation plus a new grant.
3. Two different valid statements for one (`grant_id`, `revision`) give `GrantConflict`: neither is used, and an authorized device that sees both SHOULD issue revision `k+1`.
4. A revocation ends every revision, earlier and later. Access returns only through a new `grant_id`.

### 2.3 Grant revocation (statement type `0x0006`)

```
struct {
    Id     grant_id;
    Hash   last_revision;   // StatementHash of the newest revision the signer verified
    u16    reason;          // advisory: 0x0001 revoked, 0x0002 expired, 0x0003 renounced,
                            // 0x0004 recipient left, 0x0005 replaced by a new grant, 0x0006 other
} GrantRevocationPayload;
```

The revocation is `Pending` until the verifier holds `last_revision`. Unregistered reasons are `Malformed`. For the root grant (2.10), `last_revision` is the vault genesis entry hash. Embedded in a vault log, a revocation is valid only if `last_revision` is a revision embedded earlier in that log, or the genesis for the root grant (05 section 3.4, EM-4; `InvalidGrantEnd`); replay of the log never leaves it `Pending`.

### 2.4 Key classes and wrap kinds

01 reserves `key_class` codes `0x0010`–`0x001F` and assigns wrap codes `0x0009`–`0x000D` to 04. 04 uses key class `0x0011`; `0x0010` is unassigned. Item keys use 05's `ItemKeyRef` (key class `0x0020`, 05 section 2.1).

```
struct { Id org_id; Id group_id; u32 key_version; } GroupKeyId;         // derivation context only
struct { Id org_id; Id group_id; u32 key_version; Hash key_hash; } GroupKeyRef;
                                  // key_class 0x0011; key_hash = KeyHash(0x0006, group_pk)
struct {
    WrapContext   context;           // 01 section 2.3; the body's context (2.5)
    Hash          sealer_key_hash;   // signer_key_hash of the carrying statement
    optional<Id>  grant_id;          // the carrying statement's grant_id
} WrapAad;
```

Every kind uses `HpkeSeal(label, pk, Encode(WrapAad), plaintext)` with `box_type = 0x0002`, a 32-byte plaintext and a ciphertext of exactly 48 bytes ("Ct", 01 section 2.4). Kind `0x000D` is the exception: its plaintext is an inner box (below), and its ciphertext is exactly 133 bytes. The body carries `context` but not the rest of `WrapAad`; the opener builds `WrapAad` from the expected context (R-13) and the verified statement (R-16).

In the table, `O` is the vault's `VaultOwner` and `s` an IK serial (05).

| Code | Kind | `wrapped` | `wrapping` | Label | Plaintext | `grant_id` |
|---|---|---|---|---|---|---|
| `0x0009` | vault-key-to-user | `VaultKeyRef{V, w}` | recipient's `UserKeyRef` | `arg/S1/hpke/vault-key-to-user` | `VK_w` | Required; `root_grant_id` for the root holder (2.10) |
| `0x000A` | vault-key-to-group | `VaultKeyRef{V, w}` | `GroupKeyRef` | `arg/S1/hpke/vault-key-to-group` | `VK_w` | Required |
| `0x000B` | group-key-to-user | `GroupKeyRef` | member's `UserKeyRef` | `arg/S1/hpke/group-key-to-user` | Group seed (2.6) | Absent; the roster authorizes |
| `0x000C` | item-key-to-user | `ItemKeyRef{O, V, i, s}` | recipient's `UserKeyRef` | `arg/S1/hpke/item-key-to-user` | `IK_s` | Required; not device-bound |
| `0x000D` | item-key-to-device | `ItemKeyRef{O, V, i, s}` | named device's `DeviceKeyRef` | `arg/S1/hpke/item-key-to-device` | `Encode(inner box)`, kind `0x0012` | Required; device-bound grant naming the device |
| `0x0012` | item-key-to-device-inner | `ItemKeyRef{O, V, i, s}` | recipient's `UserKeyRef` of generation `m` | `arg/S1/hpke/item-key-to-device-inner` | `IK_s` | That of the outer wrap. Occurs only inside `0x000D`, never in a statement of its own (`GrantMismatch`) |

**A device-bound key is sealed twice** (M4-04). For a recipient `R` and a named device `D`:

```
inner = HpkeSeal("arg/S1/hpke/item-key-to-device-inner", UEK_m.pk of R,
                 Encode(WrapAad{WrapContext{0x0012, ItemKeyRef, UserKeyRef of UEK_m}, sealer_key_hash, grant_id}), IK_s)
outer = HpkeSeal("arg/S1/hpke/item-key-to-device", DK_enc.pk of D,
                 Encode(WrapAad{WrapContext{0x000D, ItemKeyRef, DeviceKeyRef of D}, sealer_key_hash, grant_id}), Encode(inner))
```

`inner` is an `HpkeBox` with a 48-byte ciphertext, 117 bytes encoded. `m` is the account-key generation that is current at the head of `R`'s device list that the wrap statement names in `observed_heads` (2.9), so the statement needs no field for it. Each device gets its own inner and outer seal.

**Reason.** The chip opens `DK_enc` seals without a password, so with one seal a program of the same user could have the chip open such a key while Arg is locked. `UEK_m` exists only in the memory of an unlocked Arg. With one seal to `UEK_m` alone, every device of `R`, the Recovery Kit and the designees could open it. Both together need this device and an unlocked Arg. A later generation of `R` opens the inner seal through the chain of account keys (01 section 3.3), so a new generation requires no new wrap.

HPKE is base mode and single-shot, one seal per recipient key (00 section 2.2). `info = EncLabel(label)` and `aad = Encode(WrapAad)`, so a box opens only under its own label and context, inside a statement signed by the device that sealed it and naming the same grant. Base mode does not authenticate the sender (RFC 9180 section 9.8); the carrying statement's signature says who sealed (plan section 3.4, step 4), and `sealer_key_hash` stops another member from re-signing the box as its own.

### 2.5 Key-wrap statement (statement type `0x0004`)

```
struct {
    KeyWrapBody   body;       // 01 section 2.5, unchanged
    optional<Id>  grant_id;   // the grant this wrap serves
} KeyWrapPayload;
```

The plan's signed fields (plan section 3.4, step 4) are carried as follows: purpose in `body.context.wrap_kind` and the label; sender device in the envelope's signer fields, bound to the box by `sealer_key_hash` (2.4); recipient key hash in `body.context.wrapping`; object id and key version in `body.context.wrapped`; suite in the envelope and the `S1` segment; roster and other heads in `observed_heads` (2.9). The box lies inside the signed payload, so the signature covers its bytes, which is at least as strong as covering their hash. `CiphertextHash` of the `HpkeBox` inside `body.box` names the wrap in delivery and deletion records.

**Grant-link rule.** `grant_id` is present if and only if the kind is `0x0009`, `0x000A`, `0x000C` or `0x000D`. Error: `GrantMismatch`.

A key-wrap statement carrying an 01 kind (`0x0001`, `0x0005`) has no `grant_id` and follows 01 section 2.7 instead of sections 2.9 to 3.5 here. Kind `0x0006` travels only in the vault log (01 section 2.4; 05 section 3.11), never in a key-wrap statement.

### 2.6 Group keys

```
seed     = Random(32)                // by a device of a group member that keys the group (3.9; 03)
(sk, pk) = DeriveP256("arg/S1/kdf/group", seed, Encode(GroupKeyId{org_id, group_id, key_version}))
```

1. `pk` is the roster's `group_pk` for that `key_version` (03 section 2.3), usage `0x0006`.
2. The seed feeds only this derivation (01 section 2.2, rule 3) and leaves core memory only inside `0x000B` wraps.
3. **Key confirmation.** An opener derives `pk` and compares `KeyHash(0x0006, pk)` with the roster's key for that version, so no one can deliver a group key the roster does not name. Error: `KeyMismatch`.
4. Group key versions do not chain. Vault keys are sealed to the current version (3.9).

### 2.7 Rotation-queue entry (statement type `0x0007`)

```
enum { grant_revoked(0x0001), grant_expired(0x0002), device_unbound(0x0003),
       member_removed(0x0004), group_member_removed(0x0005),
       device_removed_exposed(0x0006), recovery_reset(0x0007), manual(0x0008) } ExposureCause;
enum { rotated(0x0001), not_a_credential(0x0002), risk_accepted(0x0003),
       item_deleted(0x0004) } Resolution;

struct {
    Id              entry_id;            // Random(16)
    optional<Id>    org_id;              // absent for a user's own personal exposure
    Id              vault_id;
    Id              item_id;
    u32             exposed_ik_serial;   // highest IK serial wrapped to the exposed party
    u16             cause;               // ExposureCause
    optional<Hash>  cause_ref;           // StatementHash of the causing statement; absent iff manual
    Id              exposed_user_id;
    optional<Id>    exposed_device_id;
    Id              assignee_user_id;
    Timestamp       due_at;              // advisory
} RotationOpen;

struct {
    Id              entry_id;
    u16             resolution;          // Resolution
    optional<Hash>  rotation_write;      // StatementHash of a vault write (05); present iff rotated
} RotationResolve;

struct {
    u16  action;                         // 0x0001 open, 0x0002 resolve
    select (action) { case 0x0001: RotationOpen; case 0x0002: RotationResolve; } body;
} RotationQueuePayload;
```

An entry is **outstanding** from its valid `open` until the first valid `resolve` naming its `entry_id`. Entries carry identifiers only. Ordering by sensitivity and last use (plan section 6, "Offboarding") is done by clients from data they decrypt and is not signed.

### 2.8 Sharing policies (roster codes `0x0100`–`0x01FF`)

03 section 2.4 gives this range to 04. Values are `Encode` of the type shown.

```
struct { Id vault_id; u16 min_tier; bool device_bound_required; } VaultRequirement;
    // min_tier: a 07 tier code, or 0x0000 for none; 19 bytes
```

| Code | Policy | Value | Owner-only | Default (family / business) |
|---|---|---|---|---|
| `0x0100` | Maximum permission for External members | `u16` Permission | Yes | n/a / `fill_only` |
| `0x0101` | Maximum grant lifetime for External members | `u64` ms, 3,600,000 to 31,536,000,000 | Yes | n/a / 2,592,000,000 (30 days) |
| `0x0102` | Vault requirements | `set<VaultRequirement; 40>`, at most 764 bytes | Yes | Empty |
| `0x0103` | Tier C eligible for fill-only and device-bound grants | `bool` | Yes | false / false (D-04) |
| `0x0104` | Rotation due period | `u64` ms, 86,400,000 to 7,776,000,000 | No | 604,800,000 (7 days) |

Rules:

1. Every verifier checks `0x0100`, `0x0101`, and `device_bound_required` and `min_tier` for named devices (GV-8), using each named device's shared tier in the grant's organization (`org_id`; 07 section 3.9). `0x0101` requires `expires_at` present, `expires_at − created_at ≤` value, and, at first acceptance, `created_at ≤ now + T_skew` (00 section 9). `0x0100` and `0x0101` apply to user grants; External members never belong to groups (03 section 3.3, DEP-3), so no group grant reaches them.
2. A vault with `device_bound_required` is shared only by item-scope device-bound grants; any other grant on it is `PolicyViolation`.
3. `min_tier` also limits which devices receive any wrap for the vault: R-15 on the receiving device's local tier, SD-3 on its shared tier in the vault's organization (07 section 2.2, rule 3). The plan's other sharing policies belong to 02, 03, 06 and 07.

### 2.9 Statement-type rules (00 section 1.5, item 2)

"Heads named" means that each log in `R(S)` is judged at the head that statement `S` names for it in `observed_heads`. The vault-log head a grant or wrap names is also the recipient's anchor source for that vault (00 section 8.3, rule 5): the recipient replays the log from its genesis and accepts it only if it reaches that head.

| Type | Observed heads beyond 00 section 7.6 | Authorization state (00 section 8.6) | Stale signer | Replay and supersession |
|---|---|---|---|---|
| `0x0004`, kinds `0x0009`–`0x000D` | Recipient's device-list head (user and device recipients); vault-log head (all but `0x000B`) | Signer's device list and roster at the heads named; recipient's entitlement at the pinned state (R-11) | **Override** | Equal `StatementHash`: harmless. Equal context: same key, keep one. Lower version: history (3.2) |
| `0x0005` | Recipient's device-list head (user recipient); vault-log head | Pinned state (rule 3) of the signer's list, roster, vault log, recipient's list and authority grants; GA-4 at its embedding (3.1) | Default; re-issue per 3.13 | Highest revision, each embedded (GV-10); `GrantConflict`; revocation terminal |
| `0x0006` | Vault-log head | Heads named, bounded below; RA-3 at pinned state | **Override**, bounded below | First valid revocation ends the grant |
| `0x0007` open | Vault-log head | Heads named | **Override** | `entry_id` unique (`Duplicate`) |
| `0x0007` resolve | Vault-log head, at or after `rotation_write` | Pinned state (rule 3) | Default | First valid resolve is final |
| `0x000D` | Vault-log head; receiver's device-list head | Pinned state (rule 3) of the signer's list, the roster and the vault log | Default | One per `report_id` (3.14) |

**Reason for the overrides.** A wrap only delivers a key; entitlement is checked at the verifier's state and the key is confirmed (R-12, R-18), so a removed signer can deliver only a genuine key it held to a party already entitled (as 01 section 2.7). A revocation only reduces access; under the default rule, removing its signer would revive the grant and rotators would wrap new keys to the revoked party. Queue `open` entries only add work. Grants and resolves keep the default rule: a backdated grant would receive post-rotation keys, and a backdated resolve would hide an exposure.

**Bound on the revocation override.**

1. A revocation's named roster head, and its signer's own device-list head where the revision `last_revision` names a head of that list, MUST be at or after the heads that `last_revision` names (`Unauthorized`). No one revokes a grant newer than its own view.
2. The override holds for a revocation embedded in the vault log (3.1) before the first entry of that log that names a head at which its signing device is removed, or at which its signer no longer meets the RA rule (3.10) it relied on. A revocation not so embedded follows the default rule once that is the case at the verifier's pinned state; 3.13 says who re-signs it.
3. Verifiers MUST tell the user about any accepted revocation whose signing device is removed, or whose signer is no longer a member or no longer meets RA-3 or RA-5, at their pinned state.

Remaining cost: until the vault log names the removal or demotion, a removed device or demoted admin can still revoke grants that predate it, a visible denial of service (open question 5).

### 2.10 Root grant of an organization vault

```
root_grant_id = Random(16)     // by the creating device; carried in the vault genesis (05 section 2.7)
```

The genesis signer user, the **root holder**, holds an implicit grant under `root_grant_id`. It has no `0x0005` statement, and no `0x0005` statement may use its id (GV-9). Its terms are fixed: vault scope on that vault, user recipient the root holder, permission edit, `reshare = true`, not device-bound, no expiry, `key_version = 1`.

1. **Live** while no accepted revocation names `root_grant_id` and the root holder is an active member of the vault's organization whose roles allow `reshare = true` under GA-3 (the roles 05 section 2.9 requires to sign the genesis). GV-2 to GV-10 do not apply; the tier limits on wraps do (2.8, rule 3). In the vault access state the root grant ends for good when its holder stops being an active member (05 section 2.9, X-1); a re-admitted member needs a new grant.
2. **Wraps.** `VK` reaches the root holder as kind `0x0009` with `grant_id = root_grant_id`, starting with the creator's `VK_1` seal (05 section 3.1, step 5). R-11 treats the root grant as a live user grant of vault scope that is not device-bound.
3. **Authority.** The root holder is a Manager and signs grants with `authority` absent (GA-1). No grant names `root_grant_id` as its `authority`.
4. **Revocation.** A revocation names `root_grant_id`, with `last_revision` as in 2.3. Only RA-2 (the root holder renouncing) and RA-5 apply. Once the root grant has ended and no Manager remains, GA-4 lets a business Owner or family Organizer appoint one.

**Reason.** 05 makes the organization the owner of an organization vault, so no user can sign root grants as an owner. The root grant gives the vault one root of authority with a 16-byte id that grants, wraps and revocations can name.

## 3. Procedures

### 3.1 Grant validity, authority and effective permission

A verifier evaluates grants at its pinned state (00 section 8.6, rule 3), again whenever a pinned head advances. The newest accepted revision `G` of a `grant_id` is **live** at local time `now` if and only if:

| Rule | Condition | Error |
|---|---|---|
| GV-1 | No accepted revocation names `grant_id` | `Revoked` |
| GV-2 | `expires_at` absent, or `now < expires_at` | `Expired` |
| GV-3 | The signing device is active in the signer's device list and org-eligible (03 section 1.3) | `Unauthorized` |
| GV-4 | The signer is an active member of `org_id` and is not the recipient user | `Unauthorized` |
| GV-5 | A user recipient is an active member whose roster anchor (`creator_anchor` or `member_anchor`) equals `anchor`; a group recipient is a live group | `WrongRecipient` |
| GV-6 | Device-bound: at least one named device is active and org-eligible with a matching key hash; removed devices are not covered | `GrantMismatch` |
| GV-7 | Authority holds (GA-1 to GA-4) | `Unauthorized` |
| GV-8 | Sharing policies hold (2.8), and each named device's shared tier in the grant's organization (07 section 3.9) is A or B, or C under `0x0103` | `PolicyViolation` |
| GV-9 | If the vault belongs to an organization (05), `org_id` equals it; vault scope names a shared vault, never a personal one; `grant_id` is not the vault's `root_grant_id` (2.10) | `InvalidGrant` |
| GV-10 | `G` is embedded in the vault log by `access_change` (05) at or before the verifier's pinned vault-log head | `Pending` |

Authority:

- **GA-1 (root).** `authority` is absent, and the signer is the owner of a personal vault or the root holder of an organization vault (2.10).
- **GA-2 (delegated).** `authority` names a live grant `H` that covers the signer user, with `H.reshare = true`; `H`'s scope equals `G`'s or is the vault containing `G`'s item; `rank(G.permission) ≤ rank(H.permission)`; if `H` has `expires_at`, `G` has one no later; and the depth is at most 3 (a grant with `authority` absent has depth 1). The verifier fetches `H` and runs R-1, R-2, R-3, R-5 and R-6 on it. R-4 does not apply: GA-2's requirement that `H` covers `G`'s signer takes its place. `H` must be live (3.1), which includes GV-2 at the verifier's `now`.
- **GA-3 (roles).** In a business, a grant with `reshare = true` goes only to an Owner, Admin or Vault manager (03 section 2.4). In a family, not to a Restricted member (open question 9).
- **GA-4 (succession).** In an organization vault, a device of a business Owner or family Organizer MAY sign a grant with `authority` absent, vault scope, permission edit and `reshare = true` if, in the vault access state just before the entry that embeds its revision 1 (05 section 2.9), the root grant is not live and no user is a Manager. That condition is judged only there, so later Managers do not affect it; a later revision needs only a signer with one of those roles. The signer's role, GV-4 and GA-3 follow the default stale-signer rule (2.9). This is the succession authority of plan section 6 (offboarding, step 5) and 06 section 3.13, step 7.

**Cascade.** When `H` stops being live, so does every grant delegated from it; the device that ends `H` SHOULD first re-issue the dependents that should survive (3.13). The root holder's grants stop being live with the root grant.

**Covers.** A user grant covers (user `U`, device `d`, object `o`) when its recipient is `U`, `o` is its scope object or an item in its scope vault, and it is not device-bound or names `d`. A group grant covers it when `U` is a current group member in the pinned roster. The owner of a personal vault holds edit and re-share over its objects on every device; the root grant gives the root holder the same in an organization vault. **Effective permission** is the highest rank among live covering grants (the root grant included) and ownership; a fill-only grant has no effect where a view or edit grant also covers.

**Grants and the vault log.** Every revision of a grant whose scope is a vault or an item in it, whatever its permission and recipient kind, and every revocation of one, MUST be embedded in that vault's log by `access_change` (05 section 2.7). Its signer embeds it (DEP-8). 05 section 3.4 (EM-1 to EM-4) says which of these checks apply to an embedded grant or revocation and at which state: grants at the embedding entry's authorization state, revocations at their named heads within 2.9's bound; none depends on time or on statements outside the log. A grant is not live until embedded (GV-10), and wraps under it wait for that (R-11). A revocation that reaches a Manager's device without being embedded MUST be embedded by that device before it rotates (RO-1). Embedding gives every end of access a recording entry (RO-2) and lets 05's exposure rules see every holder. Write authority must not depend on a verifier's view of non-log statements, so an edit grant authorizes writes only from the entry that embeds it until the entry that embeds its revocation, and the root grant from the genesis (DEP-8). View and fill-only grants authorize no writes.

### 3.2 Key-version monotonicity

| Rule | Statement |
|---|---|
| KV-1 | Authoritative sources: vault-key versions in the vault log (05), IK serials in the item's verified vault writes (05), group-key versions in the roster (03). A client keeps `current_version` per object key, the highest verified there |
| KV-2 | A wrap for version `w` is used only if the source names `w`; if `w > current_version` and the source is not verified that far, it is `Pending` |
| KV-3 | `current_version` never decreases. A wrap with `w < current_version` is history: it opens only ciphertexts naming `w`, and never encrypts, wraps or writes anything new |
| KV-4 | Senders and rotators wrap only the `current_version` verified in their refresh, and set `key_version` to it |
| KV-5 | A wrap serving a grant has `w ≥` the grant's `key_version` (`GrantMismatch`). Each revision's `key_version` is at least the previous one's (`RolledBack`) |
| KV-6 | A source that presents a lower version as current is `RolledBack` (00 section 8.3; 05) |

**Note.** A vault grant reaches older vault-key versions through the vault-key chain (01 section 3.9), so it opens the vault's whole history. An item grant opens IK serials from `key_version` on. One `IK` may serve several item versions (05 section 2.5, rule 1), so that includes the item's earlier versions under serial `key_version`, unless the current version introduced that serial (3.3, step 6). The share dialog MUST say what history a grant opens.

### 3.3 Sharing: sender device

Preconditions: unlocked, not behind (01 section 3.2, step 12), holding the object key.

1. **Refresh and verify.** Replay the roster of `org_id` (03 section 3.1), the own device list, the vault log (05) and, for a user recipient, the recipient's device list from the anchor the roster binds, at least to the newest head of it named in the roster (03 section 3.7.4). On error, stop.
2. **Forks.** None recorded for these logs (03 section 3.8); otherwise stop.
3. **Freshness.** `Fresh(org_id, now)` (03 section 3.7.3); otherwise stop with `Stale`.
4. **Validate as a verifier would**: C-1 to C-7 and GV-3 to GV-9 at the verified state, reading each named device's shared tier in the grant's organization from verified state (07 section 3.9). A group must be live and not marked `needs_rotation` (`RotationRequired`).
5. **Tell the user** before signing: the recipient, picked from the verified roster and shown with its fingerprint or its organization-directory name (03 section 3.11); existing covering access (3.1); for fill-only, the plan's text "Stops casual viewing. A technical person can still extract it. Arg will ask you to change this password when you revoke access."; that a vault grant includes history, and that an item grant not re-keyed in step 6 includes the item's earlier versions under the current item key (3.2); recipient device tiers; and for fill-only, that the recipient will be told who sees their fills (3.14). For a Restricted member the dialog proposes fill-only, and only the member's devices of tier A or B if there are any, with no end date (M4-08). That is a proposal and no rule: the sender can choose otherwise.
6. **Build** the grant: `grant_id = Random(16)`, `revision = 1`, `key_version` per KV-4, observed heads per 2.9. For an item grant, a sender that holds `VK` and may write the item first re-keys it (RO-3), unless the item's current version introduced its current IK serial; `key_version` is then the new serial.
7. **Re-encrypt.** Unwrap the object key in memory (`VK` through 01 kind `0x0006` for a personal vault; otherwise through `0x0009`, or `0x000A` opened with the group seed from `0x000B`; `IK` through `VK` (05) or through the sender's own `0x000C`). Make one `HpkeSeal` per target with the expected `WrapContext` and the `WrapAad` of 2.4: `0x000C` (item) or `0x0009` (vault) to the recipient's current `UEK_m` at the verified head; `0x000D` for each named device, with both seals of 2.4; `0x000A` to the group's current key.
8. **Sign and embed** the grant (00 section 7.3). Self-check it: 00 section 7.4 steps 1 to 10 and R-1 to R-8 except R-4 (recipient identity) and GV-10; on failure, upload nothing. Embed it in the vault log by `access_change` (05) and wait for that entry to commit.
9. **Sign the wraps** with `grant_id` set, naming a vault-log head at or after the embedding entry, and self-check each: R-9 to R-14 except R-13 (recipient identity). On failure, upload nothing.
10. **Submit** the wraps. Zeroize the object key (01 section 3.10).

**Organization directory vault** (03 section 3.11). Its creator is its root holder (2.10; 06 section 3.2). Devices of its Managers MUST keep these user grants of vault scope, not device-bound, embedded as in 3.1: view, `reshare = false`, for every active member; edit, `reshare = true`, for every Organizer (family) and every Owner and Admin (business), which makes them Managers (GA-3 allows it). The device that completes a join (03 section 3.9.4, step 6) issues the joiner's view grant; a role change that adds or removes one of those roles is followed by an edit grant or its revocation (3.10). Directory access gives names only, never authority.

### 3.4 Sharing: server

The server applies 4.2 to each submission, stores it, notifies the recipient's devices (or the group's members) without secrets, and delivers under 4.3. Its checks are a second line, not the control (plan section 3.4, step 5).

### 3.5 Sharing: recipient device

Checks run in this order. The first failure rejects the statement; nothing is stored, pinned or opened (00 section 10.1).

**Grant `G`**

| Step | Check | On failure |
|---|---|---|
| R-1 | 00 section 7.4 steps 1–8, resolving the signer from the verifier's own copy of the signer's device list, replayed from the roster's anchor (03 section 3.10) | 00 codes; `Pending`: fetch, retry |
| R-2 | Strict payload decode; C-1 to C-7 | `Malformed`, `InvalidGrant` |
| R-3 | The roster of `org_id` is pinned and not forked; this user is an active member | `Fork`, `Unauthorized` |
| R-4 | A user recipient's `user_id` and `anchor` are this user's; or this user is a current member of the recipient group | `WrongRecipient` |
| R-5 | `grant_id` not revoked. `revision` exceeds the highest accepted (equal, same hash: harmless; equal, other hash: `GrantConflict`; lower: ignored). For `revision > 1`, unchangeable fields equal and `key_version` not lower | `Revoked`, `GrantConflict`, `InvalidGrant`, `RolledBack` |
| R-6 | GV-3 to GV-10, including the authority chain | `Unauthorized`, `PolicyViolation`, `GrantMismatch`, `Pending` |
| R-7 | Not expired by the local clock | `Expired` |
| R-8 | Commit (00 section 7.4, step 11) | — |

**Wrap `W`**

| Step | Check | On failure |
|---|---|---|
| R-9 | 00 section 7.4 steps 1–8; authorization per 2.9 (signing device active at the named device-list head; signer an active member at the named roster head). A wrap to this user's `UEK` that names a head of this user's own device list older than a pinned head holding a committed `remove_device` is kept as evidence and alerted (03 section 3.7.4, third sender check) | 00 codes |
| R-10 | 01 section 2.5 checks 1 and 2: kind in `0x0009`–`0x000D` and expected; `box_type = 0x0002`; 48-byte ciphertext, or 133 bytes for `0x000D` | `UnknownType`, `Malformed` |
| R-11 | **Entitlement**, at pinned state. Grant-link rule. Kinds `0x0009`, `0x000A`, `0x000C`, `0x000D`: the grant is accepted, live and embedded at or before the vault-log head the wrap names (GV-10), and kind, grant and wrapped object match the table below. Kind `0x000B`: a live group and a recipient who was a member while that version was current | `GrantMismatch`, `Revoked`, `Expired`, `Unauthorized`, `Pending` |
| R-12 | **Version** (3.2): the source names `w`; `w ≥` the grant's `key_version`; current or history | `Pending`, `GrantMismatch` |
| R-13 | **Expected context** equals the carried one (01 section 2.3, rule 2): this user and an own `UEK_m` generation; this device's id and `DK_enc` hash, named by the grant; or the group key from the pinned roster. For `0x000D` the expected context of the inner seal is built here too, with this user's `UEK_m` at the device-list head that `W` names | `WrongRecipient` |
| R-14 | Commit `W` | — |
| R-15 | **Eligibility gate** (client rule). If the grant is fill-only or device-bound, or the vault has a `min_tier`, this device's own local tier (07 section 2.2, rule 3) is A or B (or C under `0x0103`) and at least `min_tier` | `TierNotEligible`: keep, do not open |
| R-16 | **Open** with `aad = Encode(WrapAad{expected context, W.signer_key_hash, W.grant_id})` (2.4), using `UEK_m` (walking the chain, 01 section 3.3), the group private key derived from its seed, or, for `0x000D`, `HpkeOpen` whose key agreement with `DK_enc` runs inside the chip (00 section 2.3, item 4; 07), and then the inner box with `UEK_m` | `DecryptFailed`; report `integrity` (00 section 10.3) |
| R-17 | Plaintext is exactly 32 bytes. For `0x000D`, the plaintext of the outer seal decodes strictly as an `HpkeBox` with a 48-byte ciphertext, and that of the inner seal is exactly 32 bytes | `Malformed` |
| R-18 | **Key confirmation.** Seed: 2.6, rule 3 (`KeyMismatch`). `IK`: its serial's `ik_commit` (05 section 2.5, rule 2; `ItemKeyMismatch`). `VK`: that version's `vk_commit` (`VaultKeyMismatch`) | Zeroize, keep evidence, alert |
| R-19 | Keep the key only in the protected cache (05); apply the effective permission and, for fill-only, 3.7 | — |

Kinds and grants for R-11:

| Kind | Grant | Wrapped object |
|---|---|---|
| `0x0009` | User grant of vault scope, not device-bound, or the root grant (2.10) | `VaultKeyRef` of the grant's vault |
| `0x000A` | Group grant of vault scope | `VaultKeyRef` of the grant's vault |
| `0x000C` | User grant of item scope, not device-bound | `ItemKeyRef` with the vault's `owner` and the grant's `vault_id` and `item_id` |
| `0x000D` | User grant of item scope, device-bound, naming the wrapping device | As for `0x000C` |

### 3.6 Device-bound grants

| | All-devices user grant | Device-bound grant |
|---|---|---|
| Sealed to | Recipient's `UEK_m` (`0x0009`, `0x000C`) | The recipient's `UEK_m`, and around that each named device's `DK_enc` (`0x000D`, 2.4) |
| Who can open | Every present and future device of the recipient; through `AK`, the Recovery Kit holder and recovery designees (01 sections 3.7, 3.8) | Only a named device's chip, and only while Arg is unlocked there |
| Scope; tier | Item or vault; any tier policy allows | Item only; A or B, C only under `0x0103` |
| New recipient device | Opens it through the account key | Needs approval by a user who may re-issue the grant, and a new wrap |
| Restored by recovery | Yes | No (plan section 3.6) |

- **DB-1.** A client MUST NOT seal a key under a device-bound grant to a `UEK` without the seal to the device around it, nor to a group key or Recovery Kit key; R-11 rejects such wraps. **Reason:** `UEK_m` derives from `AK_m` (01 KD-3), which every device of the recipient, present or future, the Recovery Kit and each designee can obtain. `DK_enc` never leaves a tier A or B chip, so copied files or a recovered account cannot open a `0x000D` wrap (plan, Requirement 4). The sender makes both seals in memory and never stores or sends the inner box alone.
- **DB-2.** The binding is verified only at tier A; at tier B it rests on the recipient client's claim (plan section 2, residual risk 5).

**When the recipient adds a device** (plan section 3.4, step 7):

1. A recipient device MAY send the server an extension request naming `grant_id` and the new `device_id`. It is a transport message with no authority, forwarded to devices of users who may re-issue the grant (3.1).
2. Such a device refreshes and verifies (3.3, steps 1–3), checks that the new device is active and org-eligible and that its shared tier in the grant's organization meets GV-8 (07 section 3.9), and shows its user the device's tier, enrollment time and fingerprint (03 section 2.7).
3. On approval, it issues revision `k+1` with the device added, embeds it (3.1) and seals the current `IK` (KV-4) to it as `0x000D`. Earlier history is not wrapped. A forged request can only prompt that user about a device the recipient's own devices enrolled.

**When a named device leaves** (removed from the recipient's list, or dropped by a revision), the event is an end-of-access event (3.11): re-key, seal to the remaining devices, open a queue entry (plan section 3.5, revocation step 4). A Manager or the grant's signer SHOULD issue a revision without the device, or revoke if none remains; either is embedded (3.1).

### 3.7 Fill-only

**In protocol terms**, fill-only is the value `fill_only` of the signed `permission`. Cryptographically it is identical to view: same kinds, same keys, and the recipient device holds `IK`. Nothing cryptographic stops extraction (plan, Requirement 3, approach A; D-02).

**Client rules**, on a device whose effective permission for the item is `fill_only`:

- **FO-1.** The core MUST NOT pass the item's secret fields (those 05 marks secret; at least password, TOTP seed, passkey private key and hidden custom fields) to the UI, clipboard, CLI, export, printout, log, crash report, or any IPC except the fill channel to the extension (08 section 3.7). No core command returns them (plan section 2, STRIDE). The title, the user name and the addresses are not secret fields: the recipient may see them and copy the user name (M4-12).
- **FO-2.** Fill only where the item's own rules match the page's address (08 section 3.6), over HTTPS, after a user gesture (plan section 7). The recipient cannot widen these rules; only rules written by an edit holder apply.
- **FO-3.** Fill the current TOTP code; MUST NOT display or copy the seed; SHOULD NOT display the code.
- **FO-4.** No reveal, export or history view of secret fields. Re-share is impossible (C-3).
- **FO-5.** Report every fill to those whom 3.14 names, and tell the recipient so.
- **FO-6.** On tier C, open fill-only wraps only under `0x0103` (R-15).
- **FO-7.** When access ends, zeroize `IK` and drop cached secret plaintext.

**Server rule** (SD-3, a second line): fill-only wraps go only to tier A or B devices (or C under `0x0103`) running a current client. A modified client defeats FO-1 to FO-7 and a compromised server defeats SD-3. What holds regardless is who can open the key, and the rotation queue at the end. An all-devices grant reaches the recipient's account: every device it has now or later, its Recovery Kit and its recovery designees (3.6). Only a device-bound grant limits opening to the named chips, and that is verified only at tier A (DB-2). Tier limits on all-devices grants (D-04, FO-6, `min_tier`) are enforced only by the recipient's client (R-15) and the server (SD-3).

### 3.8 Expiry

1. **Recipient.** From `expires_at` by the local clock, the grant is not live: the client stops using and zeroizes keys obtained only through it (`Expired`). A deterrent, since the recipient controls that clock (00 section 9, rule 5).
2. **Server.** From `expires_at` by its own clock, it stops delivery, deletes the grant's wraps and refuses writes authorized only by it (4.3).
3. **Manager side.** The first device of a Manager online at or after `expires_at` MUST sign a revocation with reason `0x0002`, embed it (3.1), then handle the end-of-access event (3.11).

**Reason for the revocation.** It makes the end clock-independent for every verifier, gives the vault log an entry that records the end (RO-2), and fences edit grants in the vault log. Expiry is enforced by the server, then by rotation (plan section 6).

### 3.9 Groups

Keys only; roster entries are 03's. Only a device of a group member draws or holds a group seed, so an admin who is not a member never holds one (DEP-3).

**Create** (admin device): append `group_created` (03). If the admin is a member of the group, the entry MAY carry version 1 from a fresh seed (2.6), sealed as under "Key"; otherwise the group starts unkeyed.

**Key** (a device of an active member of the group, while the group is unkeyed or marked `needs_rotation`): draw a seed for the next version (1 for an unkeyed group), append `group_key_set` (03) and wait for commit, seal the seed (`0x000B`) to each member's current `UEK`, its own included (03 section 3.7.4 says when this needs `Fresh`), then zeroize it. A seal to a member whose device list holds an exposure event that no generation covers waits for the covering generation (03 section 3.7.4, third sender check). 03 serializes concurrent keying; a losing seed fails 2.6, rule 3. A device of a Manager of each vault with a live grant to the group then seals that vault's current `VK` to the new version (`0x000A`) at its next opportunity.

**Add members** without a new key: after `group_changed` commits, member devices holding the current seed SHOULD seal it to any member lacking a wrap for the current version, if `Fresh(org_id, now)` (03 section 3.7.4). The roster entry is the authority; the wrapper only delivers, and duplicates are harmless.

**Remove members, or clear `needs_rotation`:**

1. The admin device appends `group_changed` with `remove`. Unless it is a member after the entry and the entry carries `new_key`, the group is marked `needs_rotation` (03).
2. A device of a remaining member keys the group as above.
3. For every vault with a live grant to the group, a device of a Manager MUST, at its next opportunity, rotate the vault key (05), seal `VK_(v+1)` to every other live recipient and, once the group's next version commits, to that version (`0x000A`), and open queue entries (`group_member_removed`) for the vault's items.
4. No device wraps to an unkeyed group, a group marked `needs_rotation` or an old group version; old `0x000A` wraps are history (KV-3).

A member added later reaches each vault's whole history through its current `VK`.

### 3.10 Revoking a grant

| Rule | Who may revoke | Judged at |
|---|---|---|
| RA-1 | An active device of a user who signed any accepted revision | Heads named (2.9) |
| RA-2 | An active device of the owner of a personal vault, or of the root holder | Heads named |
| RA-3 | A device of any other Manager | Pinned state when first verified; kept afterwards |
| RA-4 | An active device of the recipient user (renouncing); not for group grants | Heads named |
| RA-5 | Family: an Organizer. Business: an Owner, or an Admin when the recipient is an in-scope subject (03 section 1.3) or a group | Heads named |

Failure: `Unauthorized`. Every rule is bounded as 2.9 says. Steps for the revoking device:

1. Refresh and verify (3.3, steps 1–2). Freshness is not required (03 section 3.7.4).
2. Find grants delegated from this one; offer to re-issue those that should survive under its own authority, and issue them first (3.13).
3. Sign the revocation, embed it in the vault log (3.1), and submit it. The server deletes the grant's wraps and stops delivery (SD-5).
4. Handle the end-of-access event (3.11). If this device cannot rotate (for example, it lacks edit), a device of a Manager does so when next online (RO-1).

### 3.11 End-of-access events and rotation obligations

| Event | Cause | Key action | Queue |
|---|---|---|---|
| Grant revoked, including a grant ended unreissued after its signer lost authority (3.13, item 3) | `grant_revoked` | Item: re-key. Vault: rotate `VK` | MUST, for every item whose key was wrapped to the recipient, directly or through `VK` or a group |
| Grant expired (3.8) | `grant_expired` | Same | MUST |
| Device-bound device removed or dropped | `device_unbound` | Re-key | MUST |
| Recipient removed from the organization | `member_removed` | Everything granted to them, directly or through groups | MUST |
| Recipient removed from a group | `group_member_removed` | Group key, then vault keys (3.9) | MUST |
| Recipient removes a device, reason 2 or 3 (lost, compromised; 03) | `device_removed_exposed` | Objects sealed to their `UEK_k`, `k ≤ n` (01 section 3.6): group keys first (3.9), then vault keys sealed to the new group versions | MUST, for what that device could decrypt |
| Recipient removes a device for another reason | — | Same | SHOULD NOT: the user keeps access (plan section 3.5, step 5) |
| Recipient's `recovery_reset` | `recovery_reset` | As for removal, group keys first, then vault keys; device-bound grants to removed devices end | MUST for device-bound items, SHOULD for others |

Rotation obligations:

- **RO-1.** A device of a Manager that verifies an uncovered end-of-access event in the vault MUST rotate at its next opportunity, prompting for what it lacks (such as the master password, 01 section 3.4). An event is uncovered while the `needs_rotation` or `rekey_required` it set in the vault access state (05 section 2.9) is not cleared, or while it has no recording entry; the device then records it first (3.1, 3.13; a fence notice, 05).
- **RO-2.** Coverage is positional. An event's recording entry is the vault-log entry that embeds its revocation or revision (3.1), a grant-expiry or fence notice (05), or the first entry naming a roster or device-list head that contains the removal (05's exposure rules X-1 to X-5). The event is covered by the first `rotate_vault_key` (vault) or the first write of the item with a new IK serial (item) after its recording entry in chain order; equivalently, once the `needs_rotation` or `rekey_required` it set is cleared (05 section 3.4).
- **RO-3.** Re-key: fresh `IK = Random(32)`, next IK serial, item re-written (05; 01 section 3.9, rule 5), new `IK` sealed to every live item-scope grant on the item (`0x000C` per user grant, `0x000D` per named device). Vault-scope holders reach it through `VK`.
- **RO-4.** Vault-key rotation (organization vaults; a personal `VK` travels in its log, 05): `VK_(v+1)` (05) sealed to each live user grant, the root grant included (`0x0009`), and each live group grant (`0x000A`, current group version). A seal to a `UEK` of a user whose device list holds an uncovered exposure event waits for the covering generation (03 section 3.7.4, third sender check).
- **RO-5.** Rotators wrap only to live grants, and MUST NOT wrap to one with a known revocation, even one still `Pending` for `last_revision`, nor to a `UEK` that 03 section 3.7.4's third sender check excludes.
- **RO-6.** 05's vault log serializes concurrent rotations; the loser discards its keys and wraps (as 01 section 3.4, step 12).
- **RO-7.** The rotating device opens the queue entries; another device MAY, if Q-3 allows.

### 3.12 Rotation queue

**Opening:** for each item reached by the event, `exposed_ik_serial` is the highest IK serial wrapped to the exposed party, directly or through any vault-key version. The assignee is a Manager, or another active member with edit on the item, as the signer chooses. `due_at = now +` policy `0x0104`. One `open` per item.

**Verification**, in order:

| Step | Check | Error |
|---|---|---|
| Q-1 | 00 section 7.4 steps 1–8; strict decode | 00 codes |
| Q-2 | `open`: `entry_id` is new; `cause_ref` present unless `manual`, naming an accepted statement of the kind the cause implies | `Duplicate`, `InvalidRotationEntry`, `Pending` |
| Q-3 | `open`: the signer is a Manager, a holder of a live edit grant covering the item, or a business Owner or Admin; the assignee is an active member, or the owner of a personal vault | `Unauthorized` |
| Q-4 | `resolve`: names an accepted `open` with no earlier valid resolve | `Pending`, `InvalidRotationEntry` |
| Q-5 | `resolve`: the signer is the assignee, a Manager or an edit holder for the item; a resolution other than `rotated` may also come from a business Owner or Admin | `Unauthorized` |
| Q-6 | `rotated`: `rotation_write` is a verified vault write (05) of the same item with an IK serial above `exposed_ik_serial` | `InvalidRotationEntry` |
| Q-7 | Commit (00 section 7.4, step 11) | — |

**Working the queue** (assignee's client): show items with outstanding entries as "exposed". To rotate, open the site's change-password page (`/.well-known/change-password` where supported, 6.6), capture the new password, write the item with a fresh `IK` (RO-3) and sign a `rotated` resolve, whose claim that the password changed at the site is client-reported. Connectors (M7) are out of scope.

### 3.13 Re-issue when a signer leaves

Grants follow the default stale-signer rule (2.9).

1. **Device removal** (06). Before or with the `remove_device` for device `D` of user `U`, a remaining device of `U` MUST re-issue, as revision `k+1` signed by itself, every live grant whose newest revision `D` signed, and every resolve `D` signed, and MUST re-sign every revocation `D` signed that is not yet embedded in a vault log (2.9). Re-issued revisions and re-signed revocations are embedded (3.1). Wraps by `D` stay valid (override). If the organization is not `Fresh`, 03 section 3.7.4 refuses the re-issue; the removal then goes first and the device re-issues once the organization is `Fresh`. Until then those grants are not live, which fails safe (as item 2; 06 section 3.5, step 0).
2. **Recovery reset.** The recovering device re-signs the revocations that item 1 lists before it appends the fences of 05 section 3.15, and re-issues the grants and resolves afterwards; until then those grants are not live, which fails safe. The wait is not an end-of-access event (3.11): the recipient already held the keys, and nothing new is wrapped to such a grant meanwhile (RO-5). A grant never re-issued is handled under item 3.
3. **Loss of authority** (the signer leaves, loses a role, or its authority grant ends), including offboarding and demotion (06). The leaver's revocations not yet embedded MUST be re-signed, by the device making the change if 3.10 allows it, otherwise by a device of a Manager of the vault. What becomes of the grants that the leaver signed depends on the vault (M4-07):
   - **Organization vault: a Manager takes them over.** The vault belongs to the organization, and the others keep what they use. A device of a Manager MUST re-issue each of these grants as revision `k+1`, signed by itself, if it was live just before the leaver lost the authority, its recipient is still an active member, and this Manager may issue it (GA-1 to GA-3, GV-8). The device that makes the change does so first, before it appends the removal, if its user is such a Manager; otherwise the first device of a Manager that verifies the change does it. It asks nobody, but the history and a notice say who took over what. Until then these grants are not live, which fails safe (as item 2).
   - **The leaver's personal vault: they end.** The leaver keeps their vault, and nobody else has a right to it. The next device of the leaver that is online treats them as ended (3.11).
   - **Everything else** gets no further versions (RO-5). For each such grant, a device of a Manager that handles the event MUST sign and embed a revocation (reason `0x0004` or `0x0006`), which records the end (RO-2) and is the `cause_ref` of its queue entries.
4. **A vault without a Manager.** If the leaver was the only one, an Organizer (family) or Owner (business) appoints a new Manager under GA-4. Any member whose device can open the current `VK` then seals it to the new Manager: R-11 asks for the entitlement of the receiver, not of the one who seals. If nobody else can open the vault, it is lost to the organization. The client MUST say so before the removal, and name the vault.

### 3.14 Audit events

The audit-log format is out of scope (00 section 1.2). Events and plan section 6's reliability labels:

| Event | Evidence | Label |
|---|---|---|
| Grant issued, re-issued or revoked (including expiry); key wrapped; group key rotated | The signed statements and roster entries | Actor-signed |
| Rotation entry opened or resolved | The statement | Actor-signed; "changed at the site" is client-reported |
| Wrap delivered to a device; wrap deleted; delivery refused (tier, version, expiry); grant reached `expires_at` | Server records (`CiphertextHash`, device, time) | Server-observed |
| Device-bound extension requested | Transport request | Server-observed; content unauthenticated |
| Fill-only item filled | Fill report (below) | Client-reported, advisory |

**Fill reports** (M4-06). A device reports fills only of items for which its user's effective permission is `fill_only`. Nothing is reported for view or edit: those people know the password anyway, and a report would only be surveillance. Nothing else about the use of an item is ever reported.

*Who receives one.* For a grant of item scope, the signer of its newest revision. For a grant of vault scope, each Manager of the vault. A family Organizer or a business Admin receives none by role alone. For businesses, M6 adds the audit log that Auditors read (plan section 6).

```
struct { Id item_id; Id grant_id; u32 fills; Timestamp first; Timestamp last; } FillRecord;   // fills ≥ 1

struct {                                   // payload of statement type 0x000D
    Id                    vault_id;
    Id                    to_user_id;      // the receiver for whom this copy is
    list<FillRecord; 16>  records;         // 1 to 16, at most one for each item
} FillReport;

struct { UserKeyRef to; Id org_id; Id report_id; } FillReportContext;   // report_id = Random(16)

plaintext = u32(len(S)) || S || zeros, 2,048 bytes in all, with S = Encode(SignedStatement)
box       = HpkeSeal("arg/S1/hpke/fill-report", UEK_m.pk of the receiver, Encode(FillReportContext), plaintext)
```

*Sending.* After the first fill that is not reported yet, the device waits for a random time between 10 and 60 minutes, and then sends one report for each (vault, receiver), when it is online and unlocked. It sends at most once an hour for each organization; what does not fit in 16 records waits for the next time. It keeps unsent records in the local cache, for at most 30 days. It never sends at the moment of a fill.

*Server.* It stores `FillReportContext` and the box, forwards them only to devices of `to`, and deletes them when each of these has fetched them, after 30 days, and when either person leaves or is deleted. It accepts at most 48 a day from a device for each organization and receiver.

*Receiver.* It opens the box, requires zero padding and a strict decode (`Malformed`), and checks the statement: 00 section 7.4, steps 1 to 6; the signer is an active member; `to_user_id` is this user; each `grant_id` is a fill-only grant embedded in `vault_id` that covers the signer and the item, and this user is one of its receivers as above (`GrantMismatch`). Failures are dropped and shown to nobody. It shows a report as what the other person's Arg says. A missing report proves nothing, because a modified client sends none. It keeps reports for 30 days.

*The recipient is told,* when the login arrives and wherever it is shown, for example: "Sam sees when you fill this login."

**Reason.** The seal keeps items and times from the server, the fixed size keeps their number from it, and the delay keeps the moment of a fill from it. The signature inside keeps the server from inventing a report, for example about a child. The server still sees that a device used some fill-only login within the last hours, and who is told (05 section 5.3).

## 4. Server-side rules

### 4.1 Storage

The server stores the exact bytes of grants and all revisions, revocations, wraps and queue entries. Grants and revocations are kept for the organization's life, since verifiers need them for authority chains and terminal revocations. A deleted wrap leaves a delivery record (`CiphertextHash`, kind, recipient, delivery and deletion times) with no key material.

### 4.2 Checks

- **S-1.** Run 00 section 7.4 steps 1–10 and this file's public checks (R-1 to R-14, recipient identity aside) on every submission, with the shared protocol crate; refuse failures.
- **S-2.** Keep one statement per (`grant_id`, `revision`), the first revocation per `grant_id`, and unique `entry_id` values.
- **S-3.** Refuse wraps for grants not yet stored or embedded (GV-10), revoked or expired.
- **S-4.** Refuse vault writes authorized only by a revoked or expired edit grant (05).

### 4.3 Delivery

- **SD-1.** Grants and revocations go to the recipient's devices (members' devices for a group), the Managers and the signers in the authority chain.
- **SD-2.** Wraps go only to authenticated sessions (02) of entitled devices: `0x0009` and `0x000C` to the recipient's active devices, `0x000D` only to the named device, `0x000A` to current group members, `0x000B` to the named member.
- **SD-3.** Wraps under fill-only or device-bound grants, and wraps for a vault with a `min_tier`, go only to devices whose shared tier in the grant's or vault's organization, by the server's own evaluation (07 sections 3.9 and 4, item 3), is A or B (or C under `0x0103`) and at least `min_tier`; fill-only also needs a current client version.
- **SD-4.** At `expires_at` by the server's clock, stop delivery and delete the grant's wraps.
- **SD-5.** On storing a revocation, delete every wrap naming `grant_id`; SHOULD also stop delivering wraps of grants it finds no longer live.
- **SD-6.** On device removal, delete wraps to the device (01 S-4); on member removal, every wrap to the member's `UEK`s and devices.
- **SD-7.** Record each delivery as server-observed evidence. Deliver queue entries to the assignee, the Managers and business Owners, Admins and Auditors; reminders carry no secrets.
- **SD-8.** Fill reports go only to devices of the receiver named in their context, within the limits of 3.14.

### 4.4 Never relied on

Confidentiality of any key; authenticity of grants, wraps, revocations or queue entries; which version is current; the deletions and delivery limits of SD-2 to SD-6; expiry timing; completeness. A server that keeps deleted wraps lets a revoked recipient keep only versions it already received; rotation makes later versions unreadable to it.

## 5. Security considerations

### 5.1 Threat-model hooks

| ID | Defence, or why out of scope | Residual |
|---|---|---|
| SC-01 Substitute keys | `UEK` and `DK_enc` come from the recipient's device list, replayed from the roster's anchor; `group_pk` from the roster. The grant binds the anchor; `WrapContext` binds the key hash, checked against the opener's own key (R-13); seeds are confirmed (2.6) | First contact rests on 03's invite MACs |
| SC-02 Inject wraps | Every statement is signed by a member device from pinned state; the server has no `DK_sig`. Wraps need an entitlement (R-11) and a confirmed key (R-18) | A member can mis-deliver keys: denial of service |
| SC-03 Roll back | KV-1 to KV-6; revisions only rise; revocation is terminal | New devices trust served freshness (residual risk 8) |
| SC-04 Freeze | Senders refuse when not `Fresh` (03). A frozen recipient keeps only the access it had | A frozen Manager never learns of a revocation it must act on |
| SC-05 Fork | Grants and wraps name the signer's list, roster, recipient's list and vault log (00 section 8.5); 03 section 3.8 responds | Hidden until a statement crosses the partition |
| SC-06 Withhold | Withheld wraps deny service. A withheld stand-alone revocation delays rotation until an access holder embeds it (3.1); once embedded, withholding it is a freeze of the vault log (05 SC-06) | Until it is embedded, the server can delay rotation |
| SC-07 Reorder | Wraps before their grant, or before its embedding, are `Pending`; revisions order re-issues; revocation is terminal in any order | None known |
| SC-08 Downgrade | Nothing is negotiated; grant terms are signed; tiers are derived by verifiers (07); policies are owner-only | Tier B rests on the client's claim |
| SC-09 Swap | `WrapContext` binds object, version and recipient key; `WrapAad` binds the sealer and the grant (2.4); one label per kind; R-11 ties kind, scope and object to the grant | None known |
| SC-10 Observe metadata | Not prevented: the sharing graph, grant terms, deliveries and queue entries are visible | Accepted (residual risk 3) |
| SC-11 Replay | De-duplication by `StatementHash`; supersession; GV-1; a replayed wrap holds the same confirmed key | None known |
| SC-12 Guess passwords | Not applicable | — |

### 5.2 Other adversaries

| Adversary | Effect |
|---|---|
| Curious recipient | View and edit: no protection intended. Fill-only: deterrent (3.7). Device-bound: limits which devices decrypt, not what their user copies |
| Member with re-share | Bounded by GA-2 (no escalation, depth ≤ 3); every grant signed and visible |
| Malicious admin | Revokes within RA-5; can add itself to groups, visibly; never holds the seed of a group it is not a member of (3.9); appoints a Manager only under GA-4, once no Manager remains, visibly |
| Thief with a removed device | Cannot grant; until the vault log names the removal, can sign revocations of older grants, a visible denial of service (2.9) |
| Malware on a recipient device | While Arg is unlocked, uses every key the device holds. While Arg is locked, it can have the chip open the outer seal of a `0x000D` wrap, because `DK_enc` needs no password (02 section 3.12), and finds a box sealed to a key that is not there (2.4). Rotation protects only later versions |
| Member who watches | Learns of fills only through fill-only grants they signed or vaults they manage, and the person who fills is told (3.14) |

### 5.3 Residual risks

Beyond 5.1 and 5.2: fill-only can be bypassed (plan section 2, residual risk 2) and its remedy, the queue, depends on people rotating; rotation waits for a device of a Manager (RO-1); a leaver's grants in shared vaults are not live until a Manager's device has taken them over (3.13); expiry rests on the server and later rotation; a recipient with a modified client sends no fill reports, or false ones about themselves (3.14).

### 5.4 Where this file composes primitives

These are external-review targets (00 section 2.3):

1. **Signed HPKE wraps**: HPKE base mode plus an ECDSA signature over a statement containing the box. The aad (`WrapAad`, 2.4) binds object, version, recipient key, the sealer's `DK_sig` key hash and the grant, so a box re-signed by another member, or carried under another grant, does not open.
2. **Group keys** from a seed through DHKEM DeriveKeyPair, confirmed against the roster (2.6).
3. **Delegation chains** (GA-2), the root grant and succession (2.10, GA-4), and their cascade.
4. **Mixed authorization times**: wraps and revocations judged at named heads, revocations bounded by the vault-log fence, grants at pinned state and by embedding (2.9, 3.1).
5. **The nested seal** of device-bound keys: HPKE to a chip key around HPKE to an account key, both contexts naming the same item key, sealer and grant (2.4).
6. **Sign, then seal** in fill reports: the signed payload names its receiver, so a receiver cannot pass it on as if it had been meant for somebody else (3.14).

## 6. Labels, errors, vectors, dependencies and open questions

### 6.1 Labels used

| Label | Class | Context or input | Purpose | Status |
|---|---|---|---|---|
| `arg/S1/hpke/vault-key-to-user` | hpke | `WrapAad` (2.4), kind `0x0009` | `VK` to a `UEK` | Assigned |
| `arg/S1/hpke/vault-key-to-group` | hpke | kind `0x000A` | `VK` to a group key | Assigned |
| `arg/S1/hpke/group-key-to-user` | hpke | kind `0x000B` | Group seed to a `UEK` | Assigned |
| `arg/S1/hpke/item-key-to-user` | hpke | kind `0x000C` | `IK` to a `UEK` | Assigned |
| `arg/S1/hpke/item-key-to-device` | hpke | kind `0x000D` | The inner box to a `DK_enc` | Assigned |
| `arg/S1/hpke/item-key-to-device-inner` | hpke | `WrapAad`, kind `0x0012` | `IK` to the recipient's `UEK`, inside `0x000D` | Assigned |
| `arg/S1/hpke/fill-report` | hpke | `FillReportContext` | A fill report to a receiver's `UEK` (3.14) | Assigned |
| `arg/S1/sig/fill-report` | sig | `StatementTBS` | Type `0x000D` | Assigned |
| `arg/S1/kdf/group` | kdf (`DeriveP256`) | `GroupKeyId` | Group key pair from its seed | Assigned (00) |
| `arg/S1/sig/key-wrap`, `arg/S1/sig/grant`, `arg/S1/sig/grant-revocation`, `arg/S1/sig/rotation-queue-entry` | sig | `StatementTBS` | Types `0x0004`–`0x0007` | Assigned |
| `arg/S1/hash/statement`, `arg/S1/hash/public-key`, `arg/S1/hash/ciphertext` | hash | 00 | Ids, key hashes, delivery records | Assigned (00) |

Labels requested: none; every label above is in 00 section 6.2. Foreseen in 00 section 6.2, not used in v0.1: `arg/S1/hpke/vault-key-to-device` (open question 1).

### 6.2 Error codes added

| Code | Meaning |
|---|---|
| `InvalidGrant` | A grant breaks C-1 to C-7 or GV-9, or a revision changes an unchangeable field |
| `GrantMismatch` | A wrap does not fit its grant (kind, scope, object, device, version), or a device-bound grant covers no active device |
| `GrantConflict` | Two different valid statements share one (`grant_id`, `revision`) |
| `Revoked` | The grant has an accepted revocation |
| `PolicyViolation` | A grant breaks a sharing policy or tier requirement |
| `TierNotEligible` | Local: this device's tier does not allow opening the wrap |
| `InvalidRotationEntry` | A bad `cause_ref`, an unknown or resolved `entry_id`, or a `rotation_write` that does not rotate the item |

### 6.3 Test vectors required (M1)

In `docs/spec/vectors/04-sharing/` (00 section 11), each with the negatives of 00 section 11, rule 6:

1. `grant-encoding.json`: every scope, recipient and device-bound combination; C-1 to C-7 failures.
2. `grant-validation.json`: delegation depths 1–3 and 4 (rejected); a depth-2 delegated grant verified by its recipient; escalation; authority without re-share; External policies; flagged vault; tier C device; self-grant; supersession; `GrantConflict`; `Revoked`; a grant not yet embedded (`Pending`); the root grant live, and not live after its holder's demotion; a `0x0005` reusing `root_grant_id` (rejected); GA-4 succession with no Manager left, and refused while one remains.
3. One file per kind `0x0009`–`0x000D`, from stated keys and `ikmE`; negatives: each context field changed, labels swapped, kind not matching the grant, `0x0009` under an item grant, `0x000C` under a vault grant, version below `key_version`, a box re-signed by another device, a box carried under another `grant_id`, 47- and 49-byte ciphertexts. `0x0009` includes the creator's seal under `root_grant_id`. `0x000D` adds both layers with their `ikmE`; negatives: labels of the layers swapped, an inner box for another generation than the named head's, an inner box for another user, `IK` directly in the outer seal (the form until v0.12), a 48-byte outer ciphertext, kind `0x0012` in a statement of its own.
4. `group-key-derive.json`: versions 1 and 2; a `KeyMismatch` case.
5. `key-version.json`: wraps classified current, history, `Pending`, `RolledBack`.
6. `revocation.json`: RA-1 to RA-5; a removed device naming an older head; a revocation naming heads older than its grant's (rejected); a demoted Admin's revocation embedded after the fence (default rule); the root grant revoked; a revision after revocation (rejected).
7. `rotation-queue.json`: open; resolve; a write that does not raise the IK serial; duplicate `entry_id`; a resolve by a later-removed device; coverage by a rotation before and after the recording entry.
8. `sharing-policy.json`: each value; 41 vault requirements (rejected); an External added to a group (rejected by 03).
9. `share-flow.json`: an end-to-end transcript, embedding included, with a state digest (00 section 11, rule 8) after each recipient check, over `RecipientCheckState`:

```
struct {
    Id    grant_id;
    u32   revision;        // newest accepted revision
    Hash  revision_hash;   // its StatementHash
    u16   status;          // 0x0001 live, 0x0002 Pending, 0x0003 not live,
                           // 0x0004 revoked, 0x0005 in conflict (GrantConflict)
} GrantStatus;

struct {
    u16              object_kind;      // 0x0001 item key, 0x0002 vault key, 0x0003 group key
    Id               scope_id;         // vault_id; org_id for a group key
    Id               object_id;        // item_id, vault_id or group_id
    u32              current_version;  // KV-1
    set<u32; 65536>  held_versions;    // versions confirmed and kept (R-18, R-19)
} ObjectKeyStatus;

struct {
    set<GrantStatus; 65536>      grants;
    set<ObjectKeyStatus; 65536>  keys;
    set<Hash; 65536>             kept_unopened;   // StatementHash of each wrap kept without
                                                  // opening (Pending, TierNotEligible, evidence)
} RecipientCheckState;
```

10. `fill-report.json`: one record and 16; negatives: another receiver's copy, a grant that is not fill-only, a signer whom the grant does not cover, non-zero padding, 17 records, two records for one item.

### 6.4 Dependencies on other sections

| Id | On | Assumption |
|---|---|---|
| DEP-1 | 01 | Key refs, `WrapContext`, `KeyWrapBody` as in 01 sections 2.3–2.5; 04 adds key class `0x0011` and kinds `0x0009`–`0x000D` and `0x0012` (Ct 48, and 133 for `0x000D`), whose HPKE aad is 04's `WrapAad` (01 section 2.4 lets owners define these contexts) |
| DEP-2 | 01 | Exposure rotations (01 section 3.6) reach 04 as end-of-access events |
| DEP-3 | 03 | Member anchors, roles, groups with `GroupKey`, `needs_rotation`, `Fresh`, 3.7.4 and org-eligibility as defined there; `remove_device` reasons 2 and 3 mean lost and compromised; only a device of a group member puts a key in a roster entry (`group_key_set`, or an admin's entry when the admin is a member); External members never belong to groups |
| DEP-4 | 05 | Vault state gives organization or personal, the owner (personal) or the genesis signer and `root_grant_id` (organization, 2.10), and the current vault-key version; 05's `manage` is 04's Manager |
| DEP-5 | 05 | Items have a `u32` IK serial, +1 per re-key, bound into the item AEAD context; kinds `0x000C` and `0x000D` use 05's `ItemKeyRef` (key class `0x0020`) |
| DEP-6 | 05 | An item-scope holder can fetch and verify the vault log (GV-10) and that item's writes |
| DEP-7 | 05 | 05 marks secret item fields (FO-1), and commits to every IK serial and vault-key version (`ik_commit`, `vk_commit`; R-18) |
| DEP-8 | 05 | `access_change` embeds every grant revision and revocation (3.1); 05 lets the signer of any grant revision or revocation append it, whether or not it is an access holder (05 section 2.9); write authority comes from embedded edit grants and the root grant; a revision that drops a named device sets the item's `rekey_required`; 05's exposure rules see every embedded grant |
| DEP-9 | — | Withdrawn: coverage is positional (RO-2), so rotation writes need not name events |
| DEP-10 | 06 | Device removal re-issues the removed device's grants and re-signs its unembedded revocations first; recovery re-signs them before its fences; offboarding and demotion re-issue the leaver's grants and re-sign its unembedded revocations; succession uses GA-4; recovery does not restore device-bound grants |
| DEP-11 | 07 | Tier codes, with `0x0000` free for "no minimum"; tiers derived by each verifier (07 section 3.9): GV-8, 3.3 step 4, 2.8 rule 1 and 3.6 use the shared tier in the grant's organization (`org_id`), 2.8 rule 3 that in the vault's organization, SD-3 that in the grant's or vault's organization, R-15 the local tier (07 section 2.2, rule 3); the server's derivation only a second line (07 section 4, item 3); `HpkeOpen` whose key agreement with `DK_enc` runs inside the chip (00 section 2.3, item 4) |
| DEP-12 | 02 | Sessions identify the device (SD-2, SD-3) |

### 6.5 Open questions

1. *Decided 2026-12-09 (P-08 (a): an explicit v0.1 cut; the Foreseen label can lift it later.)* **Vault-scope device binding.** The plan requires device-bound grants for flagged vaults, but no `vault-key-to-device` wrap kind exists in v0.1, so v0.1 shares them item by item. The label `arg/S1/hpke/vault-key-to-device`, Foreseen in 00 section 6.2, with a new wrap kind would lift this.
2. *Decided 2027-01-01 (M4-03): no edit for a single item (C-7).* **Item-scope grants** make every recipient replay the vault log (GV-10) and see its metadata. That stays so for view and fill-only.
3. *Resolved:* only a device of a group member draws a group seed (3.9).
4. *Decided 2027-01-01 (M4-07): in shared vaults a Manager takes them over; grants on the leaver's own vault end (3.13, items 3 and 4).* **Leaver's grants.**
5. **Revocation override** (2.9): until the vault log names a removal or demotion, a removed device or demoted admin can still revoke grants that predate it.
6. *Resolved:* every grant and revocation is embedded in the vault log by `access_change` (3.1); grants stay statements outside the log.
7. **Policy size.** `set<VaultRequirement; 40>` caps vault requirements at 40; 03's 1,024-byte `PolicyValue` would allow 53.
8. *Resolved:* `WrapAad` binds the sealer's key hash and the grant (2.4).
9. *Decided 2026-12-09 (P-08 (a): defaults D-17, D-18 and D-19.)* **Defaults for sign-off:** depth 3; External lifetime 30 days; due period 7 days; queue entries on every expiry; no re-share for Restricted members.
10. **"Hash of the sealed key"** (plan section 3.4, step 4) is met by signing the box itself (2.5).
11. *Decided 2027-01-01 (M4-04: option (a), 2.4).* **Device-bound grants without the password** (THREAT_MODEL section 11, item 2; T-END-02). As it stood until v0.12: Kind `0x000D` seals `IK` to `DK_enc` alone, and `DK_enc` has no password factor (02 section 3.12). Same-user malware that obtains a `0x000D` wrap and the item blob, for example from server data, opens it while Arg is locked, which is more than plan "Hard limits" allows. Every other device path also needs `AK`. Options:
    - (a) *Nested seal (recommended).* The `0x000D` plaintext becomes `Encode(HpkeBox)` of an inner `HpkeSeal` to the recipient's `UEK_m`, under a new label `arg/S1/hpke/item-key-to-device-inner` with its own wrap kind and `WrapContext` naming the `UserKeyRef`. Ct grows from 48 to 133 bytes, so 01 section 2.5's `HpkeBox` bound (92) must rise; R-10, R-13, R-16, R-17 and DB-1 ("never to a UEK alone") change. Plan section 3.1's "never to a UEK" line must be amended.
    - (b) A separate chip key for device-bound grants, gated by a password-derived authorization value (TPM) or an access control (Secure Enclave), which 07 would specify (07 section 6.4, questions 9 and 11).
    - (c) Accept the risk and reword plan "Hard limits" and "Opening a vault takes three things" for device-bound items.

### 6.6 References

Files read on 2026-11-28: `docs/PLAN.md`, `docs/DECISIONS.md`, `docs/spec/00-overview.md`, `docs/spec/01-keys.md`, `docs/spec/03-logs.md`, `spikes/hpke-core/README.md`. Read on 2026-12-08 for review round 1: `docs/spec/05-vault.md`; 01 sections 2.3 to 2.7; 03 sections 2.3, 3.3 and 3.7.4; 06 sections 3.13, 6.4 and 6.5; 02 section 3.12; `docs/THREAT_MODEL.md` sections 6 and 11; `docs/PLAN.md` "Hard limits" and section 6.

| Reference | Fact relied on | Status |
|---|---|---|
| RFC 9180, https://www.rfc-editor.org/rfc/rfc9180.html | Section 9.8: "in the Base mode, there is no authentication of the remote party at all"; 7.2.1: 64-byte recommended `info` limit | Verified, accessed 2026-11-28 |
| W3C, "A Well-Known URL for Changing Passwords", editor's draft, 28 January 2021, https://w3c.github.io/webappsec-change-password-url/ | Path `/.well-known/change-password`; servers redirect with 302, 303 or 307; not a Recommendation | Verified, accessed 2026-11-28 |
| `spikes/hpke-core/README.md` | One HPKE message per `enc`; `hpke` 0.15.1 enforces 65-byte uncompressed `enc` | Verified (file read) |
| 05 | DEP-4 to DEP-8 checked against it on 2026-12-08. Embedding, `rekey_required` on a dropped device, positional coverage, the root grant's id, `manage`, appends by any grant or revocation signer and the embedding checks EM-1 to EM-4 hold after the round-1 integration | Verified (file read) |
| 03 sections 3.3, 3.7.4 | DEP-3; `group_key_set` (roster entry `0x000F`) and the exclusion of External members from groups hold after the round-1 integration | Verified (sections read) |
| 06 section 3.13, 02 section 3.12 | DEP-10; `DK_enc` has no authorization value | Verified (sections read) |
| 07 sections 2.2, 3.9 and 4 | DEP-11: shared tier in an organization and local tier; 07 ties GV-8 and 3.3, step 4 to the grant's `org_id` | Verified (sections read 2026-12-08) |
| 02 sessions | DEP-12 | [unverified]: not read |
