# 05. Vault encryption, vault logs and sync

Arg protocol specification v0.14, file 05 of 09. 2027-01-02: details of several personal vaults: creating one (3.1, 4.2), one that the server shows late after a recovery, and one that only a removed device had (3.16) (`CHANGES.md`). v0.13, 2027-01-01: no edit for a single login (2.9), several personal vaults (3.16), a missing key link never costs the cache (3.13), and the one thing that is sent about fills (5.3) (`CHANGES.md`). v0.12, 2027-01-01: unchanged except this line (`CHANGES.md`). v0.11, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.10, 2026-12-28: the item with the names of the user's devices (2.2, rule 8) (`CHANGES.md`). v0.9, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.8, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.7, 2026-12-26: unchanged except this line (`CHANGES.md`). v0.6, 2026-12-25: an export says how many items it leaves out (`CHANGES.md`). v0.5, 2026-12-25: where the rules for `UrlRule` are (`CHANGES.md`). v0.4, 2026-12-24: the genesis signer; the pin of an adopted vault; several queued writes of one item; what any device finishes (`CHANGES.md`). v0.3, 2026-12-13: the local cache follows M-08; box sizes stated; M1 implementation notes. v0.2, 2026-12-09: questions decided at the M0 review are marked (`CHANGES.md`). v0.1: draft for the M0 review, 2026-11-28; revised 2026-12-08 after review round 1.

This file is normative, except paragraphs headed "Reason" or "Note". It applies `docs/PLAN.md` sections 3.3, 3.4, 4 and 6 and suite ARG-S1 (`docs/DECISIONS.md`, E-03), and uses every convention of 00-overview.md. Where it contradicts them, they win.

## 1. Purpose and scope

### 1.1 What this file owns

- The item plaintext schema and padding (2.2, 2.3).
- The item AEAD, item-key wrap (kind `0x0008`), vault-key chain (kind `0x0007`), vault metadata and key commitments (2.4 to 2.6).
- The vault log (log kind `0x0003`) and the vault-write statement (type `0x0008`): entry types, the vault access state, authorization, fences and the adoption of personal vaults (2.7 to 2.11, 3.4, 3.15, 3.16).
- Sync: pull, push, compare-and-swap, offline edits, conflicts and retention (3.5 to 3.9).
- Vault-key rotation (3.10, 3.11), personal and organization vaults (2.8), and moving items (3.12).
- The local cache (2.10, 3.13); what the server sees (5.3); an outline of attachments (3.14), which are out of scope for v0.1 (00 section 1.2).

### 1.2 What it relies on

| File | Used from it |
|---|---|
| 01 | `VaultKeyRef`, `WrapContext`, `KeyRef`, `KeyWrapBody`, `AWK_n`, kind `0x0006`, vault-key rules (01 section 3.9) |
| 02 | Online and local unlock yield `AK_n`; offline window `W`; lock triggers |
| 03 | Roles, org-eligible devices, `Fresh`, device-list notices (03 section 3.6), fork handling |
| 04 | Grants, revocations, the root grant and Managers, permissions, seals of `VK` and `IK`, rotation queue |
| 06, 07 | Sign-up, removal, wipe triggers, succession; chip operations and tiers |

Each assumption is listed in 6.4.

### 1.3 Terms

| Term | Meaning |
|---|---|
| Personal or organization vault | Owned by one user (`owner_kind = 0x0001`), or by a family or business (`0x0002`) |
| Item version | `u64`, rising by exactly 1 with every write to an item, tombstones included |
| IK serial | `u32` from 1, rising by 1 each time the item is re-keyed (given a fresh `IK`, 01 section 1.3) |
| Blob | `Encode(AeadBox)` of one item version, stored apart from the log and committed by `CiphertextHash` |
| Content write | `create_item`, `update_item`, `restore_item` or `rename_vault`: an entry that adds ciphertext readable with `VK` |
| Access holder | A user with any vault-level or item-level permission in the vault access state |
| Vault access state (`VA`) | The state that replaying a vault log produces (2.9) |
| Rebase | Rebuilding an unsent edit on entries that another device appended first (3.7) |

## 2. Data structures

All structures use 00 section 4.

### 2.1 Shared structures

```
struct {
    u16  owner_kind;     // 0x0001 personal: owner_id = user_id; 0x0002 organization: owner_id = org_id
    Id   owner_id;
} VaultOwner;

struct {                 // KeyRef key_class 0x0020 (01 section 2.3, rule 4)
    VaultOwner  owner;
    Id          vault_id;
    Id          item_id;
    u32         ik_serial;   // ≥ 1
} ItemKeyRef;

struct {                 // KeyRef key_class 0x0021
    Id  user_id;
    Id  device_id;
} CacheKeyRef;
```

`VaultKeyRef { vault_id, version }` is defined in 01 section 2.3. Other `owner_kind` values are `Malformed`.

### 2.2 Item plaintext schema v1

```
struct { text<2048> url; u16 match_mode; } UrlRule;
    // match_mode: 0x0001 exact origin (default), 0x0002 registrable domain, 0x0003 never fill;
    // 08 section 3.6 says how a rule is read and compared

struct {
    bytes<64>   secret;      // raw key decoded from base32, 10 to 64 bytes
    u16         algorithm;   // 0x0001 HMAC-SHA-1, 0x0002 HMAC-SHA-256, 0x0003 HMAC-SHA-512
    u8          digits;      // 6 to 8
    u32         period;      // seconds, 1 to 300
    text<256>   issuer;
    text<256>   account;
} TotpParams;

struct { text<256> name; u16 kind; text<4096> value; } CustomField;
    // kind: 0x0001 text, 0x0002 hidden, 0x0003 URL
struct { Id vault_id; Id item_id; } ItemOrigin;

struct {
    u16                     schema;      // 0x0001
    u16                     item_type;   // 0x0001 login, 0x0002 TOTP, 0x0003 note,
                                         // 0x0004 organization directory entry
    text<1024>              title;
    select (item_type) {
        case 0x0001: struct { text<1024> username; text<1024> password;
                              list<UrlRule; 32> urls; optional<TotpParams> totp; };
        case 0x0002: struct { TotpParams totp; };
        case 0x0003: struct { };          // the note text is `notes`
        case 0x0004: struct { DirectoryEntry entry; };   // 03 section 2.9; directory vault only
    } body;
    text<32768>             notes;
    set<text<64>; 32>       tags;
    list<CustomField; 64>   fields;
    optional<ItemOrigin>    moved_from;  // 3.12
} ItemRecordV1;
```

1. All human-readable data, including the item type, is inside this record and never reaches the server in the clear.
2. The TOTP ranges follow RFC 4226: codes have 6 to 8 digits. They also follow RFC 6238: SHA-256 or SHA-512 are allowed, and the default step is 30 s. RFC 4226 requires a secret of at least 128 bits, but issuers still hand out 80-bit secrets (the example in Google's key-URI format is 10 bytes), so 10 to 15 bytes are accepted and the client SHOULD warn that the secret is short. Out-of-range values are `Malformed`.
3. `Encode(ItemRecordV1)` is at most 65,532 bytes. A larger record is refused locally with `ItemTooLarge`.
4. **Versioning.** A new structure takes a new `schema` code. A client that meets an unknown `schema` shows the item as "needs an update" (`UnsupportedSchema`). It MUST NOT write a new version of the item, because that would drop fields it cannot see. It MAY delete the item.
5. Producers SHOULD normalize text to NFC. Verifiers never normalize (00 section 4.3, rule 5).
6. **Secret fields** (04 section 3.7, FO-1) are `password`, `TotpParams.secret` and the `value` of a `CustomField` of kind hidden. A schema that adds passkeys MUST mark their private keys secret.
7. **Code fields** (00 section 4.2, rule 1): `item_type`, `UrlRule.match_mode`, `TotpParams.algorithm` and `CustomField.kind`. Under schema `0x0001`, a value not listed here is `Malformed`; a new value needs a new `schema` code, which older clients meet as rule 4 says. An `item_type` of `0x0004` outside the directory vault (03 section 3.11) is `Malformed`.
8. **Device names.** The names that a user gives their devices are in one item of their personal vault, so only their own devices read them. The item is a note with the tag `arg:device-names`. Each custom field is one name: `name` is the device's id as 32 lower-case hexadecimal digits, `kind` is text, and `value` is the name, with at most 64 characters and no control characters. An empty `value` takes a name back.
   - An item with the tag in any other form is an ordinary note. Clients refuse the tag on every other item.
   - Clients leave the item out of the list of items and out of an export (3.17).
   - There can be several such items, if two devices each gave the first name before they synchronized. All of them count, and for one device the item that changed last wins.
   - A name proves nothing: whoever controls one of the user's devices can give any name to any device. A client MUST show a name only together with the device's id, never in place of the id or of the fingerprint.

### 2.3 Padding buckets

```
Pad(r, BUCKETS)  = Encode(bytes<65532> r) || zeros(B − 4 − len(r)),
                   where B = smallest b in BUCKETS with b ≥ 4 + len(r)
ITEM_BUCKETS     = {512, 1024, 2048, 4096, 8192, 16384, 32768, 65536}
METADATA_BUCKETS = {512, 1024, 2048, 4096}
```

After a successful AEAD open, the reader checks, in order:

1. The plaintext length is a bucket.
2. `4 + L` is at most that length, where `L` is the length prefix.
3. The padding bytes are zero.
4. `B` is the smallest bucket that fits.
5. `r` decodes strictly.

Errors: `BadPadding`, `Malformed`.

**Reason.** A 512-byte floor hides the size of nearly all login and TOTP items, and leaves eight possible sizes. Padmé (Nikitin et al., PoPETs 2019) leaks at most O(log log M) bits for at most 12% overhead. It suits large attachments better (3.14).

### 2.4 Item AEAD

```
struct {
    VaultOwner  owner;
    Id          vault_id;
    Id          item_id;
    u64         item_version;
    u32         ik_serial;
    u32         vk_version;   // the VK version under which this IK is wrapped
} ItemAeadContext;            // 66 bytes

item_box = AeadSeal("arg/S1/aead/item", IK, Encode(ItemAeadContext),
                    Pad(Encode(ItemRecordV1), ITEM_BUCKETS))     // ciphertext M = 65,552
```

The label binds the suite (00 section 6.1, rule 5). The context binds the plan's list (organization, vault, item, item version and key version), where "key version" is (`vk_version`, `ik_serial`). Readers build the context from their verified `VA`, never from received data. `IK = Random(32)`. With random 24-byte nonces, the chance of any nonce repeating after `q` encryptions under one key is below `q²/2¹⁹³`.

### 2.5 Item-key wrap (kind `0x0008`) and key commitments

```
ik_wrap   = AeadSeal("arg/S1/aead/item-key", VK_w,
              Encode(WrapContext{0x0008, KeyRef{0x0020, ItemKeyRef{owner, vault_id, item_id, s}},
                                         KeyRef{0x0006, VaultKeyRef{vault_id, w}}}), IK)   // 32 → 48

struct { ItemKeyRef ref; bytes[32] ik; } ItemKeyCommitInput;
struct { VaultKeyRef ref; bytes[32] vk; } VaultKeyCommitInput;

ik_commit = LH("arg/S1/hash/item-key-commit",  Encode(ItemKeyCommitInput{ItemKeyRef{owner, vault_id, item_id, s}, IK}))
vk_commit = LH("arg/S1/hash/vault-key-commit", Encode(VaultKeyCommitInput{VaultKeyRef{vault_id, v}, VK_v}))
```

1. An `IK` is wrapped once, in the entry that introduces its serial (2.7). The wrap binds the serial, not the item version, because one `IK` may serve several versions (01 section 3.9, rule 5).
2. Whoever opens an `IK` MUST check `ik_commit` in constant time before use (`ItemKeyMismatch`). This applies whether the key came from `ik_wrap` or from a 04 seal. Whoever opens a `VK_v` MUST check `vk_commit` (`VaultKeyMismatch`). This applies whether it came from kind `0x0006`, the chain, a 04 seal or an emergency-access box (06 section 3.12).
3. `VK` is used only as an XChaCha20-Poly1305 key, under the labels `item-key`, `vault-key-chain` and `vault-metadata`, and as input to `vk_commit`. `IK` is used only as an XChaCha20-Poly1305 key and as input to `ik_commit`.

**Reason.** ChaCha20-Poly1305 does not commit to its key (Len, Grubbs and Ristenpart, USENIX Security 2021; Albertini et al., USENIX Security 2022). Without commitments, a member who seals `VK` or `IK` to others (04) could give two recipients different keys. Each recipient would then open the same signed blob to a different password. Committing the key and signing `blob_hash` fixes one plaintext per version.

### 2.6 Vault-key chain (kind `0x0007`) and vault metadata

```
chain_wrap = AeadSeal("arg/S1/aead/vault-key-chain", VK_v,
               Encode(WrapContext{0x0007, KeyRef{0x0006, VaultKeyRef{vault_id, v−1}},
                                          KeyRef{0x0006, VaultKeyRef{vault_id, v}}}), VK_(v−1))  // 32 → 48

struct { u16 schema; text<256> name; text<2048> description; } VaultMetadataV1;   // schema 0x0001
struct { VaultOwner owner; Id vault_id; u32 metadata_version; u32 vk_version; } VaultMetadataContext;

metadata_box = AeadSeal("arg/S1/aead/vault-metadata", VK_v, Encode(VaultMetadataContext),
                        Pad(Encode(VaultMetadataV1), METADATA_BUCKETS))   // ciphertext M = 4,112
```

`VK_v = Random(32)`. Versions follow 01 section 3.9, rules 1 and 2. A personal vault's newest `VK` is wrapped under the owner's `AWK_n` (kind `0x0006`) inside the vault log. An organization vault's `VK` reaches members only through 04's seals (kinds `0x0009`, `0x000A`).

### 2.7 Vault-log entries (statement type `0x0008`, log kind `0x0003`, `log_id = vault_id`)

```
enum { genesis(0x0001), create_item(0x0002), update_item(0x0003), delete_item(0x0004),
       restore_item(0x0005), rotate_vault_key(0x0006), rewrap_vault_key(0x0007),
       rename_vault(0x0008), access_change(0x0009), notice(0x000A) } VaultEntryType;

struct {
    u32      vk_version;             // = current VK version
    AeadBox  ik_wrap;                // ciphertext M = 48
    Hash     ik_commit;
} ItemKeyIntro;

struct {
    Id                      item_id;
    u64                     item_version;   // current + 1; 1 for create
    u64                     base_version;   // version the writer edited; 0 for create
    u32                     ik_serial;
    optional<ItemKeyIntro>  new_key;        // present iff ik_serial is new
    Hash                    blob_hash;      // CiphertextHash(item_box)
    u32                     blob_size;      // len(item_box.ciphertext) = bucket + 16
} ItemVersion;

select (VaultEntryType) {
    case genesis:          struct { VaultOwner owner; Hash vk_commit;           // VK_1
                                    optional<KeyWrapBody> owner_wrap;           // personal only
                                    optional<Id> root_grant_id;                 // organization only
                                    AeadBox metadata; }                         // metadata_version 1
    case create_item:      ItemVersion;
    case update_item:      ItemVersion;
    case restore_item:     ItemVersion;
    case delete_item:      struct { Id item_id; u64 item_version; u64 base_version; }
    case rotate_vault_key: struct { u32 vk_version; Hash vk_commit; AeadBox chain_wrap;
                                    optional<KeyWrapBody> owner_wrap; }         // personal only
    case rewrap_vault_key: struct { KeyWrapBody owner_wrap; }                   // personal only
    case rename_vault:     struct { u32 metadata_version; AeadBox metadata; }
    case access_change:    struct { bytes<32768> statement; }  // SignedStatement, type 0x0005 or 0x0006
    case notice:           struct { u16 reason;                // 0x0001 fence, 0x0002 grant expiry
                                    set<Id; 14> subjects;      // users whose list heads are named
                                    set<Id; 64> ended_grants; } // grant_ids
} VaultPayload;
```

Box sizes (v0.3): `metadata` in `genesis` and `rename_vault` has M = 4,112 and `chain_wrap` has M = 48, the sizes section 2.6 gives. v0.2 did not state them, which left the default of 00 section 4.4.

1. Item ciphertext is never inline. The entry commits to its blob by `blob_hash` and `blob_size`, so logs stay small and old blobs can be purged without breaking the chain (3.9).
2. `delete_item` is a tombstone: it carries no ciphertext, and history remains.
3. `owner_wrap` is a 01 `KeyWrapBody`, kind `0x0006`: `VaultKeyRef{vault_id, v}` under `AccountKeyRef{owner, n}`. It is present if and only if the vault is personal.
4. Rotations carry no reason code; members see the cause in the roster.
5. `root_grant_id` (`Random(16)`) names the genesis signer's root grant (04 section 2.10). It is present if and only if the vault belongs to an organization.
6. `notice.reason` is a code field (00 section 4.2, rule 1): a value other than `0x0001` and `0x0002` is `Malformed`.

### 2.8 Personal and organization vaults

| | Personal vault | Organization vault |
|---|---|---|
| Created | At sign-up (01 section 3.1, step 10), or later by the owner | By an authorized member (2.9) |
| `VK` held by | The owner's devices, through `AK_n` (kind `0x0006` in the log) | Users and groups sealed by 04 |
| Grants | Item-level only, view or fill-only (04 C-7); emergency access is 06's | Vault-level; item-level, view or fill-only |
| Logs in `R(S)` (00 section 8.6) | Vault log, signer's device list; for an item entry on an item with a grant active in `VA`, also the roster of each such grant's `org_id` | Vault log, signer's device list, roster |
| Before pushing content | `Fresh(O)` (03 section 3.7.3) for an item with a grant in organization `O` active in `VA`; otherwise no freshness test exists (03 section 6.5, question 2) | `Fresh` (03 section 3.7.3) |

### 2.9 Vault access state and authorization

`VA` holds:

- `owner` and `suite`.
- `vk_version`, and `vk_commit` for every version.
- `owner_wrap_generation` (personal vaults).
- `needs_rotation`: true while the current `VK` may be known to a party whose access ended.
- `metadata_version`.
- `grants`: by `grant_id` (04 section 2.2). Each holds the newest embedded revision (its `revision`, `StatementHash`, `org_id`, object, recipient, permission, `reshare`, devices, `expires_at`, `key_version` and `authority`), the users who signed any embedded revision, and a state: active, conflicted or ended. Ended is terminal. Only an active grant covers anyone. In an organization vault, the root grant (04 section 2.10) is held from the genesis under its `root_grant_id`, with 04's fixed terms and the genesis signer as recipient. It ends on an embedded revocation naming it, or when, at `A(E)`, the genesis signer is no longer an active member whose roles allow `reshare = true` under 04 GA-3.
- `items[item_id]`: live or deleted; current version; `rekey_required`; for every IK serial, its `vk_version`, `ik_commit` and the hash of the entry that introduced it; and `(version, ik_serial, entry hash, blob_hash, blob_size)` for every content version (create, update, restore: a `delete_item` version has no serial or blob, and `current_version` counts it).
- `named[log]`: for every tracked log (below), the greatest `seq` named so far. It never decreases.

For state digests (00 section 11, rule 8), `VA` is encoded as `VaultAccessState`:

```
struct { u32 version; Hash vk_commit; } VaultKeyVersionState;

struct {
    Id                     grant_id;
    u32                    revision;        // newest embedded; 1 for the root grant
    Hash                   revision_hash;   // its StatementHash; the genesis entry hash for the root grant
    Id                     org_id;
    GrantScope             scope;           // 04 section 2.1
    GrantRecipient         recipient;
    u16                    permission;
    bool                   reshare;
    set<DeviceKeyRef; 16>  devices;
    optional<Timestamp>    expires_at;
    u32                    key_version;
    optional<Id>           authority;
    set<Id; 65536>         signers;         // users who signed any embedded revision
    u16                    state;           // 0x0001 active, 0x0002 conflicted, 0x0003 ended
} VaultGrantState;

struct { u32 ik_serial; u32 vk_version; Hash ik_commit; Hash entry_hash; } IkSerialState;
struct { u64 item_version; u32 ik_serial; Hash entry_hash; Hash blob_hash; u32 blob_size; } ItemVersionState;   // content versions only

struct {
    Id                                 item_id;
    bool                               live;             // false: deleted
    u64                                current_version;
    bool                               rekey_required;
    set<IkSerialState; 1048576>        serials;
    set<ItemVersionState; 1048576>     versions;
} VaultItemState;

struct { u16 log_kind; Id log_id; u64 seq; } NamedHeadState;   // named[log]

struct {
    VaultOwner                          owner;
    SuiteId                             suite;
    u32                                 vk_version;
    set<VaultKeyVersionState; 1048576>  vk_commits;
    optional<u32>                       owner_wrap_generation;   // personal vaults
    bool                                needs_rotation;
    u32                                 metadata_version;
    set<VaultGrantState; 1048576>       grants;
    set<VaultItemState; 1048576>        items;
    set<NamedHeadState; 1048576>        named;
} VaultAccessState;
```

**Permissions** of signer user `U` at entry `E`:

| Permission | Comes from |
|---|---|
| manage | In a personal vault, being the owner. In an organization vault, being 04's Manager: the root holder through the root grant, or a user covered by a vault-level edit grant with `reshare = true` (04 section 1.3; DEP-4) |
| edit | A vault-level edit grant |
| read | A vault-level view or fill-only grant |

An item-level grant gives no right to write anything into the log except `access_change` and a fence notice: no grant gives edit for a single item (04 C-7; M4-03).

A grant covers `U` if it names `U`, or a group with `U` as a member in the roster at `A(E)`, it is active in `VA`, and, if device-bound, it names the signing device. In organization vaults, and for a personal-vault write that a grant authorizes, three more conditions hold at `A(E)` in the roster of the owner or of the grant's `org_id`: `U` is an active member, the signing device is org-eligible (03 section 1.3), and 04's role rules allow `U`'s roles that permission.

**Derived exposure rules.** At each entry `E`, before authorization, these rules run on a working copy of `VA`. The heads `E` names include those named by a statement it embeds. The **tracked logs** are the rosters in `R(E)` (2.8) and of an embedded grant's `org_id`, and the device lists of the owner (personal vault), of `E`'s signer, of the signer and recipient of a statement `E` embeds, of each subject of a notice, and of every user that a grant in `VA` covers. For each tracked log `L` with a named head `h`:

1. If `named[L]` is unset, `named[L] = h.seq`, and no rule runs.
2. If `h.seq > named[L]`, the rules look at the entries of `L` after `named[L]` up to and including `h`; then `named[L] = h.seq`.
3. Otherwise nothing changes.

Rosters are processed first. Then, for each tracked device list, the newest head of it that a tracked roster names anywhere up to `named[roster]` (in any entry's `observed_heads`, such as a `device_list_notice`) also counts as named by `E`. This is **transitive fencing**: a device removed at that head is fenced in this vault log, although no vault entry named its list (2.11). The verifier MUST have verified each tracked log up to `named[L]`; until then `E` is `Pending`.

| Id | Vault | Condition | Effect |
|---|---|---|---|
| X-1 | Organization | In the roster, a user with vault-level access stops being an active member, or a group with vault-level access is deleted | Their grants end; `needs_rotation = true` |
| X-2 | Organization | A group with vault-level access loses a member. Or the device list of a user with vault-level access, directly or through a group, gains `remove_device`, `recovery_reset`, or an entry whose account-key generation has reason manual: the events for which 01 section 3.4, step 14, hands shared keys to 04 (device_removed, recovered, manual), as in 03 section 3.3's exposure marking | `needs_rotation = true` |
| X-3 | Personal | The owner's device list gains any of: `remove_device`, `recovery_reset`, `replace_recovery_kit`, or an account-key generation with an exposure reason (01 section 3.6, rule 1) | `needs_rotation = true` |
| X-4 | Organization | The X-1 or X-2 condition, for a user who holds only item-level grants | Those items: `rekey_required = true` |
| X-5 | Personal | In the roster of a grant's `org_id`, the recipient of an item-level grant stops being an active member; or the recipient's device list gains an event listed in X-2 | Those items: `rekey_required = true` |

A password change (account-key generation with reason registration_changed) ends no one's access and triggers none of these rules.

**Authorization** (00 section 7.4, step 9; failures are `Unauthorized`):

| Entry | Personal vault | Organization vault |
|---|---|---|
| `genesis` | A device of the signer that is active at the head of the signer's list the genesis names (3.4 then checks that the signer is the owner) | Family: Organizer or Adult. Business: Owner, Admin or Vault manager. Org-eligible device |
| `create_item`, `delete_item`, `restore_item` | Owner | edit or manage |
| `update_item` | Owner | edit or manage |
| `rotate_vault_key` | Owner | manage; or edit while `needs_rotation` |
| `rewrap_vault_key` | Owner | Never |
| `rename_vault` | Owner | manage |
| `access_change` | Owner, any access holder, or the embedded statement's signer | Any access holder, or the embedded statement's signer |
| Fence `notice` | Owner or any access holder | Any access holder |
| Grant-expiry `notice` | A signer that could revoke every listed grant, judged as for an embedded revocation (EM-4, 3.4) with the notice's own heads | Same |

Embedding confers nothing: an embedded statement carries its own authority, checked in 3.4. Fence notices confer nothing either.

**Reason for the signature.** `VK` is symmetric, and every reader holds it, including view-only and fill-only members and members removed later. AEAD proves only that a key holder made a ciphertext. The device signature, checked against `VA` and the roster at the entry's own position, proves which device wrote it and that the device had edit rights then. The chain fixes order and completeness (plan section 3.3).

### 2.10 Local cache key

```
CK    = Random(32)                                      // cache key, one per (user, device)
inner = AeadSeal("arg/S1/aead/cache-key", AWK_n,
          Encode(WrapContext{0x000E, KeyRef{0x0021, CacheKeyRef{u, d}},
                                     KeyRef{0x0001, AccountKeyRef{u, n}}}), CK)                // 32 → 48
outer = HpkeSeal("arg/S1/hpke/cache-key-to-device", DK_enc.pk,
          Encode(WrapContext{0x000F, KeyRef{0x0021, CacheKeyRef{u, d}},
                                     KeyRef{0x0003, DeviceKeyRef{u, d, KeyHash(0x0002, DK_enc.pk)}}}),
          Encode(inner))                                                                       // 76 → 92

struct { u16 format; CacheKeyRef ref; u32 generation; HpkeBox outer; } CacheKeyFile;
    // format 0x0001; outer ciphertext M = 92; generation ≥ 1 (0 names no AWK, so opening fails);
    // stored beside the database; never sent anywhere
```

This has the account key's own shape (01 section 2.4, kinds `0x0001` and `0x0002`): an AEAD layer that needs an unlocked account, sealed by HPKE to the chip-held `DK_enc`. Opening the cache needs two things. The first is `AK_n`, which needs the password and the server, or local unlock (02). The second is this device's chip.

**Reason for a random `CK`** instead of the foreseen `arg/S1/kdf/cache-key`: a key derived from `AK_n` alone could be recomputed by every device of the user, by a designee and by a Recovery Kit holder. A copied database would then open without this chip, against requirement 4.

### 2.11 Statement-type rules for `0x0008` (00 section 1.5, item 2)

| Item | Rule |
|---|---|
| Required `observed_heads` | The signer's device-list head. Organization vault: also the roster head of `owner_id`. Personal vault, item entry: also the roster head of each organization in `R(E)` (2.8). `notice`: also each subject's device-list head. Missing: `Malformed` |
| Authorization | 2.9, in the state of 00 section 8.6, rule 1 (vault log) and rule 2 (device lists, rosters), with every other log taken at `named[L]` after the derived-exposure step (2.9). That state also counts the heads of an embedded statement and, through transitive fencing, the device-list heads that a tracked roster names, so it is never older than rule 2 alone gives |
| Stale signer | Default: each entry is judged at its position, made stricter by transitive fencing (2.9). An embedded grant (`0x0005`) is judged the same way, with its signer at `A(E)` (EM-3, 3.4), so a backdated grant gains nothing. **Override** for embedded revocations (`0x0006`): they are judged at the heads they name, as with 03's embedded acceptances, within 04 section 2.9's bound, so the rule they relied on must still hold at `A(E)` (EM-4, 3.4). Fencing obligations: 3.15 |
| Replay, supersession | Unique chain position. Re-delivery is harmless. For an item, the entry latest in chain order is current ("later wins", 00 section 9); earlier versions are history |

## 3. Procedures

### 3.1 Creating a vault (creating device)

1. Organization vault: check the role rule (2.9) and `Fresh`. Otherwise refuse (`Unauthorized`, `Stale`).
2. Generate `vault_id = Random(16)` and `VK_1 = Random(32)`, and for an organization vault `root_grant_id = Random(16)`. Compute `vk_commit`. Seal the metadata (`metadata_version = 1`).
3. Personal vault: compute `owner_wrap` under `AWK_n` of the current generation. While a removal is not covered by a generation, the device creates none (`RotationPending`): the removed device may know `AK_n`.
4. Sign the genesis with `chain = {0x0003, vault_id, 0, zeros(32)}` and the heads of 2.11. Pin it as the anchor, then push it (3.6). If no answer comes, the device asks for the log: if it begins with this genesis, the vault exists.
5. Organization vault, after commit: seal `VK_1` to the creator through 04 (kind `0x0009` with `grant_id = root_grant_id`), so its other devices can open the vault.

### 3.2 Writing an item (writing device)

1. Pull (3.5). The device MUST hold the current `AK_n` (01 section 3.2, step 12) and the current `VK`.
2. Check against `VA` and refuse locally on failure: authorization; `needs_rotation` false (`RotationPending`); item state; supported schema.
3. A fresh `IK` with the next serial is REQUIRED in four cases: on create; when `rekey_required` is set; when the IK's `vk_version` is below `VA.vk_version`; or when the device chooses one. Otherwise the device MAY keep the current `IK`.
4. Set `item_version = current + 1` and `base_version` to the version the user edited. Pad and seal (2.3, 2.4). Compute `blob_hash` and `blob_size`, plus `ik_wrap` and `ik_commit` for a fresh key.
5. Sign (00 section 7.3), verify locally, and push the entry with its blob (3.6).

`delete_item` follows steps 1, 2 and 5. If its `base_version` is below the current version, the client MUST ask the user first, because newer content would be deleted unseen.

### 3.3 Reading an item (reading device, after 3.4 has committed the entries)

| Step | Check | On failure |
|---|---|---|
| 1 | The version to read from `VA`: the current one, or an older one from history (3.9); a deleted item is shown as deleted | — |
| 2 | Get `VK_w`, where `w` is the `vk_version` that `VA` records for that version's IK serial. Personal vault: open the newest `owner_wrap` (01 section 3.9, rule 3; older generations by 01 section 3.3). Organization vault: open a 04 seal of a version `≥ w`. Check `vk_commit`, then walk the chain down to `w`, checking `vk_commit` at each step | `WrongRecipient`, `DecryptFailed`, `VaultKeyMismatch`: stop, keep the evidence, alert the user |
| 3 | Open the `ik_wrap` of the entry that introduced that version's serial, with its context rebuilt from `VA`. The result is 32 bytes. Check `ik_commit`. An item-only grantee checks the `IK` from its 04 seal the same way | `DecryptFailed`, `Malformed`, `ItemKeyMismatch`: stop, alert |
| 4 | Take the blob from the cache or the server. Check `len(ciphertext) = blob_size` and `CiphertextHash = blob_hash` | `HashMismatch`: refetch once, then report `integrity`. Absent: `BlobMissing` (current version) or `HistoryPurged` (older, 3.9) |
| 5 | `AeadOpen("arg/S1/aead/item", IK, Encode(ItemAeadContext from VA), box)` | `DecryptFailed`: report `integrity` (00 section 10.3) |
| 6 | Unpad (2.3); decode strictly | `BadPadding`, `Malformed`; `UnsupportedSchema`: read-only |
| 7 | Zeroize `IK` (01 section 3.10) | — |

### 3.4 Verifying vault-log entries (any verifier)

Steps 1 to 8 of 00 section 7.4 run as written, with type `0x0008`, `chain.log_kind = 0x0003`, `log_id = vault_id`, and the suite pinned by the genesis. The first failure stops the log at its last valid entry. Then, in order:

1. **Heads:** those 2.11 requires are present (`Malformed`).
2. **Derived exposure:** apply 2.9 (tracked logs, transitive fencing, X-1 to X-5) to a working copy of `VA`.
3. **Authorization:** the table in 2.9, against that copy (`Unauthorized`).
4. **Payload:**

| Entry | Checks, in order | Errors |
|---|---|---|
| `genesis` | `seq = 0`. Personal: `owner = {0x0001, signer_user_id}`; `owner_wrap` present, passing 01 section 2.5 checks 1 and 2, for `VaultKeyRef{vault_id, 1}`, under the owner's current generation at the named head; `root_grant_id` absent. Organization: `owner_id` = the named roster's `log_id`; `owner_wrap` absent; `root_grant_id` present. Metadata length = bucket + 16 | `Malformed`, `WrongRecipient` |
| `create_item` | `item_id` unused in this vault; `item_version = 1`; `base_version = 0`; `ik_serial = 1`; `new_key` present | `Duplicate`, `VersionMismatch` |
| `update_item`, `restore_item` | Item live (update) or deleted (restore); `item_version = current + 1`; `1 ≤ base_version ≤ current` | `ItemStateInvalid`, `VersionMismatch` |
| `create_item`, `update_item`, `restore_item` | `needs_rotation` false. A present `new_key` has `vk_version = VA.vk_version` and a 48-byte `ik_wrap` ciphertext. `blob_size − 16` is an item bucket | `RotationPending`, `VersionMismatch`, `Malformed` |
| `update_item`, `restore_item` (key choice) | Either the current serial with `new_key` absent, allowed only if `rekey_required` is false and the IK's `vk_version = VA.vk_version`; or the current serial + 1 with `new_key` present | `RekeyRequired`, `VersionMismatch` |
| `delete_item` | Item live; `item_version = current + 1`; `1 ≤ base_version ≤ current` | `ItemStateInvalid`, `VersionMismatch` |
| `rotate_vault_key` | `vk_version = current + 1`; 48-byte `chain_wrap`. Personal: `owner_wrap` for the new version under the owner's current generation. Organization: absent | `VersionMismatch`, `Malformed` |
| `rewrap_vault_key` | Personal vault; current version; generation is the owner's current one and above `owner_wrap_generation` | `Unauthorized`, `VersionMismatch` |
| `rename_vault` | `metadata_version = current + 1`; `needs_rotation` false; length = metadata bucket + 16 | `VersionMismatch`, `RotationPending` |
| `access_change` | EM-1 to EM-4, below | 00 and 04 codes, `Duplicate`, `InvalidGrantEnd` |
| `notice` | Fence (`0x0001`): `subjects` non-empty and `ended_grants` empty. Grant expiry (`0x0002`): every listed `grant_id` is active in `VA`, and the `expires_at` of its newest embedded revision is at most `created_at` | `Malformed`, `InvalidGrantEnd` |

5. **Effects:**
   - Item entries update the item and record the version with its `ik_serial`. A `new_key` records the serial with its `vk_version`, `ik_commit` and entry hash, and clears `rekey_required`.
   - A rotation increments `vk_version` and clears `needs_rotation`.
   - An embedded grant adds its `grant_id`, replaces the stored revision, or marks the grant conflicted (EM-3). A revision that drops a named device sets that item's `rekey_required`. An embedded revocation ends the `grant_id`, every revision included. Ending a vault-level grant sets `needs_rotation`, and ending an item-level grant sets that item's `rekey_required`. A grant-expiry notice ends its listed grants the same way.
6. **Commit** the entry and the new `VA` atomically (00 section 7.4, step 11). Keys and blobs are opened only afterwards (3.3).

**Embedded statements** (`access_change`, step 4). Each check depends only on this log and on the heads that `E` and the statement name, never on time or on statements held outside the log, so replay stays deterministic (03 section 3.1).

- **EM-1.** The statement is type `0x0005` or `0x0006`, passes 00 section 7.4 steps 1 to 8 and decodes strictly (for a grant, 04 R-2 with C-1 to C-7). An earlier stand-alone acceptance of it is not a failure. The vault-log head it names is at most `seq − 1`. A grant's object is this vault or an item in it; a personal vault takes item-level grants only.
- **EM-2.** Not checked: GV-1, GV-2, GV-10, R-3, R-4, R-7, the local-clock part of 04 section 2.8, rule 1, and the clock part of the liveness GA-2 asks of the authority grant. Revocation and expiry reach `VA` only through embedded revocations and notices.
- **EM-3. Grant.** GV-3 to GV-6, GV-8, GV-9, GA-1 and GA-3 hold with every log of the grant's authorization state (04 section 2.9) taken at `A(E)` (2.11), not at the heads the grant names. GA-2 holds with the authority grant active in `VA`, so an authority grant is embedded before its delegates. GA-4 holds for revision 1 against `VA` as it stood just before `E`: the root grant is not active and no user holds manage; the signer's role is taken at `A(E)`. A later revision needs only a signer who is a business Owner or family Organizer. A `0x0005` whose `grant_id` equals `root_grant_id` is `InvalidGrant` (04 GV-9), and no grant's `authority` names `root_grant_id`. Against `VA` (04 R-5): a second revision 1 of a `grant_id` is `Duplicate` (04 section 2.2, rule 1). A higher `revision` keeps the fields that 04 section 2.2, rule 2, fixes and a `key_version` that is not lower (`InvalidGrant`, `RolledBack`). An equal revision above 1 with another `StatementHash` and the same fixed fields is accepted and marks the grant conflicted: neither revision covers anyone until a higher one is embedded (04 section 2.2, rule 3). An ended `grant_id` is `Revoked`. A statement already embedded in this log, or a lower revision, is `Duplicate`.
- **EM-4. Revocation.** `VA` holds `grant_id`, and `last_revision` is a revision of it embedded earlier in this log, or the genesis entry hash for the root grant (04 section 2.3); otherwise `InvalidGrantEnd`. For the root grant only RA-2 and RA-5 apply (04 section 2.10, item 4). An ended `grant_id` is `Duplicate`. RA-1, RA-2, RA-4 and RA-5 hold at the heads the revocation names; RA-1 counts the signers of revisions embedded in this log. RA-3 holds with the signer's manage in `VA` as it stood at the vault-log head the revocation names. Within 04 section 2.9's bound, the revocation's roster head, and its signer's device-list head where `last_revision` names that list, are at or after the heads `last_revision` names; and at `A(E)` the signing device is active and the signer still meets the rule it relied on (`Unauthorized`). The revocation ends every revision, whichever one `last_revision` names (04 section 2.2, rule 4).

### 3.5 Pull (client)

1. **Anchor and starting head.** The anchor comes from the device's own genesis (3.1); for a personal vault that another device of the owner created, from 3.16; or from the grant or seal that gave access (DEP-5; 00 section 8.3), whose named vault-log head authenticates the genesis through the chain. A new member starts at least at that head. Newer heads come from the server (plan section 2, residual risk 8).
2. Send `(vault_id, pinned seq, pinned entry hash)`. Receive the later entries and the server's head.
3. A response that does not extend the pinned head is `RolledBack` or `Fork` (00 section 8.3). Retry, and warn the user if it persists.
4. Verify the entries in order (3.4). On `Pending`, verify the named log (00 section 8.5), then resume. In a personal vault that log is the owner's device list, so the device refreshes it and pulls again. If the log is still held, 03 section 3.4 applies.
5. Fetch the current-version blobs of all live items that the cache lacks. Fetch whole vaults, never one item at the moment of use (5.3). Verify each blob (3.3, step 4) before storing it. An item whose blob the server leaves out is `BlobMissing`: the client hides it, tells the user, and asks for it again at every pull. The other items stay usable, and the vault still opens and syncs.

Entries accepted before a pull breaks off take effect: items show their newest accepted content, and queued writes are rebased over it (3.7). A held log does not stop an unlock; the vault opens at its last accepted entry.

A push notification carries only `(vault_id, seq)`, and only prompts a pull.

### 3.6 Push and compare-and-swap (client)

1. Pull. Build the entries on the pinned head. A content write to an organization vault, or to a personal-vault item with a grant in organization `O` active in `VA`, MUST NOT be sent while that organization is not `Fresh`; it stays queued (3.8).
2. Submit at most 256 entries in chain order with their blobs, as one batch that is accepted or refused whole.
3. `accepted`: commit locally.
4. `conflict`: verify and commit the returned entries, rebase (3.7), and sign again with new counters and `chain.prev`. Never resend the old bytes (03 section 3.5, step 5).
5. `rejected`: keep the operations queued, and report only `integrity` or `unsupported` (00 section 10.3).
6. No answer: keep the operations queued. The server may have stored them. After the next pull, a queued write whose `blob_hash` an accepted version of its item already has leaves the queue, and so does a queued delete of an item that is deleted. Nothing is written twice.

The server side is 4.2.

### 3.7 Conflicts and rebase

Verifiers never reject an entry for conflicting. The last write in chain order is current, and earlier versions stay in history (plan section 4). A write whose `base_version` is below the version current at its position is a **conflicting write**. Clients mark such an item until the user dismisses the mark. The mark blocks nothing. The device stores the version at which it was dismissed, so only a newer conflicting write brings it back.

**Rebasing device**, for each queued operation in order:

| Local operation | What arrived first | Action |
|---|---|---|
| Update | Update of the item | Re-encrypt as `current + 1` with the same `base_version`; push as a conflicting write. If the arrived update changed a secret field (2.2) that the local edit did not, as a rotation-queue write does (04 section 3.12), the client MUST ask the user or carry that field into the rebased version, so a rotated password is never silently reverted. Otherwise the client MAY offer a field merge, written as an ordinary update |
| Update | Delete of the item | Never revive automatically. Ask the user; to keep the edit, push `restore_item` with the local content |
| Delete | Update of the item | Ask the user (3.2); push the delete only on confirmation |
| Content write | Rotation or `rekey_required` | Re-key under the new `VK`, or hold with `RekeyRequired` |
| Content write | `needs_rotation` | Rotate first if allowed (3.10); otherwise hold with `RotationPending` |
| Any | The signer has lost authorization | Drop it and tell the user |

Rebasing always re-encrypts, because `item_version` is in the AEAD context.

**Several queued writes of one item** form a chain, each built on the one before it:

1. The table's first row compares the arrived update with the content the chain started from: the committed version before its first write (that write's queued `item_version − 1`), not its `base_version`. The queued content already carries that version's secrets.
2. Once something arrived, a later write whose `base_version` is one of the chain's own numbers takes the first write's `base_version`, because those numbers now belong to other writes.
3. While one write waits, for the user or for a key, the later ones wait too.
4. The rebuilt chain is stored in one step, so an interruption leaves the queue as it was.

### 3.8 Offline edits

1. A device unlocked without a session (local unlock within `W`, 02 section 3.9, or quick unlock, 02 section 3.10) reads the cache and MAY edit. It has no session and cannot push.
2. Each edit is queued in the cache as the operation, `item_id`, `base_version`, and the ciphertext sealed under the item's `IK` for the expected version. No plaintext is stored. Signing happens at push time; statements signed earlier are discarded on conflict.
3. After the next online unlock: pull, rebase, push.
4. Some devices MUST NOT queue content writes to the affected vaults: a device that is behind (01 section 3.2, step 12), or one that knows of an uncovered exposure (01 section 3.5, rule 4).

### 3.9 History retention

| Object | Server | Client |
|---|---|---|
| Log entries | Kept for the vault's life; never modified, reordered or deleted singly | Kept for replay |
| Current-version blob | MUST keep | Absent: `BlobMissing` (`integrity`) |
| Older blobs | SHOULD keep the 32 newest versions per item | Absent beyond that: `HistoryPurged`, which is not an integrity failure |
| Blobs of a tombstoned item | Kept for 30 days, then MAY purge | After that, restore works only from a cached copy |

An editor MAY ask the server to purge a tombstoned item's blobs early, for erasure requests. The entries stay; they hold only hashes, sizes and wrapped keys.

### 3.10 Vault-key rotation

**When:**

| Trigger | Personal vault | Organization vault |
|---|---|---|
| Owner's device removed, recovery, kit replaced, suspected compromise | MUST (X-3; 01 section 3.6) | — |
| A member with access is removed from the organization | — | MUST (X-1) |
| A group with access loses a member; a user with access loses a device, is recovered, or rotates `AK` for reason manual | — | MUST (X-2) |
| A vault-level grant is revoked or expires | — | MUST (3.4, effects) |
| An item-level grant is revoked or expires | Re-key that item on its next write | Same |
| An item-level grantee leaves the organization, or its list gains an X-2 event | Re-key that item on its next write (X-5) | Same (X-4) |
| Owner's password change | `rewrap_vault_key` only (3.11) | — |
| Schedule or user choice | MAY | MAY |

**Rotating device:**

1. Pull the vault log, the roster and the members' lists. If the organization is not `Fresh`, refresh and warn, but proceed: rotation is never blocked (03 section 3.7.4).
2. If the device's own `AK` exposure is not yet covered, create generation `n+1` first (01 section 3.4).
3. Generate `VK_(v+1) = Random(32)`, and compute `vk_commit` and `chain_wrap`. Personal vault: also compute `owner_wrap` under the current `AWK_n`.
4. Push `rotate_vault_key`, after the revocations 3.15 requires, alone or batched with them and with re-keys.
5. On losing a race for `v+1`: zeroize the local key, which no one has received, because step 6 follows commit. Adopt the winner. Rotate again only if the winner's position does not cover the exposure (00 section 8.6, fencing).
6. Organization vault, after commit: seal `VK_(v+1)` through 04 to every remaining user and group. Seal to a group marked `needs_rotation`, or unkeyed, only after one of its members keys it (04 section 3.9). A seal to a user whose device list holds an exposure event that no generation covers waits for the covering generation (03 section 3.7.4, third sender check).
7. Pass the credentials the departed party could read to 04's rotation queue.

**Lazy and eager rules** (01 section 3.9):

1. **Lazy: no re-wrap of item keys.** Old `ik_wrap`s stay under old versions and are reached through the chain. Re-wrapping protects nothing that the departed party did not already hold ("delivered means assume known").
2. **Eager: re-key on the next write.** Keeping an `IK` is valid only while its wrap is under the current version (3.4). So after a rotation, each item's next content write uses a fresh `IK`.
3. **When items must be re-encrypted:** on their next write after a rotation or after `rekey_required`. This includes the new version that a credential change from the rotation queue writes. Old versions are never re-encrypted.
4. A rotating device MAY re-key at once.
5. While `needs_rotation` is set, content writes are invalid for every verifier. From the first entry that names an exposure, directly or through the roster (2.9), a removed party cannot read new content, even with the server's help; before it, 5.5 item 3 applies.

### 3.11 Personal vault keys after an account-key generation

1. If the reason is an exposure (01 section 3.6, rule 1), rotate every personal vault key (3.10) under `AWK_(n+1)`.
2. Otherwise, append `rewrap_vault_key` (01 section 3.4, step 8).
3. Both entries follow the commit of the device-list entry and name its head, which fences removed devices.
4. An operation can stop between the device-list entry and these entries, or between a removal and its fence (3.15). Any device of the owner then finishes it at its next online unlock or sync, once it holds the current `AK_n` and a generation covers every exposure (01 section 3.5, rule 3): it appends the missing fence, then the rotation, or the re-wrap if no rotation is due. This needs no password. An exposure that no generation covers comes first, and does need one (3.10, step 2).

Personal `VK` wraps travel only in the vault log: 01 sections 2.4 and 2.7 carry kind `0x0006` only there, never in a key-wrap statement.

### 3.12 Moving an item between vaults (moving device)

1. Check create rights in the target vault and delete rights in the source.
2. Moving into an organization vault shares the item with its readers, so `Fresh` is required. Moving to fewer readers removes no knowledge, so the client SHOULD offer the rotation queue.
3. Create the item in the target: new `item_id`, `ik_serial = 1`, a fresh `IK` under the target's `VK`, and `moved_from` inside the encrypted record.
4. After the target entry commits, append `delete_item` in the source. The move is not atomic: a failure between the two steps leaves a copy, never a loss.
5. History stays in the source. The server can link the create and delete by timing.

### 3.13 Local cache

**Configuration:**

1. Open one SQLite database per (user, device), built from the bundled source (`rusqlite =0.42.0`, feature `bundled`; M-08). It has one table, `records`, keyed by `(table, key)`. The database file itself is not encrypted.
2. Seal every value under `CK`, with a new random nonce at each write:

   ```
   struct { CacheKeyRef ref; u16 table; bytes<256> key; } CacheRecordContext;
   value_box = AeadSeal("arg/S1/aead/cache-record", CK, Encode(CacheRecordContext), value)
   ```

   The row stores the box's nonce followed by its ciphertext. The context binds the value to this cache key, its table and its key, so a value moved to another row, table or device fails to open.
3. Keys are not secret. They are log kinds and ids, sequence numbers, counters, and statement and ciphertext hashes, all of which the server also holds. No key holds item plaintext, a title or a URL.
4. Set `PRAGMA temp_store = MEMORY` and `PRAGMA secure_delete = ON`, and use no FTS tables.
5. Not protected: someone who can write the file can delete rows, or put back older values of a row from a copy of the same database (section 5.5, item 5).

Reason (M-08, which replaced SQLCipher on 2026-12-10): SQLCipher needed OpenSSL on Windows and Linux and used AES-CBC and HMAC-SHA512 outside ARG-S1. Sealing each value with the suite's own AEAD needs neither, and keeps the property that matters: without `CK`, which only this device's chip and the account key open, no value opens.

**What it stores:**

| Stored (exact verified bytes) | Never stored |
|---|---|
| Entries of followed logs; anchors; pinned heads; entry hashes per `seq` (00 section 8.3) | Item plaintext, titles, URLs, a search index: these are built in memory at unlock and zeroized at lock |
| Its own next counter; `(key hash, counter, StatementHash)` per accepted statement; apart from those, the own-signature record: every `(counter, StatementHash)` this device signed | `AK`, `AWK`, `VK`, `IK`, `CK`, `KEK_mp`, private keys |
| Grants, revocations, key-wrap statements, checkpoints, fork evidence | The local-unlock record (02 keeps it outside); the vault pins (3.16), which must outlive the cache |
| The `AccountKeyWraps` of the user's own list, each checked against its record (01 sections 2.6, 3.3); fill reports that wait to be sent, and those received (04 section 3.14) | Attestation evidence of any device |
| Blobs within retention; queued operations (3.8); held logs with their times (03 section 3.4); the versions at which conflict marks were dismissed (3.7) | |

**Opening** (after unlock):

1. Read `CacheKeyFile`. Check `format`, and that `ref` is this user and device. Failure: `WrongRecipient`; go on as after a failure in step 2. Then check `generation ≤` the current generation (01 section 2.3, rule 2). Failure: `RolledBack`, because the server served an older account-key generation than the one this device last used. The unlock ends and changes nothing: building a new cache would delete the pins that show the rollback. After a local or quick unlock, which reads no served state, the same check gives `LocalRecordInvalid` (02 section 3.9, step 6).
2. Run `HpkeOpen` whose key agreement with `DK_enc` runs inside the chip (00 section 2.3, item 4; 07); the result decodes as a 48-byte `AeadBox`. Then run `AeadOpen` with `AWK_generation`, through 01 section 3.3 if the generation is older; the result is 32 bytes. The links of that walk come from the server, because this cache is still closed. If one is missing or is not the one its record names (`BlobMissing`, `HashMismatch`), the unlock ends with that code and changes nothing: the cache is sound, and building a new one would let the server make this device forget its pins and its queued edits (01 section 3.3, "A missing wrap"). Failure (`DecryptFailed`, `Malformed`): build a new cache from the server, and tell the user that queued edits are lost and that rollback protection restarts from the server's view, as for a new device (plan section 2, residual risk 8). The vault pins of 3.16 stay, so the new cache takes back only the vaults this device had. Statements under this device's key that the rebuild fetches enter the own-signature record without an alert. Before its next signature, the device sets its counter 2³² above the floor of 00 section 7.5, rule 2, so a statement the server withheld is not reused.
3. Key the database, then zeroize the local copy of `CK`.
4. If `generation` is older than current, rewrite the file under the current `AWK`: write a temporary file, sync it, rename it.
5. After the pull that precedes any signature (3.2, step 1), apply the counter floor (00 section 7.5, rule 2). Otherwise a database restored from a copy would reuse counters.

**Own-signature check.** A device writes each `(counter, StatementHash)` it signs to its own-signature record in the same persist step as the counter, before the signature leaves the core (00 section 7.5, rule 2). When it commits a statement signed with its own `DK_sig` (00 section 7.4, step 11) that is missing from that record, it MUST alert the user that its key signed a statement this copy did not make (a clone or a restored database), and offer to remove the device. The user MAY dismiss the alert after a known restore (5.5, item 5). Step 5 alone hides a clone that pulls before it signs, because both copies then use fresh counters and never reuse one.

**Lock:** close the database at every lock trigger (01 section 3.10, Z-5).

**Offline behaviour:**

| State | Behaviour |
|---|---|
| Locked | Database closed; nothing readable |
| Online unlock | Normal sync |
| Local unlock within `W` | The cache is readable; edits are queued; no push |
| `W` passed | Local unlock is refused (02); the cache stays closed until an online unlock |

**Wipe on revocation, where possible.** It runs when the device verifies its own removal (02 section 3.2, C5; 06) or when the user asks. In order:

1. Zeroize keys in memory and close the database.
2. Overwrite and delete `CacheKeyFile`; delete the local-unlock record.
3. Have the chip delete `DK_enc` and `DK_sig`, and the local-unlock protector `LK` and quick-unlock key `BK` (02 sections 2.7 and 2.8; 06 section 3.14; 07). This is a crypto-erase only against other machines (07 section 3.13). On this machine, copies of these key files restored from a backup, or recovered from the disk (an SSD may keep deleted files), load again: TPM key files until the TPM is cleared, Secure Enclave blobs possibly indefinitely [unverified]. They open any copy of `CacheKeyFile` that also survives, given `AK_n` of that copy's generation (2.10).
4. Delete the database, WAL and SHM files.

On losing access to one vault, delete that vault's blobs, entries, grants, revocations, key-wrap statements and queued operations in one transaction. A device that never reconnects keeps its cache (plan section 2, residual risk 9).

### 3.14 Attachments (later; outline only)

1. The file details (name, type, size, file key `FK`, manifest hash) go inside a future item schema. Grants and moves then cover attachments.
2. `FK = Random(32)` per file version. The file is padded with Padmé and split into 64 KiB chunks. Each chunk is `AeadSeal(<label assigned later>, FK, Encode({vault_id, item_id, attachment_id, file_version, index, is_last}), chunk)`. The index and last-chunk flag stop reordering and truncation, the goal of STREAM. The age format uses a STREAM variant with 64 KiB ChaCha20-Poly1305 chunks.
3. Chunks go to object storage, keyed by `CiphertextHash`. The manifest hash inside the item record ties the file to the signed `blob_hash`.

### 3.15 Fences and grant ends in vault logs

These rules meet 00 section 8.6 ("Fencing"): the first write to a vault log after a removal names the head that contains it.

1. **Remover.** After `U`'s device list gains `remove_device` or `recovery_reset`, the device that appended it (for a reset, the new device, 06 section 3.10; after a self-removal, the next device of `U` to come online) MUST, in the same operation and before anything else to these vaults, append a fence notice (`subjects = {U}`, naming that head of `U`'s list) to every personal vault of `U` it has adopted (3.16), and to every vault where `U` holds edit or manage. This needs no password, so it does not wait for the rotation of 3.11 (06 section 3.5, step 1). Each removal gets its own fence, also while an earlier one still waits for its rotation, because `needs_rotation` does not say which removals the log names. A fence needs no vault key either: a device that cannot open the current `VK`, because another device rotated it after this one was unlocked, still appends it.
2. **Other writers.** A device that has verified such an entry for a user `U` who owns the vault or holds a grant in `VA`, and is about to append to that vault log while no entry names the removal, directly or through the roster (2.9), MUST first append a fence notice for `U`, in the same batch or earlier. In an organization vault, any entry that names a roster head holding the `device_list_notice` already fences. A device never fences an unconfirmed vault (3.16).
3. **Grant ends.** A device that handles the end of a grant still active in `VA`, whether revoked, expired or ended unreissued after its signer lost authority (04 sections 3.8, 3.10 and 3.13, item 3), MUST first embed its revocation (`access_change`; for a grant ended unreissued, a device of a Manager (04 section 1.3) signs one with reason `0x0004` or `0x0006`, 04 sections 2.3, 3.13) or a grant-expiry notice, in the batch of the rotation or re-key or earlier. Until one is embedded, the grant keeps its write authority in `VA` (04 section 3.1).

### 3.16 Adopting a personal vault (device of the owner)

A device of user `U` pins the anchor of a personal vault of `U` that it did not create (00 section 8.3, rule 5) only in these cases. Otherwise it ignores the vault and does not display it.

1. A verified enrollment handover lists the vault's head (06 section 2.5).
2. The genesis passes 3.4, and its signer is active at this device's pinned head of `U`'s list.
3. The genesis passes 3.4, its signer is removed at that pinned head, and a later entry of the log, signed by a device active there, names a head of `U`'s list that contains the removal (3.15, item 1, or a rotation, 3.11).
4. The device was added by `recovery_reset` and has no other source. It adopts the vaults the server lists whose genesis passes 3.4, after showing them to the user, then rotates them (3.11). This trusts the server as plan section 2, residual risk 8, accepts. It does so once. If the server lists a vault only later, and the reset or an earlier entry removed its genesis signer, the device adopts it as unconfirmed (below).

**Several vaults.** A user may own any number of personal vaults up to 256. Everything in this section holds for each of them by itself: its source, its pin, whether it is confirmed, its fences and its held state. What is wrong with one vault closes that vault, is shown with its name, and leaves the others alone. In particular:

- A vault that the user creates later reaches their other devices under case 2, and a device that is enrolled later under case 1. The handover lists only vaults that the approving device holds as confirmed.
- The vault created at sign-up (01 section 3.1, step 10) is the **first vault**. Logins go there unless the user picks another one, and the item that holds the names of devices (2.2, rule 8) counts only there. Every device finds it in the same way: among the confirmed vaults, the one whose genesis names the lowest head of `U`'s list, then the one with the lowest `created_at`, then the one with the lowest id.
- A vault that the server leaves out is not missed by a device that never saw it. A device that holds a pin of it reports it as withheld (3.5; 03 section 3.4), and the others stay usable.
- While the first vault is closed, no other one takes its place: the device says that it is closed, and saves no login elsewhere by itself.
- A vault that only the removed device had is lost to the others, since no case covers it. So before a device appends the removal of another one, it looks for vaults that it does not know and adopts them under case 2. It does not wait for a server that gives no answer to this. Before a device removes itself, it names the vaults that it made and that no other active device is known to hold: none has signed an entry there, and it approved none after it made them. Another device then has to sync first. Otherwise only a recovery brings them back (case 4).

A vault adopted under case 2 becomes **unconfirmed** when this device's pinned list shows the genesis signer removed, until case 1 or 3 holds. So is a late one of case 4, from the start. An unconfirmed vault is shown as such and is not used for fill, and this device appends nothing to it. The exception is the device that appended the removal: for the vaults it adopted before that entry, it appends the fences of 3.15, item 1, which confirm them for every device. The user MAY confirm an unconfirmed vault after being told that a removed device created it; the device then appends a fence notice.

**The pin.** For each personal vault, the device stores the head at which it came by it: its own genesis (3.1), the head the handover listed (case 1), or the head it first accepted (cases 2 to 4). The pin also records whether it is from case 2, or late from case 4, and the head of `U`'s list at that time. It is kept outside the cache, with the references to the device's keys, and never moves. At every unlock the vault's log MUST contain it (`RolledBack` or `Fork`, 00 section 8.3). So a device that lost its cache takes back its pinned vaults as its own, although its protection against a rollback of later entries starts again from the server's view (3.13). A log that fails is refused and not kept. A pin with this mark does not confirm the vault: if the genesis signer is removed by then, the vault is unconfirmed until case 1 or 3 holds or the user confirms it, and the pin then loses that mark. With no pin, a vault that no case covers is `Unauthorized`.

**Reason.** A genesis has no earlier entries, so fencing never reaches a log that a removed device creates after its removal and backdates to a head where it was active (landscape 1P03). A device whose view was frozen may adopt such a vault under case 2; only a device that knew the vault before the removal can vouch for it, which the remover's fence does. The pin does the same for one device over time: without it, a device that builds a new cache could not tell its vault from one that a removed device made under the same id.

### 3.17 Export (exporting device)

1. Export is started only by the user and runs on the client, on an unlocked device. The server serves ordinary pulls and learns nothing else.
2. It covers the items the user may view or edit (2.9; 04 section 3.1) in the vaults the user picks, at their current versions, and never the secret fields (2.2, rule 6) of an item whose effective permission is `fill_only` (04 FO-1, FO-4). An exporter MAY leave such items out as a whole, and then says how many. The item with the names of the user's devices (2.2, rule 8) is left out.
3. The output is a file in a documented portability format (GDPR Art. 20; plan section 8, "Rights"), written only where the user chooses. The client tells the user that the file is not protected by Arg.
4. 06 section 3.17 offers it before account deletion.

## 4. Server-side rules

### 4.1 Storage

The server stores entries by `(vault_id, seq)` as exact bytes, blobs by `CiphertextHash`, and each vault's head. It never holds `VK`, `IK`, `CK`, `CacheKeyFile` or plaintext.

### 4.2 Compare-and-swap append (per entry; batches atomic)

1. Decode the entry and check its size (00 section 4.3).
2. Check that the session device is the signer (02).
3. Genesis: `vault_id` unused. A genesis that does not come with a sign-up is the only entry of its request, without blobs, and its owner has fewer than 256 personal vaults (`RateLimited`; 3.16). Otherwise: the vault exists.
4. `chain.seq = head.seq + 1` and `chain.prev = head.entry_hash`. Otherwise return `conflict` with the newer entries.
5. Run 3.4 with the shared protocol crate against the server's copies of the lists and roster, as defence in depth.
6. For each `ItemVersion`: the blob is present, `len(ciphertext) = blob_size`, `blob_size − 16` is a bucket, and `CiphertextHash = blob_hash`.
7. Refuse writes whose only covering grant is past `expires_at` on the server clock (plan section 6, item 3). Refuse removed members and devices. Apply rate limits and quotas.
8. Store atomically, advance the head, and notify subscribers with `(vault_id, seq)` only.

### 4.3 Reads

Serve logs and blobs only to access holders' sessions and, read-only, to an emergency contact whose release is in force, for the vaults it covers (06 section 3.12). For an organization vault that has no Manager, also serve its log entries, not its blobs, to the session of a business Owner or family Organizer of the vault's organization, so that a GA-4 signer can append (04 section 3.1). Apply 3.9.

### 4.4 Never relied on

The server is never relied on for any of these:

- confidentiality;
- authenticity, order or completeness of entries;
- write authorization;
- which version is current;
- rollback protection;
- retention of older blobs;
- deletion of wraps or caches.

Expiry rests on the server only until a revocation or notice commits (plan section 6: server, then key rotation).

## 5. Security considerations

### 5.1 Threat-model hooks

| Id | Defence, or why out of scope |
|---|---|
| SC-01 Substitute keys | Signers are resolved from pinned lists (00 section 7.4, step 4). Commitments expose substituted or split `VK` and `IK`. `CK` is sealed only to the device's own `DK_enc`. Keys of `VK` recipients are 04's concern |
| SC-02 Inject wraps | Writes are signed and authorized at their position, and embedded grants are verified. The server lacks `VK` and `AWK`, so it cannot make wraps. An injected blob fails `blob_hash` |
| SC-03 Roll back | Pinned heads (`RolledBack`). Versions rise by 1. An old blob fails the hash of the current version. A new member's anchor and first head come from the grant; later freshness from the server (residual risk 8) |
| SC-04 Freeze | A writer's push either conflicts, which reveals newer entries, or forks. Readers are not protected, because checkpoints do not cover vault logs (5.5, item 2) |
| SC-05 Fork | Compare-and-swap; vault heads named in 04 statements (00 section 8.5); fork evidence and a stop on writing (03 section 3.8) |
| SC-06 Withhold | The chain makes withholding one entry, a revocation or fence included, the same as a freeze. A missing current blob gives `BlobMissing` |
| SC-07 Reorder | `seq`, `prev` and counters fix the order, and "later" means chain order |
| SC-08 Downgrade | The suite is pinned by the genesis. Buckets and schemas are fixed or encrypted. Nothing is negotiated |
| SC-09 Swap | Contexts bind owner, vault, item, version, IK serial and VK version. Signed blob hashes. A distinct label for each use of `VK`. `CacheKeyFile` binds user, device and generation |
| SC-10 Observe metadata | Reduced, not prevented (5.3) |
| SC-11 Replay | `StatementHash` deduplication; each grant revision and revocation embedded once; blob hashes |
| SC-12 Guess passwords | Not applicable. No key here comes from a password |

### 5.2 Other adversaries

| Adversary | Effect |
|---|---|
| View-only or fill-only member | Holds the key but cannot sign an accepted content write, rotation or grant end. Fill-only stays a client control (D-02) |
| Editor | Can overwrite or delete, but every change is signed and kept in history, and can be restored while the server keeps the blob (3.9) |
| Removed member or device | Fenced from the first entry that names the removal, directly or through the roster (2.9); 3.15 puts that entry before any other write by a device that knows of the removal. New content waits for a rotated `VK`. A personal vault it creates afterwards is not adopted, or is marked unconfirmed (3.16). Before the fence, its writes are valid (5.5, item 3) |
| Thief, device locked | Needs `AK_n` (password and server, or local unlock within `W`) and the chip. Copied files are useless at tiers A and B |
| Malware, device unlocked | Reads everything the device can decrypt (residual risk 1) |

### 5.3 What the server can see

| Visible | Hidden |
|---|---|
| Vault ids, owners, creation times; readers and writers through embedded grants (the sharing graph) | Titles, URLs, usernames, passwords, notes, tags, TOTP secrets, fields |
| Each write's signer device, `created_at`, receipt time, IP address and entry type | Item type |
| Item ids, versions, per-item edit frequency, item counts, tombstones | Vault names |
| Blob sizes in eight buckets; re-keys; rotations; conflicts | Which field changed |
| That a device sent a fill report, to whom and when; so that it used some fill-only login within the hours before | Which login, how often, at what time; how many logins the report names |
| Fetch patterns per device and vault | The plaintext link between a moved item's copies |

Minimization (normative):

1. Human text and the item type stay inside the AEAD.
2. Padding has a 512-byte floor. Tombstones and rotations carry no content or reason.
3. URL matching runs locally. When it fills, the client sends nothing: no URL, no URL hash, no item id. The only thing it may send about fills is a sealed report about fill-only logins, later and not at a time that follows from the fill (04 section 3.14).
4. Clients sync whole vaults and fill from the cache.
5. Clients MAY batch and delay pushes.
6. Older blobs expire (3.9).
7. No network request is derived from decrypted item or vault content except a user-started action for one item (00 section 10.4, rule 4).

### 5.4 Where this file composes primitives (external-review targets)

1. Contexts and labels for the item AEAD, the item-key wrap, the chain and metadata.
2. Key commitment by a labelled hash of a key that is also an XChaCha20-Poly1305 key.
3. The vault log as authorization state: embedded grants judged at the embedding entry's position and revocations at their own heads, exposure rules and transitive fencing derived from other logs, and `needs_rotation` gating writes.
4. Detached blobs committed by hash in signed entries.
5. The two-layer cache-key wrap under `AWK_n` and `DK_enc`.

### 5.5 Residual risks

1. Editors can vandalize content; history makes it visible and reversible.
2. A read-only member can be held on a stale vault head indefinitely.
3. Until an entry names a removal, directly or through the roster, the removed device's writes are valid, and only the server refuses them (4.2). 3.15 ends this window when the remover's fence notice, or the next write by a device that knows of the removal, commits. A server that withholds that entry freezes the log for the writer (SC-04, SC-06).
4. Item-level grantees replay the whole log, so they see the owner's item count and edit timing.
5. The cache cannot detect a database restored from an old copy, or rows put back from one (SQLCipher's page MACs had the same limit). Counters and server heads limit the damage, and the own-signature check (3.13) reveals the restore once statements signed after the copy are fetched.
6. Wipe is best effort. Deleting `DK_enc` is a crypto-erase only against other machines. On the same machine, key files restored from a backup or recovered from the disk open surviving copies of `CacheKeyFile`, with `AK_n`, until the TPM is cleared (Secure Enclave blobs: indefinitely [unverified]) (3.13, wipe step 3; 07 section 3.13). At tier C a keystore protects the keys instead (07 section 3.11).
7. Devices barred in the roster keep `AK`, and so receive new `VK`s, unless their user removes them.

## 6. Labels, errors, vectors, dependencies, open questions

### 6.1 Labels used

| Label | Class | Context | Purpose | Status |
|---|---|---|---|---|
| `arg/S1/aead/item` | aead | `ItemAeadContext` | Item record under `IK` | Assigned (00) |
| `arg/S1/aead/item-key` | aead | `WrapContext`, kind `0x0008` | `IK` under `VK` | Assigned (00) |
| `arg/S1/aead/vault-key-chain` | aead | `WrapContext`, kind `0x0007` | `VK_(v−1)` under `VK_v` | Assigned (00) |
| `arg/S1/aead/vault-key-under-ak` | aead | 01, kind `0x0006` | Personal `VK` under `AWK_n` | Assigned (00); owned by 01 |
| `arg/S1/aead/vault-metadata` | aead | `VaultMetadataContext` | Vault name and description | Assigned (00) |
| `arg/S1/aead/cache-key` | aead | `WrapContext`, kind `0x000E` | `CK` under `AWK_n` | Assigned (00) |
| `arg/S1/aead/cache-record` | aead | `CacheRecordContext` (3.13) | One cache value under `CK` | Assigned (00), v0.3 |
| `arg/S1/hpke/cache-key-to-device` | hpke | `WrapContext`, kind `0x000F` | Inner box to `DK_enc` | Assigned (00) |
| `arg/S1/hash/item-key-commit` | hash | `ItemKeyCommitInput` | `ik_commit` | Assigned (00) |
| `arg/S1/hash/vault-key-commit` | hash | `VaultKeyCommitInput` | `vk_commit` | Assigned (00) |
| `arg/S1/sig/vault-write` | sig | `StatementTBS` | Type `0x0008` | Assigned (00) |
| `arg/S1/hash/ciphertext`, `arg/S1/hash/statement` | hash | 00 | Blob and entry hashes | Assigned (00) |
| `arg/S1/kdf/cache-key` | kdf | — | Not used (2.10) | Retired (00) |

Codes assigned by 01 sections 2.3 and 2.4: wrap kinds `0x000E` (cache-key) and `0x000F` (cache-key-to-device); `key_class` `0x0020` and `0x0021`, from 01's 05 range. Labels requested: none; every label above is in 00 section 6.2.

### 6.2 Error codes added

| Code | Meaning |
|---|---|
| `VersionMismatch` | Unexpected item, VK or metadata version or IK serial, or `base_version` out of range |
| `ItemStateInvalid` | Update or delete of a deleted item, or restore of a live one |
| `RotationPending` | A content write while `needs_rotation` is set |
| `RekeyRequired` | An `IK` kept where a fresh one is required |
| `VaultKeyMismatch`, `ItemKeyMismatch` | A key fails its commitment |
| `InvalidGrantEnd` | A notice ends a grant that is unknown, already ended or unexpired; or an embedded revocation names a grant or `last_revision` not embedded earlier in the log |
| `BadPadding` | Bad bucket, length prefix or padding |
| `UnsupportedSchema` | Unknown plaintext `schema` |
| `BlobMissing` | The current version's blob is unavailable |
| `HistoryPurged` | An older blob is outside retention; not an integrity failure |
| `ItemTooLarge` | Local: a record over 65,532 bytes |

### 6.3 Test vectors to provide in M1 (`docs/spec/vectors/05-vault/`)

Each file also carries the negative vectors of 00 section 11, rule 6.

1. `item-record.json`: each item type, the range limits (a 10-byte TOTP secret accepted, a 9-byte one rejected), an unknown schema, the names of the user's devices (2.2, rule 8). Negatives (`Malformed`): an unlisted `item_type`, `match_mode`, `algorithm` and `CustomField.kind`; a directory entry outside the directory vault; an unlisted `notice.reason`.
2. `padding.json`: 508- and 509-byte records, a 65,532-byte record, non-zero padding, a non-minimal bucket, an oversized prefix.
3. `item-aead.json`, `item-key-wrap.json`, `vault-key-chain.json` (a walk from version 3 to 1), `vault-metadata.json`: each context field changed; labels swapped.
4. `key-commitments.json`: a crafted box that opens under two keys and fails the commitment.
5. `vault-log-replay.json`: every entry type, with a state digest of `VaultAccessState` (2.9; 00 section 11, rule 8) after each. Negatives: update of a deleted item; version gap; `IK` kept after rotation; write while `needs_rotation`; view-only signer; removed device after its fence, including a fence reached only through the roster and a rotation by such a device; a backdated embedded grant; a revision that changes a fixed field; a second revision 1; a revocation whose `last_revision` is not embedded; a grant-expiry notice by a view-only member; rename by an editor; rewrap in an organization vault; duplicate embedding. Positives: replay after an embedded grant expired, and after a stand-alone revocation of it; a superseding revision; a conflicting revision; a revocation ending every revision; a write to a shared personal-vault item naming the grant's roster.
6. `vault-exposure.json`: X-1 to X-5; a password change, which sets nothing; a group losing a member, which ends no grant; grant-expiry notices; a rotation, then an entry naming an older roster head, then one naming the newest, after which `needs_rotation` stays false.
7. `conflict-rebase.json`: update and update, update and delete, delete and update, with the final state and history; an offline edit rebased over a rotation-queue write.
8. `sync-cas.json`, `blob-commitment.json`, `cache-key-wrap.json` (another device's file, an older generation), `own-signature.json` (a statement under the device's key missing from its record raises the alert; one fetched by a rebuild does not).
9. `vault-adoption.json`: each case of 3.16; a genesis backdated by a removed device (not adopted); an unconfirmed vault confirmed by the remover's fence.
10. `export.json`: an export from view, edit and fill-only access, in which the fill-only item's secret fields are absent (3.17).

### 6.4 Dependencies on other sections

| Id | On | Assumption |
|---|---|---|
| DEP-1 | 00 | Log kind `0x0003` and type `0x0008` as registered; 00 section 8.6, rule 2 for lists and rosters, raised by embedded statements' heads and by transitive fencing (2.9); fencing reaches a log created after a removal only through adoption (3.16) |
| DEP-2 | 01 | `VaultKeyRef`, `WrapContext`, `KeyWrapBody`, kind `0x0006`, 01 section 3.9. `AWK_n` may also wrap `CK` under its own label |
| DEP-3 | 02 | Unlock yields `AK_n`. Offline devices cannot push. A verified removal starts 06's wipe |
| DEP-4 | 04 | A grant is identified by `grant_id` across revisions (04 section 2.2) and exposes its object, recipient (user, group or devices), permission, `reshare`, `expires_at`, `key_version` and `authority`. A revocation names `grant_id` and `last_revision` (04 section 2.3) and can end the root grant; RA-1 to RA-5 and 04 section 2.9's bound decide who may sign it. 04 defines Manager (04 section 1.3), which is manage, and the root grant, whose id is the genesis's `root_grant_id` (04 section 2.10) |
| DEP-5 | 04 | Grants and `VK` or `IK` seals name the vault-log head, from which the chain authenticates the genesis (04 section 2.9). Their contexts use `VaultKeyRef` and `ItemKeyRef` |
| DEP-6 | 04 | An editor rotating while `needs_rotation` may seal the new `VK` to existing holders. Every grant revision and revocation is embedded (04 section 3.1). Coverage of an end-of-access event is positional (04 RO-2), so rotations and re-keys name no events. Role rules for permissions; the rotation queue |
| DEP-7 | 03 | Roles, org-eligibility, `Fresh`, a notice after every removal or generation, whose observed heads transitive fencing uses (2.9). Account-key generations carry 01's rotation reasons, so X-2 and X-3 can tell an exposure from a password change. The roster holds no vault rights |
| DEP-8 | 06 | The personal genesis at sign-up; wipe triggers; the fence notices of 3.15, item 1, at device removal (06 section 3.5) and recovery (06 section 3.10); succession of organization vaults; emergency access, with the contact's reads (4.3) |
| DEP-9 | 07 | `HpkeOpen` whose key agreement with `DK_enc` runs inside the chip (00 section 2.3, item 4; 07); deleting chip keys, a crypto-erase only against other machines (07 section 3.13); tier C keystores |
| DEP-10 | 04, 06 | 04 marks fill-only access and its secret-field rules (FO-1, FO-4), which export obeys (3.17); 06 section 3.17 offers export before account deletion (06 DEP-05-02) |

### 6.5 Open questions

1. *Resolved:* 04 section 3.1 embeds every grant revision and revocation in the vault log, which keeps write authorization positional; grants stay statements outside the log.
2. *Resolved:* manage is 04's Manager, and the root grant has its own id (2.7, 2.9).
3. *Resolved:* X-2 fires on removals, recoveries and generations with reason manual (01 section 3.4, step 14), never on a password change (2.9).
4. **Key commitment by hash** puts `IK` and `VK` into both an AEAD and SHA-256. The alternative is an HKDF split into an encryption key and a commitment, the approach of 01's `AWK`.
5. **The `IK` wrap binds the serial, not the item version.** This refines the plan's "same binding".
6. *Decided 2027-01-01 (M4-03; 04 section 6.5, question 2): item-level grants stay, for view and fill-only, without edit.* **Item-level grantees see the owner's log metadata.** A per-item sub-chain would hide it, at the cost of weaker checks.
7. *Decided 2026-12-09 (P-08 (a): default D-20.)* **Retention defaults** (32 versions; 30 days) need sign-off. If retention becomes a roster policy, because the server must read it, its codes come from `0x0200`–`0x02FF`, which 03 section 2.4 reserves for 05.
8. **No compaction:** logs grow forever. Signed snapshots are a v0.2 topic.
9. *Resolved:* 01 sections 2.4 and 2.7 carry kind `0x0006` only in the vault log (3.11).
10. *Decided 2026-12-09 (P-07, E-08: SQLCipher for v0.1 without vendored OpenSSL, reconsidered in M1); changed 2026-12-10 (M-08: plain SQLite with every value sealed under `CK`, section 3.13).* **SQLCipher** uses AES-256-CBC with HMAC-SHA512 and needs OpenSSL on Windows and possibly Linux; the vendored-OpenSSL build is ruled out (3.13, rule 6). Accept it as local storage outside the suite with a per-system provider (`docs/research/libraries.md` section 17.2, decision 5), or encrypt rows with ARG-S1.
11. **Vault heads in checkpoints** would bound freezes for readers (03 section 6.5, question 2).
12. *Resolved:* a grant-expiry notice needs a signer that could revoke every grant it lists (2.9), so a future-dated notice gives no one more than revoking does.
13. *Resolved:* X-2 follows 01 section 3.4, step 14 (device_removed, recovered, manual), as 03 section 3.3's exposure marking does; `recovery_kit_replaced` and the designee reasons rotate no shared keys and do not propagate (01 section 5.5, items 7 and 8).

### 6.6 References (accessed 2026-11-28)

| Reference | Fact relied on | Status |
|---|---|---|
| https://www.zetetic.net/sqlcipher/sqlcipher-api/ | A 64-hex-digit raw key skips PBKDF2; `cipher_memory_security` is off by default; HMAC-SHA512 is the default | Verified |
| https://www.zetetic.net/sqlcipher/design/ | AES-256-CBC; random IV per page write; HMAC-SHA512 per page; journal and WAL encrypted, other transient files not | Verified |
| https://www.sqlite.org/pragma.html | `secure_delete` zeroes deleted content but not FTS shadow tables; `temp_store = MEMORY` | Verified |
| https://docs.rs/crate/rusqlite/latest/features (0.43.0) | `bundled-sqlcipher`, `bundled-sqlcipher-vendored-openssl` | Verified |
| `docs/research/libraries.md` section 10 | Crypto provider per OS for each feature, from `libsqlite3-sys` 0.40.0 `build.rs`; vendored OpenSSL withdrawn (3.6.3, out of support); provider per system open | Verified (file read 2026-12-08) |
| RFC 6238, RFC 4226 (rfc-editor.org) | SHA-256 and SHA-512 allowed; 30 s default; secret of at least 128 bits; 6 to 8 digits | Verified |
| https://github.com/google/google-authenticator/wiki/Key-Uri-Format | Example secret `JBSWY3DPEHPK3PXP`: 16 base32 characters, 10 bytes | Verified, accessed 2026-12-08 |
| Len, Grubbs, Ristenpart, USENIX Security 2021 | ChaCha20/Poly1305 is among the non-committing AEADs | Verified (abstract) |
| Albertini et al., USENIX Security 2022 | AE schemes generally lack key commitment; explicit commitment is a fix | Verified (abstract) |
| Nikitin et al., PoPETs 2019 | Padmé: O(log log M) leakage, at most 12% overhead | Verified (abstract) |
| https://github.com/C2SP/C2SP/blob/main/age.md | STREAM variant with 64 KiB ChaCha20-Poly1305 chunks, counter and last-chunk flag | Verified |
| 00-overview.md, 01-keys.md, 02-auth-unlock.md, 03-logs.md | The interfaces cited | Verified (files read) |
| 04-sharing.md; 06-lifecycle.md sections 2.5, 3.5, 3.10, 3.12 and 3.14 | Grant identity, root grant, RA rules and bound, embedding, coverage; handover, removal, recovery, emergency access, wipe | Verified (read 2026-12-08, while 04 and 06 were under round-1 revision) |
| 07-platform-keys.md sections 3.11 to 3.13 | Key deletion is a crypto-erase only against other machines; restored TPM key files load until a TPM clear, SE blobs indefinitely [unverified]; tier C keystores | Verified (read 2026-12-08, while 07 was under round-2 revision) |
