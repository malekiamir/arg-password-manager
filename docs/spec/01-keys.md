# 01. Key hierarchy and derivations

Arg protocol specification v0.14, file 01 of 09. 2027-01-02: unchanged except this line (`CHANGES.md`). v0.13, 2027-01-01: a generation record names its two wraps by hash, and they travel beside it (2.6, 3.3, 3.7); the inner layer of device-bound keys (2.4) (`CHANGES.md`). v0.12, 2027-01-01: unchanged except this line (`CHANGES.md`). v0.11, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.10, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.9, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.8, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.7, 2026-12-26: unchanged except this line (`CHANGES.md`). v0.6, 2026-12-25: rule Z-5 says that a lock does not wait for the server (`CHANGES.md`). v0.5, 2026-12-25: rule Z-2 names the ways in which an item's secret fields may leave the core (`CHANGES.md`). v0.4, 2026-12-24: when section 3.5, rule 5 judges a device (`CHANGES.md`). v0.3, 2026-12-13: M1 implementation notes. v0.2, 2026-12-09: questions decided at the M0 review are marked (`CHANGES.md`). v0.1: draft for the M0 review, 2026-11-28.

This file is normative. Paragraphs headed "Reason" or "Note" are not. It applies `docs/PLAN.md` (sections 3.1, 3.2, 3.5, 3.6 and 6) and suite ARG-S1 (`docs/DECISIONS.md`, E-03), and uses every convention of 00-overview.md: notation and functions (00 section 2), encoding (4), identifiers (5), labels (6), the statement envelope (7), logs (8) and errors (10).

## 1. Purpose and scope

### 1.1 What this file owns

The key inventory (2.1); every derivation (2.2); the context of every key wrap and the wrap-kind registry, which 00 section 7.2 gives to 01 (2.3 to 2.5); account-key generations: numbering, chain, retention and the current generation (2.6, 3.3 to 3.5); rotation triggers (3.6); key-level vault-key and item-key rules (3.9); memory lifetime and zeroization (3.10); compromise impact (5.3).

### 1.2 What it relies on

| File | What 01 uses from it |
|---|---|
| 00-overview.md | Functions, encoding, labels, envelope, verification order, errors |
| 02-auth-unlock.md | OPAQUE producing `export_key`; the local-unlock wrap; session keys |
| 03-logs.md | Device-list entries carrying the record of section 2.6 and the user's recovery designations (consent); the roster's designee sets |
| 04-sharing.md | The key-wrap statement (type `0x0004`) carrying section 2.5's body; shared vault keys, group keys, grants, rotation queue |
| 05-vault.md | Vault log, vault-key chain, item encryption |
| 06-lifecycle.md | The flows that call section 3's procedures |
| 07-platform-keys.md | Chip keys, `HpkeOpen` whose key agreement with `DK_enc` runs inside the chip (00 section 2.3, item 4), tier C, `LK` |

### 1.3 Terms

| Term | Meaning |
|---|---|
| Wrap, re-wrap | A key encrypted under, or sealed to, another key; a new wrap of the same key value |
| Rotate | Create a new generation or version for future use, keeping the old one for history |
| Re-key | Give an item a fresh `IK` and encrypt its content under it |
| Generation | Version number `n` of the account key `AK_n` |
| Current generation | For a verifier, the generation of the last record (2.6) in its pinned device list |
| Exposed | Possibly known to a party that should no longer hold it |
| Inner box | `AeadSeal("arg/S1/aead/ak-under-kek", KEK_mp, …, AK_n)` |

## 2. Data structures

### 2.1 Key inventory

**Table A: what each key is**

| Id | Key | Type and size | Created by | Where it lives |
|---|---|---|---|---|
| K-01 | Master password `MP` | Text, normalized as 02 specifies | The user | The user's memory. Core memory only during OPAQUE and the local Argon2id step |
| K-02 | `export_key` | 32 bytes | OPAQUE client output, one value per registration (RFC 9807 section 4.1.2) | Core memory, transient |
| K-03 | `KEK_mp` | 32-byte AEAD key | KD-1 | Core memory, transient |
| K-04 | `DK_sig` | P-256 ECDSA key pair | The chip, at enrollment (07) | Private: chip, or tier C keystore. Public: device list, usage `0x0001` |
| K-05 | `DK_enc` | P-256 HPKE recipient key pair | Same | Private: chip, or tier C keystore (07 section 3.11). Public: device list, usage `0x0002` |
| K-06 | `LK`, the local-unlock key `LUK` (02 section 2.7) and the password-derived key `K_pw` (07 sections 2.6 and 3.5) | Defined by 02 and 07 | 02, 07 | `LK`: chip, or tier C keystore. `LUK`: inside the protector. `K_pw`: core memory, transient |
| K-07 | Account key `AK_n` | 32 bytes | `Random(32)`, by the device that creates generation `n` | Only inside the wraps of Table B; core memory while unlocked |
| K-08 | Account wrapping key `AWK_n` | 32-byte AEAD key | KD-2 | Core memory, on demand |
| K-09 | User encryption key `UEK_n` | P-256 HPKE recipient key pair | KD-3 | Private: core memory, on demand. Public: record of section 2.6, usage `0x0003` |
| K-10 | Personal vault key `VK_v` | 32 bytes | `Random(32)`, by the owner's device | Wrapped under `AWK_n` |
| K-11 | Shared vault key `VK_v` | 32 bytes | `Random(32)`, by an authorized device (04, 05) | Sealed to members' `UEK` or to group keys (04) |
| K-12 | Item key `IK` | 32 bytes | `Random(32)`, by the writing device (05) | Under `VK` (05); sealed to a `UEK` or `DK_enc` by grants (04) |
| K-13 | Group key | P-256 HPKE recipient key pair from a 32-byte seed | A device of a group member (04 section 3.9) | Sealed to members' `UEK` (04); usage `0x0006` |
| K-14 | Recovery Kit secret `RKS` | 32 bytes | `Random(32)`, at sign-up or kit replacement | Offline, with the user. Core memory only while creating the kit or recovering |
| K-15 | Recovery signing key `RK_sig` | P-256 ECDSA key pair | KD-4 | Private: derived when needed. Public: device list (Recovery Kit slot), usage `0x0004` |
| K-16 | Recovery encryption key `RK_enc` | P-256 HPKE recipient key pair | KD-5 | Same, usage `0x0005` |
| K-17 | Organizer and admin recovery wraps | `AK_n` sealed to a designee's `UEK_m` | The user's device | Server, released only by an approved recovery (06) |
| K-18 | Session keys | 02 (`arg/S1/kdf/session`) | From OPAQUE `session_key` | Core memory for the session |
| K-19 | Cache key; emergency-access wraps | 05; 06 | 05; 06 | 05; 06 |
| K-20 | Quick-unlock key `BK` (macOS only in v0.1) | P-256 key-agreement key | The Secure Enclave, when quick unlock is turned on (02 section 2.8; 07 section 3.6) | Private: Secure Enclave, with `LK`'s access control. Public: core memory only, usage `0x0008` if ever exchanged |
| K-21 | TPM attestation key (AK), one per `device_id`; not the account key `AK_n` | P-256 ECDSA key, restricted to TPM-generated data | The TPM, at enrollment (07 section 3.1) | Private: TPM. Public: `TpmKeyEvidence.ak_public` in the device list (07 section 2.3) |

**Table B: how each key is protected and replaced**

Wrap kinds and their contexts are in section 2.4; rotation triggers in section 3.6.

| Id | Protected by | Lifetime | Replaced when |
|---|---|---|---|
| K-01 | Never stored or sent (02) | Until changed | Password change (02), which forces a new generation |
| K-02, K-03 | Never stored | One unlock or rotation | Every registration (random `envelope_nonce`) |
| K-04, K-05 | Non-exportable (07) | Enrollment to removal | Never in place: new keys mean a new `device_id` (00 section 5) |
| K-06 | `arg/S1/aead/local-unlock`, context by 02 | Offline window (D-03) | Every new generation or registration; removal |
| K-07 | Kinds `0x0001`–`0x0005` and `0x0010` (06), and the local-unlock wrap | Current until `n+1`; history forever | Section 3.6 |
| K-08, K-09, K-15, K-16 | Derived, never stored | As their source | With their source |
| K-10 | Kind `0x0006` under `AWK_n`; older versions by the vault-key chain (05) | Current until `v+1` | Exposure rotation of `AK` |
| K-11, K-13 | Seals to `UEK` or group keys (04) | Until next version | Member removal; a member's `AK` exposed |
| K-12 | Under `VK` (05); grant seals (04) | Until re-keyed | Section 3.9 |
| K-14 | Physical custody | Until replaced | Kit lost or exposed; user request (06) |
| K-17 | Kind `0x0005` | One per (designee, generation) | New generation of either party; designation removed |
| K-20 | Non-exportable, behind user presence (07 sections 3.1, 3.6) | While quick unlock is on; MAY be re-created at each lock | Quick unlock turned off; enrolled fingerprints changed (`.biometryCurrentSet`) |
| K-21 | Non-exportable (07 section 3.1) | Enrollment to removal | Never in place: new keys mean a new `device_id` (07 section 3.14, item 4) |

### 2.2 Derivations

All derivations use 00 section 2.2. `salt = ""` means 32 zero bytes (RFC 5869 section 2.2).

| Id | Output | Definition |
|---|---|---|
| KD-1 | `KEK_mp` | `Derive("arg/S1/kdf/kek-mp", export_key, "", Encode(UserRef{user_id}), 32)` |
| KD-2 | `AWK_n` | `Derive("arg/S1/kdf/ak-wrap", AK_n, "", Encode(AccountKeyRef{user_id, n}), 32)` |
| KD-3 | `UEK_n` | `DeriveP256("arg/S1/kdf/uek", AK_n, Encode(AccountKeyRef{user_id, n}))` |
| KD-4 | `RK_sig` | `DeriveP256("arg/S1/kdf/recovery-sig", RKS, Encode(UserRef{user_id}))` |
| KD-5 | `RK_enc` | `DeriveP256("arg/S1/kdf/recovery-enc", RKS, Encode(UserRef{user_id}))` |

KD-3 written out:

```
ikm      = HKDF-Expand(HKDF-Extract(zeros(32), AK_n),
                       EncLabel("arg/S1/kdf/uek") || Encode(AccountKeyRef{user_id, n}), 32)
(sk, pk) = DeriveKeyPair(ikm)            // RFC 9180 section 7.1.3, DHKEM(P-256, HKDF-SHA256)
  dkp_prk = LabeledExtract("", "dkp_prk", ikm)      // suite_id = "KEM" || I2OSP(0x0010, 2)
  for counter in 0..255:
      c = LabeledExpand(dkp_prk, "candidate", I2OSP(counter, 1), 32)   // bitmask 0xFF
      if 0 < OS2IP(c) < n: sk = OS2IP(c); break
  pk = sk·G, encoded as 00 section 3.3
```

Rules:

1. The `UEK`, Recovery Kit and group key pairs MUST come from DHKEM(P-256) DeriveKeyPair as above. Arg defines no hash-to-scalar, modular reduction or other scalar derivation.
2. `DeriveKeyPairError` is a fatal internal error with no fallback. Each candidate is rejected with probability about 2⁻³² (`2²⁵⁶ − n ≈ 2²²⁴`), so failure needs 256 rejections in a row.
3. Each `ikm` given to DeriveKeyPair is used nowhere else, as RFC 9180 section 9.2.3 requires.
4. `AK_n`, `RKS` and `export_key` are used only as HKDF input keying material and, for `AK_n`, as wrap plaintext. None of them is ever used directly as an AEAD, MAC, HPKE or signing key.
5. `export_key` is used only for KD-1, and only after OPAQUE has authenticated the server, as RFC 9807 section 6 requires.

**Reason for `AWK_n`.** Using `AK_n` directly as an XChaCha20-Poly1305 key (as 00's wording for `ak-chain` suggests) while also feeding it to HKDF for `UEK_n` would give one secret roles in two unrelated primitives, which no proof we know of covers. One HKDF call keeps each secret in one role; the wraps keep their 00 labels (open question 1).

**Note on KD-4** (00 section 2.3, item 3). Rejection sampling gives a scalar in `[1, n−1]`, the ECDSA P-256 private-key space, and its `ikm` is used nowhere else. Using a DHKEM-derived scalar for ECDSA is an external-review item.

### 2.3 Contexts and key references

```
struct {
    Id         user_id;
} UserRef;

struct {
    Id         user_id;
    u32        generation;     // ≥ 1
} AccountKeyRef;

struct {
    Id         user_id;
    Id         device_id;
    bytes[32]  key_hash;       // KeyHash(0x0002, DK_enc public key)
} DeviceKeyRef;

struct {
    Id         user_id;
    Id         device_id;      // device_id of the Recovery Kit slot
    bytes[32]  key_hash;       // KeyHash(0x0005, RK_enc public key)
} RecoveryKeyRef;

struct {
    Id         user_id;
    u32        generation;     // ≥ 1
    bytes[32]  key_hash;       // KeyHash(0x0003, UEK_n public key)
} UserKeyRef;

struct {
    Id         vault_id;
    u32        version;        // ≥ 1
} VaultKeyRef;

struct {
    u16  key_class;            // select (key_class) encodes it once (00 section 4.2)
    select (key_class) {
        case 0x0001: AccountKeyRef;   // AK_n (and AWK_n, which it derives)
        case 0x0002: UserRef;         // KEK_mp of the user's registration
        case 0x0003: DeviceKeyRef;    // DK_enc
        case 0x0004: RecoveryKeyRef;  // RK_enc
        case 0x0005: UserKeyRef;      // UEK_n
        case 0x0006: VaultKeyRef;     // VK_v
        case 0x0011: GroupKeyRef;     // group key (04 section 2.4)
        case 0x0020: ItemKeyRef;      // IK (05 section 2.1)
        case 0x0021: CacheKeyRef;     // CK (05 sections 2.1, 2.10)
    } ref;
} KeyRef;

struct {
    u16     wrap_kind;         // section 2.4
    KeyRef  wrapped;           // the key inside the box
    KeyRef  wrapping;          // the key that opens the box
} WrapContext;
```

Rules:

1. Every wrap defined in this file uses `ctx = Encode(WrapContext)`: AEAD `ad = EncLabel(l) || ctx`, HPKE `aad = ctx`.
2. **An opener never takes the context from received data.** It builds the expected `WrapContext` from its own identity, its own public key and its verified state, and compares it byte for byte with the one carried (2.5). A mismatch is `WrongRecipient`. Where a wrap may target an older generation or version, the opener reads that number from the carried context and checks that it is at most its current one; every other field comes from its own state.
3. `generation` and `version` of 0 are `Malformed`. All-zero ids are rejected at decode (00 section 4.3).
4. `key_class` codes are not key-usage codes (00 section 3.6). Codes `0x0010`–`0x001F` are reserved for 04, `0x0020`–`0x002F` for 05, and `0x0030`–`0x003F` for 02, 06 and 07. Owners define the structures of their cases; the codes are assigned in this section, and the integrator merges requested ones here, as for labels (00 section 6.3, item 2).

### 2.4 Wrap kinds

Codes `0x0000` and `0xFFFF` are invalid; `0xFF00`–`0xFFFE` are for tests: none is registered, so a production decoder gives `UnknownType` for them (00 section 10). "Ct" is the exact ciphertext length in bytes, tag included.

| Code | Kind | Wrapped | Wrapping | Function and label | Plaintext → Ct | Carried in |
|---|---|---|---|---|---|---|
| `0x0001` | ak-to-device | `AccountKeyRef{u, n}` | `DeviceKeyRef` | `HpkeSeal`, `arg/S1/hpke/ak-to-device` | `Encode(inner box)`, 76 → 92 | Body (2.5) in a key-wrap statement (04) |
| `0x0002` | ak-under-kek | `AccountKeyRef{u, n}` | `UserRef{u}` (class `0x0002`) | `AeadSeal` under `KEK_mp`, `arg/S1/aead/ak-under-kek` | `AK_n`, 32 → 48 | Only as the plaintext of `0x0001` |
| `0x0003` | ak-chain | `AccountKeyRef{u, n−1}` | `AccountKeyRef{u, n}` | `AeadSeal` under `AWK_n`, `arg/S1/aead/ak-chain` | `AK_(n−1)`, 32 → 48 | `AccountKeyWraps` of `n`, named by record `n` (2.6) |
| `0x0004` | ak-to-recovery-kit | `AccountKeyRef{u, n}` | `RecoveryKeyRef` | `HpkeSeal`, `arg/S1/hpke/ak-to-recovery-kit` | `AK_n`, 32 → 48 | `AccountKeyWraps` of `n`, named by record `n` (2.6) |
| `0x0005` | ak-to-recovery-designee | `AccountKeyRef{u, n}` | `UserKeyRef` of the designee | `HpkeSeal`, `arg/S1/hpke/ak-to-recovery-designee` | `AK_n`, 32 → 48 | Body in a key-wrap statement (04); release rules in 06 |
| `0x0006` | vault-key-under-ak | `VaultKeyRef{vault, v}` | `AccountKeyRef{u, n}` | `AeadSeal` under `AWK_n`, `arg/S1/aead/vault-key-under-ak` | `VK_v`, 32 → 48 | The vault log only (05 section 3.11) |

Codes for kinds that other files define, using the label of the same name: `0x0007` vault-key-chain and `0x0008` item-key (05); `0x0009` vault-key-to-user, `0x000A` vault-key-to-group, `0x000B` group-key-to-user, `0x000C` item-key-to-user and `0x000D` item-key-to-device (04); `0x000E` cache-key and `0x000F` cache-key-to-device (05 section 2.10); `0x0010` ak-to-recovered-device and `0x0011` emergency-access (06 sections 2.7, 2.8); `0x0012` item-key-to-device-inner, the inner layer of `0x000D` (04 section 2.4). The owners define these contexts; `WrapContext` with their own `key_class` cases is RECOMMENDED (DEP-8).

**Note on the inner box.** It names no device, so it is the same for every device of one (registration, generation). A device holding it can seal it to a newly enrolled device without `KEK_mp` (plan 3.5, step 4; 06). A device unlocked by local unlock obtains it by opening its own device wrap (3.2, steps 3 to 6).

### 2.5 Key-wrap body

```
struct {
    u16  box_type;                 // 0x0001 AEAD, 0x0002 HPKE
    select (box_type) {
        case 0x0001: AeadBox;      // ciphertext M = 92
        case 0x0002: HpkeBox;      // ciphertext M = 133 (kind 0x000D, 04 section 2.4)
    } box;
} WrapBox;

struct {
    WrapContext  context;
    WrapBox      box;
} KeyWrapBody;
```

The carrying statement's signature covers the body. Checks after the statement passes 00 section 7.4, in order:

1. `context.wrap_kind` is registered and expected where the body arrived. Error: `UnknownType`.
2. `box_type` matches the kind's function, and the ciphertext length is exactly the "Ct" of section 2.4. Error: `Malformed`.
3. `context` equals the expected context (2.3, rule 2). Error: `WrongRecipient`.

### 2.6 Account-key generation record

Carried in a device-list entry (entry type defined by 03), signed with `arg/S1/sig/device-list-entry`. `user_id` is the device list's `log_id`. Encoded size: 168 bytes, or 136 bytes for generation 1, which has no `previous_wrap_hash`.

```
struct {
    u32                generation;          // n ≥ 1; 0 is Malformed at decode (2.3, rule 3), before V-1
    PublicKey          uek_public_key;      // UEK_n public key (00 section 3.3)
    u16                reason;              // RotationReason, below
    optional<Hash>     previous_wrap_hash;  // CiphertextHash of previous_wrap; absent iff n = 1
    bytes[32]          recovery_key_hash;   // KeyHash(0x0005, RK_enc public key)
    Hash               recovery_wrap_hash;  // CiphertextHash of recovery_wrap
} AccountKeyGeneration;
```

The record names its two wraps by hash only. The wraps travel beside the entry, in `Detached` (03 section 2.2):

```
struct {
    u32                generation;          // the record's n; 0 is Malformed at decode
    optional<AeadBox>  previous_wrap;       // kind 0x0003; absent iff n = 1; ciphertext M = 48
    HpkeBox            recovery_wrap;       // kind 0x0004; ciphertext M = 48
} AccountKeyWraps;                          // 198 bytes, or 122 for generation 1
```

**Wraps check.** Before anyone stores or opens a wrap of `AccountKeyWraps`, it checks them against the record of a verified entry: the same `generation`, `previous_wrap` present if and only if the record has `previous_wrap_hash`, and ciphertext lengths as in section 2.4 (`Malformed`); then both hashes (`HashMismatch`). A device that needs a wrap it cannot get reports `BlobMissing`.

**Reason.** A device list is append-only, its entries are verified byte for byte, and the server must keep a list for as long as others need it, even after the account is deleted (03 section 4.1). Anything inside an entry therefore stays for good. With hashes, the list stays verifiable, and the wrapped keys go when the account does (06 section 3.17; M4-05).

`RotationReason`: `0x0001` sign_up, `0x0002` device_removed, `0x0003` registration_changed, `0x0004` recovered, `0x0005` recovery_kit_replaced, `0x0006` designee_removed, `0x0007` manual, `0x0008` designee_exposed. Other codes are `Malformed`.

Checks at 00 section 7.4 step 10, run by every verifier of the device list, in order:

| Check | Rule | Error |
|---|---|---|
| V-1 | `generation` is 1 for the first record in the log, otherwise the previous record's generation plus 1 | `GenerationOutOfOrder` |
| V-2 | `uek_public_key` passes 00 section 3.4 and occupies no earlier key slot in the log | `Malformed`, `Duplicate` |
| V-3 | `previous_wrap_hash` is present if and only if `generation > 1` | `Malformed` |
| V-4 | `reason` is sign_up if and only if `generation = 1` | `Malformed` |
| V-5 | `recovery_key_hash` equals the `RK_enc` key hash of the Recovery Kit slot that is active once this entry is applied (for the genesis, the slot it introduces) | `WrongRecipient` |
| V-6 | The signer is an active device or the active Recovery Kit slot in the entry's authorization state (00 section 8.6 rule 1; the genesis follows 00 section 7.4 step 4), or, for 03's `recovery_reset` only, a designee authorized by 03 section 3.2.1 | `Unauthorized` |

Only the user's own devices can confirm the encrypted links (3.3). Other verifiers of the list see only hashes, and never ask for the wraps.

**How devices learn the current generation:** only from their pinned device list. Server push messages only prompt a refresh.

### 2.7 Rules for statements that carry 01 payloads

01 owns no statement type. 03 and 04 MUST apply these rules when their statements carry 01 payloads.

| Item | `AccountKeyGeneration` in a device-list entry (03) | `KeyWrapBody` of kinds `0x0001`, `0x0005` in a key-wrap statement (04) |
|---|---|---|
| Signature label | `arg/S1/sig/device-list-entry` | `arg/S1/sig/key-wrap` |
| Observed heads | 00 section 7.6 defaults; the head of each designee's list that section 3.4, step 7, used | 00 section 7.6 defaults; for `0x0005`, also the designee's device-list head and the roster head of the designation's organization |
| Authorization | V-6 | An active device of the user |
| Recipient | The active kit (V-5) | Checked in the verifier's current pinned state (00 section 8.6, rule 3). `0x0001`: an active device of the user. `0x0005`: a designee D such that the user's list holds an active `recovery_designation` (O, D), D is active in O's `recovery_designees`, and D's list anchor equals `designee_anchor` (03 section 3.2.1, items 1 to 3, except the user's own membership in O: only the signer checks it, so that a successor handover still opens after the user has left; 06 sections 2.9, 3.13). The signer checks the recipient at its own pinned heads (3.4, steps 6 and 7). Error: `Unauthorized` |
| Stale-signer rule | 00 section 8.6, unchanged | Overridden for `0x0001` (below) |
| Replay and supersession | A generation never repeats (V-1). A newer generation supersedes older ones as current, never as history | Wraps with equal context hold the same key (3.2, step 10), so duplicates are harmless. A wrap below the current generation is history only |

**Override for kind `0x0001`.** The signer's authorization state is taken at the user's device-list head named in the statement's observed heads (as in 00 section 8.6 rule 2), not at the verifier's current head. *Reason:* the recipient is still checked in the verifier's own state (Recipient row), and the wrapped key is confirmed against the published `UEK_n`, so a signer removed later can deliver only a key it already held to a device already entitled to it. Without the override, removing the device that created generation `n` would invalidate the other devices' wraps for `n`, and none could open `AK_n` to create `n+1`.

## 3. Procedures

### 3.1 Sign-up keys

Party: the first device. 06 owns the flow; these are its key steps, in order.

1. The chip creates `DK_sig` and `DK_enc` (07). The device draws `user_id`, `device_id` and the Recovery Kit slot's `device_id` as `Random(16)` each.
2. OPAQUE registration (02) yields `export_key`. Derive `KEK_mp` (KD-1); zeroize `export_key`.
3. `AK_1 = Random(32)`. Derive `AWK_1` (KD-2) and `UEK_1` (KD-3).
4. `RKS = Random(32)`. Derive `RK_sig` and `RK_enc` (KD-4, KD-5). 06 shows the kit to the user.
5. Inner box: `AeadSeal("arg/S1/aead/ak-under-kek", KEK_mp, Encode(WrapContext{0x0002, AccountKeyRef{u,1}, UserRef{u}}), AK_1)`.
6. Device wrap: `HpkeSeal("arg/S1/hpke/ak-to-device", DK_enc.pk, Encode(WrapContext{0x0001, AccountKeyRef{u,1}, DeviceKeyRef{u, d, KeyHash(0x0002, DK_enc.pk)}}), Encode(inner box))`.
7. Recovery wrap: `HpkeSeal("arg/S1/hpke/ak-to-recovery-kit", RK_enc.pk, Encode(WrapContext{0x0004, AccountKeyRef{u,1}, RecoveryKeyRef{u, rk_d, KeyHash(0x0005, RK_enc.pk)}}), AK_1)`.
8. Build `AccountKeyWraps{1, absent, recovery wrap}` and `AccountKeyGeneration{1, UEK_1.pk, sign_up, absent, KeyHash(0x0005, RK_enc.pk), CiphertextHash(recovery wrap)}` for the device-list genesis (03).
9. **Self-check:** open the device wrap through the chip and the inner box with `KEK_mp`, open the recovery wrap with `RK_enc`, and compare both results with `AK_1` in constant time. Any failure aborts sign-up before anything is uploaded.
10. Personal vault: `VK_1 = Random(32)`, wrapped as kind `0x0006` under `AWK_1`.
11. Zeroize `KEK_mp`; zeroize `RKS` and the kit's private keys after 06's last use.
12. Upload in order: device-list genesis (03), the device wrap's key-wrap statement (04), vault genesis (05).

### 3.2 Opening the device wrap (password unlock)

Party: an active device of the user. Preconditions: a pinned device list, and an OPAQUE login (02) that has authenticated the server.

| Step | Action and check | On failure |
|---|---|---|
| 1 | Derive `KEK_mp` (KD-1); zeroize `export_key` | — |
| 2 | `n` = current generation of the pinned device list, refreshed per 03 when online | — |
| 3 | Verify a key-wrap statement carrying kind `0x0001` for this device and generation `n`: 00 section 7.4, 04's checks, section 2.5 | That statement is rejected; if none is valid, step 12 |
| 4 | Expected context `WrapContext{0x0001, AccountKeyRef{u,n}, DeviceKeyRef{u, own device_id, KeyHash(0x0002, own DK_enc.pk)}}` equals the carried one | `WrongRecipient` |
| 5 | `HpkeOpen` whose key agreement with `DK_enc` runs inside the chip (00 section 2.3, item 4; 07) | `DecryptFailed`; report `integrity` (00 section 10.3) |
| 6 | Decode the plaintext strictly as an `AeadBox` with a 48-byte ciphertext | `Malformed` |
| 7 | `AeadOpen("arg/S1/aead/ak-under-kek", KEK_mp, inner context, inner box)` | `DecryptFailed`. Usually a wrap under an older registration: refresh and look for a newer generation. Never try another key |
| 8 | The plaintext is exactly 32 bytes | `Malformed` |
| 9 | Zeroize `KEK_mp`, unless a rotation (3.4) starts in this unlock | — |
| 10 | **Key confirmation:** `KeyHash(0x0003, pk)` of `UEK_n` derived by KD-3 equals that of generation `n`'s `uek_public_key` | `KeyMismatch`: zeroize `AK_n`, keep the statement as evidence, alert the user (a device of the user signed a wrong key) |
| 11 | Unlocked. Replace the local-unlock wrap if it holds an older generation (02) | — |
| 12 | Only a wrap for `k < n` is valid: run steps 4 to 10 for `k`. The device is **behind**: it MAY read what `AK_k` reaches, MUST NOT create keys, wraps or writes, and asks another device for a wrap (06). No valid wrap: `NoKeyPath`, stay locked | — |

Local unlock (02, 07) yields `AK_k` from the local-unlock wrap. The device MUST run steps 8 and 10 on it. If `k` is below the pinned current generation, step 12 applies until it obtains `AK_n`.

**Link check.** A device that still holds `AK_(n−1)` in memory when it first obtains `AK_n` of a generation it did not create MUST, before it zeroizes `AK_(n−1)` or replaces its local-unlock wrap, open generation `n`'s `previous_wrap` as in section 3.3 and compare the result with its `AK_(n−1)` in constant time. On failure it alerts the user and keeps the record and the wraps as evidence. History below `n` then opens only through the Recovery Kit wraps of older generations (06 section 3.6, Retention); v0.1 defines no repair of a broken link. A wrap that the server does not send is not a broken link (3.3, "A missing wrap").

### 3.3 Walking the account-key chain

Party: an unlocked device that needs `AK_k`, `k < n`, to open a wrap made to an older generation.

```
a = AK_n
for j = n down to k + 1:
    rec = AccountKeyGeneration of generation j, from the pinned device list
    w   = AccountKeyWraps of generation j, checked against rec (2.6)   // BlobMissing, Malformed,
                                                                       // HashMismatch: stop
    awk = Derive("arg/S1/kdf/ak-wrap", a, "", Encode(AccountKeyRef{u, j}), 32)
    b   = AeadOpen("arg/S1/aead/ak-chain", awk,
                   Encode(WrapContext{0x0003, AccountKeyRef{u, j−1}, AccountKeyRef{u, j}}),
                   w.previous_wrap)                         // DecryptFailed: stop
    require len(b) = 32                                     // Malformed: stop
    require KeyHash(0x0003, DeriveP256("arg/S1/kdf/uek", b, Encode(AccountKeyRef{u, j−1})).pk)
            = KeyHash(0x0003, uek_public_key of generation j−1)   // KeyMismatch: stop
    zeroize awk; if j < n: zeroize a
    a = b
return a                                                    // zeroize after use (3.10)
```

On failure, data reachable only below the failing link is unreadable. The device alerts the user and keeps the record and the wraps as evidence. The chain is one-way: `AK_k` reveals nothing about any generation above `k`.

**Where the wraps come from.** A device keeps the `AccountKeyWraps` of its own list in its local cache (05 section 3.13). It asks the server only for the generations from 2 upward that it lacks (03 section 4.3), checks each (2.6) before it keeps it, and drops one that fails.

**A missing wrap.** The server can withhold a wrap or send another one. That is a denial of service, never a wrong key. The device MUST NOT treat it as damage of its own data:

1. A wrap that is missing and not needed changes nothing. The device asks again at its next unlock.
2. If a needed one is missing or does not match its record, the operation that needs it fails with `BlobMissing` or `HashMismatch`. If the local cache itself needs it, the unlock fails with that code and the cache stays as it is. Reason: building the cache anew would let the server make a device forget its pinned heads and the changes it has not sent yet.
3. A `recovery_wrap` that the server lost or withholds is noticed only when the Recovery Kit is used.

**Retention.** All generations are retained: a device list keeps its records for its own life, and the server keeps the wraps for the life of the account. v0.1 defines no pruning. Rotations are rare (3.6), a record is at most 168 bytes, and the `AccountKeyWraps` of a generation are at most 198.

### 3.4 Creating generation n+1

Party: an active device of the user, or the recovering device (06). Preconditions:

- **P-1.** Unlocked with a confirmed `AK_n`, where `n` is current in a device list refreshed during this operation (03 freshness rules).
- **P-2.** `KEK_mp` from a login or registration in this unlock; after a re-registration, the new one's. A device MUST NOT persist `KEK_mp` to rotate later; without it the rotation waits for the next password entry (3.6, rule 3).

Steps:

1. `AK_(n+1) = Random(32)`; derive `AWK_(n+1)` and `UEK_(n+1)`.
2. `previous_wrap = AeadSeal("arg/S1/aead/ak-chain", AWK_(n+1), Encode(WrapContext{0x0003, AccountKeyRef{u,n}, AccountKeyRef{u,n+1}}), AK_n)`.
3. Seal `AK_(n+1)` to the `RK_enc` of the Recovery Kit slot that is active once the record's entry is applied (kind `0x0004`; V-5). When the same operation replaces the kit (3.5, rule 5; 06 sections 3.7, 3.10), this is the new kit.
4. Build the `AccountKeyWraps` of the two boxes and the record with their hashes, and check the record against V-1 to V-5.
5. Make the inner box of `AK_(n+1)` under `KEK_mp`.
6. For each device that will be active after this operation, seal the inner box to its `DK_enc` (kind `0x0001`). Each recipient gets a separate seal (00 section 2.2, rule 3). Skip any device removed in the same operation; any device awaiting admin approval, that is, neither approved by `device_status` nor implicitly approved in an organization where the user is active and policy `0x0002` is true (03 section 3.3); and any device barred in a business organization where the user is active (06 sections 3.4.6, 3.6). A device awaiting approval receives its wrap once approved (06 section 3.4.7).
7. **Designees.** For each designation (O, D) active in the user's verified list (03 section 2.2) that meets 03 section 3.2.1, items 1 to 3, at the pinned heads (D active in O's roster and in its `recovery_designees`, the user an active member of O, D's list anchor equal to `designee_anchor`), seal `AK_(n+1)` to D's current `UEK_m`, taken from D's verified device list (kind `0x0005`, 3.8). Never seal to a roster designee without the user's own designation. 03 section 3.7.4 applies. Skip D, and seal later under section 3.6 (row "Designee's generation advances"), while either holds:
   - D's list holds an exposure event (3.5, rule 3) that no later generation of D covers;
   - this generation has an exposure reason other than designee_exposed, D's list holds an active designation naming the user, and D's current generation entry names no head of the user's list at or after the exposure events this generation covers. D's current `AK` may then be sealed to an exposed `UEK` of the user.

   The generation's entry names the head of each D's list used here (2.7).
8. Personal vault keys (3.9): for an exposure reason, create a new version of each and wrap it under `AWK_(n+1)`. Otherwise re-wrap the current version under `AWK_(n+1)` (SHOULD).
9. **Self-check:** open this device's new wrap (chip, then `KEK_mp`) and `previous_wrap`, and confirm the results against `UEK_(n+1)` and `UEK_n`. Abort on failure; nothing is uploaded.
10. Keep `KEK_mp` only until this operation ends (step 11 commits, it aborts, or the rotation to `n+2` of section 3.5, rule 3, finishes); then zeroize it.
11. Submit the device-list entry carrying the record, with the `AccountKeyWraps` in its `Detached` (03 section 2.2), and wait until it is committed. Then submit the key-wrap statements (their observed heads name the new head) and the vault-key wraps (05).
12. On a conflict (03 section 4.2), zeroize `AK_(n+1)`, its derivatives, the record, its `AccountKeyWraps` and every other wrap made for it. Unlike 03 section 3.5, step 5, the record is not re-signed at the new head: nothing computed at an older head is ever submitted. If the new entries include a generation `n+1`, adopt it (3.2) and apply section 3.5. Otherwise restart from P-1 on the new head, for example after a concurrent removal or kit replacement.
13. Replace the local-unlock wrap (02); zeroize `AK_n` (reachable through the chain).
14. For reason device_removed, recovered or manual, hand 04 the shared vault keys, group keys and grants reachable from `UEK_k`, `k ≤ n` (3.6). Other reasons hand 04 nothing (5.5, item 7).

### 3.5 Concurrent rotations and fencing

1. The device list serializes generations: one record per number (V-1). The first committed wins.
2. Wraps of a losing `AK_(n+1)` fail key confirmation everywhere (`KeyMismatch`), because the published `UEK_(n+1)` belongs to the winner.
3. **Fencing.** An exposure event is an entry of a device list that is `remove_device`, `recovery_reset`, `replace_recovery_kit`, a `recovery_designation` remove, or an account-key generation with reason manual. A generation covers an event of the user's own list only if its record is in that entry or follows it in chain order, subject to rule 5. An exposure of `AK_n` through a designee (3.6, rule 4) is covered by any generation above `n`, because section 3.4, step 7, never seals to an exposed `UEK`. A device whose rotation lost MUST check this, and rotate to `n+2` if the winner does not cover every event its own rotation covered.
4. A device that knows of an uncovered exposure event MUST NOT wrap new keys under `AWK_n` or encrypt new content under a vault-key version reachable from `AK_n`. It prompts for the master password to rotate, or waits for another device's rotation.
5. **Kit introduced by a removed device.** A generation does not cover the removal of a device T with advisory reason 2 or 3 (03 section 2.2) if the Recovery Kit slot active once the generation's entry is applied was introduced by T, or by a device that T added, directly or through devices it added, and that is no longer active. That device, too, is judged once the generation's entry is applied, so removing it later does not undo the cover. A kit's introducer is the signer of the entry that introduced it (03 section 2.1). The remover MUST then replace the kit in the same operation, before the covering generation (06 section 3.7), and seal only to the new kit (3.4, step 3). A kit introduced by a device that stays active is accepted: the user kept that device after reviewing what T added (06 section 3.5), and a remover that T added can itself replace the kit.

### 3.6 Rotation triggers

| Event | New generation (reason) | Personal vault keys | Other keys |
|---|---|---|---|
| Sign-up | 1 (sign_up) | `VK_1` | — |
| Device removed (06) | MUST (device_removed) | MUST rotate | Shared vault keys, group keys and item grants reachable from `UEK_k`, `k ≤ n`: MUST rotate (04). Items sealed to the device: re-key and rotation queue (04) |
| Recovery (06) | MUST (recovered) | MUST rotate | As for device removal, for every removed device |
| OPAQUE re-registration: password change, server OPAQUE key change | MUST (registration_changed) | SHOULD re-wrap; no rotation | Local-unlock wrap re-created (02) |
| Recovery Kit replaced | MUST (recovery_kit_replaced) | MUST rotate | — |
| Designee removed: a `recovery_designation` remove in the user's list (rule 5) | MUST (designee_removed) | MUST rotate | — (5.5, item 7) |
| Designee exposed: the user's current `AK_n` is sealed to a designee `UEK` that an exposure event has superseded (rule 4) | MUST (designee_exposed) | MUST rotate | — (5.5, item 7) |
| Designee's generation advances | No | No | Seal the current `AK` to the new `UEK` as in section 3.4, step 7, at the next unlock (SHOULD); request deletion of the old wrap |
| Suspected compromise | MUST (manual) | MUST rotate | As for device removal |
| Device enrolled | No | No | Existing inner box sealed to the new `DK_enc` (06) |
| Group or vault membership change | No | No | 04 |

Rules:

1. Exposure reasons are device_removed, recovered, recovery_kit_replaced, designee_removed, manual and designee_exposed.
2. Every OPAQUE re-registration MUST be followed by a new generation in the same operation. All device wraps of one generation are then under one registration's `KEK_mp`, and a wrap under a deleted registration is never needed again.
3. A required rotation that lacks `KEK_mp` is pending. The client MUST ask for the master password at the next opportunity, and applies section 3.5 rule 4 meanwhile.
4. **Designee exposed.** The user's current `AK_n` is exposed through a designee when a kind `0x0005` statement of the user seals it to a designee's `UEK_m` and the designee's verified list holds an exposure event (3.5, rule 3) after record `m`. The user's devices check for this at every online unlock, replaying each designee's list at least to the newest head that their pinned rosters name (03 sections 3.6, 3.7.4). A generation with reason designee_exposed is not an exposure event for anyone else, so the trigger does not propagate (5.5, item 8).
5. **Designee removed.** A device of the user MUST append a `recovery_designation` remove when the user withdraws consent, and when the designation stops meeting 03 section 3.2.1, items 1 to 3 (03 section 5.3, item 2), which includes the user leaving or being removed from the organization. After the user leaves or is removed from a business where policy P-A (06 section 2.10) is true, the device appends it once the successor-handover window of 06 section 3.13, step 4, has closed, so that the organization's vaults can still pass to a successor (plan section 6, Offboarding, step 5).

**Reason for the designee rows.** Only the server withholds designee wraps until an approved recovery (plan residual risk 7). A removed designee, or whoever learned an exposed designee's `AK`, may therefore already hold the user's `AK_n`. The rows apply the plan's rule for a revoked device, whose rotation "is not optional" ("What revocation does and doesn't do", item 2), to keys reached through a designee wrap.

### 3.7 Recovery Kit keys

**Creating** (at sign-up or replacement):

1. `RKS = Random(32)`; derive `RK_sig` and `RK_enc`. The kit MUST carry `RKS` and `user_id`, both inputs to KD-4 and KD-5; 06 defines its format.
2. The device list records the slot's public keys (03, 06). A replacement is one `replace_recovery_kit` entry (03 section 2.2) that adds the new slot, retires the old one and carries generation `n+1` (recovery_kit_replaced; device_removed or manual when it is part of a removal or a suspected compromise, 3.5 rule 5). Within a device removal (3.5, rule 5) that one generation covers both events.
3. `RKS` and the private keys are zeroized when 06's steps finish. No device stores `RKS`.

**Opening** (recovering device; 06 owns authorization, waiting periods and notifications):

| Step | Action and check | On failure |
|---|---|---|
| 1 | Decode `RKS` and `user_id` from the kit (06) | 06 |
| 2 | Derive `RK_sig` and `RK_enc` | — |
| 3 | Fetch the device list and replay it from its genesis, checking possession signatures (03 section 3.10, steps 1 and 2). `KeyHash(0x0004, RK_sig.pk)` and `KeyHash(0x0005, RK_enc.pk)` MUST equal the active slot's keys at its head | `KeyMismatch` (wrong kit or substituted list): stop |
| 4 | Take generation `n`'s record; `recovery_key_hash` MUST equal `KeyHash(0x0005, RK_enc.pk)`. Fetch generation `n`'s `AccountKeyWraps` in the recovery session (03 section 4.3) and check them against the record (2.6) | `WrongRecipient`, `BlobMissing`, `Malformed`, `HashMismatch` |
| 5 | `HpkeOpen("arg/S1/hpke/ak-to-recovery-kit", RK_enc.sk, Encode(WrapContext{0x0004, AccountKeyRef{u,n}, RecoveryKeyRef{u, slot device_id, recovery_key_hash}}), recovery_wrap)` | `DecryptFailed` |
| 6 | 32 bytes; key confirmation against `UEK_n` | `Malformed`, `KeyMismatch` |
| 7 | Continue in 06: new device, new registration, generation `n+1` (recovered), all old devices removed | — |

**Note.** Step 3 makes the kit an anchor for the device list. The kit's public keys are not secret, but its possession signature, made with `RK_sig`, binds them to this user, slot and chain position and names the real introducer (03 section 2.1). A server therefore cannot lift the kit record into a forged list. Freshness still rests on the server (plan section 2, residual risk 8).

### 3.8 Recovery designee wraps

**Sealing** (the user's device): take the designation from the user's own verified device list (03 section 2.2), check it against the roster as in section 3.4, step 7, and take the designee's `UEK_m` from the designee's verified device list, whose anchor the roster binds (03). Seal `AK_n` as kind `0x0005` with `WrapContext{0x0005, AccountKeyRef{u,n}, UserKeyRef{designee, m, KeyHash(0x0003, UEK_m.pk)}}` in a key-wrap statement (2.7). Re-seal at every new generation of either party (3.6), subject to the skips of section 3.4, step 7.

**Opening** (the designee's device, only after an approved recovery, 06):

1. Verify the statement per 00 section 7.4 and section 2.7. Errors: 00 codes.
2. Expected context: the designee's own `user_id`, a generation `m` it can reach, and `KeyHash(0x0003, UEK_m.pk)`. Error: `WrongRecipient`.
3. Derive `UEK_m`, walking the chain if `m` is below current (3.3), and `HpkeOpen`. Error: `DecryptFailed`.
4. 32 bytes, and key confirmation against the recovered user's published `UEK_n`. Errors: `Malformed`, `KeyMismatch`.
5. Hand over per 06, then zeroize the recovered key.

v0.1 has no cryptographic quorum: any single designee holding a wrap can open it (open question 7).

### 3.9 Vault-key versions and item-key rewrap rules

05 owns the vault log and item encryption; 04 owns shared-vault and group rotation. Key-level rules:

1. Vault-key versions are `u32` from 1, each exactly one above the last. New item keys are wrapped only under the newest verified version; a lower version is never accepted as current (`RolledBack`).
2. Each version wraps its predecessor (`arg/S1/aead/vault-key-chain`, 05), so the newest reaches all history, and only downward.
3. A personal `VK_v` is wrapped as kind `0x0006` under `AWK_n`. An opener builds the expected context from the vault's verified log and its own generation, then checks a 32-byte plaintext. Errors: `WrongRecipient`, `DecryptFailed`, `Malformed`.
4. **Lazy for existing ciphertext.** Rotating a vault key neither re-encrypts existing items nor re-wraps their item keys; they stay under `VK_v`, reached through the chain. *Reason:* whoever held `VK_v` could already decrypt them, and re-encryption cannot remove that knowledge ("delivered means assume known", plan); the rotation queue (04) handles the credentials.
5. **Eager for new writes.** After a vault key rotates, or after an item key was delivered to a party whose access ended (grant revoked or expired, recipient device removed), the next write of each affected item MUST use a fresh `IK = Random(32)` wrapped under the newest version. An item key MUST NOT be reused once any key that wrapped or received it is exposed. Otherwise 05 MAY keep an item's key across edits.
6. A client MAY re-key items eagerly to shorten chains. It is never required.

### 3.10 Memory lifetime and zeroization

General rules for the core:

- **Z-1.** Every secret is held in a type that zeroizes on drop (`zeroize`, `secrecy`; plan section 3.7) and implements no `Clone`, `Debug`, `Display` or serialization beyond this file's encodings.
- **Z-2.** No key of this file reaches persistent storage, logs, crash reports, IPC, the UI or the extension, except inside a wrap defined here. The app's channel keys (08 section 2.8) follow the same rule, with the encrypted cache as their only store. An item's secret fields (05 section 2.2, rule 6) leave the core only when the user reveals, copies or exports them, or through the fill channel (08 section 3.7); 04 section 3.7 allows less for fill-only items.
- **Z-3.** Pages holding `AK`, `AWK`, `UEK` private keys and vault keys SHOULD be locked against swapping (`mlock`, `VirtualLock` [unverified: per-platform limits]). Core dumps are disabled (plan section 7).
- **Z-4.** Every error path zeroizes its intermediates (as RFC 9807 section 4.1.3 requires for envelope recovery). Secrets are compared in constant time (`subtle`).
- **Z-5.** Lock events: idle timeout, sleep, screen lock, user switch, exit (plan section 7), and learning that this device was removed. Lock zeroizes every key whose row below says "on lock". It MUST NOT wait for an answer from the server: an operation with the server that is under way may go on for a few seconds at most, and the client then treats it as one whose answer was lost. A sign-up, an enrollment or a recovery that is being committed holds nothing unlocked yet. It runs to its end, and the account is then locked.

| Key | In core memory | Zeroized |
|---|---|---|
| `MP` | From entry until OPAQUE and the local Argon2id step finish | Immediately after, and on any error |
| `export_key` | Until KD-1 | Immediately after KD-1 |
| `KEK_mp` | During 3.2 or 3.4; on a new device, its pending session (at most 30 minutes, 02 section 3.3) | 3.2 step 9, 3.4 step 10, or the end of the pending session |
| Inner box | While unlocked, for enrollment | On lock. Never persisted outside a device wrap; never sent to the server |
| `AK_n` (current) | While unlocked | On lock |
| Older `AK_k`, any `AWK`, `UEK` private keys | During the operation that needs them | At its end |
| Vault keys | While unlocked; SHOULD be evicted when unused | On lock |
| Item keys | One item operation | Right after it |
| `RKS`, Recovery Kit private keys | Kit creation or recovery | At the end of 06's step |
| Session keys | The session | At session end or lock |
| Chip keys (tier A, B) | Never | — |
| Tier C device private keys | One operation (07) | Right after it |
| HKDF PRKs, DeriveKeyPair candidates, HPKE secrets, including the DH output `Z` that a chip returns to the core (07 section 3.2.2) | Inside the function | Before it returns |

Note: zeroization in Rust is best effort, because moves and temporaries can leave copies (spike finding: `spikes/hpke-core/README.md`). Text in the webview, such as the typed `MP`, cannot be zeroed reliably (plan section 7).

## 4. Server-side rules

### 4.1 What the server stores and never receives

It stores device-list entries (with generation records), key-wrap statements and OPAQUE records (02). It MUST NEVER receive `MP`, `export_key`, `KEK_mp`, an inner box, `AK`, `AWK`, private keys of `UEK`, `RK` or devices, `RKS`, or any vault or item key outside a wrap.

### 4.2 What the server checks

These checks serve availability and defence in depth. The server runs them with the shared protocol crate.

- **S-1.** Run 00 section 7.4 steps 1 to 10 on every key-wrap statement with a kind from this file, against its copy of the device list, and refuse failures.
- **S-2.** Serve a kind `0x0001` wrap only to the device it addresses, over a session that device authenticated (02).
- **S-3.** Serve a kind `0x0005` wrap to its designee only after an approved recovery's waiting period (06), and to no one else except the user's own devices, which cannot open it and need it for section 3.6, rule 4.
- **S-4.** On device removal, delete every wrap addressed to the device, end its sessions and stop answering it (plan section 3.5).
- **S-5.** On re-registration, delete the previous OPAQUE record (02).
- **S-6.** Accept one generation record per number (03).
- **S-7.** Delete wraps of a losing rotation. MAY delete a device's older-generation wraps once it has fetched its current one.
- **S-8.** Never delete generation records.

### 4.3 What the server is never relied on for

Confidentiality of any key; authenticity of any key, wrap or record; which generation is current; the deletions of S-4 and S-5 (plan 3.5: "provided the server really deleted the record"). Freshness for a new or recovering device, and the designee and emergency waiting periods, rest on the server alone (residual risks 7 and 8; plan section 6).

## 5. Security considerations

### 5.1 Threat-model hooks

| Id | Defence in this file, or why out of scope |
|---|---|
| SC-01 Substitute keys | Every key sealed to comes from the sealer's verified device list or roster, never with the request. `WrapContext` binds its `KeyHash`, which openers compare with their own key. Key confirmation exposes a published `UEK` that does not match `AK`. |
| SC-02 Inject wraps | Wraps travel only in signed statements authorized by section 2.7 and are opened only after 00 section 7.4 commits them. The server cannot make an inner box (it lacks `KEK_mp` and `AK`). A signed but wrong `AK` fails key confirmation. |
| SC-03 Roll back | The pinned current generation never decreases; older wraps open only as history; generations are contiguous (V-1). An old OPAQUE record yields only old-generation wraps. New devices: residual 8. |
| SC-04 Freeze | Not preventable here: a frozen device never sees `n+1` and keeps using `AK_n`. Inside organizations, new sharing is bounded by the checkpoint age `M` through fences and refusal when stale (03 sections 3.6, 3.7). Outside organizations, and for personal-vault writes, nothing bounds it (03 section 6.5, question 2; THREAT_MODEL RR-11). The offline window `W` limits only offline local unlock (02 section 3.9). |
| SC-05 Fork | Two records for one generation are a device-list fork (03). Honest concurrent rotations serialize (3.5). |
| SC-06 Withhold | A withheld record is SC-04. A withheld device wrap leaves the device behind and read-only (3.2, step 12). The chain and recovery wrap cannot be withheld apart from the device list. Withheld designee wraps deny recovery. |
| SC-07 Reorder | Wraps arriving before their generation's record are `Pending`; the chain walk ignores delivery order. |
| SC-08 Downgrade | No parameter, size or format is received. Lengths are exact (2.4) and `box_type` must match the kind. |
| SC-09 Swap | `WrapContext` binds kind, wrapped key (owner, generation or version) and wrapping key (owner, device, key hash). Each kind has its own label; the two layers differ in both. |
| SC-10 Observe metadata | The server sees device counts, generations, rotation times and reasons, and designees. Boxes have fixed sizes. Accepted (residual risk 3). |
| SC-11 Replay | A replayed wrap holds the same confirmed key and never moves the current generation. A replayed record fails the chain. |
| SC-12 Guess passwords offline | A correct guess gives `KEK_mp`, which opens only inner boxes; these exist only inside seals to chip-held `DK_enc` and never reach the server. Residual: tier C devices and local-unlock wraps (02, 07). |

### 5.2 Other adversaries

| Adversary | Effect on keys |
|---|---|
| Insider (member or admin) | Reaches another user's `AK` only as their designee (3.8). Admin approval of a device is a roster entry and gives no key (plan section 3.5). |
| Thief, locked device | Needs `MP` plus the server's rate-limited login or the chip-gated local unlock. Removal (S-4, S-5) stops the online path; the offline window stays (residual 9). |
| Malware, unlocked device | Reads `AK_n` and everything held in memory, and can use the chip, for example to add devices or replace the kit. Rotation after detection protects only later data, and only once the kit and devices it introduced are replaced or removed (3.5, rule 5; 06 section 3.5). |

### 5.3 Compromise impact

"Recovered by" means future data is protected again. Data the attacker could already read stays exposed.

| Key held by attacker | Attacker gets | For how long | Recovered by |
|---|---|---|---|
| `MP` alone | Online login to "pending device" only (plan section 3.2); no keys | Until changed | Password change (02) |
| `MP` and a device's chip | Unlock of that device; current `AK`; what `DK_sig` use gives | Until removal; offline window if offline | Removal, generation `n+1` sealed to a kit the device did not introduce (3.5, rule 5), rotation queue |
| `export_key` or `KEK_mp` | Inner boxes of that registration, which still need a `DK_enc` | Until the next registration | Password change (forces a generation) |
| `DK_enc` use | Outer layers addressed to the device, and device-bound item keys directly | Until removal and wrap deletion | Removal; re-key of device-bound items |
| `DK_sig` use | Statements as that device, including adding devices and replacing the Recovery Kit | Until removal (fencing, 00 section 8.6) | Removal; replacement of a kit it introduced (3.5, rule 5); review of the devices it added (06 section 3.5) |
| `AK_n` | All `AK_k`, `UEK_k` for `k ≤ n`; personal vaults; everything sealed to those `UEK`s, including the `AK` of users who designated this user. No signing power | Generations `≤ n`, forever | Generation `n+1` and the rotations of section 3.6 |
| `UEK_n` private key | Everything sealed to `UEK_n` | As above | As for `AK_n` |
| `VK_v` | Items under versions `≤ v` | Until `v+1` and re-key on write | Rotation (3.9), rotation queue |
| `IK` | One item's versions under it | Until re-keyed | Fresh `IK` on next write, rotation queue |
| Group key | Vault keys sealed to the group | Until next group version | Group and vault-key rotation (04) |
| `RKS` | `RK_sig`: can add devices (06). `RK_enc`: current and every older `AK` | Until replaced; old recovery wraps stay openable | Kit replacement with generation `n+1` (3.7) |
| Designee's `UEK` | The user's `AK` sealed to it, with the server's copy of the wrap | Until the user's next generation | Designee's rotation, then the user's rotation (designee_exposed, 3.6, rule 4) |
| Session keys | Session actions; no key material | One session | Session end |

### 5.4 Where this file composes primitives

These are this file's own compositions (00 section 2.3, items 1 to 3) and are external-review targets:

1. `WrapContext` and the labels of section 6.1 as AEAD and HPKE context.
2. The two-layer wrap: an AEAD box under a password-derived key, sealed by HPKE to a chip key (kinds `0x0001`, `0x0002`).
3. KD-2: a wrapping subkey derived from `AK_n`, which is also the input to KD-3.
4. KD-4: a DHKEM DeriveKeyPair scalar used as an ECDSA key.
5. Key confirmation: accepting a symmetric key only if a key pair derived from it matches a signed public key.
6. One-way generation and version chains: each key wraps its predecessor.

### 5.5 Residual risks

1. Rotation needs the master password (3.4, P-2). After an uncovered exposure event, a device stops new personal writes until someone rotates (3.5, rule 4).
2. An `AK` exposure in a business reaches every shared vault and group key the user could read; recovery depends on other parties rotating them (04).
3. With no pruning, an old kit or an exposed generation opens all history up to its point.
4. The server can postpone a device's knowledge of a new generation (SC-04).
5. On tier C devices `DK_enc` is a software key, so SC-12's defence rests on the OS keystore (07).
6. Zeroization is best effort (3.10).
7. Rotations for kit replacement, designee removal and designee exposure do not rotate shared vault keys, group keys or grants (3.4, step 14). Whoever obtained `AK_n` through the old kit or a released designee wrap keeps what `UEK_k`, `k ≤ n`, opened until their owners rotate for another reason (6.5, question 4).
8. Designee exposure does not propagate (3.6, rule 4). If V designates U and U designates D, an exposure of D makes U rotate but not V, although V's `AK` stays reachable from D's exposed key through two released designee wraps.

## 6. Labels, errors, vectors, dependencies and open questions

### 6.1 Labels used

| Label | Class | Context | Purpose | Status |
|---|---|---|---|---|
| `arg/S1/kdf/kek-mp` | kdf | `UserRef` | KD-1 | Assigned |
| `arg/S1/kdf/ak-wrap` | kdf | `AccountKeyRef` | KD-2, `AWK_n` from `AK_n` | Assigned (00) |
| `arg/S1/kdf/uek` | kdf (`DeriveP256`) | `AccountKeyRef` | KD-3 | Assigned |
| `arg/S1/kdf/recovery-sig` | kdf (`DeriveP256`) | `UserRef` | KD-4 | Assigned |
| `arg/S1/kdf/recovery-enc` | kdf (`DeriveP256`) | `UserRef` | KD-5 | Assigned |
| `arg/S1/aead/ak-under-kek` | aead | `WrapContext`, kind `0x0002` | Inner layer | Assigned |
| `arg/S1/aead/ak-chain` | aead | kind `0x0003` | `AK_(n−1)` under `AWK_n` | Assigned |
| `arg/S1/aead/vault-key-under-ak` | aead | kind `0x0006` | Personal `VK` under `AWK_n` | Assigned |
| `arg/S1/hpke/ak-to-device` | hpke | kind `0x0001` | Outer layer | Assigned |
| `arg/S1/hpke/ak-to-recovery-kit` | hpke | kind `0x0004` | `AK_n` to `RK_enc` | Assigned |
| `arg/S1/hpke/ak-to-recovery-designee` | hpke | kind `0x0005` | `AK_n` to a designee (owner 06; context here) | Assigned |
| `arg/S1/hash/public-key` | hash | 00 | `KeyHash` in contexts and checks | Assigned (00) |
| `arg/S1/sig/device-list-entry`, `arg/S1/sig/key-wrap` | sig | 00 section 7 | Sign the carrying statements | Assigned (03, 04) |

### 6.2 Error codes

| Code | Meaning |
|---|---|
| `KeyMismatch` | A public key derived from a secret (`UEK_n` from `AK_n`, Recovery Kit keys from `RKS`) differs from the one in verified state |
| `WrongRecipient` | A wrap's context names a key, owner or generation other than the one the opener expects |
| `GenerationOutOfOrder` | A generation record is not exactly one above the previous one, or generation 1 is not first |
| `NoKeyPath` | Local state: the device has no openable path to the current generation |

### 6.3 Test vectors required (M1)

Stored in `docs/spec/vectors/01-keys/` (00 section 11):

1. `kek-mp.json`, `ak-wrap-key.json`: KD-1, KD-2 with PRK and `info`.
2. `uek-derive.json`: KD-3 with `ikm`, `dkp_prk`, candidates, `sk`, `pk`, `KeyHash`. A `counter ≥ 1` case takes about 2³² trials to find; failing that, a unit test injects a rejected candidate.
3. `recovery-keys.json`: KD-4, KD-5, and an RFC 6979 low-S signature by `RK_sig`.
4. `key-ref-encoding.json`: every `KeyRef` case and `WrapContext` of kinds `0x0001`–`0x0006`; negatives for unknown `key_class`, generation 0, zero ids, truncation.
5. `ak-to-device.json`: both layers from stated `AK`, `KEK_mp`, nonce and `ikmE`. Negatives: each context field changed, layer labels swapped, inner plaintext of 31 or 33 bytes, wrong `box_type`, 91- or 93-byte ciphertext, another device's wrap, a wrap to a device removed at the verifier's pinned head (`Unauthorized`).
6. `ak-chain.json`: a walk from generation 3 to 1; a link with another generation's context; a `KeyMismatch` link; a wrap that the record does not name (`HashMismatch`).
7. `ak-to-recovery-kit.json`, `ak-to-recovery-designee.json`, `vault-key-under-ak.json`. Designee negatives (`Unauthorized`): a wrap to a roster designee for whom the user's list holds no designation, and one whose designation was removed. Positive: a designee wrap that still verifies after the user left a business with P-A true, before the designation is removed.
8. `account-key-generation.json`: generations 1 (136 bytes) and 2 (168 bytes) accepted; rejected gap, repeat, `previous_wrap_hash` wrongly present or absent, compressed or duplicate key, wrong `recovery_key_hash`, sign_up on generation 2, reason `0x0009`. Also `AccountKeyWraps` of generations 1 and 2 against their records: accepted; another generation, a chain wrap too many or too few, a ciphertext of another length (`Malformed`); another box in either place (`HashMismatch`).
9. `rotation-cover.json`: traces with state digests for section 3.5, rules 3 and 5, and section 3.6, rules 4 and 5: a removal covered; not covered because the active kit was introduced by the removed device, or by a since-removed device it added; covered after a remover that the removed device added replaces the kit; a designee exposure and its cover; two users who designate each other, with the skips of section 3.4, step 7.

### 6.4 Dependencies on other sections

| Id | On | Assumption |
|---|---|---|
| DEP-1 | 02 | `export_key` is released only after server authentication and used only for KD-1 |
| DEP-2 | 02 | Every re-registration is followed by a new generation in the same operation (3.6, rule 2), and the old record is deleted. Each registration SHOULD use a fresh `credential_identifier`, so the OPRF key changes and someone who recorded the old envelope cannot recompute the old `export_key` (RFC 9807 sections 4.1.2, 5.2) |
| DEP-3 | 02, 07 | The local-unlock wrap's context binds `user_id`, `device_id` and generation |
| DEP-4 | 03 | A device-list entry type carries `AccountKeyGeneration`, and `Detached` beside it the `AccountKeyWraps` it names; the genesis carries generation 1; V-1 to V-6 apply |
| DEP-5 | 03 | The device list holds each device's `DK_sig` and `DK_enc`, and one active Recovery Kit slot with both kit public keys |
| DEP-6 | 03, 06 | The user's device list records consent (`recovery_designation`) and the roster records the designee set (`recovery_designees`) and binds designees' device-list anchors; a designee needs both (03 section 3.2.1) |
| DEP-7 | 04 | The key-wrap statement carries `KeyWrapBody` unchanged and applies section 2.7 |
| DEP-8 | 04, 05, 06 | They use the wrap kinds `0x0007`–`0x0012` and `key_class` cases that sections 2.3 and 2.4 assign them, and define those contexts and structures |
| DEP-9 | 04 | Group keys come from `DeriveP256("arg/S1/kdf/group", seed, …)`; what section 3.4, step 14, hands to 04 enters the rotation queue |
| DEP-10 | 05 | Vault-key versions follow section 3.9, rules 1, 2 and 5 |
| DEP-11 | 06 | Flows call sections 3.1, 3.4, 3.7 and 3.8; enrollment re-seals the inner box; the kit carries `user_id`. A removal with reason 2 or 3 replaces a kit that the removed device, or a device it added that is no longer active, introduced (3.5, rule 5). Leaving an organization appends designation removals, in a business with P-A true after the successor-handover window (3.6, rule 5) |
| DEP-12 | 07 | 07 computes `Z = DH(DK_enc, enc)` inside the chip for an `enc` validated in software (00 section 3.4) and returns the 32-byte `Z`; the rest of `HpkeOpen` runs in the core (07 sections 3.2.2, 3.2.3). Chip keys are non-exportable at tiers A and B |
| DEP-13 | 03 | An `account_key_generation` entry names in `observed_heads` the head of each designee's list that section 3.4, step 7, used (section 2.7), and accepts RotationReason `0x0008` |

### 6.5 Open questions

1. *Resolved:* 00 section 6.2 registers `arg/S1/kdf/ak-wrap` and uses `AWK_n` for `ak-chain` and `vault-key-under-ak`.
2. **Re-registration forces rotation (DEP-2).** Simple, but a server OPAQUE key change would rotate every account at its next login.
3. *Resolved.* The designee seals `AK_n` to the recovering device as kind `0x0010` in a `RecoveryRelease` (06 sections 2.7, 3.9); kind `0x0001` is signed only by the user's active devices (2.7).
4. *Decided 2027-01-01 (M4-15, OQ-01: (a), with no 04 event.)* **Extra triggers.** Kit replacement, designee removal and designee exposure MUST rotate (3.6); the plan names only removal, password change and recovery. The cost falls on families: whenever an organizer removes a device, replaces its kit or is recovered, every member who designated that organizer is asked for the master password, and stops personal writes until then (3.5, rule 4). Options:
   - (a) Keep MUST for all three. This applies the plan's "not optional" rotation after revocation to keys reached through a designee wrap. Applied here.
   - (b) Make designee exposure a SHOULD when the designee's only new exposure events are removals with advisory reason 1 or 4 (retired, other).

   A second choice: these rotations do not reach shared vault keys, group keys or grants (5.5, item 7). The alternative is a 04 end-of-access event, under which owners rotate what the user's `UEK_k` reached. Recommendation: (a), with no 04 event in v0.1.
5. *Resolved:* 03 section 2.2 embeds `AccountKeyGeneration` unchanged, with 01's `RotationReason` (03 D10), in `genesis`, `account_key_generation`, `replace_recovery_kit` and `recovery_reset`. DEP-4 and DEP-13 are met.
6. **No pruning** of generations in v0.1. Since v0.13 the wraps of a generation are not part of its record, so that they can be erased with the account (2.6; 03 section 6.5, question 12).
7. **Quorum.** Admin recovery with two of n (plan section 3.6, M6) is not cryptographic here and needs its own design.
8. **`KEK_mp` not retained**, so rotation needs the master password, even for Touch ID users. Retaining it while unlocked would let a memory snapshot open later generations' inner boxes while the device keeps chip access.
9. *Decided 2026-12-09 (P-07, E-07: `hpke =0.15.1` over RustCrypto runs KD-3 to KD-5 in the core on every system.)* **HPKE library.** The spike's `hpke` 0.15.1 uses RustCrypto `p256`, not AWS-LC (`spikes/hpke-core/README.md`, finding 1). KD-3 to KD-5 MUST run in the Rust core with one implementation on every platform, never through a platform API.

### 6.6 References

Accessed 2026-11-28. Downloaded copies are in the session scratchpad, `downloads/*-01keys/`.

| Reference | Facts relied on | Status |
|---|---|---|
| RFC 9180, https://www.rfc-editor.org/rfc/rfc9180.txt (SHA-256 `f45a8b7c…f8f6`) | Section 7.1.3 DeriveKeyPair, bitmask, order; section 4.1 `suite_id`; section 9.2.3 `ikm` reuse | Verified |
| RFC 9807, https://www.rfc-editor.org/rfc/rfc9807.txt (SHA-256 `42410327…cc03`) | `export_key` from `randomized_password` and a random `envelope_nonce` (4.1.2); OPRF key from `oprf_seed` and `credential_identifier` (5.2); `export_key` only after peer authentication (6); intermediates deleted on failure (4.1.3) | Verified |
| RFC 5869, https://www.rfc-editor.org/rfc/rfc5869.txt | Absent salt is HashLen zeros | Verified |
| `spikes/hpke-core/README.md` | `hpke` 0.15.1 `Kem::derive_keypair` matches RFC 9180 vectors; zeroization limits; library finding 1 | Verified (file read) |
| `zeroize`, `secrecy`, `subtle`; `mlock`, `VirtualLock` | Named by the plan; behaviour not re-read | [unverified] |
