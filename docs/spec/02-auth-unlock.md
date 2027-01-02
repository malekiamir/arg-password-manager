# 02. Authentication, sessions and unlock

Arg protocol specification v0.14, file 02 of 09. 2027-01-02: unchanged except this line (`CHANGES.md`). v0.13, 2027-01-01: unchanged except this line and question 10 (`CHANGES.md`). v0.12, 2027-01-01: what a browser gets counts as use of Arg only if somebody is at the computer (2.9) (`CHANGES.md`). v0.11, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.10, 2026-12-28: what counts as idle for the automatic lock (2.9) (`CHANGES.md`). v0.9, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.8, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.7, 2026-12-26: unchanged except this line (`CHANGES.md`). v0.6, 2026-12-25: unchanged except this line (`CHANGES.md`). v0.5, 2026-12-25: unchanged except this line (`CHANGES.md`). v0.4, 2026-12-24: the answers to a wrong request MAC, to an old list at unlock and to an old local record (`CHANGES.md`). v0.3, 2026-12-13: questions decided at the M2 design review are marked. v0.2, 2026-12-09: v0.1 (2026-11-28) updated for the decisions of the M0 review (`docs/DECISIONS.md`, P-01 to P-15; `CHANGES.md`).

This file is normative. Paragraphs headed "Reason" or "Note" are not. It applies `docs/PLAN.md` (sections "The plan in brief", "Hard limits", 2, 3.2, 3.5) and `docs/DECISIONS.md` (suite ARG-S1, D-03, D-04), and uses the conventions of `00-overview.md`. Where they disagree with this file, they win.

## 1. Purpose and scope

### 1.1 What this section owns

The OPAQUE (RFC 9807) profile for ARG-S1 and its library; registration and login; sessions (device-signature binding, classes, request authentication, step-up); enumeration resistance, rate limits and alerts; password change and same-password re-registration; local unlock and the offline window; quick unlock; auto-lock triggers and failure handling.

### 1.2 What it relies on

| Need | Owner |
|---|---|
| `KEK_mp` (KD-1), wrap contexts and kinds, opening the device wrap, generations, zeroization rules | 01-keys.md (sections 2.2–2.6, 3.2, 3.6, 3.10) |
| Device lists, active devices, policy registry, checkpoints | 03-logs.md |
| Key-wrap statements | 04-sharing.md |
| The local cache | 05-vault.md |
| Sign-up, enrollment, revocation, recovery, wipe | 06-lifecycle.md |
| Chip mechanics, protectors, tiers, lockout settings | 07-platform-keys.md |

### 1.3 Terms

| Term | Meaning |
|---|---|
| Online unlock | Unlock through an OPAQUE login (section 3.2) |
| Local unlock | Unlock without the server, from a chip-gated wrap of `AK_n` and the password (sections 3.8, 3.9) |
| Quick unlock | Unlock with an OS user-presence check only (Touch ID, or the macOS login password where 07 uses `.userPresence`), from an in-memory wrap (section 3.10) |
| `W` | Offline window: how long after the last online unlock local unlock works (D-03; 14 days by default) |
| `pw` | The master password (`MP` in 01) after NFKD normalization, as UTF-8 (plan section 3.2) |
| Step-up | A request that also carries a fresh device signature (section 3.5) |

### 1.4 Where this section composes primitives

Review targets, extending 00-overview.md section 2.3, item 7:

1. The OPRF input `Encode(OpaquePasswordInput)`, which adds identities (section 2.3).
2. A device signature over OPAQUE's KE1 that binds the device to the OPAQUE session (section 2.5).
3. HKDF session keys from OPAQUE's `session_key`, and request MACs (section 2.5).
4. A local Argon2id output combined with a chip protector, and the quick-unlock wrap (sections 2.7, 2.8).

## 2. Data structures

### 2.1 OPAQUE configuration for ARG-S1

| RFC 9807 parameter | ARG-S1 value |
|---|---|
| OPRF | P256-SHA256, modeOPRF (RFC 9497) |
| KDF, MAC, Hash | HKDF-SHA256, HMAC-SHA256, SHA-256 |
| KSF | Argon2id v0x13, m = 65,536 KiB, t = 3, p = 4, output 32 bytes, salt `zeros(16)`, no secret or associated data |
| Group (3DH) | P-256 |
| `Context` | `EncLabel("arg/S1/opaque/context")` (25 bytes) |
| `credential_identifier` | `Encode(CredentialIdentifier)` (section 2.3): `user_id` and a fresh `registration_id` |
| `client_identity` | `user_id` (16 bytes) |
| `server_identity` | `DEPLOYMENT_ID`: an ASCII string of at most 64 bytes compiled into the client per deployment |

1. All values are compiled into the client for suite `0x0001`; none comes from the server (00 section 3.2).
2. RFC 9807 section 7 recommends m = 2²¹ KiB, t = 1. ARG-S1 deliberately uses the RFC 9106 second set (plan section 3.2).
3. OPAQUE's own encodings (33-byte compressed points) apply inside OPAQUE messages, which Arg carries as opaque bytes. 00 section 3.3 governs Arg's `PublicKey` only.

**Reason.** `user_id` never changes; an email is not an identifier (00 section 5, rule 6), so it stays out of every OPAQUE input and can change without re-registration. As `client_identity`, `user_id` is under the envelope's `auth_tag`, so naming the wrong account makes login fail (measured). A fresh `registration_id` changes the OPRF key, so a recorded old envelope plus the password cannot recompute an old `export_key` (01 DEP-2).

### 2.2 Implementation: `opaque-ke` 5.0.0-pre.0

`opaque-ke = "=5.0.0-pre.0"` with `default-features = false` and features `argon2`, `std` (the defaults pull in Ristretto255 and `serde`, which ARG-S1 does not use), moving to 5.0.0 when it ships (`docs/DECISIONS.md` E-08, P-07). Arg's own manifest pins `voprf =0.6.0-pre.2`, `argon2 =0.6.0`, `p256 =0.14.0` (features `arithmetic`, `oprf`) and `sha2 =0.11.1`, because `opaque-ke` declares caret ranges and lists `p256` only as a dev-dependency. `crypto-bigint` must resolve to 0.7.9 or later (0.7.6 to 0.7.8 are yanked) and `ctutils` to 0.4.4 or later.

```
CipherSuite ArgS1:
    OprfCs      = p256::NistP256
    KeyExchange = TripleDh<p256::NistP256, sha2::Sha256>
    Ksf         = ArgS1Ksf   // newtype: Default = Argon2id(65536, 3, 4), salt zeros(16), output length = input length.
                             // In 5.x the Ksf trait takes and returns hybrid_array::Array<u8, L>
                             // (libraries.md section 3.3 has the code).
```

1. The client MUST use a KSF newtype whose `Default` is the ARG-S1 configuration. Reason: the library calls `CS::Ksf::default()` when `ksf: None` is passed, and `argon2`'s own defaults are t = 2, p = 1; a forgotten parameter would silently weaken registration and login together.
2. `Context` goes in `ServerLoginParameters` and `ClientLoginFinishParameters`; identities in `Identifiers`; the credential identifier as the byte argument of `ServerRegistration::start` and `ServerLogin::start`.
3. An unknown account is served with `password_file = None`; the library builds a dummy record and selects it in constant time.
4. The client reads `server_s_pk` from both finish results to check the pin (section 2.4).

These names were checked in the 5.0.0-pre.0 source on 2026-12-09; they are unchanged from 4.0.1.

| Check | 4.0.1 (measured 2026-11-28) | 5.0.0-pre.0 |
|---|---|---|
| Builds and runs with the configuration above; `ksf: None` applies the wrapper's default | Yes | Yes (libraries.md appendix A.3) |
| KSF time per run on the development Mac, release build | 86–115 ms (`argon2` 0.5.3) | 102–110 ms per registration or login (`argon2` 0.6.0, without `parallel`) |
| `export_key` equal at registration and login | Yes | Yes |
| KE1, KE2, KE3, RegistrationUpload, `export_key`, `session_key`: 98, 259, 32, 129, 32, 32 bytes (RFC 9807 vector C.1.5) | Yes | M1 test |
| Wrong password; wrong `client_identity`; dummy record; old record under a new credential identifier: all `InvalidLoginError` | Yes | M1 test |
| Re-registration, same password, same credential identifier: new `export_key`, same `masking_key` | Yes | M1 test |
| Re-registration, same password, new credential identifier: new `export_key`, new `masking_key` | Yes | M1 test |
| RFC 9807 vectors C.1.5, C.1.6, C.2.3 (section 6.2, item 1) | Not run | M1 test |

M1 rule: the core's OPAQUE module is not accepted until every "M1 test" row passes as a unit test in the core crate. The published crate does not ship its vector tests, so Arg carries the RFC 9807 vectors itself.

Gaps: RFC 9807 section 9.1 says identities SHOULD enter the OPRF input, and the library takes raw bytes, so Arg passes `Encode(OpaquePasswordInput)`. The library returns one error for envelope and server-MAC failures; both become `AuthFailed` ("wrong password, or the server could not be verified"). The README cites an NCC Group audit of v0.5.0 (June 2021), which covered OPAQUE Draft 03 with Ristretto255, SHA-512 and scrypt only; Argon2, P-256, the `voprf` crate and every later version, this pre-release included, are unaudited (libraries.md section 3.2). Whether the external review or the M4 code audit covers the 5.x and `voprf` 0.6 P-256 paths is open (E-08, D-10).

Dependencies: the 5.0.0-pre.0 tree uses the RustCrypto 0.14 stack (`elliptic-curve` 0.14.3, `crypto-bigint` 0.7.11), which RUSTSEC-2026-0387 does not affect, and shares `p256` 0.14 with `hpke` (E-07). The fallback is `=4.0.1`, which would need a dated RUSTSEC-2026-0387 exception in `docs/DECISIONS.md` and `deny.toml` and would link a second `p256` (0.13).

### 2.3 OPAQUE inputs

```
struct {
    Id          user_id;
    text<64>    server_identity;    // DEPLOYMENT_ID
    text<1024>  password;           // pw
} OpaquePasswordInput;

struct {
    Id          user_id;
    Id          registration_id;    // Random(16), chosen by the registering client
} CredentialIdentifier;
```

1. The client normalizes the password to NFKD, rejects it above 1,024 bytes or with U+0000, and applies no other transformation.
2. `Encode(OpaquePasswordInput)` is the `password` argument of every `ClientRegistration` and `ClientLogin` call.
3. A new device learns `user_id` from `LoginChallenge` (section 2.5). A wrong value makes OPAQUE fail; it cannot make it succeed against another account.
4. The client sends `registration_id` with its RegistrationRequest and need not remember it.

### 2.4 Pinned OPAQUE server keys

`OPAQUE_SERVER_KEYS[DEPLOYMENT_ID]` is a compiled set of one or two OPAQUE server public keys. The client accepts a registration or login only if `server_s_pk` is in the set. This authenticates the server independently of TLS certificates. Rotating the key takes a client release adding the new key, then a same-password re-registration (section 3.7) at each user's next login.

### 2.5 Login and session structures

**2.5.1 Registries**

| `SessionClass` | Code | Allowed calls |
|---|---|---|
| `full` | `0x0001` | All that the user's role allows |
| `pending_device` | `0x0002` | Submit and poll an enrollment request (06; section 3.3, item 3); read the claimed user's device list and its own enrollment messages (offer, SAS messages, handover); end itself |
| `staged_confirmation` | `0x0003` | Commit one staged registration (section 3.1); end itself |
| `recovery` | `0x0004` | Opened by 06's `RecoveryHello`, not by OPAQUE; the calls of section 3.13 |

`HandleKind`: `0x0001` user_id, `0x0002` email.

| `StepUpOperation` | Code | Needs an epoch-0 session under 5 minutes old |
|---|---|---|
| Commit re-registration, new password | `0x0001` | Yes |
| Commit re-registration, same password | `0x0002` | Yes |
| Refresh session | `0x0003` | No |
| End other sessions | `0x0004` | No |
| Change login email | `0x0005` | Yes |
| Delete account | `0x0006` | Yes |
| Recovery call: every request of a `recovery` session (section 3.13) | `0x0007` | No |
| Commit recovery: staged record, `recovery_reset` and wrap (06 section 3.10, step 7) | `0x0008` | Yes |
| Approve an enrollment: the `add_device` append (06 section 3.4.4) | `0x0009` | Yes |
| Replace the Recovery Kit: the `replace_recovery_kit` append (06 section 3.7) | `0x000A` | Yes |
| Designee opens a recovery: its `RecoveryOpen` (06 section 3.9, step 3) | `0x000B` | Yes |

**2.5.2 Login messages**

```
struct {
    u16  suite;
    u16  handle_kind;
    select (handle_kind) {
        case 0x0001: Id         user_id;
        case 0x0002: text<320>  email;
    } handle;
} LoginInit;

struct {
    bytes[32]  login_nonce;   // Random(32), single use, valid 120 s
    Id         user_id;       // real, or fake for an unknown email (section 4.4)
} LoginChallenge;

struct {
    u16                  suite;
    u16                  session_class;
    text<64>             server_identity;
    Id                   user_id;
    Id                   device_id;          // enrolled device, or the new device
    bytes[32]            device_key_hash;    // KeyHash(0x0001, signing public key)
    optional<PublicKey>  candidate_key;      // present iff the signing key is in no device list
    bytes[32]            login_nonce;
    bytes<256>           ke1;                // RFC 9807 KE1, 98 bytes in ARG-S1
    u64                  created_at;         // advisory
} LoginHelloTBS;

struct {
    LoginHelloTBS  tbs;
    bytes[64]      signature;   // Sign(key, "arg/S1/sig/session-auth", Encode(tbs))
} LoginHello;
```

The signing key is an active device's `DK_sig` (`candidate_key` absent) for `full` and for a re-registration's `staged_confirmation`. It is a new device's not-yet-listed `DK_sig` (`candidate_key` present) for `pending_device`, and for `staged_confirmation` at sign-up or in a recovery commit (section 3.13). KE2 (259 bytes) and KE3 (32 bytes) travel as opaque bytes.

**2.5.3 Session keys**

```
struct {
    Id         user_id;
    Id         device_id;
    u16        session_class;
    u32        epoch;        // 0 at login
    bytes[32]  nonce;        // login_nonce at epoch 0, then the refresh request_nonce
} SessionKdfContext;

okm         = Derive("arg/S1/kdf/session", ikm, "", Encode(SessionKdfContext), 80)
ikm         = session_key at epoch 0, else chain_key of the previous epoch
request_key = okm[0..32];  session_id = okm[32..48];  chain_key = okm[48..80]
```

`chain_key` serves only as the next epoch's `ikm`, so no key both authenticates requests and derives keys.

**2.5.4 Request authentication**

```
struct {
    bytes[16]  session_id;
    u32        epoch;
    u64        seq;              // from 1, strictly increasing within an epoch
    bytes[32]  request_digest;   // defined by the transport specification
} RequestAuthInput;
tag = Mac("arg/S1/mac/request", request_key, Encode(RequestAuthInput))

struct {
    u16        suite;
    text<64>   server_identity;
    Id         user_id;
    Id         device_id;
    bytes[32]  device_key_hash;
    bytes[16]  session_id;
    bytes[32]  request_nonce;    // fresh, single use, from the server
    u16        operation;        // StepUpOperation
    bytes[32]  request_digest;
    u64        created_at;       // advisory
} SignedRequestTBS;
signature = Sign(DK_sig, "arg/S1/sig/request", Encode(SignedRequestTBS))
```

In a `recovery` session the signing key is `candidate_key`, and every request carries this signature instead of a `tag` (section 3.13). Both signed structures include the suite and a fresh verifier challenge (00 section 6.2). Neither is a statement.

**Reason the device signs KE1.**
1. KE1 holds the client's ephemeral key share and nonce; RFC 9807's preamble contains KE1 (section 6.4.2.1), and `session_key` and KE3's client MAC derive from it. A valid KE3 therefore needs the ephemeral private key behind the signed KE1 and the password, so whoever completes OPAQUE is the core that obtained the device signature, unless that core is compromised (accepted, plan section 2).
2. Later requests are MACed under a key from `session_key`: the signature without the password, or the password without the device, gives no such session. A `recovery` session (section 3.13) needs 06's kit or designee path in place of the password, and receives no wrap, vault data or grant.
3. The server checks the signature before evaluating the OPRF, so classification and rate limits precede any password-dependent work.

### 2.6 Device wrap opened at login

01 owns it: `KEK_mp = Derive("arg/S1/kdf/kek-mp", export_key, "", Encode(UserRef{user_id}), 32)` (KD-1); the inner box is wrap kind `0x0002` (`arg/S1/aead/ak-under-kek`); the device wrap is kind `0x0001` (`arg/S1/hpke/ak-to-device`), each with `ctx = Encode(WrapContext)`; opening follows 01 section 3.2. `export_key` changes at every registration, even with the same password, because it depends on the fresh envelope nonce (RFC 9807 section 4.1.2; measured).

### 2.7 Local-unlock record

```
struct {
    u16          suite;
    Id           record_id;       // Random(16), new per record
    Id           user_id;
    Id           device_id;
    u16          protector_kind;  // 0x0001 TPM 2.0, 0x0002 Secure Enclave, 0x0003 OS keystore (tier C)
    bytes[16]    lu_salt;         // Random(16)
    bytes<8192>  protector;       // protects LUK; format owned by 07
    u32          ak_generation;
    u64          issued_at;       // local clock at the online unlock that created it
    u64          not_after;       // issued_at + W
    u64          clock_hwm;       // highest local clock reading seen at creation or use
} LocalUnlockHeader;

struct { bytes[32] ak; } AkPayload;

struct {
    LocalUnlockHeader  header;
    AeadBox            sealed;    // AeadSeal("arg/S1/aead/local-unlock", LUK, Encode(header), Encode(AkPayload)), M = 64
} LocalUnlockRecord;

S_pw       = Argon2id(P = pw, S = lu_salt, m = 65536, t = 3, p = 4, T = 32, v = 0x13)
struct { Id user_id; Id device_id; Id record_id; } LocalUnlockAuthContext;
auth_value = Derive("arg/S1/kdf/local-unlock-auth", S_pw, "", Encode(LocalUnlockAuthContext), 32)
LUK        = Random(32)
```

The context is the whole header, so window, generation and protector are all authenticated. Required protector properties (07 defines the mechanics):

| Kind | Obtaining `LUK` requires | Guess limit |
|---|---|---|
| TPM 2.0 | Unsealing a sealed data object whose authValue is `auth_value`, with dictionary-attack protection on (`noDA` clear, 07 section 3.5), created and unsealed only in a salted session with parameter encryption, and never authorized by a password session (07 section 3.4) | The TPM lockout, claimed only where 07 section 3.10 reports a failure counter the attacker cannot reset (P-03 (A)); otherwise the record is labelled tier C (section 3.8, step 4). v0.1 creates this protector on Linux only; Windows needs the M1 test of 07 section 3.5 first, and Windows' default lockout settings count as weak because the system keeps the lockout authorization |
| Chip key agreement: Secure Enclave, or Windows Platform Crypto Provider | A key agreement with a chip key `LK`, combined with `S_pw` by 07 (`arg/S1/kdf/local-unlock-key` or `arg/S1/hpke/local-unlock`). On a Mac `LK` sits behind 07's user-presence access control (07 section 3.1: Touch ID, or the login password where it uses `.userPresence`). On Windows `LK` is a Platform Crypto Provider key with no access control (07 section 3.5, P-03 (a)) | None after one chip use: the combined secret leaves the chip, then `S_pw` can be guessed offline at Argon2id cost (plan section 3.2). On a Mac that use needs one passed user-presence check; on Windows any process running as the user can make it |
| OS keystore | A keystore secret combined with `S_pw` by 07 | None against anyone who reads the keystore |

Replacing or destroying a record MUST make its protector unusable where the platform allows (for example, deleting `LK`).

### 2.8 Quick-unlock box

```
struct {
    Id         user_id;
    Id         device_id;
    u32        ak_generation;
    u64        created_at;
    u64        expires_at;
} QuickUnlockContext;

box = HpkeSeal("arg/S1/hpke/quick-unlock", BK_pub, Encode(QuickUnlockContext), Encode(AkPayload))
```

`BK` is a chip key-agreement key whose use needs user presence (07). Sealing needs only `BK_pub`, so locking needs no interaction. The box lives only in the core's locked memory, never on disk.

### 2.9 Policy values

| Value | Default | Range | Set by |
|---|---|---|---|
| `W` (03 policy `0x0004`, `u64` ms) | 1,209,600,000 (14 days) | 0 (off) to `W_max` = 30 days (proposed) | Minimum of the user's setting and every applicable roster policy |
| Local unlock on tier C (03 policy `0x0005`) | Allowed, labelled | On, off | Roster policy |
| Quick unlock (03 policy `0x0006`) | Off; user opts in | On, off | User, unless a roster policy forbids it or switches it on (plan section 3.2) |
| `N`, maximum age of the last master-password unlock for quick unlock (03 policy `0x0007`) | 7 days (proposed) | 1 hour to `W` | Minimum of user and roster |
| Idle auto-lock (03 policy `0x0008`) | 10 minutes, for families and businesses | 1 to 240 minutes | User; roster sets a maximum |

**Idle** means that nobody has touched the computer. The user MAY choose that only use of Arg counts: input in its window, and what they do through a connected browser (08). Something that a browser got or changed counts only if somebody touched the computer within the last minute: a hijacked extension needs nobody there (08 section 5.2). Where the system does not say when the computer was last touched, only use of Arg counts, and the client says so.

The client reads policies only from its verified roster (03). Every roster policy here is owner-only in businesses (03 section 2.4). Where the user is in several organizations, the strictest value applies: the minimum of each limit, and quick unlock is forbidden if any roster forbids it and switched on only if no roster forbids it and at least one switches it on.

### 2.10 Statement types

This section owns none. `LoginHello` and `SignedRequestTBS` are non-statement signatures; single-use server nonces prevent their replay.

### 2.11 Error codes added

| Code | Meaning |
|---|---|
| `AuthFailed` | OPAQUE failed: wrong password, unknown account, wrong identity or tampered response; indistinguishable by design |
| `ServerKeyMismatch` | `server_s_pk` is not pinned |
| `RateLimited` | Refused under section 4.3 |
| `DeviceNotActive` | The server will not open a `full` session for this device |
| `SessionExpired` | Session or epoch past its lifetime, or a request whose `tag` or sequence number the server refuses (section 3.4, rule 1) |
| `StepUpRequired` | The operation needs a step-up or a fresher login |
| `StagedRecordMismatch` | The confirmation login's `export_key` differs from the registration's |
| `WindowExpired` | The offline window has passed |
| `ClockRollback` | The local clock is behind the record's high-water mark |
| `LocalUnlockFailed` | Wrong password, or a refused user-presence check, in local unlock |
| `ChipLockedOut` | TPM dictionary-attack lockout, 07 section 3.5's guard one failure short of it, or an OS throttle of TPM authorizations (section 3.9, step 4) |
| `LocalRecordInvalid` | The record fails decoding, binding or AEAD checks, or is older than the cache (section 3.9, step 6) |
| `QuickUnlockUnavailable` | No quick-unlock box, or it expired |

## 3. Procedures

Checks run in the order listed. "Abort" means: zeroize the attempt's secrets, change no persistent state except failure counters, and report at most `integrity` or `unsupported` to the server (00 section 10.3).

### 3.1 Registration

Every registration is staged and committed only after a confirmation login against the staged record. 06 owns sign-up around it.

**Client**

1. Normalize the password; apply the plan's policy (12 characters, strength estimate, hash-prefix breach check). The breach check is a k-anonymity range query: it sends the first 5 hex digits (20 bits) of SHA-1(`pw`) to a range service whose endpoint is compiled into the client, over a connection separate from Arg's, and requests padded responses (section 6.5). It MUST NOT send that prefix, or any other deterministic function of the password apart from OPAQUE's messages, to or through Arg's servers (including an Arg-hosted mirror or proxy of the service), or in a request, connection or session that carries an Arg account or session identifier.
2. `registration_id = Random(16)`. `ClientRegistration::start`; send the RegistrationRequest with `registration_id` and, at sign-up, 06's sign-up token.
3. `ClientRegistration::finish(identifiers = {user_id, DEPLOYMENT_ID})`. Error: abort, `AuthFailed`.
4. `server_s_pk` is pinned. Fail: abort, `ServerKeyMismatch`; upload nothing.
5. Upload the RegistrationUpload.
6. Run section 3.2, steps C2–C9, with `session_class = staged_confirmation`. `AuthFailed`: abort.
7. The confirmation login's `export_key` equals the registration's (constant time). Fail: abort, `StagedRecordMismatch`, integrity warning.
8. Derive `KEK_mp` from the confirmation login's `export_key`, which is server-authenticated (01 DEP-1). Build what the caller commits (sign-up: 01 section 3.1 and 06; re-registration: section 3.6).

**Server**

1. Accept only with a valid sign-up token (06), a `full` session, or a `recovery` session whose request is open, uncancelled and past its end time (section 3.13), within B7 or B8.
2. `ServerRegistration::start(credential_identifier = Encode(CredentialIdentifier))`. A `(user_id, registration_id)` already used, or a new `user_id` already taken: reject, `Duplicate`.
3. Store the upload as staged for 10 minutes, never as active.
4. Serve the confirmation login from the staged record.
5. On commit in that `staged_confirmation` session: atomically activate it with the caller's objects.

**Reason for staging.** OPAQUE cannot detect a registration whose OPRF evaluation was replaced, for example by an interceptor with a valid TLS certificate, until the next login. Confirming first turns that, and implementation bugs that would lock users out, into an immediate failure. Cost: one more KSF run.

### 3.2 Online unlock (enrolled device)

**Client**

- C1. Normalize the password.
- C2. Send `LoginInit` (`user_id`). In `LoginChallenge`, `user_id` is the device's own. Fail: abort, `AuthFailed`.
- C3. `ClientLogin::start(Encode(OpaquePasswordInput))` gives KE1.
- C4. Build `LoginHelloTBS` (`full`, no `candidate_key`); sign with `DK_sig` (00 section 3.5, including self-verification). Chip error: abort.
- C5. Send `LoginHello`; receive KE2, `RateLimited` or `DeviceNotActive`. On `DeviceNotActive`: verify the own device list (03); if removed, destroy local-unlock and quick-unlock material and start 06's wipe; otherwise offer section 3.3.
- C6. `ClientLogin::finish(KE2, Context, identifiers = {user_id, DEPLOYMENT_ID})`. `InvalidLoginError` or `ReflectedValueError`: abort, `AuthFailed`; send no KE3.
- C7. `server_s_pk` is pinned. Fail: abort, `ServerKeyMismatch`, integrity warning; send no KE3.
- C8. Derive epoch-0 session keys, then zeroize `session_key`. Derive `KEK_mp` (01 section 3.2, step 1).
- C9. Send KE3 with `login_nonce`. A rejection after C6 succeeded is an integrity failure: abort.
- C10. Fetch and verify the own device list (03); this device is active. If removed: as in C5.
- C11. Open the device wrap by 01 section 3.2, steps 2–12, which include context matching, the chip `HpkeOpen` and key confirmation against `UEK_n`. Any failure there follows 01; the client never tries another key. If the server serves a list that ends before the head the wrap names, the wrap is `Pending` (00 section 8.5, rule 2) and the unlock ends with that code. It is not `RolledBack`, because the pinned head that would show a rollback lies in the cache, which C12 has yet to open.
- C12. Open the cache (05). Record `last_online_unlock = now` (local clock).
- C13. If local unlock is enabled, create a record (section 3.8). Then zeroize `pw` and every copy of the password.

**Server**

- S1. `LoginInit`: apply B1. Resolve the handle to `user_id` or a fake id (section 4.4). Store `{login_nonce, user_id, network, issued_at}`; return `LoginChallenge`.
- S2. `LoginHello`: strict decode; `suite = 0x0001`; this deployment's `server_identity`; `login_nonce` exists, is unused, unexpired and issued for this `user_id`; mark it used. Fail: `integrity`.
- S3. `candidate_key` absent: `device_id` is active in the server's verified copy of the device list (03 D4), `KeyHash` of its `DK_sig` equals `device_key_hash`, the signature verifies; allowed classes are `full` and `staged_confirmation`. `candidate_key` present: it decodes and validates, its `KeyHash` equals `device_key_hash`, it is in no device list, the signature verifies; allowed classes are `pending_device`, and `staged_confirmation` only for a user with no device list yet or for a recovery commit (section 3.13). Fail: `DeviceNotActive` if absent, else `integrity`. No OPRF evaluation follows a failure.
- S4. Apply B3 (listed device) or B4–B6 (candidate key). Exceeded: `RateLimited`.
- S5. `ServerLogin::start(record, KE1, its credential identifier, Context, identifiers)`, where `record` is the active record, the staged one for `staged_confirmation`, or `None` with a fake identifier for an unknown account. Count a provisional failure (RFC 9807 section 9.2). Return KE2; KE3 is due within 60 s.
- S6. `ServerLogin::finish(KE3)`. Error: the failure stands; `AuthFailed`.
- S7. Success: clear the provisional failure and the device's consecutive count; derive session keys; create the session. For `pending_device`, send the alert (section 4.5).

### 3.3 New-device login

As section 3.2, except:

1. C2 uses the email handle; the returned `user_id` is a claim, and a wrong one fails at C6.
2. C4 signs with the new device's key, carried in `candidate_key`.
3. After C9 the client keeps `KEK_mp` in locked memory for at most the pending session (30 minutes, not renewable), skips C10–C13, submits the enrollment request and waits for the handover (06). The `EnrollmentRequest` (06 section 2.2) carries no signature, so the server binds it to the session: it accepts one only with purpose 1, `user_id` the session's user, `device_id` the session's and unused in that user's list, and `sig_pk` equal to the session's `candidate_key`. The server gives a pending session no wrap, vault data, grant or policy.
4. When the server holds a verified add-device entry for `candidate_key`, it upgrades the session to `full`; the client verifies the handover (06) and runs C10–C13. If the session ends first, the client zeroizes `KEK_mp`.

### 3.4 Session use, refresh and end

1. The server rejects a request with a bad `tag`, an already accepted `(session_id, epoch, seq)`, or an expired session or epoch. The answer is `SessionExpired` each time, so the client logs in again and a forger does not learn which check failed. A `recovery` session has no `tag`; its requests are signed (section 3.13).
2. Lifetimes (server policy; no client property depends on them): epoch 12 hours, refresh from 6 hours, 7 days in total. Pending: 30 minutes. Staged: 10 minutes. Recovery: 30 minutes, not renewable; a new `RecoveryHello` opens another (section 3.13).
3. Refresh is step-up `0x0003`; both sides derive epoch `e+1` from epoch `e`'s `chain_key` and the request nonce, then zeroize epoch `e`'s keys.
4. Session keys are zeroized at lock (01 section 3.10), which ends the session. A session is created only by an OPAQUE login, or for recovery by 06's `RecoveryHello` (section 3.13); local unlock and quick unlock create none.
5. The server ends sessions on logout, device removal, re-registration (all other sessions of the user) and account deletion.

### 3.5 Step-up requests

1. Client: get a `request_nonce` (single use, 60 seconds), build and sign `SignedRequestTBS`, send it with the MACed request.
2. Server: MAC valid (a `recovery` session has none, section 3.13); the class allows the operation (`recovery`: only `0x0007`; `staged_confirmation`: only `0x0001`, `0x0002` and `0x0008`; `full`: all but `0x0007` and `0x0008`); nonce unused and unexpired, then marked used; `device_id` and `device_key_hash` are the session's; signature valid; `request_digest` matches; the freshness rule of section 2.5.1 holds. Fail: for the MAC, as in section 3.4, rule 1; otherwise `StepUpRequired` or `integrity`.

### 3.6 Password change

**Initiating device** (unlocked, `full` session)

1. Log in with the current password (section 3.2, C1–C9). `AuthFailed`: stop. This stops a walk-up attacker at an unlocked device.
2. Take the new password twice; apply the policy, with the breach-check rule of section 3.1, step 1.
3. Register it as staged and confirm it (section 3.1, client steps 2–8), with a new `registration_id`.
4. Create generation `n+1` under the new `KEK_mp` (01 sections 3.4 and 3.6, reason registration_changed), including a device wrap for every device that 01 section 3.4, step 6, names (active, not awaiting admin approval, not barred in a business organization). `DK_enc` keys come from that list, never from a server response.
5. Commit as step-up `0x0001` in the confirmation session: the hash of the staged upload and the statements of step 4.
6. On success, replace the local-unlock record (section 3.8) and zeroize both passwords.

**Server**: check the step-up and the confirmation; verify the statements as defence in depth; in one transaction activate the staged record, delete the old record (01 S-5) and superseded device wraps, and store the statements; end the user's other sessions.

**Other devices**: on verifying the new generation (01), destroy the local-unlock record and quick-unlock box; the new wrap needs the new password (01 section 3.6, rule 3).

**Effect on a revoked or stolen device's old wrap**

| Device | Old wrap after the change | What still exposes data |
|---|---|---|
| Revoked earlier | Deleted at revocation; a kept copy cannot be opened, because its `KEK_mp` needs the deleted record and old OPRF key | Its cache and local-unlock record until `W` ends or it reconnects (section 5.3) |
| Stolen, not revoked | Dead, but step 4 wraps `n+1` to it; a holder who learns the new password opens it | Everything. The UI MUST offer revocation (06) first when the user reports a lost device |
| Stolen, holder knows the old password | The old password fails online | Its local-unlock record, offline, within `W` |

If the server kept the old record, a device still reaches only generation `n`, which it already could; generation `n+1` is the cryptographic control.

### 3.7 Re-registration with the same password

Used after a device removal (plan section 3.5, revocation step 2; 06) and for server-key migration (section 2.4). As section 3.6 without step 2; the commit is `0x0002`. A new generation is always included (01 section 3.6, rule 2). The new `registration_id` and envelope nonce give a new `export_key`, so wraps under the old `KEK_mp` die with the old record.

### 3.8 Local unlock: creating the record

At every successful online unlock (C13) and password change, when `W > 0`, 07 reports a usable protector, policy allows the device's tier, and the device holds the current `AK_n`:

1. Use the password that OPAQUE just verified. The client MAY run step 3's KSF during the OPAQUE exchange but MUST discard it if OPAQUE fails.
2. New `record_id`, `lu_salt`, `LUK`.
3. Compute `S_pw` and the protector (TPM: seal `LUK` under `auth_value`).
4. If 07 reports weak dictionary-attack settings (07 section 3.10, which counts an empty lockoutAuth as weak), proceed only if tier C local unlock is allowed, and label the record tier C. The header has no tier field and `protector_kind` stays `0x0001`: the client derives the label from 07's report when it shows the record. This is P-03 (i): the device's own tier still follows key location and attestation alone (07 section 3.10).
5. `issued_at = clock_hwm = now`; `not_after = now + W`; seal `AkPayload`.
6. Write atomically; then destroy the previous record and protector.
7. Zeroize `S_pw`, `auth_value`, `LUK`.

Reason for refreshing every time: `W` then counts exactly from the last online unlock, for about 0.1 s of KSF plus chip time.

### 3.9 Local unlock: opening

Allowed only after an online attempt got no server answer (no network, connection or TLS failure, timeout, server error status). After a definitive answer (`AuthFailed`, `RateLimited`, `DeviceNotActive`, `ServerKeyMismatch`) the client MUST NOT fall back; after `DeviceNotActive` it follows section 3.2, C5, and destroys the record only if its verified device list shows it removed.

1. Strict decode; `suite`, `user_id`, `device_id`, `protector_kind` match this device. Fail: `LocalRecordInvalid`; destroy.
2. Before any KSF or chip operation, with the OS UTC clock `now`:
   - `now < min(not_after, issued_at + W_current)`, `W_current` from the verified policy. Fail: `WindowExpired`; destroy.
   - `now + T_skew ≥ clock_hwm` and `now + T_skew ≥ issued_at`. Fail: `ClockRollback`; refuse, keep.
3. Consecutive local failures (durable counter) are below 5. Fail: destroy; online unlock required. On a `tpm_sealed` protector, 07 section 3.5's DA guard also returns `ChipLockedOut` one failure short of TPM lockout, so the effective cap is the smaller of this one and `max_auth_fail − lockout counter − 1` further failures.
4. Compute `S_pw`; open the protector (07). Authorization failure, a refused user-presence prompt or protector AEAD failure: `LocalUnlockFailed`, counter +1. TPM lockout, the DA guard of 07 section 3.5, or an OS throttle of TPM authorizations (the Windows TBS standard-user throttle, section 3.12): `ChipLockedOut`; the counter is unchanged and the record kept; offer online unlock. `ChipUnavailable` (07 section 3.18), which includes a cancelled or unavailable user-presence prompt: the counter and the record unchanged; offer online unlock. `LocalRecordInvalid` from the protector (07 section 3.5), which 07 gives at the first lost result of `LK` or the sealed object, without the two-start confirmation of 07 section 3.18, rule 1: destroy; the next online unlock creates a new record (section 3.8).
5. `AeadOpen(local-unlock, LUK, Encode(header), sealed)`. Fail: `LocalRecordInvalid`; destroy.
6. Run 01 section 3.2, steps 8 and 10 (length check, key confirmation) on `AK_k`. If `k` is below the pinned current generation, the device is behind (01 section 3.2, step 12). If the cache is already sealed under a newer generation than `k`, nothing here can be read: `LocalRecordInvalid`. The next online unlock writes a new record.
7. Reset the counter; set `clock_hwm = max(clock_hwm, now)`; reseal under `LUK` with a new nonce; zeroize `LUK`, `S_pw` and the password.
8. The device works offline. It has no session; syncing needs an online unlock.

The clock belongs to the device's user (00 section 9, rule 5). These checks stop an unmodified client and casual clock changes, not a modified client or a deliberate rollback with an old record copy.

### 3.10 Quick unlock

Allowed only when the user enabled it or roster policy `0x0006` switches it on, no roster policy forbids it (section 2.9), 07 provides `BK`, the device is tier A or B, and the last master-password unlock (online or local) was less than `N` ago.

1. At lock: `expires_at = min(last_password_unlock + N, last_online_unlock + W)`; seal the box in locked memory; then lock (section 3.11).
2. At unlock: user presence gates `BK` (07); open the box; check `user_id`, `device_id`, the current generation, `now < expires_at`, `now + T_skew ≥ created_at`. Fail: `QuickUnlockUnavailable`; discard; ask for the password. Success leaves the device without a session, as after section 3.9, step 8: it works offline until an online unlock (open question 13).
3. Discard the box at process exit, expiry, a new generation, device removal, a forbidding policy, or "lock with password".

Costs, shown when enabling: anyone who passes `BK`'s access control on the running, locked machine unlocks Arg, including other people enrolled in its Touch ID and, where 07 section 3.1 uses `.userPresence`, anyone who knows the macOS login password; the master password no longer guards a machine taken while running. Nothing changes after a restart, against malware running as the user, or for disk attacks. Unavailable on tier C, and on Windows and Linux in v0.1 unless 07 finds a chip-gated user-presence key (07 section 3.6; open question 8).

### 3.11 Auto-lock and zeroization

Lock triggers are 01 section 3.10, Z-5, plus explicit lock, app update, password change (section 3.6) and expiry of `W` while locally unlocked. 01 section 3.10 governs zeroization. This section adds:

| Secret | Zeroized |
|---|---|
| `Encode(OpaquePasswordInput)`, OPAQUE client state | With `MP` (01); the library derives `ZeroizeOnDrop` for its states |
| `session_key` | Right after deriving session keys |
| `request_key`, `chain_key` | At refresh, session end or lock |
| `S_pw`, `auth_value`, `LUK` | End of sections 3.8 and 3.9 |
| Quick-unlock box | Section 3.10, step 3 |

The client MUST NOT persist `session_key`, `request_key`, `chain_key`, OPAQUE messages or any RFC 9807 key-schedule value. Reason: a stored `randomized_password` allows login without the server (RFC 9807 section 10.13), which D-03 forbids.

### 3.12 Lockout

Sections 3.2 and 3.9 give each failure's handling. The client never retries a failed login automatically. No one can lock a user out of an enrolled device by guessing from elsewhere: B3 is separate from new-device and network budgets. The Windows TPM counter is shared with BitLocker and Windows Hello (plan section 3.2); the 5-failure cap limits what an unmodified client consumes. Where Arg unseals a TPM object, 07 section 3.5's DA guard stops one failure short of TPM lockout, so the effective cap is the smaller of 5 and `max_auth_fail − lockout counter − 1` (section 3.9, step 3). Windows TBS may also throttle a standard user's TPM authorizations, by default after 4 failures within 480 minutes, a budget per Windows user shared with that user's other TPM applications; whether it applies to TPM 2.0 is [unverified] (platforms.md section 3.3; open question 15).

`DK_sig` and `DK_enc` need no password (07 section 3.1) and MUST stay usable during TPM lockout so online unlock works; whether they stay usable while TBS throttles the user is checked by the M1 test of 07 section 3.5, not in M0 (open question 15). Where Arg creates the TPM objects (Linux; a Windows TBS path), `DK_sig`, `DK_enc` and every storage key Arg creates above them MUST have `noDA` set (07 section 3.1). An object's authValue, even an empty one, is DA-protected unless `noDA` is set, and in lockout the TPM refuses every use of a DA-protected authValue (TCG TPM 2.0 Library Part 1, clauses 19.8 and 25; section 6.5); so a key without `noDA`, or one whose parent lacks it, could not be used or loaded. For keys the Windows Platform Crypto Provider creates, Microsoft documents that keys without an authorization value remain usable while the TPM is locked (section 6.5); 07 records their `noDA` attribute (07 section 3.1), and manual test W6 (M0, optional, lab only; platforms.md section 10, probe 4) checks that they sign and agree keys while the TPM is in DA lockout. No spike can yet cause that lockout (`docs/m0/manual-tests.md`, W6 step 2), so until W6 runs this rests on Microsoft's documentation; if PCP keys prove refused and `noDA` cannot be set, 07 section 6.4, question 6 decides.

### 3.13 Recovery sessions

06's `RecoveryHello` (06 section 2.6) opens a session of class `recovery` for a recovering device N (06 sections 3.8, 3.9). No OPAQUE login runs, so the session has no `session_key`, `request_key` or `tag`; every request is signed by `candidate_key`, N's `DK_sig`.

**Client**

1. Send `LoginInit` (the kit's `user_id`, or U's email on the designee path) and put the returned `login_nonce` in `RecoveryHello`.
2. `session_id = login_nonce[0..16]`.
3. Send each request with a `SignedRequestTBS` (section 2.5.4): `device_key_hash = KeyHash(0x0001, candidate_key)`, a fresh `request_nonce` (section 3.5, step 1), `operation = 0x0007`.
4. To commit (06 section 3.10), stage the new password's registration in a `recovery` session (section 3.1, client steps 1–5); run the confirmation login and its checks (section 3.1, client steps 6–8) signed by the same key, with `candidate_key` present; and commit as step-up `0x0008` in that `staged_confirmation` session.

**Server**, on `RecoveryHello`:

- H1. Apply B1. Strict decode; `suite = 0x0001`; this deployment's `server_identity`; `path` is `0x0001` (kit) or `0x0002` (designee); `kit_key_hash` and `kit_signature` present if and only if `path = 0x0001`; `login_nonce` as in S2, then marked used. Fail: `integrity`.
- H2. `candidate_key` validates (00 section 3.4) and is in no device list; `device_signature` verifies under it with `arg/S1/sig/recovery-session`. Kit path: `kit_key_hash` equals `KeyHash(0x0004, RK_sig)` of the active kit in the server's verified copy of `user_id`'s device list, and `kit_signature` verifies under that key. Fail: `integrity`.
- H3. Apply 06 section 4.2's hello budgets. Exceeded: `RateLimited`.
- H4. Create the session. If an open request of `user_id` has an `EnrollmentRequest` with this `candidate_key` and `device_id`, the session continues it; N reopens this way after the waiting period.

On the designee path a fake `user_id` (section 4.4) passes H1–H4 as a real one does, and its session then behaves like one whose request no designee has opened. On the kit path a fake `user_id` fails H2 as a wrong kit does.

**Requests.** The server applies section 3.5, step 2 without the MAC: nonce unused and unexpired, then marked used; `session_id`, `device_id` and `device_key_hash` are the session's; signature valid under `candidate_key`; `operation = 0x0007`; `request_digest` matches. Fail: `integrity`.

**Allowed calls.** Nothing else; in particular no kind `0x0001` wrap, vault data or grant.

1. Submit and poll one `EnrollmentRequest` (06 section 2.2) with purpose 2, the session's `user_id` and `device_id`, and `sig_pk = candidate_key`.
2. Exchange that request's messages with the devices that answer it: offer, SAS messages, and the `recovery_reset` draft and signature (06 section 3.9, step 8).
3. Kit path: submit `RecoveryOpen` and `RecoveryCancel` for `user_id`, signed by the kit (06 section 2.7). A `RecoveryCancel` signed by a device is accepted only in a `full` session of the signing device (06 section 4.2), never here.
4. Read U's device list, the device list of the designee who signed the open, and the rosters and checkpoints of organizations where U is active; receive the `RecoveryRelease` for the request (section 4.2). Kit path: from H2 on. Designee path: only once a designee's `RecoveryOpen` has `device_request_hash` equal to the request's `request_hash` (06 sections 2.2, 2.7), so that an unknown email reveals nothing (section 4.4).
5. Once the request is open, uncancelled and past its end time: stage one registration (section 3.1, server step 1).
6. End itself.

**Commit.** S3 allows the confirmation login with `candidate_key` present when the user has a request as in item 5 whose `EnrollmentRequest` has `sig_pk = candidate_key`, and a record staged for it in a `recovery` session. Step-up `0x0008` carries the staged upload's hash, the `recovery_reset` and N's kind `0x0001` wrap; the server applies 06 section 3.10, step 7 in one transaction and upgrades that `staged_confirmation` session to `full`.

**Reason for signing every request.** A recovering user has no password the server accepts, so no shared key exists. A signature over a single-use server nonce binds each request to `candidate_key`, the key that 06's request, open and release name.

## 4. Server-side rules

### 4.1 Storage

| Item | Rule |
|---|---|
| `oprf_seed`, OPAQUE server key pair | One `oprf_seed` for all users (RFC 9807 sections 5, 10.9). In a KMS or HSM; `opaque-ke` 4.0 supports remote seeds and a remote private-key state machine (changelog) |
| Per user | Active record and its credential identifier; at most one staged record; the `registration_id`s already used (section 3.1, server step 2) |
| Handle map | Normalized email to `user_id`; normalization is server-defined and enters no cryptographic input |
| `enum_key` | For fake ids; stored like `oprf_seed` |
| Nonces, login states, sessions, counters | Short-lived |

The server MUST NOT log OPAQUE messages, records or session keys.

### 4.2 Checks

Sections 3.1–3.7 and 3.13 list them in order. A login without a valid KE3 within 60 seconds is a failure (RFC 9807 section 9.2). Only `full` sessions receive wraps, vault data or grants (01 S-2), with one exception: a `recovery` session receives the `RecoveryRelease` for its own request, whose `ak_release` is sealed to that session's device (section 3.13; 06 section 2.7).

### 4.3 Rate limits

Defaults are SHOULD; the structure is MUST: separate enrolled-device, new-device and network budgets, identical behaviour for real and fake accounts.

| Bucket | Key | Counts | Default |
|---|---|---|---|
| B1 | IPv4 /32, IPv6 /64 | `LoginInit`, `LoginHello`, `RecoveryHello` | 60 per 10 minutes |
| B2 | IPv4 /24, IPv6 /48 | Failed logins | 200 per hour |
| B3 | Enrolled `device_id` | Failed logins | Backoff 2^(k−3) minutes from the 3rd consecutive failure, capped at 60; 20 per 24 hours; alert at 5 |
| B4 | `user_id`, real or fake | Logins signed by a candidate key | 5 per 24 hours per /24 or /48; 20 in total; alert on success and after 3 failures |
| B5 | `candidate_key` | New-device logins | 3 per 24 hours |
| B6 | Account | Concurrent pending sessions | 3 |
| B7 | Network; email | Sign-up starts | 5 per hour per /24; 3 per day per email |
| B8 | Account | Re-registrations | 10 per day |

`RecoveryHello` also has 06 section 4.2's per-path budgets (section 3.13, H3).

### 4.4 Enumeration resistance

1. An unknown email gets a fake `user_id`, RECOMMENDED as the first 16 bytes of `HMAC-SHA256(enum_key, normalized email)`, and a fake credential identifier derived the same way. Both are stable per email.
2. The server runs `ServerLogin::start` with `None`. Storage access, timing, sizes (KE2 is 259 bytes either way; measured), errors and rate limiting match a real account.
3. Sign-up answers identically for registered and unregistered emails; only the mailbox learns the difference (06). RFC 9807 section 10.9 leaves this registration oracle to applications.
4. Residual: a probe sees a fake id become real at sign-up, or the reverse at deletion. Because the OPRF key changes per registration, a prober who repeats a blinded element can also detect a re-registration; each probe is a new-device attempt, rate-limited and alerted.

### 4.5 New-device alerts

A successful `pending_device` login sends every device of the user, and the organizer or admin where policy says, an alert with time, approximate location and the claimed device description, marked server-reported. Failed attempts are summarized after 3. Alerts aid detection; enrollment still needs an existing device's approval (06).

### 4.6 Never relied on for

Password secrecy (it never receives the password); authenticity of wraps, keys, policies or device lists; the offline window, quick unlock or auto-lock; freshness (server time never extends a window, 00 section 9, rule 4); delivering alerts; telling a client its enrollment state. Deleting old records and wraps matters only for "old wraps are dead"; a new generation is the real control.

### 4.7 What the server learns

| Event | Learns |
|---|---|
| Registration | The record, `user_id`, email, time, network. Whether a re-registration kept the password, from the step-up code (`0x0001` or `0x0002`); not from the record, because the new OPRF key changes `masking_key` (measured) |
| Breach check | Nothing (section 3.1, step 1). The range service learns a 20-bit hash prefix and the client's network address |
| Login | Handle, device, class, outcome, time, network; `session_key`, as OPAQUE peer |
| Local or quick unlock | Nothing directly; offline gaps |
| New-device login | Someone holding the password is enrolling, and with which key |

## 5. Security considerations

### 5.1 Threat-model hooks

| ID | Defence |
|---|---|
| SC-01 Substitute keys | Pinned OPAQUE server key (2.4). Re-wraps use `DK_enc` from the verified list (3.6). 01 matches the device wrap's context. |
| SC-02 Inject wraps | A server that guessed the password (SC-12) can build a valid wrap of a key it chose; the AEAD does not stop this. The signed key-wrap statement and key confirmation do (01 section 3.2, 00 section 7.4). |
| SC-03 Roll back | A kept old record plus old wraps yields only old generations, which 01 treats as behind. Policies come from pinned roster heads. |
| SC-04 Freeze | A frozen policy keeps an older `W`; stale checkpoints stop sharing, not local unlock (03 section 3.7.4). A frozen removal keeps local unlock until `W` ends (5.3). |
| SC-05 Fork | Not applicable; 03 handles forked device lists. |
| SC-06 Withhold | Withheld alerts or rotation statements delay detection only; enrollment still needs approval. |
| SC-07 Reorder | Transcript and `login_nonce` bind login; `seq` binds requests; 01 orders generations. |
| SC-08 Downgrade | Nothing negotiable: configuration, KSF costs, identities, context and pin are compiled; the client runs the KSF itself. |
| SC-09 Swap ciphertexts | 01's wrap contexts; the local record's whole header is AEAD associated data. |
| SC-10 Observe metadata | Section 4.7. Accepted. |
| SC-11 Replay | Single-use `login_nonce` and `request_nonce`, fresh OPAQUE nonces, MAC sequence numbers. |
| SC-12 Guess offline | Inherent to OPAQUE (RFC 9807 section 10.11): one Argon2id (64 MiB, t = 3, p = 4) per guess. Success yields `KEK_mp`, useless without a device's `DK_enc`, but exposes the password for reuse elsewhere or against a stolen device. The cost per guess assumes section 3.1, step 1's breach-check rule: a server holding the 20-bit SHA-1 prefix could discard all but about 2⁻²⁰ of its candidates before running Argon2id. |

### 5.2 Other adversaries

| Adversary | Outcome |
|---|---|
| Network attacker | Learns nothing; guessing goes through B4, B5 and alerts |
| Thief, device locked or off | Online at B3 until revocation, then only the new-device path: revocation stops password unlock through the server at once (P-01). Locally within `W`, which a revoked device kept offline still has: the TPM lockout on Linux where the device reports a counter the thief cannot reset (P-03 (A)); otherwise offline guessing at Argon2id cost, after one chip use on Windows (v0.1's Platform Crypto Provider `LK`) and after one passed user-presence check on a Mac; offline guessing on tier C. A modified client or a rolled-back clock ignores `W` (5.3, item 1) |
| Thief, machine running and locked | Needs the password, or, if quick unlock is on, to pass `BK`'s access control (section 3.10) |
| Malware as the user | Uses chip keys, captures the typed password; accepted (plan section 2) |
| Organizer, admin, insider | Without a recovery role: needs the member's password and an enrolled device of theirs; with the device, local guessing is offline wherever the chip gives no lockout the insider cannot reset (residual risk 3), as on Windows in v0.1 and for a Windows or Linux administrator. With a recovery role the member's chip is not needed (P-01): A recovery designee reaches the member's `AK` after the waiting period unless the member cancels, and without waiting if the server colludes (06 section 5.1, SC-02). An emergency contact gets the chosen vault keys after the waiting period (06 section 3.12) |

### 5.3 Residual risks

1. A revoked device that stays offline unlocks locally until `W` ends; a modified client or a rolled-back clock ignores even that. Revocation stops password unlock through the server only; the plan says so since P-01.
2. An old record copy stays openable with its password where a protector cannot be revoked (copied TPM blobs).
3. Offline guessing of the local wrap: on a Mac after one passed user-presence check; on Windows after one use of the Platform Crypto Provider `LK`, which needs no administrator rights (v0.1, P-03 (a)); on Linux by any process with TPM access when lockoutAuth is empty (record tier C, section 3.8, step 4). See 07 section 5.3, item 5, and P-03.
4. The master password is typed into the webview, which cannot be reliably zeroed (plan section 7).
5. Swap or hibernation files may hold transient OPAQUE values.
6. An interceptor with a valid TLS certificate during registration obtains an offline-guessable record; staging makes that registration fail visibly.

### 5.4 TLS channel binding: not used

Arg does not bind sessions to a TLS exporter (RFC 9266 `tls-exporter`), because:

1. Requests are MACed with `request_key`, derived from OPAQUE's `session_key`, which no TLS terminator, proxy or holder of a misissued certificate learns; recovery-session requests are signed (section 3.13).
2. The pinned OPAQUE key authenticates the server through KE2's MAC, independently of certificates.
3. `login_nonce` and OPAQUE's nonces prevent login replay.
4. RFC 9266 requires one authentication per TLS connection and closing it afterwards, while Arg sessions span connections. Exporters are unavailable where TLS ends at a load balancer, and binding would break business TLS inspection, for no gain given 1–3.

TLS remains required for handles, metadata and the RegistrationUpload, whose `masking_key` needs a confidential channel (RFC 9807 section 10.10). A future bearer-token transport would reopen this decision.

## 6. Labels, test vectors, dependencies, open questions

### 6.1 Labels used

| Label | Class | Context | Purpose | Status |
|---|---|---|---|---|
| `arg/S1/opaque/context` | opaque | constant | RFC 9807 `Context` | Assigned |
| `arg/S1/sig/session-auth` | sig | `LoginHelloTBS` | Device signature binding a login | Assigned (00) |
| `arg/S1/sig/request` | sig | `SignedRequestTBS` | Step-up signature; every request of a `recovery` session (3.13) | Assigned (00) |
| `arg/S1/sig/recovery-session` | sig | `RecoveryHelloTBS` (06) | `RecoveryHello`, verified by the server (3.13, H2) | Assigned (00); owned by 06 |
| `arg/S1/kdf/session` | kdf | `SessionKdfContext` | `request_key`, `session_id`, `chain_key` | Assigned (00) |
| `arg/S1/mac/request` | mac | `RequestAuthInput` | Request MAC under `request_key` | Assigned (00) |
| `arg/S1/kdf/local-unlock-auth` | kdf | `LocalUnlockAuthContext` | TPM authValue from `S_pw` | Assigned (00) |
| `arg/S1/aead/local-unlock` | aead | `LocalUnlockHeader` | `AK_n` under `LUK` | Assigned |
| `arg/S1/hpke/quick-unlock` | hpke | `QuickUnlockContext` | Quick-unlock box to `BK` | Assigned (00) |
| `arg/S1/kdf/local-unlock-key`, `arg/S1/hpke/local-unlock` | kdf, hpke | 07 | Enclave and keystore protectors | Assigned (00); owned by 07 |
| `arg/S1/kdf/kek-mp`, `arg/S1/aead/ak-under-kek`, `arg/S1/hpke/ak-to-device` | kdf, aead, hpke | 01 | Device wrap opened at login | Assigned (01) |

Labels requested: none; every label above is in 00 section 6.2.

### 6.2 Test vectors for M1

In `docs/spec/vectors/02-auth-unlock/`:

1. `opaque-rfc9807-p256.json`: RFC 9807 vectors C.1.5, C.1.6, C.2.3 (P256-SHA256, Identity KSF) through the `ArgS1` structure with an identity KSF.
2. `opaque-password-input.json`: NFKD cases (ligature, combining marks, non-Latin script); rejects at 1,025 bytes and for U+0000.
3. `opaque-s1-registration.json`, `opaque-s1-login.json`: ARG-S1 runs with Argon2id and fixed seeds, keys, blinds and nonces; a fake-record login; a wrong `client_identity`; an old record under a new credential identifier.
4. `login-hello.json`: each class, including a candidate-key `staged_confirmation` for a recovery commit; negatives per 00 section 11, rule 6, plus `candidate_key` wrongly present or absent.
5. `session-kdf.json` (epochs 0 and 1, with `chain_key`), `request-mac.json`, `signed-request.json` (including a recovery call, `0x0007`).
6. `local-unlock-kdf.json` (`S_pw`, `auth_value`), `local-unlock-record.json` (with negatives for changed `not_after`, `record_id`, `device_id`, protector byte), `quick-unlock.json` (fixed `ikmE`).
7. `window-decisions.json`: tuples of `now`, `issued_at`, `not_after`, `clock_hwm`, `W_current` with expected results.
8. `recovery-session.json`: section 3.13's server decisions for a used or foreign `login_nonce`, a listed `candidate_key`, a wrong `kit_key_hash`, and a recovery call with a reused nonce or another operation code.

### 6.3 Dependencies on other sections

1. **01:** KD-1 with `UserRef`; `u32` generations; section 3.2 (wrap opening, key confirmation) after online and local unlock; a generation per re-registration (3.6, rule 2); rotations wait for the password (3.6, rule 3); zeroization (3.10). 02 meets DEP-1 (`KEK_mp` only from server-authenticated `export_key`) and DEP-2 (fresh credential identifier, old record deleted).
2. **03:** server-verifiable active devices (D4); policies `0x0004` to `0x0008` as in section 2.9 (met: 03 section 2.4); checkpoint staleness; 03 section 4.2, step 4 accepting a `recovery_reset` in the `staged_confirmation` session of a recovery commit (section 3.13).
3. **04:** key-wrap statement verification as 00 section 7.4 and 01 section 2.5 require.
4. **05:** after local or quick unlock, `AK_n` plus chip access opens the cache, and the device has no session (05 section 3.8, item 1).
5. **06:** the sign-up token and a sign-up commit in the `staged_confirmation` session; enrollment requests bound to the `pending_device` session that submits them (section 3.3, item 3); removal calls section 3.7; `RecoveryHello`, recovery sessions and the recovery commit as section 3.13 (06 DEP-02-01, DEP-02-02); step-up codes `0x0009`–`0x000B` for 06's fresh-password actions (06 DEP-02-03); wipe on removal.
6. **07:** section 2.7's protector properties, including `noDA` clear on the sealed object (07 section 3.5) and salted, parameter-encrypted sessions (07 section 3.4); `noDA` set on `DK_sig`, `DK_enc` and their parents where Arg creates them; manual test W6 (M0, lab only) checking that device keys stay usable during TPM lockout, and the M1 test of 07 section 3.5 measuring the TBS throttle and checking device keys under it; reports of lockout settings and of the effective dictionary-attack and throttle thresholds; a TBS throttle refusal reported as `ChipLockedOut` (section 3.9, step 4); `BK` per platform or a statement that none exists; protector destruction; failure classes (`ChipUnavailable`, 07 section 3.18); whether a TPM clock policy can bound `W` in the chip (answered: none in v0.1, 07 section 6.3).

### 6.4 Open questions

1. *Decided 2026-12-09 (P-07, E-08: 5.0.0-pre.0 with the pins of section 2.2, moving to 5.0.0 when it ships; section 2.2 is updated.)* **Decision for the user: `opaque-ke` 5.0.0-pre.0 or 4.0.1** (libraries.md sections 3.4, 5.4 and 17.2, decision 1; plan section 3.7 names 4.x). 5.0.0-pre.0: no advisory in its tree, one `p256` 0.14 shared with `hpke`, the same RFC 9807 wire format; but a pre-release newer than any audit, whose KSF trait takes `hybrid_array::Array`, so section 2.2's sketch and checks must be redone. 4.0.1: needs a dated RUSTSEC-2026-0387 exception in `docs/DECISIONS.md` and `deny.toml`, and links two `p256` versions. Neither line is audited. Recommendation (libraries.md): 5.0.0-pre.0 with `voprf =0.6.0-pre.2`, `argon2 =0.6.0`, `p256 =0.14.0`, `sha2 =0.11.1`, `crypto-bigint` ≥ 0.7.9 (0.7.6 to 0.7.8 are yanked) and `ctutils` ≥ 0.4.4, moving to 5.0.0 when it ships. The RFC 9807 vector run (section 6.2, item 1) stays either way. The same decision is `docs/m0/plan-change-proposals.md` P-07.
2. `argon2` 0.6.0 has an optional `parallel` feature that runs the 4 lanes on threads (libraries.md section 3.3); M1 decides whether to enable it after timing slow hardware. Whether 0.5 runs lanes in parallel is [unverified]. Changing costs needs a new suite.
3. `DEPLOYMENT_ID` and the pinned server keys must be fixed before the first real registration; retention of retired server keys for inactive users is open.
4. Pin the API host's TLS key too (residual risk 6)?
5. *Decided 2026-12-09 (P-08: `W` 14 days, `W_max` 30 days, `N` 7 days are defaults D-13 and D-14.)* `W_max` = 30 days and `N` = 7 days are proposals; the plan sets neither.
6. *Answered by 07 section 6.3:* v0.1 uses no TPM clock policy (TPM2_PolicyCounterTimer); `W` rests on the client clock (section 3.9; 00 section 9, rule 5). Whether a TPM clock, believed to advance only while powered, could bound it is [unverified], for M1.
7. Can an application-password access control give enclave-enforced guess limits on macOS [unverified]?
8. *Decided 2026-12-09 (P-03: option (a), no quick unlock on Windows in v0.1; the plan is corrected.)* **Decision for the user: quick unlock on Windows.** Windows Hello keys for apps are RSA-2048 keys, outside ARG-S1; Microsoft's reference for SDK 26100 and later also lists an undocumented `RequestDeriveSharedSecretAsync` and a `KeyCredentialCacheConfiguration` creation option (platforms.md section 3.4). `NCRYPT_UI_POLICY` on a PCP key gives a password or consent dialog. So v0.1 has no Windows `BK` (07 section 3.6), section 2.8's `HpkeSeal` to `BK_pub` cannot use a Hello key, and plan section 3.2's "Windows Hello alone" has no mechanism yet. Options: (a) no quick unlock on Windows in v0.1, with the plan corrected; (b) a Windows Hello RSA signature over a fixed per-box challenge, then HKDF to a wrap key, only if signatures prove deterministic (Microsoft names RSA-PSS, Chromium PKCS#1 v1.5; M0 probe 11); (c) `RequestDeriveSharedSecretAsync` output, then HKDF to a wrap key, if M0 probe 12 shows a Hello-gated decryption or derivation; (d) a WebAuthn platform authenticator with the PRF extension, if the app can reach it [unverified]. Options (b) to (d) are new compositions with their own labels, for external review; probe 13 measures how often each use prompts. Recommendation: (a). The same decision is `docs/m0/plan-change-proposals.md` P-03.
9. A native password field instead of the webview (residual risk 4).
10. *Decided 2027-01-01 (M4-13): in M4 every account has an email address; an alias of a parent's address works. Names without an address are decided before the beta.* Login handles for children without email (plan section 8).
11. *Decided 2026-12-09 (P-01: option (a), the plan is reworded to the mechanism; `W` keeps its default.)* The plan's thief row says revocation "stops password unlock outright"; local unlock continues offline until `W` ends. Reword, or shorten `W` here? The same decision is `docs/m0/plan-change-proposals.md` P-01.
12. *Decided 2026-12-13 (M2-05: intended; `KEK_mp` is not kept.)* Every rotation prompts every other device for the password (01 section 3.6, rule 3). Intended?
13. *Moved to the external review on 2026-12-13 (M2-06); quick unlock ships offline-only, as section 3.10 has it.* **Sessions across lock.** 01 section 3.10 zeroizes session keys at lock, so a locked device learns of its removal only at its next unlock, and a quick unlock gives offline access only (section 3.10, step 2). Options: (a) keep the live session's keys in the quick-unlock box, behind `BK`; 01 section 3.10 and section 3.11 then change, an epoch that lapsed while locked needs a rule, and passing `BK`'s access control also gives server access (section 5.2; THREAT_MODEL T-DEV-05); (b) quick unlock stays offline-only. Separately: allow a locked, ciphertext-only session for removal notices? Recommendation: (a), which matches plan section 3.2's convenience unlock and section 7's "every N days".
14. *Decided 2026-12-09 (P-03: option (A), and 07's Mac choice with disclosure; section 2.7, section 5 and 07 section 3.10 are updated.)* **Decision for the user: the local-unlock guess limit** (plan section 3.2, "roughly 144 guesses a day"; plan section 2, thief row). Windows keeps the TPM lockout authorization, so an administrator can reset the counter, and so possibly can a thief who can modify an unencrypted system volume offline [unverified] (platforms.md sections 3.3, 9 item 5). On a Mac, `.userPresence` also accepts the login password. TPM options: (A) claim the chip limit only where 07 reports a counter the attacker cannot reset (Windows: an active, not suspended, BitLocker TPM protector; Linux: lockoutAuthSet), and otherwise apply the tier C policy and label; (B) keep the behaviour, qualify the bound and accept the residual; (C) no local unlock on such machines. Mac options: keep 07 section 3.1's `.biometryCurrentSet` where Touch ID is enrolled, else `.userPresence`, and disclose the fallback; or require `.biometryCurrentSet`, which excludes Macs without Touch ID. Recommendation: (A), and 07's Mac choice with disclosure; plan section 3.2 and THREAT_MODEL RR-12 then need the same wording. 07 section 3.5 creates no TPM sealed object on Windows until an M1 test, so (A) first applies to that enablement. The same decision is `docs/m0/plan-change-proposals.md` P-03.
15. **TBS throttle and the failure cap** (platforms.md section 9, item 4; 07 section 6.3). No M0 test measures the throttle (07 section 6.4, question 6); the M1 test of 07 section 3.5 does, and until it passes Windows clients create no `tpm_sealed` protector. If that test shows that the throttle applies to TPM 2.0 sealed objects, replace the consecutive cap of section 3.9, step 3 on Windows by a cap on failures within the trailing lockout duration (default 480 minutes), set to 07's reported per-user threshold minus 1, so that local unlock never triggers it. The same test checks whether `DK_sig` and `DK_enc` stay usable while the throttle is active (section 3.12).

### 6.5 References

Accessed 2026-11-28 unless a row gives another date. "Measured": run on the development Mac (M1, macOS 26.3, Rust 1.100.0) with a throwaway program in the session scratchpad.

| Reference | Status |
|---|---|
| RFC 9807, https://www.rfc-editor.org/rfc/rfc9807.txt (sections cited inline; vectors C.1.5, C.1.6, C.2.3 are P256-SHA256) | Verified |
| `opaque-ke` 4.0.1 source, https://static.crates.io/crates/opaque-ke/opaque-ke-4.0.1.crate (`Cargo.toml`, `ksf.rs`, `opaque.rs`, `errors.rs`, `CHANGELOG.md`) | Verified |
| https://docs.rs/opaque-ke/4.0.1; the repository README and tags (`git ls-remote`) | Verified |
| https://docs.rs/crate/p256/0.13.2/features; https://docs.rs/argon2/0.5.3 (defaults t = 2, p = 1) | Verified |
| Section 2.2 tables | Measured |
| https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/tpm-fundamentals (32 failures, one forgotten per 10 minutes and not while off or hibernated; keys without authorization usable in lockout) | Verified |
| RFC 9266, https://www.rfc-editor.org/rfc/rfc9266.txt | Verified |
| `docs/research/platforms.md` sections 3.3, 3.4, 4.1, 9, 10 (TBS throttle, lockout authorization, Windows Hello key types, enclave access controls; probes 11–13); `docs/research/libraries.md` sections 3.1, 3.2, 3.3, 3.4, 5.4, 17.2 (RUSTSEC-2026-0387, OPAQUE audit scope, `parallel`, pins); 07 sections 3.1, 3.4–3.6, 3.10, 5.3, 6.3, 6.4; `docs/m0/manual-tests.md` test W6 | Read 2026-12-08; their web sources not re-read. Windows Hello key type RSA-2048 verified there [W10][W28]; signature determinism and the derive and cache APIs [unverified] (probes 11–13) |
| TCG TPM 2.0 Library, Part 1: Architecture, rev 01.59 (2019-11-08), clause 19.8 (dictionary-attack protection, `TPM_RC_LOCKOUT`) and clause 25 (object attributes, `noDA`), https://trustedcomputinggroup.org/wp-content/uploads/TCG_TPM2_r1p59_Part1_Architecture_pub.pdf | Verified 2026-12-08 |
| Have I Been Pwned API v3, https://haveibeenpwned.com/API/v3 (Pwned Passwords range: first 5 hex digits of SHA-1; `Add-Padding: true` pads responses to 800–1,000 records) | Verified 2026-12-08 |
| TPM clock policies | [unverified] |
| RFC 9106, RFC 9497 | Not re-read |
