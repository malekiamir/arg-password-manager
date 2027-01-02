# 00. Overview and conventions

Arg protocol specification v0.14, file 00 of 09. 2027-01-02: unchanged except this line (`CHANGES.md`). v0.13, 2027-01-01: labels for the hash of device evidence and for fill reports, statement type `0x000D`, the code `Unsupported`, and when a fork stops a log (`CHANGES.md`). v0.12, 2027-01-01: unchanged except this line (`CHANGES.md`). v0.11, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.10, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.9, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.8, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.7, 2026-12-26: unchanged except this line (`CHANGES.md`). v0.6, 2026-12-25: unchanged except this line (`CHANGES.md`). v0.5, 2026-12-25: file 08, the browser extension channel, with the label class `noise` and four labels (`CHANGES.md`). v0.4, 2026-12-24: codes that never leave the device. v0.3, 2026-12-13: a format-status note. v0.2, 2026-12-09: unchanged from v0.1 (draft for the M0 review, 2026-11-26) except this line; `CHANGES.md` lists the v0.2 changes. Body text that says "v0.1" means the first protocol version, whose scope v0.2 does not change.

**Format status.** Every structure, label and error code in files 00 to 08 is provisional until the external design review has read it (`docs/DECISIONS.md`, M-13 and M2-08). No real account exists before the family beta, so a change after the review costs test data, not a migration.

This file is normative. Paragraphs headed "Reason" or "Note" are not. It applies `docs/PLAN.md` (the accepted plan) and `docs/DECISIONS.md` (suite ARG-S1, decision E-03). If this file contradicts either of them, those documents win and this file has a bug.

## 1. Scope

### 1.1 What v0.1 specifies

| File | Contents |
|---|---|
| 00-overview.md | Cross-cutting conventions (this file) |
| 01-keys.md | Key hierarchy, derivation, wrapping, generations, rotation triggers, compromise impact |
| 02-auth-unlock.md | OPAQUE, session authentication, rate limits, password change, local unlock, offline window |
| 03-logs.md | Device lists, rosters, checkpoints, freshness, pinning, forks, invites, bootstrap |
| 04-sharing.md | Key wraps, grants, permissions, device-bound grants, expiry, groups, revocation, rotation queue |
| 05-vault.md | Item and vault keys, item encryption, vault logs, sync, conflicts, local cache |
| 06-lifecycle.md | Sign-up, enrollment, device revocation, account-key rotation, recovery, emergency access, offboarding |
| 07-platform-keys.md | TPM, Secure Enclave, fallbacks, chip key agreement with HPKE, attestation, tiers, lockout |
| 08-extension.md | The channel between the desktop app and the browser extension: pairing, sessions, requests, address rules, limits |

### 1.2 Out of scope (later specifications)

1. Wire transport: HTTP API, push, framing, server storage. v0.1 defines the bytes of signed and encrypted objects, not how they travel; the one exception is what a device signs to authenticate a session (02).
2. User interface, except where a security rule depends on it.
3. How the browser extension finds and fills login forms, and its delivery through browser stores, except for the rules in 08.
4. Gateway, brokered mode, device passkeys, attachments, key transparency, post-quantum hybrids, a FIPS suite, the audit-log format, SSO and SCIM.

### 1.3 Normative language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

### 1.4 Roles

| Role | Meaning |
|---|---|
| Client | The Arg core on a device. A requirement with no named subject applies to the client. |
| Server | The Arg backend. Untrusted for confidentiality and authenticity (plan section 2, trust boundary 4). Server requirements serve availability and defence in depth; no confidentiality or authenticity property may depend on them. The plan leaves some controls to the server (plan section 6, "What enforces each control": expiry, backed up by key rotation, and waiting periods for recovery and emergency access); a section that relies on one says that it is server-enforced. |
| Signer | A device, or the Recovery Kit key, that creates a statement. |
| Verifier | A client checking an object, including its own objects when the server returns them. |

### 1.5 Required parts of files 01 to 08

Each file cites others as "NN-name.md section X.Y" and MUST contain these numbered sections:

1. **Structures**, in the notation of section 4.4, with a maximum for every variable-length field.
2. **Statement types** it owns: payload structure, required observed heads (section 7.6), authorization rule, any override of the stale-signer rule (section 8.6), and the replay and supersession rule.
3. **Labels used**: label, function class, context structure and purpose (section 6.3).
4. **Error codes** it adds to section 10.2.
5. **Threat-model hooks**: one row for each of SC-01 to SC-12 (section 12).
6. **Test vectors required** (section 11).
7. **Open issues**.

## 2. Notation and functions

### 2.1 Data notation

| Notation | Meaning |
|---|---|
| `a \|\| b` | Concatenation of byte strings |
| `"text"` | The ASCII bytes of the string, with no terminator |
| `0x1f2e` | A hex literal. In a byte context it means those bytes, in order. |
| `len(x)` | Length of `x` in bytes |
| `u16(x)`, `u32(x)`, `u64(x)` | `x` as a big-endian unsigned integer of 2, 4 or 8 bytes |
| `zeros(n)` | `n` zero bytes |
| `Random(n)` | `n` bytes from the operating system's random generator, through `getrandom` |
| `Encode(v)` | Canonical encoding of `v` (section 4) |
| `EncLabel(l)` | `u32(len(l)) \|\| l`, where `l` is an ASCII label (section 6) |
| `n` | Order of the P-256 group: `0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551` |

### 2.2 Functions

| Function | Definition | Output |
|---|---|---|
| `H(m)` | SHA-256 [FIPS 180-4] | 32 bytes |
| `LH(l, m)` | `H(EncLabel(l) \|\| m)`: labelled hash | 32 bytes |
| `KeyHash(usage, pk)` | `LH("arg/S1/hash/public-key", u16(usage) \|\| pk)`, usage code from section 3.6 | 32 bytes. Never truncated. |
| `StatementHash(tbs)` | `LH("arg/S1/hash/statement", Encode(tbs))` | 32 bytes |
| `CiphertextHash(box)` | `LH("arg/S1/hash/ciphertext", Encode(box))` for an `AeadBox` or `HpkeBox` | 32 bytes |
| `HKDF-Extract(salt, ikm)` | RFC 5869 section 2.2. An empty salt means 32 zero bytes. | 32 bytes |
| `HKDF-Expand(prk, info, L)` | RFC 5869 section 2.3, `L ≤ 8160` | `L` bytes |
| `Derive(l, ikm, salt, ctx, L)` | `HKDF-Expand(HKDF-Extract(salt, ikm), EncLabel(l) \|\| ctx, L)` | `L` bytes |
| `DeriveP256(l, ikm, ctx)` | `DeriveKeyPair(Derive(l, ikm, "", ctx, 32))` of DHKEM(P-256, HKDF-SHA256) (RFC 9180 section 7.1.3) | `(sk, pk)` |
| `Mac(l, k, m)` | HMAC-SHA256 (RFC 2104) of `EncLabel(l) \|\| m` under `k`. Tags are compared in constant time. | 32 bytes |
| `AeadSeal(l, k, ctx, pt)` | `nonce = Random(24)`; `c = XChaCha20-Poly1305-Encrypt(k, nonce, ad = EncLabel(l) \|\| ctx, pt)`; returns `AeadBox{nonce, c}` | `AeadBox` |
| `AeadOpen(l, k, ctx, box)` | The matching decryption | Plaintext, or `DecryptFailed` |
| `HpkeSeal(l, pkR, ctx, pt)` | `(enc, ct) = SealBase(pkR, info = EncLabel(l), aad = ctx, pt)` (RFC 9180 section 6.1); returns `HpkeBox{enc, ct}` | `HpkeBox` |
| `HpkeOpen(l, skR, ctx, box)` | `OpenBase(enc, skR, EncLabel(l), ctx, ct)` | Plaintext, or `DecryptFailed` |
| `Sign(sk, l, m)` | ECDSA P-256 with SHA-256 over `EncLabel(l) \|\| m`, normalized to low-S (section 3.5) | 64 bytes |
| `Verify(pk, l, m, sig)` | Section 3.5 | Accept or reject |

Rules for these functions:

1. `ctx` is always `Encode` of a structure defined by the owning section, never an improvised concatenation. A zero-length `ctx` is allowed only where a section says so.
2. Each label belongs to exactly one function class (section 6.1).
3. HPKE is used only in base mode and single-shot (one message per context). The exporter, PSK mode and auth modes are not used.

### 2.3 Where Arg composes primitives

Arg defines no new primitive. The following compositions are its own and are the first targets of the external review (plan section 3.7):

1. Labels and context structures fed to standard primitives (sections 2.2 and 6).
2. The two-layer account-key wrap `HpkeSeal(DK_enc, AeadSeal(KEK_mp, AK_n))` (01).
3. `DeriveP256` producing an ECDSA key for the Recovery Kit: a KEM's key derivation feeding a signature scheme (01).
4. HPKE whose recipient key agreement runs inside a chip (07).
5. The statement envelope, hash chains, observed heads and the authorization state (sections 7 and 8).
6. Commit-then-reveal short authentication strings (06) and invite confirmation MACs (03).
7. Local-unlock combinations of chip output and Argon2id output (02, 07).
8. Signed HPKE wraps: base-mode `HpkeSeal` whose aad binds the object, version, recipient key, the sealer's `DK_sig` key hash and the grant, carried inside a signed statement (04 section 2.4).
9. Two standard Noise handshakes whose prologue is `EncLabel(l) || ctx`, one of them with a pre-shared key derived from a code that the user carries between two windows (08).

Each of files 01 to 08 extends this list in its section on where it composes primitives, for example with key commitments (05), the two-layer cache-key wrap (05) and the enrollment-offer MAC (06).

## 3. Cipher suite ARG-S1

### 3.1 Algorithms

This table restates `docs/DECISIONS.md` and adds identifiers and sizes. It changes nothing.

| Function | ARG-S1 | Identifiers and sizes | Standard |
|---|---|---|---|
| Suite | ARG-S1 | Code `0x0001`; label segment `S1` | This file |
| Hash | SHA-256 | 32-byte output | FIPS 180-4 |
| Key derivation | HKDF-SHA256 | PRK 32 bytes; `info = EncLabel(l) \|\| ctx` | RFC 5869 |
| MAC | HMAC-SHA256 | Key 32 bytes, tag 32 bytes. Already inside HKDF and OPAQUE; used on its own for invite confirmation (03), request MACs (02), enrollment offers (06) and TPM credential activation (07). | RFC 2104 |
| Symmetric encryption | XChaCha20-Poly1305 | Key 32 bytes, random 24-byte nonce, 16-byte tag | draft-irtf-cfrg-xchacha-03, an expired draft and not an RFC |
| Signatures | ECDSA P-256 with SHA-256 | Public key 65 bytes, signature 64 bytes `r \|\| s`, low-S | FIPS 186-5; SEC 1 v2.0 |
| Public-key encryption | HPKE base mode: KEM `0x0010` DHKEM(P-256, HKDF-SHA256), KDF `0x0001` HKDF-SHA256, AEAD `0x0003` ChaCha20Poly1305 | `Nenc = Npk = 65`, `Nsk = 32`, `Nk = 32`, `Nn = 12`, `Nt = 16` | RFC 9180 |
| Password login | OPAQUE-3DH. OPRF P256-SHA256 (RFC 9497); key-exchange group P-256; KDF HKDF-SHA256; MAC HMAC-SHA256; hash SHA-256; KSF Argon2id; `Context = EncLabel("arg/S1/opaque/context")` | `export_key` is 32 bytes | RFC 9807 |
| Argon2id | Version `0x13`, m = 65,536 KiB, t = 3, p = 4, 32-byte output. As OPAQUE's KSF its salt is `zeros(16)`, as in RFC 9807's recommended configurations. Every local Argon2id step (02, 07) uses the same costs with `salt = Random(16)`. | | RFC 9106 |
| Device keys | Separate P-256 keys for signing (`DK_sig`) and key agreement (`DK_enc`), generated inside the TPM or Secure Enclave, or a labelled fallback (07) | | |
| Randomness | Operating-system generator through `getrandom` | | |

**Outside the suite.** The browser extension channel (08) uses the Noise Protocol Framework with X25519, ChaCha20-Poly1305 and SHA-256. It protects messages on one computer and never stored or synced data. Its X25519 keys have no usage code (section 3.6), because no statement and no `KeyHash` names them. `docs/DECISIONS.md` lists everything outside ARG-S1.

### 3.2 Suite identification

The suite is never negotiated.

1. Statements name the suite in their `suite` field; AEAD, HPKE, KDF and MAC uses name it through the `S1` label segment.
2. The suite is fixed for a user by the device-list genesis, for an organization by the roster genesis, and for a vault by the vault-log genesis. In v0.1 all are `0x0001`.
3. An object is accepted only if its suite equals the suite pinned for its context. No fallback and no legacy decoder exist.
4. Parameters (Argon2id costs, curve, AEAD) are compiled into the client per suite. Nothing received from the server or another member sets one. Section 10.4, rule 1, extends this to every security setting.
5. Codes: `0x0000` invalid; `0x0001` ARG-S1; `0xFF00`–`0xFFFF` test only, rejected by release builds. A suite change will need a signed migration statement, not defined in v0.1.

### 3.3 Public-key encoding

**Choice:** SEC 1 uncompressed. `PublicKey = bytes[65] = 0x04 || X || Y`, where X and Y are 32-byte big-endian values.

1. **Matches HPKE**, which serializes public keys and `enc` uncompressed (RFC 9180 section 7.1.1). The bytes we hash and sign are the bytes HPKE binds.
2. **Every key source produces it**: CryptoKit `x963Representation`, for software and Secure Enclave keys (measured: 65 bytes, first byte `0x04`), and the software libraries (RustCrypto `p256`, aws-lc-rs). TPM and CNG return X and Y. The core left-pads each to 32 bytes, rejects a longer value, and adds `0x04` (07 section 3.1; short coordinates are unverified on hardware).
3. **No decompression** (modular square root) on the decode path. 32 extra bytes per key do not matter.

Verifiers reject `0x02`, `0x03`, `0x06`, `0x07` and `0x00` prefixes and any length other than 65.

### 3.4 Point and scalar validation

1. **Public keys.** A client MUST check every public key when it decodes it, whatever its source: a statement, an HPKE `enc`, chip output or a QR code. The checks are:
   - the length is 65 and the first byte is `0x04`;
   - `X < p` and `Y < p`;
   - `Y² = X³ − 3X + b (mod p)`.

   Cofactor 1 makes on-curve sufficient, and infinity has no such encoding. This is RFC 9180 section 7.1.4's partial validation. The core runs these checks itself, on decode and before any library call, so a bad key fails at the entry that introduces it. Library checks are not relied on: RustCrypto `p256` 0.14 `PublicKey::from_sec1_bytes` also accepts compressed points.
2. **Key agreement.** A shared point at infinity is rejected (RFC 9180 section 7.1.4).
3. **Private scalars.** They lie in `[1, n−1]`. Scalars derived from secrets come only from `DeriveP256`. A private scalar is encoded as exactly 32 bytes, big-endian, and a decoder rejects any other length before the range check. Reason: `p256` 0.14 `SecretKey::from_slice` left-pads 24 to 31 bytes, so a truncated scalar would load as another key.
4. **Duplicate keys.** A public key value MUST NOT appear in two key slots. A verifier MUST reject an entry that introduces a key already present in the same log. It SHOULD also reject one already present in any other log it holds.

### 3.5 Signatures

**Encoding:** `Signature = bytes[64] = r || s`, each a 32-byte big-endian value, left-padded. This is the IEEE P1363 fixed form: CryptoKit's `rawRepresentation`, RustCrypto `ecdsa`'s `Signature` and aws-lc-rs's "FIXED" format.

**Signing**

1. Compute `m' = EncLabel(l) || m`. A chip that signs digests receives `SHA-256(m')`: TPM2_Sign and CNG `NCryptSignHash` work this way [unverified; 07 confirms]. One that hashes internally receives `m'` (CryptoKit).
2. Convert the chip's output to fixed `r || s`. The core left-pads short TPM values and rejects longer ones (07 section 3.2.1) [short values unverified].
3. If `s > (n−1)/2`, that is `s > 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8`, replace `s` with `n − s`. This is a public operation, so the chip does not have to support it.
4. The signer verifies its own signature before releasing it.

**Verification**

1. The signature is 64 bytes, and `r` and `s` are both in `[1, n−1]`. Otherwise reject with `BadSignature`.
2. If `s > (n−1)/2`, reject with `BadSignature`.
3. Run ECDSA verification with the key from the verifier's own verified state (section 7.4, step 4).

The core runs steps 1 and 2 itself. Neither RustCrypto `p256` 0.14 nor CryptoKit rejects high-S (`docs/research/libraries.md` section 7).

**Reason for low-S.** Measured on the development Mac: the Secure Enclave produced high-S in 16 of 40 signatures, and CryptoKit accepted the `(r, n−s)` form of all 200 software signatures tested. Normalizing at signing and rejecting high-S at verification leaves one accepted encoding per signature; fixed `r || s` removes DER's variants. Precedent: Bitcoin BIP-146 LOW_S.

**Reason signature bytes are never hashed or used as ids.** ECDSA is randomized, so even with low-S the legitimate signer (or a chip on retry) produces many valid signatures for the same content. Anything keyed on signature bytes could be split or duplicated by re-signing. Statement identity and chain links therefore use `StatementHash` over the to-be-signed bytes, and replay and equivocation detection use `StatementHash` and `(signer key, counter)`. Low-S remains as defence in depth: no third party can mint a second accepted encoding, which keeps evidence stores and differential fuzzing simple.

### 3.6 Key-usage codes

Each key has exactly one usage and MUST NOT be used for any other. `KeyHash` includes the usage code.

| Code | Key | Owner |
|---|---|---|
| `0x0001` | Device signing key `DK_sig` | 01 |
| `0x0002` | Device encryption key `DK_enc` | 01 |
| `0x0003` | User encryption key `UEK_n`, public part | 01 |
| `0x0004` | Recovery Kit signing key | 01, 06 |
| `0x0005` | Recovery Kit encryption key | 01, 06 |
| `0x0006` | Group encryption key | 04 |
| `0x0007` | Local-unlock key `LK`, if a public part is ever exchanged | 07 |
| `0x0008` | Quick-unlock key `BK`, if a public part is ever exchanged | 02, 07 |

## 4. Canonical encoding

### 4.1 Choice and reasons

Every structure that is signed, MACed, hashed, or used as an AEAD or HPKE context MUST be encoded with the **Arg encoding**. This is a fixed-schema, length-prefixed binary format modelled on the TLS presentation language (RFC 8446 section 3), as MLS profiles it (RFC 9420 section 2.1), with one change: lengths are fixed-width `u32` values instead of variable-length integers.

| Criterion | Deterministic CBOR (RFC 8949 section 4.2.1) | Tagged TLV | Fixed-schema length-prefixed (chosen) |
|---|---|---|---|
| Canonical by construction | No: shortest-form arguments, definite lengths and sorted map keys are rules to enforce, and the RFC leaves decoder checks to the protocol | Partly: tag order and duplicates need rules | Yes: fixed field order, fixed-width integers, one length form |
| Unknown fields | Self-describing, so skipping unknown keys is tempting and unsafe for signed data | Same | Impossible |
| Rust support | `ciborium` neither sorts keys nor checks canonical input; `minicbor` strict decoding would be ours [both unverified] | Hand-written | `tls_codec` 0.5.0 (RustCrypto, used for MLS): derive macros, `TlsVecU32`, `TlsByteVecU32`; or a few hundred hand-written lines |

**Reason:** canonical by construction, nothing skippable, smallest parser, and MLS's precedent for signed group state. Cost accepted: not self-describing, so a field change needs a new statement type or suite.

### 4.2 Types

| Notation | Encoding | The decoder rejects |
|---|---|---|
| `u8`, `u16`, `u32`, `u64` | 1, 2, 4 or 8 bytes, big-endian, unsigned | Truncation |
| `bool` | `u8`: `0x00` false, `0x01` true | Any other value |
| `bytes[N]` | Exactly `N` bytes, with no prefix | Truncation |
| `bytes<M>` | `u32` length `L`, then `L` bytes, with `L ≤ M` | `L > M` or truncation |
| `text<M>` | As `bytes<M>`, containing valid UTF-8 with no U+0000 | Invalid UTF-8 or NUL |
| `list<T; M>` | `u32` byte length `L` (as in TLS, a count of bytes, not elements), then element encodings that fill `L` exactly; at most `M` elements | An element crossing `L`, or more than `M` elements |
| `set<T; M>` | As `list<T; M>`, with elements in strictly ascending bytewise order of their encodings | Unsorted or duplicate elements |
| `optional<T>` | `0x00`, or `0x01` followed by `T` | Any other first byte |
| `enum E` | `u16` code from the owning registry | An unregistered code |
| `select (E) {…}`, where `E` is an enum type | The `u16` code of `E`, then the selected case | An unregistered code |
| `select (f) {…}`, where `f` is a `u16` field declared earlier in the same structure | The selected case only; `f` is encoded once, where it is declared | A value of `f` that names no case |
| `struct` | Fields concatenated in declared order, with no padding or tags | Trailing bytes at the top level |

Rules for codes and selects:

1. A `u16` field whose values are listed, in an `enum`, a comment, a table or a registry that the field names, is a **code field** and decodes like `enum E`: an unlisted value is rejected when the payload is decoded. Section 10.2 names the error.
2. "Advisory" on a code field means that the value is the signer's claim, which verifiers cannot check against other state. The value is still checked against its list, and a section MAY act on it.
3. A structure that declares a field holding a code MUST select on that field, not on the code's enum type, so the code is encoded once.
4. A case is a type, a single field or an inline `struct {…}`. `struct { }` encodes to zero bytes.

### 4.3 Decoding rules

1. A decoder consumes exactly the bytes of the object. Leftover bytes make the object `Malformed`.
2. Each declared length is checked against its maximum and against the remaining input before any memory is allocated.
3. A decoder returns either a complete value or an error, never a partial value, and never panics on any input.
4. Fields of type `Id` that are all zero (section 5, rule 2) and invalid public keys (section 3.4) are rejected at decode time. A `Signature` decodes as 64 opaque bytes; its range and low-S checks belong to verification (section 3.5) and fail with `BadSignature`.
5. Verifiers never normalize or transform text. Producers SHOULD normalize human text to NFC before signing. Human text belongs inside encrypted payloads wherever possible.
6. For every byte string `b` that decodes, `Encode(Decode(b)) = b`. Implementations MUST test this with property tests and fuzzing.
7. Clients store and forward the exact bytes they verified.
8. A `SignedStatement` (section 7.1) is at most 65,536 bytes.

### 4.4 Schema notation and shared types

Sections define structures in TLS style. Structure names use PascalCase, field names use snake_case, and codes are written as 4-digit hex. Every `bytes<M>`, `text<M>`, `list` and `set` declares its `M`.

```
struct {
    u16        log_kind;      // section 8.2
    Id         log_id;
    u64        seq;           // 0 for the genesis entry
    bytes[32]  entry_hash;    // StatementHash of the entry at seq
} HeadRef;
```

| Shared type | Definition |
|---|---|
| `Id` | `bytes[16]` (section 5) |
| `Hash` | `bytes[32]` |
| `PublicKey` | `bytes[65]` (section 3.3) |
| `Signature` | `bytes[64]` (section 3.5) |
| `SuiteId` | `u16` |
| `Timestamp` | `u64` (section 9) |
| `AeadBox` | `struct { bytes[24] nonce; bytes<M> ciphertext; }`. The ciphertext includes the 16-byte tag. `M` is set where the box is used; the default is 65,536. |
| `HpkeBox` | `struct { bytes[65] enc; bytes<M> ciphertext; }`. `M` is always set where the box is used; there is no default. |

### 4.5 Worked example

The example is a `HeadRef` with `log_kind = 0x0001` (device list), `log_id = 00112233445566778899aabbccddeeff`, `seq = 5` and `entry_hash = SHA-256("abc")`. Its encoding is 58 bytes:

```
0001                                  log_kind
00112233445566778899aabbccddeeff      log_id
0000000000000005                      seq
ba7816bf8f01cfea414140de5dae2223      entry_hash (first 16 bytes)
b00361a396177a9cb410ff61f20015ad      entry_hash (last 16 bytes)
```

1. As a `set<HeadRef; 16>` with one element, the encoding is the length prefix `0000003a` (58) followed by those 58 bytes, 62 bytes in all.
2. `EncLabel("arg/S1/test/example")` is `00000013 6172672f53312f746573742f6578616d706c65`.
3. `LH("arg/S1/test/example", <the 62 bytes>)` is `2e01df3b1fe3803f3bdc3ebbe78e740abae8eafbfe51e75048aa4b07c3bb0ad2`.
4. An absent `optional<Timestamp>` is `00`. A present one for 2026-11-26T00:00:00Z is `01 000001a21526e400`.
5. `KeyHash(0x0001, G)`, where `G` is the P-256 base point in uncompressed form, is `2070a45ba31eb93d06e3ec95808444d7370d084756289c0887667a69b4fb5ef3`.
6. A `KeyRef` (01 section 2.3) declares `u16 key_class` and then `select (key_class)`. With `key_class = 0x0001` and the case `AccountKeyRef{user_id = 00112233445566778899aabbccddeeff, generation = 2}`, it is 22 bytes, `0001 00112233445566778899aabbccddeeff 00000002`, and `key_class` appears once (section 4.2).

These values were computed with Python's `hashlib` and cross-checked with `shasum -a 256` on 2026-11-26.

## 5. Identifiers

| Identifier | Size and form | Generated by | Bound into | Unique within |
|---|---|---|---|---|
| `user_id` | `Id`, random | The user's first device, at sign-up | Device-list genesis (`log_id`); `signer_user_id` in every statement | Global |
| `device_id` | `Id`, random | The device itself, when it creates its keys. For the Recovery Kit slot, the sign-up device. | The add-device entry; `signer_device_id` | The user's device list. A verifier rejects a `device_id` bound to two (user, key) pairs. |
| `org_id` | `Id`, random | The creating device | Roster genesis | Global |
| `group_id` | `Id`, random | An admin device | The roster entry that creates the group | Organization |
| `vault_id` | `Id`, random | The creating device | Vault-log genesis, key wraps, item AEAD contexts | Global |
| `item_id` | `Id`, random | The device that creates the item | Vault writes, item AEAD contexts | Vault |
| `grant_id` | `Id`, random | The granting device | The grant and its revocation | Global |
| `invite_id` | `Id`, random | The inviting device | Invite statements and MAC inputs | Organization |
| `entry_id` | `Id`, random | The device that opens a rotation-queue entry | The entry's `open` and `resolve` (04 section 2.7) | Global (04 section 4.2, S-2) |
| `request_id` | `Id`, random | The requesting device: an enrolling or recovering device, the opener of a recovery, or an emergency contact | `EnrollmentRequest` and its `request_hash`; `RecoveryOpen`; the emergency-access request (06 sections 2.2, 2.7, 2.8) | Global |
| `registration_id` | `Id`, random | The registering client | `CredentialIdentifier`, the OPAQUE `credential_identifier` (02 section 2.3) | The user's registrations |
| `record_id` | `Id`, random | The device, for each local-unlock record | `LocalUnlockHeader` and the contexts derived from it (02 section 2.7; 07 section 2.6) | The device |
| `challenge_id` | `Id`, random | The activator device, for each credential activation (07 section 2.5) | `ActivationRequest`; `ActivationOfferContext`, under the subject's signature; `ActivationChallengeTBS`, under the activator's signature and the response `tag`; `ActivationResponse` (07 section 2.5) | The activator's open challenges, each held for 10 minutes (07 sections 3.8, step 9, and 3.16, step 1) |
| `pairing_id` | `Id`, random | The browser extension, for each try to pair | `ChannelContext`, which enters both handshakes (08 section 2.2) | The app's pairings (08 section 3.4, step 3) |
| Statement id and log-entry id | `Hash` = `StatementHash` | Derived | Chain links, observed heads, references | Content-addressed |
| Key id | `Hash` = `KeyHash` | Derived | `signer_key_hash`, recipient key hashes | Content-addressed |

1. **Random ids** are `Random(16)`, generated by the creating client. The server never assigns a protocol identifier. Reason: a server-chosen id could collide with or alias another object; a client id bound into a signature cannot be changed.
2. **All-zero ids** are invalid. Structures declare every identifier field as `Id`, never as `bytes[16]`, so the decode-time check of section 4.3, rule 4, covers it.
3. **Binding.** An object's id appears in the statement that creates it and in every context (AEAD, HPKE, KDF, MAC) that concerns it.
4. **Duplicates.** A second creation of an id within its scope is rejected (`Duplicate`); if both are validly signed they are also fork evidence (section 8.4). With 2³² objects the chance of any random collision is about 2⁻⁶⁵.
5. **Derived ids (the exception).** Statement and entry ids are hashes, so one name cannot cover two contents. Key ids are hashes because a key is its own name.
6. **Not identifiers:** email addresses, display names, server row ids, IP addresses. A section that signs one MUST justify it.
7. **Text form:** lowercase hex (32 characters for an `Id`, 64 for a `Hash`).

## 6. Domain separation

### 6.1 Label rules

1. **Form.** `arg/S1/<class>/<name>`, at most 60 ASCII bytes. `<class>` is one of `hash`, `kdf`, `aead`, `hpke`, `sig`, `mac`, `opaque`, `noise` or `test`. `<name>` uses `a`–`z`, `0`–`9`, `-` and `/`. The limit keeps HPKE `info` (`EncLabel(l)`) within the 64 bytes RFC 9180 section 7.2.1 recommends.
2. **Input.** A label is always input as `EncLabel(l)` and placed before the context. The length prefix keeps labels prefix-free.
3. **One purpose.** Each label has one purpose and one function class. A label is never reused. Retired labels stay in the registry, marked as retired.
4. **Context.** The context binds every identifier, version and key hash that the plan requires for the object: what it is, whose it is, and which version (plan section 3, rule 2).
5. **Suite.** The `S1` segment binds the suite, so contexts need not repeat it.
6. **Constant labels.** Labels contain no variable data. Variable data goes in the context.
7. **Test labels.** Labels in the `test` class are accepted only by test builds.

### 6.2 Registry

"Assigned" means fixed by this file. "Foreseen" means the owning section confirms the label or retires it before v0.1 freezes. "Retired" means never used, and never used again (section 6.1, rule 3).

**Hashes**

| Label | Purpose | Owner | Status |
|---|---|---|---|
| `arg/S1/hash/statement` | `StatementHash` | 00 | Assigned |
| `arg/S1/hash/public-key` | `KeyHash` | 00 | Assigned |
| `arg/S1/hash/ciphertext` | `CiphertextHash` of a box referenced by a statement | 00 | Assigned |
| `arg/S1/hash/enrollment-qr` | `request_hash` of an `EnrollmentRequest`, for enrollment and recovery | 06 | Assigned |
| `arg/S1/hash/sas-commit` | Commitment in the commit-then-reveal comparison | 06 | Assigned |
| `arg/S1/hash/recovery-kit-checksum` | `kit_check`, the Recovery Kit's typing checksum, truncated by design (06 section 2.1) | 06 | Assigned |
| `arg/S1/hash/attestation-nonce` | Qualifying data for TPM2_Certify | 07 | Assigned |
| `arg/S1/hash/attestation-evidence` | `EvidenceHash` of a device's attestation evidence, which its `DeviceRecord` names (07 section 2.3) | 07 | Assigned |
| `arg/S1/hash/ek-commitment` | Per-device commitment to the TPM endorsement-key certificate (07 section 2.4) | 07 | Assigned |
| `arg/S1/hash/fingerprint` | Human-comparable key fingerprint | 03 | Assigned |
| `arg/S1/hash/item-key-commit` | `ik_commit`, commitment to an item key and its `ItemKeyRef` (05 section 2.5) | 05 | Assigned |
| `arg/S1/hash/vault-key-commit` | `vk_commit`, commitment to a vault-key version and its `VaultKeyRef` (05 section 2.5) | 05 | Assigned |
| `arg/S1/hash/pairing-code-checksum` | `code_check`, the pairing code's typing checksum, truncated by design (08 section 2.1) | 08 | Assigned |

**Key derivation** (HKDF `info`)

| Label | Purpose | Owner | Status |
|---|---|---|---|
| `arg/S1/kdf/kek-mp` | `KEK_mp` from OPAQUE `export_key` | 01 | Assigned |
| `arg/S1/kdf/ak-wrap` | `AWK_n`, the AEAD key derived from `AK_n` (01, KD-2) | 01 | Assigned |
| `arg/S1/kdf/uek` | `UEK_n` key pair from `AK_n` (`DeriveP256`) | 01 | Assigned |
| `arg/S1/kdf/recovery-sig` | Recovery Kit signing key (`DeriveP256`) | 01 | Assigned |
| `arg/S1/kdf/recovery-enc` | Recovery Kit encryption key (`DeriveP256`) | 01 | Assigned |
| `arg/S1/kdf/group` | Group key pair from a group seed | 04 | Assigned |
| `arg/S1/kdf/local-unlock-auth` | TPM sealed-object authorization value from local Argon2id output | 02, 07 | Assigned |
| `arg/S1/kdf/local-unlock-key` | `K_pw` from local Argon2id output, for a chip protector (07 section 2.6) | 07 | Assigned |
| `arg/S1/kdf/cache-key` | Not used: the cache key is random (05 section 2.10) | 05 | Retired |
| `arg/S1/kdf/invite-mac-key` | MAC key derived from the 128-bit invite secret | 03 | Assigned |
| `arg/S1/kdf/sas` | Short-authentication-string digits | 06 | Assigned |
| `arg/S1/kdf/session` | Keys derived from OPAQUE `session_key` | 02 | Assigned |
| `arg/S1/kdf/pairing-psk` | Pre-shared key of the pairing handshake, from the pairing code (08 section 2.2) | 08 | Assigned |

**AEAD** (`ad = EncLabel(l) || ctx`)

| Label | Purpose | Owner | Status |
|---|---|---|---|
| `arg/S1/aead/item` | Item record under `IK` | 05 | Assigned |
| `arg/S1/aead/item-key` | `IK` under `VK` | 05 | Assigned |
| `arg/S1/aead/ak-under-kek` | Inner layer: `AK_n` under `KEK_mp` | 01 | Assigned |
| `arg/S1/aead/ak-chain` | `AK_(n−1)` under `AWK_n` | 01 | Assigned |
| `arg/S1/aead/vault-key-under-ak` | Personal `VK` under `AWK_n` | 01, 05 | Assigned |
| `arg/S1/aead/vault-key-chain` | `VK_v` wrapping `VK_(v−1)` | 05 | Assigned |
| `arg/S1/aead/local-unlock` | Local-unlock wrap of `AK_n` | 02 | Assigned |
| `arg/S1/aead/local-unlock-luk` | `LUK` under `K_pw` in a chip protector (07 section 2.6) | 07 | Assigned |
| `arg/S1/aead/cache-key` | Inner layer: the cache key `CK` under `AWK_n` | 05 | Assigned |
| `arg/S1/aead/cache-record` | Each value of the local cache under `CK` (v0.3, M-08) | 05 | Assigned |
| `arg/S1/aead/vault-metadata` | Vault name and settings under `VK` | 05 | Assigned |
| `arg/S1/aead/org-metadata` | Not used: names live in 03's organization directory (03 sections 2.9, 3.11) | 03 | Retired |

**HPKE** (`info = EncLabel(l)`, `aad = ctx`)

| Label | Purpose | Owner | Status |
|---|---|---|---|
| `arg/S1/hpke/ak-to-device` | Outer layer: `AeadSeal(KEK_mp, AK_n)` sealed to `DK_enc` | 01 | Assigned |
| `arg/S1/hpke/ak-to-recovery-kit` | `AK_n` sealed to the Recovery Kit encryption key | 01, 06 | Assigned |
| `arg/S1/hpke/ak-to-recovery-designee` | `AK_n` sealed to an organizer's or recovery admin's `UEK` | 06 | Assigned |
| `arg/S1/hpke/ak-to-recovered-device` | `AK_n` sealed by a designee to a recovering device's `DK_enc` (06 section 2.7) | 06 | Assigned |
| `arg/S1/hpke/vault-key-to-user` | `VK` sealed to a member's `UEK` | 04 | Assigned |
| `arg/S1/hpke/vault-key-to-group` | `VK` sealed to a group key | 04 | Assigned |
| `arg/S1/hpke/group-key-to-user` | Group seed sealed to a member's `UEK` | 04 | Assigned |
| `arg/S1/hpke/item-key-to-user` | `IK` sealed to a recipient's `UEK` | 04 | Assigned |
| `arg/S1/hpke/item-key-to-device` | `IK` sealed to a named device's `DK_enc` (device-bound grant) | 04 | Assigned |
| `arg/S1/hpke/cache-key-to-device` | Outer layer: the inner cache-key box sealed to `DK_enc` | 05 | Assigned |
| `arg/S1/hpke/emergency-access` | Chosen vault keys sealed to an emergency contact | 06 | Assigned |
| `arg/S1/hpke/local-unlock` | Inner layer of a chip protector, sealed to `LK` | 07 | Assigned |
| `arg/S1/hpke/quick-unlock` | Quick-unlock box: `AK_n` sealed to the chip key `BK` (02 section 2.8) | 02 | Assigned |
| `arg/S1/hpke/activation-ek` | `EkMaterial` sealed to an activator's `DK_enc` in an `ActivationOffer` (07 section 3.16) | 07 | Assigned |
| `arg/S1/hpke/vault-key-to-device` | `VK` sealed to a named device's `DK_enc`, for vault-scope device binding; not used in v0.1 (04 section 6.5, question 1) | 04 | Foreseen |
| `arg/S1/hpke/item-key-to-device-inner` | Inner seal of a device-bound item key to the recipient's `UEK` (04 section 2.4) | 04 | Assigned |
| `arg/S1/hpke/fill-report` | A fill report sealed to a receiver's `UEK` (04 section 3.14) | 04 | Assigned |

**Signatures** (the statement labels also appear with their types in section 7.2)

| Label | Purpose | Owner | Status |
|---|---|---|---|
| `arg/S1/sig/device-list-entry` | Statement type `0x0001`, device-list entry (section 7.2) | 03 | Assigned |
| `arg/S1/sig/roster-entry` | Statement type `0x0002`, roster entry | 03 | Assigned |
| `arg/S1/sig/checkpoint` | Statement type `0x0003`, checkpoint | 03 | Assigned |
| `arg/S1/sig/key-wrap` | Statement type `0x0004`, key wrap | 04 | Assigned |
| `arg/S1/sig/grant` | Statement type `0x0005`, grant | 04 | Assigned |
| `arg/S1/sig/grant-revocation` | Statement type `0x0006`, grant revocation | 04 | Assigned |
| `arg/S1/sig/rotation-queue-entry` | Statement type `0x0007`, rotation-queue entry | 04 | Assigned |
| `arg/S1/sig/vault-write` | Statement type `0x0008`, vault write | 05 | Assigned |
| `arg/S1/sig/enrollment-handover` | Statement type `0x0009`, enrollment handover | 06 | Assigned |
| `arg/S1/sig/recovery-request` | Statement type `0x000A`, recovery statement | 06 | Assigned |
| `arg/S1/sig/emergency-access-request` | Statement type `0x000B`, emergency-access statement | 06 | Assigned |
| `arg/S1/sig/invite-acceptance` | Statement type `0x000C`, invite acceptance | 03 | Assigned |
| `arg/S1/sig/fill-report` | Statement type `0x000D`, fill report, sent only inside a seal (04 section 3.14) | 04 | Assigned |
| `arg/S1/sig/session-auth` | Device signature that authenticates a session | 02 | Assigned |
| `arg/S1/sig/request` | Device signature on a request | 02 | Assigned |
| `arg/S1/sig/key-possession` | A new key proving possession when a log entry introduces it | 03, 06 | Assigned |
| `arg/S1/sig/recovery-session` | Device and Recovery Kit signatures on `RecoveryHelloTBS` (06 section 2.6) | 06 | Assigned |
| `arg/S1/sig/key-self-test` | Local health-check signature by a chip key; never sent (07 section 3.3) | 07 | Assigned |
| `arg/S1/sig/activation-offer` | The subject device's signature on an `ActivationOffer`, which answers the activator's open `challenge_id` (07 section 2.5) | 07 | Assigned |
| `arg/S1/sig/activation-challenge` | The activator device's signature on an `ActivationChallenge`, which carries the subject's fresh nonce (07 section 2.5) | 07 | Assigned |

Signatures that are not statements, such as session signatures, sign a structure defined by their section. That structure MUST include the suite and a fresh challenge from the verifier. Such a signature never uses a statement label. The one exception is the key-possession signature: it is embedded in the log entry that introduces its key, and in place of a challenge `KeyPossessionTBS` binds the user, the slot, the introducing key and the chain position (03 section 2.1).

**MAC, OPAQUE, Noise and test**

| Label | Purpose | Owner | Status |
|---|---|---|---|
| `arg/S1/mac/invite-org` | Inviter confirms the organization's keys under the invite secret | 03 | Assigned |
| `arg/S1/mac/invite-joiner` | Joiner confirms its keys under the invite secret | 03 | Assigned |
| `arg/S1/mac/request` | Request MAC under `request_key` (02 section 2.5) | 02 | Assigned |
| `arg/S1/mac/enrollment-offer` | `offer_tag` over an `ApprovalOffer` under `qr_secret` (06 section 2.3) | 06 | Assigned |
| `arg/S1/mac/activation-response` | Proof of TPM credential activation, keyed by the credential (07 section 2.5) | 07 | Assigned |
| `arg/S1/opaque/context` | RFC 9807 `Context` parameter | 02 | Assigned |
| `arg/S1/noise/pairing` | Prologue of the pairing handshake: `EncLabel(l) \|\| Encode(ChannelContext)` (08 section 2.2) | 08 | Assigned |
| `arg/S1/noise/session` | Prologue of each session's handshake, built the same way | 08 | Assigned |
| `arg/S1/test/example` | The example in section 4.5 | 00 | Test only |
| `arg/S1/test/state-digest` | State digests in replay vectors (section 11, rule 8) | 00 | Test only |

### 6.3 Registering a label

1. The owning section lists the label in its "Labels used" table, with its function class and context structure.
2. During M0, sections draft in parallel. They use the labels above as written. A section that needs another label names it by the rules in section 6.1 and lists it under "Labels requested". The integrator merges it here before review, and may rename a Foreseen label only in that same merge.
3. After v0.1 freezes, the registry is append-only.

## 7. Signed statement envelope

### 7.1 Structures

Every signed object that is stored or forwarded is a `SignedStatement`: device-list entries, roster entries, checkpoints, key wraps, grants, revocations, rotation-queue entries and vault writes.

```
struct {
    u16        log_kind;          // section 8.2
    Id         log_id;
    u64        seq;               // 0 for genesis
    bytes[32]  prev;              // StatementHash of entry seq-1; zeros(32) iff seq = 0
} ChainLink;

struct {
    u16                suite;             // 0x0001
    u16                statement_type;    // section 7.2
    Id                 signer_user_id;
    Id                 signer_device_id;  // a device, or the Recovery Kit slot
    bytes[32]          signer_key_hash;   // KeyHash(0x0001 or 0x0004, signing public key)
    u64                signer_counter;    // section 7.5
    u64                created_at;        // Timestamp, advisory (section 9)
    optional<ChainLink> chain;            // present iff the type is a log-entry type
    set<HeadRef; 16>   observed_heads;    // section 7.6
    bytes<64000>       payload;           // Encode(type-specific structure)
} StatementTBS;

struct {
    StatementTBS  tbs;
    bytes[64]     signature;  // Sign(signing key, label of statement_type, Encode(tbs))
} SignedStatement;
```

The signed bytes are exactly `EncLabel(label of statement_type) || Encode(tbs)`. The signature is not covered by `StatementHash`. The payload is an opaque byte string, so the envelope can be checked before the payload is parsed.

### 7.2 Statement types

| Code | Type | Signature label | Log | Owner | Status |
|---|---|---|---|---|---|
| `0x0001` | Device-list entry | `arg/S1/sig/device-list-entry` | Device list | 03 | Assigned |
| `0x0002` | Roster entry | `arg/S1/sig/roster-entry` | Roster | 03 | Assigned |
| `0x0003` | Checkpoint | `arg/S1/sig/checkpoint` | — | 03 | Assigned |
| `0x0004` | Key wrap | `arg/S1/sig/key-wrap` | — | 04 (wrap kinds: 01) | Assigned |
| `0x0005` | Grant | `arg/S1/sig/grant` | — | 04 | Assigned |
| `0x0006` | Grant revocation | `arg/S1/sig/grant-revocation` | — | 04 | Assigned |
| `0x0007` | Rotation-queue entry | `arg/S1/sig/rotation-queue-entry` | — | 04 | Assigned |
| `0x0008` | Vault write | `arg/S1/sig/vault-write` | Vault log | 05 | Assigned |
| `0x0009` | Enrollment handover | `arg/S1/sig/enrollment-handover` | — | 06 | Assigned |
| `0x000A` | Recovery statement (open, cancel, release) | `arg/S1/sig/recovery-request` | — | 06 | Assigned |
| `0x000B` | Emergency-access statement | `arg/S1/sig/emergency-access-request` | — | 06 | Assigned |
| `0x000C` | Invite acceptance | `arg/S1/sig/invite-acceptance` | — | 03 | Assigned |
| `0x000D` | Fill report | `arg/S1/sig/fill-report` | — | 04 | Assigned |

Codes `0x0000` and `0xFFFF` are invalid, and `0xFF00` to `0xFFFE` are for tests only. An owning section that makes a "—" type into a log entry, for example by putting grants into the vault log, changes this table through section 6.3.

### 7.3 Signing procedure

1. Build the payload structure and encode it.
2. Take the next counter (section 7.5) and persist it.
3. Set `observed_heads` from the signer's pinned heads (section 7.6). For a log entry, set `chain` from the signer's pinned head of that log.
4. Compute `signature = Sign(DK_sig, label, Encode(tbs))`.
5. Run verification steps 1 to 6 of section 7.4 locally before sending. Step 6 runs against the signer's own records, so a counter it has already used is caught before the statement leaves.

### 7.4 Verification order

Verification fails closed. The first failing step rejects the statement with the named error, and nothing is stored, decrypted or pinned. A log stops at its last valid entry.

1. **Decode.** Check the size (≤ 65,536 bytes) and decode strictly (section 4.3). Error: `Malformed`.
2. **Suite.** `suite = 0x0001` and equals the suite pinned for the account, organization or vault the statement belongs to. Errors: `UnknownSuite`, `SuiteMismatch`.
3. **Type.** The type is registered and expected where the statement arrived; `chain` is present if and only if the type is a log-entry type; `chain.log_kind` matches the type. Errors: `UnknownType`, `Malformed`.
4. **Signer.** Look up `signer_device_id` in the verifier's own verified copy of `signer_user_id`'s device list, never in a key the server supplies with the statement. Check that `KeyHash` of that key equals `signer_key_hash`. If the device is missing and the statement names a newer head of that device list than the verifier has pinned, the statement is `Pending` until the verifier catches up (section 8.5). A genesis entry, which is self-signed by the key it introduces, is the only exception; it is trusted through its anchor (section 8.3). Error: `UnknownSigner`.
5. **Signature.** Check the signature (section 3.5). Error: `BadSignature`.
6. **Replay and equivocation.** Compute `StatementHash`. If it has already been accepted, stop: this is a harmless re-delivery and has no further effect. If an accepted statement from the same signer key has the same counter, reject. Error: `Equivocation`.
7. **Chain** (log entries only). The log id and kind match, the entry extends the verifier's pinned head (section 8.3), no other entry exists at that `seq`, and `signer_counter` exceeds the counter of this key's previous entry in the log. Errors: `ChainMismatch`, `RolledBack`, `Fork`.
8. **Observed heads.** Two `HeadRef`s for the same (`log_kind`, `log_id`) make the statement `Malformed` (section 7.6). Check the rest as described in section 8.5. Errors: `Malformed`, `Fork`, `Pending`.
9. **Authorization.** The signer device is active and the signer holds the role required, in the authorization state of section 8.6. Error: `Unauthorized`.
10. **Payload.** Decode the payload strictly as the type's structure and apply the owning section's checks, such as id uniqueness, key versions that never decrease, expiry and ciphertext hashes. Errors: section codes.
11. **Commit.** In one atomic local transaction, store the statement, record `(signer_key_hash, signer_counter, StatementHash)` and advance pinned heads. Only after this step may a key or ciphertext named by the payload be opened.

**Reason for the order:** the key is resolved from pinned state before the signature check, so a key supplied by the server is never used. Signatures are checked before payload parsing. Nothing is decrypted until it has been authenticated, which leaves no decryption oracle on unauthenticated input.

### 7.5 Signer counter

1. `signer_counter` starts at 1 and increases strictly for each signing key, across all statements and logs. Gaps are allowed. A signer MUST NOT use one counter for two different statements.
2. A signer with durable state persists the new counter before the signature leaves the core. A signer without durable state (the Recovery Kit key) uses a value greater than every counter for its key in the verified device list (06).

   **Counter floor.** A device's stored counter can go back while its chip keys still work, for example when its files are restored from a backup, or be lost when its cache is rebuilt from the server (05 section 3.13). Therefore, after each online unlock, once it has pulled every log it follows, a device raises its next counter above every counter of its own signing key among:
   - the statements it holds as accepted (section 7.4, step 11); and
   - the statements under that key that the server returns on request. The device counts one only if it is a full statement whose signature verifies under its own `DK_sig` public key, never a bare number, so the server cannot push the counter towards 2⁶⁴.

   A device signs no statement before it has applied the floor in the current unlock; a device unlocked offline signs none (05 section 3.8). A server that withholds the device's own statements can still cause a reuse after a restore; the result is `Equivocation` and a stopped log, which is denial of service (plan section 2, residual risk 3). The server SHOULD return, on request, the statements it stores under a given signer key.
3. Verifiers use the counter only to detect equivocation (section 7.4, step 6) and, where a section says so, to order one signer's statements about one object. Within one log, entries by the same key MUST have strictly increasing counters in chain order. Verifiers MUST NOT require counters to be contiguous.

Note: a reused counter exposes a cloned or rolled-back copy of a device, such as a restored virtual machine with a copied TPM state, only when both copies sign before either has pulled the other's statements; otherwise the floor gives them distinct counters. The own-signature check of 05 section 3.13 detects that case.

### 7.6 Observed heads

`observed_heads` holds the signer's pinned heads at signing time, with at most one `HeadRef` for each (`log_kind`, `log_id`). It MUST include:

1. the signer's own device-list head, unless the statement is an entry in that device list;
2. the roster head of the organization the statement concerns (if any), unless the statement is a roster entry;
3. any further heads the owning section requires, such as the recipient's device-list head for a key wrap.

It MUST NOT include the log that the statement itself extends; `chain.prev` covers that log.

## 8. Hash chains, heads and pinning

### 8.1 Chaining

1. Entry `k` of a log has `chain.seq = k`. Its `chain.prev` is the `StatementHash` of entry `k−1`'s `StatementTBS`.
2. The genesis entry has `seq = 0` and `prev = zeros(32)`.
3. Links cover the signed content, never signature bytes (section 3.5). A log entry's id is its `StatementHash`, also called its entry hash.

### 8.2 Log kinds and heads

| Code | Log | `log_id` | Owner |
|---|---|---|---|
| `0x0001` | Device list | `user_id` | 03 |
| `0x0002` | Roster | `org_id` | 03 |
| `0x0003` | Vault log | `vault_id` | 05 |

1. A log's **head** is the `HeadRef` of its last entry.
2. Its **anchor** is the `HeadRef` of its genesis entry.
3. Head A is **newer** than head B when they are on the same chain and `A.seq > B.seq`.
4. For display only, a head can be written as `<kind>:<log_id hex>@<seq>`.

### 8.3 Pinned heads

A **pinned head** is the newest head of a log that a client has verified entry by entry from that log's anchor, and has stored durably.

1. For each log it follows, a client stores the anchor, the pinned head and the entry hash for every `seq` up to the pinned head.
2. A served view of a log is accepted only if it contains the pinned head at the same `seq` with the same hash, and every newer entry passes section 7.4 in order.
3. A pinned head only moves forward, and it moves in the same transaction that stores the entries.
4. A served view whose head is older than the pinned head is `RolledBack` and is not accepted. The client retries, and if the condition persists it shows the user a rollback or freeze warning.
5. Anchors come from one of these sources, never from the server alone:
   - the client's own creation of the log;
   - for a device being enrolled or recovered by a designee, the approval offer authenticated by `qr_secret` or the short authentication string (06 section 2.3), and the rosters pinned in the enrollment handover or in the designee's `RecoveryRelease` (06 sections 2.5, 2.7);
   - for a device recovered with the Recovery Kit, the kit match (its derived keys are the active kit slot of the replayed device list) and, for each roster, the user's creation of it or an acceptance embedded in `member_joined` that one of the user's verified devices signed and that names the roster's anchor (03 section 3.10, steps 2 and 3);
   - invite confirmation (03);
   - the roster entry that binds a member's device-list anchor (03);
   - a `recovery_designation` in a verified device list, for the designation's roster and the designee's device list when verifying a designee reset (03 sections 3.2.1, 4.3);
   - the signed grant or key wrap that gave access to a vault (04, 05);
   - for the user's own personal vault, a genesis adopted under 05 section 3.16.

   Plan section 2, residual risk 8, accepts that a brand-new device trusts the server for freshness. Each section MUST name where that applies.

### 8.4 Fork and equivocation

1. **Fork:** two validly signed entries with the same (`log_kind`, `log_id`, `seq`) and different entry hashes, or an observed head that contradicts a verified chain.
2. **Equivocation:** two validly signed statements with the same signer key and counter but different `StatementHash` values.
3. **Response:** the verifier rejects the later statement, keeps both signed statements as evidence and tells the user. It stops writing to the affected log only if the evidence proves that the server showed two histories, and not merely that one signer says so (03 sections 2.7 and 3.8). 03 defines how the evidence reaches other members and how a fork is resolved. v0.1 has no automatic resolution.

### 8.5 Observed-head consistency

For each `HeadRef h` in a statement's `observed_heads`, let `p` be the verifier's pinned head of the same log.

1. If `p.seq ≥ h.seq`, the verified entry hash at `h.seq` MUST equal `h.entry_hash`. Otherwise the result is `Fork`.
2. If `h.seq > p.seq`, the verifier is behind. It MUST fetch and verify that log at least to `h.seq`, and confirm that `h` lies on the chain, before accepting the statement. Until then the statement is `Pending`. This is how two members whose views differ find out (plan section 3.4).
3. If the verifier follows no such log and the owning section does not require it to, it MAY ignore `h`.

### 8.6 Authorization state

Let `R(S)` be the logs that decide whether the signer of statement `S` may make it. These are always the signer's device list, the roster in scope (if any), and any log the owning section names. For each log `L′` in `R(S)`, the authorization state is the state of `L′` after its entries `0..k`, where `k` is:

1. if `S` is an entry of `L′`: `S.chain.seq − 1`;
2. if `S` is an entry of another log `L`: the greatest `seq` among the heads of `L′` named in the `observed_heads` of `S` and of every earlier entry of `L`. An owning section MAY raise `k` further: to the heads of `L′` named by a statement that `S` embeds, and to the newest head of a device list `L′` named in the `observed_heads` of any entry of a roster in `R(S)` up to that roster's own `k` (transitive fencing, 05 section 2.9). It never lowers `k`;
3. if `S` is not a log entry: the verifier's current pinned head of `L′`, which section 8.5 guarantees is not older than `S`'s observed head.

The verifier MUST have verified `L′` up to `k`; until then `S` is `Pending`. This rule decides, the same way for every verifier, what happens to statements made by a removed device or admin (the **stale-signer rule**).

- **Fencing.** Once any entry of a log names a head at which device D is removed, no later entry of that log signed by D is valid. 03 and 05 MUST require that the first write to each affected log after a removal names the head that contains the removal; key-rotation writes serve this purpose. Fencing never reaches a log whose genesis a removed device signs naming a head from before its removal; the owning section defines when such a log is adopted (05 section 3.16).
- **Statements outside logs.** Statements that are not log entries become invalid when their signer is removed. Sections MUST say how those statements are re-issued; revocation rotation already re-wraps keys. A section MAY override this with a stated reason.

## 9. Time

`Timestamp` is a `u64` count of milliseconds since 1970-01-01T00:00:00Z, in POSIX time (leap seconds are not counted).

| Use | Rule |
|---|---|
| Display and audit | `created_at`, shown as the signer's claim |
| Expiry (grants, invites) | Expired when the local clock is at or past `expires_at`. The server enforces expiry, and key rotation backs it up (plan section 3.4). |
| Checkpoint age | Fresh when `now − created_at ≤` the policy maximum and `created_at ≤ now + T_skew` |
| Waiting periods (recovery, emergency access) | Enforced by the server (plan section 6) |
| Ordering | **Never time.** Order comes from hash chains (within a log) and counters (within one signer). "Later" in a conflict means later in chain order (05). |

1. `T_skew` is 300,000 ms (5 minutes).
2. A statement with `created_at > now + T_skew` is still processed for log integrity, but while that holds it satisfies no freshness check, starts no waiting period, and is shown with a clock warning. A future-dated checkpoint can therefore count once `now` reaches `created_at − T_skew`, as the checkpoint-age row above and 03 section 3.7.3 state.
3. Clients do not require `created_at` to increase along a log, because devices' clocks differ.
4. Freshness decisions use the local clock only. Time reported by the server MUST NOT extend freshness, because a server that wants a stale checkpoint accepted would simply report an old time.
5. The local clock is controlled by the device's user. Where a time check protects against that user, as with the offline window, 02 and 07 MUST name the clock they rely on and state the limit.

## 10. Errors

### 10.1 Fail closed

1. When any check fails, the client rejects the whole object. It makes no partial use of it and changes no state.
2. On failure, the client never retries with another suite, label, key version, decoder or legacy path.
3. The client opens an AEAD or HPKE ciphertext only after the statement that carries it inline, or commits to it by `CiphertextHash`, has passed section 7.4. A committed ciphertext must also match its hash. A forged ciphertext is therefore rejected by public checks alone.
4. Secret values, such as MAC tags and SAS commitments compared with secret inputs, are compared in constant time (`subtle`).
5. A registered code that this version does not implement gives `Unsupported` and stops a log in the same way, without an alert (03 section 2.10). These are rejected, with the codes of section 10.2: an unknown suite, statement type, log kind or wrap kind, and an unlisted value in any other code field or selector (section 4.2). For a log entry, the log stops at its last valid entry, and the user is told that the data is unsupported and may need an update. The client never "upgrades" or "downgrades" its interpretation.

### 10.2 Error codes

These names are for local diagnostics and test vectors. Sections add their own codes, which must not reuse these names.

| Code | Meaning |
|---|---|
| `Malformed` | Decoding failed, a size limit was exceeded, or a code field holds an unlisted value |
| `UnknownSuite` | The suite is not supported by this client |
| `SuiteMismatch` | The suite differs from the context's pinned suite |
| `UnknownType` | Unregistered statement type, log kind, wrap kind or label |
| `UnknownSigner` | The signer is not in verified state, or its key hash does not match |
| `BadSignature` | The signature is invalid, out of range or high-S |
| `Equivocation` | Same key, same counter, different statement |
| `ChainMismatch` | Wrong log, `seq` or `prev` |
| `RolledBack` | The served state is older than the pinned state |
| `Fork` | Conflicting entries, or an inconsistent observed head |
| `Unauthorized` | The signer is inactive or lacks the role in the authorization state |
| `Pending` | The statement depends on data not yet verified. It is not accepted. |
| `Duplicate` | An id was reused within its scope |
| `HashMismatch` | A ciphertext does not match its committed hash |
| `DecryptFailed` | AEAD or HPKE opening failed |
| `Expired` | Past expiry |
| `Stale` | A freshness requirement, such as checkpoint age, was not met |

**Unregistered codes.** An unregistered suite is `UnknownSuite`. An unregistered statement type, log kind or wrap kind (01 section 2.4) is `UnknownType`. An unlisted value in any other code field or selector (section 4.2) is `Malformed`, unless the section that owns the field names a more specific code, as 05 does with `UnsupportedSchema`. A registered value that the version does not implement is `Unsupported` (03 section 2.10). A section MUST NOT use `UnknownType` for any other field.

**One code per check.** Each check has one error code, named by the section that owns the check. A section that runs or cites another section's check reports that section's code and defines no second one. Where several checks fail, the first in the owning section's order decides, so a `reject` vector (section 11, rule 3) has exactly one expected code.

**Codes that stay on the device.** `WindowExpired`, `ClockRollback`, `LocalRecordInvalid`, `LocalUnlockFailed`, `ChipLockedOut` and `QuickUnlockUnavailable` (02 section 2.11) name checks on state that only the device holds. No message carries them. The same holds for every code that 08 adds (08 section 6.2).

### 10.3 Across trust boundaries

1. **To the server.** The client reports at most "rejected", the object reference, and one class: `integrity` or `unsupported`. Reason: the server built the object, so telling it which check failed would let it use the client as an oracle.
2. **To the UI.** The core sends a user-level category, such as "could not be verified". Details go to a local diagnostic log that never contains secrets or plaintext.
3. **To other members.** Fork and equivocation evidence is shared only as signed statements defined by 03, and contains no secrets.
4. **To the browser extension.** The app sends only the reasons and outcomes of 08 sections 2.4 and 2.7.

### 10.4 Server-supplied data

These rules govern the client and its UI. They close gaps G-5 to G-8 of `docs/research/landscape.md` section 3.10. Controls that the plan leaves to the server (section 1.4) are outside them.

1. **Server data selects no security behaviour (G-5).** The client takes every security setting from compiled-in constants, from the user's own choices on the device, or from verified signed state: device lists, rosters, vault logs and statements that passed section 7.4. Security settings include the cryptographic parameters (section 3.2, rule 4); escrow and recovery recipients and recovery enrollment; the offline window, local unlock and quick unlock; tier and approval requirements; fill-only and device-bound delivery; and SSO or identity-provider mode. Server configuration, version numbers, feature flags, login-token or identity-provider claims, and push or transport messages decide no security setting. They MAY change presentation, or prompt the client to refresh or to take an action whose conditions it then checks against verified state (for example a wrap request, 06 section 3.4.7).
2. **Fail closed on missing key material (G-6).** If key material or state that verified state says exists is missing, null or altered in what the server serves, the client stops (section 10.1) and reports `integrity` (section 10.3). It creates long-term keys, vaults and logs only in the procedures that define them, started by the user or by verified state (such as sign-up, enrollment, recovery, Recovery Kit replacement, creating a vault or an organization, and the rotations that verified state requires; 01, 03, 05, 06). It never creates one because a server response lacks it, and no server response starts a repair, regeneration or migration.
3. **Keys from verified state.** Every public key the client seals to, checks a signature with or confirms a key against comes from its own verified state, or from a channel that the owning section authenticates (for example the enrollment QR code of 06 or an invite secret of 03). It never comes from a key that the server supplies alongside. Section 7.4, step 4, applies this to signers.
4. **No request derived from decrypted content (G-7).** The core and the UI send no network request whose destination, path, query or body is taken from decrypted item or vault content, other than the protocol's own ciphertexts and statements. The one exception is an action that the user starts for one item, such as filling it into a page or opening its site, which reaches only that item's own origin. So the client fetches no site icons by item URL.
5. **Security dialogs (G-8).** A dialog for a security decision, such as joining an organization, approving or removing a device, enrolling in or approving a recovery, granting access or emergency access, shows identities, keys and fingerprints only from verified signed state. It labels any other text, such as a display name the server supplies, as unverified, and always offers to decline. No server data hides, disables or pre-selects that choice.

## 11. Test-vector conventions

1. **Location and timing.** Vectors are produced in M1 by a generator in the protocol crate and stored at `docs/spec/vectors/<NN-file>/<name>.json`, for example `docs/spec/vectors/05-vault/item-aead.json`. Each section lists its required files.
2. **File format.** JSON (RFC 8259), UTF-8, LF line endings, 2-space indent:

```json
{
  "format": "arg-vectors/1",
  "spec": "05-vault.md",
  "section": "3.2",
  "suite": "ARG-S1",
  "generator": {"name": "arg-vectorgen", "version": "0.1.0", "commit": "<hex>"},
  "vectors": [
    {
      "id": "item-aead-001",
      "description": "Item record sealed under IK",
      "inputs": {"ik": "<hex>", "plaintext": "<hex>", "item_version": "7"},
      "randomness": ["<hex: 24-byte nonce>"],
      "intermediates": {"ad": "<hex>"},
      "outputs": {"aead_box": "<hex>"},
      "expect": "accept"
    }
  ]
}
```

3. **Values.** Byte strings are lowercase hex with no `0x`. `u8`, `u16` and `u32` are JSON numbers. `u64` values are decimal strings, so JavaScript tools stay exact. A `reject` vector carries an `"error"` field with a code from section 10.2 or from the owning section.
4. **Determinism.** Every random input appears in `randomness`, in the order consumed. HPKE ephemeral keys come from `DeriveKeyPair(ikmE)` (`ikmE` is listed there), as in the RFC 9180 test vectors. Vector signatures use RFC 6979 deterministic nonces followed by low-S normalization. Verifiers MUST accept them, and a signer's output is comparable only if it also uses RFC 6979.
5. **Software keys.** Vectors use software keys with stated private scalars. Chip paths are tested by the cross-OS seal and open matrix (plan section 9), not by vectors.
6. **Negative vectors** are REQUIRED for each authenticated structure: a flipped bit in each field, wrong label, wrong suite, high-S signature, `r` or `s` equal to 0 or `n`, compressed key, trailing bytes, unsorted set, over-maximum length, and a context from another object (swap). Fixed-size fields keep their size: a compressed key is the 65-byte field with its first byte set to `0x02` or `0x03` (`Malformed`), and a high-S signature is `(r, n − s)` of a valid one. The high-S, 0 and `n` cases are `BadSignature`.
7. **Annotations.** An optional `"annotations"` list of `[offset, length, "field"]` helps reviewers read encodings.
8. **State digests.** Where a section requires a state digest in a replay vector, it is `LH("arg/S1/test/state-digest", Encode(S))`, where `S` is a state structure that the owning section defines in the notation of section 4.4. Unordered collections in `S` are `set`s, so the encoding is canonical. Each vector also lists `Encode(S)` under `intermediates`, so that a mismatch can be located.

## 12. Threat-model hooks

Every file from 01 to 08 has a "Threat-model hooks" section with one row per capability below, saying how the section stops or detects it, or why it does not apply. The capabilities are plan section 2's compromised server (or rogue employee, or legal demand).

| ID | Capability | What the server does |
|---|---|---|
| SC-01 | Substitute keys | Serves a public key that does not belong to the member or device |
| SC-02 | Inject wraps | Delivers a key wrap, grant or statement that no member made, or that targets a key of its choice |
| SC-03 | Roll back | Serves older state than the client has seen: heads, key versions, ciphertexts |
| SC-04 | Freeze | Keeps serving one state and stops delivering updates |
| SC-05 | Fork | Shows different members different histories, each internally consistent |
| SC-06 | Withhold | Drops chosen objects, such as a removal, revocation or write, while delivering others |
| SC-07 | Reorder | Delivers objects in an order other than their signers' |
| SC-08 | Downgrade parameters | Offers a weaker suite, KDF cost, format or device tier |
| SC-09 | Swap ciphertexts | Presents a ciphertext or wrap from one context (object, owner, version) in another |
| SC-10 | Observe metadata | Learns who shares with whom, when, and how much, from what it stores and routes |
| SC-11 | Replay | Re-delivers a once-valid object after it was superseded or revoked |
| SC-12 | Guess passwords offline | Uses its OPAQUE records to guess passwords at Argon2id cost (plan section 3.2) |

Denial of service is accepted (plan section 2, residual risk 3); sections say what fails safe. Sections SHOULD also cover plan section 2's insider, curious-recipient, thief and malware rows where relevant.

## 13. Glossary

Terms defined in this file: anchor, head, newer (8.2); authorization state, fence, stale-signer rule (8.6); code field (4.2); context, label (6.1); counter floor (7.5); entry hash (8.1); equivocation, fork (8.4); observed head (7.6); pinned head (8.3); statement (7.1).

| Term | Meaning |
|---|---|
| AEAD | Authenticated encryption with associated data; XChaCha20-Poly1305 in ARG-S1 |
| `AK_n` | Account key, generation `n`: random, 256-bit (01) |
| Assurance tier | A: hardware, attested. B: hardware, unattested. C: software (07). |
| `AWK_n` | AEAD key derived from `AK_n` for wraps under the account key (01, KD-2) |
| `BK` | Chip-held quick-unlock key (02, 07) |
| Checkpoint | A dated statement by an admin device fixing heads, used for freshness (03) |
| Device list | A user's signed, hash-chained log of devices and the Recovery Kit key; its genesis is the user's identity |
| `DK_sig`, `DK_enc` | A device's chip-held signing and key-agreement keys |
| `export_key` | OPAQUE client output from which `KEK_mp` is derived (RFC 9807) |
| Grant | A signed statement giving a recipient access to an item or vault (04) |
| HPKE | Hybrid Public Key Encryption (RFC 9180) |
| `IK`, `VK` | Item key; vault key (versioned) |
| `KEK_mp` | Key-encryption key derived from the master password through OPAQUE |
| Key wrap | A key sealed to a recipient, carried in a signed statement |
| `LK` | Chip-held local-unlock key (02, 07) |
| Log | Append-only, hash-chained sequence of signed entries: device list, roster or vault log |
| OPAQUE | Augmented password-authenticated key exchange (RFC 9807) |
| Recovery Kit | 256-bit offline secret deriving a key pair listed in the device list (01, 06) |
| Roster | An organization's signed, hash-chained log of members, roles, groups and policies |
| Rotation queue | Credentials to change after a revocation (04) |
| Suite | A fixed set of algorithms and parameters; v0.1 has only ARG-S1 |
| `UEK_n` | User encryption key pair derived from `AK_n` |

## 14. References

All sources were accessed on 2026-11-26. "Measured" means tested on the development Mac (CryptoKit, macOS 26.3, Swift 6.2.3).

| Reference | Facts relied on | Status |
|---|---|---|
| RFC 8174 (with RFC 2119), https://www.rfc-editor.org/rfc/rfc8174.html | Section 1.3 text | Verified |
| RFC 5869, https://www.rfc-editor.org/rfc/rfc5869.html | Empty salt = HashLen zeros; `L ≤ 255·HashLen` | Verified |
| RFC 9180, https://www.rfc-editor.org/rfc/rfc9180.html | Ids and sizes; sections 6.1, 7.1.1, 7.1.3, 7.1.4, 7.2.1 | Verified |
| RFC 9807, https://www.rfc-editor.org/rfc/rfc9807.html | Configuration tuple, `Context`, `export_key`, KSF salt `zeros(16)` | Verified |
| RFC 8949, https://www.rfc-editor.org/rfc/rfc8949.html | Section 4.2 deterministic rules | Verified |
| RFC 8446 and RFC 9420, https://www.rfc-editor.org/rfc/rfc8446.html, https://www.rfc-editor.org/rfc/rfc9420.html | Byte-count vector lengths, big-endian; MLS uses this language | Verified |
| draft-irtf-cfrg-xchacha-03, https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/ | 192-bit nonce; expired draft | Verified |
| BIP-146, https://github.com/bitcoin/bips/blob/master/bip-0146.mediawiki | LOW_S | Verified |
| aws-lc-rs 1.19.0, chacha20poly1305 0.11.0, tls_codec 0.5.0 (docs.rs) | FIXED signatures, uncompressed keys, partial validation; `XNonce`; fixed-width vectors | Verified |
| RustCrypto `p256` 0.14.0, `ecdsa` 0.17.0, `elliptic-curve` 0.14.3, through `docs/research/libraries.md` sections 5.3, 7 and 17.2 and `spikes/hpke-core` | P1363 `r \|\| s` signatures; `from_sec1_bytes` accepts compressed points; the verifier accepts high-S; `SecretKey::from_slice` left-pads 24 to 31 bytes | As cited there; sources not re-read here |
| CryptoKit P-256 and Secure Enclave | Key and signature sizes, high-S frequency, `(r, n−s)` accepted | Measured |
| TPM2_Sign, CNG formats; ciborium and minicbor behaviour | Sections 3.3, 3.5, 4.1 | [unverified] |
| RFC 6979, 2104, 9106, 9497; FIPS 180-4, 186-5; SEC 1 v2.0 | Algorithm definitions, by name | Not re-read this session |
