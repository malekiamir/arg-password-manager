# 07. Platform keys, attestation and assurance tiers

Arg protocol specification v0.14, file 07 of 09. 2027-01-02: unchanged except this line (`CHANGES.md`). v0.13, 2027-01-01: a device record names its evidence by hash (2.3, 3.9) (`CHANGES.md`). v0.12, 2027-01-01: unchanged except this line (`CHANGES.md`). v0.11, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.10, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.9, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.8, 2026-12-28: unchanged except this line (`CHANGES.md`). v0.7, 2026-12-26: unchanged except this line (`CHANGES.md`). v0.6, 2026-12-25: unchanged except this line (`CHANGES.md`). v0.5, 2026-12-25: unchanged except this line (`CHANGES.md`). v0.4, 2026-12-24: unchanged except this line (`CHANGES.md`). v0.3, 2026-12-13: M1 implementation notes; two engineering questions added. v0.2, 2026-12-09: v0.1 (2026-12-07, revised 2026-12-08 after review round 2) updated for the decisions of the M0 review (`docs/DECISIONS.md`, P-01 to P-15; `CHANGES.md`).

This file is normative except paragraphs headed "Reason" or "Note". It uses the conventions of `00-overview.md` (cited as "00 section X.Y") and applies `docs/PLAN.md` ("Hard limits", sections 2, 3.2, 3.5, 7) and suite ARG-S1 (`docs/DECISIONS.md`, E-03, D-04, D-11). Where this file contradicts them, they win; the conflicts found are listed in section 6.4. Source tags such as "platforms.md [W1]" point to section 6.5.

## 1. Purpose and scope

### 1.1 What this section owns

| Item | Where |
|---|---|
| `key_storage` registry, tier codes, compiled-in roots | 2.1, 2.2, 2.7 |
| Attestation evidence, binding, activation messages and records | 2.3–2.5, 3.16, 3.17 |
| Roster policy `0x0003`, minimum device tier (03 section 2.4) | 2.10 |
| Local-unlock protector format (02 section 2.7) | 2.6, 3.5 |
| Chip key creation; sign, Z and HPKE open; health check; TPM sessions; failure classes | 3.1–3.4, 3.18 |
| Quick-unlock key `BK` (02 section 2.8) | 3.6 |
| Evidence gathering, credential activation, shared and local tiers, downgrades | 3.7–3.10 |
| Tier C keystores; key loss; key deletion; EK privacy; macOS attestation options | 3.11–3.15 |
| Spike status | 5.4 |

### 1.2 What it relies on

00 (encoding, labels, `Sign`, `HpkeOpen`, errors); 01 (key usages, "new keys mean a new `device_id`"); 02 (local-unlock record, `S_pw`, `auth_value`, `LUK`, failure handling); 03 (`DeviceRecord` carries `key_storage` and `attestation`; activation entries, 3.17); 04 (tier gates GV-8, R-15, SD-3); 06 (enrollment carries evidence and the activation exchange; admin approval; removal; wipe). Assumptions are listed in 6.3.

### 1.3 Terms

| Term | Meaning |
|---|---|
| TPM | TPM 2.0 chip: discrete, firmware (Intel PTT, AMD fTPM) or Pluton |
| PCP; TBS | Microsoft Platform Crypto Provider (the TPM-backed CNG key storage provider); TPM Base Services (raw TPM commands) |
| ESAPI | tpm2-tss Enhanced System API, through the `tss-esapi` crate |
| SE | Apple Secure Enclave |
| SRK | Storage root key: an owner-hierarchy primary key re-created from a fixed template |
| EK | Endorsement key: decrypt-only; its certificate is issued by the TPM maker |
| AK | Attestation key: a restricted TPM signing key that signs only TPM-generated data. In this file `AK` never means the account key `AK_n` (00 section 13) |
| Certify statement | TPM2_Certify output: a `TPMS_ATTEST` naming a key, signed by the AK |
| Credential activation | TPM2_MakeCredential by a verifier (EK public key, AK name, secret `s`) and TPM2_ActivateCredential by the TPM, which releases `s` only if that AK is loaded in the TPM holding that EK |
| Activator | The device that ran credential activation for a subject device |
| Shared tier; local tier | A device's tier from log contents and compiled-in lists only, the same for every verifier; and the tier that also counts activations only this verifier or its user can see (3.9) |
| DA; lockoutAuth | TPM dictionary-attack protection; the authorization that resets it and permits TPM2_Clear |
| Z | ECDH shared secret: the 32-byte big-endian x-coordinate of `sk·P` |
| External-Z path | HPKE open in which the chip returns only Z and the core does the rest of RFC 9180 (3.2.3) |
| Keystore | OS secret store used at tier C: DPAPI, Keychain without SE, Secret Service |

### 1.4 Where this section composes primitives

No new primitive. Compositions, all for external review (items 1 and 2 are 00 section 2.3, items 4 and 7; items 3 and 4 extend that list, as 00 section 2.3 provides):

1. The external-Z HPKE open (3.2.3).
2. The `chip_hpke` local-unlock protector: an AEAD layer under an Argon2id-derived key, inside an HPKE layer to a chip key (3.5).
3. The activation exchange: EK material HPKE-sealed to the activator inside the subject's signature, a signed challenge, and an HMAC keyed by the activated credential (2.5, 3.16).
4. Tier derivation over vendor evidence and signed records (3.9).

New code that is not new cryptography: a software TPM2_MakeCredential (TCG TPM 2.0 Library Part 1, credential protection [not re-read; unverified]), needed because an activator may have no TPM, and X.509 path validation of EK certificates (6.4, question 7).

## 2. Data structures

All structures follow 00 section 4. TPM structures (`TPM2B_PUBLIC`, `TPM2B_ATTEST`, `TPMT_SIGNATURE`, TPM names) are carried as opaque `bytes<M>` in TPM byte order and parsed only by 3.9. A TPM name here is always `0x000B || SHA-256(TPMT_PUBLIC)` (34 bytes).

### 2.1 Key-storage registry

```
enum { pcp(0x0001), tbs(0x0002), esapi(0x0003), secure_enclave(0x0004),
       dpapi(0x0101), keychain(0x0102), secret_service(0x0103) } KeyStorage;
```

| Code | Platform and API | Keys in | v0.1 use |
|---|---|---|---|
| `0x0001` | Windows 10 21H2+ (narrower than D-11: `docs/m0/plan-change-proposals.md` P-06) and 11, CNG PCP | TPM | Device keys; local-unlock `LK` (3.5, P-03) |
| `0x0002` | Windows, TBS commands | TPM | Reserved: device keys only if test W1 shows the PCP lacks ECDH P-256 |
| `0x0003` | Linux, `tss-esapi =7.7.0` over `device:/dev/tpmrm0`, tpm2-tss ≥ 2.4.6 | TPM | Device keys |
| `0x0004` | macOS 13+, CryptoKit through a Swift shim | SE | Device keys |
| `0x0101`–`0x0103` | DPAPI; macOS Keychain (Macs without SE, D-11); Secret Service | Keystore | Tier C (3.11) |

Codes `0x0001`–`0x00FF` are hardware, `0x0100`–`0x01FF` keystores. These ranges classify the listed codes; they list no others. A `key_storage` value not in this table makes the entry invalid (03 section 3.4, item 5; `Malformed`, 00 section 10.2), so 3.9 sees only listed codes. On Pluton machines the PCP is used like any TPM: the Pluton key storage provider is a preview without key agreement (platforms.md [W2][W3]).

### 2.2 Tier codes

```
enum { none(0x0000), tier_c(0x0001), tier_b(0x0002), tier_a(0x0003) } Tier;
```

1. `none` is only a policy value meaning "no minimum" (04 DEP-11). A higher code is a higher tier; "at least `t`" means code ≥ `t`.
2. A tier is never stored or signed. Each verifier derives it (3.9). Reason: neither the server nor the subject's own client can then assert it.
3. 3.9 gives two results. The **shared tier** of a device in organization O depends only on log contents and the release's compiled-in lists, so every client that has verified the same heads, and the server, derive the same value. The **local tier** also counts activations that only the verifier or its user can see, and is never below the shared tier. Rules that others re-check use the shared tier in the organization of the object: 04 GV-8 and 04 section 3.3, step 4 (the grant's `org_id`), `VaultRequirement.min_tier` (04 section 2.8), 04 SD-3, and the admin's check of policy `0x0003` (2.10). The device's own gate (04 R-15), E's enrollment gate (06 section 3.4.6) and every display use the local tier.

### 2.3 Attestation evidence

```
struct {
    bytes<1024>  certified_public;   // TPM2B_PUBLIC of DK_sig or DK_enc
    bytes<1024>  attest;             // TPM2B_ATTEST from TPM2_Certify
    bytes<512>   signature;          // TPMT_SIGNATURE by the AK; s normalized to low-S by the subject
} CertifyStatement;

struct {
    u32  manufacturer;               // TPM_PT_MANUFACTURER
    u32  max_auth_fail;              // TPM_PT_MAX_AUTH_FAIL
    u32  lockout_interval;           // TPM_PT_LOCKOUT_INTERVAL, seconds
    u32  lockout_recovery;           // TPM_PT_LOCKOUT_RECOVERY, seconds
    u32  permanent;                  // TPM_PT_PERMANENT; lockoutAuthSet is bit 0x00000004
} TpmProperties;                     // self-reported, never attested

struct {
    bytes<1024>           ek_public; // TPM2B_PUBLIC of the EK, TCG default template for ek_kind
    list<bytes<4096>; 6>  chain;     // DER certificates, EK certificate first
    bytes[32]             ek_blind;  // 2.4; Random(32), once per device_id, kept with the keys
} EkMaterial;                        // at most 25,664 bytes encoded

struct {
    u16                         ek_kind;     // 0x0001 ECC P-256 (NV 0x01C0000A), 0x0002 RSA 2048 (NV 0x01C00002)
    bytes[32]                   ek_commit;   // 2.4
    optional<EkMaterial>        ek;          // EnrollmentRequest only; absent in a record's evidence (3.14)
    bytes<1024>                 ak_public;   // TPM2B_PUBLIC of the AK
    CertifyStatement            certify_sig;
    CertifyStatement            certify_enc;
    optional<ActivationRecord>  activation;  // a record's evidence only, set by the approver E (3.8, step 11)
} TpmKeyEvidence;

struct {
    bool                      properties_readable;
    TpmProperties             properties;    // all zero when unreadable
    optional<TpmKeyEvidence>  keys;          // absent without a usable EK certificate or AK
} TpmEvidence;

enum { tpm(0x0001) } EvidenceKind;           // 0x0002 reserved for Apple App Attest (3.15)

struct {
    u16  version;                            // 0x0001
    select (EvidenceKind) { case tpm: TpmEvidence; } body;
} AttestationEvidence;
```

Rules:

1. `EnrollmentRequest.attestation` holds `Encode(AttestationEvidence)`, at most 32,768 bytes (03 D8), or zero bytes for "none". A `DeviceRecord` holds only its hash, and the evidence itself travels beside the entry (03 section 2.2), so that it can be erased with the account (M4-05):

   ```
   EvidenceHash(e) = LH("arg/S1/hash/attestation-evidence", e)      // e = Encode(AttestationEvidence)
   ```

   `attestation_hash` is absent if and only if there is no evidence. Below, "the record's evidence" means the evidence with this hash. Evidence with another hash is never used (`HashMismatch`).
2. A TPM device (`0x0001`–`0x0003`) MUST send a `TpmEvidence`, even without keys, so that its DA settings are known. SE and keystore devices send none in v0.1.
3. A user MAY switch attestation off; `keys` is then absent and the device is at most tier B.
4. The AK MUST be ECC P-256 with ECDSA-SHA256. A platform that only offers an RSA AK sends no `keys` (tier B).

### 2.4 Binding and EK commitment

```
struct { u16 suite; Id user_id; Id device_id;
         PublicKey sig_pk; PublicKey enc_pk; } AttestationBinding;
qualifying_data = LH("arg/S1/hash/attestation-nonce", Encode(AttestationBinding))   // 32 bytes

struct { Id user_id; Id device_id; bytes[32] ek_cert_hash; bytes[32] ek_blind; } EkCommitInput;
ek_commit = LH("arg/S1/hash/ek-commitment", Encode(EkCommitInput))   // ek_cert_hash = H(DER of EK certificate)
```

`qualifying_data` is TPM2_Certify's `qualifyingData`. It binds `user_id`, `device_id` and both keys without a server nonce (06 DEP-07-01); freshness comes from activation (3.8). `ek_commit` names the EK without publishing it. The per-device inputs and the secret `ek_blind` stop anyone who never received this device's `EkMaterial` from joining logs on it, even with the EK certificate in hand; each recipient of `EkMaterial` can link this one device to its TPM (3.14).

### 2.5 Activation

```
struct {
    bytes[32]  ek_commit;
    bytes[34]  ak_name;
    bytes[32]  root_id;          // SHA-256 of the DER root certificate that ended the EK chain (2.7)
    bytes[32]  sig_key_hash;     // KeyHash(0x0001, sig_pk)
    bytes[32]  enc_key_hash;     // KeyHash(0x0002, enc_pk)
    u64        activated_at;     // activator's clock, advisory
} ActivationRecord;              // 170 bytes; the activator is the signer of the statement that carries it

struct {
    u16  version;                      // 0x0001
    Id   challenge_id;                 // Random(16), chosen by A
    Id   activator_user_id;
    Id   activator_device_id;
    Id   subject_user_id;
    Id   subject_device_id;
} ActivationRequest;                   // A to N, outside enrollment (3.16); unsigned, no authority;
                                       // the server checks its sender (section 4, item 2)

struct {
    u16        suite;
    Id         challenge_id;           // from the request
    Id         subject_user_id;
    Id         subject_device_id;
    bytes[32]  subject_key_hash;       // KeyHash(0x0001, N's DK_sig)
    Id         activator_user_id;
    Id         activator_device_id;
    bytes[32]  activator_enc_hash;     // KeyHash(0x0002, A's DK_enc), from N's verified state
    bytes[32]  offer_nonce;            // Random(32)
} ActivationOfferContext;

struct { ActivationOfferContext context; HpkeBox ek_box; } ActivationOfferTBS;   // ek_box: M = 25,680
struct { ActivationOfferTBS tbs; Signature signature; } ActivationOffer;          // N to A (3.16)
ek_box    = HpkeSeal("arg/S1/hpke/activation-ek", A's DK_enc, Encode(context), Encode(EkMaterial))
signature = Sign(N's DK_sig, "arg/S1/sig/activation-offer", Encode(ActivationOfferTBS))

struct {
    u16          version;              // 0x0001
    u16          suite;
    Id           challenge_id;         // the request's (3.16), or in enrollment Random(16) chosen by A
    bytes[32]    subject_nonce;        // the offer's offer_nonce; in enrollment N's request_hash (06 section 2.2)
    bytes[32]    qualifying_data;      // the subject's, 2.4
    bytes[32]    ek_commit;
    bytes[34]    ak_name;
    bytes<1024>  credential_blob;      // TPM2B_ID_OBJECT
    bytes<1024>  encrypted_secret;     // TPM2B_ENCRYPTED_SECRET
    Id           activator_user_id;
    Id           activator_device_id;
    bytes[32]    activator_key_hash;   // KeyHash(0x0001, A's DK_sig)
} ActivationChallengeTBS;

struct { ActivationChallengeTBS tbs; Signature activator_sig; } ActivationChallenge;   // A to N
activator_sig = Sign(A's DK_sig, "arg/S1/sig/activation-challenge", Encode(ActivationChallengeTBS))

struct { Id challenge_id; bytes[32] tag; } ActivationResponse;                         // N to A
tag = Mac("arg/S1/mac/activation-response", s, Encode(ActivationChallengeTBS))   // s: the 32-byte credential
```

Neither signature is a statement. `ActivationOfferTBS` carries A's `challenge_id` and `ActivationChallengeTBS` carries N's `subject_nonce`, so each binds a fresh value from its verifier (00 section 6.2).

### 2.6 Local-unlock protector

`LocalUnlockHeader.protector` (02 section 2.7) is `Encode(Protector)`, at most 8,192 bytes.

```
struct { u16 suite; Id record_id; Id user_id; Id device_id;
         u16 protector_kind; bytes[16] lu_salt; } ProtectorContext;
         // the header fields that exist before the protector does

enum { tpm_sealed(0x0001), chip_hpke(0x0002) } ProtectorForm;

struct {
    u16 form;                                                   // ProtectorForm
    select (form) {
        case tpm_sealed: struct { bytes[34]   parent_name;      // pinned SRK name
                                  bytes<1024> sealed_public;    // TPM2B_PUBLIC
                                  bytes<2048> sealed_private; } // TPM2B_PRIVATE
        case chip_hpke:  struct { u16         key_storage;      // 0x0001, 0x0004 or 0x0101-0x0103
                                  bytes<2048> key_ref;          // SE: SHA-256(blob) || blob (3.1); or keystore item id
                                  PublicKey   lk_pub;           // usage 0x0007
                                  HpkeBox     box; }            // M = 128; 92-byte ciphertext
    } body;
} Protector;
```

02's outer AEAD binds the whole header, including the protector; the protector's own layers bind `ProtectorContext`.

`form` and `key_storage` MUST agree with 02's `protector_kind`: `0x0001` with `tpm_sealed`; `0x0002` with `chip_hpke` and `key_storage` `0x0001` or `0x0004`; `0x0003` with `chip_hpke` and `key_storage` `0x0101`–`0x0103`. A mismatch is `LocalRecordInvalid` (3.5, Open, step 1). The protector's `key_storage` need not equal the `DeviceRecord`'s: a chip device whose chip refuses an `LK` falls back to a keystore protector where policy allows tier C local unlock (3.5).

### 2.7 Compiled-in roots

1. Clients compile in TPM manufacturers' EK root certificates, assembled in M1 from Microsoft's signed `TrustedTpm.cab` (platforms.md [W17]) and manufacturers' own publications, each pinned by SHA-256 with its source. `root_id` = SHA-256 of the root's DER.
2. Not compiled in for v0.1: Microsoft's AIK CA (its enrollment needs administrator rights once, platforms.md [W15]), Apple's App Attest root, MDM ACME CAs.
3. A root removed in a release lowers devices attested under it to tier B for verifiers on that release.

### 2.8 Error codes added

| Code | Meaning |
|---|---|
| `KeyUnavailable` | A chip or keystore key is proven lost (3.18, class "lost") |
| `ChipUnavailable` | A chip, keystore or user-presence operation failed for a reason that does not prove loss (3.18, class "temporary"); nothing is destroyed or counted |
| `EvidenceInvalid` | Evidence is malformed or internally inconsistent (not merely unverifiable: an EK certificate that fails path validation gives tier B, 3.8, step 2) |
| `ActivationFailed` | Activation offer or challenge refused, unanswered within 10 minutes, wrongly signed, or with a wrong tag |
| `NoKeystore` | No usable chip and no OS keystore; the device cannot enroll |

### 2.9 Statement types

None. Evidence and activation records travel inside 03's entries (3.17); `KeySelfTest` (3.3) is a local non-statement signature, and `ActivationOffer` and `ActivationChallenge` (2.5) are relayed non-statement signatures.

### 2.10 Policy `0x0003`: minimum device tier

03 registers roster policy `0x0003` with this file as owner (03 section 2.4).

1. Value: `Encode(Tier)` (2.2). An unlisted code makes the `policy_set` `Malformed` (00 section 4.2, rule 1). The default, `none`, sets no minimum.
2. Enforcement is 06 section 3.4.6. E refuses a device whose local tier is below the policy of any organization where its user is active (3.8, step 11). Where policy `0x0002` is on, the approving admin device checks the device's shared tier in its organization, counting the activation it records before the approval (3.17; 06 section 3.4.6, step 3). Where it is off, the device reaches tier A for other members only through a later roster activation (3.9, step 7.3).
3. Raising the minimum is not retroactive. Clients show enrolled devices below it as "below policy" to their user and to the organization's Organizers, Owners and Admins; barring one stays an explicit `device_status` (03 section 3.3). Clients of Organizers, Owners and Admins offer a 3.16 activation for a device they show as below policy.
4. 04's GV-8 and R-15 do not apply `0x0003` to named devices; a vault's `min_tier` covers that (04 section 2.8).

## 3. Procedures

Every procedure stops at the first failed check, zeroizes its secrets, and reports at most `integrity` or `unsupported` to the server (00 section 10.3).

### 3.1 Creating device keys (subject device)

Common rules:

1. `DK_sig`, `DK_enc`, the AK, `LK` and `BK` are separate keys, each P-256, non-exportable and created inside the chip.
2. TPM and PCP coordinates are left-padded to 32 bytes and prefixed with `0x04` (resolving 00 section 3.3's note; short coordinates are unverified on hardware). SE keys use `x963Representation` (65 bytes, measured).
3. The core validates each public key (00 section 3.4) and pins it in local state at creation. The pinned key, never one read back from a chip or blob, goes into the `EnrollmentRequest` and is used by 3.2 and 3.3. Reason: an edited SE blob still loads and reports any public key written into it; only private-key operations fail (macOS spike t5b, re-run 2026-12-07).
4. Key files are written user-only (mode 0600 or a user-only ACL).
5. The health check (3.3) passes before enrollment.

**Windows (`0x0001`)**, `NCryptCreatePersistedKey` in `MS_PLATFORM_CRYPTO_PROVIDER`, finalized with `NCRYPT_SILENT_FLAG`, per user (no machine-key flag), Export Policy 0, no PIN, no UI policy, name `arg-<device_id hex>-<sig|enc|ak>`, and `arg-<device_id hex>-lk-<record_id hex>` for `LK` (spikes/windows-pcp, never run on Windows):

| Key | Algorithm | Key usage |
|---|---|---|
| `DK_sig` | `ECDSA_P256` | `NCRYPT_ALLOW_SIGNING_FLAG` |
| `DK_enc` | `ECDH_P256`; if refused, `ECDH` with `ECCCurveName` = `nistP256` | `NCRYPT_ALLOW_KEY_AGREEMENT_FLAG` |
| AK | `ECDSA_P256`, `PCP_KEY_USAGE_POLICY` = `NCRYPT_PCP_IDENTITY_KEY` [unverified: the PCP may fix ECC identity keys at SHA-1 (Chromium `crypto/unexportable_key_win.cc`, as quoted by the M0 round-2 review); test W1 records `summary.aik_scheme_hash`] | — |
| `LK` (local unlock, 3.5; P-03 (a)) | As `DK_enc`, a new key per local-unlock record | `NCRYPT_ALLOW_KEY_AGREEMENT_FLAG`; no UI policy, so any process running as the user can use it |

The AK row is pending W1. 2.3, rule 4, and 3.9, steps 5 and 6, accept only ECDSA-SHA256 and reject a SHA-1 AK, so if W1 confirms SHA-1, Windows tier A needs another AK: a restricted ECDSA-SHA256 key created with TPM2_Create through TBS under the PCP's ECC storage root key at persistent handle `0x81000009` (documented only in a Chromium comment), or under a transient SRK where that handle is not provisioned (not built; 6.4, question 6). Until then a Windows client whose AK fails 3.9, step 5, omits `keys` (3.7, step 7), and the device is tier B.

After finalizing, the client exports `OpaqueKeyBlob`, parses its `TPMT_PUBLIC` and MUST check that it matches the exported key and has `fixedTPM` and `sensitiveDataOrigin`. If either check fails, the client deletes the PCP keys and treats the machine as having no usable chip: its keys go to DPAPI (`0x0101`, tier C, 3.11). It records whether `noDA` is set (02 section 3.12). If the M0 lockout probe (platforms.md section 10, probe 4) shows PCP keys without `noDA` refused during lockout, the client sets `NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY` before `NCryptFinalizeKey` [unverified that the PCP accepts it] (probe step 5, `summary.pcp_no_da_settable`, manual test W1 step 11; during a lockout, W6); if that fails too, 6.4, question 6 decides [all unverified: probe steps 2, 5 and 6, recorded by manual test W1].

**Linux (`0x0003`)**, TCTI named explicitly as `device:/dev/tpmrm0`, because `tss-esapi`'s default device TCTI is the raw `/dev/tpm0` (linux-tpm spike, finding 8). Templates from spikes/linux-tpm/src/linux/tpm.rs, never run:

| Object | Template | Attributes set (all others clear) |
|---|---|---|
| SRK | TPM2_CreatePrimary, owner hierarchy; ECC NIST P-256, nameAlg SHA-256, AES-128-CFB, empty `unique` | fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, restricted, decrypt |
| `DK_sig` | TPM2_Create under SRK; ECC P-256, ECDSA/SHA-256; empty authValue (the spike sets a random one, stored beside the key files, which protects nothing more) | fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, sign |
| `DK_enc` | Same; scheme ECDH/SHA-256, symmetric NULL | As `DK_sig` with decrypt instead of sign |
| AK | Under the EK (`create_ak_2`); ECC P-256, ECDSA/SHA-256 | fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, restricted, sign |

The SRK is re-created at each start and its name pinned. Keys are stored as `TPM2B_PUBLIC` and `TPM2B_PRIVATE` files; TPM2_ContextSave blobs are at most a same-boot cache, because libtpms rejects them after a TPM Reset (finding 7). Whether this SRK template equals the TCG provisioning SRK is [unverified].

**macOS (`0x0004`)**: `SecureEnclave.P256.Signing.PrivateKey(accessControl:)` and `SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl:)`.

| Key | Access control |
|---|---|
| `DK_sig`, `DK_enc` | SHOULD be `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` with `[.privateKeyUsage]`. The spike measured only CryptoKit's default (`AfterFirstUnlockThisDeviceOnly`, no flags) |
| `LK`, `BK` | `WhenUnlockedThisDeviceOnly`; `[.privateKeyUsage, .biometryCurrentSet]` when Touch ID is enrolled, else `[.privateKeyUsage, .userPresence]`. Creation without a prompt measured for `.userPresence` and `.biometryCurrentSet` (t8, re-run 2026-12-08; platforms.md appendix A); loading and use of either not run (manual test A, steps 12 to 17, and variant BIO) |

Keys are kept as `dataRepresentation` blobs (284 bytes without an ACL, 427 with `.userPresence`, 569 with `.biometryCurrentSet`; t8, 2026-12-08) in user-only files, never in the keychain. The stored reference is `SHA-256(blob) || blob`, checked before CryptoKit sees the blob: CryptoKit aborts the process, instead of returning an error, on some damaged blobs (one flipped byte on macOS 26.3; M1 test `damaged_and_swapped_blobs`). A mismatch is a lost result (3.18). The hash is not a security control: whoever can rewrite the user's files can recompute it. No entitlement, provisioning profile or Developer ID signature is needed (measured with ad-hoc binaries; Developer ID and hardened runtime untested). Macs have no AK.

Every entry point of the Swift shim MUST run its body inside an autorelease pool that is drained before it returns, whatever thread calls it. Reason: the core calls the shim from threads without a pool (tokio, Tauri workers), where objects autoreleased by CryptoKit, CryptoTokenKit and LocalAuthentication would stay in the thread's implicit pool until the thread exits, about 2.6 KB per SE operation (macOS spike, finding 12, test t10). Draining frees them but does not zero them.

### 3.2 Chip operations

#### 3.2.1 Sign with `DK_sig`

1. `m' = EncLabel(l) || m` (00 section 3.5).
2. PCP: `NCryptSignHash(SHA-256(m'))`, expected 64-byte `r || s` [unverified]. ESAPI: TPM2_Sign(`DK_sig`, `SHA-256(m')`, ECDSA/SHA-256, null ticket); left-pad `r`, `s` to 32 bytes; longer values fail. SE: `signature(for: m')`, `rawRepresentation`. Keystore: software ECDSA over `m'` with the scalar held for this one operation (3.11).
3. Normalize to low-S and self-verify under the pinned key (00 section 3.5). Failure: classed by 3.18; nothing is released.

#### 3.2.2 Obtain Z with `DK_enc`, `LK` or `BK`

1. Validate the peer point (00 section 3.4) before the chip sees it. Failure: `Malformed`.
2. PCP: import the peer into the PCP itself (`NCryptImportKey`, `BCRYPT_ECCPUBLIC_BLOB`; a peer key from another provider fails, platforms.md [W7]), `NCryptSecretAgreement`, `NCryptDeriveKey(BCRYPT_KDF_RAW_SECRET)` (`TRUNCATE`), which returns little-endian (platforms.md [W1]). The output may be shorter than 32 bytes when x has leading zero bytes [unverified], which about one agreement in 256 has: reverse it, then left-pad it to 32 bytes. Test W1 records the observed length as `summary.pcp_ecdh_leading_zero_x`. ESAPI: TPM2_ECDH_ZGen in an encrypted session (3.4); Z is `outPoint.x`, left-padded. SE: `sharedSecretFromKeyAgreement(with:)`, 32 bytes big-endian (measured). Keystore: software ECDH.
3. An x-coordinate buffer longer than 32 bytes is a failure classed by 3.18. Only length can be checked here: a shorter buffer is left-padded by step 2, and x = 0 is a valid P-256 x-coordinate.
4. Z is held in a zeroizing buffer and wiped at the end of 3.2.3, step 4.

Note [unverified, pending W1]: if the PCP refuses `TRUNCATE`, `NCryptDeriveKey(BCRYPT_KDF_HMAC)` with SHA-256, `KDF_HMAC_KEY` = 32 zero bytes and `KDF_SECRET_PREPEND` = `"HPKE-v1" || "KEM" || 0x0010 || "eae_prk"` may return RFC 9180's `eae_prk` from inside the PCP (W1: `summary.pcp_ecdh_eae_prk_via_kdf_hmac`). Adopting it would change steps 3 and 4 here, 3.2.3, step 4, and 3.3, step 4, together, and needs an external-Z open that starts from `eae_prk`. v0.1 does not adopt it.

#### 3.2.3 HPKE open (the external-Z path)

`HpkeOpen(l, key, ctx, box)` (00 section 2.2), with `key` one of `DK_enc`, `LK` or `BK`, runs as follows on every platform. A box carried in or committed by a statement is opened only after that statement passed 00 section 7.4 (00 section 10.1, rule 3); the `ek_box` of an `ActivationOffer` only after the offer's signature verified (3.16, step 3); a local box (the `chip_hpke` protector of 3.5, the quick-unlock box of 3.6, 05's `CacheKeyFile`) only from its owner's procedure, after that procedure's own checks.

1. Decode `box`; validate `enc` (00 section 3.4). Failure: `Malformed`.
2. `pkRm` = the recipient key from the verifier's own verified state: the pinned `DK_enc` from the device list, the protector's `lk_pub`, or the pinned `BK_pub`; never a key read from a chip or blob (3.1, rule 3).
3. Z by 3.2.2 on `enc`.
4. `eae_prk = LabeledExtract("", "eae_prk", Z)` and `shared_secret = LabeledExpand(eae_prk, "shared_secret", enc || pkRm, 32)` with `suite_id = "KEM" || I2OSP(0x0010, 2)` (RFC 9180 section 4.1).
5. Base-mode key schedule with `info = EncLabel(l)` and empty PSK values, `suite_id = "HPKE" || 0x0010 || 0x0001 || 0x0003`, giving `key` and `base_nonce` (RFC 9180 section 5.1).
6. ChaCha20-Poly1305 open with `nonce = base_nonce` (sequence 0) and `aad = ctx`. One message per `enc`; no other sequence number exists. Failure: `DecryptFailed`.
7. Zeroize Z, `shared_secret`, `key`, `base_nonce`.

Release builds MUST NOT use CryptoKit's `HPKE.Recipient`; tests use it as a cross-check. Reasons: one implementation on all systems; plaintext stays in Rust memory, where it can be zeroized; and macOS 13 stays supported (D-11), because CryptoKit HPKE needs macOS 14 while raw Z exists since 10.15 (macOS spike README). This path was validated against every RFC 9180 A.5.1 key-schedule intermediate and its first encryption, against A.3.1's KEM `shared_secret`, by differential round trips with `hpke =0.15.1`, and by injected bugs, each caught: five in the composition, one removing the `enc` check from `open_with` and one right-padding short TPM values (hpke-core, re-run 2026-12-08, with an eighth bug, in the low-S check, outside this path). On the M1's SE, 20 messages opened identically by this path and by CryptoKit, and 11 tamper cases failed on both (re-run 2026-12-08). It has not run with a TPM. At about 12 ms per SE open, clients SHOULD open device-bound wraps lazily (04).

### 3.3 Key health check

At each start, before enrollment and before creating a local-unlock record:

1. Load each key reference. Failure: classed by 3.18.
2. TPM: re-create the SRK; its name equals the pinned name. Mismatch: `KeyUnavailable` (TPM cleared, 3.12).
3. `Sign(DK_sig, "arg/S1/sig/key-self-test", Encode(KeySelfTest))` by 3.2.1, where `KeySelfTest = struct { u16 suite; Id device_id; bytes[32] challenge; }` with `challenge = Random(32)`, verified under the pinned key. Failure: classed by 3.18.
4. Pick a software key pair `e`; Z by 3.2.2 on `e`'s public key must equal, in constant time, `x(e · pinned enc_pk)`. Failure: classed by 3.18.

`KeyUnavailable` leads to 3.12 once 3.18, rule 1 confirms it; `ChipUnavailable` keeps all state and the check runs again later. A successful load proves nothing (3.1, rule 3).

### 3.4 Encrypted TPM sessions

1. On ESAPI (and TBS, if used) every command that carries a secret or a password-derived authorization MUST run in an HMAC session from TPM2_StartAuthSession salted to the SRK, with AES-128-CFB and SHA-256: TPM2_Create of a sealed object (`decrypt`), TPM2_Unseal, TPM2_ECDH_ZGen and TPM2_ActivateCredential (`encrypt`). ESAPI clears either flag for commands whose first parameter is not a sized buffer (finding 9).
2. The client first checks that the SRK's name equals the pinned name, so an interposer cannot substitute the salt key.
3. Password sessions MUST NOT authorize the sealed object: they put the authValue on the bus in clear, and an unsalted session would let a bus observer test password guesses from the HMAC (finding 6) [TPM 2.0 Part 1, not re-read].
4. Whether the PCP encrypts its own sessions is [unverified]; a bus capture on a discrete TPM answers it (5.3, item 8).

### 3.5 Local-unlock protectors

02 owns the record, `S_pw`, `auth_value`, `LUK`, the failure counter and the order of steps.

**Create** (02 section 3.8, step 3):

- `tpm_sealed`: after 3.3 and reading DA settings (3.10; if weak, 02 section 3.8, step 4 applies), TPM2_Create under the SRK of a KeyedHash sealed object: nameAlg SHA-256, scheme NULL, data `LUK`, authValue `auth_value`; fixedTPM, fixedParent and userWithAuth set; noDA, sensitiveDataOrigin and adminWithPolicy clear. The protector stores the SRK name and both blobs.
- `chip_hpke`, with `ctx = Encode(ProtectorContext)`:
  1. Create a new `LK` (SE or PCP per 3.1, or a keystore software key per 3.11).
  2. `K_pw = Derive("arg/S1/kdf/local-unlock-key", S_pw, "", ctx, 32)`.
  3. `inner = AeadSeal("arg/S1/aead/local-unlock-luk", K_pw, ctx, LUK)`.
  4. `box = HpkeSeal("arg/S1/hpke/local-unlock", lk_pub, ctx, Encode(inner))`; zeroize `K_pw`.

Reason for the order: with the chip layer outside, the file alone gives no password oracle; reversed, anyone holding the file could test guesses (macOS spike README). The spike validated this shape with the account key `AK_n` in place of `LUK`.

**Open** (02 section 3.9, step 4). `ChipUnavailable` (3.18) leaves 02's failure counter and the record unchanged, and online unlock is offered. A lost result (3.18) gives `LocalRecordInvalid` the first time it is seen, without 3.18, rule 1's confirmation (that rule's exception).

- `tpm_sealed`: (1) `form` and `key_storage` agree with `protector_kind` (2.6) and `parent_name` equals the current SRK name (a mismatch is a lost result), else `LocalRecordInvalid`; (2) TPM2_Load: a lost result (3.18) gives `LocalRecordInvalid`, a temporary one `ChipUnavailable`; (3) read `TPM_PT_PERMANENT`, `TPM_PT_LOCKOUT_COUNTER`, `TPM_PT_MAX_AUTH_FAIL` and `TPM_PT_LOCKOUT_INTERVAL` with TPM2_GetCapability, uncached (3.7, step 2); if inLockout is set, or the lockout interval is not 0 and lockout counter + 1 ≥ `max_auth_fail`, send no TPM2_Unseal and give `ChipLockedOut`; (4) TPM2_Unseal authorized by `auth_value` in the salted session: an authorization failure gives `LocalUnlockFailed`; lockout, or a refusal under the TBS standard-user throttle (Windows, once enabled below), `ChipLockedOut`; a lost result `LocalRecordInvalid`; anything else `ChipUnavailable`; (5) the 32-byte result is `LUK`; flush the object.
- `chip_hpke`: (1) `form` and `key_storage` agree with `protector_kind` (2.6) and `lk_pub` is valid, else `LocalRecordInvalid`; `key_ref` loads, else a lost result gives `LocalRecordInvalid` and a temporary one `ChipUnavailable`; (2) open `box` by 3.2.3 with `LK` (the SE shows its prompt): a refused prompt gives `LocalUnlockFailed`; a cancelled or unavailable prompt, or another temporary failure, gives `ChipUnavailable`; a lost key or a failed HPKE open gives `LocalRecordInvalid`; (3) `AeadOpen` under `K_pw`: failure gives `LocalUnlockFailed`.

Reason for `tpm_sealed` step (3): every DA-protected object on the machine, such as a TPM-and-PIN disk key, shares the TPM's failure counter, so Arg's own typos must not lock it. Arg never sends the guess that could reach `max_auth_fail`, which also caps its own failures at `max_auth_fail − 1` where that is below 02's cap of 5. The linux-tpm probe keeps a wider margin for its own deliberate wrong guess (`src/da.rs`, `wrong_guess_is_safe`: it stops at counter + 2 ≥ `max_auth_fail`), because a TPM2_Startup after an unclean shutdown adds one failure when a DA-protected object was used in the previous boot (libtpms v0.10.3 `StartupCommands.c` and `DA.c`, `DAStartup`, `USE_DA_USED`). Whether step (3) needs the same margin, which would cap Arg's own failures at `max_auth_fail − 2`, is 6.4, question 16.

**Guess limits** (with 02 section 2.7):

| Platform | Limit on guessing `S_pw` |
|---|---|
| Linux TPM, DA not weak | The TPM's DA settings; Arg stops one failure short of lockout (Open, `tpm_sealed` step 3) |
| Linux TPM, lockoutAuth empty | None for any process that can open `/dev/tpmrm0`: it can reset the counter (finding 1); the record is tier C |
| Windows TPM sealed object (not enabled in v0.1, see below) | Standard users: the TBS throttle, 4 failures per 8 hours (platforms.md [W19], unverified for TPM 2.0), within the TPM's 32 failures then one per 10 minutes (platforms.md [W18]); administrators: none, because Windows keeps lockoutAuth (platforms.md [W19]) |
| macOS SE | One Touch ID (or the login password under `.userPresence`), then offline Argon2id |
| Windows PCP `LK` (v0.1) | None after one use of `LK`, which needs neither user presence nor administrator rights: any process running as the user can make it, then offline Argon2id (P-03 (a)) |
| Keystore | None for anyone who reads the keystore item |

**Windows enablement.** Plan section 3.2 puts a TPM sealed object on Windows. The PCP offers no sealed objects, so it needs TBS [unverified: through tpm2-tss's TBS transport, libraries.md section 8.2]. Until an M1 test shows a standard user creating, loading and unsealing it in an encrypted session, and measures the TBS throttle (4 failures per 8 hours per standard user, platforms.md [W19], unverified for TPM 2.0), including whether `DK_sig` and `DK_enc` still sign and agree keys while the throttle blocks the user (02 section 3.12), and records the codes of its refusals (3.18), Windows clients MUST NOT create `tpm_sealed` protectors. They use `chip_hpke` with an `LK` in the PCP (`key_storage` `0x0001`, `protector_kind` `0x0002`; P-03 (a), D-03), and fall back to `protector_kind` `0x0003` (OS keystore, 02 section 2.7) only where the PCP refuses `LK` and tier C local unlock is allowed. When the sealed object is enabled, Windows' default lockout settings count as weak unless BitLocker has an active TPM protector (3.10, item 1).

**Destroy** (02 section 2.7): delete `LK` (blob, keystore item) or the sealed-object files. Limits in 3.13.

### 3.6 Quick-unlock key `BK`

| Platform | `BK` |
|---|---|
| macOS SE | An SE key-agreement key with `LK`'s access control (3.1). It MAY be re-created at each lock and MUST be deleted when quick unlock is turned off. Opened by 3.2.3 |
| Windows | None in v0.1. Windows Hello keys for apps are RSA-2048 keys; their signature padding (PSS per Microsoft, PKCS#1 v1.5 per Chromium) and the undocumented `RequestDeriveSharedSecretAsync` and `KeyCredentialCacheConfiguration` are M0 probes 11–13 (platforms.md section 3.4, [W10][W28][W29]). `NCRYPT_UI_POLICY` gives a password or consent dialog, not Windows Hello (platforms.md [W10][W21]) |
| Linux | None: no chip-gated user-presence key exists |

### 3.7 Gathering evidence (subject device)

1. SE and keystore devices: none.
2. TPM: read `TpmProperties` with TPM2_GetCapability, uncached (`tss-esapi`'s property cache would return a stale counter, finding 8; Windows sends the command through TBS). Unreadable: `properties_readable = false`.
3. Read the EK certificate, ECC P-256 at NV `0x01C0000A` first, then RSA 2048 at `0x01C00002` (ESAPI `retrieve_ek_pubcert`; PCP: undocumented EK-certificate properties, platforms.md [W20]), and any intermediates the platform holds. No network fetch. None found: omit `keys`.
4. Create the EK from the TCG default template for `ek_kind`; its public key must equal the certificate's, else omit `keys`. If the TPM holds an EK template or EK nonce in NV for the chosen certificate (TCG EK Credential Profile: RSA 2048 template `0x01C00004`, nonce `0x01C00003`; ECC P-256 template `0x01C0000C`, nonce `0x01C0000B`; in the high range, the template at the certificate's index + 1, for example swtpm's `0x01C00017` and `0x01C0001D`), the certified EK was created from that template or nonce, not from the default, so 3.8, step 2, would refuse it. Until 6.4, question 17 is decided, the client then omits `keys` (tier B, reason "non-default EK template") [low-range indices from the profile, not re-read; the high-range ones confirmed in swtpm v0.10.2 (linux-tpm spike, finding 16), whose probe detects all of them].
5. Create the AK (3.1). Compute `qualifying_data` (2.4). Generate `ek_blind`, keep it with the device keys, and compute `ek_commit` (2.4).
6. Certify `DK_sig` and `DK_enc` with the AK: ESAPI TPM2_Certify; PCP `NCryptCreateClaim(NCRYPT_CLAIM_WEB_AUTH_SUBJECT_ONLY)` with `qualifying_data` as the nonce, then extract `TPMS_ATTEST`, the signature and `TPMT_PUBLIC` from the statement (version 2 needs Windows 11 23H2; version 1's raw signature is unverified, platforms.md [W9]).
7. Normalize each AK signature to low-S; run 3.9, steps 5 and 6, on the result. Failure: omit `keys`.
8. Fill `TpmKeyEvidence` with `ek` present and `activation` absent. Only an `EnrollmentRequest` carries `ek`; a `DeviceRecord` never does (3.14).

### 3.8 Credential activation

Parties: activator A (approver E during enrollment; later, a device that 3.16 allows); subject N; server (relay only).

**A:**

1. A holds N's evidence with `keys`, and N's `EkMaterial`: in enrollment from the `EnrollmentRequest`, later from an `ActivationOffer` (3.16). Otherwise no activation (tier B, no error).
2. Verify the EK certificate: an X.509 path to a compiled-in root (2.7), with every signature, validity period, CA basic constraints and key usage checked. Any path-validation failure (unknown root, missing intermediate, validity dates, unsupported critical extension, bad certificate signature): no activation, tier B, reason "EK certificate not verifiable". The certificate's key differs from `ek_public`'s, or `ek_public` is not the default template for `ek_kind`: `EvidenceInvalid`.
3. Recompute `ek_commit` from `EkMaterial` (2.4). Mismatch: `EvidenceInvalid`.
4. Run 3.9, steps 5 and 6. Failure: `EvidenceInvalid`.
5. `s = Random(32)`; MakeCredential in software with `ek_public`, `ak_name` and `s`; sign and send the `ActivationChallenge`, with `subject_nonce` per 2.5. In enrollment it travels with E's `ApprovalOffer` (06 sections 3.4.2, step 7, and 3.4.3, step 1). Outside enrollment, `challenge_id` is the one from A's open `ActivationRequest` (3.16, step 1). In enrollment, where no request precedes the challenge, A sets `challenge_id = Random(16)` and holds it open for 10 minutes.

**N:**

6. Check, else `ActivationFailed` and nothing is activated: `ek_commit`, `ak_name` and `qualifying_data` are N's own; `subject_nonce` is the `offer_nonce` of N's open offer to this activator (3.16), or in enrollment N's own `request_hash`, and no challenge for it was answered before (06 section 3.4.4, steps 1 and 2: a re-offer carries no challenge, and a new run needs a new request); `activator_sig` verifies under the `DK_sig` that `activator_key_hash` names in N's verified state, which is the device the offer was sealed to, or in enrollment the authenticated `ApprovalOffer`'s `approver_device_id` with `approver_key_hash`. In enrollment N therefore answers only after it has authenticated that offer and replayed its list (06 section 3.4.4, step 1). In enrollment, on `ActivationFailed` N still returns its possession signature without an `ActivationResponse`, unless `activator_sig` failed, in which case it aborts (06 section 3.4.4, step 1).
7. TPM2_ActivateCredential(AK, EK) in an encrypted session; ESAPI authorizes the EK with a PolicySecret(endorsement) session (linux-tpm spike); PCP uses `PCP_TPM12_IDACTIVATION` on the AK (platforms.md [W11]; standard-user access unverified, probed by test W1 in probe step 6 as `summary.credential_activation`, with the verifier half run on the same TPM through TBS).
8. Compute `tag` (2.5), zeroize `s`, send the `ActivationResponse` (in enrollment, with the possession signature of 06 section 3.4.4, step 1).

**A:**

9. `challenge_id` matches an open challenge younger than 10 minutes and `tag` matches in constant time; else `ActivationFailed`: tier B, and the user sees "could not confirm this device's security chip".
10. Build the `ActivationRecord`; zeroize `s`; discard `EkMaterial` (3.14).
11. In enrollment, E builds the record's evidence as N's evidence with `ek` absent and `activation` set (06 section 3.4.4, step 2), puts its `EvidenceHash` into the `DeviceRecord`, and applies the tier gate of 06 section 3.4.6 to N's local tier, now derived with this activation, before it appends `add_device`. E keeps the record and the evidence until `add_device` commits or the enrollment aborts, and reuses it for a re-offer after `conflict`, which carries no challenge (06 section 3.4.4, step 2). Elsewhere A keeps the record in its cache (3.9, step 7.1) and MAY record it in a log (3.17).

### 3.9 Deriving a device's tier (verifier)

Inputs: the `DeviceRecord` from verified state, its evidence if the verifier has it, activation entries in logs (3.17), the verifier's activation cache, its compiled-in roots and firmware list. Evidence never makes a log entry invalid; it only decides the tier. Steps, in order:

1. Keystore code: tier C; stop.
2. Hardware code without `attestation_hash`: candidate B ("unattested"); go to step 8 with DA unknown. With a hash whose evidence the verifier does not have: candidate B ("evidence not seen"); go to step 8 with DA unknown. Until M6 that is so for every verifier outside the enrollment, because the server serves evidence to nobody (03 section 4.3). Shared tiers are then B or C only, as M4 promises.
3. Strict decode; `version = 0x0001`; kind `tpm` requires a TPM code. Failure: candidate B, marked inconsistent; go to step 8 with DA unknown.
4. No `keys`: candidate B ("no EK certificate"); go to step 8.
5. AK `TPMT_PUBLIC`: ECC P-256, nameAlg SHA-256, ECDSA/SHA-256; restricted, sign, fixedTPM, fixedParent, sensitiveDataOrigin set; decrypt clear. Compute `ak_name`.
6. For `certify_sig` with `sig_pk`, and `certify_enc` with `enc_pk`:
   1. `certified_public`: ECC P-256; its point, padded and prefixed, equals the key; fixedTPM and sensitiveDataOrigin set; restricted clear; sign set and decrypt clear for `DK_sig`, the reverse for `DK_enc`.
   2. `TPMS_ATTEST`: magic `0xff544347`, type `0x8017` (TPM_ST_ATTEST_CERTIFY), `extraData` equals `qualifying_data` for this record's `user_id`, `device_id` and keys, attested name equals the name of `certified_public`.
   3. `TPMT_SIGNATURE`: ECDSA with SHA-256; `r`, `s` at most 32 bytes, padded; low-S (00 section 3.5); ECDSA P-256 over SHA-256 of the `TPMS_ATTEST` bytes with the AK key. No Arg label: the TPM signs its own structure.

   Any failure in steps 5–6: candidate B, marked inconsistent; go to step 8.
7. Find an activation with this record's `ek_commit`, `ak_name` and key hashes, whose `root_id` is in the verifier's compiled-in set, from one of:
   1. the verifier's own cache (3.8 run by this verifier);
   2. the `activation` in the record's evidence, or a device-list activation entry (3.17), only if the verifier is a device of the same user;
   3. a roster activation entry (3.17) of an organization in scope, that is, one whose roster the verifier has pinned and in which the verifier's user and the subject's user are both active. The entry counts only if its signing device belongs to a user other than the subject's and was authorized at the entry's position (00 section 8.6), so it keeps counting after its signer is removed; the UI names the activator.

   Found: candidate A. Otherwise candidate B ("not activated for this verifier").
8. Apply 3.10. The result is (tier, reasons); the UI shows both. Inconsistent evidence also shows a warning, because an honest client never produces it, and E refuses it at enrollment (`EvidenceInvalid`, 06 section 3.4.2, step 4).

**Shared and local tier** (2.2, rule 3). The local tier is the result with all three sources of step 7. The shared tier in organization O is the result with only those roster activation entries of O that meet source 3's signer rule; it needs nothing but log contents and compiled-in lists, so the server can compute it too.

**Reason for steps 7.2 and 7.3.** Plan tier B "holds against everyone except a recipient who modified their own client before enrolling". Steps 5 and 6 verify the certify statements only under the AK the subject reports, so a modified client passes them with software keys; only an activation by a party it does not control ties that AK to a TPM with a genuine EK. Such a recipient controls all of their own devices, so a same-user activation proves nothing to anyone else (7.2), and a roster activation counts only when another user's device signed it (7.3). Roster tier A in O is still only as trustworthy as O's Organizers, Owners and Admins (5.3, item 12).

### 3.10 Downgrades

1. **Weak DA.** For a TPM code, DA is weak if any holds: properties unreadable or absent; `lockout_interval = 0`; `max_auth_fail = 0`; lockoutAuthSet clear; `max_auth_fail + floor(86400 / lockout_interval) > 1000`; on Windows, the lockout authorization is held by the system (the default since Windows 10 1703) and BitLocker reports no active, not suspended, TPM protector on the system volume (P-03 (A): only a counter the attacker cannot reset bounds guessing). Weak DA labels the local-unlock record tier C (02 section 3.8, step 4) and is shown as a reason next to the device's tier. It does not lower the device's tier, which follows key location and attestation alone (P-03 (i)): DA bounds only the local-unlock record, and on Linux `DK_sig`, `DK_enc` and the AK are noDA (3.1). How a standard user reads the BitLocker state is part of the M1 Windows test (3.5).
2. **Known-vulnerable firmware.** If the `root_id` of the activation that step 7 found (signed by the activator) together with `TPMS_ATTEST.firmwareVersion` (signed by the AK) matches an entry of the compiled-in list, lower A to B. `TpmProperties.manufacturer` is self-reported and never decides a tier. The list holds only software- or remotely exploitable key-extraction flaws, such as TPM-Fail (platforms.md [X3]); physical attacks are disclosed in tier descriptions, not downgraded (5.3, item 7).
3. **Unverifiable evidence** gives B, by 3.9.
4. Downgrades never go below C.

| Settings | First 24 h, then per day | Weak |
|---|---|---|
| Windows defaults: 32, 600 s, lockoutAuth set by Windows (platforms.md [W18][W19]) | 176, 144 | Yes, unless BitLocker has an active TPM protector (P-03 (A)); an administrator can reset either way (5.3, item 5) |
| TCG reference and libtpms defaults: 3, 1000 s, lockoutAuth empty (linux-tpm finding 1) | 89, 86 | Yes |
| `lockout_interval = 0` | Unlimited | Yes |

### 3.11 Tier C keystores

With no usable chip (no SE, no TPM, or no access to `/dev/tpmrm0`, which desktop users lack by default, and which Flatpak and Snap block; platforms.md section 5.2), the core generates `DK_sig`, `DK_enc` and `LK` as P-256 scalars and stores each as one keystore item. A scalar is in core memory for one operation (01 section 3.10). With no keystore either, enrollment fails with `NoKeystore`: the plan rejects software-only keys.

| Keystore | Stops | Does not stop |
|---|---|---|
| DPAPI, user scope (Windows) | A plain copy of the files to another machine or account, unless a roaming profile carries the user's DPAPI master keys there [unverified] | Any process running as the user; an administrator; anyone with the login password (plan, "Requirement 4"); on a domain, an administrator holding the domain's DPAPI backup key [unverified] |
| Keychain, Macs without SE: the file-based login keychain, without `kSecUseDataProtectionKeychain`, so accessibility classes such as `ThisDeviceOnly` do not apply (the data-protection keychain needs an entitlement and a provisioning profile: 6.4, question 12) | A plain copy without the login password [unverified] | Processes the item's ACL admits [unverified]; anyone with the login password |
| Secret Service (Linux) | Reading the disk while the collection is locked [unverified] | Any process in the session while it is unlocked (plan, "Requirement 4") |

All three: no chip guess limit, local unlock rests on Argon2id, no attestation, tier C shown, and excluded by default from fill-only and device-bound grants (D-04; 04 policy `0x0103`).

### 3.12 Key loss and re-enrollment

| Event | PCP | ESAPI | SE | Keystore |
|---|---|---|---|---|
| TPM cleared (OS, `tpm2_clear`, firmware setup) | Keys dead | Keys dead (new SRK) | — | Unaffected |
| OS reinstalled or erased | Files lost | Files lost | Erase: dead (platforms.md [A17], unverified); reinstall without erase: expected to survive [unverified] | Items lost |
| Migration Assistant or backup restored elsewhere | [unverified] | Copies refused (fixedTPM; test L5 not run) | Copies dead (platforms.md [A7]; test B not run) | Can carry over with the login secret: binding fails |
| Mainboard, CPU (fTPM) or TPM replaced; fTPM/dTPM switched | Dead | Dead | Logic board: dead | Unaffected |
| Fingerprints changed | — | — | `LK`, `BK` under `.biometryCurrentSet` invalidated | — |

Path, in order:

1. The health check reports `KeyUnavailable`, confirmed as 3.18, rule 1 requires. The client stops using the device identity, destroys the local-unlock record, quick-unlock box and anything only the lost keys open, and tells the user. If only `LK` or the sealed object is lost, the device identity stays: 3.5 gives `LocalRecordInvalid` at the first lost result, without this confirmation (3.18, rule 1); 02 then destroys the record, falls back to online unlock and creates a new record there (02 sections 3.9, step 4, and 3.8).
2. Keys are never replaced in place (01, Table B). The machine enrolls as a new device with a new `device_id` (06 section 3.4), or by recovery (06 sections 3.8, 3.9) when no other device is active.
3. A remaining device removes the old record (06 section 3.5); 06 decides the rotation.
4. Owners re-issue device-bound grants (04). Evidence and activation run anew.

### 3.13 Deleting chip keys

PCP: `NCryptDeleteKey`. ESAPI: delete the files. SE: delete the blob. Keystore: delete the item. Each defeats copies on other machines; none defeats a backup restored on the same chip, which still loads (TPM blobs until the TPM is cleared; SE blobs indefinitely [unverified]). 05 section 3.13's wipe (step 3) is therefore a crypto-erase only against other machines (6.3).

### 3.14 EK privacy

An EK certificate identifies one TPM across OS reinstalls, users and accounts, so it can link a person's accounts and organizations (plan section 3.5: personal data).

1. `EkMaterial` appears only in `EnrollmentRequest` evidence and, sealed to the activator, in `ActivationOffer`s (3.16), never in a log or in a record's evidence. Reason: logs are append-only and replicated to every verifier, so nothing in them can be erased. For the same reason the rest of the evidence is in the log only as a hash (2.3).
2. `ek_commit` includes `user_id`, `device_id` and the secret `ek_blind`, so equal TPMs do not produce equal values across lists, and a party holding the EK certificate but not this device's `EkMaterial` cannot recompute it. Each recipient of `EkMaterial` (the server during enrollment, each activator) can link that one device to its TPM. Activators include ordinary members: any active member of an organization in which the subject's user is active can obtain the EK certificate and `ek_blind` by activating for its own cache, within 3.16, step 2's budget.
3. Activators discard `EkMaterial` after 3.8, step 10. Clients never put EK data in logs, analytics or crash reports.
4. The AK is new for each `device_id`.
5. Retained: manufacturer (self-reported, for display) and firmware version (in `TPMS_ATTEST`; needed for 3.10, item 2). Neither is unique.
6. A subject answers activation requests and challenges only from its own user's devices or from active members of an organization in which its user is active, as its own verified state shows, and answers requests only within 3.16, step 2's budget (3.8, step 6; 3.16, step 2).

### 3.15 macOS attestation options (not used in v0.1)

| Mechanism | Proves | Does not prove |
|---|---|---|
| Managed Device Attestation (MDM, Apple silicon, macOS 14+) | Device properties; OS-generated ACME keys in the SE (platforms.md [A11][A12]) | Anything about keys an app creates |
| App Attest (macOS 27+, full apps in a user session) | A genuine app build on a genuine Mac with SIP vouched for data it signs (platforms.md [A13]–[A16]) | That `DK_sig` or `DK_enc` is in the SE |

Neither meets tier A's definition, so unmanaged and managed Macs are tier B (6.4, question 3).

### 3.16 Activation outside enrollment

Outside enrollment the activator A needs N's `EkMaterial`, which no log holds (3.14). A runs this exchange, then 3.8, only when its user asks or 06 requires it: an admin device approving N (06 section 3.4.6, step 3); an Organizer, Owner or Admin device recording a roster activation (3.17); another device of N's user recording a device-list activation; or any member allowed by 3.14, item 6, for its own cache (3.9, step 7.1). A genesis or recovered device (06 sections 3.1, 3.8, 3.9) has no activation and is tier B for everyone, its own user included, until one of these runs.

1. **A:** send an `ActivationRequest` in a `full` session (02 section 2.5) of the device it names as activator; hold `challenge_id` open for 10 minutes.
2. **N:** answer only if, in N's verified state, A's device is active and A's user is N's own user or an active member of an organization in which N's user is active (3.14, item 6), and the budget allows it. Budget, over any 24 hours: at most 2 answered requests per activator user, and at most 20 in total from activators that are not reserved. Reserved activators are the devices of N's own user and the devices of the Organizers, Owners and Admins of an organization in which N's user is active, who approve devices (06 section 3.4.6, step 3) and sign roster activations (3.17); their requests count only toward their own user's 2. Otherwise drop the request and report nothing. To answer, build the `ActivationOffer` with `offer_nonce = Random(32)`, sealed to A's `DK_enc` from N's verified state, never to a key named by the request; hold `offer_nonce` open for 10 minutes.
3. **A:** `challenge_id` is open; the offer names A's ids and `DK_enc`; `signature` verifies under N's `DK_sig` from A's verified state, which `subject_key_hash` names; then open `ek_box` by 3.2.3 with `ctx = Encode(context)`. Any failure: `ActivationFailed`, tier B.
4. **A:** continue at 3.8, step 1, with the evidence that N's `DeviceRecord` names and this `EkMaterial`. How A gets that evidence is settled with M6, before anything runs this exchange (03 section 4.3).

Reason for step 2's budget: a member, or malware on a member's device, can spend only its own user's share, never the budget of N's own user or of an Organizer, Owner or Admin, which an approval needs (06 section 3.4.6, step 3). The request is unsigned, so the per-user count rests on the server's check of its sender (section 4, item 2); a server that misattributes requests can only withhold activations, which it can do anyway (SC-06).

### 3.17 Activation entries in logs

03 defines two entry types, both named `device_activation`, that carry `activation = Encode(ActivationRecord)` (03 sections 2.2, 2.3, 3.2 and 3.3). They replace the earlier request for a `device_status` approval that carries an `ActivationRecord`: an approving admin appends a roster activation entry and then `device_status` approved (06 section 3.4.6, step 3), so an interrupted approval leaves the device unapproved, never approved below policy.

| Log | Payload | Signer | Preconditions |
|---|---|---|---|
| Device list, entry code `0x0008` | `struct { Id device_id; bytes<256> activation; }` | An active device of the list other than `device_id` | `device_id` active; the record's `sig_key_hash` and `enc_key_hash` equal its keys |
| Roster, entry code `0x0010` | `struct { Id user_id; Id device_id; Hash sig_key_hash; bytes<256> activation; }` | Organizer (family); Owner, or Admin over an in-scope subject (business); never a device of `user_id` | `user_id` active; `device_id` active in that user's list at the named head; `sig_key_hash` matches; the record's key hashes equal the device's keys. No "status changes" rule |

1. The latest valid entry for a device in a log replaces earlier ones in that log.
2. Validity follows 03 only. Whether an entry counts for a tier is 3.9, step 7's decision; a record that fails it changes no log's validity.

### 3.18 Failure classes

Every failure of a chip, keystore or user-presence operation in 3.2, 3.3 and 3.5 falls in one class, except a failed authorization of the sealed object or a refused user-presence prompt in 3.5, which gives `LocalUnlockFailed` (02 section 3.9, step 4).

| Class | When | Effect |
|---|---|---|
| Lost (`KeyUnavailable`) | Proof that the key is gone: the re-created SRK's name differs from the pinned one; TPM2_Load under the matching SRK fails its integrity check; the PCP reports the key absent (`NTE_BAD_KEYSET`) [unverified]; CryptoKit rejects the SE blob as corrupt, or the blob's SHA-256 prefix does not match (3.1), or `SecureEnclave.isAvailable` is false on a `0x0004` device; the key file or keystore item does not exist; `.biometryCurrentSet` invalidated the key; a signature or Z is produced but does not match the pinned key (3.3, steps 3 and 4) | 3.12, after rule 1; while opening a local-unlock protector, `LocalRecordInvalid` at once (rule 1) |
| Lockout (`ChipLockedOut`) | Only while opening a `tpm_sealed` protector (3.5): the TPM in DA lockout when the sealed object is authorized (`TPM_RC_LOCKOUT`); the DA guard of 3.5, Open, `tpm_sealed` step (3); a refusal under an OS throttle of TPM authorizations (the Windows TBS standard-user throttle, once 3.5 enables `tpm_sealed` on Windows; codes from that M1 test) | Nothing is destroyed or counted; online unlock is offered (02 section 3.9, step 4) |
| Temporary (`ChipUnavailable`) | Everything else, for example: TPM DA lockout when a device key is used in 3.2 or 3.3 (a PCP key without `noDA`, 3.1); TPM busy, retry or self-test codes; `/dev/tpmrm0` or TBS not reachable; SE `errSecInteractionNotAllowed` (no unlocked session); LocalAuthentication cancel by the user, system or app, not interactive, biometry locked out or not available; XPC or `ctkd` errors; a locked keystore; read I/O errors | Nothing is destroyed or counted; retry later with back-off; online unlock is offered where it applies |

1. 3.12 runs only when a lost result is seen at two separate process starts and the user then confirms. Until then the client keeps all state and shows "security chip not responding". Exception: a lost result while opening a local-unlock protector (3.5, Open, including `tpm_sealed` step (1)'s SRK-name mismatch) gives `LocalRecordInvalid` at once, and 02 section 3.9, step 4 destroys the record with its protector. Reason: 02 section 3.8 creates a new record at the next online unlock, so a misclassified code costs only offline unlock until then; the confirmation protects the device identity, whose loss needs re-enrollment (3.12) and which 3.3 keeps judging under this rule.
2. A code not listed is temporary. The exact codes per platform are [unverified]; manual tests A, W1, W4, W6 and L1 to L5 record them. M1 recorded the macOS codes; the Windows and Linux codes wait for the hardware runs (`docs/m1/REPORT.md` section 7). After a TPM clear, PCP keys may still load and fail only when used, with a code this table classes as temporary, so the device would show "security chip not responding" indefinitely and never reach 3.12 (6.4, question 18).

## 4. Server-side rules

1. **Stores** `DeviceRecord`s and activation entries inside logs, and each record's evidence apart from them until the account is deleted (03 section 4.1). Stores `EnrollmentRequest` evidence only until enrollment completes or the request expires, then deletes it, and never indexes or logs EK data.
2. **Relays** `ActivationRequest`, `ActivationOffer`, `ActivationChallenge` and `ActivationResponse` unchanged, and deletes each once delivered or 10 minutes old. It relays an `ActivationRequest` only from a `full` session (02 section 2.5) of the device named by its `activator_user_id` and `activator_device_id`, and, per subject device over any 24 hours, at most 2 requests per requesting user and at most 20 in total from requesters that 3.16, step 2 does not reserve.
3. **Checks** (second line, 04 SD-3): MAY derive shared tiers by 3.9 from log contents; its own result never counts for any client, and it never acts as an activator.
4. **Never relied on for:** any tier, evidence verification, DA settings, key non-exportability, or deletion of EK data.
5. **Learns:** `key_storage`, TPM manufacturer and firmware, AK keys, certify statements, `ek_commit`, who activates whom and when, and EK certificates with `ek_blind` during enrollment (not afterwards: offers are sealed to the activator).

## 5. Security considerations

### 5.1 Threat-model hooks

| Capability | Defence in this section | Residual |
|---|---|---|
| SC-01 Substitute keys | Chip operations use pinned keys from verified state, never chip or blob output (3.1, 3.2.3); evidence binds both keys, `user_id` and `device_id` (2.4) | None known |
| SC-02 Inject wraps | 3.2.3 opens a box only after its carrier is authenticated or from its owner's local procedure, validating `enc` first. A challenge must carry N's fresh nonce and the signature of an activator that N's verified state allows (3.8, step 6), so the server can neither inject one nor use N's TPM to test an EK of its choice; offers are signed by N and sealed to A (3.16) | None known |
| SC-03 Roll back | Tiers come from pinned state (03). Protector contexts bind `record_id` | An old local record copy (02) |
| SC-04 Freeze | Withheld activation records lower tiers, never raise them | Stale, lower tiers |
| SC-05 Fork | Out of scope: 03 detects forks; forked lists yield different tiers | — |
| SC-06 Withhold | Withheld challenges or records give tier B (fail-safe) | Lost tier A |
| SC-07 Reorder | Not applicable: no ordering here | — |
| SC-08 Downgrade parameters | Templates, DA threshold, roots and suite are compiled in; tier A needs vendor evidence plus the verifier's own activation or one signed in a log by a device of another user (3.9, step 7); the shared tier depends only on logs (2.2, rule 3) | The server can lower tiers by withholding |
| SC-09 Swap ciphertexts | `ProtectorContext` binds record, user, device, kind and salt; `ActivationOfferContext` binds the offer's ids, keys and nonce; `kem_context` binds `pkRm` | None known |
| SC-10 Observe metadata | EK data kept out of logs (3.14); `ek_commit` is blinded (2.4); later activations seal `EkMaterial` to the activator (3.16) | Section 4, item 5: during enrollment the server sees the EK certificate and `ek_blind` and can link that device to its TPM (plan section 2, residual risk 3). Every activator learns the same for the device it activates, including an ordinary member of a shared organization activating for its own cache (3.14, item 2) |
| SC-11 Replay | Evidence is bound to its keys; an offer answers A's open `challenge_id`; a challenge carries N's fresh nonce and is answered once; a response is keyed by a fresh `s` | None known |
| SC-12 Guess passwords offline | The server never holds protectors; local limits per 3.5 | Section 5.3, item 5 |

### 5.2 Other adversaries

| Adversary | Outcome |
|---|---|
| Recipient with a modified client | Claims hardware and gets B. Without an activation it does not control, it can pass 3.9's certify checks with software keys, which are verified only under the AK it reports; tier A for others needs the verifier's own activation or one by another user's Organizer, Owner or Admin device (3.9, step 7). If it holds such a role in an organization, it can mint tier A there for other accounts it controls (5.3, item 12) |
| Member of an organization the subject's user belongs to | Can activate the subject for its own cache, so it learns the EK certificate and `ek_blind` (3.14, item 2); spends at most its own user's 2 requests a day, out of the 20 that non-reserved activators share, and cannot use up the budget of the subject's own user or of any Organizer, Owner or Admin (3.16, step 2) |
| Thief, device off | TPM keys have empty authValues: whoever boots the machine with the key files can use them (disk encryption is the control). SE keys need the user's session. Local-unlock limits per 3.5 |
| Malware as the user | Uses every device key, cannot export them; while Arg is locked, the chip opens the outer seal of a device-bound key for it, which holds another box (04 section 2.4; THREAT_MODEL T-END-02). On Linux with TPM access and an empty lockoutAuth it can reset DA or clear the TPM. On Windows in v0.1 it can use the PCP `LK` once and guess the local-unlock password offline (3.5) |
| Malware as administrator | All of the above, plus resetting the TPM lockout on Windows once a sealed object is enabled (3.5) |

### 5.3 Residual risks

1. Tiers B and C rest on the client's claim. Unmanaged Macs are always B.
2. Tier A depends on who activated: without its own activation, one by a device of its own user, or a roster activation by another user (3.9, step 7), a verifier sees B.
3. Device keys serve any process of the user; SE blobs are not bound to Arg's code signature (macOS spike, finding 6).
4. TPM device keys are bound to the machine, not to the user's login.
5. Local-unlock guessing is unlimited after one use of the PCP `LK` by any process of the user on Windows (v0.1, P-03 (a)), for administrators on Windows once a TPM sealed object is enabled, for TPM-access processes on Linux with an empty lockoutAuth, and after one Touch ID on macOS. Where it is unlimited, the record is labelled accordingly (02 section 2.7; 3.10, item 1).
6. The Touch ID ACL travels in the blob; whether stripping it removes the gate is open (manual test C).
7. Physical attacks: faulTPM extracts AMD fTPM secrets in 2–3 hours; TPM-Fail (fixed in firmware); discrete-TPM bus sniffing and interposers; T2 boot-ROM compromise (platforms.md [X1]–[X4], [A21]).
8. PCP session encryption is unknown.
9. Key deletion is not a crypto-erase against same-machine backups (3.13).
10. Local tiers can differ between verifiers (own and same-user activations). Shared tiers differ only between client releases (root and firmware lists) and between verifiers at different heads, so rules that others re-check use the shared tier (2.2, rule 3).
11. Evidence verification uses vendor algorithms outside ARG-S1 and new X.509 and MakeCredential code.
12. Roster tier A in an organization is only as trustworthy as its Organizers, Owners and Admins: one with a modified client can activate software keys of another account it controls (3.9, step 7.3).

### 5.4 Spike status

"HW" means demonstrated on real hardware; "Compiles" means built and host-unit-tested but never run on its platform; "—" means not built. On 2026-12-08, after the round-2 spike changes, every spike suite was re-run on the M1 (macOS 26.3; the run's log is not kept in the repository): hpke-core 52/52, macos-se 24/24 (10 unit and 14 SE tests, with `ARG_TEST_SE=1`), windows-pcp 35/35 and linux-tpm 29/29 host unit tests, plus each probe's hardware-gated test, which returns early off its platform and proves nothing. Both probes type-check and lint for their targets (`x86_64-pc-windows-msvc`; `x86_64-unknown-linux-gnu` against a stub pkg-config), as their READMEs record for 2026-12-08.

| Property | macOS SE | Windows PCP | Linux ESAPI |
|---|---|---|---|
| Non-exportable key creation | HW (blobs, no entitlements) | Compiles | Compiles |
| Raw Z equals software ECDH | HW (32 bytes, big-endian) | Compiles | Compiles |
| ARG-S1 HPKE open by the external-Z path | HW (20 messages, equal to CryptoKit) | Compiles | Compiles |
| Tamper and invalid-point rejection | HW (11 × 2 paths; CryptoKit rejects bad points before the SE is called) | Compiles | Compiles |
| ECDSA with low-S normalization | HW (high-S in 101 of 200 signatures, five runs on 2026-11-28 and 2026-12-08) | Compiles | Compiles |
| Key file useless off-chip | HW for edited blobs and parsers; copy to another Mac not run (B) | Export refusal compiles; copy command built (`reopen`), not run (manual test W4) | Compiles (`reload`), not run (L5) |
| Local unlock | HW (no-ACL `LK`); Touch ID not run (A) | — | Compiles (sealed object) |
| ACL binding | Not run (C) | — | — |
| EK certificate, AK, TPM2_Certify | Not applicable | Compiles | Compiles |
| Credential activation | Not applicable | Compiles (`PCP_TPM12_IDACTIVATION`; verifier half through TBS on the same TPM, RSA EK only; W1, probe step 6) | Compiles (self-run on one TPM) |
| DA settings | Not applicable | Compiles (TBS) | Compiles |
| Encrypted sessions | Not applicable | — | Compiles; no bus capture |
| Cross-OS seal-and-open matrix | Rust ↔ CryptoKit on one Mac; `seal` and `open-xos` built, not run across systems (manual test X) | `seal` and `reopen --open` built, not run (manual test X) | `seal` and `reload --open` built, not run (manual test X) |

So M0's exit criteria are not met: no TPM has opened a sealed key, no copy test has run, and the Windows ECDH question is open. The M0 exit checklist is in `docs/m0/manual-tests.md`, section "Recording results and closing M0"; its subsection "M0 deliverables and platform probes" maps the plan's M0 chip-spike deliverables and platforms.md section 10's probes to tests, and records Windows local unlock as not covered (6.4, question 13).

## 6. Labels, test vectors, dependencies and open questions

### 6.1 Labels used

| Label | Class | Context | Purpose | Status |
|---|---|---|---|---|
| `arg/S1/hash/attestation-nonce` | hash | `AttestationBinding` | TPM2_Certify qualifying data | Assigned (00) |
| `arg/S1/hash/attestation-evidence` | hash | `Encode(AttestationEvidence)` | `EvidenceHash`, named by a `DeviceRecord` (2.3) | Assigned (00) |
| `arg/S1/hash/ek-commitment` | hash | `EkCommitInput` | Per-device blinded EK commitment | Assigned (00) |
| `arg/S1/mac/activation-response` | mac | `ActivationChallengeTBS` | Proof of activation, keyed by `s` | Assigned (00) |
| `arg/S1/sig/activation-challenge` | sig | `ActivationChallengeTBS` | Activator's signature on a challenge; not a statement | Assigned (00) |
| `arg/S1/sig/activation-offer` | sig | `ActivationOfferTBS` | Subject's signature on an activation offer; not a statement | Assigned (00) |
| `arg/S1/hpke/activation-ek` | hpke | `ActivationOfferContext` | `EkMaterial` sealed to the activator's `DK_enc` | Assigned (00) |
| `arg/S1/sig/key-self-test` | sig | `KeySelfTest` | Health-check signature; never sent | Assigned (00) |
| `arg/S1/kdf/local-unlock-key` | kdf | `ProtectorContext` | `K_pw` from `S_pw`. Chip and password outputs combine only by nesting (00 section 2.3, item 7): the chip layer's plaintext is the AEAD layer under `K_pw` (3.5); no key is derived from both | Assigned (00) |
| `arg/S1/aead/local-unlock-luk` | aead | `ProtectorContext` | `LUK` under `K_pw` | Assigned (00) |
| `arg/S1/hpke/local-unlock` | hpke | `ProtectorContext` | Inner layer sealed to `LK` | Assigned (00) |
| `arg/S1/kdf/local-unlock-auth`, `arg/S1/hpke/quick-unlock` | kdf, hpke | 02 | Used here; owned by 02 | Assigned (00); owned by 02 |

Labels requested: none; every label above is in 00 section 6.2 (the three activation labels were merged there on 2026-12-08).

### 6.2 Test vectors to provide in M1

In `docs/spec/vectors/07-platform-keys/`:

1. `external-z-open.json`: RFC 9180 A.5.1 with every intermediate and Z as CNG little-endian. A.5.1's Z starts with `0xa6`, so add a second sender to the A.5.1 recipient with `ikmE` = 31 zero bytes then `0x89`, whose Z is `005e32da6dbc20c748f79048862bd1743814311a9086cbeed33f30de253abd46`: given as the 31-byte TPM x-coordinate, as 31 little-endian CNG bytes and padded. Negatives: unreversed Z, the short Z right-padded, bad `enc` forms, wrong `pkRm`, sequence 1.
2. `attestation-binding.json`, `ek-commitment.json` (with `ek_blind`), `key-self-test.json`.
3. `certify.json`: `TPM2B_PUBLIC` and `TPMS_ATTEST` built by the generator from stated fields and signed with a stated AK scalar (RFC 6979, low-S), for positives and for negatives on each field, attribute and the signature (high-S, wrong key).
4. `activation.json`: software MakeCredential for both `ek_kind` values, an ECC P-256 EK with a stated scalar and fixed ephemeral key and an RSA-2048 EK with a stated private key and fixed OAEP seed, each with `credential_blob`, `encrypted_secret`, `s` recovered by software ActivateCredential, the signed `ActivationChallenge` and `tag`; `ActivationOffer`s with stated keys and `ikmE`. Negatives: wrong `subject_nonce`, an activator key not in N's state, a context swapped between offers, a tag over another challenge, and 00 section 11, rule 6.
5. `protector.json`: `chip_hpke` with a software `LK`, fixed `S_pw` and `ikmE`; `tpm_sealed` decoding; negatives per 00 section 11, rule 6, and each mismatch of `protector_kind`, `form` and `key_storage` (2.6). Also: a box re-sealed to `lk_pub` under a changed `ProtectorContext` (`record_id`, `user_id` or `device_id`) fails at `AeadOpen` (`LocalUnlockFailed`). Only a re-sealed box tests the inner layer's binding: a flipped header byte alone already fails the HPKE open, and a changed `lu_salt` fails through the Argon2id salt whatever the binding (macOS spike, unit test `inner_layer_binds_header`).
6. `tier-derivation.json`, `da-weakness.json`: inputs and the expected shared and local tiers and reasons, including inconsistent evidence with a cached activation (B), a roster activation signed by the subject's own user (B) and one from another organization (not in the shared tier).

swtpm captures are an interoperability corpus kept outside `docs/spec/vectors/`; chip paths are covered by the cross-OS matrix (00 section 11, rule 5).

### 6.3 Dependencies on other sections

| On | Assumption |
|---|---|
| 00 | Registers 6.1's labels (met: 00 section 6.2); 07 owns no statement types |
| 01 | DEP-12 is met by 3.2.3; new keys always mean a new `device_id`; tier C scalars in memory for one operation; inventory rows for `BK` and the attestation key, and `DK_enc`'s private side "chip, or tier C keystore (07 section 3.11)" (met: 01 section 2.1, K-05, K-20, K-21) |
| 02 | Protectors as 2.6 and 3.5; `BK` only on macOS; Windows local unlock through a PCP `LK` (3.5; P-03 (a)); if the TBS throttle applies, 02 replaces its consecutive cap on Windows by a cap on failures within the trailing lockout duration, set below 07's reported per-user threshold (02 section 6.4, question 15); 07 reports that threshold (the M1 test of 3.5) and maps a TBS throttle refusal to `ChipLockedOut` (3.5, Open, `tpm_sealed` step (4); 3.18, class "lockout"; 02 section 3.9, step 4). 02 section 3.9, step 4 keeps the record and counter on `ChipUnavailable` (3.18), and 3.5's DA guard stops Arg's TPM failures one short of lockout. 02 section 3.9, step 4 destroys the record on `LocalRecordInvalid`, which 3.5 gives at the first lost result, the exception in 3.18, rule 1. A `full` session belongs to one active device (02 sections 2.5 and 3.2, S3), which lets section 4, item 2 check an `ActivationRequest`'s sender. Answer to 02 section 6.4, question 6: v0.1 uses no TPM clock policy (TPM2_PolicyCounterTimer); `W` rests on the client clock (02 section 3.9; 00 section 9, rule 5); whether a TPM clock could bound it is [unverified], for M1 |
| 03 | `DeviceRecord.attestation_hash` names 2.3's evidence without `ek`, which travels and is stored beside the entry (met: 03 sections 2.2, 4.1, 4.3); evidence failures change tiers, never log validity; policy `0x0003` as 2.10 (met: 03 section 2.4); the device-list and roster activation entries of 3.17, in place of the earlier request for `device_status` approved carrying an `ActivationRecord` (met: 03 sections 2.2, 2.3, 3.2, 3.3) |
| 04 | GV-8, 04 section 3.3, step 4, `min_tier` and SD-3 use the shared tier in the grant's or vault's organization, R-15 the local tier (2.2, rule 3); device-bound grants get their second factor from the inner seal to the recipient's account key (04 section 2.4; T-END-02) |
| 05 | Key deletion holds only against other machines (3.13); 05 section 3.13, wipe step 3, and section 5.5, residual risk 6, state this |
| 06 | In enrollment, E's signed challenge travels with its `ApprovalOffer` (06 sections 3.4.2, step 7, and 3.4.3, step 1), N answers after authenticating that offer (06 section 3.4.4, step 1); a re-offer after `conflict` carries no challenge and E reuses its first `ActivationRecord` (06 section 3.4.4, step 2), and E applies the tier gate to N's local tier before appending (3.8, step 11); 06 section 3.4.2, step 4 reports 07's codes (2.8); admin approval runs 3.16 and 3.8, checks the shared tier (2.10), and appends a roster activation entry, then `device_status` approved (3.17); request evidence carries `ek`; E builds the record's evidence per 3.8, step 11, so it is not byte-equal to the request's (met: 06 sections 3.4.2 to 3.4.4, 3.4.6 and 5.1) |

### 6.4 Open questions

1. *Decided 2026-12-09 (P-02 (a): tier A through credential activation; other clients check `root_id` and the activator's signature, and `ek` stays out of `DeviceRecord`.)* **Plan conflict.** Plan section 3.5 has other clients verify evidence "against vendor roots compiled into the client". 07 keeps EK certificates out of logs (3.14), so they check `root_id` and the activator's signature instead. The AK–EK link needs a trusted activator anyway, so full chains in logs add little. Confirm, or put `ek` in `DeviceRecord`. The same decision is `docs/m0/plan-change-proposals.md` P-02.
2. *Decided 2026-12-09 (P-03 (i): weak DA labels only the local-unlock record; 3.10, item 1, is updated.)* **Decision for the user: device tier under weak DA** (plan section 3.2, "lowers the device's tier if they are weak"). 3.10, item 1, puts most Linux TPM devices (empty lockoutAuth, the TCG and libtpms default) at tier B, or at tier C without activation, although on Linux `DK_sig`, `DK_enc` and the AK are noDA (3.1) and DA bounds only the local-unlock record. Tier C means software keys in 00 section 13, 01 sections 3.10 and 5.5 (item 5), 04 DB-1, plan Requirement 4 and the last sentence of plan section 3.2. Tier C devices are excluded by default from fill-only and device-bound grants (D-04; 04 policy `0x0103`) and refused under a minimum tier (03 policy `0x0003`; 04 policy `0x0102`). `TpmProperties` are self-reported (2.3), so only honest clients are downgraded. 07, not the plan, also counts unreadable properties as weak; on Windows that depends on whether a standard user can read them through TBS (manual test W1). Options: (i) weak DA labels only the local-unlock record tier C (02 section 3.8, step 4) and is shown among the tier reasons; (ii) keep the downgrade and redefine tier C in those files and D-04; (iii) Arg sets lockoutAuth where it is empty, a machine-wide custody change. Recommendation: (i). The same decision is `docs/m0/plan-change-proposals.md` P-03; 3.10, item 1 applies the downgrade until it is taken.
3. *Decided 2026-12-09 (P-02 (a): Macs stay tier B; an "app-attested" mark is a later option, not in v0.2.)* **Plan section 3.5, step 1** gathers MDA on managed Macs; MDA cannot attest app keys (3.15). Show App Attest as a separate "app-attested" mark in v0.2? The same decision is `docs/m0/plan-change-proposals.md` P-02.
4. *Decided 2026-12-09 (P-02 (a): the activator rule stands, with both consequences.)* Accept the activator rule of 3.9, step 7? The same decision is `docs/m0/plan-change-proposals.md` P-02. Two consequences belong to it. A sharer's own activation (7.1) counts only for its local tier, not for 04's GV-8 or SD-3 (2.2, rule 3); making it count for others would need grants that carry the sharer's `ActivationRecord` (a change to 04). And roster tier A in an organization is only as trustworthy as its Organizers, Owners and Admins (5.3, item 12).
5. *Decided 2026-12-09 (P-07: recorded in `docs/DECISIONS.md`, "Cryptography outside ARG-S1".)* Vendor algorithms (RSA-OAEP for RSA EKs, RSA or P-384 chain signatures) lie outside ARG-S1: needs a DECISIONS entry. The same decision is `docs/m0/plan-change-proposals.md` P-07.
6. Windows. Tests W1 to W3 measure PCP ECDH and its byte order (including a Z with a leading zero byte and the KDF routes, 3.2.2), `noDA` on PCP keys, EK and claims as a standard user, the AK's scheme hash (`summary.aik_scheme_hash`; a SHA-1 AK needs the TBS route of 3.1), reading `TpmProperties` through TBS, and `PCP_TPM12_IDACTIVATION` as a standard user (W1, probe step 6, `summary.credential_activation`, with the verifier half on the same TPM through TBS). W4 is the copy and persistence test (key files, and the key blob through `export-blob`/`import-blob`), and W6 the lab-only test of device keys during a TPM lockout (the M0 lockout probe, platforms.md section 10, probe 4). They do not measure the TBS throttle or sealed objects through TBS (the M1 test of 3.5). If PCP keys lack `noDA` and setting it fails (3.1), Windows device keys would stop working during a TPM lockout, against 02 section 3.12; the choice between tier C keys and accepting that outage then goes to the user.
7. Which X.509 validator accepts the TCG EK profile, and is there a vetted software MakeCredential in Rust [unverified]?
8. Linux packaging of `/dev/tpmrm0` access (plan section 7).
9. Give TPM device keys an authValue held in the keystore (5.2, thief)?
10. Contents and upkeep of the vulnerable-firmware list.
11. *Decided 2027-01-01 (M4-04: the nested seal of 04 section 2.4, so nothing changes here).* Device-bound grants and same-user malware (T-END-02): the decision was 04 section 6.5, question 11. **Plan conflict:** plan Requirement 4 says malware "can ask the chip to decrypt while the vault is unlocked", but same-user malware can use `DK_sig` and `DK_enc` whenever the user's session runs (5.2); that plan sentence belongs to the same decision and to `docs/m0/plan-change-proposals.md` P-05.
12. *Decided 2026-12-09 (P-05 (B), E-09: the blob option; the plan's entitlement and profile requirement is removed.)* Key storage `0x0004` (CryptoKit `dataRepresentation` blobs through a Swift shim, 3.1) follows the blob option of libraries.md section 9; decision 7 in libraries.md section 17.2 is still open. The keychain option would move SE device keys into the data-protection keychain, need a keychain-access-group entitlement and a provisioning profile, and change 3.1's last paragraph. **Plan conflict:** the plan's "Hard limits" macOS row and its section 7 macOS signing row require that entitlement and profile, which the blob option does not need. The same decision is `docs/m0/plan-change-proposals.md` P-05.
13. *Decided 2026-12-09 (P-03 (a): a `chip_hpke` protector with a PCP `LK`; 2.1, 2.6, 3.1 and 3.5 are updated, and the TBS sealed object stays the M1 target.)* **Decision for the user: Windows local unlock in v0.1** (D-03, "chip-gated local unlock"; plan section 3.2, "a TPM sealed object ... behind the TPM's anti-hammering"). 3.5 keeps Windows local unlock in the OS keystore (tier C) until an M1 test shows a TBS sealed object working; that is not chip-gated, and where policy `0x0005` forbids tier C local unlock Windows users have none. Options: (a) a `chip_hpke` protector whose `LK` is an `ECDH_P256` key in the PCP, the API `DK_enc` already needs: the record is useless on another machine and, after one chip use, guessing is offline at Argon2id cost as on the Mac, but there is no TPM anti-hammering; 2.6's `key_storage` gains `0x0001` and 3.1 an `LK` row; (b) keep the keystore until the M1 test passes, and amend D-03 for Windows if it fails; (c) no Windows local unlock until that test passes. Recommendation: (a) for v0.1, keeping the TBS sealed object as the M1 target. The same decision is `docs/m0/plan-change-proposals.md` P-03 (Windows local unlock), which notes that D-03 needs an amendment under (b) or (c). Windows quick unlock (3.6) is already 02 section 6.4, question 8 (P-03).
14. *Decided 2026-12-09 (P-06 (a), E-07: the external-Z path on every system; CryptoKit's HPKE is a test cross-check only.)* **Plan conflict: HPKE on macOS.** Plan section 3.7 names CryptoKit's HPKE on macOS and lists chip-side HPKE as a review target on Windows and Linux only; 3.2.3 uses the external-Z path on macOS too. The same decision is `docs/m0/plan-change-proposals.md` P-06 (macOS minimum, option (a)).
15. Seal the `EnrollmentRequest`'s `EkMaterial` to E's `DK_enc`, as 3.16 does for later activations, so that the server never sees EK data? N would have to learn and authenticate E's key before E sends its challenge, which changes 06's enrollment order.
16. DA margin (3.5, Open, `tpm_sealed` step 3). A TPM2_Startup after an unclean shutdown adds one failure when a DA-protected object was used in the previous boot (libtpms v0.10.3 `DAStartup`, `USE_DA_USED`), so a crash after one typo can still reach `max_auth_fail` under the current rule. Use the linux-tpm probe's margin (stop at counter + 2 ≥ `max_auth_fail`, capping Arg's failures at `max_auth_fail − 2`), or keep counter + 1? Whether real TPMs count it the same way is [unverified].
17. EK templates and nonces in NV (3.7, step 4). Create the EK from the NV template or nonce when one is present, and let 3.8, step 2, accept that template; or keep such TPMs at tier B with a reason, as 3.7, step 4, does until this is decided. The first needs template parsing in the verifier and vectors for it; how common such TPMs are outside swtpm is [unverified].
18. *Engineering, M2.* **PCP keys after a TPM clear** (3.18, rule 2). They may load and fail only when used, with a code 3.18 classes as temporary, so the device never reaches 3.12. The Windows run records the codes (`docs/DECISIONS.md`, M-12); 3.18 then classes them.
19. *Engineering, M2.* **Linux owner authorization and latency.** The ESAPI backend assumes an empty owner authorization when it creates the SRK, and opens one TPM connection and one SRK per operation; the SRK name is pinned at key creation (3.1). What a non-empty owner authorization does, and the latency per operation, are untested; swtpm in CI can test both.

### 6.5 References

Accessed 2026-12-07 (UTC), and 2026-12-08 for the round-2 revision. Local files were read; web sources were read by the research notes on the dates they state and were not re-read here.

| Reference | Used for |
|---|---|
| `docs/PLAN.md`, `docs/DECISIONS.md`, `docs/THREAT_MODEL.md` | Requirements, ARG-S1, D-04, D-11, T-END-02 |
| `docs/spec/00`–`06` | Conventions and dependencies |
| `docs/research/platforms.md` (2026-11-28), with its tags [W1]–[W30], [A1]–[A23], [L1]–[L17], [T1]–[T3], [X1]–[X5] | Platform facts cited as "platforms.md [tag]" |
| `docs/research/libraries.md` (2026-11-28), sections 6–9 | External-Z steps, crate APIs, low-S |
| `spikes/hpke-core` README and `src/external_z.rs` | External-Z composition and its validation |
| `spikes/macos-se` README and `swift/ArgSE.swift`; the 2026-12-08 re-run of 5.4 (log not kept) | SE measurements |
| `spikes/windows-pcp` README and `src/win/steps.rs` | PCP calls; not run on Windows |
| `spikes/linux-tpm` README ("finding N" = its findings list), `src/linux/tpm.rs`, `src/linux/steps.rs`, `src/da.rs`, `src/tpm_wire.rs` (constants from tpm2-tss `tss2_tpm2_types.h`) | ESAPI templates, DA rule and guard, attest constants; not run |
| `docs/m0/manual-tests.md` | Tests A to C, W1 to W6, L1 to L6, X and T1; M0 exit checklist; none run |
| `docs/m0/plan-change-proposals.md` P-02, P-03, P-05, P-06, P-07 | Decisions that 6.4 shares |
| RFC 9180 sections 4.1, 5.1, 5.2, 7.1.4 (via 00 and libraries.md) | HPKE steps |
| TCG TPM 2.0 Library Parts 1–3 | Sessions, MakeCredential, attributes [not re-read; unverified] |
