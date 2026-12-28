# Spike: HPKE core for the chip spikes (`arg-spike-hpke-core`)

Milestone M0. Throwaway code (docs/DECISIONS.md E-04); nothing here moves into product crates without review in M1.

Results below were first run on 2026-11-26 and re-run on 2026-12-08 after the M0 round-2 review fixes (section "Changes on 2026-12-08"). "Verified" means a command ran here and its output is quoted, or a file or URL was read on that date. Anything else is marked [unverified].

## What it tests

Cipher suite ARG-S1 (docs/DECISIONS.md) uses HPKE (RFC 9180) base mode with DHKEM(P-256, HKDF-SHA256) `0x0010`, HKDF-SHA256 `0x0001` and ChaCha20Poly1305 `0x0003`. Plan "Hard limits, Requirement 4" and section 3 require that a device's key-agreement key (`DK_enc`) never leaves the TPM or Secure Enclave, while senders on any OS seal keys to it.

| Task | Question | Result on this Mac |
|---|---|---|
| a | Can a vetted crate do ARG-S1 seal and open? | Yes. `hpke` (rozbb) `=0.15.1` passes RFC 9180 A.5.1 and A.3.1: all 257 messages, all exports, and deterministic seal |
| b | Can we open with a Z computed outside the process? | Yes, through our own composition in `src/external_z.rs` (84 lines of code). It is checked against RFC 9180 A.5.1 (shared_secret, key_schedule_context, secret, key, base_nonce, and encryption 0, the only one a single-shot open can use) and against A.3.1's shared_secret only (A.3.1's key schedule is for AES-128-GCM, which this path does not implement; its ciphertext is used only as a negative). A differential test against `hpke` passes, and so does a second sender to the A.5.1 recipient whose Z starts with `0x00` |
| c | Are both paths correct? | RFC 9180 vectors pass on both paths. Eight deliberate bugs were each caught (re-run 2026-12-08): five in the composition, one removing the `enc` check from `open_with`, one right-padding short TPM values, and one in the low-S check |
| d | Does DeriveKeyPair (RFC 9180 7.1.3) match? | Yes. `derive_key_pair(ikmR)` gives skRm/pkRm and `derive_key_pair(ikmE)` gives skEm/pkEm for both vectors |
| e | ECDSA P-256 helpers | Done: verify r‖s rejecting high-S, normalize to low-S, DER ↔ r‖s, TPM-style `(r, s)`; the low-S boundary ((n-1)/2, (n+1)/2, n-1) and out-of-range DER `r`, `s` are tested |
| f | Do tampered inputs fail on every path? | Yes. Tampered enc, ciphertext, info and aad fail on all three open paths; a wrong pkR in `kem_context` fails on the external-Z path. `open_with` refuses every invalid enc itself, without calling the key agreement |

Terms:
- **Z**: the ECDH shared secret, the 32-byte big-endian x-coordinate of `sk · P`.
- **enc**: the sender's ephemeral public key, 65-byte uncompressed SEC1 (`0x04 ‖ x ‖ y`).
- **pkRm**: the recipient's public key in the same encoding.
- **kem_context**: `enc ‖ pkRm`, mixed into the KEM shared secret (RFC 9180 4.1).
- **r‖s**: an ECDSA signature as 32-byte `r` then 32-byte `s`, big-endian (IEEE P1363).
- **low-S**: `s ≤ n/2`, where n is the P-256 group order.

## How to run

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cd /path/to/Arg
cargo test -p arg-spike-hpke-core -j 4
cargo clippy -p arg-spike-hpke-core --all-targets -j 4 -- -D warnings
cargo fmt -p arg-spike-hpke-core --check
```

Nothing in this crate touches a chip, so there are no `ARG_TEST_SE` or `ARG_TEST_TPM` tests here. The chip spikes add those.

## Changes on 2026-12-08

From the M0 round-2 review:

- `be_bytes_to_32` now refuses a buffer longer than 32 bytes even when its extra leading bytes are zero (it used to strip them), as docs/spec/07-platform-keys.md 3.2.1 ("longer values fail") and 3.2.2 step 3 require. Shorter buffers are still left-padded, an empty one to 32 zero bytes: x = 0 is a valid P-256 x-coordinate, and `r = 0` or `s = 0` is refused by the signature range check. `rs_from_components` follows. The callers in the other spikes (linux-tpm `tpm::ecdh_zgen` and `tpm_wire`, windows-pcp `TpmtPublic::p256_sec1`) already treat the error as "too long".
- `tests/negative.rs`: the trait path's error keeps its variant, so a key-agreement error can no longer stand in for an expected HPKE error, and a recording `KeyAgreement` checks that `open_with` refuses 13 invalid encs without calling the chip.
- New tests: a Z with a leading zero byte (a short TPM x-coordinate), the low-S boundary, and DER with `r` or `s` out of range.
- New module `xos`: the cross-OS sealed-message file for the M0 matrix (section "Cross-OS sealed-message file").
- `serde_json` `=1.0.154` → `=1.0.157` (three RustSec advisories), now a normal dependency because `xos` uses it.
- This README: the chip-API section now says where docs/spec/07-platform-keys.md supersedes it; task rows b and c say exactly what is checked; the Poly1305 state is added to the copies that are not wiped.

## API for the chip spikes

**Superseded for product use by docs/spec/07-platform-keys.md (2026-12-07).** This section is the spike API of 2026-11-26, kept because the chip spikes call it. Where the two differ, spec 07 applies:

1. pkRm is the key pinned in local state when the chip key was created (spec 07 3.1 rule 3, 3.2.3 step 2). A `KeyAgreement::public_key()` must return that pinned key, never one read back from a chip or blob. The macOS spike does this (`spikes/macos-se/src/state.rs`, `load_checked` and `stored_key`).
2. Keystore (tier C) `DK_enc` and `LK` also open through the external-Z path, with software ECDH (spec 07 3.2.2 and 3.2.3: "on every platform"). In this spike `SoftwareKeyAgreement` plays that role; `hpke_suite::open` is not the product path for them.
3. For the Secure Enclave, see spikes/macos-se/README.md, findings 3, 4 and 14: Z measured through CryptoKit's `sharedSecretFromKeyAgreement(with:)`, the external-Z path in the product, CryptoKit HPKE as a test cross-check only (spec 07 3.2.3).
4. Spec 07 3.2.2 step 1 validates the peer point inside the Z operation. In this crate only `open_with` validates it (finding 8 below).

All byte formats are fixed: public keys and `enc` are 65-byte uncompressed SEC1, private keys are 32-byte big-endian scalars, Z is 32 bytes big-endian, signatures are 64-byte r‖s with low S.

### Sender side (any OS, no chip)

| Call | Use |
|---|---|
| `hpke_suite::seal(pk_recipient, info, aad, plaintext) -> ([u8; 65] enc, Vec<u8> ct)` | Seal to a device's `DK_enc` or to a user key. A fresh ephemeral key comes from the OS random number generator on every call. `ct` is `plaintext.len() + 16` bytes |

### Recipient side

| Where the private key is | Call |
|---|---|
| In software (Recovery Kit key, UEK; tier C keys too in this spike, but see item 2 above) | `hpke_suite::open(sk, enc, info, aad, ct) -> Zeroizing<Vec<u8>>` |
| In a chip that returns Z | `external_z::open_with_z(&z, enc, pk_recipient, info, aad, ct)`, or implement `external_z::KeyAgreement` and call `external_z::open_with(&key, enc, info, aad, ct)` |
| Secure Enclave | Resolved by the macOS spike (2026-12-07): the SE returns Z, and `external_z::open_with` over its `SeKeyAgreement` opens the same messages as CryptoKit HPKE, which accepts SE keys (spikes/macos-se/README.md, findings 1, 2 and 14). The product uses the external-Z path (item 3 above) |

Chip open sequence (what `open_with` does):

1. `validate_public_key(enc)`. It refuses anything that is not a 65-byte uncompressed point on P-256, **before** the chip multiplies its static key by it. This blocks invalid-curve inputs from reaching the chip. Test: `open_with_never_reaches_the_chip_with_an_invalid_enc` (tests/negative.rs, 2026-12-08) runs 13 invalid encs through a recording `KeyAgreement` and requires `Err(OpenWithError::Hpke(Error::InvalidPublicKey))` with zero calls. Before it, no test here could tell where the refusal happened (`SoftwareKeyAgreement` refuses the same points, and the old tests merged the two error variants); the only check was the Windows probe's `off_curve_enc_rejected_before_chip` (spikes/windows-pcp, step 2), which needs Windows hardware and has not run.
2. Ask the chip for Z = x(`sk_chip · enc`): 32 bytes, big-endian, **no KDF applied**.
3. `open_with_z(&z, enc, chip_public_key, info, aad, ct)`.

```rust
pub trait KeyAgreement {
    type Error;
    fn public_key(&self) -> [u8; 65];                        // the pinned public key of the chip key
    fn ecdh_z(&self, peer: &[u8; 65])                        // peer already validated
        -> Result<Zeroizing<[u8; 32]>, Self::Error>;         // Z, big-endian, no KDF
}
```

`external_z::SoftwareKeyAgreement` is the reference implementation (private key in memory). Chip spikes should test their implementation against it, and against the RFC vector (`skRm` imported into the chip where the API allows import; otherwise use round trips with `hpke_suite::seal`).

Errors: `Error::InvalidPublicKey` for a bad `enc` or pkR; `Error::OpenFailed` for everything else (wrong Z, tampering, wrong key). The causes are deliberately not distinguished.

Platform notes for the chip spikes:

| Platform | What to watch | Status |
|---|---|---|
| Windows CNG | `BCRYPT_KDF_RAW_SECRET` returns the secret **little-endian**; reverse it before `open_with_z`. Test `wrong_z_or_wrong_private_key_fails` shows an unreversed Z fails | Verified in Microsoft's docs ([NCryptDeriveKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptderivekey), [BCryptDeriveKey](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptderivekey), read 2026-11-26). Whether the Platform Crypto Provider offers ECDH P-256 at all is the open M0 question in the plan |
| TPM 2.0 (`TPM2_ECDH_ZGen`) | Z is the x of the returned point. Coordinates may come back shorter than 32 bytes; left-pad with `be_bytes_to_32`, which refuses anything longer than 32 bytes. `external_z_opens_when_z_has_a_leading_zero_byte` shows that a 31-byte x left-padded opens and right-padded fails | [unverified on a TPM] |
| Secure Enclave | CryptoKit's `sharedSecretFromKeyAgreement(with:)` returns Z, 32 bytes big-endian (`SecKeyCopyKeyExchangeResult` was not used) | Resolved: measured by the macOS spike (spikes/macos-se/README.md, finding 14) |

### Key derivation

`hpke_suite::derive_key_pair(ikm) -> KeyPair` is RFC 9180 7.1.3 DeriveKeyPair. It refuses `ikm` shorter than 32 bytes. The spec can use it to derive the user encryption key pair (UEK) from the account key AK; the label or HKDF step that turns AK into `ikm` is for the spec.

### Signatures (`ecdsa_p256`)

| Call | Use |
|---|---|
| `verify(pk, message, sig_rs)` | SHA-256 over `message`. Returns `Err(HighS)` for high-S signatures |
| `verify_prehash(pk, &digest, sig_rs)` | When a digest was signed (TPM) |
| `normalize_low_s(sig_rs) -> [u8; 64]` | **Every signer** calls this before sending |
| `is_low_s(sig_rs)` | Check what a chip produced |
| `der_to_rs(der)`, `rs_to_der(sig_rs)` | DER signatures (the macOS spike's t3 shows the SE's DER form converts with `der_to_rs` to CryptoKit's `rawRepresentation`; spikes/macos-se/README.md, finding 14) |
| `rs_from_components(r, s)` | TPM2_Sign returns `r` and `s` as separate buffers [unverified] |

Why low-S: `(r, n − s)` is a second valid signature on the same message. Hash-chained logs (device list, roster, vault) must not have two valid encodings of one entry.

### Cross-OS sealed-message file (`xos`)

The M0 exit criterion "a key sealed on any of the three systems opens inside the chip on each" (PLAN.md sections 9 and 10) needs messages that travel between machines. `src/xos.rs` defines the one file format every probe uses for that matrix. Test tooling only, not a product format. The procedure belongs in docs/m0/manual-tests.md; each probe's commands are in its own README.

One file is one ARG-S1 message (base mode, single shot) to one recipient key, as UTF-8 JSON with lowercase hex:

| Field | Value |
|---|---|
| `format` | `"arg-spike-xos-sealed-message-v1"` |
| `kem_id`, `kdf_id`, `aead_id` | `16`, `1`, `3` |
| `recipient_public_key` | 65-byte uncompressed SEC1 (130 hex digits); must be a valid point |
| `info`, `aad` | Always `xos::INFO` = `arg-spike/xos/v1/info` and `xos::AAD` = `arg-spike/xos/v1/aad`, as hex |
| `enc` | 65 bytes; only its length is checked on reading, because refusing a bad `enc` before the chip is the open path's job |
| `ciphertext` | `PLAINTEXT.len() + 16` = 48 bytes |
| `plaintext_sha256` | SHA-256 of the fixed plaintext `xos::PLAINTEXT` = `arg-spike xos matrix plaintext 1` (32 bytes): `367b8efe…7b78fd`. The plaintext itself is not in the file |
| `sealer` | `"rust-hpke"` (the `hpke` crate through `hpke_suite::seal`) or `"cryptokit"` (CryptoKit `HPKE.Sender`, the macOS spike) |
| `sealing_os` | `std::env::consts::OS` of the sealer: `macos`, `windows` or `linux` |

Reading refuses a missing or malformed field, uppercase hex, another format tag or suite, an invalid recipient key, and any `info`, `aad` or `plaintext_sha256` other than the fixed ones. It ignores fields it does not know.

| Call | Use |
|---|---|
| `xos::seal(recipient_pk) -> SealedMessage` | Rust sealer: seals `PLAINTEXT` with a fresh ephemeral key |
| `SealedMessage::from_external(Sealer::CryptoKit, recipient_pk, enc, ct)` | Wraps another sealer's output; the sealer must use `INFO`, `AAD` and `PLAINTEXT` |
| `msg.write_new(dir) -> PathBuf` | Writes `<os>-<sealer>-to-<recipient>-<enc>.xos.json` (first 4 bytes of each key's SHA-256); never overwrites |
| `xos::read_dir(dir)` | Every `*.xos.json` in `dir`, sorted, each parsed or with its `FormatError` |
| `msg.open_with(&chip_key) -> Result<(), OpenError<E>>` | Refuses (`NotForThisKey`) without calling the chip if the key's pinned public key is not `recipient_public_key`; else `external_z::open_with`, then the plaintext check |
| `msg.plaintext_matches(opened)` | The plaintext check on its own: SHA-256 of `opened` equals `plaintext_sha256` |
| `msg.tampered()` | A copy with one ciphertext bit flipped. Its `open_with` must give `Open(Hpke(OpenFailed))`: the negative control for each cell |

`tests/xos.rs` checks the round trip through a file and a directory, the tampered copy, a wrong key, an off-curve `enc` in a file (refused before the key agreement), a sealer that used another plaintext or `info`, and each field edited in turn. A software key stands in for the chip; no other machine was involved.

## Crate choice: `hpke` (rozbb) `=0.15.1`, not `hpke-rs`

Both crates' sources were downloaded from crates.io and read (`hpke-0.15.2.crate`, then `hpke-0.15.1` from the cargo registry; `hpke-rs-0.8.1`, `hpke-rs-crypto-0.8.0`, `hpke-rs-rust-crypto-0.8.0`).

| Criterion | `hpke` 0.15.1 | `hpke-rs` 0.8.1 + RustCrypto backend | Source |
|---|---|---|---|
| How the suite is chosen | Type parameters, fixed at compile time | Runtime algorithm IDs (`Hpke::new(mode, kem, kdf, aead)`) | `hpke/src/lib.rs`; `hpke-rs/src/lib.rs` |
| `enc` / public key parsing | Exactly 65 bytes, then `p256::PublicKey::from_sec1_bytes` | No length check: `dh_kem::deserialize` is the identity, then `from_sec1_bytes`, which also accepts 33-byte compressed points (test `enc_in_non_canonical_encodings_fails_everywhere` asserts `p256` accepts them). RFC 9180 7.1.1 requires uncompressed | `hpke/src/dhkex/ecdh_nistp.rs`; `hpke-rs/src/dh_kem.rs`, `hpke-rs-rust-crypto/src/lib.rs` |
| Public API for external Z | None stable. `Kdf::extract_and_expand`, `Kdf::combine_secrets` and `kem::SharedSecret` exist but are `#[doc(hidden)]` | `Hpke::key_schedule(shared_secret, info, psk, psk_id)` is public; DHKEM ExtractAndExpand is private | `hpke/src/kdf.rs`; `hpke-rs/src/lib.rs`, `src/dh_kem.rs` |
| DeriveKeyPair public | `Kem::derive_keypair` | `Hpke::derive_key_pair` | both |
| Randomness | OS generator (`getrandom` 0.4) directly | ChaCha20 PRNG seeded from the OS (`rand_chacha`) | `hpke/src/kem.rs`; `hpke-rs-rust-crypto/src/lib.rs` |
| RustSec advisories | None (`crates/hpke` absent from advisory-db, checked 2026-11-26) | RUSTSEC-2026-0069 (export length encoding), -0070 (panic on export-only context), -0071 (nonce reuse after 2³² messages: `u32` sequence wrap). All patched in ≥ 0.6.0 | github.com/rustsec/advisory-db |
| Audit | README: no paid audit; Cloudflare did an internal review of v0.8 | No audit statement found in the crate's files [unverified whether one exists] | `hpke/README.md`; `hpke-rs/Readme.md` |
| Licence | MIT or Apache-2.0 | MPL-2.0 | Cargo.toml |
| Extra dependencies | `nistp` feature pulls `p384` and `p521` too | Always pulls `libcrux-sha3 =0.0.12` and `log`; the backend pulls `k256`, `p384`, `x25519-dalek`, `aes-gcm` | crates.io index |
| Release age on 2026-11-26 | 0.15.1: 29 days. 0.15.2 (today) only adds X-Wing; `diff -r` shows the DHKEM, NIST-P and KDF files are identical | 0.8.1: 7 days | crates.io API; local `diff -r` |

Decision: **`hpke` `=0.15.1`**. It enforces the RFC encoding on input, cannot be switched to another suite at run time (plan section 3, rule 3), has no advisory history, and uses the same RustCrypto primitives (`hkdf`, `sha2`, `chacha20poly1305`, `p256`) that our composition uses. Pinned to 0.15.1 instead of 0.15.2 because 0.15.2 was published today, and nothing in it touches ARG-S1.

The cost is that `hpke-rs` would have made our composition smaller: only the KEM step, about 15 lines. With `hpke` we also re-implement the base-mode key schedule. That part is fixed by the RFC vectors (`secret`, `key_schedule_context`, `key`, `base_nonce` are all compared) and by the differential round trips. For M1 there are two alternatives worth considering: call `hpke`'s `#[doc(hidden)]` `Kdf::combine_secrets` under an exact pin, or ask upstream for a public "decapsulate from DH output" API.

## Our composition (needs external review)

`src/external_z.rs`, functions `labeled_extract`, `labeled_expand`, `kem_shared_secret`, `key_schedule_base` and `open_with_z`: 84 lines of code plus constants. It composes HKDF-SHA256 (`hkdf` 0.13.0 over `sha2` 0.11.1) and ChaCha20Poly1305 (`chacha20poly1305` 0.11.0), following RFC 9180 (https://www.rfc-editor.org/rfc/rfc9180.txt, read 2026-11-26):

1. Validate `enc` and pkRm: 65 bytes, tag `0x04`, on the curve (RFC 9180 7.1.4 partial validation). Z itself cannot be the point at infinity: `enc` is a valid non-identity point and the chip's scalar is non-zero on a prime-order curve, the same argument as in `hpke/src/dhkex/ecdh_nistp.rs`.
2. `eae_prk = LabeledExtract("", "eae_prk", Z)` with suite_id `"KEM" ‖ 0x0010` (4.1).
3. `shared_secret = LabeledExpand(eae_prk, "shared_secret", enc ‖ pkRm, 32)` (4.1).
4. `psk_id_hash = LabeledExtract("", "psk_id_hash", "")`, `info_hash = LabeledExtract("", "info_hash", info)`, `key_schedule_context = 0x00 ‖ psk_id_hash ‖ info_hash`, with suite_id `"HPKE" ‖ 0x0010 ‖ 0x0001 ‖ 0x0003` (5.1).
5. `secret = LabeledExtract(shared_secret, "secret", "")`; `key = LabeledExpand(secret, "key", ctx, 32)`; `base_nonce = LabeledExpand(secret, "base_nonce", ctx, 12)` (5.1).
6. ChaCha20Poly1305 open with `nonce = base_nonce` (sequence number 0, 5.2).

Scope limits the reviewers should know:
- Single-shot only, so **one message per `enc`**. The spec must say every HPKE wrap is a separate seal. The test `external_z_refuses_later_sequence_numbers` shows that messages 1 to 256 of a context do not open.
- No exporter secret and no export interface.
- Zeroization is best effort. Z, PRKs, `secret`, `key` and the plaintext are in `Zeroizing` buffers. `sha2`'s `zeroize` feature wipes hash states, and therefore HMAC states, on drop. Some copies are not wiped: the `Nonce` value, a `FieldBytes` temporary in `SoftwareKeyAgreement::from_private_key`, and the Poly1305 state, which holds the message's one-time Poly1305 key (r, s). `chacha20poly1305` 0.11.0 wipes its temporary copy of that key, but its `zeroize` feature forwards only to `chacha20`, not to `poly1305` (`chacha20poly1305-0.11.0/Cargo.toml`, `src/cipher.rs`), and nothing in the tree enables `poly1305`'s `zeroize` feature (`cargo tree -p arg-spike-hpke-core -e features -i poly1305` lists only `default`, 2026-12-08), so `Poly1305`'s `Drop` (`poly1305-0.9.1/src/lib.rs`) does not wipe it. The key authenticates this one message only. Finding 9 has the fix for M1.
- Constant-time behaviour is inherited from `hkdf`, `sha2` and `chacha20poly1305` [unverified: tag comparison not read].

## Test vectors

`tests/fixtures/rfc9180-p256-hkdfsha256-base.json` holds the two entries with mode 0, kem_id 16, kdf_id 1 and aead_id 1 or 3, copied verbatim with a `_comment` field:

- Source: https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json. This is the commit RFC 9180 cites as [TestVectors]. It is byte-identical to `master` (`b1f7cb0c…`, `git ls-remote` on 2026-11-26).
- SHA-256 of the full source file: `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6` (5,892,257 bytes).
- SHA-256 of the fixture: `1a47961ee327e6116d112e690622b32f81ecfd53542b23a725aa16208faf2d6b`.
- Cross-checked against the RFC text. For each vector, 24 fields (keys, enc, shared_secret, key_schedule_context, secret, key, base_nonce, exporter_secret, the first two encryptions and the three exports) all appear verbatim in RFC 9180 A.3.1 and A.5.1. Script output: `aead 1 fields checked: 24 missing from RFC text: []`, `aead 3 fields checked: 24 missing from RFC text: []`.
- The external-Z path computes Z in software from `skRm` and `enc`. The test also checks that Z equals x(skE · pkR), computed from the sender side.
- A.5.1's Z starts with `0xa6`, so it never exercises a short TPM x-coordinate. `external_z_opens_when_z_has_a_leading_zero_byte` adds a second sender to the A.5.1 recipient with ikmE = 31 zero bytes ‖ `0x89` (the first ikmE of that form whose Z starts with `0x00`): enc `046416ff…050921`, Z `005e32da6dbc20c748f79048862bd1743814311a9086cbeed33f30de253abd46`. Both were computed independently of this crate, with a pure-Python P-256 and RFC 9180 DeriveKeyPair that also reproduce A.5.1's skRm, pkRm and enc (2026-12-08), and are pinned in the test. The 31-byte x left-padded with `be_bytes_to_32` opens; right-padded, it fails.

ECDSA known answers come from RFC 6979 A.2.5 (https://www.rfc-editor.org/rfc/rfc6979.txt, SHA-256 `456e8f17…a7d701`). With SHA-256, message "sample" has s = `F7CB…` (high-S) and "test" has s = `019F…` (low-S). The low-S boundary values, (n-1)/2 = `7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8` (low, as in docs/spec/00-overview.md 3.5), (n+1)/2 (high, normalizes to (n-1)/2) and n-1 (high, normalizes to 1), were computed with Python integers and are re-checked in the test by independent big-endian subtraction. DER negatives include `r = n`, `s = n` and `s = 2^256 - 1`.

## Results on this machine (2026-12-08)

MacBook Pro M1, macOS 26.3 (25D125), arm64, cargo 1.100.0, rustc 1.100.0. Re-run after the changes of 2026-12-08; the first run (2026-11-26) had 42 tests.

```text
$ cargo test -p arg-spike-hpke-core -j 4 -- --nocapture
     Running unittests src/lib.rs
test external_z::tests::suite_ids_match_rfc_encoding ... ok
test xos::tests::fixed_values ... ok
test tests::be_bytes_to_32_left_pads_and_refuses_longer_buffers ... ok
test external_z::tests::key_schedule_matches_chacha_vector ... ok
test external_z::tests::kem_shared_secret_matches_vectors_for_both_aeads ... ok
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running tests/ecdsa.rs
test der_rejects_non_der_inputs ... ok
test low_s_signature_verifies_and_normalize_leaves_it_alone ... ok
test der_conversion_matches_hand_built_encodings ... ok
test low_s_boundary ... ok
test rs_from_components_pads_and_checks_range ... ok
test rfc6979_key_pair_is_consistent ... ok
test p256_signer_does_not_normalize ... ok
test high_s_signature_is_rejected_then_normalized_and_accepted ... ok
test wrong_message_key_or_encoding_is_rejected ... ok
high-S signatures from the p256 signer: 62 of 128
test random_signatures_need_normalization_about_half_the_time ... ok
test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.15s
     Running tests/negative.rs
test invalid_private_keys_are_refused ... ok
test external_z_key_agreement_reporting_wrong_public_key_fails ... ok
test external_z_wrong_recipient_public_key_fails ... ok
test external_z_enc_mismatch_with_z_fails ... ok
test info_and_aad_swapped_fails_everywhere ... ok
test seal_refuses_invalid_recipient_keys ... ok
test open_with_never_reaches_the_chip_with_an_invalid_enc ... ok
test untampered_base_case_opens_on_all_paths ... ok
test enc_replaced_by_other_valid_point_fails_everywhere ... ok
test wrong_z_or_wrong_private_key_fails ... ok
test tampered_enc_off_curve_fails_everywhere ... ok
test enc_in_non_canonical_encodings_fails_everywhere ... ok
test tampered_info_fails_everywhere ... ok
test tampered_ciphertext_fails_everywhere ... ok
test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.09s
     Running tests/roundtrip.rs
test seal_uses_a_fresh_ephemeral_key_each_time ... ok
test derived_key_pair_round_trips ... ok
test empty_and_large_info_and_aad ... ok
test plaintext_sizes ... ok
test many_random_keys ... ok
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.17s
     Running tests/vectors.rs
test derive_key_pair_refuses_short_ikm ... ok
test external_z_opens_first_encryption_chacha ... ok
test external_z_rejects_aes_vector_ciphertext ... ok
test external_z_open_with_key_agreement_trait_chacha ... ok
test derive_key_pair_matches_ikm_r_and_ikm_e ... ok
test external_z_opens_when_z_has_a_leading_zero_byte ... ok
test library_open_first_encryption_chacha ... ok
test library_full_context_aes128gcm_257_messages_and_exports ... ok
test library_seal_is_deterministic_given_ikm_e_chacha ... ok
test software_z_is_symmetric ... ok
test external_z_refuses_later_sequence_numbers ... ok
test library_full_context_chacha_257_messages_and_exports ... ok
test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.06s
     Running tests/xos.rs
test plaintext_check ... ok
test seal_write_read_open_round_trip ... ok
test every_field_is_checked ... ok
test tampered_copy_and_wrong_key_are_refused ... ok
test external_sealer_round_trip_and_checks ... ok
test write_new_and_read_dir ... ok
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s
   Doc-tests arg_spike_hpke_core
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

That is 52 tests, all passing; the output above is trimmed of blank and "running N tests" lines and of the build lines. Every cargo command in this section was run with `--offline` added (all dependencies were already in the local cargo cache).

```text
$ cargo fmt -p arg-spike-hpke-core --check          # no output, exit 0
$ cargo clippy -j 4 -p arg-spike-hpke-core --all-targets -- -D warnings
    Finished `dev` profile [unoptimized] target(s) in 0.40s
$ cargo check  -j 4 -p arg-spike-hpke-core --all-targets --target x86_64-pc-windows-msvc
    Finished `dev` profile [unoptimized] target(s) in 1.03s
$ cargo clippy -j 4 -p arg-spike-hpke-core --all-targets --target x86_64-pc-windows-msvc -- -D warnings
    Finished `dev` profile [unoptimized] target(s) in 0.40s
$ cargo check  -j 4 -p arg-spike-hpke-core --all-targets --target x86_64-unknown-linux-gnu
    Finished `dev` profile [unoptimized] target(s) in 0.93s
$ cargo clippy -j 4 -p arg-spike-hpke-core --all-targets --target x86_64-unknown-linux-gnu -- -D warnings
    Finished `dev` profile [unoptimized] target(s) in 0.38s
$ cargo test -j 4 --workspace                        # all "test result: ok", exit 0 (macos-se SE tests skipped: no ARG_TEST_SE)
$ cargo clippy -j 4 --workspace --all-targets -- -D warnings          # Finished, exit 0
```

The Windows and Linux lines prove type-checking only. Nothing was linked or run on those systems.

Mutation check (re-run 2026-12-08). Each bug was put into the source by a script, then `cargo test -p arg-spike-hpke-core --no-fail-fast` was run and the original file restored (`cmp` confirmed it was identical afterwards):

| Deliberate bug | Tests failing (of 52) |
|---|---|
| `kem_context = pkRm ‖ enc` (order swapped) | 13 |
| Label `eae_prk` misspelt | 13 |
| Mode byte `0x01` instead of `0x00` | 13 |
| AEAD id `0x0001` in the HPKE suite_id | 14 |
| `secret` extract with salt and IKM swapped | 13 |
| `validate_public_key(enc)` removed from `open_with` (65-byte length check only) | 4 |
| `be_bytes_to_32` pads on the right | 3 |
| High-S check removed from `verify` | 3 |

The first five are in the composition, the sixth in `open_with`, the seventh in the TPM padding helper, the last in the low-S check. The `open_with` row is new: with the tests of 2026-11-26 (`tests/negative.rs`, `vectors.rs` and `roundtrip.rs` from the pre-fix snapshot, plus the unit tests) the same bug passed all 34 of them (run 2026-12-08), as the review had predicted.

One bug was found by the tests while writing this spike and fixed: `SoftwareKeyAgreement::from_private_key` accepted a 31-byte private key. Cause: `p256::SecretKey::from_slice` left-pads 24 to 31-byte input by design (`elliptic-curve-0.14.3/src/secret_key.rs`). The wrapper now requires exactly 32 bytes.

## Dependencies

All pinned exactly. Publish dates and yank status came from the crates.io API on 2026-11-26; then every one of the 60 resolved packages was at least 14 days old, and none was yanked. Not re-checked on 2026-12-08 except for `serde_json`, whose 1.0.157 was published 2026-12-07 (crates.io API, read 2026-12-08) and was taken one day after release because it fixes three advisories.

| Crate | Version | Why |
|---|---|---|
| `hpke` | =0.15.1 (2026-10-28) | HPKE seal/open and DeriveKeyPair (choice above). Features: `nistp`, `chacha`, `alloc`, `getrandom` |
| `hkdf` | =0.13.0 (2026-03-30) | HKDF-SHA256 for the external-Z composition; the same version `hpke` uses |
| `sha2` | =0.11.1 (2026-10-12) | SHA-256. `zeroize` feature wipes hash states. 0.11.2 (2026-11-25) not taken: one day old |
| `chacha20poly1305` | =0.11.0 (2026-06-28) | The ARG-S1 AEAD for the composition. Plan 3.7: RustCrypto `chacha20poly1305`, NCC-audited [unverified here] |
| `p256` | =0.14.0 (2026-07-03) | Point validation, software ECDH, ECDSA verify. Already in the tree through `hpke` |
| `ecdsa` | =0.17.0 (2026-07-02) | Same crate `p256` uses; listed only to enable its `der` feature |
| `zeroize` | =1.9.1 (2026-10-06) | `Zeroizing` buffers. 1.9.2 (2026-11-17) not taken: nine days old |
| `serde_json` | =1.0.157 (2026-12-07) | The cross-OS sealed-message file (`xos`) and the vector fixture in tests; `serde_json::Value` only, no derive macros, only the `std` feature. A normal dependency since 2026-12-08 (before, a dev-dependency). Was =1.0.154 (2026-10-11), which is affected by RUSTSEC-2026-0649, -0650 and -0659 (all dated 2026-12-06, after this README's first check). This crate used none of the affected code: -0649 and -0650 are in `RawValue` handling, behind the `raw_value` feature, and -0659 needs a map with `bool` keys |

Advisories checked in github.com/rustsec/advisory-db on 2026-11-26:

- `hpke` changelog 0.15.0 mentions RUSTSEC-2026-0387 (`crypto-bigint`, patched ≥ 0.7.6) and RUSTSEC-2026-0385 (`ctutils`, patched ≥ 0.4.4). The tree resolves `crypto-bigint` 0.7.11 and `ctutils` 0.4.8.
- Old advisories exist for `chacha20` (2019), `sha2` (2021) and `aes-gcm` (2023). All are patched in far older versions than ours.
- There are no advisories for `hpke`, `p256`, `ecdsa`, `elliptic-curve`, `hkdf`, `hmac`, `poly1305`, `zeroize` or `getrandom`.

Re-checked on 2026-12-08 with `cargo deny --locked --workspace --config deny.toml check --show-stats -A license-exception-not-encountered` on the root workspace (advisory-db `35cac1c`), after the `serde_json` bump: `advisories ok`, exit 0. `cargo vet check --locked --store-path supply-chain` passes; `serde_json` 1.0.157 is covered by the store's exemption for 1.0.149 plus Mozilla's imported delta audits 1.0.149 → 1.0.150 → 1.0.157 (`cargo vet explain-audit serde_json 1.0.157`).

## Findings and open questions

1. **Plan 3.1 and 3.7 expect P-256 from AWS-LC (`aws-lc-rs`), but HPKE here uses RustCrypto's `p256`.** Neither HPKE crate uses AWS-LC; `hpke-rs`'s other backend is libcrux. Either accept RustCrypto `p256` for HPKE, or find or build HPKE over `aws-lc-rs` [unverified whether `aws-lc-rs` exposes HPKE]. This needs a decision before M1.
2. **Low-S is not automatic anywhere we looked.** `p256` 0.14.0 sets `NORMALIZE_S = false` (`p256-0.14.0/src/ecdsa.rs`): its signer emits high-S about half the time (62 of 128 here) and its verifier accepts high-S. The spec must require low-S and every signer must normalize. The Secure Enclave also emits high-S (spikes/macos-se/README.md, finding 7); TPM behaviour is [unverified].
3. **One HPKE message per `enc`.** The external-Z path opens only sequence number 0. The spec should state this, which matches the plan's "one seal per wrap".
4. `p256::SecretKey::from_slice` and `p256::PublicKey::from_sec1_bytes` are lenient: they accept short scalars and compressed points. Wrappers must enforce the fixed RFC encodings, as this crate does.
5. `hpke-rs` 0.8.1 with the RustCrypto backend appears to accept a compressed `enc`. This comes from reading its source and checking `p256`'s behaviour; it was not run against `hpke-rs`. Worth reporting upstream if confirmed.
6. The external-Z composition and the use of chip-side ECDH are the second item on the plan's external-review list (3.7). This README's "Our composition" section is the review packet.
7. Not done here: Wycheproof ECDH and ECDSA vectors (plan section 9 lists them for M1), fuzzing, and constant-time review.
8. **For M1, make the type system enforce the `enc` check.** `KeyAgreement::ecdh_z` takes a raw `&[u8; 65]`, so any caller can reach a chip with an unvalidated point; only `open_with` validates, and the macOS spike's `SeKeyAgreement::ecdh_z` forwards the peer unchecked and relies on it. M1 should give `ecdh_z` a `ValidatedPoint` newtype whose only constructor is `validate_public_key`, which is what spec 07 3.2.2 step 1 asks for.
9. **For M1, wipe the Poly1305 state.** Declare `poly1305 = { version = "=0.9.1", default-features = false, features = ["zeroize"] }` so the feature unifies with `chacha20poly1305`'s copy, and add a `cargo tree -e features -i poly1305` check to CI. Not done in this spike: it would change the lockfile for a throwaway crate.

## What remains to be run elsewhere

| Item | Where |
|---|---|
| Runtime tests on Windows and Linux (only type-checked here) | A Windows 11 machine and a Linux machine with `cargo test -p arg-spike-hpke-core` |
| `KeyAgreement` implemented over the TPM (`TPM2_ECDH_ZGen`) and checked against `SoftwareKeyAgreement` and `hpke_suite::seal` | Linux TPM spike, Windows TPM spike |
| CNG ECDH with `BCRYPT_KDF_RAW_SECRET` (byte reversal) on the Platform Crypto Provider | Windows spike, on real TPM hardware |
| Secure Enclave ECDH returning Z, and CryptoKit HPKE interop with this crate | Done by the macOS spike on this Mac (spikes/macos-se/README.md, finding 14) |
| Cross-OS matrix: seal on one OS, open inside the chip on each other | The file format and the seal, open and check functions are here (`xos`). The probes' commands and the procedure (docs/m0/manual-tests.md) come with the chip spikes; the matrix itself needs the three machines |
| External review of `src/external_z.rs` | Before formats freeze (plan section 9) |
