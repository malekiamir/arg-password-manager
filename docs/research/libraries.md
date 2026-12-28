# Library choices for plan section 3.7 (M0 research)

Milestone M0, research task "libraries". It checks every library named in `docs/PLAN.md` section 3.7 against cipher suite ARG-S1 (`docs/DECISIONS.md`) and recommends exact pins. It builds on, and checks, the finished hpke-core spike (`spikes/hpke-core/README.md`).

- **Researched:** 2026-11-28 on the development Mac (MacBook Pro M1, macOS 26.3, Rust 1.100.0, Swift 6.2.3). The task asked for sources "accessed 2026-11-26"; every source below was in fact read on **2026-11-28**, and that is the date that applies.
- **Corrected:** 2026-12-08, M0 review fix round 1. Facts added then carry "(read 2026-12-08)" and rest on sources read that day: S7, S8, S10 and S24 read as text, and S31 to S35.
- **Verified** means a source file, document or advisory was read on that date, or a program was run here and its output is quoted. Source IDs such as (S2) point to section 18. Anything else is marked [unverified].
- **Verdicts** on claims: confirmed, refuted, corrected (the correct value is given) or unclear.

## 1. Summary

| # | Need (plan 3.7) | Recommended crate and exact pin | Audit status | Confidence |
|---|---|---|---|---|
| 1 | Password login (OPAQUE, RFC 9807) | `opaque-ke =5.0.0-pre.0`, with `voprf =0.6.0-pre.2`, `argon2 =0.6.0` and `p256 =0.14.0` pinned in Arg's own manifest (`opaque-ke` declares caret ranges, and `p256` only as a dev-dependency). Fallback `=4.0.1` with a recorded advisory exception | NCC Group, 2021, on v0.5.0 (OPAQUE Draft 03, Ristretto255, scrypt; fixes in v1.2.0). No targeted audit since; 7ASecurity (2023) examined 3.0.0-pre.4 through a wrapper | Medium (pre-release) |
| 2 | Authenticated encryption (XChaCha20-Poly1305) | `chacha20poly1305 =0.11.0`, type `XChaCha20Poly1305` | NCC Group, report February 2020, the 0.3.x era. Nothing since | High |
| 3 | P-256, HKDF, SHA-2 in software | RustCrypto `p256 =0.14.0`, `ecdsa =0.17.0`, `hkdf =0.13.0`, `sha2 =0.11.1`, with `crypto-bigint` locked at 0.7.9 or later (0.7.6 to 0.7.8 are yanked). `aws-lc-rs =1.19.0` stays only under rustls and tough, and as a test oracle | `p256` and `ecdsa` were never independently audited (their READMEs say so). AWS-LC has FIPS 140-3 certificates, which are not an audit of `aws-lc-rs` | Medium |
| 4 | HPKE (RFC 9180) | `hpke =0.15.1` for software seal and open, plus the spike's external-Z composition for every chip open. CryptoKit HPKE only as an interop check | No paid audit. Cloudflare did an internal review of v0.8 | Medium-high |
| 5 | TPM on Linux | `tss-esapi =7.7.0` (`tss-esapi-sys =0.6.0`, system tpm2-tss 2.4.6 or later) | None found | Medium |
| 6 | TPM on Windows | `windows =0.62.2` with features `Win32_Security_Cryptography` and `Win32_System_TpmBaseServices` | Not applicable (Microsoft's generated bindings) | Medium (ECDH on the Platform Crypto Provider is still open) |
| 7 | Secure Enclave bridge | Two options that exclude each other (section 9, decision 7 in section 17.2). Recommended, the blob option: a small Swift shim over CryptoKit, keys kept as `dataRepresentation` blobs, no provisioning profile. The keychain option: `security-framework =3.7.0` from Rust, keys in the data-protection keychain, which needs an entitlement and a provisioning profile | None found | Medium |
| 8 | Local database | `rusqlite =0.42.0`, `libsqlite3-sys =0.40.0` with feature `bundled-sqlcipher` (SQLCipher 4.20.0 on SQLite 3.54.1); crypto provider per system is decision 5. Not `bundled-sqlcipher-vendored-openssl`, which builds the unsupported OpenSSL 3.6.3. Move to `rusqlite 0.43.0` once it has aged 14 days (on 2026-11-29) | No public SQLCipher audit found | Medium |
| 9 | TLS | `rustls =0.23.46` with `aws-lc-rs =1.19.0` (`aws-lc-sys =0.47.0`), `rustls-webpki =0.103.17` | Cure53, 2020, on rustls 0.16-era with *ring*. Nothing since | High |
| 10 | App-to-extension channel (Noise) | `snow =0.10.3`, eligible under the 14-day rule from 2026-12-15 (0.10.0 and 0.10.1 are affected by RUSTSEC-2026-0626); standard Noise names with Curve25519 (the suite needs a decision) | Trail of Bits for 1Password: commit reviewed January 2024, report dated 2024-03-29, published 2026-06; 10 findings, 8 resolved by v0.10.0, two open | Medium |
| 11 | Memory handling | `zeroize =1.9.1`, `secrecy =0.10.3`, `subtle =2.6.1` | None found | High |
| 12 | Randomness | `getrandom =0.4.3` (feature `wasm_js` in the extension build only) | None found | High |
| 13 | Update verification (TUF) | `tough =0.24.0` | None. Three CVEs fixed in 0.22.0 (April 2026) | Medium |
| 14 | Encoding of signed statements | No CBOR crate. The fixed-schema, length-prefixed Arg encoding already chosen in `docs/spec/00-overview.md` section 4, written by hand or with `tls_codec =0.5.0`. If CBOR is ever needed: `dcbor =0.25.2` | None | High |

Answers to the three questions the spikes and the spec depend on:

1. **HPKE with the private key in hardware.** No Rust HPKE crate takes a caller-supplied Z for DHKEM(P-256) through a stable public API (section 6.3). The smallest clean composition is ExtractAndExpand over Z plus the base-mode key schedule, which the spike already wrote and tested against RFC 9180 (section 6.4). DeriveKeyPair (RFC 9180 section 7.1.3) is public in `hpke` and `hpke-rs`, and absent from rustls and `aws-lc-rs` (section 6.5). CryptoKit opens HPKE with a Secure Enclave key directly, but only on macOS 14 and later (section 6.6).
2. **ECDSA malleability.** No library or chip we would use normalizes to low-S, and every verifier we checked accepts high-S (section 7). Measured here: CryptoKit gave high-S in 28 of 64 software signatures and 37 of 64 Secure Enclave signatures, and accepted the `(r, n − s)` twin of all 128. Low-S has to be enforced by Arg's own code, as spec 00 section 3.5 already says.
3. **Deterministic serialization.** Of the CBOR crates checked, only `dcbor` promises RFC 8949 section 4.2.1 output and rejects non-deterministic input. `minicbor`, `ciborium` and `cbor4ii` promise neither (section 16). This supports the fixed-schema encoding the spec chose.

The open question from the spike: neither `aws-lc-rs` nor AWS-LC offers HPKE with DHKEM(P-256), and `aws-lc-rs` cannot supply the OPRF that OPAQUE needs. Recommendation: use RustCrypto for all protocol cryptography and keep `aws-lc-rs` under TLS only (section 5.4).

## 2. Method and terms

### 2.1 What was read and run

1. Version, publish date, licence, declared MSRV and download counts for every crate, from the crates.io API (S1).
2. The source of every recommended crate, downloaded as the published `.crate` archive and read locally (S2). File and line references below are into those archives.
3. A snapshot of the RustSec advisory database, `main` branch, downloaded 2026-11-28 (S3).
4. Primary documents: RFC 9180, RFC 9807 and RFC 8949 (S4 to S6), vendor documentation, audit announcements and the CryptoKit interface file in the installed SDK (S11).
5. Three runs on this Mac: the hpke-core spike tests, re-run in a separate target directory (S14); a Swift program measuring ECDSA high-S and testing Secure Enclave HPKE (S12); a Rust program configuring `opaque-ke` for ARG-S1 (S13). Appendix A has what each one does.

Not done: reading repository commit history (maintenance is judged by releases), building anything for Windows or Linux, or touching a TPM.

### 2.2 Terms

- **MSRV:** minimum supported Rust version, the `rust-version` field a crate declares. Every recommended crate declares 1.95 or lower, or nothing, so none conflicts with Rust 1.100 (decision E-02).
- **Pin:** an exact `=x.y.z` requirement in `Cargo.toml`.
- **Cooling-off:** as in the hpke-core spike, a release is pinned only once it is at least 14 days old. On 2026-11-28 that means published on or before 2026-11-14. No recommended version is yanked.
- **Audit:** a third-party review with a public report. An internal review or a FIPS validation is listed but is not called an audit.
- **Z:** the ECDH shared secret, the 32-byte big-endian x-coordinate of `sk · P`. **enc:** the sender's 65-byte ephemeral public key in HPKE. **pkRm:** the recipient public key in the same encoding.
- **Low-S:** an ECDSA signature whose `s ≤ (n − 1)/2`, where n is the P-256 group order. `(r, n − s)` is a second valid signature on the same message.

## 3. Password login: OPAQUE

### 3.1 Facts

| Item | `opaque-ke` 4.0.1 | `opaque-ke` 5.0.0-pre.0 | Source |
|---|---|---|---|
| Published | 2025-11-03 | 2026-11-13 (15 days before research) | S1 |
| Activity | 4.0.0 and 4.0.1 in late 2025; pre-releases 4.1.0-pre.0 to pre.2 and 5.0.0-pre.0 since. Two releases in 2026. Maintainer publishes from Meta's `facebook/opaque-ke` | | S1 |
| MSRV | 1.85 | 1.88 | S1 |
| Licence | Apache-2.0 OR MIT (`voprf`: MIT) | same | S1 |
| RustCrypto generation | `elliptic-curve ^0.13`, `voprf ^0.5`, `hkdf ^0.12`, `argon2 ^0.5`, `rand ^0.8`, `getrandom ^0.2` | `elliptic-curve ^0.14.3`, `voprf ^0.6.0-pre.2`, `hkdf ^0.13`, `argon2 ^0.6`, `rand ^0.10` | S1 dependency lists |
| Advisory exposure | `elliptic-curve 0.13` depends on `crypto-bigint ^0.5`. RUSTSEC-2026-0387 (timing variability in operations meant to be constant time) lists `patched = [">= 0.7.6"]` and no unaffected range, so `cargo audit` flags every 0.5.x | Changelog: "Migrated to the RustCrypto 0.14 dependencies (fixes RUSTSEC-2026-0387)" | S1, S3, S2 `opaque-ke-5.0.0-pre.0/CHANGELOG.md` |
| Shares `p256` with `hpke 0.15` | No: 0.13 and 0.14 would both be in the tree | Yes: `p256 0.14.0` | S1 |

### 3.2 Audit

| Item | Value | Source |
|---|---|---|
| Auditor | NCC Group, sponsored by WhatsApp | S7, README |
| Dates | Engagement June 2021; report v1.3 dated 2021-12-10; public post 2021-12-13 | S7 |
| Version audited | Release `v0.5.0` (2021-03-02), which implements OPAQUE Draft 03 (draft-irtf-cfrg-opaque-03); re-test on v1.2.0 (Draft 05). README: "The audit found issues in release v0.5.0, and the fixes were subsequently incorporated into release v1.2.0" (2021-10-07) | S7 (read 2026-12-08), S2 `opaque-ke-4.0.1/README.md` lines 32–37, S1 |
| Effort and findings | Two consultants, 15 days over 2 weeks. 8 findings, all fixed: 2 High (004, insufficient input validation in OPRF group-element deserialization; 010, the server can reflect the OPRF value and force a non-randomized password), 4 Low, 2 Informational (one is a zero blinding scalar) | S7 (read 2026-12-08) |
| Ciphersuites in scope | "The default (and only supported) configuration of opaque-ke uses the Ristretto Group and SHA-512". The slow hash was scrypt; Argon2 support was "not part of the v0.5.0 release targeted by this review". v0.5.0 depends on neither `p256` nor `voprf`, and `voprf` was first published 2021-08-19, after the engagement. So the audit says nothing about P-256 hash-to-curve, the `voprf` crate, the RFC 9807 message flow or the Argon2 KSF, all of which ARG-S1 runs | S7 (read 2026-12-08), S1 |
| Changed since | Four major versions: RFC 9807 sync (4.0.0, "no core protocol changes"), SIGMA-I and `TripleDhKem` key exchanges, a server state machine for remote keys, the RustCrypto 0.14 migration (5.0.0-pre.0). No targeted audit of any of it | S2 changelog |
| Other report | 7ASecurity "OPA-01 - Opaque", funded by the Open Technology Fund, October and November 2023: a review of `serenity-kit/opaque`, a JavaScript wrapper around opaque-ke, including its P-256 package. It says "The implementation of opaque-ke was examined, and a thorough analysis of the previous audit revealed no additional concerns". The report does not name the opaque-ke version; the wrapper's `Cargo.toml` at the time pinned `opaque-ke 3.0.0-pre.4` with `argon2` and optional `p256 0.13` [from the repository, not the report]. A wrapper engagement, not a targeted audit of ARG-S1's configuration | S10 (read 2026-12-08) |

### 3.3 Fit with ARG-S1

ARG-S1 needs OPRF P256-SHA256, 3DH over P-256 with SHA-256, and Argon2id m = 64 MiB, t = 3, p = 4 as the key-stretching function (KSF).

| Question | Verdict | Evidence |
|---|---|---|
| OPRF P256-SHA256 | Confirmed | `type OprfCs = p256::NistP256` (doc examples, `opaque-ke-*/src/lib.rs`). `voprf` implements its `CipherSuite` for any `VoprfParameters` group (`voprf-0.5.0/src/ciphersuite.rs` line 37). Needs `p256` feature `oprf` (0.14) or `hash2curve` + `voprf` (0.13) |
| 3DH over P-256 | Confirmed | `type KeyExchange = TripleDh<p256::NistP256, sha2::Sha256>` (`src/key_exchange/tripledh.rs` line 55) |
| Argon2id with custom parameters | Confirmed, with a trap | Feature `argon2` implements `Ksf` for `argon2::Argon2` (`src/ksf.rs` lines 32–41). Custom parameters are passed per call as `ksf: Option<&CS::Ksf>` in `ClientRegistrationFinishParameters` and `ClientLoginFinishParameters` (`src/opaque.rs` lines 840, 910). **If `None` is passed, `CS::Ksf::default()` is used** (`get_password_derived_key`, `src/opaque.rs` lines 1009–1020), and `Argon2::default()` is m = 19,456 KiB, t = 2, p = 1 (`argon2-0.6.0/src/params.rs` lines 48–67) |
| Salt | Matches RFC 9807 | The `Argon2` KSF uses a zero salt of `RECOMMENDED_SALT_LEN` = 16 bytes (`ksf.rs` line 35; `argon2-0.6.0/src/lib.rs` line 182), as in RFC 9807 section 7's `Argon2id(S = zeroes(16), ...)` |
| ARG-S1 costs versus RFC 9807 | Allowed | RFC 9807 section 7 recommends, "absent an application-specific profile", Argon2id with m = 2^21 KiB, t = 1, p = 4 for the P-256 configuration, and says the KSF "is determined by the application". ARG-S1's 64 MiB, t = 3, p = 4 is RFC 9106's second recommended option (S4) |
| RFC 9807 test vectors for P-256 | Exist upstream | `src/tests/test_opaque_vectors.rs` on `main` tests a `P256Sha256NoKsf` suite against the RFC 9807 vectors (S9). The published crate does not ship `src/tests` |
| OPAQUE `Context` | Supported | `ClientLoginFinishParameters.context`, `ServerLoginParameters.context`. Spec 00 section 3.1 sets `Context = EncLabel("arg/S1/opaque/context")` |

**How to configure it** (compiled and run against 5.0.0-pre.0, S13). The wrapper makes ARG-S1 the only reachable KSF, so a call site that passes `None` cannot fall back to weaker costs. It is a newtype, not cryptography:

```rust
struct ArgS1Ksf(argon2::Argon2<'static>);
impl Default for ArgS1Ksf {
    fn default() -> Self {
        let p = argon2::Params::new(64 * 1024, 3, 4, Some(32)).expect("ARG-S1 costs");
        ArgS1Ksf(argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p))
    }
}
impl opaque_ke::ksf::Ksf for ArgS1Ksf {
    fn hash<L: opaque_ke::hybrid_array::ArraySize>(&self, input: opaque_ke::hybrid_array::Array<u8, L>)
        -> Result<opaque_ke::hybrid_array::Array<u8, L>, opaque_ke::errors::InternalError> { self.0.hash(input) }
}
struct ArgS1;
impl opaque_ke::CipherSuite for ArgS1 {
    type OprfCs = p256::NistP256;
    type KeyExchange = opaque_ke::TripleDh<p256::NistP256, sha2::Sha256>;
    type Ksf = ArgS1Ksf;
}
```

In 4.0.1 the same code uses `generic_array::GenericArray<u8, L>` with `L: ArrayLength<u8>` (`opaque-ke-4.0.1/src/ksf.rs`).

Result on this Mac, release build, `argon2 0.6.0` without its `parallel` feature: registration 110 ms and login 102 ms (one Argon2id run each), and `export_key` (32 bytes) was equal at registration and login. The `argon2` crate has an optional `parallel` feature (rayon) that runs the four lanes on threads (`argon2-0.6.0/Cargo.toml`); M1 decides whether to use it when it measures unlock time on slow hardware (plan 3.2).

Server side: 4.0.0 added "remote OPRF seed support" and replaced the remote private-key trait with a state machine "facilitating async support" (`CHANGELOG.md`), which fits plan section 4's server keys in a KMS or HSM [not tested].

### 3.4 Recommendation

**`opaque-ke =5.0.0-pre.0`**, with `voprf =0.6.0-pre.2`, `argon2 =0.6.0`, `p256 =0.14.0` (features `arithmetic`, `oprf`), and the `ArgS1Ksf` wrapper above. Arg's manifest pins all four itself: `opaque-ke` declares `voprf ^0.6.0-pre.2` and `argon2 ^0.6`, so a later `voprf` pre-release could otherwise resolve, and lists `p256` only as a dev-dependency (S2 `opaque-ke-5.0.0-pre.0/Cargo.toml`). Reasons: no advisory in its tree, one `p256` version shared with `hpke`, and the wire protocol (RFC 9807) is the same as 4.0.1's. Risks: it is a pre-release whose API may change before 5.0.0, and it is newer than any audit. Fallback: `=4.0.1` with a `cargo-deny` exception for RUSTSEC-2026-0387 and a second RustCrypto 0.13 stack. Alternatives: no other Rust implementation of RFC 9807 was evaluated.

## 4. Authenticated encryption: XChaCha20-Poly1305

### 4.1 Facts

| Item | Value | Source |
|---|---|---|
| Latest | `chacha20poly1305` 0.11.0, 2026-06-28 (after release candidates since May 2025) | S1 |
| Activity | Two releases in 2026; RustCrypto AEADs repository | S1 |
| MSRV, licence | 1.85; Apache-2.0 OR MIT | S1 |
| XChaCha20-Poly1305 exposed | Yes: `XChaCha20Poly1305`, "ChaCha20Poly1305 variant with an extended 192-bit (24-byte) nonce" | S2 `chacha20poly1305-0.11.0/src/lib.rs` line 14 |
| Advisories | None for `chacha20poly1305` or `poly1305`; one for `chacha20` from 2019, long patched | S3 |
| Constant time | README: constant time through hardware intrinsics, or a portable implementation that is constant time only on CPUs with constant-time multiplication | S2 README lines 38–41 |

### 4.2 Audit

| Item | Value | Source |
|---|---|---|
| Auditor | NCC Group (Gérald Doussot, Thomas Pornin), funded by MobileCoin | README line 35; S8 |
| Dates | Engagement December 2019; report v1.0 dated 2020-02-13 (cover); public post 2020-02-26 | S8 (report read 2026-12-08) |
| Version | Commit `a15698fd` of RustCrypto/AEADs, "the latest version available at the time of the engagement". There `chacha20poly1305` is 0.3.0, with `xchacha20poly1305` a default feature and `src/xchacha20poly1305.rs` present | S8, S33 (read 2026-12-08) |
| Scope and result | `aes-gcm` and `chacha20poly1305` with the RustCrypto crates under them (`chacha20`, `poly1305` and others, each at a named commit); two consultants, five person-days; "NCC Group did not find any vulnerability in the audited crates". The XChaCha code was in the tree, but the report never mentions XChaCha or HChaCha | S8 (read 2026-12-08) |
| Changed since | Eight minor versions, including the move to `aead 0.6` and `hybrid-array` in 0.11. At the reviewed commit `chacha20` had only an SSE2 backend; the AVX2, AVX-512 and NEON backends of `chacha20` 0.10.2 (used by 0.11.0) came later and are unreviewed | S1, S33 (read 2026-12-08); local registry `chacha20-0.10.2/src/backends/` |

### 4.3 Alternatives

| Library | XChaCha20-Poly1305 | Note | Source |
|---|---|---|---|
| `aws-lc-rs` 1.19.0 | No | AEADs are AES-128/192/256-GCM, AES-GCM-SIV and `CHACHA20_POLY1305` with a 96-bit nonce | S2 `aws-lc-rs-1.19.0/src/aead.rs` lines 202–203 |
| `libcrux-chacha20poly1305` 0.0.11 | Yes (`xchacha20_poly1305` module) | Pre-1.0 API, frequent releases; RUSTSEC-2026-0124 (panic on an overlong buffer, fixed in 0.0.8) | S1, S3 |
| *ring* 0.17.14 | [unverified, believed no] | Last release 2025-03-11; security-only maintenance by the rustls team | S1, S3 RUSTSEC-2025-0007 |

### 4.4 Recommendation

**`chacha20poly1305 =0.11.0`**, `default-features = false`, features `alloc` and `zeroize`, nonces from `getrandom`. Plan claim "XChaCha20-Poly1305; audited by NCC Group": confirmed, with the correction that the audit predates 0.4.

## 5. P-256, HKDF and SHA-2 in software

### 5.1 What the plan assumed

Plan 3.1 and 3.7 take software P-256, HKDF and SHA-2 from `aws-lc-rs`, and the security engineer accepts P-256 over X25519 "because the P-256 implementation comes from AWS-LC".

### 5.2 `aws-lc-rs` facts

| Item | Value | Source |
|---|---|---|
| Latest | 1.19.0, 2026-10-28; `aws-lc-sys` 0.47.0, same day | S1 |
| Activity | 15 releases in 2026, roughly monthly | S1 |
| MSRV, licence | 1.71; `ISC AND (Apache-2.0 OR ISC)`. `aws-lc-sys` adds Apache-2.0, MIT, BSD-3-Clause and others | S1 |
| Build | A C/C++ compiler. Non-FIPS builds never need CMake, bindgen or Go; FIPS builds need CMake and Go | S2 README lines 22–29 |
| FIPS | Feature `fips` binds `aws-lc-fips-sys`, currently AWS-LC-FIPS 4.x, which the README says "has been submitted to NIST for certification"; #4631 does not cover it. NIST CMVP certificate #4631: AWS-LC Cryptographic Module, AWS-LC FIPS 1.0.2 and 1.1.0, FIPS 140-3, active, sunset 2028-10-05 | README lines 49–70; S17 |
| Advisories | Five in `aws-lc-sys` in 2026 (X.509 name constraints, AES-CCM tag timing, two PKCS7, CRL scope), all patched in 0.38 or 0.39. None touch ECDH, ECDSA, HKDF or SHA-2 | S3 |
| Audit | None found. AWS describes SAW-based formal proofs of parts of AWS-LC run in CI [unverified: search results only, S30] | |
| What it exposes | `agreement::ECDH_P256`, whose `agree()` hands the raw Z to a closure (`src/agreement.rs` lines 845–880); ECDSA P-256 in FIXED (`r‖s`) and ASN.1 (DER) forms; HKDF; SHA-2 | S2 |
| What it lacks | HPKE, hash-to-curve (needed by OPRF P256-SHA256), XChaCha20-Poly1305, DeriveKeyPair, generic scalar and point arithmetic. No `hpke` anywhere in `src/` | S2 |

### 5.3 RustCrypto facts

| Crate | Latest (date) | MSRV | Audit | Source |
|---|---|---|---|---|
| `p256` | 0.14.0 (2026-07-03) | 1.85 | README: "The elliptic curve arithmetic contained in this crate has never been independently audited!" Field arithmetic is hand-written over `crypto-bigint`'s `U256` (`src/arithmetic/field/field64.rs`), not generated by fiat-crypto | S1, S2 |
| `ecdsa` | 0.17.0 (2026-07-02) | 1.85 | README: "never been independently audited for security!" | S1, S2 |
| `elliptic-curve` | 0.14.3 (2026-10-25) | 1.87 | none found | S1 |
| `hkdf` | 0.13.0 (2026-03-30) | 1.85 | none found | S1 |
| `sha2` | 0.11.1 (2026-10-12); 0.11.2 (2026-11-25) is too new | 1.88 | none found; RUSTSEC-2021-0100 long patched | S1, S3 |
| `crypto-bigint`, `ctutils` | resolved 0.7.11 and 0.4.8 | | RUSTSEC-2026-0387 (fix first shipped in 0.7.6; 0.7.6 to 0.7.8 were later yanked, and the advisory says to upgrade to 0.7.9; `elliptic-curve` 0.14.3 requires `^0.7.8`) and RUSTSEC-2026-0385 (fixed 0.4.4) | S3, S31 (read 2026-12-08), S1, spike lockfile |

### 5.4 Answer to the spike's open question, and the options

**Verdict on plan 3.7 row "P-256, HKDF, SHA-2 in software: `aws-lc-rs`": corrected.** OPAQUE's OPRF needs hash-to-curve and scalar arithmetic through the `elliptic-curve` traits. `hpke`, and `hpke-rs` with the `hpke-rs-rust-crypto` provider, are built on RustCrypto `p256`, `hkdf` and `sha2`; the `hpke-rs-libcrux` provider uses `libcrux-ecdh`, `libcrux-hkdf` and `libcrux-aead` instead (S2 `hpke-rs-libcrux-0.8.1/Cargo.toml`). `aws-lc-rs` can replace none of them, and AWS-LC's own HPKE supports only X25519 and ML-KEM KEMs (`include/openssl/hpke.h` lines 41–44, S15). RustCrypto P-256 is therefore in the trusted base whatever we choose, because OPAQUE needs it.

| Option | What it means | For | Against |
|---|---|---|---|
| **A. RustCrypto for all protocol cryptography; `aws-lc-rs` only under rustls and tough** | OPAQUE, HPKE, ECDSA verification, the external-Z composition and item encryption all use `p256`, `hkdf`, `sha2`, `chacha20poly1305` | One P-256 implementation in protocol code; already spiked; the RFC 9180 vectors pass | Unaudited `p256`/`ecdsa`; a recent timing advisory in `crypto-bigint` |
| B. Mixed | RustCrypto inside `opaque-ke` and `hpke`; `aws-lc-rs` for ECDSA and for ECDH where its API allows | AWS-LC for signatures | Two P-256 implementations in protocol code, two sets of encodings and errors, more tests |
| C. HPKE over AWS-LC | Use rustls's HPKE module (`rustls::crypto::aws_lc_rs::hpke`, section 6.3), or compose all of DHKEM, the key schedule and DeriveKeyPair over `aws-lc-rs` ourselves | AWS-LC underneath HPKE | rustls's module takes the private key as bytes, so it cannot serve the chip path, and it has no DeriveKeyPair; composing it ourselves means roughly twice the spike's own code [estimate]; OPAQUE stays on RustCrypto anyway |

**Recommendation: option A**, with three mitigations: (1) Wycheproof ECDH and ECDSA P-256 vectors in CI (already in plan section 9); (2) a differential test that runs the same ECDH, ECDSA and HKDF inputs through `aws-lc-rs` as a dev-dependency and compares; (3) lock `crypto-bigint` at 0.7.9 or later (0.7.6 to 0.7.8 are yanked) and `ctutils` at 0.4.4 or later. Plan 3.1's sentence about AWS-LC needs rewording (section 17). A future FIPS suite (D-09) would need `aws-lc-rs` with `fips` end to end and a FIPS-capable OPAQUE, which does not exist in Rust today [unverified beyond this survey].

## 6. HPKE (RFC 9180)

### 6.1 Facts

| Item | `hpke` (rozbb) | `hpke-rs` (+ provider crates) | Source |
|---|---|---|---|
| Latest | 0.15.2 (2026-11-26); 0.15.1 (2026-10-28) | 0.8.1 (2026-11-19); `hpke-rs-rust-crypto` 0.8.0, `hpke-rs-libcrux` 0.8.1 | S1 |
| Activity | 6 releases in 2026 | 12 releases in 2026; repository now `celabshq/libcrux` | S1 |
| MSRV | 1.87 | not declared | S1 |
| Licence | MIT/Apache-2.0 | MPL-2.0 (file-level copyleft) | S1 |
| Audit | README: "nobody has performed a paid audit of this crate". Cloudflare did an internal security review of v0.8 | No audit statement found | S2 `hpke-0.15.1/README.md` lines 129–134; spike |
| Advisories | None | RUSTSEC-2026-0069, -0070, -0071 in `hpke-rs`, and RUSTSEC-2026-0072 in `hpke-rs-rust-crypto` (no all-zero check on X25519 shared secrets). All fixed in 0.6.0 or later | S3 |

### 6.2 Fit with ARG-S1

Both crates implement DHKEM(P-256, HKDF-SHA256) `0x0010`, HKDF-SHA256 `0x0001` and ChaCha20Poly1305 `0x0003`. The spike showed `hpke =0.15.1` passing RFC 9180 A.5.1 (the ARG-S1 suite) and A.3.1: all 257 messages, all exports and deterministic sealing. Re-run here: 42 of 42 tests pass (S14).

### 6.3 Question 1: HPKE when the private key is in a chip

On Windows (CNG `NCryptSecretAgreement` with `BCRYPT_KDF_RAW_SECRET`) and Linux (`TPM2_ECDH_ZGen`) the chip returns only Z. The question is which crate lets the caller supply Z, or a DH callback, for decapsulation.

| Library | Caller-supplied Z or DH callback | Public key schedule | DeriveKeyPair | Validates `enc` | Source |
|---|---|---|---|---|---|
| `hpke` 0.15.1 | **No public API.** `Kem::decap` is `#[doc(hidden)]` and takes `&Self::PrivateKey` (`src/kem.rs` line 113). `Kdf::extract_and_expand` and `Kdf::combine_secrets` are `#[doc(hidden)]` (`src/kdf.rs` lines 46, 60). The `Kem` trait is not sealed and `SharedSecret` has a public field (line 161, also `#[doc(hidden)]`), so a chip-backed `Kem` could be written, but only on items outside semver | No: `setup_receiver` and `single_shot_open` take a `Kem::PrivateKey` | **Yes:** `Kem::derive_keypair(ikm)` is public (`src/kem.rs` line 67) | Exactly 65 bytes, then on-curve (`src/dhkex/ecdh_nistp.rs` line 78) | S2 |
| `hpke-rs` 0.8.1 | **Partly.** `Hpke::key_schedule(shared_secret, info, psk, psk_id)` is public (`src/lib.rs` line 886); DHKEM `extract_and_expand` is private (`src/dh_kem.rs` line 24). Its provider trait `HpkeCrypto::dh(alg, pk, sk: &[u8])` is a static function with no `self` (`hpke-rs-crypto-0.8.0/src/lib.rs` line 76), and `decaps` also calls `secret_to_public(alg, sk_r)` (`dh_kem.rs` line 155), so a chip provider would have to map key bytes to a chip handle through global state | Yes | **Yes:** `Hpke::derive_key_pair(ikm)` (`src/lib.rs` line 1002) | None in `hpke-rs`: `deserialize` is the identity (`dh_kem.rs` line 53) | S2 |
| `hpke-rs-libcrux` 0.8.1 | As `hpke-rs`. Supports `DhKemP256` and every AEAD through formally verified libcrux code (`src/lib.rs` lines 541–566) | Yes | Yes | As `hpke-rs` | S2 |
| rustls 0.23.46, `crypto::aws_lc_rs::hpke` | **No.** Offers exactly `DH_KEM_P256_HKDF_SHA256_CHACHA20_POLY1305` (non-FIPS builds only), but `Hpke::open` takes `&HpkePrivateKey` bytes and decapsulation is internal (`src/crypto/hpke.rs` lines 55–62; `src/crypto/aws_lc_rs/hpke.rs` lines 603–630) | No | No, only `generate_key_pair` | Through `aws-lc-rs` key parsing | S2 |
| `aws-lc-rs` 1.19.0 | No HPKE module; `agreement::agree` returns Z | — | — | — | S2 |
| AWS-LC (C, `main`) | No DHKEM(P-256): KEMs are X25519 and ML-KEM 512/768/1024 | — | — | — | S15 |
| CryptoKit (macOS 14+) | **Yes, natively:** `SecureEnclave.P256.KeyAgreement.PrivateKey` conforms to `HPKEDiffieHellmanPrivateKey` | — | not checked | 65-byte `enc` observed | S11, S12 |

**Verdict:** no Rust crate supports chip-side decapsulation cleanly. `hpke-rs` comes closest (only the KEM step is ours); `hpke` needs either our own key schedule or hidden items.

### 6.4 The smallest composition and how to validate it

The spike's `spikes/hpke-core/src/external_z.rs` (84 lines of code) implements it with `hkdf 0.13.0`, `sha2 0.11.1` and `chacha20poly1305 0.11.0`. Steps, from RFC 9180 sections 4.1, 5.1 and 5.2 (S5):

1. Validate `enc` and pkRm: 65 bytes, first byte `0x04`, coordinates below p, on the curve (section 7.1.4). Do this **before** the chip multiplies, so invalid-curve points never reach it.
2. Ask the chip for Z. Windows CNG returns it little-endian (reverse it); TPM coordinates may be shorter than 32 bytes (left-pad).
3. `eae_prk = LabeledExtract("", "eae_prk", Z)` with `suite_id = "KEM" ‖ I2OSP(0x0010, 2)`.
4. `shared_secret = LabeledExpand(eae_prk, "shared_secret", kem_context, 32)` with `kem_context = enc ‖ pkRm`.
5. `psk_id_hash = LabeledExtract("", "psk_id_hash", "")`, `info_hash = LabeledExtract("", "info_hash", info)`, `key_schedule_context = 0x00 ‖ psk_id_hash ‖ info_hash`, with `suite_id = "HPKE" ‖ 0x0010 ‖ 0x0001 ‖ 0x0003`.
6. `secret = LabeledExtract(shared_secret, "secret", "")`; `key = LabeledExpand(secret, "key", key_schedule_context, 32)`; `base_nonce = LabeledExpand(secret, "base_nonce", key_schedule_context, 12)`.
7. ChaCha20Poly1305 open with `nonce = base_nonce` (sequence number 0). One message per `enc`.

With `hpke-rs` instead, steps 5 to 7 become one call to `Hpke::key_schedule` followed by `Context::open`.

Validation:

1. **RFC 9180 vectors.** Use the entry with mode 0, kem_id 16, kdf_id 1, aead_id 3 (A.5.1). Derive skRm with DeriveKeyPair(ikmR), compute Z = x(skRm · pkEm) in software, run the composition, and compare `shared_secret`, `key_schedule_context`, `secret`, `key`, `base_nonce` and the first plaintext. A.3.1 (aead_id 1) checks the KEM half again with a different AEAD. The spike does all of this and fails on each of six deliberate bugs.
2. **Differential.** Random keys and messages sealed by `hpke` must open through the composition, and the reverse.
3. **On a real TPM.** `tss-esapi` exposes `load_external` (`src/context/tpm_commands/object_commands.rs` line 143), so the RFC's skRm can be loaded into the null hierarchy and `ecdh_z_gen` run on pkEm; the vector's `shared_secret` must result [unverified on hardware]. Whether the Windows Platform Crypto Provider accepts an imported P-256 private key is [unverified]; if not, use round trips against `hpke::single_shot_seal`.
4. **Secure Enclave.** Keys cannot be imported, so use round trips, plus the CryptoKit cross-check in section 6.6.
5. **Point validation.** Wycheproof `ecdh_secp256r1_ecpoint` vectors against step 1.
6. **Negative tests.** Wrong pkRm in `kem_context`, swapped `info` and `aad`, tampered `enc` and ciphertext; the spike has them.

**Recommendation:** keep `hpke =0.15.1` and the spike's composition. Reasons: stricter input parsing than `hpke-rs`, compile-time suite selection (plan section 3, rule 3), no MPL obligations, no advisory history, and no reliance on hidden items. The extra key-schedule code is pinned by the RFC's intermediate values. For M1, ask upstream for a public "decapsulate from DH output" API; if it lands, the composition shrinks to steps 1 and 2.

### 6.5 DeriveKeyPair (RFC 9180 section 7.1.3)

| Library | Available | Source |
|---|---|---|
| `hpke` | Yes, `Kem::derive_keypair(ikm)`, public; matches the vectors for ikmR and ikmE (spike) | S2, S26 |
| `hpke-rs` | Yes, `Hpke::derive_key_pair(ikm)` | S2 |
| rustls HPKE, `aws-lc-rs` | No | S2 |

The spec can derive the user encryption key pair as `DeriveKeyPair(HKDF-Expand(AK_n, label, 32))`. The label belongs in the spec's registry (00 section 6.2).

### 6.6 macOS: CryptoKit HPKE

Verified in the SDK interface (S11): `HPKE.Ciphersuite(kem:kdf:aead:)` is public, `HPKE.KEM.P256_HKDF_SHA256` and `HPKE.AEAD.chaChaPoly` exist, and `SecureEnclave.P256.KeyAgreement.PrivateKey` conforms to `HPKEDiffieHellmanPrivateKey`, all marked `macOS 14.0`. Run here (S12): a Secure Enclave key opened an HPKE message sealed with the ARG-S1 suite (`enc` 65 bytes), and `sharedSecretFromKeyAgreement` exposed a 32-byte raw Z equal to the software side's.

Decision D-11 sets the minimum at macOS 13, where CryptoKit HPKE does not exist. **Recommendation:** one decapsulation path on all three systems (chip returns Z, Rust composition does the rest), and CryptoKit HPKE only as an independent interop check in the macOS spike. Plan claim "CryptoKit's HPKE accepts Secure Enclave keys directly": confirmed, for macOS 14 and later.

## 7. ECDSA encoding and malleability (question 2)

### 7.1 What each library and chip does

| Source of signatures | Output encoding | Normalizes to low-S | Verifier accepts high-S | Evidence |
|---|---|---|---|---|
| `p256` 0.14.0 / `ecdsa` 0.17.0 signer | `Signature`: fixed 64-byte `r‖s` (IEEE P1363); DER with feature `der` | No: `NORMALIZE_S = false` for P-256. Spike: 62 of 128 high-S | Yes: the verifier rejects high-S only when `NORMALIZE_S` is true | `p256-0.14.0/src/ecdsa.rs` line 60; `ecdsa-0.17.0/src/hazmat.rs` line 142 |
| `ecdsa` helpers | `Signature::normalize_s()` (constant-time conditional negation); `s().is_high()` through `elliptic_curve::scalar::IsHigh` | — | — | `ecdsa-0.17.0/src/lib.rs` lines 300–310 |
| `aws-lc-rs` 1.19.0 | FIXED (`r‖s`) or ASN.1 (DER), chosen by the algorithm constant | No | Yes: no check in the Rust layer, which hands the signature to AWS-LC; AWS-LC's `ecdsa_do_verify_no_self_test` checks only `r, s ≠ 0` and range | `src/ec/signature.rs` lines 214–330; S16 |
| CryptoKit, software key | `ECDSASignature.rawRepresentation` (64 bytes `r‖s`) and `.derRepresentation` | No: **28 of 64** high-S | Yes: accepted the `(r, n − s)` twin in 64 of 64 | S12 |
| CryptoKit, Secure Enclave key | Same type; DER starts with `0x30` | No: **37 of 64** high-S | Yes, 64 of 64 | S12 |
| Security.framework `SecKeyCreateSignature`, `ecdsaSignatureMessageX962SHA256` | DER (X9.62) [unverified] | [unverified; expected as CryptoKit] | | |
| Windows `NCryptSignHash` (CNG) | Fixed `r‖s`, 64 bytes for P-256. Microsoft's page does not state the format; rustls-cng's source says "For ECDSA keys Windows produces IEEE-P1363 signatures" | [unverified] | | S18, S19 |
| TPM 2.0 `TPM2_Sign` | `TPMT_SIGNATURE` holding `signatureR` and `signatureS` as separate variable-length buffers (`tss-esapi` `EccSignature`), which may be shorter than 32 bytes | Not specified by what was read [unverified on hardware] | | `tss-esapi-7.7.0/src/structures/signatures.rs` lines 80–84 |

### 7.2 Consequence

No component enforces low-S, so Arg must, exactly as spec 00 section 3.5 states: every signer normalizes, every verifier rejects `s > (n − 1)/2` and any encoding other than 64 bytes with `r, s` in `[1, n − 1]`, and the check runs in the Rust core before any library verifier. DER appears only at an OS boundary, and the core converts it once. The measurements here (37 of 64 for the Secure Enclave) agree with the spec's (16 of 40): about half.

## 8. TPM on Linux and on Windows

### 8.1 Linux: `tss-esapi`

| Item | Value | Source |
|---|---|---|
| Latest stable | 7.7.0 (2026-04-24); `tss-esapi-sys` 0.6.0. Pre-release line 8.0.0-alpha.4 (2026-10-09) | S1 |
| Activity | 4 releases in 2026 (Parsec project) | S1 |
| MSRV, licence | 1.85; Apache-2.0 | S1 |
| Native dependency | Links `tss2-esys`, `tss2-tctildr` and `tss2-mu` from tpm2-tss through pkg-config, minimum version 2.4.6 | `tss-esapi-sys-0.6.0/build.rs` line 7 |
| What Arg needs | `Context::ecdh_z_gen(key, point) -> EccPoint` (Z is its x) over `Esys_ECDH_ZGen`; `sign` returning `Signature::EcDsa(EccSignature)`; `start_auth_session` with a `SymmetricDefinition` and session attributes `with_decrypt`/`with_encrypt` (parameter encryption, the plan's "encrypted TPM sessions"); `load_external` | `src/context/tpm_commands/asymmetric_primitives.rs` line 326; `session_commands.rs` line 52; `src/attributes/session.rs` lines 119–125 |
| Advisories, audit | None found | S3 |
| Alternative | `tpm2-protocol` 1.2.5: pure-Rust TPM 2.0 command marshalling, MSRV 1.95, 18 releases in 2026, 105,070 downloads. Too young to pin; worth watching | S1 |

Recommendation: **`tss-esapi =7.7.0`**, `tss-esapi-sys =0.6.0`, the distribution's tpm2-tss 2.4.6 or later.

### 8.2 Windows: `windows` crate

| Item | Value | Source |
|---|---|---|
| Latest | `windows` 0.62.2 (2025-10-06), MSRV 1.82; `windows-sys` 0.61.2 (raw bindings, MSRV 1.71). No releases in 2026 | S1 |
| Licence | MIT OR Apache-2.0 | S1 |
| NCrypt (feature `Win32_Security_Cryptography`) | `NCryptOpenStorageProvider`, `NCryptCreatePersistedKey`, `NCryptSecretAgreement`, `NCryptDeriveKey`, `NCryptSignHash`; constants `MS_PLATFORM_CRYPTO_PROVIDER` and `BCRYPT_KDF_RAW_SECRET` (`"TRUNCATE"`) | `windows-0.62.2/src/Windows/Win32/Security/Cryptography/mod.rs` lines 2264–2443, 3580, 12319 |
| TPM Base Services (feature `Win32_System_TpmBaseServices`) | `Tbsi_Context_Create`, `Tbsip_Submit_Command`, `Tbsi_Get_TCG_Log` | `.../System/TpmBaseServices/mod.rs` lines 12, 32, 67 |
| Advisory | RUSTSEC-2022-0008, old | S3 |

The plan's "encrypted TPM sessions against bus sniffing" is straightforward on Linux. On Windows it depends on the path: whether the Platform Crypto Provider encrypts its own TPM sessions is [unverified]; through TBS, Arg would have to implement TPM 2.0 sessions itself. A third path: tpm2-tss has a TBS transport (`src/tss2-tcti/tcti-tbs.c`, S20), so `tss-esapi` could in principle run on Windows too [unverified build]. This needs a decision in the Windows spike (section 17.2).

Recommendation: **`windows =0.62.2`** with the two features above (or `windows-sys =0.61.2` if the team prefers raw bindings).

## 9. Secure Enclave bridge

| Option | What it covers | Facts | Source |
|---|---|---|---|
| `security-framework` 3.7.0 (Rust) | Secure Enclave key generation (`Token::SecureEnclave`), `SecAccessControl` (Touch ID gating), `create_signature`, `key_exchange` over `SecKeyCopyKeyExchangeResult` | 2026-02-20, MSRV 1.85, MIT OR Apache-2.0, 474 million downloads; RUSTSEC-2017-0003 (old) | `security-framework-3.7.0/src/key.rs` lines 228, 271–300, 335, 399, 480; S1, S3 |
| `objc2-security` 0.3.2 | Generated bindings to all of Security.framework | 2025-10-04, MSRV 1.71, Zlib OR Apache-2.0 OR MIT | S1 |
| Swift shim: a `swiftc` static library linked from `build.rs`, or `swift-rs` 1.0.9 or `swift-bridge` 0.1.59 | Swift-only APIs (CryptoKit), including SE key blobs (`dataRepresentation`) | Crates 2026-10-10 and 2026-01-06. The macos-se spike links a `swiftc` static library from `build.rs` with neither crate | S1; `spikes/macos-se/README.md` |

Security.framework's C API covers what ARG-S1 needs from the enclave at run time (P-256 key generation, signing, raw ECDH), but not persistence outside the keychain (read 2026-12-08):

- Through public API an SE key survives a restart only as an item in the data-protection keychain. `security-framework` says "Keys stored in the Secure Enclave _must_ use this keychain" and that it "requires the calling binary to be codesigned with entitlements" (`src/item.rs` lines 1052–1060); its `Location::DataProtectionKeychain` needs the non-default feature `OSX_10_15`, and a key created without a location is not permanent (`src/key.rs` line 417). The keychain's access groups must be authorized by a provisioning profile (platforms.md [A5]).
- Reloading an SE key from an opaque blob is CryptoKit-only (`dataRepresentation`, `init(dataRepresentation:)`, S11). The Security headers have no public `kSecAttrTokenOID`, and `SecItem.h` says it is "not possible to import pregenerated keys" to the SE token (S35).
- `key_exchange` always passes `kSecKeyKeyExchangeParameterRequestedSize` (`src/key.rs` lines 271–285), while `SecKey.h` says `kSecKeyAlgorithmECDHKeyExchangeStandard` "does not accept any parameters" (S35). Not tested.

So the bridge has two options that exclude each other (decision 7 in section 17.2):

| | Keychain option: `security-framework =3.7.0`, feature `OSX_10_15` | Blob option: Swift shim over CryptoKit |
|---|---|---|
| Key storage | Permanent SE key in the data-protection keychain | `dataRepresentation` blob in a user-only file (spec 07 section 3.1) |
| Signing and packaging | Keychain-access-group entitlement and a Developer ID provisioning profile, so an app bundle. platforms.md section 8, change 7 must be withdrawn | No entitlement or profile (macos-se spike, test t7); platforms.md change 7 stands |
| Who can use the key | Only code signed into Arg's access group | Any process of the same user that can read the blob (platforms.md section 9, problem 3; THREAT_MODEL.md T-END-02) |
| Raw ECDH | `SecKeyCopyKeyExchangeResult`, with the parameter question above | `sharedSecretFromKeyAgreement`, macOS 10.15+, measured (S12) |
| Run here | No [unverified] | Yes: create, reload in a fresh process, ECDH, HPKE open, sign (macos-se spike) |

Under either option the chip returns Z and the Rust external-Z composition does the rest. CryptoKit HPKE stays an interop check, so D-11's macOS 13 can stay (section 6.6). The macOS spike should add, for the chosen option, a key used after an app restart and after a reboot (the spike's fresh-process reload covers restart for the blob option, not reboot), and for the keychain option a run of `key_exchange` with `ECDHKeyExchangeStandard`.

Recommendation: **the blob option**, a small Swift shim. It is plan 3.7's own wording, spec 07 section 3.1 specifies it, and the spike ran it. The keychain option binds key use to Arg's signature, but only on macOS: on Windows and Linux `DK_enc` is usable by any process of the same user anyway (platforms.md section 9, problem 3), so the protection belongs in the protocol (the options listed there), not in the Mac's key storage. Plan claim "CryptoKit and Security.framework through a small Swift shim": unclear until decision 7; confirmed under the blob option.

## 10. Local database: SQLCipher through rusqlite

### 10.1 Facts

| Item | Value | Source |
|---|---|---|
| Latest | `rusqlite` 0.43.0 (2026-11-15, 13 days old) and 0.42.0 (2026-11-11); both need `libsqlite3-sys ^0.40.0` (0.40.0, 2026-11-11) | S1 |
| MSRV, licence | `rusqlite` 1.89, MIT; `libsqlite3-sys` 1.88, MIT | S1 |
| Bundled SQLCipher | `libsqlite3-sys` 0.40.0 depends on `sqlcipher-src =420.0.0`: SQLCipher 4.20.0, SQLite 3.54.1, libtomcrypt 1.18.2 (2026-10-30; licence MIT AND BSD-3-Clause AND blessing AND WTFPL) | S1 |
| Advisory | RUSTSEC-2026-0459 (CVE-2026-119375): SQLite before 3.54.0 can return uninitialized page-cache memory with a crafted `-wal` file. `libsqlite3-sys` 0.39.0 fixed bundled SQLite, but `bundled-sqlcipher` in 0.39.0 and 0.39.1 still built SQLite 3.53.4. 0.40.0 builds 3.54.1 | S3 |
| Crypto provider | Feature `bundled-sqlcipher`: uses OpenSSL if `OPENSSL_DIR`, or both `OPENSSL_LIB_DIR` and `OPENSSL_INCLUDE_DIR`, is set, and then links `libcrypto` dynamically (`dylib=crypto`; `dylib=libcrypto` on Windows; there is no `OPENSSL_STATIC` switch); otherwise CommonCrypto on Apple, the system `libcrypto` on Linux (dynamic), and a build failure on Windows. Feature `bundled-sqlcipher-vendored-openssl` builds OpenSSL from source through `openssl-sys/vendored`. `openssl-sys` 0.9.118 (2026-11-01, the latest) requires `openssl-src ^300.2.0`, which resolves to 300.6.1+3.6.3, OpenSSL 3.6.3 (2026-06-09), as `libsqlite3-sys`'s own `Cargo.lock` shows; the 400.x line (OpenSSL 4) is unreachable through it (read 2026-12-08; the 2026-11-28 text named `openssl-src` 400.0.2+4.0.3, wrongly). The bundled libtomcrypt is for `wasm32` builds via `sqlite-wasm-rs` | `libsqlite3-sys-0.40.0/build.rs` lines 190–275 and `Cargo.lock`; `Cargo.toml` features; `sqlcipher-src` README; S1 |
| OpenSSL status | OpenSSL 3.6 is out of support: on 2026-12-08 only 4.1 (4.1.1), 4.0 (4.0.4) and 3.5 LTS (3.5.10, end of life 2030-04-08) are supported. 3.6.3 lacks the 3.6.4 and 3.6.5 fixes, for example CVE-2026-84782 (DTLS, High, fixed in 3.6.5), CVE-2026-63072 (CMS key unwrap, Moderate) and CVE-2026-75803 (ChaCha20-Poly1305 and AES-OCB tags unchecked on empty input through `EVP_Cipher()`, Low), both fixed in 3.6.4. Most lie outside SQLCipher's AES-CBC, HMAC, PBKDF2 and random paths, but the code is linked, and a scanner that checks the OpenSSL version will flag it. RustSec's newest `openssl-src` advisory is from 2023, so `cargo audit` and `cargo deny` stay silent | S34, S31 (read 2026-12-08) |
| SQLCipher design | AES-256-CBC, per-page HMAC-SHA512, PBKDF2-HMAC-SHA512 with 256,000 iterations for passphrases. A raw key given as `PRAGMA key = "x'<64 hex>'"` is "converted directly to 32 bytes (256 bits) of key data" | S21 |
| Audit | No independent audit report found. NIST lists FIPS 140-2 certificate #4708 for Zetetic's commercial "SQLCipher Cryptographic Module", now historical; it does not cover the open-source build [search result, page not opened] | S22 |

### 10.2 Fit and recommendation

SQLCipher's AES-CBC and HMAC-SHA512 are not in ARG-S1. That is acceptable only because the cache already holds XChaCha20-Poly1305 ciphertext (plan 3.3): SQLCipher protects metadata and file integrity, and the spec should say it is defence in depth, not a security boundary. Use raw-key mode with a random 256-bit key wrapped like the account key, so SQLCipher's PBKDF2 never runs.

Recommendation: **`rusqlite =0.42.0`, `libsqlite3-sys =0.40.0`, feature `bundled-sqlcipher`**; move to `rusqlite =0.43.0` after 2026-11-29. The 2026-11-28 recommendation of `bundled-sqlcipher-vendored-openssl` on all three systems is withdrawn: that feature MUST NOT be used while `openssl-sys` can reach only an unsupported OpenSSL (section 10.1). The crypto provider per system is decision 5 in section 17.2, with these options:

1. macOS: CommonCrypto, by building with `OPENSSL_DIR`, `OPENSSL_LIB_DIR` and `OPENSSL_INCLUDE_DIR` unset.
2. Linux: the distribution's `libcrypto`, linked dynamically and updated by the distribution (the default), or an OpenSSL that Arg builds and pins.
3. Windows: an OpenSSL that Arg builds and pins, given through `OPENSSL_DIR` (building it needs Perl and NASM [unverified]).
4. An OpenSSL that Arg pins MUST be on a supported series: 3.5 LTS at 3.5.10 or later, or 4.0 or 4.1 once SQLCipher 4.20.0 is shown to build against OpenSSL 4 [unverified]. `libsqlite3-sys` asks for a dynamic `libcrypto`, so a static link is [unverified] and must be tested (for example with a library directory that holds only the static archive); otherwise Arg ships the library.
5. CI MUST check the OpenSSL version actually linked against OSV or NVD, because RustSec has no current `openssl-src` advisories.

Alternative to discuss in M1: plain bundled SQLite plus Arg's own AEAD on the few metadata columns, which removes OpenSSL from the client (section 17.2).

## 11. TLS: rustls with the AWS-LC provider

| Item | Value | Source |
|---|---|---|
| Latest | `rustls` 0.23.46 (2026-10-14); 0.24.0-dev.3 is a development release. `rustls-webpki` 0.103.17 (2026-11-12); `rustls-platform-verifier` 0.7.1 (2026-09-24) | S1 |
| Activity | 15 releases each of `rustls` and `rustls-webpki` in 2026 | S1 |
| MSRV, licence | 1.71, Apache-2.0 OR ISC OR MIT; webpki 1.71, ISC | S1 |
| Provider | Default feature `aws_lc_rs` enables `aws-lc-rs` with `prebuilt-nasm`, so Windows builds need no NASM; default `prefer-post-quantum` puts the hybrid `X25519MLKEM768` key exchange first | `rustls-0.23.46/Cargo.toml` lines 56–83; `src/crypto/aws_lc_rs/mod.rs` line 256 |
| Advisories | RUSTSEC-2026-0346 to -0349 (secrets in `Debug`, data after ECH rejection, Brotli allocation, a downgrade to classical key exchange) fixed in 0.23.46; -0285 fixed in 0.23.45; webpki -0382 fixed in 0.103.16 | S3 |
| Audit | Cure53, May–June 2020, funded by CNCF: rustls (0.16.0 or newer at the time), *ring* and webpki; findings rated Low. The repository's `audit/` holds only `TLS-01-report.pdf`. No later public audit found; the `aws-lc-rs` provider did not exist then | S23 |

Recommendation: **`rustls =0.23.46`, `rustls-webpki =0.103.17`, `aws-lc-rs =1.19.0`, `aws-lc-sys =0.47.0`**; `rustls-platform-verifier =0.7.1` if the OS trust store is used rather than a pinned Arg root. Plan claim: confirmed. Note for the threat model (residual risk 10): the TLS layer is already hybrid post-quantum by default.

## 12. App-to-extension channel: Noise through `snow`

| Item | Value | Source |
|---|---|---|
| Latest | `snow` 0.10.3 and 0.10.2 (both 2026-12-01), 0.10.1 (2026-11-30) and 0.9.7 (2026-12-01); before them 0.10.0 (2025-07-19) | S1 (read 2026-12-08) |
| MSRV, licence | 0.10.3: 1.87 (0.10.0: 1.85); Apache-2.0 OR MIT | S1 |
| Dependencies | 0.10.3: `chacha20poly1305 0.11`, `sha2 0.11`, `p256 0.14` (optional), `curve25519-dalek 5.1`, `getrandom 0.4`, the RustCrypto generation of Arg's other pins; no `zeroize`. 0.10.0 used the older generation (`chacha20poly1305 ^0.10`, `p256 ^0.13.2`, `curve25519-dalek ^4.1.3`, `getrandom ^0.3`) | S2 `snow-0.10.3/Cargo.toml` (read 2026-12-08), S1 |
| Curves | Curve25519 standard; P-256 and XChaCha20-Poly1305 only behind `use-p256` and `use-xchacha20poly1305`, "not in the official specification of Noise" | `snow-0.10.0/README.md` lines 73–111 |
| Advisory | RUSTSEC-2024-0011: unauthenticated payloads could advance the nonce (denial of service), fixed in 0.9.5 (2024-01-24). RUSTSEC-2026-0626 (2026-11-30, GHSA-hxgq-9wwm-g797): the `HandshakeState` error rollback does not restore the `CipherState`, so tampered input causes denial of service and possibly a limited disclosure of an encrypted public key, with the `XX` pattern as the advisory's example; patched `>= 0.10.2` and `^0.9.7`, so 0.10.0 and 0.10.1 are affected. 0.10.3 fixes two more low-severity issues, GHSA-5396-6p4r-5hxg and GHSA-wgf2-rcv2-vhhr | S3, S31, S32 (read 2026-12-08) |
| Audit | Trail of Bits, commissioned by 1Password (AgileBits): "AgileBits - Snow - Comprehensive Report with Fix Review", dated 2024-03-29, announced 2026-06-16. Two consultants reviewed commit `009411d2035a77ece57b0a6873169de7693a0aa0` from 8 to 22 January 2024; the fix review ran 4 to 6 March 2024. 10 findings: one medium (TOB-SNOW-7, `CipherState::decrypt_ad` increments the nonce even after an authentication failure), one low, eight informational; 8 resolved. All eight resolving commits are in v0.10.0 (S32); the TOB-SNOW-7 fix also reached 0.9.5 as RUSTSEC-2024-0011 [inferred from the matching description and date]. Unresolved: TOB-SNOW-2 (with a PSK, pre-message ephemeral keys are not mixed into the encryption key) and TOB-SNOW-8 (ephemeral keys are not cleared from memory). The 0.10.3 README still says "has not received any formal audit" | S24 (read 2026-12-08); `snow-0.10.3/README.md` line 12 |
| Alternative | `clatter` 2.3.0 (2026-08-30, MIT, MSRV 1.81); no audit found [not searched in depth] | S1 |

ARG-S1 does not cover this channel. A Noise suite with P-256 would match the "one curve" policy but is non-standard, so no other implementation's test vectors cover it. **Recommendation:** `snow =0.10.3`, eligible under the 14-day rule from 2026-12-15; no version below 0.10.2 may be used, and the channel is not needed before M3. Use a standard suite (for example `Noise_XXpsk3_25519_ChaChaPoly_SHA256`; the pattern belongs to the extension spec), recorded as a decision next to ARG-S1. Build it for `wasm32-unknown-unknown` with `getrandom 0.4`'s `wasm_js` feature [unverified]. Two requirements for the extension spec:

1. TOB-SNOW-2: no PSK pattern with a pre-message ephemeral key (the `fallback` modifier patterns, which snow does not offer today).
2. TOB-SNOW-8: snow does not zeroize ephemeral or static private keys (no `zeroize` dependency in 0.10.3). Record it as a residual risk: an attacker who can read the process's memory can defeat the channel's forward secrecy.

## 13. Memory handling: `zeroize`, `secrecy`, `subtle`

| Crate | Latest (date) | Pin | MSRV, licence | Notes | Source |
|---|---|---|---|---|---|
| `zeroize` | 1.9.2 (2026-11-17, too new); 1.9.1 (2026-10-06) | `=1.9.1` | 1.85; Apache-2.0 OR MIT | 3 releases in 2026. Zeroes on drop; does not stop copies made by moves, or swapping. Locking pages (plan section 7) needs separate code, not evaluated here | S1 |
| `secrecy` | 0.10.3 (2024-10-09) | `=0.10.3` | 1.60; Apache-2.0 OR MIT | No release in two years; small and stable | S1 |
| `subtle` | 2.6.1 (2024-06-24) | `=2.6.1` | none; BSD-3-Clause | Still used by `hpke` and `opaque-ke`. The RustCrypto 0.14 crates also use `ctutils` (RUSTSEC-2026-0385 fixed in 0.4.4) | S1, S3 |

No audits found for any of the three. Plan claim: confirmed.

## 14. Randomness: `getrandom`

| Item | Value | Source |
|---|---|---|
| Latest | 0.4.3 (2026-06-17); MSRV 1.85; MIT OR Apache-2.0 | S1 |
| Backends | Linux: `getrandom` system call, else `/dev/urandom` after poll; Windows 10+: `ProcessPrng`; macOS: `getentropy`; `wasm32-unknown-unknown`: only with the `wasm_js` feature (`Crypto.getRandomValues`) | `getrandom-0.4.3/README.md` lines 32–87 |
| Versions in the tree | `hpke 0.15` and `snow 0.10.3` use 0.4 (`snow 0.10.0` used 0.3); `opaque-ke 4.0.1` would add 0.2. Each version in the tree needs its own WebAssembly setting in the extension | S1 |

Recommendation: **`getrandom =0.4.3`**. Plan claim: confirmed.

## 15. Update verification: TUF through `tough`

| Item | Value | Source |
|---|---|---|
| Latest | 0.24.0 (2026-07-10); 3 releases in 2026; awslabs | S1 |
| MSRV, licence | none declared (edition 2018); MIT OR Apache-2.0 | S1 |
| Dependencies | `aws-lc-rs`, `rustls`, `tokio` (async), optional `reqwest` | S1 |
| Specification | Writes `"spec_version":"1.0.0"` metadata | `tough-0.24.0/src/schema/ser.rs` line 61 |
| Security history | AWS bulletin 2026-019 (2026-04-24): CVE-2026-6966, -6967, -6968 in 0.1.0 to 0.21.x, including a signature-threshold bypass in delegated roles; fixed in 0.22.0. In 2025: CVE-2025-2888 (rolled-back timestamp metadata cached as trusted) and CVE-2025-2886 (target fetched from the wrong source with delegations, fixed in 0.20.0) [search results, not opened]. RUSTSEC-2020-0024, old | S25, S29, S3 |
| Audit | None found; some 2025 issues came from the TUF conformance project | S29 |
| Alternative | `tuf` (rust-tuf): 0.3.0-beta14 (2025-10-20), stable 0.2.0 is years old | S1 |

Recommendation: **`tough =0.24.0`**, and run the TUF conformance suite against it in CI. Plan claim: confirmed, with this security history to weigh.

## 16. Deterministic encoding of signed statements (question 3)

RFC 8949 section 4.2.1 ("core deterministic encoding") requires preferred serialization (shortest integer, length and tag arguments; shortest float that preserves the value), no indefinite-length items, and map keys sorted in bytewise lexicographic order of their encodings (S6). Section 4.2.3 describes the older length-first order.

| Crate | Latest (date) | Encodes per 4.2.1? | Rejects non-deterministic input? | Evidence |
|---|---|---|---|---|
| `dcbor` | 0.25.2 (2026-03-16), BSD-2-Clause-Patent, no MSRV (edition 2024) | **Yes.** Implements dCBOR (draft-mcnally-deterministic-cbor): CBOR Common Deterministic Encoding plus numeric reduction, NFC strings, no duplicate keys | **Yes:** errors `NonCanonicalNumeric`, `NonCanonicalString`, `MisorderedMapKey`, `DuplicateMapKey`, `UnusedData`. No `unsafe` | README; `src/error.rs` lines 54–108 |
| `minicbor` | 2.3.1 (2026-10-18), BlueOak-1.0.0 | **No guarantee.** Integers are shortest (`encode/encoder.rs` lines 107–129), but `f64()` always writes 8 bytes (line 235), `HashMap` is written in hash order and `BTreeMap` in Rust order (`encode.rs` lines 257–294). No sorting step | **No:** `0x18 0x05` decodes as 5 (`decode/decoder.rs` lines 719–729) | S2 |
| `minicbor-derive` | 0.19.5 | Emits fields in index order ("fields ... assumed to be sorted by index", `src/encode.rs` line 257). Small unsigned integer keys in ascending order happen to match 4.2.1 order | — | S2 |
| `ciborium` | 0.2.2 (2024-01-24), Apache-2.0; no release since | **No.** The serializer writes keys in the order given. `value::CanonicalValue` sorts length-first, "as defined in both RFC 7049 Section 3.9 ... and RFC 8949 4.2.3", which is not 4.2.1 | not checked | `src/value/canonical.rs` lines 9–66 |
| `cbor4ii` | 1.2.5 (2026-11-16), MIT | **No** deterministic or canonical mode found | No | grep of `src/` |
| `serde_cbor` | 0.11.2 (2021) | Unmaintained (RUSTSEC-2021-0127) | — | S3 |
| `serde_ipld_dagcbor` | 0.7.0 (2026-08-03) | DAG-CBOR: string keys only, sorted length-first then bytewise; for text keys that equals 4.2.1 order. DAG-CBOR has its own rules beyond 4.2.1 | Yes, misordered keys (`src/error.rs` line 160) | `src/ser.rs` lines 424–474 |
| `coset` | 0.4.2 | `canonicalize(CborOrdering::Lexicographic)` only for COSE keys and headers | — | `src/key/mod.rs` line 171 |
| `tls_codec` (not CBOR) | 0.5.0 (2026-07-13), Apache-2.0 OR MIT, MSRV 1.85 | TLS presentation language (RFC 8446) as used by MLS: fixed field order, explicit lengths, no maps, so one encoding per value by construction; derive macros; `TlsVecU32`, `TlsByteVecU32` | Strictness of length checks [unverified] | README; S1 |

**Verdict:** only `dcbor` guarantees and enforces 4.2.1-compatible output. The spec writer's [unverified] notes in 00 section 4.1 are now confirmed for `ciborium` (no key sorting; its canonical helper is length-first) and `minicbor` (lenient decoding).

**Recommendation:** keep spec 00 section 4's fixed-schema, length-prefixed encoding. It has no maps, so no ordering question; it is short enough to write by hand and fuzz, or to express with `tls_codec =0.5.0`. Every verifier should also re-encode what it decoded and compare bytes before checking a signature. `dcbor` is the fallback if a self-describing format is ever needed: it is a single-maintainer implementation of an Internet-Draft, with 164,179 downloads in total.

## 17. Changes to plan section 3.7

### 17.1 Verdicts on the plan's claims

| Plan 3.7 claim | Verdict | Correct value or note |
|---|---|---|
| `opaque-ke` 4.x implements RFC 9807 | Confirmed | 4.0.0 "Synced implementation with RFC 9807" |
| Supports Argon2id as its stretching step | Confirmed | Feature `argon2`; pass parameters through a KSF type whose `Default` is ARG-S1 (section 3.3) |
| Earlier versions audited by NCC Group | Confirmed | v0.5.0 (OPAQUE Draft 03), June 2021; fixes in v1.2.0. The audited configuration shares neither group (Ristretto255) nor KSF (scrypt) with ARG-S1, and the OPRF now lives in the separate `voprf` crate, first published after the engagement (section 3.2) |
| RustCrypto `chacha20poly1305` gives XChaCha20-Poly1305 | Confirmed | `XChaCha20Poly1305` in 0.11.0 |
| ... audited by NCC Group | Confirmed, dated | February 2020, `chacha20poly1305` 0.3.0, whose XChaCha code the report does not discuss; nothing since (section 4.2) |
| P-256, HKDF, SHA-2 in software from `aws-lc-rs` | Corrected | OPAQUE and HPKE require RustCrypto `p256`, `hkdf`, `sha2`; `aws-lc-rs` only under TLS (section 5.4) |
| AWS-LC: FIPS-validated builds exist | Confirmed | CMVP #4631 (FIPS 140-3) covers AWS-LC FIPS 1.0.2 and 1.1.0. The AWS-LC-FIPS 4.x that `aws-lc-rs` 1.19.0 feature `fips` binds is, per its README, submitted to NIST and not yet certified (section 5.2) |
| HPKE choice "after reading the audit reports" | Corrected | Neither `hpke` nor `hpke-rs` has a published audit. Choice: `hpke =0.15.1` |
| CryptoKit HPKE accepts Secure Enclave keys directly | Confirmed | macOS 14 and later only; D-11 allows macOS 13 |
| `tss-esapi` on Linux; `windows` crate for CNG and TBS | Confirmed | Section 8 |
| Encrypted TPM sessions | Confirmed on Linux; unclear on Windows | Section 8.2 |
| Secure Enclave through a small Swift shim | Unclear until decision 7 | Confirmed under the recommended blob option; under the keychain option `security-framework` from Rust replaces the shim and keys move to the keychain (section 9) |
| SQLCipher through `rusqlite` | Confirmed | Provider choice (the vendored OpenSSL is 3.6.3, out of support) and RUSTSEC-2026-0459 (section 10) |
| `rustls` with the AWS-LC provider | Confirmed | Its default provider |
| Noise through `snow`, compiled to WebAssembly | Confirmed (library); WebAssembly build unverified | 0.10.0 is affected by RUSTSEC-2026-0626; pin 0.10.3. Audit exists (Trail of Bits; fixes in v0.10.0, two findings open); suite not yet decided (section 12) |
| `zeroize`, `secrecy`, `subtle`; `getrandom`; `tough` | Confirmed | Sections 13 to 15 |
| "Audit status moves ... M0 includes confirming the audited versions" | Done | Every audited version predates the recommended one by years |

### 17.2 Proposed replacement for the table in plan 3.7

| Need | Library and pin | Note |
|---|---|---|
| Password login | `opaque-ke =5.0.0-pre.0`, with `voprf =0.6.0-pre.2`, `argon2 =0.6.0`, `p256 =0.14.0` pinned directly | RFC 9807. OPRF P256-SHA256, `TripleDh<NistP256, Sha256>`, Argon2id KSF fixed by an ARG-S1 wrapper type. NCC audited v0.5.0 (2021; Ristretto255, scrypt); no targeted audit since |
| Authenticated encryption | `chacha20poly1305 =0.11.0` | `XChaCha20Poly1305`. NCC audited the 0.3 era (2020) |
| P-256, HKDF, SHA-2 | `p256 =0.14.0`, `ecdsa =0.17.0`, `hkdf =0.13.0`, `sha2 =0.11.1` | Never independently audited; Wycheproof vectors and differential tests against `aws-lc-rs` in CI; `crypto-bigint` at 0.7.9 or later |
| HPKE | `hpke =0.15.1` | Software seal and open. Chip opens on all three systems use Arg's external-Z composition (external review item) |
| TPM | `tss-esapi =7.7.0` on Linux; `windows =0.62.2` on Windows | Parameter-encrypted sessions on Linux; Windows path decided in the Windows spike |
| Secure Enclave | Recommended, the blob option: a small Swift shim over CryptoKit. The keychain option: `security-framework =3.7.0` | Decision 7. Blob option: `dataRepresentation` blobs, no entitlement or profile, blobs usable by any same-user process. Keychain option: data-protection keychain, entitlement and provisioning profile, key use bound to Arg's signature |
| Local database | `rusqlite =0.42.0`, `libsqlite3-sys =0.40.0`, `bundled-sqlcipher` | SQLCipher 4.20.0, raw-key mode; defence in depth over ciphertext. Crypto provider per system is decision 5; not the vendored OpenSSL (3.6.3, out of support) |
| TLS | `rustls =0.23.46` + `aws-lc-rs =1.19.0` | Hybrid post-quantum key exchange by default |
| App-to-extension channel | `snow =0.10.3` (from 2026-12-15) | Standard Curve25519 Noise suite, to be recorded as a decision; no `fallback` patterns; snow does not zeroize keys (section 12) |
| Memory handling | `zeroize =1.9.1`, `secrecy =0.10.3`, `subtle =2.6.1` | |
| Randomness | `getrandom =0.4.3` | `wasm_js` only in the extension build |
| Update verification | `tough =0.24.0` | TUF conformance tests in CI |
| Signed-statement encoding | none, or `tls_codec =0.5.0` | Fixed-schema encoding of spec 00 section 4; no CBOR |

Related edits:

1. **Plan 3.1**, last bullet: replace "accepts the trade because the P-256 implementation comes from AWS-LC" with the fact that software P-256 is RustCrypto's `p256`, unaudited, checked by Wycheproof and differential tests, and used only for sender-side ephemeral keys, user and recovery keys and OPAQUE, while device keys stay in the chips.
2. **Plan 3.7, external-review list:** add the OPAQUE KSF wrapper and the single external-Z decapsulation path on all three systems.
3. **Spec 00 sections 3.4 and 3.5** say "aws-lc-rs also validates" and call `r‖s` "aws-lc-rs's FIXED format". Under option A, `p256::PublicKey::from_sec1_bytes` does the library-side check (it also accepts compressed points, so the core's own 65-byte check stays mandatory, spike finding 4).
4. **Plan section 9:** add a differential test against `aws-lc-rs` and the TUF conformance suite.

Questions that need a decision, ranked:

1. **`opaque-ke` 5.0.0-pre.0 or 4.0.1** (section 3.4). Recommended: the pre-release, moving to 5.0.0 when it ships.
2. **Option A for software P-256** (section 5.4). It changes the plan's stated reason for accepting P-256.
3. **Noise suite for the extension channel** (section 12): standard Curve25519, outside ARG-S1, or non-standard P-256.
4. **Windows TPM path and session encryption** (section 8.2): Platform Crypto Provider, raw TBS with Arg's own sessions, or tpm2-tss over TBS.
5. **SQLCipher's provider, or SQLCipher at all** (section 10.2): CommonCrypto on macOS, an Arg-pinned OpenSSL on a supported series on Windows, and the distribution's or an Arg-pinned OpenSSL on Linux; or plain SQLite with ARG-S1 AEAD on the metadata columns. The vendored-OpenSSL feature is no longer an option (section 10.1).
6. **Raising the minimum macOS to 14** would make CryptoKit HPKE available everywhere on macOS; it is not needed if the single external-Z path is adopted.
7. **Secure Enclave key storage** (section 9): the keychain option, `security-framework` with the data-protection keychain, which needs a keychain-access-group entitlement and a provisioning profile and binds key use to Arg's signature; or the blob option, a Swift shim with CryptoKit blobs and no profile, whose blobs any same-user process can use. The two exclude each other: the keychain option withdraws platforms.md section 8, change 7, and the blob option keeps it. Recommended: the blob option, because the same-user exposure exists on Windows and Linux anyway and is better closed in the protocol (platforms.md section 9, problem 3; THREAT_MODEL.md T-END-02).
8. **Audit scope for OPAQUE** (section 3.2): whether the external review or the M4 code audit should also cover the `opaque-ke` 5.x and `voprf` 0.6 P-256 paths (OPRF P256-SHA256, 3DH, Argon2id KSF), which no audit has targeted. Plan 3.7 limits the first review targets to Arg's own composition, and the budget (D-10) is open.

### 17.3 Checks of the hpke-core spike's findings

| Spike claim | Verdict | Evidence |
|---|---|---|
| `hpke =0.15.1` passes RFC 9180 A.5.1 and A.3.1; 42 tests pass | Confirmed | Re-run 2026-11-28: 4 + 9 + 13 + 5 + 11 = 42 passed (S14) |
| `hpke` has no stable external-Z API; the helpers are `#[doc(hidden)]` | Confirmed | Section 6.3 |
| `hpke-rs` has a public `key_schedule` and a private ExtractAndExpand | Confirmed | Section 6.3 |
| `hpke-rs` does not check the length of `enc` | Confirmed | `dh_kem.rs` line 53 |
| `hpke-rs` advisories -0069, -0070, -0071 | Confirmed, and incomplete | RUSTSEC-2026-0072 in `hpke-rs-rust-crypto` (X25519 only) also exists |
| `hpke` has no advisories | Confirmed | S3 |
| `p256` does not normalize or enforce low-S | Confirmed | Section 7.1 |
| "CryptoKit HPKE accepts SE keys" [unverified in the spike] | Confirmed | Section 6.6 |
| The Secure Enclave returns DER [unverified in the spike] | Corrected | CryptoKit gives both `rawRepresentation` (`r‖s`) and DER; Security.framework's format is still [unverified] |
| `TPM2_Sign` returns `r` and `s` separately [unverified in the spike] | Confirmed from `tss-esapi`'s types | Section 7.1 |
| Open question on `aws-lc-rs` | Answered | Section 5.4 |
| Two routes the spike did not list | Added | A custom `hpke::Kem` on hidden items; a chip-backed `hpke-rs` provider through global state. Neither recommended |
| 0.15.2 only adds X-Wing | Not re-checked | |

## 18. Sources

All accessed 2026-11-28, except where an entry says 2026-12-08.

| ID | Source |
|---|---|
| S1 | crates.io API, `https://crates.io/api/v1/crates/<name>` and `.../<name>/<version>/dependencies`: versions, dates, licences, `rust-version`, downloads |
| S2 | Published crate archives, `https://static.crates.io/crates/<name>/<name>-<version>.crate`, read locally: opaque-ke 4.0.1 and 5.0.0-pre.0, voprf 0.5.0, argon2 0.6.0, hpke 0.15.1, hpke-rs 0.8.1, hpke-rs-crypto 0.8.0, hpke-rs-rust-crypto 0.8.0, hpke-rs-libcrux 0.8.1, aws-lc-rs 1.19.0, rustls 0.23.46, tss-esapi 7.7.0, tss-esapi-sys 0.6.0, windows 0.62.2 (three files), security-framework 3.7.0, swift-rs 1.0.9, libsqlite3-sys 0.40.0, sqlcipher-src 420.0.0, snow 0.10.0, tough 0.24.0, getrandom 0.4.3, secrecy 0.10.3, minicbor 2.3.1, minicbor-derive 0.19.5, ciborium 0.2.2, cbor4ii 1.2.5, dcbor 0.25.2, coset 0.4.2, serde_ipld_dagcbor 0.7.0, tls_codec 0.5.0; and from the local cargo registry chacha20poly1305 0.11.0, p256 0.14.0, ecdsa 0.17.0. On 2026-12-08: snow 0.10.3, `libsqlite3-sys-0.40.0/Cargo.lock`, and from the local registry elliptic-curve 0.14.3, chacha20 0.10.2 and opaque-ke 5.0.0-pre.0's `Cargo.toml` |
| S3 | RustSec advisory database, `https://github.com/rustsec/advisory-db`, `main` tarball: `crates/<name>/RUSTSEC-*.md` |
| S4 | RFC 9807, `https://www.rfc-editor.org/rfc/rfc9807.txt`, section 7 |
| S5 | RFC 9180, `https://www.rfc-editor.org/rfc/rfc9180.txt`, sections 4.1, 5.1, 5.2, 7.1 |
| S6 | RFC 8949, `https://www.rfc-editor.org/rfc/rfc8949.txt`, sections 4.2.1 and 4.2.3 |
| S7 | NCC Group, `https://www.nccgroup.com/research/public-report-whatsapp-opaque-ke-cryptographic-implementation-review/`; report PDF `https://fox-it.com/media/0uspzge5/_ncc_group_whatsappllc_opaque_report_2021-12-10_v13.pdf` (on 2026-11-28 its text was not extracted and details came partly from search results; its text was read on 2026-12-08) |
| S8 | NCC Group, `https://www.nccgroup.com/research/public-report-rustcrypto-aesgcm-and-chacha20pluspoly1305-implementation-review/` and `chacha20poly1305-0.11.0/README.md`. The page's report link, `https://research.nccgroup.com/wp-content/uploads/2020/02/NCC_Group_MobileCoin_RustCrypto_AESGCM_ChaCha20Poly1305_Implementation_Review_2020-02-12_v1.0.pdf`, redirects to a general page; the report was read on 2026-12-08 from the Internet Archive copy `http://web.archive.org/web/20241117121631/` + that URL |
| S9 | `https://raw.githubusercontent.com/facebook/opaque-ke/main/src/tests/test_opaque_vectors.rs` |
| S10 | 7ASecurity, `https://7asecurity.com/reports/pentest-report-opaque.pdf` (text PDF, read 2026-12-08); the opaque-ke version from `https://github.com/serenity-kit/opaque` `Cargo.toml` at commit 1ee4e25 (2023-08-14) |
| S11 | `/Library/Developer/CommandLineTools/SDKs/MacOSX26.2.sdk/System/Library/Frameworks/CryptoKit.framework/Modules/CryptoKit.swiftmodule/arm64e-apple-macos.swiftinterface` (lines 240–270, 492, 636–660 and the `HPKE` enums) |
| S12 | Swift programs run on this Mac (appendix A.1, A.2) |
| S13 | Rust program configuring `opaque-ke =5.0.0-pre.0` for ARG-S1 (appendix A.3) |
| S14 | `cargo test --locked --offline -p arg-spike-hpke-core -j 2` with a scratch `CARGO_TARGET_DIR` |
| S15 | AWS-LC, `https://raw.githubusercontent.com/aws/aws-lc/main/include/openssl/hpke.h` |
| S16 | AWS-LC, `https://raw.githubusercontent.com/aws/aws-lc/main/crypto/fipsmodule/ecdsa/ecdsa.c` |
| S17 | NIST CMVP certificate #4631, `https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4631` |
| S18 | Microsoft, `https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptsignhash` (does not state the ECDSA format) |
| S19 | rustls-cng, `https://docs.rs/rustls-cng/0.7.0/src/rustls_cng/signer.rs.html` |
| S20 | tpm2-tss, `https://raw.githubusercontent.com/tpm2-software/tpm2-tss/master/src/tss2-tcti/tcti-tbs.c` |
| S21 | Zetetic, `https://www.zetetic.net/sqlcipher/design/` and `https://www.zetetic.net/sqlcipher/sqlcipher-api/` |
| S22 | Search for SQLCipher audits (none found); NIST CMVP #4708, `https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4708` (search result) |
| S23 | Cure53, `https://cure53.de/pentest-report_rustls.pdf`; `https://jbp.io/2020/06/14/rustls-audit/`; `https://api.github.com/repos/rustls/rustls/contents/audit` |
| S24 | 1Password, `https://1password.com/blog/strengthening-snow-for-the-open-source-community`; Trail of Bits, `https://github.com/trailofbits/publications/blob/master/reviews/2024-03-agilebits-snow-securityreview.pdf` (text PDF, read 2026-12-08) |
| S25 | AWS security bulletin 2026-019, `https://aws.amazon.com/security/security-bulletins/2026-019-aws/` |
| S26 | `spikes/hpke-core/README.md` and `src/external_z.rs` |
| S27 | `docs/spec/00-overview.md` sections 2.3, 3, 4 |
| S28 | `docs/PLAN.md` sections 3.1, 3.2, 3.7, 9; `docs/DECISIONS.md` (ARG-S1, D-09, D-11, E-02) |
| S29 | Search results on tough CVE-2025-2888 and CVE-2025-2886 (`https://www.wiz.io/vulnerability-database/cve/cve-2025-2888`, `.../cve-2025-2886`), not opened |
| S30 | Search results on AWS-LC formal verification (`https://www.nist.gov/document/formal-verification-cryptographic-software-aws-current-practices-and-future-trends`), not opened |
| S31 | RustSec advisory database, `main`, read 2026-12-08: `crates/snow/RUSTSEC-2026-0626.md`, `crates/crypto-bigint/RUSTSEC-2026-0387.md` (resolution text), and the `crates/openssl-src/` listing |
| S32 | snow on GitHub, read 2026-12-08: release notes `https://github.com/mcginty/snow/releases/tag/v0.10.3`; the compare API (`https://api.github.com/repos/mcginty/snow/compare/<commit>...v0.10.0`) for the Trail of Bits resolving commits |
| S33 | RustCrypto at the commits NCC reviewed, read 2026-12-08: `https://raw.githubusercontent.com/RustCrypto/AEADs/a15698fdba23ffb17b84d9ecaa2c9c80706ecf03/chacha20poly1305/Cargo.toml` and the `stream-ciphers` tree at `1235638004c21dee4e76af4cc932cf1cd815e8f9` |
| S34 | OpenSSL, read 2026-12-08: `https://openssl-library.org/source/` (supported series and end-of-life dates) and `https://openssl-library.org/news/vulnerabilities/` |
| S35 | Security.framework headers in the installed SDK, `/Library/Developer/CommandLineTools/SDKs/MacOSX26.2.sdk/System/Library/Frameworks/Security.framework/Headers/`: `SecItem.h` line 1094, `SecKey.h` line 1257, and no `kSecAttrTokenOID` (read 2026-12-08) |

## Appendix A. What was run

### A.1 ECDSA high-S measurement (Swift, CryptoKit)

For a software `P256.Signing.PrivateKey` and a `SecureEnclave.P256.Signing.PrivateKey`: sign 64 distinct messages; count signatures whose `s` (bytes 32–63 of `rawRepresentation`) exceeds `(n − 1)/2`; build `r ‖ (n − s)` and check whether `publicKey.isValidSignature` accepts it. Output:

```text
CryptoKit software P256: high-S 28 of 64; CryptoKit verify accepted the (r, n-s) twin in 64 of 64
SecureEnclave.isAvailable = true
CryptoKit Secure Enclave P256: high-S 37 of 64; CryptoKit verify accepted the (r, n-s) twin in 64 of 64
SE signature rawRepresentation bytes: 64  derRepresentation first byte: 0x30
```

### A.2 Secure Enclave HPKE with the ARG-S1 suite (Swift, CryptoKit)

`HPKE.Ciphersuite(kem: .P256_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .chaChaPoly)`; seal to a new Secure Enclave key-agreement key with `HPKE.Sender`, open with `HPKE.Recipient(privateKey: seKey, ...)`; then compare the enclave's `sharedSecretFromKeyAgreement` bytes with the software side's. Output:

```text
SE HPKE open with ARG-S1 suite: true enc bytes: 65 ct bytes: 33
SE ECDH raw Z bytes: 32 equal to software-side Z: true
```

Both programs were compiled with `swiftc -O` and run as unsigned command-line binaries with no entitlements.

### A.3 OPAQUE for ARG-S1 (Rust)

A standalone crate with `opaque-ke =5.0.0-pre.0` (feature `argon2`), `argon2 =0.6.0`, `p256 =0.14.0` (features `arithmetic`, `oprf`, `ecdh`), `sha2 =0.11.1` and the cipher suite of section 3.3, built in release mode. It ran registration and login with `ClientRegistrationFinishParameters::default()` and `ClientLoginFinishParameters::default()` (KSF `None`, so the wrapper's ARG-S1 default applied). Resolved: `voprf 0.6.0-pre.2`, `elliptic-curve 0.14.3`, `crypto-bigint 0.7.11`. Output:

```text
registration (one Argon2id run): 110.266417ms
login (one Argon2id run): 102.212375ms
export_key equal at registration and login: 32 bytes
```

The scratch programs live outside the repository and are not kept; this appendix and section 3.3 hold everything needed to repeat them.
