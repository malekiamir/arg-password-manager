# Spike: Windows TPM probe (`arg-spike-windows-pcp`)

Milestone M0. Throwaway code (docs/DECISIONS.md E-04); nothing here moves into product crates without review in M1.

**Status: built and unit-tested on the development Mac; never run on Windows.** This Mac has no Windows and no TPM. Every result below is a command run on the Mac on 2026-12-08, after the M0 round-2 review fixes (the first build was checked on 2026-11-28). Nothing in this README claims a Windows result. The probe exists so that one run on a real Windows machine answers the open Windows questions; docs/m0/manual-tests.md, section "Windows TPM probe", says who runs it where.

**Update, 2026-12-24:** the probe ran on Windows for the first time, in CI on a virtual machine without a TPM. It ran to the end and reported that there is no TPM (docs/m0/ci.md, section 7.1). The Windows questions are still open.

Sources were read on 2026-11-28, and three more on 2026-12-08 (see "Sources"). Claims not checked against a source or a run are marked [unverified].

## What it answers

The binary `arg-windows-pcp-probe` has five commands:

- **probe** (the default, no command word): eight steps against the Microsoft Platform Crypto Provider (PCP) and TPM Base Services (TBS). It writes one JSON report.
- **`reopen --run-id ID [--open DIR]`**: opens the keys that an earlier `--keep` run left, and uses each once. With `--open DIR`, it also opens every cross-OS sealed message in DIR that is addressed to the kept ECDH key, inside the PCP. It creates and deletes nothing. It is used for the copy test and the cross-OS matrix.
- **`export-blob --run-id ID --dir DIR`**: opens the same kept keys and writes each one's `OpaqueKeyBlob` (`NCryptExportKey(BCRYPT_OPAQUE_KEY_BLOB)`), with its public key, to a file in DIR. It creates and deletes no key.
- **`import-blob --dir DIR`**: imports every such file in DIR into this machine's PCP (`NCryptImportKey(BCRYPT_OPAQUE_KEY_BLOB)`), uses each imported key once, and deletes the imported copy. On the exporting machine this is a control; on another machine it is the copy test without the PCP's undocumented key directory (finding R2-003 (c)).
- **`seal (--to HEX | --to-file PATH) --out DIR`**: writes one cross-OS sealed-message file to a P-256 public key. It is software only and runs on every OS.

Probe steps:

| Step | Question | Plan reference | Report keys (`summary`) |
|---|---|---|---|
| 0 | Which Windows build, architecture, privilege level and TPM version? | D-11 | `elevated`, `tpm_version_from_tbs` |
| 1 | Does `MS_PLATFORM_CRYPTO_PROVIDER` open, and what does `NCryptEnumAlgorithms` list for each operation class? | "Requirement 4", Windows row | `pcp_opened`, `pcp_lists_ecdh_p256`, `pcp_lists_ecdh_generic`, `pcp_lists_ecdsa_p256` |
| 2 | Can the PCP create a persisted, non-exportable ECDH P-256 key? Does `NCryptSecretAgreement` + `NCryptDeriveKey(BCRYPT_KDF_RAW_SECRET)` give Z, and in which byte order? How long is that output when x starts with a zero byte? Does an ARG-S1 HPKE message sealed in software open with the TPM's Z? Do the in-PCP `BCRYPT_KDF_HASH` and `BCRYPT_KDF_HMAC` routes give SHA-256(Z) and RFC 9180's `eae_prk`? Does the PCP refuse an off-curve peer point? | Section 11 "Claims that still need checking", item 1; section 3.7 (HPKE with chip-side key agreement); M0 exit | `pcp_ecdh_p256_key`, `ecdh_public_key`, `z_byte_order`, `pcp_ecdh_kdf_hash_matches`, `pcp_ecdh_eae_prk_via_kdf_hmac`, `pcp_ecdh_leading_zero_x`, `hpke_open_with_tpm_z`, `pcp_rejects_off_curve_point` |
| 3 | Does a persisted PCP ECDSA P-256 key sign, and do its signatures verify in software after low-S normalization? | Section 3.1 `DK_sig`; docs/spec/00-overview.md section 3.5 | `ecdsa_p256`, `ecdsa_high_s` |
| 4 | Fallback: does a PCP RSA-2048 key decrypt RSA-OAEP-SHA256 made in software, with an empty label and with a NUL-terminated label? | "Requirement 4", Windows row (fallback) | `rsa_oaep_sha256` |
| 5 | Is private-key export refused? What do the platform-type and TPM-version properties say? Which TPM object attributes do the keys carry? Where do key files appear? Can `NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY` be set before `NCryptFinalizeKey`, and does the key then carry `noDA` (spec 07 section 3.1's fallback, finding R2-026)? | "Requirement 4"; section 3.2 (DA behaviour); M0 copy test | `export_refused`, `pcp_platform_type`, `ecdh_key_tpm_attributes`, `key_file_directories`, `pcp_no_da_settable` |
| 6 | Without admin rights: are the EK certificates readable? Can an attestation identity key (AIK) be created, and with which signature hash? Does `NCryptCreateClaim` certify a PCP key (`NCRYPT_CLAIM_WEB_AUTH_SUBJECT_ONLY`, `NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT`) and the platform (`NCRYPT_CLAIM_PLATFORM`)? Can this user tie the AIK to the EK by credential activation? | Section 3.5 (attestation evidence, tiers) | `ek_certificates_readable`, `aik_created`, `aik_scheme`, `aik_scheme_hash`, `key_attestation_web_authn`, `key_attestation_authority_and_subject`, `platform_claim`, `credential_activation` |
| 7 | Can a standard user send TPM2_GetCapability through TBS? What are `TPM_PT_MAX_AUTH_FAIL`, `TPM_PT_LOCKOUT_INTERVAL`, `TPM_PT_LOCKOUT_RECOVERY` and `TPM_PT_PERMANENT` (lockoutAuthSet)? Does the TPM implement TPM2_ECDH_ZGen? | Section 3.2 "Limits of local unlock" | `tbs_get_capability`, `tpm_manufacturer`, `dictionary_attack`, `tpm_implements_ecdh_zgen` |
| 8 | Are all created keys deleted, and are their files gone? With `--keep`, the keys are kept for `reopen`. | Hygiene | `keys_deleted`; with `--keep`, `kept_run_id` |

`reopen` steps:

| Step | Question | Report keys (`summary`) |
|---|---|---|
| 0 | The same as the probe's step 0 (which user, which machine) | `elevated`, `tpm_version_from_tbs` |
| R1 | Does `NCryptOpenKey` (`NCRYPT_SILENT_FLAG`) open the kept `-ecdh` key (or `-ecdh-generic`) and the `-ecdsa` key? Does `NCryptEnumKeys` list them? | `reopen_run_id`, `pcp_opened`, `ecdh_key_listed`, `ecdsa_key_listed`, `ecdh_key_open`, `ecdsa_key_open` |
| R2 | Does each opened key work? This covers four PCP ECDH rounds compared with software Z, one HPKE open (and a tampered copy refused), every cross-OS message in `--open DIR` addressed to the key, and one signature verified in software. | `ecdh_public_key`, `reopen_ecdh`, `reopen_hpke_open`, `xos_messages` (only with `--open`), `reopen_signature`, `reopen_verdict` |

`export-blob` and `import-blob` steps (both start with step 0; `export-blob` then runs R1 as above):

| Step | Question | Report keys (`summary`) |
|---|---|---|
| B1 | Does `NCryptExportKey(BCRYPT_OPAQUE_KEY_BLOB)` export each kept key, and is each written to `DIR\arg-pcp-<ID>-<role>.opaque.json`? | `blob_files_written`, `blob_files` |
| I1 | Does `NCryptImportKey(BCRYPT_OPAQUE_KEY_BLOB)` accept each blob in this PCP, and does the imported key work (one ECDH compared with software Z for the file's public key, or one signature verified against it), or does the TPM refuse it? | `import_verdict`, `import_results`, `import_files`, `import_keys_deleted` |

Terms:
- **PCP**: the Microsoft Platform Crypto Provider, the CNG key storage provider (KSP) backed by the TPM.
- **CNG**: Windows Cryptography API: Next Generation. `NCrypt*` functions use key storage providers; `BCrypt*` functions use software primitive providers.
- **TBS**: TPM Base Services, the Windows API that passes raw TPM commands (`Tbsip_Submit_Command`).
- **Z**: the ECDH shared secret, the 32-byte big-endian x-coordinate of `sk · P`. RFC 9180 DHKEM(P-256) needs exactly this.
- **TRUNCATE**: `BCRYPT_KDF_RAW_SECRET`, the `NCryptDeriveKey` option that returns the raw secret.
- **KDF_HASH, KDF_HMAC**: `BCRYPT_KDF_HASH` and `BCRYPT_KDF_HMAC`. These `NCryptDeriveKey` options hash Z inside the provider, so Z never leaves it.
- **eae_prk**: RFC 9180's `LabeledExtract("", "eae_prk", Z)` for DHKEM(P-256). This is HMAC-SHA256 with a zero key over `"HPKE-v1" ‖ "KEM" ‖ 0x0010 ‖ "eae_prk" ‖ Z` (`src/kdf.rs`).
- **EK**: the endorsement key, the TPM's built-in identity key. The TPM maker issues its certificate.
- **AIK**: an attestation identity key, a restricted TPM signing key that signs only TPM-generated statements (here, TPM2_Certify output about another key).
- **Credential activation**: a verifier runs TPM2_MakeCredential to encrypt a secret to the EK, bound to the AIK's name. Only the TPM that holds both keys can recover it (TPM2_ActivateCredential). This ties the AIK to the EK certificate.
- **DA**: the TPM's dictionary-attack protection (failure counter and lockout).
- **external-Z path**: `arg-spike-hpke-core`'s `external_z::open_with`. The chip returns Z, and our RFC 9180 composition does the rest (spikes/hpke-core/README.md).
- **Cross-OS message**: an hpke-core `xos` file (`*.xos.json`). It holds a fixed plaintext sealed with ARG-S1 to one public key, so any spike on any OS can open it (`arg_spike_hpke_core::xos`).

## How to run it (on Windows)

### Prerequisites

- Windows 10 21H2 or later, or Windows 11, with TPM 2.0 enabled. docs/research/platforms.md section 3.1 reports that ECC keys in the PCP need Windows 10 21H2 or later (one secondary source, [W8] there).
- A **standard (non-administrator) user** for the main run. The questions are about what Arg can do without admin rights.
- To build on the machine itself: Rust through `rustup-init.exe` (the repository's `rust-toolchain.toml` pins 1.100.0 and rustup installs it), and the Visual Studio Build Tools with the "Desktop development with C++" workload, which provide the MSVC linker and the Windows SDK [unverified on a clean machine]. The probe does not need the Windows SDK headers; the `windows` crate carries its own declarations.

### Build

In PowerShell, from the repository root:

```powershell
cargo build -j 4 --release -p arg-spike-windows-pcp --bin arg-windows-pcp-probe
```

To copy the `.exe` to other machines (one build, many TPMs), first link the C runtime statically, so the target machines do not need the Visual C++ redistributable [unverified here]:

```powershell
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo build -j 4 --release -p arg-spike-windows-pcp --bin arg-windows-pcp-probe
```

For Arm64 Windows (Snapdragon X): run `rustup target add aarch64-pc-windows-msvc`, then add `--target aarch64-pc-windows-msvc`. This was not checked here: that target is not installed on this Mac [unverified]. An unsigned `.exe` copied through a browser may need `Unblock-File .\arg-windows-pcp-probe.exe`.

### Run

From a normal (not "Run as administrator") PowerShell window:

```powershell
.\target\release\arg-windows-pcp-probe.exe --out probe-standard-user.json
```

It prints progress to stderr (`step 2: ecdh_p256` … `step 2: pass`), prints the report to stdout, and writes the report file. Expect a run to take from a few seconds to a few minutes: RSA key generation in step 4 is slow on some TPMs [unverified range]. Step 2 also does software ECDH operations to find a peer whose shared x starts with a zero byte: about 256 on average, and at most 4096 (time not measured). An optional second run, elevated, shows what changes with admin rights:

```powershell
# In a PowerShell window opened with "Run as administrator":
.\target\release\arg-windows-pcp-probe.exe --out probe-admin.json
```

Probe options:
- `--keep`: do not delete the keys; the note in step 8 prints the `reopen` command.
- `--cleanup`: delete keys left by an earlier run (names start with `arg-spike-pcp-`).
- `--include-identifiers`: also record EK certificate bytes, fingerprints, EK and SRK public keys, and the EK name; see "Privacy".
- `--ecdh-rounds N`, `--sign-rounds N`, `--out PATH`, `--help`.

Exit codes:
- 0: the run reached the end, whatever it found.
- 1: the report file (or, for `seal`, the message file) could not be written. A blob file that `export-blob` could not write shows in `summary.blob_files_written`, not in the exit code.
- 2: bad arguments, or a Windows-only command on another OS.

**Use the kept keys again (copy test, persistence).** Run `--keep`, note `summary.kept_run_id`, and later (or on another machine, after copying the key files that `summary.key_file_directories` points to):

```powershell
.\arg-windows-pcp-probe.exe reopen --run-id 1a2b3c4d --out reopen.json
```

**Cross-OS matrix.** Seal to the kept key's public key (`summary.ecdh_public_key` of the `--keep` run, 130 hex digits) on any OS, then open the messages inside the PCP:

```text
arg-windows-pcp-probe seal --to 04ab…(130 hex digits) --out xos-in        # any OS; prints the file path
.\arg-windows-pcp-probe.exe reopen --run-id 1a2b3c4d --open xos-in --out reopen-xos.json
```

`seal --to-file PATH` reads the key from a file instead, as 65 raw bytes or as the hex text. Each `seal` writes one new file and never overwrites one. Other spikes' `xos` files in the same directory are opened too, if they are addressed to this key; files for other keys are listed and skipped.

**Copy test through the key blob.** This route does not depend on where the PCP keeps key files. On machine P, while the kept keys exist:

```powershell
.\arg-windows-pcp-probe.exe export-blob --run-id 1a2b3c4d --dir blobs-P --out export-P.json
.\arg-windows-pcp-probe.exe import-blob --dir blobs-P --out import-P.json       # control: must work on P
```

Then copy the `blobs-P` folder to machine Q and run `import-blob --dir blobs-P --out import-P-on-Q.json` there. Read `summary.import_verdict` ("How to read the report"). The files hold each test key's `OpaqueKeyBlob` and public key; an existing file is never overwritten, so use a new folder for each export.

The gated test runs the whole probe and checks only the probe's own integrity (no step ends in `error`, every key is deleted):

```powershell
$env:ARG_TEST_TPM = "1"
cargo test -j 4 -p arg-spike-windows-pcp --test tpm_probe -- --nocapture
```

### What the probe changes on the machine

- **Keys.** A normal run creates at most six persisted user keys in the PCP: one for ECDH, one for ECDSA, one for RSA, one AIK, and in step 5 one more ECDH and one more ECDSA key made with `NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY`. Eight names are possible, because two are fallbacks tried only when the first form is refused: `arg-spike-pcp-<run id>-ecdh` (fallback `-ecdh-generic`), `-ecdsa`, `-rsa-oaep`, `-aik-ecdsa` (fallback `-aik-rsa`), `-ecdh-noda` and `-ecdsa-noda`. Step 8 deletes the keys unless `--keep` is given; with `--keep` the two no-DA keys are kept too, and `--cleanup` deletes them. It then reopens by name every key that reached `NCryptFinalizeKey`, in case one whose finalization reported an error was stored anyway. A key counts as gone only if that reopen fails with `NTE_BAD_KEYSET` or `NTE_NOT_FOUND`; any other error lists it under `deletion_unconfirmed`.
- **A transient TPM object.** Step 6 loads the EK's public area into the NULL hierarchy (TPM2_LoadExternal) for credential activation, and then flushes it (TPM2_FlushContext). TBS would also flush it when the context closes. No persistent TPM object is created.
- **Authorization and DA.** The probe never supplies a password or PIN, and it creates no key with one. The PCP uses its own stored authorization for its keys and hierarchies; the probe does not touch that data. Through TBS, the probe sends only commands that need no authorization: TPM2_GetCapability (step 7), and TPM2_LoadExternal, TPM2_MakeCredential and TPM2_FlushContext (step 6). The one command that does use authorization, TPM2_ActivateCredential, is sent by the PCP itself during `NCryptSetProperty(PCP_TPM12_IDACTIVATION)`. It uses the AIK's PCP-held authorization and the endorsement hierarchy's authorization. Hierarchy authorizations are exempt from DA [TPM 2.0 Part 1, not re-read this session]. So the probe itself never sends a wrong authorization value, and should not add to the DA failure counter or the TBS standard-user throttle (docs/research/platforms.md section 3.3) [unverified: what the PCP does internally].
- **`import-blob` and DA.** On another machine the TPM is expected to refuse the blob at TPM2_Load, whose integrity check is not an authorization check and should not count toward DA [TPM 2.0 Part 1, not re-read this session]. On the exporting machine (the control), the imported key is used with whatever authorization the PCP takes from the blob. If the PCP kept a key's authorization outside the `OpaqueKeyBlob`, that first use would fail authorization and could count one DA failure per key, at most two [unverified; the probe's keys have no PIN]. Such a failure is reported as inconclusive, never as a refusal.
- **Checkpoints.** After every step, the probe rewrites the report file with what it knows so far (`"partial": true`). An access violation inside a Windows call cannot be caught. If the probe dies, the partial file lists the keys to delete, and `--cleanup` deletes them.
- **Settings.** It never changes TPM settings, ownership or policy.
- **`reopen`** creates no key and deletes no key; it only opens and uses them. **`export-blob`** creates and deletes no key; it writes one new file per kept key into the given directory. **`import-blob`** creates at most one persisted key per file (`arg-spike-pcp-<new run id>-import-<source run id>-<role>`), deletes it after use and confirms by name that it is gone (`summary.import_keys_deleted`); `--cleanup` deletes any it left. **`seal`** writes one new file into the given directory.

## What each step does

| Step | Calls (all with `NCRYPT_SILENT_FLAG` where the API takes it) | Recorded |
|---|---|---|
| 0 | Registry `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (ProductName, DisplayVersion, CurrentBuild, UBR, EditionID, InstallationType); `OpenProcessToken` + `GetTokenInformation(TokenElevation)`; `Tbsi_GetDeviceInfo` | OS build (`windows_11_by_build` is `CurrentBuild >= 22000`, because ProductName says "Windows 10" on Windows 11), architecture, elevation, TPM version and interface type (the latter is documented as "Reserved") |
| 1 | `NCryptOpenStorageProvider(MS_PLATFORM_CRYPTO_PROVIDER)`; `NCryptEnumAlgorithms` for all (0), cipher, hash, asymmetric encryption, secret agreement, signature and key derivation; `NCryptIsAlgSupported` for ECDH_P256, ECDH, ECDSA_P256, ECDSA, RSA | Each list with name, class, operation bits and flags |
| 2 | 1. `NCryptCreatePersistedKey(ECDH_P256)` with Export Policy = 0 and Key Usage = `NCRYPT_ALLOW_KEY_AGREEMENT_FLAG`, then `NCryptFinalizeKey`. If that fails, the same with `ECDH` and `ECCCurveName = nistP256`.<br>2. `NCryptExportKey(BCRYPT_ECCPUBLIC_BLOB)`.<br>3. Peers are imported with the key's own export magic. If the PCP refuses a test import with that magic, they use `BCRYPT_ECDH_PUBLIC_P256_MAGIC`.<br>4. N rounds (default 16): a software ephemeral key; its public key imported into the PCP (`NCryptImportKey`); `NCryptSecretAgreement`; `NCryptDeriveKey(TRUNCATE)`; the output compared with software ECDH (`p256` through hpke-core) in both byte orders.<br>5. Once per run, each with a fresh peer and a fresh agreement: `NCryptDeriveKey(BCRYPT_KDF_HASH, SHA-256)` compared with SHA-256(software Z), and `NCryptDeriveKey(BCRYPT_KDF_HMAC, SHA-256, KDF_HMAC_KEY = 32 zero bytes, KDF_SECRET_PREPEND = "HPKE-v1KEM" 0x0010 "eae_prk")` compared with RFC 9180's `eae_prk` from software Z.<br>6. A software search over at most 4096 ephemeral keys for one whose shared x starts with a zero byte (about 1 in 256 do). Then one PCP TRUNCATE call with that peer, and both KDF routes again.<br>7. If the rounds agree on one byte order: 5 HPKE messages (0 B to 16 KiB) sealed in software and opened through hpke-core's external-Z path with the TPM's Z, plus a flipped ciphertext byte and an off-curve `enc`, which must fail.<br>8. Last, an off-curve peer point given to the PCP. This is judged only if valid points worked at least once. | Which byte order matched in how many rounds; output lengths; outputs longer than 32 bytes, described by their first and last 32 bytes (`over_long_outputs`); median latency; `peer_import_magic`; `kdf_routes`; `leading_zero_x` (software keys tried, the PCP's output length, the classification, whether the converted output equals Z, and both KDF routes); each HPKE case; whether and where the PCP refused the off-curve point, and whether its error code equals the one valid points got. If the first agreement fails, one attempt with the peer key in the software KSP (expected to fail, docs/research/platforms.md [W7]) |
| 3 | `NCryptCreatePersistedKey(ECDSA_P256)`, finalize, export the public key. N rounds (default 40): SHA-256 of a random message, `NCryptSignHash`, hpke-core `is_low_s`, `normalize_low_s`, `verify` and `verify_prehash`, and a tampered message | Signature lengths (r‖s expected; DER is converted if it appears), high-S count, verify counts, latency |
| 4 | Provider properties `PCP_TPM_IFX_RSA_KEYGEN_VULNERABILITY` and `_PROHIBITED`. `NCryptCreatePersistedKey(RSA)` with Length 2048 and Key Usage decrypt; export `BCRYPT_RSAPUBLIC_BLOB`. Encrypt 32 random bytes with `BCryptEncrypt` (Microsoft Primitive Provider, software, OAEP with SHA-256), then `NCryptDecrypt` with `NCRYPT_PAD_OAEP_FLAG`. Two label cases count: the empty label, and `arg spike label\0` with its NUL on both sides. TPM 2.0's TPM2_RSA_Decrypt refuses a non-empty label that does not end in 0x00 (reference implementation `RSA_Decrypt.c`, as quoted by the M0 round-2 review; not re-read). Two diagnostic cases do not count: the unterminated label, and a cross case (encrypt with the NUL, decrypt without) that shows whether the PCP appends the NUL itself | For each case: counted or not, label lengths, whether the plaintext is equal, whether a tampered ciphertext was refused |
| 5 | Provider properties: `PCP_PLATFORM_TYPE`, `PCP_PROVIDER_VERSION`, `PCP_TPM_VERSION`, `PCP_TPM_MANUFACTURER_ID`, `PCP_TPM_FW_VERSION`, `Impl Type`, `Version`, `PCP_ALTERNATE_KEY_STORAGE_LOCATION`.<br>Per key: Export Policy, Algorithm Name, Key Usage, Unique Name, UI Policy, `PCP_KEY_USAGE_POLICY`, `PCP_EXPORT_ALLOWED`, `PCP_PASSWORD_REQUIRED`, `PCP_NO_DA_PROTECTION`, `PCP_PLATFORM_TYPE`, `PCP_PLATFORMHANDLE`, `PCP_TPM2BNAME`.<br>Export attempts that must fail: `ECCPRIVATEBLOB`/`RSAPRIVATEBLOB`, `PKCS8_PRIVATEKEY`, and setting Export Policy to allow export after finalization. The last counts as refused if the PCP refuses the new policy, or if it accepts the policy (`policy_set_accepted`) but the private export that follows still fails.<br>Export of `OpaqueKeyBlob` (the TPM-wrapped key), parsed as `PCP_20_KEY_BLOB` → TPM2B_PUBLIC → TPMT_PUBLIC.<br>**No-DA keys** (`data.no_da_before_finalize`): `NCryptCreatePersistedKey` of `ECDH_P256` (`-ecdh-noda`) and `ECDSA_P256` (`-ecdsa-noda`), Export Policy 0 and Key Usage as in steps 2 and 3, then `NCryptSetProperty(PCP_NO_DA_PROTECTION)` with a DWORD 1, and, if that is refused with an error that is not TPM-class, with a single byte 1 (the value format is undocumented [unverified]). The key is finalized even if the property is refused. Then the property read back, the `OpaqueKeyBlob`'s TPMT_PUBLIC, and one use (one ECDH compared with software Z, or one signature verified in software).<br>A file snapshot of `Microsoft\Crypto` under `%LOCALAPPDATA%`, `%APPDATA%` and `%ALLUSERSPROFILE%`, taken before step 1 and again here (after the no-DA keys) | Refusals with codes. TPM object attributes (`fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `userWithAuth`, `noDA`, `sign`/`decrypt`), scheme and curve. Whether the TPMT_PUBLIC matches the exported key, and whether its computed name matches `PCP_TPM2BNAME`. For each no-DA key: each `NCryptSetProperty` and `NCryptFinalizeKey` result, the `noDA` bit and the use. The no-DA keys' export refusals are not counted in `export_refused`. New or changed files with size and first 8 bytes, and whether a file contains a key's TPM2B_PRIVATE |
| 6 | **EK certificates.** Provider properties `PCP_EKCERT`, `PCP_EKNVCERT`, `PCP_RSA_EKCERT`, `PCP_RSA_EKNVCERT`, `PCP_ECC_EKCERT`, `PCP_ECC_EKNVCERT` and `PCP_INTERMEDIATE_CA_EKCERT`. A pointer-sized value is treated as a certificate-store handle, as google/go-attestation does; a value starting with `0x30` is treated as DER. `PCP_EKPUB`, `PCP_RSA_EKPUB`, `PCP_ECC_EKPUB` and `PCP_SRKPUB` (length only).<br>**AIK.** `ECDSA_P256` with `PCP_KEY_USAGE_POLICY = NCRYPT_PCP_IDENTITY_KEY`. If that is refused, RSA-2048 with the RSASSA-SHA256 scheme properties (Chromium's settings). These properties are required: if the PCP refuses them, no RSA AIK is made. `PCP_TPM12_IDBINDING` on the AIK. The AIK's scheme and hash are read from its `OpaqueKeyBlob` TPMT_PUBLIC.<br>**Claims.** `NCryptCreateClaim`: `WEB_AUTH_SUBJECT_ONLY` for the ECDSA and ECDH keys, with a 32-byte nonce in `NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE` (Chromium's call); `AUTHORITY_AND_SUBJECT` with and without that nonce; `PLATFORM` with PCR mask `0x00FFFFFF` and a nonce, with the AIK first as subject, then as authority. `PCP_TPM12_KEYATTESTATION` on each key.<br>**Credential activation.** The verifier's half runs on the same TPM: the `PCP_EKPUB` (or `PCP_RSA_EKPUB`) modulus is put in the TCG default EK template L-1 (RSA-2048, AES-128-CFB, PolicySecret(endorsement)). Then TBS TPM2_LoadExternal(TPM_RH_NULL), TPM2_MakeCredential(32 random bytes, the AIK's name) and TPM2_FlushContext. The device's half is `NCryptSetProperty(AIK, PCP_TPM12_IDACTIVATION, TPM2B_ID_OBJECT ‖ TPM2B_ENCRYPTED_SECRET)`, then `NCryptGetProperty` of the same property, which must return the 32 bytes. This is the flow go-attestation uses | **Per certificate:** issuer, subject, validity (day only), algorithm OIDs, extension OIDs, and Authority Information Access and Subject Alternative Name as Windows formats them.<br>**Per WebAuthn statement:** TPMS_ATTEST parsed; the type is TPM_ST_ATTEST_CERTIFY; extraData equals the nonce; the certified name equals the name of the statement's TPMT_PUBLIC; that public key equals the exported key; `fixedTPM`. The AIK signature is verified in software: first with SHA-256, then with SHA-1, which is reported but never counted. Also recorded: `signature_form` (raw, TPMT_SIGNATURE or DER), `signature_hash_claimed` and `aik_signature_hash`.<br>**Other claims:** length, header DWORDs, and offsets of the TPM_GENERATED magic.<br>**Credential activation:** each call and its result, and whether the TPM's EK name equals the computed one. The EK name itself is recorded only with `--include-identifiers` |
| 7 | `Tbsi_Context_Create` (TBS_CONTEXT_PARAMS2, TPM 2.0). A hand-built TPM2_GetCapability (`src/tpm.rs`, unit-tested) for fixed properties (0x100–0x12F), variable properties (0x200–0x21F), ECC curves, algorithms and commands, following `moreData` | Raw properties; manufacturer, vendor string, firmware version, spec revision; TPMA_PERMANENT and TPMA_STARTUP_CLEAR decoded; DA values and the arithmetic bound on guesses per day (this assumes nobody resets the counter); curve list; algorithm list; whether TPM2_ECDH_ZGen, TPM2_Certify, TPM2_ActivateCredential and other commands are implemented |
| 8 | `NCryptDeleteKey` on each handle; `NCryptOpenKey` by name to confirm; `NCryptEnumKeys` for leftovers from this run; the files from step 5 checked again. With `--keep`, none of these: the note gives the `reopen` command | Per key, the error from the reopen attempt. Only `NTE_BAD_KEYSET` or `NTE_NOT_FOUND` counts as gone; other keys are listed in `deletion_unconfirmed`. Also leftovers and files still present. With `--keep`: `kept_keys` |
| R1 | `NCryptOpenStorageProvider`; `NCryptEnumKeys`; `NCryptOpenKey(arg-spike-pcp-<id>-ecdh)` (then `-ecdh-generic`, only if the first is not found) and `-ecdsa`, with `NCRYPT_SILENT_FLAG` | Each open attempt with its HRESULT; whether `NCryptEnumKeys` lists each key |
| R2 | ECDH key: export the public key, then 4 rounds of PCP TRUNCATE compared with software Z. If they agree: one ARG-S1 HPKE open (and the same ciphertext with a flipped byte, which must fail). With `--open DIR`: every `*.xos.json` in DIR addressed to this key is opened through the external-Z path, along with its tampered copy, which must fail with `OpenFailed`. ECDSA key: one `NCryptSignHash`, verified in software after low-S normalization | Per call, the HRESULT. Per message file: sealer, sealing OS, the result, and whether the tampered copy was refused. Files for other keys and malformed files are counted |
| B1 | After R1: for each opened key, `NCryptExportKey(BCRYPT_ECCPUBLIC_BLOB)`, `NCryptGetProperty(Algorithm Name)` and `NCryptExportKey(BCRYPT_OPAQUE_KEY_BLOB)`; the blob parsed as in step 5 and compared with the public key; one new file per key (`src/blob_file.rs`). A blob that fails the check is still written, because the PCP may accept it | Per key, the export results and the blob check; the file names written |
| I1 | For each `*.opaque.json` file in DIR: `NCryptImportKey(BCRYPT_OPAQUE_KEY_BLOB)` with `NCRYPTBUFFER_PKCS_KEY_NAME` (a new name) and `NCRYPTBUFFER_PKCS_ALG_ID` (the file's algorithm), the form Microsoft's PCPTool uses (`PcpToolImportPlatformKey`). Only if that is refused with something other than a TPM refusal: `NCryptImportKey` with no name (an ephemeral key). Then one ECDH (TRUNCATE, compared with software Z for the file's public key) or one `NCryptSignHash` (verified against it). A named key is then deleted (`NCryptDeleteKey`) and its absence confirmed by `NCryptOpenKey` | Per file, every call with its code, whether the imported key's exported public key equals the file's, and the result text; per imported key, the reopen-after-delete result |

## How to read the report

Top level: `probe`, `probe_version`, `report_format` (1), `mode` (`probe`, `reopen`, `export-blob` or `import-blob`), `run_id` (probe, `export-blob`, `import-blob`), `started_utc`, `finished_utc`, `duration_ms`, `options`, `privacy`, `summary`, `steps`, `keys_created` (probe, `export-blob`, `import-blob`) and `key_name_prefix`. A file with `"partial": true` is a checkpoint from an unfinished run. Without `--out`, the file is `arg-windows-pcp-report-<UTC time>.json` (probe), or `arg-windows-pcp-reopen-…`, `arg-windows-pcp-export-blob-…` or `arg-windows-pcp-import-blob-<UTC time>.json`.

Each step has these fields: `id`, `name`, `question`, `status`, `elapsed_ms`, `calls`, `data` and `notes`.

`status` takes one of five values:
- `pass`: everything tried worked.
- `partial`: some sub-checks failed; `data` says which.
- `fail`: the capability is absent or broken. This is a finding, not a probe bug.
- `skipped`: `notes` says why.
- `error`: the probe itself panicked, or met output it could not parse.

Every failed call is an object:

```json
{ "api": "NCryptCreatePersistedKey(ECDH_P256, arg-spike-pcp-1a2b3c4d-ecdh)", "ok": false,
  "kind": "HRESULT", "code": "0x80090029", "name": "NTE_NOT_SUPPORTED",
  "message": "The requested operation is not supported." }
```

(This example shows the format; it is not an observed result.)

`kind` is one of:
- `HRESULT`: NCrypt, crypt32, token.
- `NTSTATUS`: BCrypt.
- `WIN32_ERROR`: registry.
- `TBS_RESULT`: TBS.
- `TPM_RC`: a TPM response code inside a TBS response.
- `probe`: the probe's own check, with no code.

`name` appears when the code is in the probe's table, which is built from the `windows` crate's constants; `message` is the system text from `FormatMessage`. A TPM error passed through the PCP appears as `0x8028xxxx`, where the low bits are the TPM response code. A `TPM_RC` is named through the same table, as `0x80280000 | base`: format-one codes keep `rc & 0xBF` and drop the handle, session or parameter number, and format-zero codes keep `rc & 0xFFF`. "TPM-class" below means an HRESULT of the form `0x8028xxxx` or `0x8029xxxx`. "TPM refusal", used only by `import-blob`, is narrower (`tpm::is_tpm_refusal_hresult`): a TPM 2.0 error response passed through the PCP (`0x80280000` to `0x80280FFF`) or `TPM_E_PCP_WRONG_PARENT` (`0x8029040E`). It excludes TBS errors (`0x80284xxx`), the PCP's own parameter and support errors such as `TPM_E_PCP_INVALID_PARAMETER` (`0x80290403`), TPM warnings such as TPM_RC_RETRY and TPM_RC_LOCKOUT, and TPM_RC_AUTH_FAIL and TPM_RC_BAD_AUTH, which mean the TPM accepted the object and refused only its authorization.

What the main answers mean for Arg:

| Outcome | Meaning | Consequence |
|---|---|---|
| `pcp_ecdh_p256_key` created, `z_byte_order` = `little_endian`, `hpke_open_with_tpm_z` = `pass` | The PCP path works as Microsoft documents TRUNCATE | `DK_enc` goes through the PCP; the core reverses the bytes. The first item of plan section 11, "Claims in this plan that still need checking" (whether the PCP performs ECDH P-256), is answered for this TPM type |
| `pcp_ecdh_leading_zero_x` = `31 bytes returned; matches software Z as little_endian after left-padding` | The PCP drops leading zero bytes of x | The core must reverse, then left-pad to 32 bytes; only an output longer than 32 bytes is an error. The probe and `src/zorder.rs` already do this |
| `pcp_ecdh_leading_zero_x` = `32 bytes returned; …` | The output has a fixed length | No padding is needed on this TPM type (the core pads anyway) |
| Created, but `z_byte_order` = `null` | The TPM's output matched software in neither order, or inconsistently | Do not use the TRUNCATE path. Look at `z_comparison` (including `over_long_outputs`) and at the KDF routes |
| TRUNCATE refused or unmatched, `pcp_ecdh_eae_prk_via_kdf_hmac` = `true` | The PCP computes RFC 9180's `eae_prk` itself | `DK_enc` can still stay in the PCP: software does only LabeledExpand. This route comes before the TBS fallback. hpke-core has no entry point that takes `eae_prk` yet (M1) |
| `pcp_ecdh_kdf_hash_matches` = `true`, `pcp_ecdh_eae_prk_via_kdf_hmac` not `true` | The PCP hashes Z as documented, but its HMAC route differs from what the probe expects | Look at `kdf_routes`. The Learn formulas for these KDFs were not re-read [unverified] |
| `create_failed`, `tpm_implements_ecdh_zgen` = `true` | The PCP refuses ECDH keys, but the TPM has the command | Fallback 2 (TPM2_ECDH_ZGen through TBS) needs its own spike; this probe does not send it |
| `pcp_rejects_off_curve_point` = `not_tested: valid points also failed at …` | Valid points failed too, so a refusal says nothing about point validation | No answer on this machine |
| `rsa_oaep_sha256` = `pass (empty and NUL-terminated label)` | The RSA fallback works on this TPM | It is still outside ARG-S1 (see "Findings", item 3). Any non-empty label must end in a NUL |
| `export_refused` = `n/n export attempts refused` | Private-key export is refused in every form tried | Expected. Anything less is a serious finding |
| `ecdh_key_tpm_attributes` contains `fixedTPM` and `sensitiveDataOrigin` | The key was generated in this TPM and cannot be duplicated out of it | This is what an attestation must show for tier A |
| `ecdh_key_tpm_attributes` contains `noDA` | The key is not subject to DA lockout | Consistent with docs/spec/02-auth-unlock.md ("DK_sig and DK_enc MUST stay usable during TPM lockout") |
| `pcp_no_da_settable.verdict` = `yes: the property was accepted before finalizing and both keys carry noDA` | Spec 07 section 3.1's fallback works on this TPM type: `NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY` before `NCryptFinalizeKey` gives a key with `noDA` | Read the `ecdh` and `ecdsa` texts too: each ends with the key's one use (`Z matches software …` or `signature verified …`). Run during a lockout (manual test W6), that use shows whether a noDA key keeps working |
| `pcp_no_da_settable.verdict` starts with `no:` | The property was refused, or accepted without effect, and the key has `noDA` clear | If the main keys also lack `noDA`, 07 section 6.4, question 6 decides (Windows device keys would stop during a lockout). Record `steps[5].data.no_da_before_finalize`, including which value form was tried and `PCP_NO_DA_PROTECTION_after_finalize` |
| `pcp_no_da_settable.verdict` = `noDA set on both keys, but the property was refused …` | The PCP sets `noDA` by default | Then the fallback is not needed; compare with `ecdh_key_tpm_attributes` |
| `key_attestation_web_authn` = `2/2 statements verified with SHA-256` | The PCP produces TPM2_Certify statements for Arg's keys without admin rights, and the probe can verify them under ARG-S1's hash | Together with `credential_activation`, this is the evidence chain for tier A |
| `key_attestation_web_authn` contains `valid only with SHA-1 (outside ARG-S1)`, or `aik_scheme_hash` = `SHA1` | The PCP gave the AIK a SHA-1 scheme | ARG-S1 does not accept that. Arg's attestation key would have to be made another way (TBS TPM2_Create with ECDSA-SHA256; not built, see "What remains") |
| `credential_activation` = `secret recovered through PCP_TPM12_IDACTIVATION` | A standard user can tie the AIK to the EK on this machine | Spec 07's credential-activation step works through the PCP here. The verifier's half ran on the same TPM, not on a server (see "Findings", item 4) |
| `credential_activation` = `failed at <stage> …` | The stage named failed | Look at `steps[6].data.credential_activation.calls` |
| `ek_certificates_readable` > 0 | A standard user can read EK certificates | Input to the tier-A design in plan section 3.5 |
| `dictionary_attack.lockout_auth_set` = `true` | Someone (by default Windows) has set lockoutAuth | An administrator can reset the counter (docs/research/platforms.md section 3.3) |
| `tbs_get_capability` = `readable as this user` | A standard user can query DA parameters | Enrollment can read them, as plan section 3.2 assumes |
| `reopen_verdict` = `the kept keys work here` | Both kept keys opened and worked in a new process | On the same machine: the keys persist. After copying the files to another machine: **the copy test failed**, because the keys must not work there |
| `reopen_verdict` = `keys found (listed by NCryptEnumKeys: …), every use (and any failed open) refused with a TPM-class error` | The PCP found the key files, but the TPM refused the keys | On another machine: the copy test passed. The keys are bound to the original TPM |
| `reopen_verdict` = `keys refused at NCryptOpenKey with a TPM-class error …` | The PCP refused at open; it may load the key into the TPM at that point | On another machine: the copy test passed, if `*_key_listed` is `yes` |
| `reopen_verdict` = `keys not found (NTE_BAD_KEYSET or NTE_NOT_FOUND) …` | This PCP does not see the keys | On another machine: inconclusive (the copied files are not where this PCP looks). On the same machine: the keys are gone |
| `xos_messages` = `k/k messages addressed to this key opened; k/k tampered copies refused; …` | Messages sealed on other OSes open inside this PCP, and tampered ones are refused | The cross-OS matrix cell passes |
| `import_verdict` = `the imported blobs work here` | Every blob imported and its key computed what its public key predicts | On the exporting machine: the control passed, and the copy test on another machine can be read. On another machine: **the copy test failed** (a serious finding) |
| `import_verdict` = `every imported blob refused by the TPM (at import or first use)` | The TPM itself refused every key (a TPM refusal, defined above; `import_results` gives each code, the expected one being TPM_RC_INTEGRITY from TPM2_Load, `0x8028009F` or the same with parameter bits such as `0x802801DF` [unverified]) | On another machine, after the control passed on the exporting one: **the copy test passed** by this route. On the exporting machine: the control failed, so a refusal elsewhere means nothing |
| `import_verdict` starts with `inconclusive:` or `no blob files` | Some blob was refused by the PCP itself (for example `NTE_BAD_DATA`, `NTE_NOT_SUPPORTED` or `TPM_E_PCP_INVALID_PARAMETER`), failed authorization, or computed something its public key does not predict | Neither a pass nor a failure. Look at `import_results` and `steps[1].data.files` |

`tpm_manufacturer` is the TPM vendor ID as four characters, for example `INTC` (Intel), `AMD`, `IFX` (Infineon), `NTC` (Nuvoton), `STM` (STMicroelectronics) or `MSFT` (Microsoft: Pluton or a Hyper-V virtual TPM) [vendor list unverified; it comes from the TCG vendor ID registry, which was not read this session].

### Privacy

The report never contains a private key. Without `--include-identifiers`, it contains no EK certificate bytes, no certificate fingerprint, no EK or SRK public key and no EK name, and certificate validity is cut to the day.

It does contain:
- EK certificate issuer, subject and Subject Alternative Name text: TPM maker, model and firmware version, which are not unique.
- The TPM's own manufacturer and firmware version.
- The public keys of the probe's test keys (`ecdh_public_key` among them). These keys are deleted at the end unless `--keep` is given.

Paths under the user profile appear as `%LOCALAPPDATA%`, `%APPDATA%`, `%ALLUSERSPROFILE%` or `%USERPROFILE%`. Plan section 8 treats an EK as personal data, so `--include-identifiers` is for a lab machine only. A `reopen` report holds the kept keys' names and public keys and no EK material. An `export-blob` file holds one test key's name, algorithm, public key and `OpaqueKeyBlob`, whose private area only the exporting TPM can load; no EK material and no user path. `export-blob` and `import-blob` reports hold file names, key names and public keys. A `seal` file holds the recipient public key and the sealing OS.

## Where this spike composes primitives

No new cryptography. ECDH, ECDSA, RSA decryption, key certification, credential activation and quoting run in the TPM through the PCP. TPM2_MakeCredential runs in the same TPM through TBS, standing in for a verifier. Software checks use:
- RustCrypto `p256`, `hpke` and `hkdf` through `arg-spike-hpke-core`, plus `hkdf` directly for `eae_prk` in `src/kdf.rs`.
- Windows' Microsoft Primitive Provider (`bcrypt.dll`) for RSA-OAEP encryption, RSASSA verification and SHA-1.

The composition exercised is the one already listed in plan section 3.7 for external review: HPKE base mode where the TPM computes DH and software does the rest (`external_z::open_with`). This spike adds only two things:
- A public byte-order and length conversion of Z (`src/zorder.rs`), chosen by measurement, not by trust in the documentation.
- A comparison of the PCP's KDF outputs with RFC 9180's own values. The probe uses these values only to compare; it decrypts nothing with them.

## Code layout

| File | What it holds | Tested here |
|---|---|---|
| `src/tpm.rs` | TPM2_GetCapability command and response, TPMA decoding, DA arithmetic, TPMT_PUBLIC, object names, TPMS_ATTEST, TPMT_SIGNATURE, TPM_RC naming, the TPM-class and TPM-refusal classes, the EK template L-1, TPM2_LoadExternal, TPM2_MakeCredential and TPM2_FlushContext | 11 unit tests |
| `src/blobs.rs` | BCRYPT_ECCPUBLIC_BLOB, BCRYPT_RSAPUBLIC_BLOB, PCP key blob header, WebAuthn statement ('KAWA'), claim summary | 4 unit tests |
| `src/zorder.rs` | Byte-order and length classification of the TRUNCATE output against software Z; outputs longer than 32 bytes; the leading-zero peer search | 7 unit tests |
| `src/kdf.rs` | RFC 9180 `eae_prk` and SHA-256(Z), the values the PCP's KDF routes are compared with; the KDF_HMAC parameters | 3 unit tests (one against RFC 9180 test vector A.3.1) |
| `src/xos_cli.rs` | The `seal` command: key parsing, sealing through `arg_spike_hpke_core::xos`, writing and reading back | 2 unit tests |
| `src/blob_file.rs` | The `export-blob` / `import-blob` file: JSON with run id, role, key name, algorithm, public key and `OpaqueKeyBlob`; checks on reading; never overwrites; reads only `*.opaque.json` | 2 unit tests |
| `src/report.rs` | JSON helpers, timestamps, property description, path redaction, arguments for the five commands | 9 unit tests |
| `src/win/sys.rs` | Every Windows call (NCrypt, BCrypt, crypt32, TBS, registry, token), with the raw code kept on failure | Type-checked and linted for `x86_64-pc-windows-msvc` only |
| `src/win/steps.rs`, `src/win/mod.rs` | The probe, `reopen`, `export-blob` and `import-blob` steps, checkpoints, report assembly | Type-checked and linted for `x86_64-pc-windows-msvc` only |
| `tests/tpm_probe.rs` | Whole probe against the real TPM, gated by `ARG_TEST_TPM=1` | Skip path and the non-Windows failure path |

The magic values in `src/blobs.rs` are checked at compile time against the `windows` crate's constants (`const` assertions in `src/win/mod.rs`), and the error-name table is built from the crate's constants. A wrong value therefore fails the Windows build instead of mislabelling a result.

## Results on this machine

MacBook Pro M1, macOS 26.3, rustc and cargo 1.100.0. Run on 2026-12-08, last after the fix-2 changes (the no-DA keys in step 5, `export-blob` and `import-blob`). Free disk was 5.2 GiB at the start of that run and 4.1 GiB at its end; it stayed above the 3 GiB floor.

**What was verified:**
- The crate type-checks and lints cleanly for Windows, Linux and macOS.
- The pure logic passes its unit tests, including RFC 9180 test vector A.3.1 for `eae_prk`.
- `seal` writes a file that reads back.
- The host binary refuses the Windows-only commands, including `export-blob` and `import-blob`, and rejects their bad arguments.
- The gated test skips without the variable, and fails with it on a non-Windows host.

**What was not verified:** any Windows call. "Compiles for Windows" says nothing about whether the PCP behaves as the code expects, and that holds most of all for the credential-activation layout, the KDF parameter lists, the `PCP_NO_DA_PROTECTION` value format and the `OpaqueKeyBlob` import parameters, which were written from sources and never run.

```text
$ cargo fmt -p arg-spike-windows-pcp --check                                                   # exit 0
$ cargo clippy -j 4 -p arg-spike-windows-pcp --all-targets --target x86_64-pc-windows-msvc -- -D warnings
    Checking arg-spike-windows-pcp v0.0.0 (.../spikes/windows-pcp)
    Finished `dev` profile [unoptimized] target(s)                                             # exit 0
$ cargo check -j 4 -p arg-spike-windows-pcp --all-targets --target x86_64-pc-windows-msvc      # Finished, exit 0
$ cargo clippy -j 4 -p arg-spike-windows-pcp --all-targets -- -D warnings                      # Finished, exit 0
$ cargo check  -j 4 -p arg-spike-windows-pcp --all-targets --target x86_64-unknown-linux-gnu   # Finished, exit 0
$ cargo clippy -j 4 -p arg-spike-windows-pcp --all-targets --target x86_64-unknown-linux-gnu -- -D warnings   # Finished, exit 0

$ cargo test -j 4 -p arg-spike-windows-pcp          (trimmed)
test blobs::tests::ecc_blob_round_trip ... ok
test blobs::tests::pcp_key_blob_parses ... ok
test blobs::tests::rsa_blob_parses ... ok
test blobs::tests::webauthn_statement_parses ... ok
test kdf::tests::eae_prk_matches_rfc9180_a31 ... ok
test kdf::tests::prepend_bytes ... ok
test kdf::tests::zero_key_equals_empty_salt ... ok
test blob_file::tests::round_trip_and_checks ... ok
test blob_file::tests::write_never_overwrites_and_read_dir_finds_only_blob_files ... ok
test report::tests::argument_parsing ... ok
test report::tests::blob_arguments ... ok
test report::tests::filetime_and_iso ... ok
test report::tests::hex_and_prefix ... ok
test report::tests::path_redaction ... ok
test report::tests::property_description ... ok
test report::tests::reopen_and_seal_arguments ... ok
test report::tests::status_from_counts ... ok
test report::tests::utf16_decoding ... ok
test tpm::tests::attest_and_signature_parse ... ok
test tpm::tests::ek_template_and_credential_commands ... ok
test tpm::tests::get_capability_command_bytes ... ok
test tpm::tests::helpers ... ok
test tpm::tests::malformed_responses_are_rejected ... ok
test tpm::tests::other_capability_responses ... ok
test tpm::tests::properties_response_and_da_summary ... ok
test tpm::tests::tpm_rc_names_and_classes ... ok
test tpm::tests::tpmt_public_ecc_parses_and_names ... ok
test tpm::tests::tpmt_public_rsa_parses ... ok
test tpm::tests::zero_interval_gives_no_estimate ... ok
test xos_cli::tests::key_parsing ... ok
test xos_cli::tests::seal_writes_a_file_the_recipient_opens ... ok
test zorder::tests::big_endian_output_is_recognized ... ok
test zorder::tests::leading_zero_search_finds_a_short_x ... ok
test zorder::tests::little_endian_output_is_recognized ... ok
test zorder::tests::long_outputs_are_described_by_both_ends ... ok
test zorder::tests::mismatch_and_lengths ... ok
test zorder::tests::short_outputs_are_padded_on_the_significant_side ... ok
test zorder::tests::tally_verdicts ... ok
test result: ok. 38 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
test result: ok. 1 passed; 0 failed; ...          (tests/tpm_probe.rs: skipped without ARG_TEST_TPM)

$ ARG_TEST_TPM=1 cargo test -j 4 -p arg-spike-windows-pcp --test tpm_probe                     # exit 101, as intended off Windows
thread 'probe_runs_against_the_real_tpm' panicked at spikes/windows-pcp/tests/tpm_probe.rs:40:5:
ARG_TEST_TPM=1 is set, but this probe needs Windows with a TPM 2.0
test result: FAILED. 0 passed; 1 failed; ...

$ target/debug/arg-windows-pcp-probe; echo "exit=$?"
arg-windows-pcp-probe runs only on Windows: it probes the TPM through the Microsoft Platform Crypto Provider and TPM Base Services. Build and run it on a Windows 10 or 11 machine with a TPM 2.0 (see spikes/windows-pcp/README.md). Only `seal` runs elsewhere.
exit=2
$ target/debug/arg-windows-pcp-probe --bogus                      # "error: unknown argument: --bogus", exit=2
$ target/debug/arg-windows-pcp-probe reopen --run-id x            # "error: --run-id: not 8 lowercase hex digits: x", exit=2
$ target/debug/arg-windows-pcp-probe reopen                       # "error: reopen needs --run-id", exit=2
$ target/debug/arg-windows-pcp-probe reopen --run-id 1a2b3c4d     # the "runs only on Windows" text, exit=2
$ target/debug/arg-windows-pcp-probe export-blob --dir x           # "error: export-blob needs --run-id", exit=2
$ target/debug/arg-windows-pcp-probe export-blob --run-id 1a2b3c4d # "error: export-blob needs --dir", exit=2
$ target/debug/arg-windows-pcp-probe export-blob --run-id XYZ --dir x   # "error: --run-id: not 8 lowercase hex digits: XYZ", exit=2
$ target/debug/arg-windows-pcp-probe import-blob                   # "error: import-blob needs --dir", exit=2
$ target/debug/arg-windows-pcp-probe import-blob --dir x --run-id 1a2b3c4d   # "error: import-blob: unknown argument: --run-id", exit=2
$ target/debug/arg-windows-pcp-probe export-blob --run-id 1a2b3c4d --dir x   # the "runs only on Windows" text, exit=2; no directory created
$ target/debug/arg-windows-pcp-probe import-blob --dir x           # the "runs only on Windows" text, exit=2
$ target/debug/arg-windows-pcp-probe seal --to <130 hex digits of an openssl-made P-256 key> --out <scratch>/out
<scratch>/out/macos-rust-hpke-to-9f6f95c4-7ad70c2f.xos.json
sealed 32 bytes (hpke-core xos, sealer rust-hpke) to 04794cb0…4fdf                          # exit=0
$ target/debug/arg-windows-pcp-probe seal --to-file <the same hex in a file> --out <scratch>/out   # a second new file, exit=0
$ target/debug/arg-windows-pcp-probe seal --to 04abcd --out <scratch>/out                  # "error: expected 130 hex digits, got 6 characters", exit=2
$ target/debug/arg-windows-pcp-probe seal --to <hex> --to-file <file> --out <scratch>/out  # "error: seal takes one of --to and --to-file", exit=2

$ cargo deny --offline check                      # root workspace; advisory database fetched 2026-12-08 12:47; "advisories ok, bans ok, licenses ok, sources ok", exit 0
```

Not re-run on 2026-12-08:
- `cargo check --release --target x86_64-pc-windows-msvc`, which passed on 2026-11-28 on the earlier code. It was skipped because this machine builds no release profile unless a task asks for one.
- `cargo test --workspace`. Other spikes were being edited at the same time.

The `seal` file above was checked only by reading it back. That the recipient opens such a file is pinned by the unit test `seal_writes_a_file_the_recipient_opens`, which opens one with the software private key.

What the unit tests pin, in short:
- **TPM2_GetCapability:** the exact 22 bytes of the command; parsing of property, algorithm, command and curve responses, including `moreData`, a TPM error code, a wrong size field, a wrong capability, an over-long count and trailing bytes; TPMA_PERMANENT bits.
- **DA arithmetic:** 32 failures and 600 s give 176 guesses on day one and 144 a day after.
- **TPMT_PUBLIC and names:** parsing for ECC (with a short coordinate) and RSA; the object name `0x000B ‖ SHA-256(TPMT_PUBLIC)`; TPMS_ATTEST and TPMT_SIGNATURE.
- **TPM_RC naming and classes:** format-one codes keep `rc & 0xBF`; `0x8028xxxx` and `0x8029xxxx` count as TPM-class.
- **The EK template and credential commands:** EK template L-1 bytes, with attributes 0x000300B2 and the PolicySecret(endorsement) digest recomputed from its definition; the TPM2_LoadExternal, TPM2_MakeCredential and TPM2_FlushContext commands and responses; the activation blob layout (TPM2B_ID_OBJECT ‖ TPM2B_ENCRYPTED_SECRET).
- **`eae_prk`:** against RFC 9180 A.3.1, checked through LabeledExpand to the published shared_secret.
- **Byte order and length:** the classifier, including short outputs, outputs longer than 32 bytes and a palindrome; a software search that finds a shared x with a leading zero byte.
- **Arguments:** for `reopen`, `export-blob`, `import-blob` and `seal`.
- **Blob files:** a round trip; refusal of a wrong format or version, an upper-case run id, an unknown role, a key name with a path separator, a public key off the curve, and an empty, non-hex or over-long blob; no overwrite; only `*.opaque.json` read, a malformed one reported rather than skipped.
- **TPM refusal class:** TPM_RC_INTEGRITY (with and without parameter bits), TPM_RC_VALUE and `TPM_E_PCP_WRONG_PARENT` count; TPM_RC_LOCKOUT, TPM_RC_RETRY, TPM_RC_AUTH_FAIL, TPM_RC_BAD_AUTH, a TBS error, `TPM_E_PCP_INVALID_PARAMETER`, `TPM_E_PCP_NOT_SUPPORTED` and `NTE_BAD_DATA` do not.
- **`seal`:** writes a file the recipient's software key opens, and the tampered copy fails.
- **Text output:** binary data is never printed as text.

Their limit: the test inputs are built by hand from the specification or from the go sources named below, not captured from a TPM. A real TPM's bytes may differ in ways the specification allows and the parsers did not anticipate. Where a parse fails on Windows, the report keeps the length and leading bytes.

## Dependencies

Every version is pinned exactly. Publish dates and yank status come from the crates.io API, and advisories from github.com/rustsec/advisory-db (`crates/<name>`). Both were checked on 2026-11-28, and for `hkdf` on 2026-12-08.

| Crate | Version | Why |
|---|---|---|
| `arg-spike-hpke-core` | path | ARG-S1 seal, the external-Z open path, `validate_public_key`, `be_bytes_to_32`, the ECDSA low-S helpers and the cross-OS message format (`xos`). Reused, not copied |
| `serde_json` | =1.0.157 | The report. Already in the lockfile through hpke-core. Without `preserve_order`, object keys come out sorted; the `steps` array keeps step order. Bumped from =1.0.154 on 2026-12-08: 1.0.154 is affected by RUSTSEC-2026-0649, -0650 and -0659 (all dated 2026-12-06). The probe enables only `std`, so it used none of the affected code: -0649 and -0650 are in `RawValue` handling, behind the `raw_value` feature, and -0659 needs a map with `bool` keys. `cargo deny` on the root workspace reports `advisories ok` with 1.0.157 (2026-12-08) |
| `sha2` | =0.11.1 | SHA-256 for `NCryptSignHash` digests, object names and the KDF_HASH comparison. Same version as hpke-core |
| `hkdf` | =0.13.0 (2026-03-30, not yanked, MIT OR Apache-2.0, no advisory directory) | HKDF-Extract for RFC 9180's `eae_prk` (`src/kdf.rs`). Same version as hpke-core, and already in the lockfile, so it adds no crate. Added on 2026-12-08 |
| `getrandom` | =0.4.3 | Run ids, messages, nonces. Same version as the macos-se spike |
| `zeroize` | =1.9.1 | Wipes Z and decrypted buffers. Same version as hpke-core |
| `windows` (Windows only) | =0.62.2 (2025-10-06, not yanked) | CNG, crypt32, TBS, registry and token APIs. These are Microsoft's own bindings, the crate plan section 3.7 names. 0.62.2 is the newest `windows` release on crates.io. Features: `std`, `Win32_Foundation`, `Win32_Security`, `Win32_Security_Cryptography`, `Win32_System_TpmBaseServices`, `Win32_System_Registry`, `Win32_System_Threading`. Its one advisory, RUSTSEC-2022-0008 (missing `Send` bounds on delegates), is patched in 0.32.0 |

Transitive additions are all Windows-only, all published 2025-10-06, none yanked, and none with an advisory directory in advisory-db: `windows-core` 0.62.2, `windows-collections` 0.3.2, `windows-future` 0.3.2, `windows-numerics` 0.3.1, `windows-threading` 0.2.1, `windows-link` 0.2.1, `windows-result` 0.4.1, `windows-strings` 0.5.1, and the proc macros `windows-implement` 0.60.2 and `windows-interface` 0.59.3 (which use `syn` 2.0.119, `quote` and `proc-macro2`, already in the lockfile). All are MIT OR Apache-2.0.

## Findings and open questions

These come from the sources read while building the probe. None of them is a Windows measurement.

1. **The EK certificate properties are not documented, and their format is a handle.** google/go-attestation reads `PCP_RSA_EKNVCERT`, `PCP_ECC_EKNVCERT` and `PCP_EKNVCERT` as an 8-byte value, which it uses as an `HCERTSTORE` and closes with `CertCloseStore` (`attest/pcp_windows.go`, `getPCPCerts`). Microsoft Learn does not document these properties (docs/research/platforms.md [W20]). The probe follows go-attestation for pointer-sized values and also accepts DER. If some other 8-byte value came back, the probe would crash; the per-step checkpoint limits the damage.
2. **NCryptCreateClaim's TPM claim types are undocumented.** Learn documents only the VBS claim types (https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreateclaim).
   - The only public caller found is Chromium. It uses `NCRYPT_CLAIM_WEB_AUTH_SUBJECT_ONLY`, with the key as subject, the AIK as authority, and the nonce in `NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE`.
   - The statement header ('KAWA') is in the `windows` crate. Chromium says version 1 carries a raw signature and that version 2, which fixes that, "requires Windows 11, version 23H2" (`crypto/unexportable_key_win.cc`).
   - For `AUTHORITY_AND_SUBJECT` and `PLATFORM` no caller was found, so the probe tries the plausible handle and parameter arrangements and records each.
   - Microsoft's own PCP toolkit (github.com/microsoft/TSS.MSR, `PCPTool.v11`) reads key attestation through `NCRYPT_PCP_KEYATTESTATION_PROPERTY` (`dll/AttestationApi.cpp`). It certifies keys with TPM2_Certify sent through `Tbsip_Submit_Command` (`dll/TPM20.cpp`, `CertifyKey20`), not through `NCryptCreateClaim`.
3. **The RSA-OAEP fallback cannot be used under ARG-S1.** Step 4 measures it because the task and the plan's Windows row ask for it. But ARG-S1's device keys are P-256 and its KEM is DHKEM(P-256), so using RSA would need a second cipher suite. This repeats docs/research/platforms.md section 9.1. ARG-S1 stays in force. If step 2's TRUNCATE path fails on some TPM type, the routes to evaluate first are these:
   - In-PCP `BCRYPT_KDF_HMAC` to `eae_prk` (step 2 measures it).
   - TPM2_ECDH_ZGen through TBS, whose presence step 7 reports.

   A side note on the measurement: TPM 2.0 requires a non-empty OAEP label to end in a NUL byte, so step 4 counts only the empty and the NUL-terminated label. The unterminated cases are recorded as diagnostics.
4. **Credential activation is now probed, but only half of it is a real verifier.** Step 6 sends TPM2_MakeCredential to the same TPM through TBS, standing in for a server, and then activates through `PCP_TPM12_IDACTIVATION` as Arg's client would. The blob layout and call order follow go-attestation (`attest/key_windows.go`, `attest/pcp_windows.go`) and go-tpm (`legacy/tpm2/credactivation`), all read on 2026-12-08.
   - **What a pass shows:** a standard user's PCP activates a credential for this AIK, and the AIK's name as the probe computes it is the one the TPM binds.
   - **What it does not show:** that a verifier's software TPM2_MakeCredential produces the same blob (that is M1); and which EK the PCP uses. The probe assumes the RSA EK in the TCG default template L-1, built from `PCP_EKPUB` [the TCG EK profile was not re-read; the template values are the ones go-attestation and tpm2-tools use]. A machine whose EK differs would fail at activation, not silently pass.
5. **The TPM-wrapped key is exportable by design.** The probe expects `OpaqueKeyBlob` export to succeed: go-attestation uses it to get the public and private areas. Its private area is a TPM2B_PRIVATE, which only the issuing TPM's storage key can load [TPM 2.0 Part 1, not re-read this session]. Step 5 checks whether the key files on disk contain that same private area. The M0 copy test has two routes:
   - **Key files:** run with `--keep`; copy the files from `key_file_directories` to the other machine; run `reopen --run-id` there; read `reopen_verdict`. This depends on the PCP's undocumented key directory (item 6), so it can be inconclusive.
   - **Key blob:** `export-blob` on the first machine, `import-blob` there as the control and then on the other machine; read `import_verdict`. The import uses the parameters Microsoft's PCPTool passes when it imports an `OpaqueKeyBlob` (TSS.MSR `PcpToolImportPlatformKey`: a key name and an algorithm id). Whether the PCP accepts a blob from another TPM, and which code it returns, is what the run shows [unverified]. Only a TPM refusal counts as a pass; a PCP parameter or format error is inconclusive.
6. **Key file location is undocumented.** Microsoft documents the software KSP's directories, not the PCP's (https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-and-retrieval). Reports say `%LOCALAPPDATA%\Microsoft\Crypto\PCPKSP` [unverified]; step 5 finds out by watching the directories.
7. **Pinned constants.** All TPM constants come from the tpm2-tss header. The TBS `includeTpm20` bit (bit 2) agrees with the Learn structure layout and go-tpm (`tbs.IncludeTPM20`). The PCP ECC storage root key at persistent handle `0x81000009` is documented only in a Chromium comment; the probe does not depend on it.
8. **hpke-core's [unverified] note on short TPM coordinates** (`be_bytes_to_32`) is handled: the TPMT_PUBLIC parser accepts short x and y and left-pads them. Whether a PCP ever returns them short is answered by `matches_exported_public_key` in step 5.
9. **The PCP may give ECC AIKs a SHA-1 scheme.** The M0 round-2 review quotes Chromium (`crypto/unexportable_key_win.cc`) to the effect that the PCP fixes the AIK's scheme hash, and that Chromium sets RSASSA-SHA256 properties explicitly for that reason [the comment was not re-read on 2026-12-08]. ARG-S1 is ECDSA P-256 with SHA-256.
   - Step 6 reads the AIK's scheme from its TPMT_PUBLIC (`aik_scheme`, `aik_scheme_hash`). It verifies each statement with SHA-256 first, and reports a statement that verifies only with SHA-1 under its own label, never as verified. For ECDSA, a SHA-1 digest is checked as the same integer through `verify_prehash` (left-padded with 12 zero bytes).
   - If SHA-1 is confirmed, Arg's attestation key cannot come from `NCRYPT_PCP_IDENTITY_KEY`. It would need TPM2_Create of a restricted ECDSA-SHA256 key through TBS. That route needs a parent key and authorization sessions; it is not built here (see "What remains").
10. **The in-PCP KDF routes are a possible ARG-S1 path that keeps Z inside the PCP.**
    - `BCRYPT_KDF_HMAC` with `KDF_HMAC_KEY` = 32 zero bytes and `KDF_SECRET_PREPEND` = `"HPKE-v1KEM" 0x0010 "eae_prk"` should give HMAC-SHA256(0^32, prepend ‖ Z), which is RFC 9180's `eae_prk` (`src/kdf.rs` checks this identity against test vector A.3.1).
    - The Learn formulas for KDF_HASH and KDF_HMAC are taken as quoted by the M0 round-2 review and were not re-read. Whether the PCP feeds them Z big-endian (as RFC 9180 needs) or in TRUNCATE's little-endian order is exactly what `pcp_ecdh_kdf_hash_matches` and `pcp_ecdh_eae_prk_via_kdf_hmac` measure [unverified until W1].
11. **TRUNCATE output length when x starts with a zero byte.** If the PCP returns the secret without leading zero bytes, a 31-byte output is valid. The code reverses it (little-endian) and then left-pads it to 32 bytes; only an output longer than 32 bytes is an error. An empty output stays an error: that needs x = 0, with probability about 2^-256. Step 2 searches up to 4096 software keys for a peer whose shared x has a leading zero byte. The chance of finding none is (255/256)^4096 ≈ 1e-7. Step 2 then records the length the PCP returned (`pcp_ecdh_leading_zero_x`).
12. **`NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY` before finalizing (spec 07 section 3.1's fallback).** Step 5 now tries it on two extra keys and records the result as `pcp_no_da_settable` (finding R2-026). Microsoft Learn's list of key storage properties has no PCP entries (re-read on 2026-12-08), so the value's form is a guess: a DWORD 1, then a single byte 1 if that is refused [unverified]. The property read back from every key (step 5's per-key `PCP_NO_DA_PROTECTION`) shows the stored form. Whether such a key keeps working during a lockout needs a run during one (manual test W6).

## What remains to be run elsewhere

| Item | Where |
|---|---|
| The probe, as a standard user, on: Intel PTT, AMD fTPM, a discrete TPM (Infineon, Nuvoton or STMicro), a Pluton machine, and a Hyper-V virtual TPM as a control; Windows 10 21H2+ and Windows 11 23H2+ (claim statement version 2) | docs/m0/manual-tests.md, "Windows TPM probe", test W1 |
| The same machines, elevated, to see what admin rights change (EK certificates, claims) | Test W2 |
| Arm64 build and run (Snapdragon X with Pluton) | Test W1 on that machine; the build target was not checked here |
| Copy the PCP key files to another machine and try to use them (M0 exit "copy-the-files test"), and reopen on the same machine after a reboot | docs/m0/manual-tests.md, test W4: persistence across a new process and a reboot (steps 2 and 3) and the copy test through the key files (steps 4 to 6). The VM clone is test W5, whose expected outcome waits on the user's decision in that file's section "Open questions", item 1 |
| The same copy test through the key blob (`export-blob`, `import-blob`; "Findings", item 5) | docs/m0/manual-tests.md, test W4, steps 7a to 7d (export on P, the control on P, the copy test on Q, and Q's optional control), following "Copy test through the key blob" above |
| Cross-OS matrix: messages sealed on macOS, Linux and Windows opened inside the PCP | docs/m0/manual-tests.md, test X: `seal --to <summary.ecdh_public_key>` (or another spike's `xos` sealer) on each OS, then step X10 on Windows machine P, `reopen --run-id ID --open xos-all` |
| Whether `NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY` can be set before finalizing, and whether such a key works during a TPM lockout (spec 07 section 3.1's fallback) | Every W1 run records `summary.pcp_no_da_settable` (step 5; docs/m0/manual-tests.md, test W1, step 11). The lockout half is test W6 (lab only), step 3: its probe run during the lockout repeats step 5, whose no-DA keys are then used once |
| An ECDSA-SHA256 attestation key made through TBS TPM2_Create, if `aik_scheme_hash` shows SHA-1 | Not built. It needs a parent (the SRK or a primary) and authorization sessions sent through TBS. That is too much unrun code to add to a one-shot probe. A separate spike, only if W1 shows SHA-1 |
| Credential activation with a real verifier (TPM2_MakeCredential in software, on a server) | M1. Step 6 covers the device's half as a standard user |
| TPM2_ECDH_ZGen through TBS as a standard user (fallback 2), with an EK-salted, parameter-encrypted session | A separate spike, only if step 2's TRUNCATE and KDF_HMAC routes both fail somewhere |
| TBS standard-user throttle (4 failures per 8 hours) and its effect on Arg's keys | A separate, deliberately invasive test on a lab machine: it consumes DA failures |
| Bus capture on a discrete TPM during PCP operations (are parameters encrypted?) | Hardware lab (docs/research/platforms.md section 10, probe 5) |
| Local unlock (an M0 deliverable, plan section 10) | Not built. docs/spec/07-platform-keys.md section 3.5 keeps Windows local unlock in the OS keystore until an M1 test of a TBS sealed object passes; the choice is 07 section 6.4, question 13 (docs/m0/plan-change-proposals.md P-03). Under its option (a) `LK` is a PCP `ECDH_P256` key, whose chip operation step 2 already runs for `DK_enc`. Coverage map: docs/m0/manual-tests.md, "M0 deliverables and platform probes" |

## Sources

Read on 2026-11-28 unless marked otherwise. Downloaded copies are in the session scratchpads (`downloads/msdocs`, `downloads/src`, `downloads/tssmsr`, `downloads/rustsec-windows`) and were treated as data.

Local: `docs/PLAN.md` ("The plan in brief", "Hard limits", sections 2, 3, 10, 11); `docs/DECISIONS.md` (ARG-S1, E-01 to E-06); `docs/research/platforms.md` (sections 1, 3, 7 to 11); `docs/spec/00-overview.md` section 3.5; `docs/spec/02-auth-unlock.md`; `spikes/hpke-core/src` (including `xos`, read on 2026-12-08); `spikes/macos-se/README.md`; the `windows` crate 0.62.2 source in `~/.cargo/registry/src/index.crates.io-*/windows-0.62.2` (function signatures, constants, `NCRYPT_PCP_TPM_WEB_AUTHN_ATTESTATION_STATEMENT`, `NCRYPT_TPM_PLATFORM_ATTESTATION_STATEMENT`, and on 2026-12-08 `BCRYPT_KDF_HASH`, `BCRYPT_KDF_HMAC`, `KDF_*` buffer types, `NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY`, `BCRYPT_SHA1_ALG_HANDLE`).

Microsoft Learn, under https://learn.microsoft.com/en-us/windows/win32/: `api/ncrypt/nf-ncrypt-ncryptderivekey` (TRUNCATE is little-endian; NULL output returns the size), `api/ncrypt/nf-ncrypt-ncryptdeletekey` (deletes and frees the handle), `api/bcrypt/ns-bcrypt-bcrypt_ecckey_blob` (coordinates big-endian), `api/bcrypt/ns-bcrypt-bcrypt_rsakey_blob`, `api/ncrypt/nf-ncrypt-ncryptcreateclaim` (only VBS claim types documented), `api/ncrypt/nf-ncrypt-ncryptsecretagreement` (both keys from the same provider), `api/ncrypt/nf-ncrypt-ncryptimportkey`, `api/ncrypt/nf-ncrypt-ncryptsignhash`, `api/ncrypt/nf-ncrypt-ncryptdecrypt`, `api/ncrypt/nf-ncrypt-ncryptenumalgorithms`, `api/tbs/ns-tbs-tbs_context_params2` (bitfield order), `api/tbs/nf-tbs-tbsip_submit_command`, `api/tbs/ns-tbs-tpm_device_info` (interface type "Reserved"), `api/tbs/nf-tbs-tbsi_getdeviceinfo`, `seccng/key-storage-property-identifiers` (re-read on 2026-12-08: it lists no `PCP_*` property, so neither the type of `PCP_NO_DA_PROTECTION` nor when it may be set is documented there), `seccng/key-storage-and-retrieval` (software KSP directories only). The KDF_HASH and KDF_HMAC formulas on the `NCryptDeriveKey` page were not re-read for the 2026-12-08 change; the probe relies on them as quoted by the M0 round-2 review.

Code:
- google/go-attestation, master: `attest/pcp_windows.go` (EK certificates as a certificate-store handle; AIK with `PCP_KEY_USAGE_POLICY` = 0x8; `OpaqueKeyBlob` export; on 2026-12-08, `ActivateCredential`: `NCryptSetProperty(PCP_TPM12_IDACTIVATION)` with the two TPM2B values concatenated, then `NCryptGetProperty`), `attest/pcp.go` (`PCP_20_KEY_BLOB` header, magic 0x4D504350), `attest/key_windows.go` (TPM2_Certify through TBS; on 2026-12-08, the activation blob layout). https://github.com/google/go-attestation
- google/go-tpm, main: `tpmutil/tbs/tbs_windows.go` (`IncludeTPM20` = 1 << 2); on 2026-12-08, `legacy/tpm2/credactivation/credential_activation.go` (TPM2B_ID_OBJECT and TPM2B_ENCRYPTED_SECRET framing). https://github.com/google/go-tpm
- Chromium, main: `crypto/unexportable_key_win.cc` (`NCryptCreateClaim` with `NCRYPT_CLAIM_WEB_AUTH_SUBJECT_ONLY`; 'KAWA' parsing; version 2 needs Windows 11 23H2; AIK properties; ECC storage root key at 0x81000009; `NCRYPT_SILENT_FLAG` on finalize). Its remark on the AIK's SHA-1 default is used as quoted by the M0 round-2 review. https://chromium.googlesource.com/chromium/src/+/refs/heads/main/crypto/unexportable_key_win.cc
- microsoft/TSS.MSR, main: `PCPTool.v11/dll/AttestationApi.cpp`, `PCPTool.v11/dll/TPM20.cpp`, `PCPTool.v11/exe/SDKSample.cpp`, `PCPTool.v11/inc/TpmAtt.h`. On 2026-12-08, `SDKSample.cpp` again: `PcpToolImportPlatformKey` imports a `BCRYPT_OPAQUE_KEY_BLOB` with `NCRYPTBUFFER_PKCS_KEY_NAME` and `NCRYPTBUFFER_PKCS_ALG_ID` and `NCRYPT_OVERWRITE_KEY_FLAG`; `PcpToolRegisterAIK` exports an AIK's `OpaqueKeyBlob`. No use of `PCP_NO_DA_PROTECTION` was found in it. https://github.com/microsoft/TSS.MSR
- tpm2-software/tpm2-tss, master: `include/tss2/tss2_tpm2_types.h` (every TPM constant and structure layout used), `src/tss2-sys/api/Tss2_Sys_GetCapability.c` (parameter order), `src/tss2-esys/esys_iutil.c` (`iesys_get_name`). https://github.com/tpm2-software/tpm2-tss
- TPM 2.0 reference implementation `RSA_Decrypt.c` (label must end in 0x00): as quoted by the M0 round-2 review, not read.
- RFC 9180, appendix A.3.1 (DHKEM(P-256, HKDF-SHA256) test vector), used in `src/kdf.rs`.
- crates.io API (`/api/v1/crates/<name>/<version>`, and for `hkdf` 0.13.0 on 2026-12-08) and rustsec/advisory-db (`crates/windows/RUSTSEC-2022-0008.md`; `crates/hkdf` absent on 2026-12-08).
