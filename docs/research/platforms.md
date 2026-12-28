# Platform facts behind Arg's device binding

Status: M0 research note, version 1, corrected 2026-12-08 after review round 1. Written 2026-11-28 for milestone M0 ("Feasibility and specification").
Scope: the twelve platform questions on which `PLAN.md` "Hard limits → Requirement 4", sections 3.2, 3.5, 3.7, 7 and the M7 device-passkey mode depend.
Ground truth: `docs/PLAN.md` and `docs/DECISIONS.md` (cipher suite ARG-S1). Nothing here changes either file. Disagreements are raised in section 8 and section 9.

Every factual claim carries a source tag such as [W1] (list in section 11) or is marked [unverified]. All web sources were read on 2026-11-28 (the session date; the task template names 2026-11-26), except those added in review round 1, which were read on 2026-12-08 and are marked so in section 11. Claims checked on this machine are tagged [local] and the probe is reproduced in Appendix A.

---

## 1. Summary

| # | Question | Verdict | Consequence for Arg |
|---|---|---|---|
| 1a | Platform Crypto Provider (PCP): ECDH P-256 keys and `NCryptSecretAgreement` | **Unclear, probably yes.** The TPM side is mandatory (PC Client TPMs must implement ECDH and NIST P-256) [T3][T1]. Microsoft publishes no PCP algorithm list [W2][W5][W6]. One third-party spike reports PCP ECDH working on a Hyper-V virtual TPM [W7]. | Keep the M0 probe, but on physical Intel, AMD, discrete and Pluton TPMs. The second fallback (raw TPM commands through TPM Base Services) is now well evidenced. The RSA-OAEP fallback conflicts with ARG-S1 (section 9.1). |
| 1b | `NCryptDeriveKey` with `BCRYPT_KDF_RAW_SECRET` ("TRUNCATE") | **Confirmed.** Returns the raw shared secret, **little-endian**; not supported on Windows 8 and earlier [W1]. | Reverse the 32 bytes to get the big-endian x-coordinate that RFC 9180 DHKEM(P-256) needs. A test must pin this. |
| 1c | Minimum Windows version | **Corrected.** TRUNCATE: Windows 8.1 or later [W1]. ECC keys in the PCP: Windows 10 21H2 or later in one author's tests [W8] (secondary). | Windows 10 21H2+ at the very least; Windows 11 23H2+ for the version-2 TPM attestation blob (section 3.2). |
| 1d | Pluton key storage provider | **Refuted for Arg's use.** Preview only (Insider build 26340.10013); RSA-2048, ECDSA P-256/P-384, AES, HMAC; **no ECDH and no `NCryptSecretAgreement`**; may become machine-keys only [W2][W3]. | Do not use the Pluton KSP for `DK_enc`. On Pluton machines use Pluton's TPM 2.0 interface through the PCP like any other TPM. |
| 2 | Windows key attestation without Azure, Intune or admin | **Corrected.** EK certificates are readable through PCP properties; key certification works through `NCryptCreateClaim` with an attestation identity key (AIK) the app creates itself [W9][W11]. But an EK cannot sign, so a TPM2_Certify statement proves nothing to a third party until the AIK is tied to the EK, either by an interactive credential-activation exchange or by a Microsoft AIK certificate, whose documented (machine-key) enrollment needs admin rights once [W15]. Microsoft runs an AIK certificate service, not an EK certificate service; firmware-TPM EK certificates come from Intel and AMD [L16][W16]. | Plan section 3.5 must change: "EK certificate plus TPM2_Certify, verified by other clients" does not work offline. Use credential activation run by the approving device during enrollment (section 8, change 3). |
| 3 | TPM dictionary-attack (DA) defaults on Windows | **Confirmed with corrections.** 32 failures, one forgotten every 10 minutes [W18]. **Windows keeps the TPM lockout authorization by default** (since Windows 10 1703) [W19], so an administrator can reset the counter. TPM Base Services (TBS) also documents a per-standard-user throttle: 4 failures per 8 hours per user, 9 for all standard users together [W19]; a Microsoft engineer found these policies had no effect on Windows 8, 8.1 and 10 [W30], so whether the throttle applies is [unverified]. Standard users can submit TPM commands through TBS (Chromium does) [W9]; `TPM2_GetCapability` from a standard user is [unverified]. | Plan section 3.2's "about 144 guesses a day" holds only for an attacker who is not admin and is not throttled. An admin-level attacker gets unlimited guesses. If the throttle applies (the M1 test of spec 07 section 3.5), 4 failures in 8 hours can lock a forgetful user out of every authorized TPM command for 8 hours (section 3.3). |
| 4 | User-presence prompts for PCP keys | **Corrected.** `NCRYPT_UI_POLICY` gives a password or consent dialog, not Windows Hello [W21]. Windows Hello keys for apps (`KeyCredentialManager`) are RSA-2048 [W10][W28]. They sign; Microsoft's reference for SDK 26100 and later also lists an undocumented `RequestDeriveSharedSecretAsync` and a key-creation option `KeyCredentialCacheConfiguration` [W28][W29]. Whether signatures are deterministic is [unverified]: Microsoft names RSA-PSS [W28], Chromium PKCS#1 v1.5 [W10]. | Windows Hello cannot gate a P-256 `LK` or `DK_enc`. A Hello convenience unlock needs a composition, which must go to review (section 7): with an RSA-2048 Hello key (outside ARG-S1), the derive call if it proves to be a Hello-gated decryption or derivation, else signature → KDF if signatures prove deterministic (M0 probes 11–13); or WebAuthn PRF (section 3.4). |
| 5a | CryptoKit Secure Enclave (SE) P-256 key agreement and signing | **Confirmed** [A1][A4][local]. | As planned. |
| 5b | HPKE with an SE key | **Confirmed, macOS 14+.** `HPKE.Recipient` accepts `SecureEnclave.P256.KeyAgreement.PrivateKey`; ARG-S1's suite (DHKEM P-256, HKDF-SHA256, ChaCha20-Poly1305) is expressible [A1][local]. | D-11 says macOS 13+. On macOS 13 Arg would have to compose DHKEM itself. Raise the minimum to macOS 14 (section 8, change 8). |
| 5c | Raw shared-secret bytes | **Confirmed.** `SharedSecret` is `ContiguousBytes`; 32 bytes reach process memory and match the software side [A1][local]. | The ECDH output lives in Arg's memory briefly, as on Windows and Linux. Zeroize. |
| 5d | Entitlement or provisioning profile for CryptoKit SE keys (not in the keychain) | **Refuted.** An ad-hoc-signed binary with no entitlements created, used and reloaded SE keys on this Mac [local]. Apple DTS: "There is no Secure Enclave entitlement" [A6]. The profile requirement applies to the data-protection keychain [A5]. | Plan "Requirement 4" table and section 7 overstate the Mac requirement. Also: an SE key blob is **not bound to the app**; any process of the same user that can read the blob can use the key [A7]. |
| 5e | Access-control flags | **Confirmed** as documented [A9]: `userPresence` = biometry or password; `biometryCurrentSet` invalidates the key when fingers change; `devicePasscode` = login password. Creating keys with each flag works without entitlements [local]. | `LK` can use `biometryCurrentSet` or `userPresence`. `applicationPassword` is an untested option for the Mac local wrap (section 4.1). |
| 5f | Reinstall, Migration Assistant, restore | **Partly confirmed.** A blob works only with the SE that issued it [A7], so Migration Assistant and restore to another Mac yield dead keys. After erase or reinstall on the same Mac: [unverified]. | As planned: a migrated Mac re-enrolls. M0 tests erase and reinstall on a lab Mac. |
| 6 | Post-quantum in CryptoKit on macOS 26; in the SE? | **Confirmed.** ML-KEM-768/1024, ML-DSA-65/87 and X-Wing (ML-KEM-768 + X25519) HPKE are in CryptoKit; **ML-KEM and ML-DSA also run in the SE** [A1][local]. X-Wing does not (X25519 is not an SE curve). SE ML-KEM is not usable through CryptoKit's HPKE API [A1]. | The post-quantum roadmap item can start on Mac now. A hybrid device KEM would be Arg's own composition unless a standard hybrid fits (plan section 10, M8; change 10 in section 8 here). |
| 7 | Mac attestation | **Corrected.** Managed Device Attestation needs MDM, Apple silicon, macOS 14+ and attests device properties and OS-generated ACME keys, not app keys [A11][A12]. App Attest on macOS 27 attests only the key it creates, for full apps in a user session; not extensions, daemons or system extensions [A13][A14][A15]. **No way found for an unmanaged Mac app to prove that its own key is in the SE.** | Mac stays tier B by default. App Attest gives an indirect "genuine Arg app on genuine Mac" statement over Arg's public keys (macOS 27+), to be labelled as app attestation. Business can use MDM ACME hardware-bound keys. |
| 8 | `tss-esapi` and tpm2-tss | **Confirmed.** `tss-esapi` 7.7.0 (2026-04-24) is the newest stable; 8.0.0-alpha.4 exists [L1]. It has `ecdh_z_gen`, salted and encrypt/decrypt sessions, EK certificate reading (RSA-2048 `0x01C00002`, ECC P-256 `0x01C0000A`), `certify`, `make_credential`/`activate_credential` [L2]. tpm2-tss: Ubuntu 24.04 4.0.1, Ubuntu 26.04 4.1.3, Fedora 43 4.1.6, Debian 13 4.1.3 [L4][L5][L6]. | Pin 7.7.0. All target distros exceed the binding's minimum (2.4.6) [L3]. |
| 9 | `/dev/tpmrm0` for ordinary users; Flatpak, Snap | **Confirmed problem.** Mode 0660, group `tss` (Debian and Ubuntu also owner `tss`) [L7][L8][L9]; desktop users are not in `tss`; systemd adds no seat access [L11]. Flatpak has no TPM permission short of `--device=all` [L13]. Snap's `tpm` interface does not auto-connect [L14]. | Arg's `.deb`/`.rpm` must ship an access rule or the app is tier C on Linux. Shipping one widens who can reset or clear an unprotected TPM (question 10). |
| 10 | Linux DA defaults; unset lockoutAuth | **Corrected.** The TPM always enforces DA; the defaults are vendor-set (reference code: 3 failures, 1000 s recovery) and Linux does not reconfigure them [L15]. Whether lockoutAuth is "often" empty is [unverified]; nothing on a stock Linux install sets it. With an empty lockoutAuth, anything that can open `/dev/tpmrm0` can reset the counter, change the DA parameters, or clear the TPM [unverified that `disableClear` is commonly unset]. | Enrollment reads `TPM_PT_PERMANENT` (lockoutAuthSet) and the DA properties and lowers the tier if weak, as planned. Add: clearing destroys Arg's keys, so an empty lockoutAuth is also a denial-of-service risk. |
| 11 | Firmware TPM extraction attacks | **Confirmed.** faulTPM extracts any AMD fTPM secret with 2–3 hours of physical access [X1]; TPM-Fail leaked ECDSA keys from Intel fTPM and an STMicro chip (fixed by firmware) [X3]; discrete-TPM bus sniffing is cheap [X4]; T2 Macs have an unpatchable boot-ROM chain [A21]. | "Non-exportable" holds against software and remote attackers, not against a determined physical attacker on some hardware. Record TPM vendor and firmware version in the device-list entry; use EK-salted, parameter-encrypted sessions wherever Arg talks to the TPM directly. |
| 12 | Device passkeys (mode 3) | **Corrected: feasible as a passkey provider on Windows 11 24H2+ and macOS 14+, not on Linux without workarounds.** Windows plugin passkey managers (builds ≥ 26100.6725 / 26200.6725, packaged app) [W23][W24]; macOS credential provider extensions with passkey registration (macOS 14+) [A18]. A plain desktop app cannot create passkeys for arbitrary sites on macOS (browser-only entitlement) [A19]. Linux has no OS passkey API. | Mode 3 is feasible on two systems with new protocol work: the registration must be relayed so the recipient device's chip key is registered. Linux needs a browser-extension or virtual-authenticator path that conflicts with section 7's extension hardening. |

---

## 2. Terms used

| Term | Meaning |
|---|---|
| TPM | Trusted Platform Module 2.0: a security chip (discrete, dTPM), firmware in a CPU security processor (fTPM), or Microsoft Pluton. |
| CNG, KSP | Windows Cryptography API: Next Generation, and its key storage providers (plug-ins that hold keys). |
| PCP | Microsoft Platform Crypto Provider, the CNG KSP backed by the TPM (`MS_PLATFORM_CRYPTO_PROVIDER`) [W4]. |
| TBS | TPM Base Services: the Windows API (`Tbsip_Submit_Command`) that passes raw TPM commands. |
| EK | Endorsement key: a TPM's built-in identity key pair, decrypt-only in the standard templates. Its certificate (EK certificate) is issued by the TPM maker. |
| AIK / AK | Attestation identity key: a restricted TPM signing key that signs only TPM-generated statements, such as TPM2_Certify output about another key. |
| Credential activation | TPM2_MakeCredential (verifier, using the EK public key) and TPM2_ActivateCredential (TPM, using the EK private key): proves that an AIK lives in the same TPM as a given EK. Interactive. |
| DA, lockoutAuth | Dictionary-attack protection: the TPM's global failure counter. lockoutAuth is the authorization value that resets it, changes its parameters and allows TPM2_Clear. |
| SE | Apple Secure Enclave. |
| HPKE, DHKEM | Hybrid Public Key Encryption (RFC 9180) and its Diffie-Hellman key encapsulation. ARG-S1 uses DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 [S2]. |
| MDA | Apple Managed Device Attestation. |
| App Attest | Apple `DCAppAttestService`: attests an app instance with an SE key it generates. |
| RP ID, AAGUID | WebAuthn relying-party identifier (the site's domain) and authenticator model identifier. |
| Passkey provider | Software that answers WebAuthn requests for the browser through an OS API (Windows plugin authenticator, Apple credential provider extension). |

---

## 3. Windows

### 3.1 Question 1: ECDH P-256 in the Platform Crypto Provider and the Pluton KSP

**Verdict:** unclear for the PCP (probably supported); confirmed for the TRUNCATE byte order; refuted for the Pluton KSP.

Findings:

1. **The TPM side is mandatory.** The published TCG PC Client Platform TPM Profile (PTP) 1.05, Revision 14, lists `TPM_ALG_ECDH` and `TPM_ALG_ECDSA` as Mandatory in Table 2 and `TPM_ECC_NIST_P256` and `TPM_ECC_NIST_P384` as Mandatory in Table 3 [T3]. The PTP 1.06 public-review draft keeps all four as Mandatory (its Tables 3 and 4) [T1]. Any compliant PC TPM can run TPM2_ECDH_ZGen on P-256.
2. **Microsoft publishes no PCP algorithm list.** The CNG KSP page gives algorithm tables for the Software, Smart Card and Pluton KSPs, but only a feature description for the PCP [W2]. The TPM recommendations page points to "CNG Cryptographic Algorithm Providers" for the PCP's algorithms [W5], but that page describes the software primitive provider [W6]. This confirms the plan's statement that no official list exists.
3. **Third-party evidence that PCP ECDH works.** A public pull request reports the sequence `NCryptImportKey` (peer public key into the PCP) → `NCryptSecretAgreement` → `NCryptDeriveKey(TRUNCATE)` with a per-user, non-exportable PCP key, matching a software ECDH 50 of 50 times, median 2.1 ms. It ran on a Hyper-V virtual TPM only. .NET's `ECDiffieHellmanCng` failed (`NTE_INVALID_HANDLE`) because it passes a peer key from the software provider; the peer key must be imported into the PCP itself [W7]. [unverified on physical TPMs.]
4. **ECC keys in the PCP need a recent Windows.** One PKI author found ECC certificate enrollment with the PCP working on Windows 10 21H2 and Windows 11 and failing on Windows 10 1909 and 21H1 [W8]. Secondary source; it tested ECDSA, not ECDH.
5. **Chromium ships PCP ECDSA P-256.** `unexportable_key_win.cc` maps ECDSA-SHA256 to `BCRYPT_ECDSA_P256_ALGORITHM` in `MS_PLATFORM_CRYPTO_PROVIDER` and documents that the PCP keeps its ECC storage root key at persistent handle `0x81000009`, created lazily [W9].
6. **TRUNCATE output.** `BCRYPT_KDF_RAW_SECRET` (`L"TRUNCATE"`) "Returns the little-endian representation of the raw secret without any modification"; the Remarks warn that most other CNG functions take big-endian input. Not supported on "Windows 8, Windows Server 2008, Windows Vista, Windows Server 2003 and Windows XP" [W1], so the minimum is Windows 8.1 / Server 2012 R2.
7. **Pluton KSP** (`MS_PLUTON_CRYPTO_PROVIDER`, `L"Microsoft Pluton Key Storage Provider"`) [W2][W3]:

   | Property | Value |
   |---|---|
   | Status | Preview; Windows Insider build 26340.10013 (26H2 Experimental channel) |
   | Hardware | Intel Core Ultra Series 3 (Pluton firmware ≥ 11.0.0.265), AMD Ryzen AI 300/400 (≥ 10.6.0.10), Snapdragon X |
   | Algorithms | RSA-2048, ECDSA P-256/P-384, AES-128/256 (CBC, ECB), HMAC-SHA256/384 |
   | Secret agreement | Not listed. `NCryptSecretAgreement` and `NCryptDeriveKey` are absent from the supported-API table; ECDH blobs are rejected on import (`NTE_NOT_SUPPORTED`) |
   | UI | "The provider doesn't display UI" |
   | Key scope | "The final version of this feature might only support creating and using machine key containers" |
   | Name | May change before general availability |

**Consequence for Arg:**

- The M0 Windows probe should call `NCryptIsAlgSupported(PCP, NCRYPT_ECDH_P256_ALGORITHM)`, create a non-exportable user key with `NCRYPT_ALLOW_KEY_AGREEMENT_FLAG`, import the peer key into the PCP, and compare `TRUNCATE` output (reversed) with aws-lc-rs, on at least an Intel PTT, an AMD fTPM, a discrete TPM and a Pluton machine.
- Fallback order: (1) PCP ECDH; (2) TBS: load an Arg-created ECDH key and send TPM2_ECDH_ZGen directly. Chromium already submits TPM2_Create, TPM2_Sign and TPM2_CreatePrimary under the owner hierarchy through TBS from the unelevated browser [W9], which makes path 2 credible; (3) RSA-OAEP is not available inside ARG-S1 (section 9.1).
- Byte order: DHKEM(P-256) uses the x-coordinate as a 32-byte big-endian string. CNG gives little-endian; TPM2_ECDH_ZGen gives a big-endian `TPMS_ECC_POINT` (take `x`); CryptoKit gives 32 bytes that matched a big-endian software computation [local]. One test per platform must pin this.

### 3.2 Question 2: key attestation on Windows

**Verdict:** corrected. Evidence can be produced without Azure, Intune or admin rights, but it is not verifiable by another client on its own.

Findings:

1. **EK certificate.** The PCP exposes EK certificates as provider properties, defined in `ncrypt.h` and in the Rust `windows` crate (`NCRYPT_PCP_EKCERT_PROPERTY`, `NCRYPT_PCP_ECC_EKCERT_PROPERTY`, and NV variants) [W13]. Google's go-attestation reads `PCP_RSA_EKNVCERT` and `PCP_ECC_EKNVCERT`, then falls back to `PCP_EKNVCERT` (raw NV) "when reading from the system store has failed" [W11]. These properties are not documented on Microsoft Learn [W20]. Whether a standard user can read them is [unverified]; `Get-TpmEndorsementKeyInfo` is documented with an elevated prompt [W14].
2. **Where firmware-TPM EK certificates come from.** Intel PTT certificates are fetched from Intel's online service or, per an Intel forum reply, issued by an on-die CA on 11th-generation and later parts [unverified, W27]; AMD fTPM certificates chain through `ftpm.amd.com` [unverified]; tpm2-tools knows Intel's and AMD's encodings [L16]. Pluton EK certificates are issued by Microsoft ("Pluton Factory DEVICE EK ICA") [W16, community report]. **Microsoft does not run an EK certificate service; it runs an AIK certificate service** (`*.microsoftaik.azure.net`, used by `certreq -enrollaik`) [W15][W16].
3. **Key certification.** `NCryptCreateClaim(subjectKey, authorityKey, type, …)` creates claims [W12]. Learn documents only the VBS claim types. The TPM claim types exist in the headers: `NCRYPT_CLAIM_AUTHORITY_ONLY` = 1, `NCRYPT_CLAIM_SUBJECT_ONLY` = 2, `NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT` = 3, `NCRYPT_CLAIM_WEB_AUTH_SUBJECT_ONLY` = 0x102, `NCRYPT_CLAIM_PLATFORM` = 0x10000 [W13]. Chromium certifies a PCP key with an AIK through `NCRYPT_CLAIM_WEB_AUTH_SUBJECT_ONLY` and a nonce in `NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE`; the result is an `NCRYPT_PCP_TPM_WEB_AUTHN_ATTESTATION_STATEMENT` (`TPMS_ATTEST` from TPM2_Certify plus signature). Version 1 returns a raw signature; version 2, which fixes that, "requires Windows 11, version 23H2" [W9].
4. **AIK creation without admin.** Chromium creates its AIK by sending TPM2_Create through TBS under the PCP's ECC storage root key and importing the blob into the PCP with the `NCRYPT_PCP_IDENTITY_KEY` usage flag [W9]. go-attestation instead creates it through the PCP with `PCP_KEY_USAGE_POLICY` = identity [W11]. Chromium does this in the unelevated browser, so admin is not needed for this step (inference from shipping code).
5. **The missing link.** An EK in the standard templates cannot sign. TPM2_Certify by an app-created AIK proves only that "some TPM key signed this". A verifier must also learn that the AIK sits in the TPM whose EK certificate it checked. Two ways exist:

   | Way | How | Admin? | Network | Verifiable later by any client? |
   |---|---|---|---|---|
   | Credential activation | The verifier runs TPM2_MakeCredential with the EK public key and the AIK name; the device decrypts with TPM2_ActivateCredential. Windows exposes it as the AIK property `PCP_TPM12_IDACTIVATION` (despite the name, also TPM 2.0) [W11] | [unverified] for standard users | None (verifier ↔ device only) | No: only the party that ran the challenge knows the result |
   | Microsoft AIK certificate | `certreq.exe -enrollaik -machine` creates a machine AIK and obtains a certificate from Microsoft's AIK service; the sample script "must be run from an Admin window" and can grant a user read access to the key [W15] | Once, for this sample's machine-key enrollment; its `-AclIdentity` option lets a non-elevated account use the key afterwards [W15]. A per-user AIK certificate path is [unverified] | Microsoft's AIK service | Yes, against Microsoft's AIK root [root name unverified] |

   The Microsoft path fails on virtual TPMs ("a virtual TPM does not have a trusted Endorsement Key certificate") [W15], and users report enrollment failures on some Pluton and Intel on-die-CA machines [W16].
6. **Trust roots.** For EK chains: TPM makers' root and intermediate CAs. Microsoft publishes a signed collection, `TrustedTpm.cab` (go.microsoft.com/fwlink/?linkid=2097925), and says to obtain missing vendors' certificates from the vendor [W17]. The AD CS key-attestation feature shows Microsoft's own model: administrator-managed EKROOT/EKCA stores, RSA keys only [W14].

**Consequence for Arg:** plan section 3.5 says attestation evidence "is stored in the device-list entry and verified by other clients against vendor roots compiled into the client". With EK certificate plus TPM2_Certify alone, that check is impossible. Section 8, change 3, proposes: the approving device runs credential activation during enrollment and signs the outcome into the device-list entry; the Microsoft AIK certificate is an optional, admin-installed extra on Windows.

### 3.3 Question 3: TPM dictionary-attack defaults on Windows

**Verdict:** confirmed for the numbers; corrected for who can reset them.

Findings:

1. "The TPM is configured by Windows to lock after 32 authorization failures and to forget one authorization failure every 10 minutes"; 320 minutes without failures clears the count. Windows "doesn't require TPM 2.0 systems to forget about authorization failures when the system is fully powered off" [W18]. Legacy parameters (one guess per two hours after 32) apply only through a policy introduced in 1703 [W18][W19].
2. **Windows holds lockoutAuth.** "Beginning with Windows 10 version 1703, the default value is 5 … For TPM 2.0, a value of 5 means keep the lockout authorization" (`OSManagedAuthLevel`) [W19]. Also: "By default, Windows automatically provisions TPM 2.0 and stores the TPM owner password for use by system administrators" [W18]. Where and how it is stored on disk is [unverified].
3. **TBS may throttle standard users.** Policy defaults: Standard User Lockout Duration 480 minutes; Individual Lockout Threshold 4; Total Lockout Threshold 9. On reaching a threshold "a standard user is prevented from sending commands that require authorization to the TPM" [W19]. Counter-evidence: a Microsoft PFE engineer wrote in 2016 that "these policies don't work on any of the tested systems (Win8, Win8.1, Win10)", and a reader comment says they govern only the Windows PIN sign-in [W30]. Whether the throttle applies to TPM 2.0 and to PCP keys is therefore [unverified] until the M1 test of spec 07 section 3.5 measures it.
4. **Standard-user TPM access.** Chromium sends TPM2_Hash, TPM2_Sign, TPM2_Create and TPM2_CreatePrimary through `Tbsip_Submit_Command` from the unelevated browser [W9]. `TPM2_GetCapability` for `TPM_PT_MAX_AUTH_FAIL`, `TPM_PT_LOCKOUT_INTERVAL`, `TPM_PT_LOCKOUT_RECOVERY`, `TPM_PT_LOCKOUT_COUNTER` and `TPM_PT_PERMANENT` is therefore very likely available, but [unverified]. `Get-Tpm` and WMI `Win32_Tpm` need admin [unverified].

**Consequence for Arg:**

| Attacker | Guess rate against a TPM authValue derived from the master password |
|---|---|
| Standard user, TBS throttle applies | 4 per 8 hours, then all authorized TPM commands blocked for that user [W19] |
| Standard user, throttle does not apply to TPM 2.0 | 32 at once, then one every 10 minutes: about 176 on day one, 144 a day after |
| Administrator or malware with admin | Unlimited at TPM speed: reset with the OS-held lockoutAuth [W19] |
| Thief who boots another OS on a disk without BitLocker | Possibly unlimited if the stored lockoutAuth is readable [unverified] |

Two consequences for plan section 3.2: the "about 144 guesses a day" bound is not a bound against an admin-level attacker, and the TBS throttle, if it applies, can block a user who mistypes the master password four times from every authorized TPM operation for 8 hours, including `DK_sig` if it carries an authorization value. The M1 test of spec 07 section 3.5 must measure this.

### 3.4 Question 4: user-presence prompts for PCP keys

**Verdict:** corrected. No Windows Hello gate exists for PCP keys from a desktop app.

Findings:

1. `NCRYPT_UI_POLICY` sets the "strong key" dialog: `NCRYPT_UI_PROTECT_KEY_FLAG` (0x1), `NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG` (0x2), `NCRYPT_UI_APPCONTAINER_ACCESS_MEDIUM_FLAG` (0x8) [W21]. The headers also define `NCRYPT_UI_FINGERPRINT_PROTECTION_FLAG` = 0x4 [W13], undocumented and untested with the PCP [unverified]. For the PCP this becomes a PIN or password prompt [unverified detail]; `NCRYPT_PIN_PROPERTY` sets it silently and Microsoft KSPs cache it per process [W20].
2. Windows Hello keys for apps come from `Windows.Security.Credentials.KeyCredentialManager`. They are RSA-2048: Chromium's code says "Windows keys come in any algorithm you want, as long as it's RSA 2048" [W10], and Microsoft's class remarks say "Key Type: RSA 2048-bit" [W28]. They sign (`RequestSignAsync` [W22]). Microsoft's API reference for SDK 26100 (Windows 11 24H2) and later also lists `KeyCredential.RequestDeriveSharedSecretAsync(WindowId, message, encryptedRequest)` and a `RequestCreateAsync` overload that takes a `KeyCredentialCacheConfiguration` (cache option, timeout, usage count) [W28][W29]. It documents the semantics of neither. Whether the derive call is a Hello-gated RSA decryption or key derivation, whether the cache lets one Hello prompt cover several uses, and from which Windows build both work are [unverified].
3. KeePassXC's Windows Hello unlock signs a random challenge with a `KeyCredentialManager` key and uses SHA-256 of the signature as an AES key [W22]. This relies on the signature being deterministic, as RSASSA-PKCS1-v1_5 is. The sources conflict: Chromium declares Hello keys as RSA_PKCS1_SHA256 [W10], but Microsoft's remarks give the signature format as "PKCS #1 RSA PSS with SHA256" [W28]. PSS signatures are randomized, so a wrap key derived from one would differ at every use. KeePassXC ships the feature, which suggests PKCS#1 v1.5 in practice; determinism on every supported Windows build is [unverified] (M0 probe 11).
4. `webauthn.dll` (Windows Hello as a FIDO platform authenticator) exposes a PRF option (`bEnablePrf`) [W25]; whether the Windows Hello authenticator implements PRF/hmac-secret is [unverified].

**Consequence for Arg:** a Windows Hello-only convenience unlock (plan section 3.2) must be a composition: (1) `RequestDeriveSharedSecretAsync`, if M0 probe 12 shows it is a Hello-gated decryption or derivation, preferred over (2) because it does not depend on signature padding; (2) the KeePassXC pattern (Hello signature → HKDF → wrap key), only if M0 probe 11 shows deterministic signatures; or (3) WebAuthn PRF against a local RP ID. Options (1) and (2) use an RSA-2048 Hello key, outside ARG-S1, whose keys are P-256 (compare section 9.1). Each is new composition and goes to the external review (section 7). `LK` itself stays a TPM object with a password-derived authValue.

---

## 4. macOS

### 4.1 Question 5: CryptoKit Secure Enclave keys

**Verdict:** confirmed, except the entitlement claim (refuted) and the reinstall cases (partly unverified).

Findings, from the macOS 26.2 SDK interface [A1] and a probe on this MacBook Pro M1, macOS 26.3 [local, Appendix A]:

| Item | Result | Source |
|---|---|---|
| `SecureEnclave.P256.KeyAgreement` and `.Signing` | Available since macOS 10.15 | [A3][A4] |
| ECDH with a software peer | 32-byte shared secret, equal to the software result | [local] |
| Raw bytes | `SharedSecret : ContiguousBytes`; `withUnsafeBytes` exposes them | [A1][local] |
| HPKE | `SecureEnclave.P256.KeyAgreement.PrivateKey : HPKEDiffieHellmanPrivateKey` since macOS 14; `HPKE.Recipient(privateKey:ciphersuite:info:encapsulatedKey:)` | [A1] |
| ARG-S1 suite | `HPKE.Ciphersuite(kem: .P256_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .chaChaPoly)` sealed by software and opened by the SE key | [A1][local] |
| Blob size and reload | `dataRepresentation` 284 bytes; reload gives the same public key | [local] |
| Entitlements | Ad-hoc, linker-signed binary, no entitlements, no profile: key creation, ECDH, HPKE open, ECDSA all succeed | [local] |
| Apple's position | "There is no Secure Enclave entitlement." DTS retracted its earlier claim that SE access follows the data-protection keychain rules, and says CryptoKit SE keys work even from a daemon [A6][A8] | [A6][A8] |
| Where the profile rule comes from | The data-protection keychain's access groups "must be authorized by a provisioning profile", and "protecting a key with the Secure Enclave" in the keychain needs that keychain [A5] | [A5] |
| App binding | DTS: "I no longer believe that the key is tied to your App ID"; a forum user reports a differently signed or unsigned process using another app's blob | [A7] |
| Default access control | `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, no flags; no user session before first login → `errSecInteractionNotAllowed` | [A8] |
| Developer ID signing | Not tested; expected identical because no entitlement is involved | [unverified] |

Access-control flags [A9], each created successfully on the SE without entitlements [local]:

| Flag | Behaviour |
|---|---|
| `userPresence` | "either biometry or passcode"; biometry need not be enrolled; survives finger changes |
| `biometryAny` | Touch ID required; survives finger changes |
| `biometryCurrentSet` | Touch ID required; "invalidated if fingers are added or removed" |
| `devicePasscode` | The account password (on macOS) |
| `applicationPassword` | "use an application-provided password for data encryption key generation"; combinable with the others |
| `privateKeyUsage` | Required for SE private-key operations |

`LAContext.touchIDAuthenticationAllowableReuseDuration` lets one Touch ID cover several operations, up to a system maximum [A10] (value not checked).

Reinstall, migration and restore:

| Event | Outcome | Evidence |
|---|---|---|
| Migration Assistant to another Mac | Blob copied, key unusable | "wrapped in a way that only the issuing SE can extract and work with the key" [A7] |
| Restore from backup to another Mac | Unusable | Same |
| "If the SE gets reset" | "a key it issued will no longer work" | [A7] |
| Erase All Content and Settings, same Mac | Expected unusable: erase "obliterates all the keys in effaceable storage" [A17] | [unverified for SE blobs] |
| Reinstall macOS without erasing, same Mac | Expected to survive | [unverified] |

**Consequence for Arg:**

1. The Mac needs no provisioning profile for device keys (correct the plan, section 8, change 7). This excludes the keychain option of libraries.md section 9 (security-framework with the data-protection keychain, which needs a keychain-access-group entitlement and a provisioning profile). The choice is decision 7 in libraries.md section 17.2; the recommended blob option (Swift shim, dataRepresentation blobs) keeps this change.
2. Because blobs are not app-bound, any process of the same user that can read the blob can use `DK_enc` and `DK_sig` whenever the user session is up, whether or not Arg is unlocked. This is wider than plan "Requirement 4" ("can ask the chip to decrypt while the vault is unlocked"). It matters most for device-bound grants, which are sealed to `DK_enc` with no password layer (section 9.3).
3. For `LK`, `biometryCurrentSet` gives the plan's Touch ID gate. `applicationPassword` might make every guess of the local password go through the SE instead of offline Argon2id; whether the SE rate-limits such guesses is [unverified]. Worth one M0 test because plan section 3.2 says "the Secure Enclave has no password guess limit of its own".

### 4.2 Question 6: post-quantum algorithms in CryptoKit on macOS 26

**Verdict:** confirmed; the SE supports ML-KEM and ML-DSA, not X-Wing.

Findings [A1][local]:

| Type | Software | Secure Enclave | HPKE |
|---|---|---|---|
| ML-KEM-768, ML-KEM-1024 | `MLKEM768`, `MLKEM1024` | `SecureEnclave.MLKEM768/1024.PrivateKey` with `decapsulate`; probe: 1449-byte blob, decapsulated secret matches | Not an `HPKEKEMPrivateKey`; `HPKE.KEM` has no pure ML-KEM case |
| ML-DSA-65, ML-DSA-87 | `MLDSA65`, `MLDSA87` | `SecureEnclave.MLDSA65/87.PrivateKey`; probe: 3309-byte signature verifies | n/a |
| X-Wing (ML-KEM-768 + X25519) | `XWingMLKEM768X25519` | None | `XWingMLKEM768X25519_SHA256_AES_GCM_256`; probe round trip works |

All are `@available(macOS 26.0, …)`. The TCG PC Client profile 1.07 makes ML-DSA mandatory for new TPMs ("ML-DSA support is mandatory as of PTP version 1.07") [T2]. PTP 1.07 also makes the commands TPM2_Encapsulate and TPM2_Decapsulate mandatory and does not require ECC for them (errata 3) [T2]; which KEM algorithm they must support (presumably ML-KEM) is [unverified], because PTP 1.07's algorithm table was not read. Chromium already probes `NCRYPT_MLDSA_ALGORITHM` in the PCP and the software KSP [W9].

**Consequence for Arg:** the M8 post-quantum item can be prototyped on Macs now with a chip-held ML-KEM-768 key next to `DK_enc`. Combining an SE ML-KEM secret with DHKEM(P-256) is Arg's own composition unless a standardized hybrid KEM with P-256 is adopted [unverified which draft fits]. X-Wing suits software keys only. Windows and Linux must wait for TPMs that implement the 2025 library algorithms, or hold the ML-KEM part in software at a lower tier.

### 4.3 Question 7: attestation on macOS

**Verdict:** corrected. No direct key attestation exists for an unmanaged Mac app's own keys.

Findings:

1. **Managed Device Attestation** [A11]: Macs with Apple silicon, macOS 14+; requested by a "device management service" through the DeviceInformation query or ACME enrollment. It attests device properties (serial number, UDID, sepOS version, freshness code; serial and UDID omitted under User Enrollment). Through ACME, "the operating system generates a hardware-bound private key inside the device's Secure Enclave", and the CA verifies the chain to Apple's CA. The ACME payload [A12] has `HardwareBound` (SE key, P-256 or P-384), `Attest` and, from macOS 13.1, `AllowAllAppsAccess` ("all apps have access to the private key"). MDA does not attest keys that apps create.
2. **App Attest on macOS 27** [A13][A14][A15][A16]: "App Attest creates a Secure Enclave-bound key pair on behalf of the app"; the authenticator data's RP ID is SHA-256 of the App ID (App ID prefix, usually the Team ID, then ".", then the bundle ID), and "On macOS, the `RP ID` utilizes the signing identifier in place of the bundle identifier" [A22]. The code signing identifier usually equals the bundle ID but is set separately at signing, so the two can differ; a verifier that builds the App ID from the bundle ID would then reject every Mac attestation. What Tauri's bundler sets is [unverified] (M0 probe 10). On macOS each key's policy "requires full security mode and System Integrity Protection", and from macOS 27 the leaf certificate carries an "ACL Blob OID" showing those conditions. Apple staff: "on macOS 27, AppAttest is only supported for full Mac apps running in a user context, and not available in daemons, system extensions, and other non-app processes", and "Extensions are not supported on macOS". `DCAppAttestService` needs a registered App ID [A16]; Developer ID distribution with a provisioning profile is [unverified] (one beta report of `isSupported` false with a Developer ID profile [A14]). Apple's `isSupported` reference page still says the value is false in an app running on a Mac [A23], which contradicts macOS 27 support [A13][A14] and appears out of date; only the runtime value counts. App Attest cannot attest keys the app creates; it can sign assertions over arbitrary data (a client-data hash) with its own key [A13].
3. **Unmanaged Mac, own key:** none found. Apple documents no API that certifies a CryptoKit or `SecKey` SE key for third parties.
4. **macOS-only verifier checks.** Apple's server-validation steps add two checks for Macs [A22]. The `aclBlob` extension of the credential certificate (OID `1.2.840.113635.100.8.6`) must equal a fixed constant, which encodes the key's access policy with SIP and full security mode both on; "Attested keys on macOS should only be trusted for this exact hash value". The `apple_validation_category_01` value in the authenticator data's extensions gives the app's launch validation category (6 = Developer ID) and must be checked; Apple's assertion steps check the validation category as well. Without the `aclBlob` check a verifier can accept keys attested on a Mac with SIP disabled.

**Consequence for Arg:** keep Macs at tier B by default (as planned). Two upgrades, both labelled honestly:

- **App-attested (macOS 27+, unmanaged):** Arg stores an App Attest attestation plus an assertion over the hash of its device public keys in the device-list entry. Other clients verify offline against Apple's App Attest root [root name unverified], with the RP ID built from the signing identifier and the macOS checks of item 4. It proves "a genuine Arg build, on a genuine Mac with SIP and full security, vouched for these keys", not "these keys are in the SE".
- **Managed Mac (business):** an MDM-installed ACME identity with `HardwareBound`, `Attest` and `AllowAllAppsAccess` is an SE P-256 key certified by the organization's ACME CA after it checked Apple's attestation. Arg could use it as, or to sign, `DK_sig`, with the organization's CA pinned in the roster. Whether that key also allows key agreement is [unverified].

---

## 5. Linux

### 5.1 Question 8: `tss-esapi` and tpm2-tss versions

**Verdict:** confirmed.

| Item | Value | Source |
|---|---|---|
| `tss-esapi` newest stable | 7.7.0, 2026-04-24, MSRV 1.85 | [L1][L2] |
| Pre-release | 8.0.0-alpha.4, 2026-10-09 | [L1] |
| ECDH | `Context::ecdh_z_gen(key, in_point) -> EccPoint`; also `ecdh_key_gen` | [L2] `asymmetric_primitives.rs` |
| Sessions | `start_auth_session(tpm_key, bind, nonce, type, symmetric, hash)`: `tpm_key` makes it salted; `SessionAttributesBuilder::with_decrypt/with_encrypt` turn on parameter encryption | [L2] `session_commands.rs`, `attributes/session.rs` |
| EK certificate | `abstraction::ek::retrieve_ek_pubcert`; RSA-2048 `0x01C00002`, ECC P-256 `0x01C0000A` (low range); high range P-384 `0x01C00016`, P-521 `0x01C00018`, RSA-3072 `0x01C0001C`, RSA-4096 `0x01C0001E` | [L2] `abstraction/ek.rs` |
| Certify and activation | `certify`, `make_credential`, `activate_credential` | [L2] |
| Native library | `tss-esapi-sys` 0.6.0 requires tpm2-tss ≥ 2.4.6 (`MINIMUM_VERSION`) | [L3] |

tpm2-tss shipped:

| Distribution | Version | Source |
|---|---|---|
| Ubuntu 24.04 (noble) | 4.0.1-7.1ubuntu5.1 (updates and security pockets) | [L4], desktop manifest [L10] |
| Ubuntu 26.04 (resolute) | 4.1.3-6 | [L4][L10] |
| Fedora 43 | 4.1.6-1.fc43 | [L6] |
| Debian 13 (trixie) | 4.1.3-1.2 | [L5] |

**Consequence for Arg:** pin `tss-esapi` 7.7.0 for M0 and M1; link the distribution's tpm2-tss dynamically. Ubuntu's current release is 26.10 [L4]; D-11 names LTS only, so 24.04 and 26.04 are the Ubuntu targets.

### 5.2 Question 9: who can open `/dev/tpmrm0`

**Verdict:** confirmed problem: an ordinary desktop user cannot use the TPM out of the box.

Findings:

1. Upstream tpm2-tss rule: `KERNEL=="tpmrm[0-9]*", TAG+="systemd", MODE="0660", GROUP="tss"`; raw `tpm0` is owner `tss` only [L7]. Debian's and Ubuntu 24.04's `tpm-udev` package sets `OWNER="tss", GROUP="tss"` and creates the `tss` system user and group [L8][L9]. Ubuntu 26.04 builds `tpm-udev` from tpm2-tss 4.1.3-6 [L9].
2. Ubuntu 24.04 and 26.04 desktop images install `tpm-udev` and the tss2 libraries by default [L10].
3. systemd's default rules contain no `tpmrm` permission or `uaccess` tag; systemd only adds a hardware-ID rule [L11]. systemd 256 adds user-scoped `systemd-creds --user` credentials, which can be TPM-bound [L12]; how an unprivileged user reaches the TPM for that is [unverified].
4. A Fedora bug shows the usual failure: `/dev/tpmrm0` owned `tss:tss`, "Permission denied" until the user joins `tss` [L17].
5. Flatpak's device permissions are `dri`, `kvm`, `shm`, `input`, `usb` and `all`; none is TPM-specific [L13].
6. Snap's `tpm` interface grants `/dev/tpm*` and `/dev/tpmrm*` but has `deny-auto-connection: true` [L14]; Unix permissions still apply inside the snap [unverified].

**Consequence for Arg:** the `.deb` and `.rpm` packages need one of: a udev rule adding `TAG+="uaccess"` to `tpmrm*` (the logged-in seat user gets an ACL), or adding users to `tss`. Either lets every process of that user drive the TPM, which matters because of question 10. Flatpak stays deferred (plan section 7 already says so); a snap would need a store auto-connect grant [unverified process].

### 5.3 Question 10: DA defaults on Linux and an empty lockoutAuth

**Verdict:** corrected. "No lockout protection configured" is imprecise: the counter always exists; what is often missing is a lockoutAuth.

Findings:

1. The TCG reference implementation's manufacturing defaults are `maxTries = 3`, `recoveryTime = 1000` s, `lockoutRecovery = 1000` s [L15]. Shipping TPMs set their own values [unverified per vendor].
2. Nothing in a stock Ubuntu, Fedora or Debian install sets lockoutAuth or changes DA parameters (no such step in the packages above) [unverified as a negative]. A machine that ran Windows keeps whatever Windows set (section 3.3).
3. With an empty lockoutAuth, any process that can open `/dev/tpmrm0` can, per the TPM 2.0 command set [unverified here]: reset the failure counter (TPM2_DictionaryAttackLockReset), raise `maxTries` or zero the recovery time (TPM2_DictionaryAttackParameters), or run TPM2_Clear unless `disableClear` is set. Clear replaces the owner seed and makes every owner-hierarchy key unusable, including Arg's device keys and any `systemd-cryptenroll` LUKS binding.
4. Without access to `/dev/tpmrm0` (the default, question 9), an unprivileged local attacker can do none of this.

**Consequence for Arg:**

| Situation | Local-unlock guessing | Other risk |
|---|---|---|
| lockoutAuth set, user has tpmrm access | Vendor DA limits apply | None new |
| lockoutAuth empty, user (and malware as user) has tpmrm access | Unlimited: reset or reconfigure DA, then guess at TPM speed | Malware can clear the TPM: Arg device keys lost (denial of service) |
| No tpmrm access | Arg cannot use the TPM: tier C | None |

Enrollment must read `TPM_PT_PERMANENT.lockoutAuthSet`, `TPM_PT_MAX_AUTH_FAIL`, `TPM_PT_LOCKOUT_INTERVAL` and `TPM_PT_LOCKOUT_RECOVERY` and lower the tier when lockoutAuth is empty (as plan section 3.2 intends). Arg should not set lockoutAuth itself: it would then own a platform secret it must store.

---

## 6. Cross-platform

### 6.1 Question 11: firmware-TPM and bus attacks

**Verdict:** confirmed: "non-exportable" fails against a capable physical attacker on some hardware.

| Attack | Target | Attacker | Effect | Fix |
|---|---|---|---|---|
| faulTPM (2023) | AMD fTPM in the AMD Secure Processor | Physical, 2–3 hours, voltage glitching over the SVI2 bus | "extract any cryptographic material stored or sealed by the fTPM regardless of authentication mechanisms" [X1] | AMD bulletin AMD-SB-4005, CVE-2023-20589, rated high [X2, page timed out; details from search summary, unverified]. Hardware fault injection; firmware fix [unverified] |
| TPM-Fail (2019) | Intel fTPM (CVE-2019-11090), STMicro ST33 (CVE-2019-16863) | Local timing; remote over a network in one demo | ECDSA private keys recovered (Intel: ~1,300 signatures; ST: < 40,000) [X3] | Intel ME update (Nov 2019), ST updated part [X3] |
| Bus sniffing | Discrete TPMs on LPC or SPI | Physical, cheap tools | BitLocker's volume key read in transit; works because commands are not encrypted [X4] | TPM 2.0 parameter encryption; a pre-boot PIN for BitLocker [X4] |
| Active interposer | Discrete TPMs | Physical, soldered device | Can also tamper with commands [X4, prior work cited] | Salted sessions whose salt key is an EK checked against its certificate [unverified as complete] |
| Reference-code bugs | Firmware built from TCG reference code | Local, malformed commands with encrypted parameters | Out-of-bounds write/read (CVE-2023-1017/1018) [X5]; out-of-bounds read in `CryptHmacSign` (CVE-2025-2884) [X5] | Vendor firmware updates |
| checkm8 + Blackbird | Apple T2 (Intel Macs 2018–2020) | Physical; malicious USB-C device | Root and kernel execution on the T2; claimed keylogger and FileVault password brute force; no claim of SE key extraction [A21] | None: boot ROM is read-only [A21] |

**Consequence for Arg:**

1. Keep "Chip vulnerabilities and physical attacks on hardware are outside our control" (plan section 2, residual risk 6) and say in tier descriptions that AMD Zen 2/Zen 3 fTPMs [generations from search summaries, unverified] and T2 Macs do not resist a physical attacker with hours of access.
2. Record `TPM_PT_MANUFACTURER` and the firmware version properties in each device-list entry so clients can flag known-bad firmware (TPM-Fail versions now; future advisories later).
3. Where Arg talks to the TPM directly (Linux; Windows TBS fallback), use sessions salted to the EK verified at enrollment, with parameter encryption on every command that carries a secret or an authValue. Whether the PCP encrypts parameters is [unverified]; a bus capture on the lab's discrete-TPM machine answers it.

### 6.2 Question 12: device passkeys (mode 3)

**Verdict:** corrected. Feasible on Windows 11 24H2+ and macOS 14+ if Arg becomes a passkey provider and relays registration; not supported by Linux.

Findings:

1. **Windows.** Plugin passkey managers arrived with Windows 11 24H2 [W23]. The sample needs builds 26100.6725+ (24H2) or 26200.6725+ (25H2), SDK 10.0.26100.7175+, registers a COM server declared in `Package.appxmanifest` (a packaged app), implements `IPluginAuthenticator`, and handles credential creation and assertion requests from browsers; it can call `WebAuthNPluginPerformUserVerification` for a Windows Hello prompt [W24]. Where the plugin keeps private keys is its own choice, so a PCP key works (inference). Calling `webauthn.dll` directly as a non-browser app is also possible; whether Windows restricts which RP ID a non-browser caller may name is [unverified]; the options include an undocumented `pwszRemoteWebOrigin` field [W25].
2. **macOS.** A credential provider extension gets `prepareInterface(forPasskeyRegistration:)` from macOS 14 and returns an `ASPasskeyRegistrationCredential` [A18]; it needs the AutoFill Credential Provider entitlement in the extension and host app [A20], and app extensions run sandboxed [unverified]. A non-browser app cannot make passkey requests for arbitrary RP IDs: that needs `com.apple.developer.web-browser.public-key-credential`, granted by Apple only to apps that "act as a user's web browser" [A19]. The extension can use CryptoKit SE keys (question 5); sharing the blob between app and extension needs an app group [unverified].
3. **Linux.** No OS passkey API. Options: (a) the browser extension intercepts `navigator.credentials` in the page, as password-manager extensions do, which needs page-world script injection; (b) Chrome's `chrome.webAuthenticationProxy` (Chrome 115+, only one extension attached at a time, built for remote-desktop software) [P1], with Web Store acceptance for this use [unverified]; (c) a virtual CTAP2 security key over `/dev/uhid`, which needs a privileged setup and lets the granted user create arbitrary HID devices [unverified].
4. **Protocol constraints common to all systems:**

   | Constraint | Why |
   |---|---|
   | RP ID binding | The browser or OS checks the page origin against the RP ID before the provider sees the request (Windows, macOS) [unverified detail]. On Linux path (a) Arg's extension does the check itself. Arg must refuse to sign for any RP ID other than the grant's. |
   | Registration needs a live, authenticated session at the site | The recipient must not hold the password. So the owner's device runs the registration ceremony and its provider returns the **recipient device's** chip public key, with a credential ID the recipient's provider can recognise ("remote registration"). New protocol; external review required (plan section 3.7 already lists it). |
   | Attestation | Providers return "none" or self attestation [unverified]; sites requiring a certified authenticator will refuse. |
   | Flags | Device-bound: backup-eligible and backup-state flags clear; signature counter 0 or per-key counter [unverified per site]. |
   | Site support | Several passkeys per account; passkey accepted as the sole factor; a way to see and delete individual passkeys. |
   | Revocation | Owner deletes the recipient's passkey at the site; no rotation needed (as plan says). Arg cannot do this through WebAuthn itself. |
   | Session misuse | Once logged in, the recipient can still add their own passkey or change the password (plan "Requirement 3", approach C). |

**Consequence for Arg:** mode 3 stays in M7 but is scoped to Windows 11 24H2+ (packaged app) and macOS 14+ (credential provider extension). Linux is out until a browser offers an extension passkey-provider API that fits section 7's hardening. Packaging: MSIX or a package-identity install on Windows (plan section 7 allows MSIX); an AutoFill entitlement and profile on macOS.

---

## 7. Where Arg composes primitives, given these findings

No custom cryptography is introduced here. These are the points where Arg joins vetted primitives and which the external review must see:

1. **HPKE with chip-side DH on Windows and Linux.** RFC 9180 DHKEM `Decap` with `DH(skR, pkE)` computed by the chip (PCP TRUNCATE reversed, or TPM2_ECDH_ZGen `x`), then the standard `ExtractAndExpand`, key schedule and ChaCha20-Poly1305 in software. Arg must validate `pkE` on the curve in software before passing it to the chip. Whether `hpke-rs` or `hpke` accepts an external DH oracle is [unverified]; the M0 spike can run the RFC 9180 test vectors through the composed path with a software DH oracle, then swap in the chip.
2. **HPKE on macOS 13**, if D-11 keeps macOS 13: the same composition with `sharedSecretFromKeyAgreement`. Avoided by raising the minimum to macOS 14 (section 8, change 8).
3. **Windows Hello convenience unlock:** depends on M0 probes 11–13 (section 3.4). Preferred, if it is a Hello-gated decryption or derivation: output of `RequestDeriveSharedSecretAsync` → HKDF-SHA256 → wrap key. Otherwise, only if Hello signatures prove deterministic: RSA signature from `KeyCredentialManager` → HKDF-SHA256 → wrap key (KeePassXC pattern [W22]). Alternatively WebAuthn PRF. Both Hello paths use an RSA-2048 key outside ARG-S1, and neither can serve as an HPKE recipient under DHKEM(P-256).
4. **Attestation by credential activation:** the approving device runs TPM2_MakeCredential; the signed device-list entry records the EK certificate chain, the AIK public area, the activation result and the TPM2_Certify statements for `DK_sig`, `DK_enc` and `LK`.
5. **App-attested Mac keys:** App Attest assertion over SHA-256 of Arg's device public keys and context, verified with the macOS checks of section 4.3, items 2 and 4.
6. **Post-quantum hybrid device KEM** (M8): SE ML-KEM-768 secret combined with DHKEM(P-256).
7. **Device-passkey remote registration** (M7).

---

## 8. Changes to the plan

Each item names the plan text it affects. None is applied to `PLAN.md` or `DECISIONS.md` by this note.

1. **"Requirement 4" table, Windows row; section 11 "Claims that still need checking".** Replace "Whether the Platform Crypto Provider exposes ECDH P-256 is unconfirmed: Microsoft publishes no algorithm list and third-party reports conflict" with: ECDH and P-256 are mandatory for PC Client TPMs [T3]; Microsoft still publishes no PCP list; one third-party test shows PCP `NCryptSecretAgreement` working on a virtual TPM [W7]; M0 confirms on physical Intel, AMD, discrete and Pluton TPMs. Fallback becomes "direct TPM2_ECDH_ZGen through TBS"; drop "or an RSA-OAEP key" or move it to section 9.1.
2. **Section 3.7, TPM row.** Name the byte-order rule (TRUNCATE is little-endian [W1]) and pin `tss-esapi` 7.7.0.
3. **Section 3.5, enrollment step 1 and the paragraph on attestation evidence.** EK certificate plus TPM2_Certify cannot be verified by other clients later, because the AIK–EK link needs credential activation or a Microsoft AIK certificate (section 3.2). Proposed: during enrollment the approving device (already online for the QR step) runs TPM2_MakeCredential against the new device's EK, checks the EK chain against compiled-in vendor roots, receives the activated secret, verifies TPM2_Certify for each device key, and signs "tier A, verified" into the device-list entry with the evidence attached. Other clients then trust the approver's signature, which the device-list model already does. The server still cannot raise a tier. Optional extra on Windows: a Microsoft AIK certificate requested by the elevated installer.
4. **Section 3.2, "Limits of local unlock".** Replace "roughly 144 guesses a day" with the table in section 3.3: the bound holds only against a non-admin attacker; Windows keeps lockoutAuth by default so an admin can reset the counter [W19]; TBS may throttle standard users to 4 failures per 8 hours [W19], though a Microsoft engineer found those policies ineffective [W30]. M0 measures the throttle's effect on Arg's other TPM keys.
5. **Section 3.2, "Unlocking with Touch ID or Windows Hello alone".** On Windows this needs a composition (section 7, item 3), because Windows Hello app keys are RSA-2048 keys [W10][W28]. Which composition depends on M0 probes 11–13: prefer `RequestDeriveSharedSecretAsync` [W29] if it is a Hello-gated decryption or derivation; use the signature pattern only if signatures prove deterministic.
6. **Section 3.5 and "Requirement 4", Pluton.** Note that the Pluton KSP has no key agreement and is preview-only [W2][W3]; Pluton machines use the PCP.
7. **"Requirement 4" table, macOS row, and section 7 macOS signing row.** Replace "Enclave keys need a keychain-access-group entitlement and a provisioning profile" with: CryptoKit SE keys stored as `dataRepresentation` need no entitlement or profile [local][A6]; a profile is needed only for the data-protection keychain [A5], App Attest [A16] and the AutoFill credential provider [A20]. Add: SE key blobs are not bound to Arg's code signature [A7]; protect the blob file (user-only permissions) and treat any same-user process as able to use the key. This excludes the keychain option of libraries.md section 9 (security-framework with the data-protection keychain, which needs a keychain-access-group entitlement and a provisioning profile). The choice is decision 7 in libraries.md section 17.2; the recommended blob option (Swift shim, dataRepresentation blobs) keeps this change.
8. **D-11 (macOS 13+).** Raise the minimum to macOS 14: CryptoKit HPKE with SE keys starts at macOS 14 [A1], and so does MDA [A11]. Otherwise Arg must compose HPKE on macOS 13 (section 7, item 2).
9. **D-11 (Windows 10 with TPM 2.0).** Specify Windows 10 21H2 or later (ECC in the PCP [W8], secondary) and note the TPM attestation statement version 2 needs Windows 11 23H2 [W9]. Consumer Extended Security Updates for Windows 10 now run to 12 October 2027 [W26].
10. **Section 3.8 / roadmap M8 (post-quantum hybrid).** Macs on macOS 26 can hold ML-KEM-768 and ML-DSA-65 in the SE [A1][local]; new TPMs must support ML-DSA and the TPM2_Encapsulate and TPM2_Decapsulate commands under PTP 1.07 [T2]. The M8 design can start with Mac prototypes.
11. **"Requirement 4" table, macOS attestation column, and the tier definitions.** "Mac partial" should read: MDA for managed Apple-silicon Macs (macOS 14+) attests OS-generated ACME keys, not Arg's keys; App Attest (macOS 27+, full app, user context) attests only its own key and can vouch for Arg's keys indirectly; no direct key attestation for unmanaged Macs. Add an "app-attested" label distinct from tier A.
12. **"Requirement 4" table, Linux row; section 7 Linux row.** State that Arg's packages must grant `/dev/tpmrm0` access (udev `uaccess` or `tss` group), that this lets every process of the user drive the TPM, and that an empty lockoutAuth then allows DA reset and TPM2_Clear (section 5.3). Enrollment downgrades the tier when lockoutAuth is empty.
13. **Section 2, residual risk 6; tier descriptions.** Name AMD fTPM (faulTPM), T2 Macs (checkm8 + Blackbird) and discrete-TPM bus sniffing; record TPM vendor and firmware version in device-list entries; use EK-salted, parameter-encrypted sessions on direct TPM paths.
14. **"Requirement 3", mode 3, and roadmap M7.** Mode 3 = Arg as a passkey provider on Windows 11 24H2+ (packaged app) and macOS 14+ (credential provider extension), with remote registration; Linux deferred. Section 7's Windows packaging should prefer MSIX (or another package-identity install) for this.

---

## 9. Problems raised (the plan and ARG-S1 stay in force meanwhile)

1. **RSA-OAEP fallback vs ARG-S1.** The plan's Windows fallback "an RSA-OAEP key" cannot be expressed in ARG-S1, whose device keys are P-256 and whose KEM is DHKEM(P-256) [S2]. Using it would need a second suite or a suite change. Recommendation: remove it from the plan; the TBS path covers the PCP risk.
2. **Credential activation needs an online verifier.** Change 3 makes the approving device the verifier. For a business policy "tier A required" this works only when the approver is a device, not an admin console without a TPM. Reviewers should check that the signed claim cannot be replayed to another device-list entry (bind it to the new device's key hashes and the device-list head).
3. **Device-bound grants have no password factor.** Plan section 3.1 seals a device-bound item key "directly to named devices' `DK_enc`, never to a UEK". On all three systems `DK_enc` is usable by any process of the same user without Arg's password: PCP user keys and TPM blobs need only user-level access, and SE blobs are not app-bound [A7]. Malware running as the user can therefore open device-bound grants while Arg is locked, which is more than the plan's "while the vault is unlocked". Options for the spec authors, none applied: an inner AEAD layer under a key derived from the account key inside the HPKE plaintext (no suite change); an authValue or SE access-control flag on a separate grant-opening key; or accept and document it.
4. **TBS standard-user throttle vs local unlock.** If the throttle applies (section 3.3), a TPM authValue derived from the master password can lock the user out of all authorized TPM commands for 8 hours after 4 typos. Mitigations trade off against offline guessing (for example a short local check value that filters typos leaks a few bits). Needs an explicit decision after the M0 measurement.
5. **lockoutAuth held by Windows.** Against an admin-level attacker the Windows local wrap is protected by Argon2id alone. The plan's tier B wording should not imply TPM rate limiting in that case.

---

## 10. M0 probes still required

| # | Platform | Probe | Answers |
|---|---|---|---|
| 1 | Windows, 4 TPM types | PCP ECDH P-256: `NCryptIsAlgSupported`, create, import peer, `NCryptSecretAgreement`, TRUNCATE reversed vs aws-lc-rs | Q1 |
| 2 | Windows | TBS TPM2_ECDH_ZGen on an Arg key, as a standard user | Fallback |
| 3 | Windows | As a standard user: read `NCRYPT_PCP_EKCERT_PROPERTY` and NV variants; create an AIK; `NCryptCreateClaim(NCRYPT_CLAIM_WEB_AUTH_SUBJECT_ONLY)`; `PCP_TPM12_IDACTIVATION` | Q2 |
| 4 | Windows | TPM2_GetCapability for DA properties via TBS as a standard user; behaviour after 4 and after 32 bad authValues. The TBS throttle part (behaviour after 4 bad authValues) is scheduled as the M1 test of spec 07 section 3.5 (07 section 6.4, question 6). The DA-lockout part (after 32) is manual test W6, and the DA properties are W1. | Q3, section 9.4 |
| 5 | Windows, discrete TPM | Bus capture during PCP operations: are parameters encrypted? | Q11 |
| 6 | Linux, 3 distros | Fresh install: `/dev/tpmrm0` access, lockoutAuthSet, DA values; `tss-esapi` ECDH_ZGen with an EK-salted encrypted session; EK certificate read; Certify; activation | Q8–Q10 |
| 7 | macOS, Apple silicon and T2 | Repeat Appendix A on a T2 Mac; Developer ID-signed and hardened-runtime build | Q5 |
| 8 | macOS | SE blob after Erase All Content and Settings, after reinstall without erase, after Migration Assistant | Q5 |
| 9 | macOS | `applicationPassword` on an SE key: wrong-password behaviour and any delay | Q5, section 4.1 |
| 10 | macOS 27 | App Attest `isSupported` at run time (Apple's reference page is stale, section 4.3) in a Developer ID-signed full app with a profile; record the Tauri build's code signing identifier and check the RP ID against SHA-256 of Team ID + "." + signing identifier; record `aclBlob` and `apple_validation_category_01` | Q7 |
| 11 | Windows 10 22H2 and Windows 11 24H2+ | Sign the same challenge twice with one `KeyCredentialManager` key (and again after a reboot); compare the signatures; verify each with PKCS#1 v1.5 and with PSS | Q4, section 7 item 3 |
| 12 | Windows 11 24H2+ | `KeyCredential.RequestDeriveSharedSecretAsync`: accepted `encryptedRequest` format, output, whether each call shows Windows Hello | Q4, section 7 item 3 |
| 13 | Windows 11 24H2+ | `RequestCreateAsync` with a `KeyCredentialCacheConfiguration`: how long and for how many uses one Windows Hello prompt is reused | Q4; quick-unlock cost (02 section 3.10) |

Which manual test covers each probe, and which no M0 test covers, is docs/m0/manual-tests.md, section "Recording results and closing M0", subsection "M0 deliverables and platform probes".

---

## 11. Sources

All read on 2026-11-28 unless marked otherwise. "Search summary" means the content was seen only through a search tool's summary of that page.

Local:

- [S1] `docs/PLAN.md`
- [S2] `docs/DECISIONS.md`
- [local] Probe in Appendix A, run on this MacBook Pro M1, macOS 26.3 (25D125), Swift 6.2.3.

Windows:

- [W1] NCryptDeriveKey: https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptderivekey
- [W2] CNG Key Storage Providers (incl. Pluton KSP, page dated 2026-11-16): https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers
- [W3] Using Microsoft Pluton Key Storage Provider (preview): https://learn.microsoft.com/en-us/windows/win32/seccng/pluton-ksp-preview-usage
- [W4] NCryptOpenStorageProvider: https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptopenstorageprovider
- [W5] TPM recommendations: https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/tpm-recommendations
- [W6] CNG Cryptographic Algorithm Providers: https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-cryptographic-algorithm-providers
- [W7] danswett/agent-bridge pull request 8 (third party): https://github.com/danswett/agent-bridge/pull/8
- [W8] Gradenegger, ECC requests with the PCP (secondary): https://www.gradenegger.eu/en/certificate-requests-with-elliptic-curve-based-keys-will-fail-when-using-the-microsoft-platform-crypto-provider/
- [W9] Chromium `crypto/unexportable_key_win.cc` (main): https://chromium.googlesource.com/chromium/src/+/refs/heads/main/crypto/unexportable_key_win.cc
- [W10] Chromium `crypto/user_verifying_key_win.cc` (main): https://chromium.googlesource.com/chromium/src/+/refs/heads/main/crypto/user_verifying_key_win.cc
- [W11] google/go-attestation `attest/pcp_windows.go`: https://github.com/google/go-attestation/blob/master/attest/pcp_windows.go
- [W12] NCryptCreateClaim: https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreateclaim
- [W13] windows-rs constants (`NCRYPT_CLAIM_*`, `NCRYPT_PCP_*`, `NCRYPT_UI_FINGERPRINT_PROTECTION_FLAG`, `BCRYPT_KDF_RAW_SECRET`): https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/Security/Cryptography/
- [W14] TPM Key Attestation (AD CS): https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/tpm-key-attestation
- [W15] microsoft/Attestation-Client-Samples (README, `EnrollAik.ps1`): https://github.com/microsoft/Attestation-Client-Samples
- [W16] Microsoft Q&A, Windows AIK enrollment 404 on Pluton (community report): https://learn.microsoft.com/answers/a/12937590
- [W17] Install trusted TPM root certificates (`TrustedTpm.cab`): https://learn.microsoft.com/en-us/windows-server/security/guarded-fabric-shielded-vm/guarded-fabric-install-trusted-tpm-root-certificates
- [W18] TPM fundamentals: https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/tpm-fundamentals
- [W19] TPM Group Policy settings: https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/trusted-platform-module-services-group-policy-settings
- [W20] Key Storage Property Identifiers: https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers
- [W21] NCRYPT_UI_POLICY: https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/ns-ncrypt-ncrypt_ui_policy
- [W22] KeePassXC `src/quickunlock/WindowsHello.cpp`: https://github.com/keepassxreboot/keepassxc/blob/develop/src/quickunlock/WindowsHello.cpp
- [W23] WebAuthn APIs (Windows): https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/webauthn-apis
- [W24] Passkey Manager sample: https://learn.microsoft.com/en-us/samples/microsoft/windows-classic-samples/passkeymanager/
- [W25] WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS: https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_authenticator_make_credential_options
- [W26] Windows 10 Extended Security Updates: https://www.microsoft.com/en-us/windows/extended-security-updates
- [W27] Intel community, PTT EK certificate verification (search summary only): https://community.intel.com/t5/Processors/How-to-verify-an-Intel-PTT-endorsement-key-certificate/m-p/1612426
- [W28] KeyCredentialManager class (Remarks: "Key Type: RSA 2048-bit", "Signature Format: PKCS #1 RSA PSS with SHA256"; `RequestCreateAsync` overloads), read 2026-12-08: https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredentialmanager
- [W29] KeyCredential.RequestDeriveSharedSecretAsync and KeyCredentialCacheConfiguration (monikers winrt-26100, winrt-28000 and Insider; pages updated 2026-03-30; no semantics documented), read 2026-12-08: https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredential.requestderivesharedsecretasync and https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredentialcacheconfiguration
- [W30] Microsoft Dubai Security PFE team, "TPM Lockout" (archived blog, 2016, with reader comments to 2018), read 2026-12-08: https://learn.microsoft.com/en-us/archive/blogs/dubaisec/tpm-lockout

Apple:

- [A1] CryptoKit Swift interface, macOS SDK 26.2: `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/System/Library/Frameworks/CryptoKit.framework/Modules/CryptoKit.swiftmodule/arm64e-apple-macos.swiftinterface`
- [A2] Appendix A probe (see [local])
- [A3] SecureEnclave: https://developer.apple.com/documentation/cryptokit/secureenclave
- [A4] SecureEnclave.P256.KeyAgreement.PrivateKey: https://developer.apple.com/documentation/cryptokit/secureenclave/p256/keyagreement/privatekey
- [A5] TN3137, On Mac keychain APIs and implementations: https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains
- [A6] Apple Developer Forums 786171, "Definitive Rules for Using Secure Enclave on MacOS" (DTS): https://developer.apple.com/forums/thread/786171
- [A7] Apple Developer Forums 786223, "Secure Enclave Cryptokit" (DTS): https://developer.apple.com/forums/thread/786223
- [A8] Apple Developer Forums 804612 (DTS, CryptoKit SE from a daemon): https://developer.apple.com/forums/thread/804612?answerId=865384022
- [A9] SecAccessControlCreateFlags (userPresence, biometryAny, biometryCurrentSet, devicePasscode, applicationPassword, privateKeyUsage): https://developer.apple.com/documentation/security/secaccesscontrolcreateflags
- [A10] `LAContext.h`, macOS SDK 26.2: `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/System/Library/Frameworks/LocalAuthentication.framework/Headers/LAContext.h`
- [A11] Managed Device Attestation: https://support.apple.com/guide/deployment/dep28afbde6a/web
- [A12] ACME certificate payload: https://developer.apple.com/documentation/devicemanagement/acmecertificate
- [A13] WWDC26 session 201, "Secure your apps with App Attest": https://developer.apple.com/videos/play/wwdc2026/201/
- [A14] Apple Developer Forums 836329 (App Attest on macOS 27): https://developer.apple.com/forums/thread/836329
- [A15] Apple Developer Forums 831492 (App Attest, extensions): https://developer.apple.com/forums/thread/831492
- [A16] DCAppAttestService and "Establishing your app's integrity": https://developer.apple.com/documentation/devicecheck/dcappattestservice and https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity
- [A17] Erase Apple devices: https://support.apple.com/guide/deployment/dep0a819891e/web
- [A18] `prepareInterface(forPasskeyRegistration:)`, `ASPasskeyRegistrationCredential`, `ASCredentialProviderViewController`: https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller
- [A19] `com.apple.developer.web-browser.public-key-credential`: https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.web-browser.public-key-credential
- [A20] `com.apple.developer.authentication-services.autofill-credential-provider`: https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.authentication-services.autofill-credential-provider
- [A21] IronPeak, "Crouching T2, Hidden Danger": https://ironpeak.be/blog/crouching-t2-hidden-danger/
- [A22] Validating apps that connect to your server (RP ID note for macOS, `aclBlob` constant, `apple_validation_category_01`), read 2026-12-08: https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
- [A23] DCAppAttestService.isSupported ("from an app running on a Mac device, the value is false"), read 2026-12-08: https://developer.apple.com/documentation/devicecheck/dcappattestservice/issupported

Linux:

- [L1] crates.io API, `tss-esapi`: https://crates.io/api/v1/crates/tss-esapi
- [L2] `tss-esapi` 7.7.0 source: https://static.crates.io/crates/tss-esapi/tss-esapi-7.7.0.crate
- [L3] `tss-esapi-sys` 0.6.0 `build.rs`: https://static.crates.io/crates/tss-esapi-sys/tss-esapi-sys-0.6.0.crate
- [L4] Launchpad API, tpm2-tss in noble and resolute; Ubuntu series list: https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources&source_name=tpm2-tss and https://api.launchpad.net/1.0/ubuntu/series
- [L5] Debian sources API, tpm2-tss: https://sources.debian.org/api/src/tpm2-tss/
- [L6] Fedora mdapi, f43: https://mdapi.fedoraproject.org/f43/pkg/tpm2-tss
- [L7] tpm2-tss `dist/tpm-udev.rules`: https://github.com/tpm2-software/tpm2-tss/blob/master/dist/tpm-udev.rules
- [L8] Debian `tpm-udev` 0.6+nmu1 (`debian/tpm-udev.udev`, `debian/tpm-udev.postinst`): https://sources.debian.org/src/tpm-udev/0.6+nmu1/debian/
- [L9] Ubuntu `tpm-udev` noble rule and changelogs: https://git.launchpad.net/ubuntu/+source/tpm-udev/plain/debian/tpm-udev.udev?h=ubuntu/noble , https://changelogs.ubuntu.com/changelogs/pool/main/t/tpm-udev/tpm-udev_0.6ubuntu1/changelog , https://changelogs.ubuntu.com/changelogs/pool/main/t/tpm2-tss/tpm2-tss_4.1.3-6/changelog
- [L10] Ubuntu desktop manifests: https://releases.ubuntu.com/24.04/ubuntu-24.04.4-desktop-amd64.manifest and https://releases.ubuntu.com/26.04/ubuntu-26.04.1-desktop-amd64.manifest
- [L11] systemd `rules.d/50-udev-default.rules.in`, `rules.d/60-tpm2-id.rules`: https://github.com/systemd/systemd/tree/main/rules.d
- [L12] systemd-creds(1): https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html
- [L13] Flatpak sandbox permissions: https://docs.flatpak.org/en/latest/sandbox-permissions.html
- [L14] snapd `interfaces/builtin/tpm.go`: https://github.com/canonical/snapd/blob/master/interfaces/builtin/tpm.go
- [L15] ms-tpm-20-ref `TPMCmd/tpm/src/subsystem/DA.c`: https://github.com/microsoft/ms-tpm-20-ref/blob/main/TPMCmd/tpm/src/subsystem/DA.c
- [L16] tpm2-tools `man/tpm2_getekcertificate.1.md`: https://github.com/tpm2-software/tpm2-tools/blob/master/man/tpm2_getekcertificate.1.md
- [L17] Red Hat bug 2018978 (search summary only): https://bugzilla.redhat.com/show_bug.cgi?id=2018978

TCG:

- [T1] TCG PC Client Platform TPM Profile for TPM 2.0, version 1.06 (Tables 3 and 4). A public-review draft, not a published specification: its cover says "This document is an intermediate draft for comment only … Readers should not design products based on this document", and it reads Revision 32 on the cover but Revision 12 in the page footers. Supporting source only: https://trustedcomputinggroup.org/wp-content/uploads/TCG-PC-Client-Platform-TPM-Profile-for-TPM-2.0-Version-1.06-Revision-32_5April24.pdf
- [T2] TCG Errata v1.1 for PTP 1.07 (published 2026-08-27; errata 1 and 3): https://trustedcomputinggroup.org/wp-content/uploads/TCG-Errata-v1.1-for-PTP-1.07-pub.pdf
- [T3] TCG PC Client Platform TPM Profile for TPM 2.0, version 1.05, Revision 14 (published 2020-09-04; Table 2 algorithms, Table 3 curves), read 2026-12-08: https://trustedcomputinggroup.org/wp-content/uploads/PC-Client-Specific-Platform-TPM-Profile-for-TPM-2p0-v1p05p_r14_pub.pdf

Attacks:

- [X1] Jacob et al., "faulTPM: Exposing AMD fTPMs' Deepest Secrets": https://arxiv.org/abs/2304.14717
- [X2] AMD-SB-4005 (page timed out; details from search summary): https://www.amd.com/en/corporate/product-security/bulletin/AMD-SB-4005
- [X3] Moghimi et al., "TPM-FAIL", USENIX Security 2020 (search summary): https://www.usenix.org/conference/usenixsecurity20/presentation/moghimi and https://arxiv.org/abs/1911.05673
- [X4] WithSecure, "Sniff, there leaks my BitLocker key"; NVISO 2024; Pulse Security 2019 via Sophos (search summaries): https://labs.withsecure.com/blog/sniff-there-leaks-my-bitlocker-key , https://blog.nviso.eu/2024/11/26/wake-up-and-smell-the-bitlocker-keys/ , https://news.sophos.com/en-us/2019/03/21/researcher-finds-new-way-to-sniff-windows-bitlocker-encryption-keys/
- [X5] Quarkslab, TPM 2.0 reference-code vulnerabilities; NVD CVE-2025-2884 (search summaries): https://blog.quarkslab.com/vulnerabilities-in-the-tpm-20-reference-implementation-code.html and https://nvd.nist.gov/vuln/detail/CVE-2025-2884

Passkeys:

- [P1] Chrome `chrome.webAuthenticationProxy` (search summary): https://developer.chrome.com/docs/extensions/reference/api/webAuthenticationProxy

---

## Appendix A. Secure Enclave probe (macOS 26.3, MacBook Pro M1)

Built with `swiftc -O` (Swift 6.2.3, Command Line Tools, no Xcode). `codesign -dv` reported `flags=0x20002(adhoc,linker-signed)`, `TeamIdentifier=not set`, and no entitlements. Run from a terminal in the user's login session. The probe stores nothing; CryptoKit SE keys exist only as returned blobs.

Code (abridged to the calls that matter):

```swift
let se = try SecureEnclave.P256.KeyAgreement.PrivateKey()
let peer = P256.KeyAgreement.PrivateKey()
let raw  = try se.sharedSecretFromKeyAgreement(with: peer.publicKey).withUnsafeBytes { Data($0) }
let raw2 = try peer.sharedSecretFromKeyAgreement(with: se.publicKey).withUnsafeBytes { Data($0) }

let suite = HPKE.Ciphersuite(kem: .P256_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .chaChaPoly) // ARG-S1
var sender = try HPKE.Sender(recipientKey: se.publicKey, ciphersuite: suite, info: info)
let ct = try sender.seal(msg, authenticating: aad)
var recipient = try HPKE.Recipient(privateKey: se, ciphersuite: suite, info: info,
                                   encapsulatedKey: sender.encapsulatedKey)
let pt = try recipient.open(ct, authenticating: aad)

// creation only (no use, so no prompt): [.privateKeyUsage, .userPresence], [.privateKeyUsage, .biometryCurrentSet],
// [.privateKeyUsage, .devicePasscode] with kSecAttrAccessibleWhenUnlockedThisDeviceOnly
// macOS 26: SecureEnclave.MLKEM768.PrivateKey(), SecureEnclave.MLDSA65.PrivateKey(), XWingMLKEM768X25519 HPKE
```

Output:

```
SecureEnclave.isAvailable = true
SE KeyAgreement key created; dataRepresentation bytes = 284
raw ECDH shared secret extractable: bytes = 32 matches software side = true
HPKE (P256/HKDF-SHA256/ChaChaPoly) seal to SE key and open with SE key: hello
reload from dataRepresentation, same public key = true
SE ECDSA P-256 signature verifies = true
create SE key with privateKeyUsage+userPresence : OK
create SE key with privateKeyUsage+biometryCurrentSet : OK
create SE key with privateKeyUsage+devicePasscode : OK
SE ML-KEM-768: dataRepresentation bytes = 1449 decapsulated secret matches = true
SE ML-DSA-65: signature bytes = 3309 verifies = true
software X-Wing HPKE round trip: pq
```

Limits of this probe: one Apple-silicon Mac; ad-hoc signing only; keys with access-control flags were created but not used (using them would prompt for Touch ID); not tested on a T2 Mac.
