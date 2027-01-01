# Arg: product, security and delivery plan

> **Amended 2026-12-09 after the M0 review.** You adopted the recommended option of every proposal in `docs/m0/plan-change-proposals.md` (P-01 to P-15). The changes are made in place below. `docs/DECISIONS.md` records each decision and the product defaults the specifications set; the proposals file keeps the evidence.
>
> **Amended 2026-12-13 after the M1 and M2 design reviews.** M-08 (the local cache), M2-02 (desktop enrollment by SAS code), M2-03 (cloud hosting by M5) and M2-07 (the password after recovery) change the sentences they name, in place below. `docs/DECISIONS.md` records each.
>
> **Amended 2026-12-24 with spec v0.4.** M2-13: pushes arrive over Server-Sent Events (section 4).
>
> **Amended 2027-01-01 with the design of M4 and spec v0.13.** M4-01 (the closed beta moves from M4 to M5, behind the outside review), M4-04 (device-bound items are sealed twice) and M4-05 (the device list holds no wrapped key and no attestation evidence) change the sentences they name, in place below.

## Context

Arg is a new password manager for families and businesses. The project folder is empty and nothing is built. You asked for a complete plan before any code, written jointly by a product manager, a senior software engineer and a senior security engineer, and honest about what "use without reveal" and "device-bound access" can really deliver.

This document is that plan. Approving it starts no code. The only follow-up is saving it into the repo as `docs/PLAN.md`; milestone M0 begins when you say so.

### Assumptions

None of these changed the architecture enough to ask first. The ones that are your call come back as decisions in section 11.

1. Arg is a hosted service that we operate, in an EU region first. Self-hosting is not in the MVP.
2. Desktop first, as specified: Windows 11 (and Windows 10 21H2+ with TPM 2.0), macOS 13+ on Apple silicon or T2 Intel, and current Fedora and Debian stable. Ubuntu LTS is on hold while its WebKitGTK gets no security updates (D-11). The core is built so iOS and Android can reuse it later.
3. A team of about five engineers, one of them security-focused, plus a product manager and part-time design.
4. No FIPS 140-3 requirement at launch.
5. Vaults hold passwords, TOTP seeds and notes at first; passkeys and attachments later.

### The plan in brief

- **Opening a vault takes three things:** the master password, a private key that cannot leave the device's security chip (TPM 2.0 or Secure Enclave), and a rate-limited step from the server. Stolen server data, a stolen device or a guessed password is not enough alone. Two bounded exceptions: local unlock skips the server step within the offline window (14 days by default), and the recovery paths skip the user's own chip.
- **Public keys are authenticated by a signed membership log, not by the server's word.** This is the main departure from the Bitwarden, 1Password and Keeper designs, and it answers the attack class published in 2026 against Bitwarden, LastPass, Dashlane and 1Password.
- **Sharing is client-side re-wrapping.** The sender's device decrypts an item key and re-encrypts it to the recipient's user key and, for a device-bound grant, around that to each named device of the recipient. The server cannot do this step.
- **Requirement 4 is enforceable for decryption, not for the password itself.** Copied vault files and server ciphertext are useless on another machine. A password already decrypted on an enrolled device can still be carried away by its user.
- **Requirement 3 comes in three modes with honest labels:** fill-only (a deterrent, in the MVP), brokered through a customer-run gateway (the secret never reaches the recipient), and no shared secret at all (SSO, or a passkey held in each recipient device's chip).
- **Revocation deletes and rotates keys, then drives rotation of the credential itself,** because nothing else undoes what a recipient may already know.
- **Stack:** Rust core, Tauri 2 desktop shell, a browser extension that holds no long-term keys, Rust backend storing ciphertext only.
- **Timeline with five engineers:** family launch at about 13 months, business-ready at about 23.

### Where the three roles disagreed

| Topic | Positions | Resolution |
|---|---|---|
| Marketing "recipients can't see the password" | PM wanted the claim. Security vetoed it for client-side autofill. | Three named modes. "Can't see" is claimed only for brokered and device-passkey modes. |
| Arg-hosted gateway for families | PM wanted it for convenience. Security vetoed it: a gateway holds plaintext, which breaks zero-knowledge. | Gateway is software the customer runs. A hosted variant inside an attested enclave is a later research item with a different label. |
| Electron or Tauri | Engineering leaned to Electron (maturity, what 1Password and Bitwarden ship). Security wanted Rust end to end and a smaller runtime. | Tauri 2, with the UI treated as untrusted. Electron stays the fallback if the M0 Linux spike fails; the core is unaffected either way. After M0: Linux on Fedora and Debian stable only for now, because Ubuntu LTS ships a WebKitGTK with known, unfixed vulnerabilities; M1 checks Flatpak on the GNOME runtime for Ubuntu, and Electron on Linux follows only if that fails and Ubuntu is required. |
| Password reset by email | PM wanted it to cut support load. Security vetoed it. | Recovery Kit plus organizer or admin recovery. Losing every path means losing the data, stated at sign-up. |
| Offline unlock | PM wanted the master password to work with no network, as in other managers. Security wanted every password guess to need the server, so a stolen or revoked device cannot be attacked offline. | Password unlock needs the server. Offline use is covered for a bounded window (default 14 days) by a chip-gated local unlock. |
| Authenticated public keys in the MVP | Engineering wanted to defer the signed roster. Security refused: retrofitting key authentication is what the published attacks exploit. | Signed roster and OPAQUE login are in the MVP. Key transparency is deferred. The backend ships as one deployable. |
| "Same security on all three systems" | PM wanted the sentence. Security: same cryptography, unequal attestation. | Each device shows an assurance tier, and policy can require a tier. |
| Devices without a security chip | Security wanted to refuse them. PM: families own old PCs and Linux boxes. | Allowed, labelled "software tier", and by default not eligible for device-bound or fill-only grants. |
| Extension without the desktop app | PM wanted it for easy onboarding. Security: an extension must not hold vault keys. | The extension requires the desktop app. No browser-only web vault. |

---

## Hard limits: requirements 3 and 4

### Requirement 3: use without reveal

A password is a bearer secret. To log in from the recipient's browser, it must exist in plaintext on the recipient's machine at the moment of login, and anything on a machine a person controls can be read by that person. No encryption scheme changes this. "Cannot view" is enforceable only when the secret never reaches their device, or when there is no reusable secret.

| Approach | Where the secret is at login | Cryptographically enforced | How a determined recipient gets around it |
|---|---|---|---|
| **A. Hidden autofill in the client** | Decrypted inside the recipient's Arg process, then written into the page | Nothing about secrecy. Only who receives the item key, and on which devices. Hiding, no clipboard, no export and origin-only fill are deterrents. | Browser dev tools (read the field's value, switch it to `type=text`, read the request body in the Network tab); the page's own scripts or another extension; a local TLS-intercepting proxy; a debugger or memory dump; a patched client; the browser's own "save password?" prompt |
| **B. Gateway injects the credential** | On a gateway the recipient does not control | The recipient never holds the credential: no key for it is ever wrapped to them | Cannot recover the password. Can misuse the live session: change the password where the site doesn't ask for the old one, add their own passkey, 2FA or recovery email, export data. A session cookie handed to their browser is portable. |
| **C. Remove the shared secret** (SSO, per-user accounts, site-native sharing, hardware-bound passkeys) | No reusable secret exists, or it is a non-exportable key in the recipient's chip | Enforced by the website and by hardware | Nothing to extract. Session misuse remains. Depends on the site supporting it. |

Notes on B. A gateway comes in three shapes: a session broker that logs in and passes the session to the recipient's browser; a remote browser where the session stays on the gateway and the recipient sees pixels (what Keeper sells as remote browser isolation); and a protocol proxy for SSH, RDP, databases and API keys. All three must hold plaintext to inject it, so the gateway is enrolled as a device in the customer's own environment and Arg's cloud still sees only ciphertext. Consumer sites also fight proxies with bot detection, CAPTCHAs and device fingerprinting, so a gateway suits business systems and internal apps, not a family's streaming account.

**Recommendation: three modes, each labelled by what it enforces.**

1. **Fill-only** (MVP, everyone): approach A. The share dialog says: "Stops casual viewing. A technical person can still extract it. Arg will ask you to change this password when you revoke access." Compensating controls: never on the clipboard, never passed to the UI layer, filled only on the saved origin after a user gesture, use logged, rotation queued on revoke.
2. **Brokered** (business, M7): approach B through the customer-run gateway. Includes brokered TOTP, where the gateway releases six-digit codes and never the seed.
3. **No shared secret** (ongoing): the app nudges toward SSO or per-user accounts where a site offers them. In M7, **device passkeys**: Arg registers a separate passkey for each recipient device, with the private key generated inside that device's TPM or Secure Enclave. WebAuthn uses P-256 signatures, which both chips do natively. This is the one mode where requirements 3 and 4 are both enforced by hardware, and revoking means deleting that passkey at the site with no rotation. It needs sites that accept several passkeys per account, and it is new protocol work that ships only after external review. It is feasible as a passkey provider on Windows 11 24H2+ (packaged app) and macOS 14+, not on Linux, which has no OS passkey interface; Linux is deferred.

**Fallback for devices without a security chip:** fill-only still works, the owner sees the device's tier before sharing, and business policy refuses software-tier devices by default.

### Requirement 4: device-bound access

What can be bound to a device is the ability to decrypt. The password itself cannot be, because the website has no idea which machine typed it.

**Enforced cryptographically**
- Vault files, the local database, a disk image or the server's ciphertext are useless on any other machine, except through a recovery path the user set up. Every other decryption path runs through a private key that cannot leave the chip. The deliberate exceptions are the recovery paths: the Recovery Kit, organizer or admin recovery, and (later) emergency access to chosen vaults. Each is loud and delayed (section 3.6), and none covers device-bound grants.
- Per-device revocation of future access: stop wrapping keys to that device, delete its wrapped keys, rotate.

**Not enforceable**
- Once an enrolled device decrypts a password, the person at that device can carry it elsewhere. Only the brokered and device-passkey modes bind the login itself.
- Malware on an enrolled device cannot export the hardware key, but it can ask the chip to decrypt while the vault is unlocked.
- A revoked device that stays offline keeps whatever it already cached.

| | Non-exportable hardware key | OS keystore | Software only |
|---|---|---|---|
| What it is | Key generated and used inside TPM 2.0 (Windows, Linux) or Secure Enclave (macOS) | DPAPI, Keychain without Secure Enclave, or Secret Service: a key file encrypted under the user's login secret | Key file encrypted under the master password |
| Copying files to another machine | Fails | Fails for a plain copy. Succeeds for someone who also has the login password or admin rights on the source machine. On Linux, any process in the session can read Secret Service. | Succeeds with the master password |
| Malware on the device | Can use the key, cannot steal it. On every system any process running as the user can use it | Can steal the key | Can steal the key |
| Remote attestation | TPM, through a live challenge (credential activation); Mac none for app keys | None | None |
| Verdict | **Recommended** | Fallback, labelled | Rejected |

| OS | Hardware and API | Attestation | Known problems |
|---|---|---|---|
| Windows | TPM 2.0 through CNG's Platform Crypto Provider, or TPM Base Services directly | Endorsement-key certificate chain plus credential activation of an attestation key | Whether the Platform Crypto Provider exposes ECDH P-256 is **unconfirmed**: Microsoft publishes no algorithm list and third-party reports conflict. M0 probes it on real machines. The fallback is `TPM2_ECDH_ZGen` through TPM Base Services, and a machine where both fail runs at tier C (an RSA-OAEP key cannot be expressed in ARG-S1). The provider returns the shared secret little-endian; ECC keys in it need Windows 10 21H2 or later; Pluton machines use it like any TPM. Firmware TPMs have had extraction bugs. |
| macOS | Secure Enclave through Security.framework / CryptoKit; P-256 only | None for app keys: Managed Device Attestation covers device properties and keys the OS creates, and App Attest (macOS 27+) covers only its own key. Macs are tier B; an "app-attested" mark is a later option. | Keys are kept as CryptoKit key blobs in user-only files: no entitlement or provisioning profile is needed, but any process running as the user can use them, as with TPM keys on Windows and Linux. Keys do not survive restore or Migration Assistant, so a migrated Mac re-enrolls. |
| Linux | TPM 2.0 through tpm2-tss (`tss-esapi`) | Endorsement-key certificate plus credential activation of an attestation key | Device permissions (`/dev/tpmrm0`, `tss` group) vary by distro, and Arg's packages must grant access, which lets every process of the user drive the TPM; with an empty lockout authorization any such process can reset the failure counter or clear the TPM, destroying Arg's keys; many VMs and older machines have no TPM; Flatpak and Snap sandboxes block the device; the Secret Service fallback is the weakest of the three. |

**Recommendation.** Hardware keys on all three systems, with the OS keystore as a labelled fallback. Every device carries one of three tiers, visible to owners and admins and usable in policy:

- **Tier A, hardware and attested:** a live challenge to the chip (credential activation), run by someone other than the device's user, showed that the key lives in a genuine TPM. For other members only an activation recorded in the roster by another user's Organizer, Owner or Admin device counts, so tiers are derived by each verifier and can differ between members. Macs stay tier B: no unmanaged Mac app can prove that its key is in the Secure Enclave.
- **Tier B, hardware, unattested:** the key is in the chip, but only the client says so (an unmanaged Mac today, or a TPM with no endorsement certificate). The binding holds against everyone except a recipient who modified their own client before enrolling.
- **Tier C, software:** OS keystore. Deters copying; does not stop a capable user or malware.

The honest answer to "the same level of security on all three": the same cryptography and features everywhere except device passkeys, which Linux cannot offer, with attestation and fallback quality that differ by platform and are shown as tiers.

Enrollment, attestation and revocation mechanics are in section 3.

### What revocation does and doesn't do

1. The owner or admin signs a revocation. The server ends the device's sessions and deletes every key wrapped to it. Immediate, server-enforced.
2. The user's account key and the item and vault keys the device could unwrap are rotated and re-wrapped to the remaining parties. Cryptographic, and it protects everything written afterwards. A device that was ever unlocked has held those keys in memory, so this rotation is not optional.
3. **Delivered means assume known.** Any device that ever received the key for a credential may know that credential, whatever its mode flag said and whatever its client reported. Each such credential enters a rotation queue.
4. Rotation is automatic where an API exists (M7 connectors for directory accounts, cloud IAM, databases and SSH keys, run from the customer gateway). Everywhere else it is prompted: Arg opens the site's change-password page (using `/.well-known/change-password` where present), captures the new password and shows the item as "exposed" until done. Generic auto-rotation on consumer websites is not reliable enough to promise.
5. Brokered and device-passkey grants are the exception: nothing reusable was delivered, so revoking them needs no rotation.

A revoked device that never reconnects keeps its cache and, until the offline window ends, local unlock with the password. The client enforces that window, which is a deterrent, not a guarantee: a modified client or a rolled-back clock ignores it.

---

## 1. Product definition

### Personas

| Persona | Wants | Fears | Implication |
|---|---|---|---|
| Family organizer | One place for household logins; to share the bank login with a partner and the streaming login with a child without handing over the password | Locking the family out; a child's laptop leaking the bank password | Recovery must be forgiving. Sharing needs a per-person, per-device choice in one dialog. |
| Family member | Logins that fill themselves | Having to learn a security tool | Enrollment in minutes; no jargon; fill-only is invisible to them. |
| Business admin | Onboard and offboard in one action; proof for auditors; contractors who can use an account without owning it | A leaver who still knows the shared passwords | Roles, policy, audit export, and an offboarding flow that ends in a rotation list. |
| Employee | Team logins on the work laptop; personal items kept apart | Losing access when the laptop is replaced | Admin-approved device enrollment; clear split between work and personal. |

### Key user stories

- As an organizer, I create a family, invite members with an invite link or a QR code, and see each member's devices and their tier.
- As an organizer, I share the streaming login with my child as fill-only on their laptop only, and I'm told plainly what that does and doesn't prevent.
- As an organizer, I restore a member who forgot their master password, without Arg being able to.
- As a member, I enroll a new laptop by scanning a code on my old one.
- As an admin, I offboard an employee in one action and get the list of credentials to rotate, with owners and due dates.
- As an admin, I require chip-backed, attested devices for contractor access.
- As an employee, I use the team's shared account without ever seeing its password, and I request access to a vault I don't have.
- As any user, I revoke a lost device from another device and see what it could have accessed.

### MVP, later, out of scope

| MVP (family launch) | Later (business-ready and beyond) | Out of scope |
|---|---|---|
| Personal vault, generator, TOTP, import from CSV, Bitwarden and 1Password exports | Roles, groups, policies, admin console | Any Arg-operated service that holds plaintext or decryption keys |
| One family with shared vaults and per-item grants: view, edit, fill-only | SSO login, SCIM provisioning, audit export to SIEM | Password reset by email |
| Device enrollment with hardware keys on all three systems, software fallback, per-device revocation | Attestation enforcement, admin recovery, emergency access with quorum | A browser-only web vault (server-delivered JavaScript holding keys undermines zero-knowledge) |
| Device-bound grants | Customer-run gateway, brokered TOTP, rotation connectors | Claims that fill-only prevents extraction |
| Recovery Kit and organizer recovery | Passkey storage and device passkeys | Automatic password rotation on arbitrary consumer sites |
| Extension for Chromium browsers and Firefox, fill on user gesture | Mobile apps, Safari, CLI, attachments | Full privileged-access management (session recording, RDP and SSH suites) |
| Rotation queue with prompts; activity log | Key transparency, post-quantum hybrid, FIPS suite, US region | Sharing across organizations; self-hosting |

Admin actions sign cryptographic statements, so the admin console lives in the desktop app. A read-only web console for billing and metadata views can come later.

---

## 2. Threat model

### Assets

| Asset | Examples |
|---|---|
| Secrets | Passwords, TOTP seeds, passkey private keys, notes |
| Keys | Master password and keys derived from it, account key, vault and item keys, device keys, recovery key |
| Integrity of trust data | Membership roster, device lists, public keys, grants, policies |
| Metadata | Who shares with whom, item counts and sizes, timing, IP addresses, organization structure |
| Availability | Being able to log in to things |
| Audit log | Its completeness and order |
| Release channel | Signing keys, build pipeline, update metadata |

### Adversaries

| Adversary | Can do | What Arg promises |
|---|---|---|
| External attacker on the network | Observe and modify traffic, guess passwords online | Learns nothing; online guessing is rate-limited and needs an enrolled device |
| Compromised server, rogue Arg employee, legal demand | Read and alter everything stored; substitute keys; roll back or withhold data; brute-force the master password against login records | No plaintext. Key substitution and rollback are detected. A guessed master password still opens nothing without a device key. Can deny service and see metadata. |
| Malicious insider in the family or organization | Use legitimate access; an admin can change membership | Sees only what was granted. Every admin action is signed, visible to members and logged. |
| Curious recipient | Full control of their own enrolled device | View grants: no protection intended. Fill-only: deterrent. Brokered and device-passkey: cannot obtain the secret. |
| Thief with a device | Locked or powered off: disk access. Unlocked: everything on screen. | Locked: needs the master password, with guesses limited by the server, and for local unlock by the chip only where its failure counter cannot be reset (section 3.2). Revoking the device stops password unlock through the server at once. A device kept offline can still unlock its local copy with the password until the offline window ends (14 days by default), and a modified client ignores the window. Unlocked: full access until auto-lock. |
| Compromised endpoint (malware) | Run as the user or as admin | Nothing for data that device can decrypt while unlocked. Hardware keys stop key theft, not key use. |
| Hostile website or extension | Phishing, clickjacking, scripts reading filled fields | No fill off-origin or without a gesture; no interactive Arg UI inside the page |
| Supply-chain attacker | Poison a dependency or the build | Pinned and reviewed dependencies, reproducible builds, quorum-signed releases. Browser extensions are the exception: the stores sign and deliver their updates (residual risk 4) |

### Trust boundaries

1. Rust core (trusted) and the UI webview (presentation only; receives the minimum).
2. Desktop app and browser extension (native messaging plus an authenticated channel).
3. Extension and web page (hostile).
4. Client and server. The server is untrusted for confidentiality and for the authenticity of keys; it is relied on only for availability.
5. Process memory and the security chip.
6. Members and non-members of an organization.
7. Source code and shipped binary.
8. Customer gateway: trusted by that customer, never by Arg, and never trusting Arg.

### STRIDE

| Category | Threats | Mitigations |
|---|---|---|
| **Spoofing** | Phishing page; local process posing as the extension or app; server substituting a member's public key; attacker enrolling a device with a stolen password | Exact-origin matching; native-messaging allow-list, authenticated channel and browser signature check; signed roster and device lists, and a signature on every key wrap; enrollment needs an existing device or the Recovery Kit, and notifies every device |
| **Tampering** | Server swaps or rolls back ciphertext, replays old grants, weakens KDF parameters; tampered update; edited local database | Authenticated encryption bound to context; signed, hash-chained vault writes with pinned heads; KDF parameters compiled into the client; one cipher suite per account with no negotiation; signed updates with rollback protection |
| **Repudiation** | A member denies sharing; an admin denies an offboarding or recovery action | Grants and roster entries are signed by the actor's keys; hash-chained audit log; client-reported events marked as advisory |
| **Information disclosure** | Server breach; memory scraping; clipboard history; fill-only extraction; metadata analysis | End-to-end encryption with two secrets; memory hygiene; clipboard rules; honest modes plus rotation; encrypted names and URLs, padded sizes. Residual: the sharing graph is visible to the server. |
| **Denial of service** | Server outage; TPM lockout after bad guesses; lockout of a victim by repeated failed logins | Offline cache; lockout-aware unlock with a recovery path; rate limits keyed to device and network, not to the account alone |
| **Elevation of privilege** | Member granting themself access; admin overreach; compromised webview calling privileged core commands; script injection into the extension | Clients verify roles against the signed roster, not the server's say-so; quorum for recovery by policy; allow-listed core commands with no call that returns a fill-only secret; isolated extension worlds with no page-accessible resources |

### Residual risks we accept

1. A compromised, unlocked endpoint exposes everything that device can decrypt.
2. Fill-only can be bypassed by a technical recipient.
3. The server can deny service, delay delivery and observe metadata.
4. A malicious signed update defeats everything. Offline keys, signing quorum, reproducible builds and a public release log lower the odds and raise detection; they do not remove the risk. Browser stores sign and deliver extension updates themselves, outside TUF and the two-signer rule, so a compromised store account, a store insider or a store compelled by law could ship a malicious extension. Store accounts use hardware keys, and two-person publishing where a store offers it; each extension package's hash goes into the release transparency log, so a store build that differs is detectable. A host-side check of the installed extension is M3 research.
5. Tier B and C devices rest on the client's own claim.
6. Chip vulnerabilities and physical attacks on hardware are outside our control. THREAT_MODEL.md RR-06 names the known attacks (faulTPM on AMD firmware TPMs, TPM-Fail, discrete-TPM bus sniffing, the T2 boot ROM).
7. Recovery contacts and recovery admins can reach whatever recovery covers. The emergency-access waiting period is enforced by the server, not by cryptography.
8. Rollback and withholding are detected only by a client that has seen newer state. A brand-new device trusts the server for freshness, though never for authenticity.
9. A revoked device that stays offline keeps its cache and, until the offline window ends, local unlock with the password. A modified client or a rolled-back clock ignores the window.
10. The public-key algorithms are classical. Ciphertext recorded today could be opened by a future quantum computer; a hybrid upgrade is on the roadmap.

---

## 3. Cryptographic design

Four rules shape everything below. They come from the 2026 ETH Zurich analysis (IACR ePrint 2026/058), which presents 31 attacks on Bitwarden, LastPass, Dashlane and 1Password under a malicious-server model (the USENIX version covers the first three; Keeper was not studied), and from an independent adversarial review of this plan's first draft.

1. Nothing the server sends is trusted for authenticity. Every public key, key wrap and write carries a signature that chains back to something the client has pinned.
2. Every ciphertext is bound to its context: what it is, whose it is, which version.
3. One cipher suite per account, with parameters compiled into the client. No negotiation and no legacy format to downgrade to.
4. Standard primitives from pinned libraries whose audit status is recorded for each; unaudited ones are covered by Wycheproof vectors, differential tests and the M4 code audit. The only new work is how they are composed, and that goes to external review before the formats freeze.

The M0 research turned the paper's findings into further rules (G-1 to G-10 in `docs/research/landscape.md`), all specified in v0.1:
- the Recovery Kit names the real first device, so a restoring device checks the device list against the kit (spec 03 sections 2.1 and 3.10);
- a recovery designee hands the recovering device authenticated anchors, as in enrollment (06 sections 2.3 and 3.9);
- fences and checkpoints bound a hidden device removal to the checkpoint age for organization members; users outside any organization have no such bound (03 sections 3.6 and 3.7);
- every HPKE wrap is signed by its sender (04 section 2.4);
- clients fail closed, derive no network request from decrypted content, and show only signed names in security dialogs (00 section 10.4);
- the account key is sealed only to individually designated people, whom the user sees (01 sections 3.4 and 3.8);
- members can compare key fingerprints (03 sections 2.7 and 3.10).

### 3.1 Key hierarchy

```
Master password ── OPAQUE login (Argon2id inside; needs the server's rate-limited step)
      └─ export_key ── HKDF ──► KEK_mp

Per device, generated in the chip, non-exportable, P-256
      DK_sig   signs requests, device-list and roster entries, key wraps, vault writes
      DK_enc   HPKE recipient key; the chip performs the key agreement
      LK       chip-gated local unlock key (offline window, biometric unlock)

Per user
      Device list   signed, hash-chained log of the user's devices and recovery key.
                    Its first entry is the user's identity.
      AK_n          account key, generation n (random, 256-bit)
        ├─ derives UEK_n    user encryption key pair (HPKE recipient)
        └─ wraps            personal vault keys
      Stored per device as    HPKE.Seal(DK_enc, AEAD(KEK_mp, AK_n))
      Stored for recovery as  HPKE.Seal(recovery public key, AK_n)

Per vault          VK (versioned) ── wraps ──► IK per item ── encrypts ──► item
Shared vault       VK sealed to each member's UEK
Device-bound item  IK sealed to the recipient's UEK, and that box sealed to each named
                   device's DK_enc; never to a UEK alone

Per family or organization
      Roster   signed, hash-chained log of members, roles, groups, policies and
               recovery designees. Each entry is signed by an admin's device.
```

Three points about this shape:

- **No long-lived private key is shared by every device.** A user's identity is their device list; an organization's is its roster. Entries are signed by individual device keys and checked against the log's state at that point, so a removed device or a removed admin keeps nothing that still signs. Keybase's signature chains and per-user keys are the published precedent.
- **The account key rotates** on device removal, master-password change and recovery. Each new generation wraps the previous one so remaining devices keep reading older wraps while vault keys are re-wrapped.
- **One curve.** The chips force P-256 for device keys. Using it for user keys too gives a single code path. In software, P-256 is RustCrypto's `p256`, which has not been independently audited. It serves OPAQUE, user and recovery keys and senders' one-time keys, while device keys stay in the chips, and it is covered by Wycheproof vectors and differential tests against `aws-lc-rs`. The security engineer notes that X25519 is the more forgiving curve in software. A FIPS suite would need `aws-lc-rs` in FIPS mode end to end and a FIPS-capable OPAQUE, which does not exist in Rust today.

### 3.2 Master password and KDF

- **Policy:** NFKD normalization, a 12-character minimum with a strength estimate (zxcvbn), a breached-password check that sends only a hash prefix, and a passphrase generator. No composition rules.
- **KDF:** Argon2id with m = 64 MiB, t = 3, p = 4 (the second recommended set in RFC 9106), run as the key-stretching step inside OPAQUE (RFC 9807). Parameters are compiled into the client per suite, so the server cannot lower them. M1 measures unlock time on the slowest supported hardware. The suite never goes below OWASP's minimum of 19 MiB, t = 2, p = 1.
- **Why OPAQUE:** the server never receives the password or anything equivalent to it. There is no pre-login salt request, which removes account enumeration and precomputation. And the `export_key` it produces becomes the vault's password-derived key, so each password guess against the device wrap needs the server's participation. That wrap, on a stolen device or in a leaked blob, cannot be attacked offline, and a revoked device stops getting answers. The local-unlock record is the bounded exception (see "Limits of local unlock").
- **What a compromised server can still do:** it holds its side of OPAQUE and can guess passwords offline at Argon2id cost per guess. A correct guess still opens nothing, because the account key is also sealed to a chip key the server does not have.
- **Login needs a device signature too.** The password alone, from an unknown machine, gets only as far as "pending device".
- **Local unlock:** a second wrap of the account key that the chip itself gates. On Linux it is a TPM sealed object whose authorization is derived from the master password, behind the TPM's anti-hammering. On Windows it is, for now, a key-agreement key held in the Platform Crypto Provider: useless on another machine, but without TPM anti-hammering, so after one chip use guesses cost Argon2id only, as on the Mac. A TPM sealed object stays the Windows target once an M1 test shows it works. On macOS it is a Secure Enclave key gated by Touch ID, over a blob that also needs the master password through a local Argon2id step. It works offline for a bounded window (default 14 days, set by policy). Unlocking with Touch ID alone is a convenience that each user, or business policy, can switch on. Windows has no quick unlock in v0.1: the Windows Hello keys open to apps cannot gate a key-agreement key.
- **Limits of local unlock:** a TPM's anti-hammering limits guesses only against someone who cannot reset its failure counter. Windows keeps the lockout authorization, so any administrator of the machine can reset it; Windows' figure of roughly 144 guesses a day (32 failures, one forgiven every 10 minutes) holds only against others, and that counter is shared with BitLocker and Windows Hello. Many Linux TPMs have an empty lockout authorization, which lets any process of the user reset the counter or clear the TPM. Arg claims the chip's limit only where the device reports a counter the attacker cannot reset; elsewhere local unlock is labelled tier C. The Secure Enclave has no password guess limit of its own, so on a Mac the local wrap can be guessed offline by someone who gets past Touch ID once. Enrollment reads the TPM's lockout settings; if they are weak, the local-unlock record is labelled tier C and the device shows the reason, while the device's own tier follows key location and attestation. Tier C devices get a local wrap protected only by Argon2id and the OS keystore, labelled as such.

### 3.3 Vault encryption

- **Items:** the whole record, including title, URL and tags, is serialized, padded to size buckets and encrypted with XChaCha20-Poly1305 under a random per-item key and a random 192-bit nonce. The associated data binds suite, organization, vault, item id, item version and key version.
- **Item keys** are wrapped under the vault key with the same cipher and the same binding.
- **Each vault is a signed, hash-chained log of writes.** A write records the previous head, item id, version and ciphertext hash, and is signed by the writing device. Readers check that the signer holds an edit role in the roster, and pin the head. The server cannot forge, swap, reorder or silently drop an item, or roll back a client that has seen newer state. The signature matters because the vault key is symmetric: a view-only member holds it and could otherwise forge writes.
- **Local cache:** the same ciphertext, in a local SQLite database whose every value is sealed under a cache key wrapped like the account key (M-08).
- **Attachments (later):** a per-file key and a chunked authenticated stream.

### 3.4 Sharing protocol

1. **Refresh and verify.** The sender's client fetches the roster and the recipient's device list, verifies both back to the heads it has pinned, and checks that the newest admin checkpoint is recent enough.
2. **Build the grant:** item or vault, recipient, "all devices" or a named device set, permission (view, edit, fill-only), expiry, key version, roster head.
3. **Re-encrypt.** The sender's core unwraps the item key (or vault key) in memory and seals it with HPKE to the recipient's user key. For a device-bound grant it seals that box once more, separately to each named device's `DK_enc`, so that the chip and an unlocked Arg are both needed (M4-04). This is the only place re-encryption happens. The server never holds anything that would let it do this.
4. **Sign.** The sender's device signs a statement covering purpose, sender device, hash of the recipient key, object id, key version, suite, roster head and hash of the sealed key. HPKE alone does not say who sealed a key; the signature does, and it stops the server injecting keys of its own.
5. **Deliver.** The server stores and forwards. Its access checks are a second line, not the control.
6. **Open.** The recipient's client checks the signature, that the signing device is on the sender's device list, that the roster lets the sender share that object, and that the key version is not older than one already seen. Then it opens the wrap. For a device-bound grant the key agreement runs inside the chip.
7. **A later new device.** For user-level shares, the recipient's own devices pass it the account key. For device-bound grants the owner must approve and wrap again, so the request waits until one of the owner's devices is online.

**Fill-only** is a flag in the signed grant. Cryptographically it is identical to view: the recipient's device holds the item key. The client enforces it (the core has no call that hands such a secret to the UI, the clipboard or an export), and the server delivers such grants only to tier A or B devices running a current client. **Expiry** is enforced by the server and by rotating the item key when it passes.

**Freshness.** A hash chain stops rewriting, not the serving of a stale copy. So clients store the newest heads and refuse older ones, every signed wrap and write embeds the head its author saw, admin devices sign dated checkpoints, and a client refuses to create new wraps when the newest checkpoint is older than policy allows. Two members whose views differ find out the first time either receives anything from the other.

### 3.5 Device enrollment and revocation

**Enrollment**
1. The new device creates its keys in the chip. On a TPM it also gathers the endorsement certificate and an attestation key for credential activation. Macs have no attestation for app keys.
2. The user logs in with the master password. Without an approved device key the session can only request enrollment.
3. An existing unlocked device approves by scanning a QR code from the new device that carries the full hash of its public keys. Where there is no camera, the two devices run a commit-then-reveal short-code comparison. A truncated hash is never used, because the server could search for a matching key.
4. The existing device appends "add device" to the device list, seals the password-wrapped account key to the new `DK_enc` with a signed statement, and hands over the current device-list and roster heads so the new device starts with pinned state.
5. Business policy can add admin approval and a minimum tier. The admin's approval is a roster entry; it does not give the admin the user's account key.
6. Every enrollment notifies all of the user's devices, and the organizer or admin.

Tier A needs credential activation: a challenge that only the TPM owning the endorsement key can answer, run by someone other than the device's user after checking the endorsement certificate against vendor roots compiled into the client. For other members only an activation recorded in the roster by another user's Organizer, Owner or Admin device counts, so the server cannot raise a device's tier. The device list carries a commitment to the endorsement key, not its certificate: an endorsement key is a stable hardware identifier and is handled as personal data.

The first device writes the device list's first entry at sign-up, together with the Recovery Kit key. Invites carry a 128-bit secret in an `arg:` link or a QR code, passed by the organizer through their own channel so the server never sees it. Both sides confirm each other's keys under that secret, which stops the server substituting either the organization or the joiner.

**Revocation**
1. A remaining device appends a signed "remove device" entry. An admin can bar any member's device from the organization with a roster entry.
2. The server ends the device's sessions, deletes every key wrapped to it and stops answering it. A remaining device re-registers the password and the server discards the old login record. After that the revoked device's password-wrapped key cannot be opened even with the right password, provided the server really deleted the record. Password guesses from that machine can then arrive only through the new-device path, which is tightly rate-limited and alerts the user's other devices, or, while the device stays offline and the offline window lasts, against its local-unlock record.
3. A remaining device creates a new account-key generation, seals it to the remaining devices and the recovery key, and re-wraps personal vault keys. For shared vaults a vault manager's device rotates the vault key the next time it is online.
4. Device-bound grants to that device are deleted, the item keys rotated, and the credentials placed in the rotation queue.
5. If the device may have been unlocked in someone else's hands, everything it could decrypt enters the rotation queue.

### 3.6 Account recovery

| Path | How it works | Who can open the account |
|---|---|---|
| **Recovery Kit** (everyone, MVP) | A 256-bit secret, printed or stored offline at sign-up. It derives a key pair that is listed in the device list like a device, and the account key is sealed to it at every rotation. | Whoever holds the kit |
| **Organizer recovery** (family; on by default, can be declined) | The account key is also sealed to the organizer's key. The designation is a roster entry, so the server cannot substitute a recovery key. A recovery request notifies every device and waits 48 hours by default. | The organizer, after the delay |
| **Admin recovery** (business; opt-in policy, shown to employees at enrollment) | The account key is sealed to recovery admins. M6 adds a quorum (two of n). | Recovery admins |
| **Emergency access** (later) | Chosen vault keys sealed to a named contact, released after a waiting period. | The contact, after a server-enforced delay |

- With no path left, the data is unrecoverable. Sign-up says so.
- Zero-knowledge holds with respect to Arg on every path. It does not hold with respect to the people a user designates, and the UI says that too.
- Recovery restores the account key and user-level data. It does not restore device-bound grants; owners must grant again.
- Recovery is the deliberate exception to device binding for a user's own data, so it is loud: notifications, a waiting period, an audit entry. It ends with a new password registration (the user may keep the same password, M2-07), a new account-key generation and every old device removed until re-approved.

### 3.7 Libraries

| Need | Library | Note |
|---|---|---|
| Password login | `opaque-ke` 5.0.0-pre.0 (5.0.0 when it ships), with `voprf =0.6.0-pre.2`, `argon2 =0.6.0` and `p256 =0.14.0` pinned | RFC 9807 with Argon2id. NCC Group audited v0.5.0 (2021, other primitives); no targeted audit since. 4.0.1 is avoided because of RUSTSEC-2026-0387 |
| Authenticated encryption | RustCrypto `chacha20poly1305` | XChaCha20-Poly1305; NCC Group audited its 0.3 era (2020) |
| P-256, HKDF, SHA-2 in software | RustCrypto `p256 =0.14.0`, `ecdsa =0.17.0`, `hkdf`, `sha2`; `crypto-bigint` 0.7.9 or later | Not independently audited: Wycheproof vectors and differential tests against `aws-lc-rs`, which stays under TLS and update verification |
| HPKE (RFC 9180) | `hpke =0.15.1` for sealing and for software keys; every chip or keystore open, macOS included, through Arg's external-Z composition (spec 07 section 3.2.3) | Neither Rust HPKE crate has a published audit; CryptoKit's HPKE is a test cross-check only (DECISIONS.md E-07) |
| TPM | `tss-esapi =7.7.0` on Linux; the `windows` crate for CNG and TPM Base Services | Encrypted TPM sessions against bus sniffing; the PCP returns ECDH output little-endian |
| Secure Enclave | CryptoKit through a small Swift shim; keys kept as `dataRepresentation` blobs in user-only files | Not `security-framework`, which keeps enclave keys only in the data-protection keychain |
| Local database | SQLite through `rusqlite =0.42.0` and `libsqlite3-sys =0.40.0` (`bundled`), every value sealed with XChaCha20-Poly1305 under the cache key (M-08) | Replaced SQLCipher on 2026-12-10: no OpenSSL to ship, and no AES-CBC or HMAC-SHA512 outside ARG-S1 |
| TLS | `rustls` with the AWS-LC provider | |
| App-to-extension channel | Noise through `snow =0.10.3` (earlier versions: RUSTSEC-2026-0626), compiled to WebAssembly in the extension | The standard Curve25519 Noise suite, recorded as outside ARG-S1 |
| Memory handling | `zeroize`, `secrecy`, `subtle` | |
| Randomness | The OS generator through `getrandom` | |
| Update verification | TUF through `tough` | |

Audit status was checked in M0 (`docs/research/libraries.md` sections 17.1 and 17.2) and the versions above are pinned. Whether the external review or the M4 code audit also covers the `opaque-ke` 5.x and `voprf` 0.6 P-256 paths is open (DECISIONS.md E-08; budget D-10).

These pieces are our own composition and are the first targets of the external review: the device-list and roster formats, signed HPKE wraps, HPKE with chip-side key agreement (external-Z decapsulation) on all three systems, the OPAQUE key-stretching wrapper, and the device-passkey mode.

### 3.8 How this compares with published designs

| | Bitwarden | 1Password | Keeper | Arg |
|---|---|---|---|---|
| Password KDF | Accounts before Nov 2026: PBKDF2-SHA256, 600,000 iterations (also the minimum since 2026.2.1), Argon2id optional. Accounts from Nov 2026: Argon2id (32 MiB, 6 iterations) | PBKDF2-HMAC-SHA256, 650,000 iterations, XORed with HKDF output from a 128-bit Secret Key | PBKDF2-HMAC-SHA256, 1,000,000 iterations | Argon2id (64 MiB, t = 3, p = 4) inside OPAQUE |
| Login | Password-derived hash sent over TLS | SRP with two-secret derivation | Password-derived hash sent to the server, after device verification and 2FA | OPAQUE plus a device signature |
| Second secret | None (SSO trusted devices replace the password with a device key) | Secret Key stored in software on each device and on the Emergency Kit | Per-device P-256 key for SSO Cloud users only; none for master-password users | Chip-held non-exportable device key on tier A and B devices (OS keystore on tier C), plus the server's rate-limited step |
| Public-key authenticity | Supplied by the server; fingerprint phrases in some flows; key signing under development | Supplied by the server, as the white paper states | Supplied by the server | Signed roster and device lists pinned by clients |
| Sharing | Organization key wrapped with RSA-OAEP; organization keys cannot be rotated | Vault keys wrapped with RSA-OAEP-2048 | Record keys wrapped with EC keys (RSA-2048 for legacy records); folder keys symmetric | HPKE, every wrap signed, optionally to specific devices |
| Hidden-password sharing | "Hidden passwords" permissions, documented as not preventing access | Client-enforced, documented as bypassable | Privacy Screen, "only visual"; remote browser isolation | Three labelled modes |
| Recovery | Admin account recovery; emergency access | Emergency Kit; Recovery Group (organizers, admins); recovery keys and codes | Recovery phrase; account transfer; emergency access; admin device approval (SSO) | Recovery Kit as a listed key; organizer or admin recovery |

The table was re-checked against the vendors' documents on 2026-11-28 (`docs/research/landscape.md` section 4.4). After the 2026 paper, Bitwarden shipped fixes and changed its design in November 2026; 1Password made no fix and lists public-key verification as future work; Keeper announced no change.

What Arg's choices cost: more moving parts (device lists, a roster, freshness checks), an approval step for every new device, password unlock that needs the server outside the offline window, and stricter recovery.

---

## 4. System architecture

### Clients

- **Desktop app:** the Rust core plus a Tauri UI. The core owns keys, cryptography, the vault, sync, policy and chip access. The UI asks for operations and never receives raw keys. A password crosses to the UI only on an explicit reveal of an item the user may view.
- **Browser extension (Manifest V3):** fill UI and content scripts. It holds no long-term keys and receives one credential at a time from the core over native messaging, inside an authenticated encrypted channel.
- **CLI (later):** a thin client of the running core over a local socket with peer-credential checks. No key store of its own.
- **Gateway (M7):** a headless build of the same core, enrolled as a device with its own chip or HSM key, running in the customer's environment.

### Backend

One deployable for the MVP, with module boundaries that can become services later.

| Module | Job |
|---|---|
| Edge | TLS 1.3, rate limiting |
| Auth | OPAQUE, device-signature checks, sessions |
| Directory | Rosters, device lists, key wraps, grants; append-only |
| Vault sync | Signed encrypted logs per vault, push channel |
| Organization and policy | Membership workflow, invitations, SCIM and SSO endpoints later |
| Audit | Append-only, hash-chained event log |
| Notifications | Email and push, never carrying secrets |
| Update repository | Static, separately hosted, signed releases and metadata |

### Storage and sync

- **PostgreSQL** holds all state; item ciphertexts are small. **S3-compatible object storage** holds attachments later.
- **Server-side keys** (the OPAQUE server secret, the checkpoint signing key) live in a cloud KMS or HSM. Provider disk encryption and encrypted backups are defense in depth, not a control we rely on.
- **Sync is offline-first.** A client pulls log entries after its pinned head and pushes writes that name the head they extend. On a conflict both edits are kept as versions, the later one wins and the other stays in item history. A Server-Sent Events stream delivers pushes. No CRDT is needed.
- **What the server sees:** account emails, organization structure, device public keys and attestation evidence (kept apart from the device list, and erased with the account), each device's key-storage class, TPM maker and firmware, invites, the sharing graph with grant terms (permission, scope, expiry), that a device reported fills of fill-only logins (not which), rotation-queue entries (which item by id, why, which user and device were exposed, who must act, how it was resolved), recovery and emergency designations, requests and settings, logins, enrollments and new-device logins, item ids, counts, versions, edit frequency and fetch patterns, the reasons given for removals and rotations, padded ciphertext sizes, timestamps and IP addresses. A server breach therefore shows each organization's exposed and unrotated credentials by item id, though not by name. Encrypting the rotation-queue details is an option for M6.

```mermaid
flowchart LR
    subgraph DEVICE["User device: Windows, macOS or Linux"]
        UI["Desktop UI<br/>Tauri webview, presentation only"]
        CORE["Arg core in Rust<br/>keys, crypto, vault, sync, policy"]
        CHIP["Security chip<br/>TPM 2.0 or Secure Enclave<br/>fallback: OS keystore"]
        CACHE[("Local cache<br/>SQLite, sealed values")]
        EXT["Browser extension<br/>no long-term keys"]
        CLI["CLI, later"]
        UI <-->|"allow-listed commands"| CORE
        CLI <-->|"local socket"| CORE
        CORE <-->|"sign and key agreement"| CHIP
        CORE <--> CACHE
        EXT <-->|"native messaging, encrypted channel"| CORE
    end

    SITE["Websites and apps"]
    EXT -->|"fill on gesture, exact origin"| SITE

    subgraph CLOUD["Arg cloud, EU region: ciphertext and metadata only"]
        EDGE["Edge<br/>TLS 1.3, rate limits"]
        AUTH["Auth<br/>OPAQUE, device signatures"]
        DIR["Directory<br/>rosters, device lists, key wraps"]
        SYNC["Vault sync<br/>signed encrypted logs, push"]
        ORG["Organization and policy"]
        AUDIT["Audit log<br/>append-only, hash-chained"]
        MAIL["Notifications"]
        PG[("PostgreSQL")]
        OBJ[("Object storage<br/>encrypted attachments")]
        KMS["KMS or HSM<br/>server-side keys only"]
        EDGE --> AUTH
        EDGE --> DIR
        EDGE --> SYNC
        EDGE --> ORG
        EDGE --> AUDIT
        AUTH --> PG
        DIR --> PG
        SYNC --> PG
        ORG --> PG
        AUDIT --> PG
        SYNC --> OBJ
        AUTH --> KMS
        ORG --> MAIL
    end

    CORE <-->|"TLS 1.3, signed requests"| EDGE

    UPD["Update repository<br/>TUF metadata, signed releases"]
    UPD -->|"verified before install"| CORE

    subgraph CUSTOMER["Customer environment, business, later"]
        GW["Arg gateway<br/>enrolled as a device"]
        IDP["Identity provider<br/>SSO and SCIM"]
    end

    GW <-->|"same protocol as any device"| EDGE
    GW -->|"injects credential"| SITE
    UI -.->|"brokered session"| GW
    IDP -->|"sign-in and provisioning proposals"| ORG
```

---

## 5. Tech stack

| | Tauri 2 + Rust core | Electron + Rust core | Native UI per OS + Rust core | Flutter + Rust core |
|---|---|---|---|---|
| Security | Rust end to end; system webview; small runtime; per-command permissions; externally audited | Bundles Chromium and Node: a large surface that must track Chromium fixes quickly, but consistent and well understood. What 1Password, Bitwarden and Keeper ship. | Smallest runtime surface; best OS integration | Dart runtime and its own renderer; least scrutiny for this class of app |
| Cross-platform | All three, and mobile in v2. Linux depends on WebKitGTK, whose patch cadence varies by distro; Ubuntu LTS stopped WebKitGTK security updates in 2026. | Excellent; identical rendering everywhere | Three UI codebases; Linux needs GTK or Qt | Good on desktop and mobile |
| Hardware keys | Direct from Rust | Through a native module; one more bridge | Direct | Through FFI; one more bridge |
| Team effort | One UI codebase, web skills | One UI codebase, lowest risk | About three times the UI work and three skill sets | One UI codebase, Dart skills, thinner desktop ecosystem |
| Verdict | **Recommended** | Fallback if the M0 Linux spike fails | Rejected for team size | Rejected |

**Why Tauri.** All security-relevant logic is in Rust whichever shell we pick, so the shell decides the size of what sits around it. Tauri's webview loads only local, bundled assets under a strict content-security policy, which limits how much the Linux webview weakness matters. If M0 shows WebKitGTK is not good enough, the shell swaps to Electron and the core does not change.

**Rest of the stack**
- **Core:** Rust, one crate shared by desktop, gateway, CLI and (later) mobile through UniFFI.
- **Backend:** Rust (axum, tokio, sqlx) on PostgreSQL. It shares the protocol crate with the clients, so both ends verify the same formats with the same code. Go or .NET would also work; the cost of Rust is a smaller hiring pool.
- **Extension:** TypeScript, Manifest V3, minimal dependencies, with the channel code compiled from Rust to WebAssembly. Chromium browsers and Firefox first; Safari needs a macOS app wrapper and comes later.
- **Infrastructure:** one EU cloud region, Terraform, containers, managed PostgreSQL, KMS or HSM.

---

## 6. Organization and access control

### Families and businesses

| | Family | Business |
|---|---|---|
| Trust model | Members trust the organizer | Separation of duties; no single admin holds everything |
| Roles | Organizer, Adult, Restricted member (child or guest) | Owner, Admin, Recovery admin, Auditor, Vault manager, Member, External (contractor) |
| Size | Up to about ten | Thousands, with groups and SCIM |
| Ownership | Each member owns a personal vault | The organization owns work vaults; personal items belong in a separate personal account |
| Recovery | Organizer, on by default | Recovery admins with a quorum; opt-in and disclosed |
| Device tiers | Shown, with soft defaults | Enforced by policy; attestation can be required |
| New device | Approved from the user's own device | Own device, plus admin approval where policy says |
| Login | Master password | Master password, or SSO with chip-held device keys |
| Joining | Invite secret passed by the organizer, or a QR code in person | The same, or the member's key bound to their corporate identity through the identity provider (the OpenPubkey pattern), so the provider vouches for it and Arg's server does not |
| Visibility | Activity feed | Full audit log with export |

### What enforces each control

1. **Cryptography:** who can decrypt a vault or item; which devices can decrypt a device-bound item (verified only at tier A).
2. **Signatures checked by every client:** who may write; who is a member or admin; what the policies are.
3. **Server, then key rotation:** expiry.
4. **Server only:** waiting periods for recovery and emergency access.
5. **Client only:** fill-only, no re-share, no export, clipboard and auto-lock rules.

1Password's white paper draws the same line between cryptographic, server-enforced and client-enforced controls. We put it in the product, next to each setting.

### Groups

A group has a key pair. Vault keys are sealed to the group, and the group's private key is sealed to each member. Membership changes are roster entries, and removing a member rotates the group key and the keys of the vaults it could read. SCIM can propose a change, but it takes effect only when an admin device signs it, so neither the identity provider nor Arg's server can add someone to a group alone. In M7 the customer gateway can act as an unattended signing agent for SCIM changes.

### Sharing policies (business, signed in the roster)

Minimum device tier per vault; fill-only by default and mandatory expiry for External users; device-bound required for flagged vaults; maximum devices per user; auto-lock, clipboard and offline-window settings; master-password strength; rotation deadlines after offboarding. Sharing outside the organization does not exist in v1.

### Offboarding

One action, "Remove member":

1. The server suspends the member's sessions and stops answering their devices. Immediate.
2. An admin device signs the roster removal.
3. Wraps are deleted; group keys and vault keys rotate.
4. A rotation queue lists every credential the member could decrypt, ordered by sensitivity and last use, each assigned to its owner with a due date. Connectors rotate what they can.
5. Work vaults the member owned pass to a named successor if the recovery policy is on. If it is off, items shared with others survive and unshared ones are lost, which the policy screen states.
6. An offboarding report records what they had, what was rotated and what is outstanding.

SSO deprovisioning triggers step 1 automatically and opens the rest as a task for an admin.

### Emergency access

A family member names a contact and a waiting period (default 7 days). The contact requests access, the owner's devices are notified and can refuse, and after the period the server releases the chosen vault keys, sealed to the contact. The delay is enforced by the server. For a business owner, break-glass needs a quorum of recovery admins.

### Audit logging

- **Events:** logins, device enrollment and revocation, roster changes, grants and revocations, policy changes, recovery, exports, and item reveal, fill and copy.
- **Each event carries a reliability label.** Server-observed (logins, key delivery, sync) and actor-signed (roster, grants) are dependable. Client-reported (reveal, fill, copy) is advisory, because a modified client can stay silent. Gateway use is observed by the gateway, which is one more argument for brokered mode.
- **Storage:** append-only and hash-chained per organization, with signed checkpoints. Item names are encrypted to a key held by Auditors, so the server does not learn them.
- **Export:** JSON lines and a webhook for SIEM tools in M6; native connectors later. Retention is configurable.

---

## 7. Platform security

### Code signing, notarization and updates

| OS | Signing | Packaging | Updates |
|---|---|---|---|
| Windows | Authenticode, timestamped, with the certificate key in an HSM or managed signing service | MSIX preferred (the passkey provider needs a packaged app), or MSI; uses the evergreen WebView2 runtime | In-app updater that verifies TUF metadata |
| macOS | Developer ID, hardened runtime, notarized and stapled; minimal entitlements, with a provisioning profile only when the AutoFill credential provider or App Attest needs one | Universal binary in a DMG | Same |
| Linux | No platform signing exists. Signed apt and dnf repositories with `.deb` and `.rpm` first; Flatpak later, because its sandbox blocks TPM access by default | Our repositories | The distro's package manager, from our signed repository |

Tauri's built-in updater checks one signature. We add The Update Framework (TUF) on top: an offline root key, separate roles, threshold signatures on releases, metadata that expires, and protection against rollback and freeze. Releases roll out in stages, need two maintainers with hardware keys to sign, and have their hashes published to a public transparency log so a build served to one target is detectable. Security updates install automatically by default, with an opt-out; the end of the support period (at least five years) is published at purchase, and each security update stays available for 10 years (Cyber Resilience Act). Browser extensions are delivered by the stores and fall outside these controls (residual risk 4).

### Memory, clipboard and auto-lock

| Area | Measures | Limit |
|---|---|---|
| Memory | Secrets live only in the Rust core, in types that zero on drop. Key pages are locked against swap, core dumps are disabled, release builds refuse debugger attach, and nothing secret reaches logs or crash reports (which are opt-in). | Text shown in the webview cannot be reliably zeroed, so the core sends as little as possible and only on explicit reveal. Anti-debugging only deters a user with admin rights. |
| Clipboard | Cleared after 30 seconds if unchanged, and marked to stay out of clipboard history and cloud sync using each OS's mechanism. Fill-only items never touch it. The UI steers people to autofill. | On X11 any application can read the clipboard. |
| Auto-lock | On idle (10 minutes by default for families, policy for business), sleep, screen lock and user switch. Locking zeroes the account key and everything derived from it. The master password is required after a restart and every N days. | |

### Browser extension hardening

- Fill only after a user gesture, never on page load.
- Exact-origin matching by default and HTTPS only. Broader matching (registrable domain, owner-defined equivalent domains) is opt-in per item.
- No fill into a cross-origin frame unless the frame's own origin matches the item and the user confirms in extension-owned UI.
- No interactive Arg UI injected into the page. The 2025 DOM-based clickjacking research defeated injected menus in all eleven extensions it tested. Arg uses the toolbar popup, the side panel and a keyboard shortcut; any in-page marker is non-interactive.
- Content scripts are minimal, run in an isolated world, hold nothing until the moment of fill, and check sender tab, frame and origin on every message.
- The service worker holds no vault keys and asks the core for one item at a time.
- The native-messaging host accepts only our extension IDs, checks the calling browser's code signature where the OS allows, and runs an encrypted channel with a pairing step on top.
- Minimal permissions, with "on click" site access where the browser supports it. No remotely hosted code, a strict content-security policy, no web-accessible resources, nothing externally connectable.
- A warning when a page's domain is a near miss of a saved login's.

### Supply chain

- **Pinning:** lockfiles committed; `cargo-vet`, `cargo-deny` and `cargo-audit` in CI; dependencies vendored or mirrored; few dependencies by policy; npm installs from the lockfile with install scripts off; updates arrive by bot after a cooling-off period.
- **SBOM:** CycloneDX for Rust and JavaScript with every release, covering the clients, the extension and the backend.
- **Reproducible builds:** pinned toolchain, hermetic build container, path remapping and fixed timestamps. An independent rebuilder compares unsigned artifacts bit for bit, and the instructions are public.
- **Pipeline:** build provenance (SLSA level 3 as the target), CI actions pinned by hash, short-lived CI credentials, protected branches with two-person review, signed commits, hardware security keys for every maintainer.

---

## 8. Compliance and privacy

### GDPR

- **Roles:** Arg is the controller for all consumer and family data and for business account and billing data, and a processor for business customers' data. That means a data-processing agreement, a published sub-processor list and a duty to tell business customers about breaches. A data-protection-officer assessment is due before launch.
- **Encrypted vault data is still personal data.** Encryption lowers the risk; it does not take the data out of scope.
- **Minimization:** email, device public keys and the metadata listed in section 4. Telemetry is opt-in and never derived from vault contents.
- **Before launch:** a data-protection impact assessment, records of processing, and a breach process that meets the 72-hour notification rule. A breach of properly encrypted data whose keys are safe may not need notifying (EDPB Guidelines 9/2022, para. 78), but Arg's server holds plaintext metadata and OPAQUE records, so notifying the authority remains likely.
- **Rights:** export happens client-side; deletion removes ciphertext, wrapped keys and device evidence, with backups expiring on a stated schedule. A device list that others need to check old entries stays, with public keys and times only (M4-05).
- **Children:** family plans include minors. Italy's age of digital consent is 14 (the age differs per country under GDPR Art. 8), so the organizer creates and consents for younger members, and there is no profiling or advertising for anyone.
- **Device identifiers:** a TPM endorsement key identifies hardware. We keep only what attestation needs.

### Other law

- **EU Cyber Resilience Act.** Password managers are "important products", class I (checked against the Official Journal in M0). Reporting of actively exploited vulnerabilities and severe incidents, with 24-hour, 72-hour and final deadlines, has applied since 11 September 2026; the full obligations (security by design, SBOM, vulnerability handling, updates through a declared support period, conformity assessment, CE marking) apply from 11 December 2027. A class I product may assess itself only by applying harmonised standards, common specifications or a certification scheme in full; otherwise it needs a notified body. The backend is in scope as the product's remote data processing. The family launch (about January 2028) falls after 11 December 2027, so conformity assessment, technical documentation and CE marking are family-launch exit criteria; the M4 closed beta runs under the "unfinished software" rule (Art. 4(3)). Penalties reach €15 million or 2.5 % of worldwide turnover. Interpretations go to counsel (`docs/research/landscape.md` questions Q-1 to Q-4 and Q-7).
- **NIS2:** business customers in covered sectors will pass security requirements down by contract. Arg is out of scope at launch as a small enterprise unless a member state designates it, and in scope as a cloud computing service once it is medium-sized (counsel to confirm).
- **Product liability and data portability:** the Product Liability Directive (EU) 2024/2853 and Chapter VI of the Data Act (switching between data-processing services) also apply.
- **Elsewhere:** UK GDPR and the Swiss data-protection act on entry to those markets; CCPA/CPRA when selling into California; ePrivacy rules for telemetry and the extension; export-control classification for encryption software.

### Data residency

One EU region at launch, with backups also in the EU. The region is fixed per account or organization. A US region comes in M8. Sub-processors are EU-based where possible, and any transfer runs under standard contractual clauses or the Data Privacy Framework. Support staff can see metadata only.

### SOC 2 and ISO 27001, later

Both ask for the same foundations: written policies, a risk assessment, access control with periodic review, change management with review evidence, logging and monitoring, incident response, tested backup and recovery, vendor management, staff screening and training, and regular penetration tests.

- **SOC 2:** a Type I report at a point in time, then Type II over an observation window of 3 to 12 months. Criteria: security, availability, confidentiality.
- **ISO 27001:** a management system with a Statement of Applicability against Annex A, internal audit, management review, a two-stage certification audit and yearly surveillance.

Evidence collection starts in M5 with a compliance-automation tool. Type I happens during M6; Type II and ISO 27001 in M8. Neither one assesses the cryptography, which is what the published independent reviews are for.

---

## 9. Testing and assurance

| Layer | What we do |
|---|---|
| Crypto unit tests | Known-answer vectors from RFC 9180 (HPKE), RFC 9106 (Argon2) and RFC 9807 (OPAQUE), and Wycheproof for ECDH, ECDSA and the AEADs. Negative tests: any change to context, key version or signature must fail. |
| Property tests | Round trips, wrap and unwrap, and log-chain invariants with `proptest` |
| Integration | Multi-device and multi-user flows against a real server. A cross-OS matrix: seal on one OS, open inside the chip on each of the others. A hardware lab with Intel and AMD firmware TPMs, a discrete TPM, an Apple-silicon Mac and a T2 Intel Mac; a software TPM in CI. |
| Malicious-server suite | A test server that attacks: key substitution, wrap injection, rollback, freeze, fork, ciphertext swapping, withheld revocation. Each attack class from the 2026 paper becomes a permanent regression test, plus a frozen device list that hides a revocation and a Recovery Kit substitution. |
| Copy-the-files test | Clone the profile, database and keystore to a second machine and to a VM clone that gets a new virtual TPM. It must not unlock, on all three systems, on every release. A VM clone that carries the virtual TPM's state is the same device: it unlocks, and is detected only by the counter and own-signature checks once it signs (THREAT_MODEL.md T-DEV-06). Tier C keystore devices behave as the Requirement 4 table states. |
| UI command allow-list | The webview can call nothing outside the list, and no command returns a fill-only secret |
| Updater | TUF rollback, freeze, mix-and-match and expired-metadata attacks, plus the TUF conformance tests in CI |
| Clipboard | On each system: cleared after 30 seconds if unchanged, kept out of clipboard history and cloud sync, never reached by fill-only items |
| Lock | A memory scan after locking finds no account key and nothing derived from it |
| Differential cryptography | The same ECDH, ECDSA and HKDF inputs through RustCrypto and `aws-lc-rs`, results compared |
| Reproducible build and drills | The reproducible-build check, and the drills for no plaintext on disk, revocation within seconds, recovery and restore, and offboarding, run as tests and not only as milestone exits |
| Fuzzing | `cargo-fuzz` on every parser: wire formats, log entries, import files, native-messaging messages, URL matching. Continuous in CI. |
| Static analysis | Clippy with warnings denied, `cargo-geiger` for unsafe code, Miri and sanitizers on the FFI shims, Semgrep and CodeQL for TypeScript |
| Extension | Automated clickjacking and frame tests; fill correctness over a top-sites corpus |
| Formal modelling | The sharing, enrollment and roster protocols in ProVerif or Tamarin, ideally by the external reviewers |
| Independent cryptography review | A design review of the written specification after M0, before formats freeze. A code audit after M4. Both reports published. |
| Penetration testing | Desktop, extension, backend and infrastructure before the family launch; the gateway before M7 ships; yearly after that |
| Bug bounty | A disclosure policy and `security.txt` from day one; a private programme at family beta; public at launch |

---

## 10. Roadmap

Effort assumes five engineers and is rough: plus or minus 40 percent. The largest unknowns are the M0 results and the autofill long tail.

| # | Milestone | Calendar | Engineer-months |
|---|---|---|---|
| M0 | Feasibility and specification | 2 months | 10 |
| M1 | Core and personal vault | 2.5 months | 12 |
| M2 | Accounts, sync and devices | 4 months, in parallel with M3 | 12 |
| M3 | Browser extension | in parallel with M2 | 8 |
| M4 | Family sharing | 2.5 months | 12 |
| M5 | Hardening and family launch | 2 months | 10 |
| | **Family launch** | **about 13 months** | **64** |
| M6 | Business foundations | 3.5 months | 18 |
| M7 | Stronger use-without-reveal | 3.5 months | 18 |
| M8 | Business-ready | 3 months | 15 |
| | **Business-ready** | **about 23 months** | **115** |

External spend comes on top: a design review, two code audits, several penetration tests, the bug bounty and the compliance audits. From general market rates, not quotes, I would budget €250,000 to €400,000 across the 23 months, plus Cyber Resilience Act conformity fees; the budget (D-10) is to be re-estimated.

**M0. Feasibility and specification**
- *Goal:* remove the largest technical unknowns and write the protocol down.
- *Deliverables:* chip spikes on all three systems (generate, sign, HPKE open, local unlock, attestation evidence); a Tauri shell spike including Linux; protocol specification v0.1 (key hierarchy, device list, roster, wraps, vault log); threat model; CI with dependency policy and SBOM; your decisions from section 11.
- *Exit:* a key sealed on any of the three systems opens inside the chip on each; the copy-the-files test fails as intended on each; the Windows ECDH question is answered or the fallback chosen; Tauri go or no-go; specification with the external reviewers.

**M1. Core and personal vault**
- *Goal:* a single-user, single-device product on the real cryptography.
- *Deliverables:* Rust core (login client, key hierarchy, vault log, item encryption, encrypted cache); desktop UI (unlock, items, generator, TOTP); import; auto-lock and clipboard rules; a minimal server for login and storage.
- *Exit:* all vectors pass; fuzzers run in CI; a test proves no plaintext reaches disk; design-review findings folded into specification v0.2.

**M2. Accounts, sync and devices**
- *Goal:* several devices per user, with binding and revocation that hold.
- *Deliverables:* backend (auth, directory, sync, push); device lists; enrollment by QR (by SAS code on desktop until the mobile apps, M2-02); revocation with account-key rotation; Recovery Kit; local unlock; EU infrastructure and monitoring (a deployable server in M2, the cloud region by M5, M2-03).
- *Exit:* the malicious-server suite passes for substitution, rollback and freeze; revocation takes effect within seconds online; a recovery drill succeeds on each OS.

**M3. Browser extension**
- *Goal:* safe autofill in Chromium browsers and Firefox.
- *Deliverables:* Manifest V3 extension; native messaging with the encrypted channel; fill on gesture; save and update prompts; a fill-only path that bypasses UI and clipboard.
- *Exit:* the clickjacking and frame suite passes; fill works on the agreed top-sites list; an extension-specific security review is done.

**M4. Family sharing**
- *Goal:* the family product, complete.
- *Deliverables:* roster and invites; shared vaults; view, edit and fill-only grants; device-bound grants; tier display; revocation with the rotation queue; organizer recovery; activity feed.
- *Exit:* the external code audit of core and protocol has no open critical or high finding; Cyber Resilience Act technical documentation and the notified-body engagement have started.

**M5. Hardening and family launch**
- *Goal:* something we can defend in public.
- *Deliverables:* a closed beta with about 50 households under the Cyber Resilience Act's "unfinished software" rule, once installers, updates, hosting and email exist and the outside review is done (moved here from M4, M4-01); audit fixes; signing, notarization and TUF updates on all three systems; reproducible build; penetration test; private bug bounty; security white paper; Cyber Resilience Act conformity assessment, technical documentation and CE marking; support tooling and recovery playbooks; billing.
- *Exit:* no open high finding; a third party reproduces the build; a restore-from-backup drill passes; Cyber Resilience Act conformity is complete; general availability.

**M6. Business foundations**
- *Goal:* a company can run on Arg.
- *Deliverables:* organizations, roles, groups and signed policies; admin console; audit log with export; offboarding flow; admin approval; admin recovery with quorum; attestation enforcement; SCIM; SSO login with keys bound through the identity provider.
- *Exit:* three to five design-partner companies in production; SOC 2 Type I under way; an offboarding drill yields a complete rotation list.

**M7. Stronger use-without-reveal**
- *Goal:* modes where the recipient truly never holds the secret.
- *Deliverables:* customer-run gateway (web session broker, brokered TOTP); rotation connectors for directories, cloud IAM, databases and SSH; passkey storage; device passkeys.
- *Exit:* the gateway is penetration-tested; the device-passkey protocol is externally reviewed; connector rotation success is measured and reported to customers.

**M8. Business-ready**
- *Goal:* the assurances a procurement team asks for.
- *Deliverables:* SOC 2 Type II; ISO 27001; key transparency log; CLI; SIEM connectors; public bug bounty; US region; mobile under way; a post-quantum hybrid design (prototypes can start on Macs, whose Secure Enclave holds ML-KEM-768 and ML-DSA-65 keys on macOS 26).
- *Exit:* certifications issued; the transparency log is live.

---

## 11. Open questions and risks

### Decisions for you, ranked by impact

| # | Decision | Why it matters | Recommendation |
|---|---|---|---|
| 1 | Is desktop-only acceptable for the family launch? | Families expect phones. This is the largest product risk; it affects roadmap and hiring, not the cryptography. | Keep desktop first as specified and start mobile straight after the family launch. |
| 2 | Do you accept fill-only being sold as a deterrent? | It defines the product promise and the marketing. | Yes. Any stronger claim is one we cannot keep. |
| 3 | Should password unlock need the server, with a bounded offline window? | The strongest answer to stolen and revoked devices. It costs offline convenience and raises the stakes of an outage. | Yes, with a 14-day default window. |
| 4 | Are software-tier devices allowed at all? | Reach against the device-binding promise. | Yes: labelled, and excluded by default from device-bound and fill-only grants. |
| 5 | Recovery defaults: is "no kit, no organizer, no data" acceptable, with organizer recovery on by default? | Support load, lockout risk, and who can reach whose data. | Yes to both; admin recovery opt-in for business. |
| 6 | Do we build the customer-run gateway in M7? | It is the only way to deliver "cannot see" for passwords. Large effort, and it shapes the business offer. | Yes, for business. Never Arg-hosted with plaintext. |
| 7 | Hosted only, EU first? | Operations and compliance scope. | Yes. |
| 8 | Open-source the clients? | Trust, verifiable builds and bounty quality, against exposing the code. | Yes for core and extension; the server can stay closed. |
| 9 | Any FIPS or regulated-sector customers in the first two years? | It would change the cipher suite now. | No FIPS in v1; suites are versioned so one can be added. |
| 10 | Team and budget: five engineers plus external reviews? | It sets every date in section 10. | Confirm, or give me the real numbers and I will rescale. |
| 11 | Minimum systems: Windows 10, Intel Macs without a T2 chip? | Every exception adds tier C users. | Adopted after M0 (D-11): Windows 11, and Windows 10 21H2+ with TPM 2.0, dropped at the family launch if it falls after Windows 10's consumer security updates end (12 October 2027). macOS 13+; Macs without a Secure Enclave run as tier C. Linux: Fedora and Debian stable; Ubuntu LTS on hold. |
| 12 | Where do an employee's personal items live? | Offboarding and privacy. | A separate personal account, free with a business seat. |

### Risks

| Risk | Likelihood | Impact | Response |
|---|---|---|---|
| Our own protocol composition has a flaw | Medium | Critical | Specification review before code, audit after M4, malicious-server suite, formal model |
| Scope against a team of five | High | High | Each milestone ships something usable; business work does not start before the family launch |
| Chip APIs do not behave as needed (Windows ECDH, Linux TPM permissions) | Medium | High | M0 exists for this; fallbacks are named |
| Lockouts and support load from device binding and strict recovery | High | Medium | Kit confirmation at onboarding, organizer recovery by default, support playbooks |
| Linux parity (webview, TPM access, weak fallback) | High | Medium | Tiers; Fedora and Debian stable only while Ubuntu LTS's WebKitGTK gets no security updates; a Flatpak check for Ubuntu in M1, and Electron on Linux if that fails and Ubuntu is required; native packages first |
| Autofill long tail | High | Medium | Top-sites corpus and user reports; a quality risk, not a security one |
| Gateway complexity and site breakage | Medium | Medium | Start with protocols and supported apps |
| Cyber Resilience Act deadlines | Medium | Medium | SBOM and vulnerability handling from M0; counsel early |
| Attestation gaps and privacy | High | Low | Tier B exists for this |

### Claims in this plan that still need checking

- Whether Windows' Platform Crypto Provider performs ECDH P-256 (M0 probe).
- App Attest on macOS 27: availability and what it attests (beta-period sources).
- Cyber Resilience Act interpretations and NIS2 scope (counsel). The dates and the class were confirmed in M0.
- The comparison table: re-checked in M0 (`docs/research/landscape.md` section 4.4).
- Current audit status of each library in section 3.7: done in M0 (`docs/research/libraries.md` section 17.1).

---

## On approval

1. Save this plan as `Arg/docs/PLAN.md`. The `Arg` folder sits inside the git repository rooted at your Desktop, whose history is unrelated, so I recommend giving Arg its own repository first; I will ask before creating it.
2. Stop. No code is written, and M0 does not start until you say so.

## How the plan gets verified

M0's exit tests are the check on the riskiest claims here: a key sealed on any system opens only inside the chip of the device it was sealed to; a cloned profile does not unlock on a second machine or on a VM clone that gets a new virtual TPM; and the external reviewers have the written protocol before any format is fixed.

## Sources checked this session

- ETH Zurich, "Zero Knowledge (About) Encryption": https://eprint.iacr.org/2026/058 and https://www.usenix.org/conference/usenixsecurity26/presentation/scarlata
- Bitwarden KDF defaults: https://bitwarden.com/help/kdf-algorithms/
- 1Password security design white paper: https://agilebits.github.io/security-design/1Password_Security_Design.pdf
- Keeper encryption model and device approvals: https://docs.keeper.io/enterprise-guide/keeper-encryption-model and https://docs.keeper.io/en/sso-connect-cloud/device-approvals
- App Attest on macOS: https://developer.apple.com/forums/thread/831492 and https://developer.apple.com/forums/thread/836329
- Managed Device Attestation: https://support.apple.com/guide/deployment/dep28afbde6a
- Secure Enclave key agreement in CryptoKit: https://developer.apple.com/documentation/cryptokit/secureenclave/p256/keyagreement/privatekey
- Windows key storage providers and TPM anti-hammering: https://learn.microsoft.com/windows/win32/seccertenroll/cng-key-storage-providers and https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/tpm-fundamentals
- `tss-esapi` and `opaque-ke`: https://docs.rs/tss-esapi/ and https://docs.rs/opaque-ke/
- DOM-based extension clickjacking: https://thehackernews.com/2025/08/dom-based-extension-clickjacking.html
