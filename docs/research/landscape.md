# Landscape research: ETH attack catalogue, vendor comparison, compliance facts

| Field | Value |
|---|---|
| Milestone | M0, feasibility and specification |
| Status | Research input for spec v0.1 and for the external design review. Not legal advice. |
| Date | 2026-11-28 (all sources accessed on this date unless stated). Revised 2026-12-08 against spec v0.1: spec citations, the sharing verdicts in section 3.5, G-8, and the gap status in the new section 3.12. |
| Ground truth | `docs/PLAN.md` (accepted 2026-11-26), `docs/DECISIONS.md` (cipher suite ARG-S1) |
| Read for cross-reference only | `docs/spec/00-overview.md` to `07-platform-keys.md` (spec v0.1 as revised 2026-12-08) |
| Cite as | `landscape.md section N.N` |

This file answers three questions:

- **A.** Which attacks did Scarlata, Torrisi, Backendal and Paterson publish against cloud password managers, and which part of Arg's plan stops each one?
- **B.** Is every cell of the comparison table in PLAN §3.8 still correct against the vendors' current documents?
- **C.** Are the compliance facts in PLAN §8 (Cyber Resilience Act, NIS2, GDPR) correct?

Summaries come first (section 1), then details (sections 3 to 5), then the proposed plan changes (section 6), open questions (section 7) and sources (section 8).

---

## 0. Terms and conventions

### 0.1 Terms

| Term | Meaning in this file |
|---|---|
| Malicious server | The paper's threat model: whoever controls the vendor's servers (attacker, insider, legal demand) and can deviate arbitrarily from the protocol. Same as PLAN §2 "Compromised server". |
| AE | Authenticated encryption: encryption that also detects modification of the ciphertext. |
| AEAD | Authenticated encryption with associated data: AE that also authenticates unencrypted context bytes (the "associated data", AD). |
| PKE | Public-key encryption. Anyone holding the public key can encrypt, so a PKE ciphertext says nothing about who made it. |
| HPKE | Hybrid Public Key Encryption, RFC 9180. ARG-S1 uses base mode, which does not authenticate the sender. |
| OPAQUE | An asymmetric password-authenticated key exchange, RFC 9807. The server never sees the password or a password-equivalent value. |
| KDF | Key derivation function. "Password KDF" means a deliberately slow function (PBKDF2, Argon2id) that turns a password into a key. |
| Key escrow | Giving a copy of a user's key to someone else (an admin, an organizer, a recovery service) so the account can be recovered. |
| Anchor, pinned head | From 00-overview §8.2 to §8.3: an anchor is the genesis entry of a signed log; a pinned head is the newest entry a client has verified from that anchor and stored. |
| SBOM | Software bill of materials: a machine-readable list of the components in a product. |
| CSIRT | Computer security incident response team designated by an EU member state. |
| Notified body | An independent conformity-assessment body designated under the CRA. |

### 0.2 Paper mitigation codes (paper §5.1)

| Code | Paper's name | Meaning |
|---|---|---|
| AE | Only use AE | Remove unauthenticated encryption modes. |
| KS | Proper key separation | One key per item (and per field), derived with context strings. |
| AD | Authenticate all plaintext | Every unencrypted setting or metadata field is authenticated. |
| KDF | Protect KDF parameters | Clients accept only secure KDF parameters. |
| PKA | Public key authentication | Clients verify that a public key belongs to the claimed party. |
| SC | Ciphertext authentication | Bind a public-key ciphertext to its sender, by signcryption or by replacing self-addressed PKE with symmetric AE. |

### 0.3 Server capability codes

The capability column in section 3 uses the codes of 00-overview §12 so that catalogue rows can be checked against each spec file's threat-model hooks:

SC-01 substitute keys, SC-02 inject wraps or statements, SC-03 roll back, SC-04 freeze, SC-05 fork, SC-06 withhold, SC-07 reorder, SC-08 downgrade parameters or formats, SC-09 swap ciphertexts between contexts, SC-10 observe metadata, SC-11 replay, SC-12 guess passwords offline.

Two capabilities in the paper have no SC code. This file calls them **SC-X1, forge unauthenticated settings or configuration** (policy flags, server version, login-token claims, connector URLs) and **SC-X2, control UI text** (strings the client displays inside a security decision).

### 0.4 Arg mechanisms referenced in section 3

| ID | Mechanism | Where in the plan |
|---|---|---|
| M1 | Per-user device list: signed, hash-chained, pinned; its first entry is the user's identity; it lists device keys and the Recovery Kit key | PLAN §3.1, §3.5 |
| M2 | Per-organization roster: signed by admin devices, hash-chained, pinned; holds members, roles, groups, policies and recovery designees | PLAN §3.1, §6 "Sharing policies" |
| M3 | Every key wrap carries a signature by the sender's device over purpose, sender device, recipient-key hash, object id, key version, suite, roster head and sealed-key hash. The recipient checks the signer against the sender's device list and the roster. | PLAN §3.4 steps 4 and 6; §3 rule 1 |
| M4 | Whole-record AEAD: the full item (title, URL, tags, type, flags) is serialized, padded and encrypted with XChaCha20-Poly1305 under a per-item key; the AD binds suite, organization, vault, item id, item version and key version; item keys are wrapped under the vault key with the same binding | PLAN §3.3; §3 rule 2 |
| M5 | Each vault is a signed, hash-chained log of writes; each write names the previous head, item id, version and ciphertext hash; the signer must hold an edit role; heads are pinned | PLAN §3.3 |
| M6 | One cipher suite per account, parameters compiled into the client, no negotiation, no legacy format | PLAN §3 rule 3, §3.2; 00-overview §3.2, §10.1 |
| M7 | OPAQUE login with Argon2id as its key-stretching function; no pre-login salt or parameter request; `export_key` becomes `KEK_mp`; login also needs a device signature | PLAN §3.2 |
| M8 | Two-secret account-key wrap: `HPKE.Seal(DK_enc, AEAD(KEK_mp, AK_n))`, so opening needs the chip key and the password | PLAN §3.1 |
| M9 | Freshness: clients refuse heads older than pinned ones; wraps and writes embed the heads their author saw; admin devices sign dated checkpoints; no new wraps when the checkpoint is stale | PLAN §3.4 "Freshness"; 00-overview §7.6, §8.5 |
| M10 | Device enrollment approved from an existing device by full-hash QR code or commit-then-reveal short code; the approver hands over pinned heads | PLAN §3.5 steps 3 and 4 |
| M11 | Invite ceremony: a 128-bit secret passed out of band; both sides confirm each other's keys under it | PLAN §3.5, last paragraph of "Enrollment" |
| M12 | Recovery designations are signed: the Recovery Kit key is a device-list entry; organizer and admin recovery designees are roster entries, and each designation also needs the user's own consent as a `recovery_designation` entry in their device list; recovery is announced and delayed | PLAN §3.6; spec 03 §2.2, §3.2.1 |
| M13 | Key rotation: new account-key generation on device removal, password change and recovery; group and vault keys rotate on removal | PLAN §3.1, §3.5, §6 "Groups", "Offboarding" |
| M14 | Clients take roles, policies and membership only from signed state, never from the server's say-so | PLAN §2 STRIDE "Elevation of privilege"; §3 rule 1 |
| M15 | Personal vault keys are wrapped symmetrically under the account key `AK_n`, not with public-key encryption to the user's own key | PLAN §3.1 |

### 0.5 Verdicts

- **Part A (attacks):** *Covered* (a plan mechanism prevents it by design); *Covered, spec rule needed* (the plan prevents it, but only through a general principle; the spec must state a specific rule); *Covered, accepted residual* (prevented except in a case the plan already accepts in PLAN §2); *Partial* (a path remains open); *Not covered* (no mechanism).
- **Parts B and C (facts):** *confirmed*, *corrected* (correct value given), *refuted*, or *unclear*. Unverified statements are marked [unverified].

---

## 1. Summaries

### 1.1 Summary A: attack catalogue

1. **Two versions of the paper exist, and they differ in scope.** The USENIX Security 2026 proceedings version is titled "...Three Cloud-based Password Managers" and covers Bitwarden, LastPass and Dashlane. The full version on IACR ePrint 2026/058 (last of 4 revisions, 2026-08-12) is titled "...**Four** Cloud-based Password Managers" and adds 1Password. This catalogue uses the full version. (Section 3.1.)
2. **31 attacks:** 12 on Bitwarden (BW01 to BW12), 7 on LastPass (LP01 to LP07), 6 on Dashlane (DL01 to DL06) and 6 on 1Password (1P01 to 1P06). The paper also describes three attack building blocks ("gadgets": BWb1, DLb1, DLb2) and one weakness it rates as ineffective (Dashlane recovery-key compromise). Bitwarden's own report lists one more ETH finding that is not in the paper (organization collections). All 36 items are catalogued in sections 3.3 to 3.7.
3. **The paper groups the attacks by the feature exploited:** key escrow for recovery and SSO (5 attacks), vault integrity (13), sharing (6), and backwards compatibility (7).
4. **Arg's plan has a mechanism against every one of the 31 attacks.** 17 are covered outright, 11 need a specific rule in the spec, 2 are covered with a residual the plan already accepts (rollback against a client that has no stored state), and **1 is only partially covered: vault-key substitution in the style of 1P06 on the Recovery Kit path** (gap G-1, which spec v0.1 has since closed; section 3.12).
5. **Mapping the attacks onto Arg exposed ten gaps (G-1 to G-10, section 3.10).** Three need protocol changes before the formats freeze: G-1, a Recovery Kit with no trust anchor; G-2, organizer or admin recovery that hands the new device no pinned state; and G-3, a frozen device list that hides a revocation. G-4 asks the external review to analyse how the signed HPKE wraps are composed. The other six (G-5 to G-10) are rules the spec must state explicitly; G-10 can wait. Spec v0.1 has since closed G-1 and G-2, and G-3 for organization members (section 3.12).
6. **What the paper says about 1Password** (section 3.11): 1Password's Secret Key puts brute force out of reach even after a KDF downgrade; 1Password told the authors that it treats the server as trusted to supply authentic public keys and public-key ciphertexts; 1P04 and 1P06 "remain unfixed".

### 1.2 Summary B: comparison table (PLAN §3.8)

1. **21 vendor cells checked: 15 confirmed, 6 corrected, 0 unclear.** Of the 7 Arg cells, 6 are confirmed and 1 is corrected (the "second secret" cell must say tier A and B devices only).
2. **Corrections that matter:**
   - **Bitwarden changed its design in November 2026.** Accounts created during or after November 2026 ("encryption version 2") use Argon2id by default (32 MiB, 6 iterations), XAES-GCM for vault data and an ML-DSA-44 signing key pair. Accounts created earlier remain on PBKDF2 with 600,000 iterations, and the minimum was raised to 600,000 in release 2026.2.1.
   - **Bitwarden public keys:** fingerprint checks were added to some flows after the ETH disclosure, and "transparent signing of organization and user keys" is under development. In current accounts keys are still supplied by the server.
   - **Keeper login** sends a SHA-256 "Authentication Hash" of a second PBKDF2 key, not a PAKE verifier. Keeper's **per-device EC key exists only for SSO Connect Cloud users.**
   - **The 1Password Secret Key** is stored on each device in software ("lightly obfuscated"); the white paper says anyone with read access to the disk should be assumed to have it.
3. **Vendor responses to the ETH paper** (section 4.3): Bitwarden shipped fixes and a new account format; 1Password made no fix and lists public-key verification as future work; **Keeper was not studied and announced no design change**. The plan's sentence "All three vendors are changing their designs" is therefore wrong for Keeper and overstated for 1Password.

### 1.3 Summary C: compliance

1. **CRA dates confirmed:** reporting obligations (Art. 14) apply from 11 September 2026; the full regulation applies from 11 December 2027; rules on notified bodies have applied from 11 June 2026; the regulation entered into force on 10 December 2024.
2. **Classification confirmed:** "Password managers" are Annex III, **Class I**, item 3. Implementing Regulation (EU) 2025/2392 describes the category and expressly includes browser-extension and enterprise password managers.
3. **Conformity assessment (missing from the plan):** a Class I product may use self-assessment (module A) only if it applies harmonised standards, common specifications or an EU certification scheme at assurance level "substantial" **in full**. Otherwise it needs a notified body (module B with C, or module H) (Art. 32(2)).
4. **Arg's family launch (about 13 months after M0 starts) falls after 11 December 2027.** Conformity assessment, technical documentation and CE marking are therefore launch blockers, not later work. The M4 closed beta can run under the CRA's "unfinished software" rule (Art. 4(3)).
5. **The CRA also covers Arg's backend** as the product's "remote data processing solution" (Art. 3(2), recital 11). The plan does not say this.
6. **SBOM and support period:** the SBOM must be machine-readable and cover at least top-level dependencies; it goes in the technical documentation and is given to authorities on request, with no duty to publish. The support period must be at least five years unless expected use is shorter, with its end date (month and year) shown at purchase, and each security update must stay available for at least 10 years.
7. **NIS2:** a SaaS password manager fits the NIS2 definition of a "cloud computing service" (recital 33 names SaaS). NIS2 applies only from medium size upwards (50 or more staff, or turnover and balance sheet both above €10 million), unless a member state designates the entity. **At launch with about eight staff, Arg is outside NIS2.** It enters as an important entity (an essential one if large) once it grows. Classification as a managed service provider is unlikely.
8. **GDPR:** one plan statement is wrong. A breach of properly encrypted data whose keys are safe "may not need to be notified to the supervisory authority" (EDPB Guidelines 9/2022, para. 78; Art. 33(1)). In practice, a breach of Arg's server would still expose unencrypted metadata, which is likely notifiable. Five points are missing: Arg's role as controller for consumer vault data, how Art. 8 applies to children and varies by country, the processor's duty to notify business customers, an assessment of whether a DPO is needed, and ePrivacy rules for extension storage.

---

## 2. Method

### 2.1 Paper versions identified

| Version | Title says | Vendors | Pages | Date | How obtained |
|---|---|---|---|---|---|
| IACR ePrint 2026/058, latest (4th) revision | "...Four Cloud-based Password Managers" | Bitwarden, LastPass, Dashlane, 1Password | 29 | PDF created 2026-08-12 21:10 UTC; ePrint lists the last revision at 2026-08-12 21:11 UTC | ePrint landing page fetched fresh. The PDF endpoint returned a Cloudflare challenge to command-line requests, so I used the copy fetched earlier in this session (`downloads/eprint-latest/eprint_20261003.pdf`, SHA-256 `139960a8…dfe34f6`). Its title, abstract and timestamp match the live landing page. |
| USENIX Security 2026 proceedings | "...Three Cloud-based Password Managers" | Bitwarden, LastPass, Dashlane | 21 | modified 2026-07-16 | `downloads/usenix-final/final.pdf`, fetched earlier in this session. Contains no mention of 1Password. |

Notes:

1. The ePrint landing page abstract says "23% market share"; the PDF says "28%". This does not matter for Arg.
2. The Read tool could not render PDFs on this machine (poppler is not installed, and installing formulae was not allowed). I therefore extracted the text with macOS PDFKit through a small Swift program and read the full extracted text of the ePrint version with the Read tool. In extracted Table 1, superscripts are lost: "104 syncs" means 10^4 syncs and "105 syncs" means 10^5. This reading agrees with the paper's own estimates (one CBC block per 14 days at one sync every 5 minutes; more than 126 days for a 9-block forgery).
3. The proof-of-concept code is said to be at https://doi.org/10.5281/zenodo.17977565 and a summary site at webro.ke/passwordmanagers (paper Appendix A, B). I did not access either [unverified]. They are a candidate source for the malicious-server test suite (PLAN §9).

### 2.2 Vendor documents used

| Vendor | Document | Version or date |
|---|---|---|
| Bitwarden | Security whitepaper (help page) | Changelog entry 2026-11-23 "Restructured and expanded encryption content..." |
| Bitwarden | Encryption Key Derivation help page | Mentions release 2026.2.1 |
| Bitwarden | Collection permissions help page; Account fingerprint phrase help page | current |
| Bitwarden | "Bitwarden Cryptography Report" (PDF linked from the 2026-02-16 blog post) | PDF created 2026-02-16, modified 2026-02-27 |
| 1Password | 1Password Security Design White Paper (PDF) | Release 0.5.3, 2026-10-28 |
| 1Password | Blog "Zero knowledge vs. a malicious server" | 2026-02-16 |
| Keeper | Enterprise guide, "Keeper Encryption Model" | page last updated 2026-11-18 |
| Keeper | Enterprise guide, "Hiding passwords"; security advisory on the ETH research | current; advisory 2026-02-16 |
| LastPass, Dashlane | Response blog posts | 2026-02-16 |

### 2.3 Legal texts used

Official texts were retrieved as XHTML from the EU Publications Office (Cellar) by CELEX number, because EUR-Lex returned an AWS WAF challenge to command-line requests. The Cellar documents are the Official Journal texts that EUR-Lex displays. Each citation in section 5 gives the EUR-Lex address.

---

## 3. Part A details: attack catalogue

### 3.1 Paper scope and threat model

1. **Threat model** (paper §2): the server is fully malicious and may deviate arbitrarily. The paper sets aside one trivial attack: shipping a malicious client. The authors argue that a signed malicious client would be proof of vendor misconduct. Arg treats the same risk as PLAN §2 residual risk 4.
2. **Security goals** (paper §1): (1) confidentiality of all vault data, with metadata confidentiality "desirable"; (2) integrity of the vault and its metadata, at item level and for the vault as a whole, including user settings; (3) secure sharing and account recovery. Subsidiary goal: "it should be hard for a malicious server to weaken the cryptography used by clients".
3. **Client interaction is a resource** (paper §2): most attacks need only routine actions (log in, open the vault, sync). Some need rarer ones (key rotation, joining an organization, sharing, clicking a misleading dialog).
4. **The attack list is not complete.** The authors stopped once they had enough severe findings, and say formal analysis is needed (paper §4 "Analysis Method", §5.2 "Caveat").

### 3.2 How to read the tables

Each category has two tables. The **facts** table restates the paper:

- "Anti-pattern" is the paper's "Cause" column in Table 1.
- "Impact" uses the paper's markers: † means items already in the vault are recovered; ‡ means items created after the attack are recovered.
- "Interaction" is Table 1's column, with the paper's text added where the two differ.
- "Paper fix" gives the codes from section 0.2.

The **Arg** table maps the attack to Arg's mechanisms (section 0.4) and gives a verdict. Gaps G-n are defined in section 3.10.

### 3.3 Key-escrow attacks (paper §4.1)

**Facts**

| ID | Product | Attack (paper §) | Server capability needed | Anti-pattern exploited | Impact | Interaction | Paper fix |
|---|---|---|---|---|---|---|---|
| BW01 | Bitwarden | Malicious Auto-Enrolment (§4.1.1) | When the user joins any organization, serve forged organization data: account-recovery policy set to auto-enrol and an attacker's organization public key (SC-01, SC-X1) | Lack of key authentication; key substitution; unauthenticated organization data | Full vault compromise †. Amplifies: the organization's private key is known to all members, so one compromised member exposes every recovery-enrolled member of every organization they belong to | 1 join (an honest invitation is enough) | PKA, SC |
| BW02 | Bitwarden | Malicious Key Rotation (§4.1.1) | During key rotation, serve an attacker's organization key through sync, plus a recovery flag; can combine with BW08 or BW09 to create the membership (SC-01, SC-X1) | Key substitution: the recovery public key is fetched by sync, not taken from the vault | Full vault compromise † (the new user key) | 1 rotation | SC |
| BW03 | Bitwarden | Malicious Key Connector Conversion (§4.1.1) | Forge an SSO login state (a JWT access-token claim `amr = external`), a fictitious organization with Key Connector enabled, and a hidden connector URL; inject text into the dialog and disable its "Leave" button (SC-X1, SC-X2, SC-02) | Lack of key authentication; key substitution; unauthenticated security state; server-controlled UI | The user's master key is sent in plaintext to the attacker's URL; full vault compromise † | 1 dialog (social engineering) | PKA, SC |
| LP01 | LastPass | Malicious Password Reset (§4.1.2) | Add an extra "super admin" with an attacker's public key to the login response; the client encrypts the user key to every admin key at every login, whether or not the user is enrolled (SC-01) | Lack of key authentication | Full vault compromise † | 1 login (browser extension only) | PKA, SC |
| 1P01 | 1Password | Malicious Recovery Group (§4.1.4) | When the user creates a new vault, serve an attacker's recovery-group public key; vault keys are encrypted to it by default (SC-01) | Lack of key authentication (the first vault is safe because its recovery-group key is generated locally at sign-up) | Full compromise of the new vault ‡ | Table 1: 1 open; text: the user creates a new vault | PKA, SC |
| DL-note | Dashlane | Recovery-key compromise (§4.1.3, "Note") | Substitute admin public keys in admin-assisted recovery (SC-01) | Lack of key authentication | Rated ineffective: the recovered key only decrypts data held locally on the user's device | Recovery request | (none needed) |

**Arg**

| ID | Arg mechanism that prevents it | Verdict | Spec requirement or gap |
|---|---|---|---|
| BW01 | M11: the invite secret authenticates the organization's roster anchor to the joiner. M2: recovery policies and designees are roster entries signed by admin devices. M12: the account key is sealed only to designees found in signed state. M3: wraps are signed. Arg has no private key shared by all members (PLAN §3.1), so the amplification path does not exist. | Covered, spec rule needed | G-9: seal `AK` only to recipients named in verified signed state, never to a key that ordinary members hold, and show the user the recipient set whenever it changes. G-5: no escrow behaviour is switched on by server data. |
| BW02 | M13 rotation computes the recipients of `AK_{n+1}` (remaining devices, Recovery Kit, organizer or recovery admins) from M1 and M2 pinned state. 00-overview §10.4 item 3 takes every key a client seals to from verified state (§7.4 step 4 covers only signer keys); spec 01 §3.4 steps 6 and 7 and 02 §3.6 step 4 apply this to rotation. | Covered, spec rule needed | The spec (01, 06) must say that rotation takes its recipient set only from pinned device-list and roster state at named heads, and refuses to rotate if those heads cannot be verified. |
| BW03 | Arg has no Key Connector. No protocol step sends a password-derived value, `export_key` or any key to an endpoint the server names (M7). SSO mode, escrow and policies come only from the signed roster (M14). | Covered, spec rule needed (no such feature in the MVP; constraint on M6) | G-5 and G-8. The M6 SSO design (OpenPubkey pattern, PLAN §6) must not introduce a key-escrow service whose address or key comes from the server. Security state must never be read from login-token claims. |
| LP01 | M2 and M12: business recovery admins are signed roster entries; admin recovery is an opt-in signed policy shown at enrollment (PLAN §3.6); recipients' keys come from their device lists (M1). | Covered | G-9 (recipient set shown to the user). |
| 1P01 | Arg does not seal each new vault key to a recovery key. Recovery restores `AK`, which wraps personal vault keys (M15). Recovery keys are a device-list entry (Recovery Kit) or roster designees (M1, M2, M12). | Covered | — |
| DL-note | M2, M12 | Covered | — |

### 3.4 Vault-integrity attacks (paper §4.2)

**Facts**

| ID | Product | Attack (paper §) | Server capability needed | Anti-pattern exploited | Impact | Interaction | Paper fix |
|---|---|---|---|---|---|---|---|
| BW04 | Bitwarden | Unprotected Item Metadata (§4.2.1) | Read and modify unencrypted, unauthenticated item fields: type, creation date, password re-prompt flag (SC-10, SC-X1) | Lack of authenticated encryption for metadata | Read and modify metadata; leaks vault content | none | AE, AD |
| BW05 | Bitwarden | Item Field Swapping (§4.2.1) | Swap field ciphertexts within an item, and across items for items without per-item keys (SC-09) | Lack of key separation; no binding of ciphertext to field | Field and item swapping; building block for BW06 | none | KS |
| BW06 | Bitwarden | Icon URL Item Decryption (§4.2.1) | Move a password or username ciphertext into the URL field; the client decrypts it and sends the "host" to the icon server (SC-09) | Lack of key separation; client sends decrypted data to the server | Loss of confidentiality † for plaintexts that pass URL-parsing conditions (contain "." and no "!") | 1 open | KS |
| BW07 | Bitwarden | Remove KDF Iterations (§4.2.1) | Serve PBKDF2 iterations = 1 at login; receive a master-password hash that is 300,000 times cheaper to brute-force (SC-08, then SC-12) | Lack of authentication of KDF settings | No brute-force protection | 1 login | KDF |
| LP02 | LastPass | Item Field Swapping (§4.2.2) | Swap field ciphertexts within and across items (SC-09) | No authenticated encryption; no AD binding | Field and item swapping | none | KS, AE |
| LP03 | LastPass | Icon URL Item Decryption (§4.2.2) | As BW06, with no condition on the plaintext format (SC-09) | Lack of key separation; decrypted data sent to the icon server | Loss of confidentiality † | 1 open | KS, AE |
| LP04 | LastPass | Remove KDF Iterations (§4.2.2) | Lower PBKDF2 to 3 iterations in total, a 200,000-fold speed-up (SC-08, SC-12) | Unauthenticated KDF parameters | No brute-force protection | 1 login | KDF |
| LP05 | LastPass | Malleable Vault (§4.2.2) | Bit-flip AES-256-CBC field ciphertexts (SC-09) | No ciphertext integrity at all | Loss of vault integrity | none | AE |
| LP06 | LastPass | Unprotected Item Metadata (§4.2.2) | Read and change timestamps, re-prompt flag, folder and favourite flags; enumerate item types; watch activity through timestamps (SC-10, SC-X1) | No authenticated metadata | Read and modify metadata | none | AD, AE |
| DL01 | Dashlane | Transaction Replay (§4.2.3) | Duplicate, reorder or drop transactions (SC-06, SC-07, SC-11, SC-03) | No vault-level authentication ("Lack of Vault Tag"); one key for all transactions with the same parameters | Loss of vault integrity; building block for DL04 and DL05 | none | KS, AD |
| 1P02 | 1Password | Item Dropping and Duplication (§4.2.4) | Drop or duplicate items (SC-06, SC-11) | No vault-level authentication | Loss of vault integrity (low practical impact) | none | AD |
| 1P03 | 1Password | Vault Injection (§4.2.4) | Create a vault key, encrypt it to the user's public key and inject a vault of attacker-chosen items (SC-02) | Lack of ciphertext authentication (PKE has no sender authentication) | Loss of vault integrity | none | SC |
| 1P04 | 1Password | Remove KDF Iterations (§4.2.4) | Lower PBKDF2 from 650,000 to 10,000 iterations (SC-08) | Unauthenticated KDF parameters | "Less brute-force protection"; the 128-bit Secret Key still makes brute force infeasible | 1 login | KDF |

**Arg**

| ID | Arg mechanism that prevents it | Verdict | Spec requirement or gap |
|---|---|---|---|
| BW04 | M4: type, title, URL, tags and flags are inside the AEAD plaintext; the AD binds context. M5: the remaining plaintext (ids, versions, hashes) is in a signed log entry. | Covered | Residual metadata (timestamps, padded sizes, counts, the sharing graph) is visible to the server, as PLAN §4 "What the server sees" already accepts. |
| BW05 | M4: one ciphertext per record, so there are no field ciphertexts to swap; the AD binds item id, version and key version; per-item keys are mandatory. | Covered | — |
| BW06 | Prevented by M4, because the swap is impossible. | Covered, spec rule needed | G-7: no network request may carry or be derived from decrypted item content without a user action. Icons are an open design point. |
| BW07 | M6: Argon2id costs are compiled in per suite (00-overview §3.1 and §3.2). M7: no pre-login parameter request. M8: even a correct offline guess against OPAQUE records (SC-12) opens nothing without `DK_enc`. | Covered | The paper's own preferred fix (§5.1 "KDF") is exactly this: only allow secure parameters in clients. |
| LP02 | As BW05 | Covered | — |
| LP03 | As BW06 | Covered, spec rule needed | G-7 |
| LP04 | As BW07 | Covered | — |
| LP05 | M4, M6: XChaCha20-Poly1305 only; no unauthenticated mode exists in ARG-S1 | Covered | — |
| LP06 | As BW04 for integrity | Covered | Activity timing stays visible to the server (SC-10), an accepted residual. |
| DL01 | M5: the hash chain rules out duplicating, reordering or dropping an entry in the middle. M9: pinned heads detect rollback of the tail. | Covered, accepted residual | A client with no stored state (a new device, a Recovery Kit restore) can be served a truncated log (PLAN §2 residual risk 8). The paper agrees that this cannot be fixed without client state or a trusted third party (paper §5.1, §6 "Integrity in motion"). |
| 1P02 | As DL01 | Covered, accepted residual | As DL01 |
| 1P03 | M5: a vault exists only as a log whose genesis is signed by an authorized device. M3: access comes only through a signed grant or key wrap. M15: personal vault keys are wrapped symmetrically under `AK`. 00-overview §8.3 item 5 lists the allowed anchor sources. | Covered, spec rule needed | Spec 05 must say that a client ignores any vault whose anchor did not reach it through its own creation or a verified grant or wrap. |
| 1P04 | As BW07 | Covered | — |

### 3.5 Sharing attacks (paper §4.3)

The paper notes that none of the four products gives users any way to verify keys out of band when sharing (paper §4.3, introduction).

**Facts**

| ID | Product | Attack (paper §) | Server capability needed | Anti-pattern exploited | Impact | Interaction | Paper fix |
|---|---|---|---|---|---|---|---|
| BW08 | Bitwarden | Organisation Injection (§4.3.1) | Encrypt a chosen organization key to the victim's public key and include it in a sync response; the client joins silently (SC-02) | Lack of ciphertext authentication; no binding between a vault and its organizations | Adds users to arbitrary organizations; plants items (framing); enables BW03 and BW09 | 1 sync | SC |
| BW09 | Bitwarden | Organisation Overwrite (§4.3.1) | During the sync right after an organization is created, replace its encrypted key and data (SC-01, SC-02) | Lack of ciphertext authentication | Compromise of the new organization †; undetectable | Table 1: 1 join; text: the user creates an organization | SC |
| LP07 | LastPass | Sharing Key Overwrite (§4.3.2) | Serve an attacker's RSA key as the recipient's (SC-01) | Lack of key authentication | Shared folder compromise † | Table 1: 1 join; text: the user shares an item | PKA |
| DL02 | Dashlane | Sharing Key Overwrite (§4.3.3) | Serve an attacker's RSA key for the recipient (SC-01) | Lack of key authentication | All shared items compromised † | Table 1: 1 join; text: the user shares an item | PKA |
| 1P05 | 1Password | Sharing Key Overwrite (§4.3.4) | Serve a dishonest recipient public key, which the white paper acknowledges is possible (SC-01) | Lack of key authentication | Shared vault compromise † | 1 join (share) | PKA |
| 1P06 | 1Password | Vault Substitution (§4.3.4) | Encrypt a server-chosen vault key to the user's own public key and serve it instead of the real one, for example when the user signs in on a new device (SC-02) | Lack of ciphertext authentication; no binding between the vault key and the password-derived key | Vault compromise ‡: everything written after the attack; undetectable if done when the vault is created | Table 1: 1 open; text: the client fetches key material | SC |

**Arg**

| ID | Arg mechanism that prevents it | Verdict | Spec requirement or gap |
|---|---|---|---|
| BW08 | M11: joining needs the invite secret and mutual confirmation. M2: membership exists only as admin-signed roster entries. M3: a wrap from a signer not on a verified device list fails. M14. | Covered, spec rule needed | Spec 03 must say there is no silent membership: a client follows a roster only from an anchor it created or received through the invite ceremony (00-overview §8.3 item 5), and a server-created organization with server-generated "admin" keys is never followed. |
| BW09 | The creator writes and pins the roster genesis (M2, M9); vault keys are wrapped by the creator's signed wraps (M3). | Covered | — |
| LP07 | PLAN §3.4 step 1: the sender verifies the roster and the recipient's device list against pinned heads. Recipient keys (`UEK`, `DK_enc`) are published only in signed device-list entries (M1), whose anchor the roster binds (M2) through the invite ceremony (M11). | Covered, spec rule needed | G-8: device lists and the roster bind keys to `user_id`s, not to people. The sender must pick the recipient from its verified roster and see only names that admin devices signed, with the identity fingerprint; otherwise a server could map the recipient's name or email to the `user_id` of a member it colludes with. Spec 03 §3.11 states this rule. Trust rests on the join ceremony and on admin honesty (an insider risk, PLAN §2). G-3: a frozen device list can hide a revocation. G-10: optional safety numbers. |
| DL02 | As LP07 | Covered, spec rule needed | As LP07 |
| 1P05 | As LP07 | Covered, spec rule needed | As LP07 |
| 1P06 | Personal vault keys are wrapped symmetrically under `AK` with a bound AD (M15, M4), which is the paper's "forgo PKE" fix. Shared-vault keys are signed wraps (M3), which is the paper's "signcryption" fix. The per-device account-key wrap has an inner AEAD under `KEK_mp` (M8), which the server cannot forge. | **Partial** | G-1: the Recovery Kit wrap `HPKE.Seal(recovery public key, AK_n)` (PLAN §3.1) has no inner AEAD. Its authenticity rests entirely on a wrap signature that a recovering device verifies against a device list for which it has no anchor. A malicious server can then hand the recovering device a forged device list and a server-chosen `AK'`. As in 1P06, the user's real items fail to open (visible unless the account was empty), and items written afterwards into server-supplied vaults are readable by the server. G-4: the sign-the-ciphertext composition needs review. Spec v0.1 closes G-1 by another mechanism (section 3.12). |

### 3.6 Backwards-compatibility attacks (paper §4.4)

The paper notes that the KDF downgrades BW07, LP04 and 1P04 are also backwards-compatibility problems (paper §4.4, introduction).

**Facts**

| ID | Product | Attack (paper §) | Server capability needed | Anti-pattern exploited | Impact | Interaction | Paper fix |
|---|---|---|---|---|---|---|---|
| BW10 | Bitwarden | Disable Per-Item Keys (§4.4.1) | Report an old server version at login, so the client stops using per-item keys (SC-08, SC-X1) | Unauthenticated server configuration controls a security feature | Downgrades the key hierarchy, permanently for items created meanwhile | none | KS, AD |
| BWb1 | Bitwarden | Known Plaintext Oracle gadget (§4.4.1) | Answer login with a null user-key ciphertext and a null private key; the client generates a new RSA key pair and encrypts it with AES-CBC under the master key (SC-02, SC-08) | Server-triggered "repair" or migration path; CBC support | Gives the attacker a 5-block known plaintext-ciphertext pair | login | AE, KS |
| BW11 | Bitwarden | User Key Overwriting (§4.4.1) | Build, from BWb1, a type-0 (CBC-only) user-key ciphertext whose encryption half the attacker knows (SC-08, SC-02) | Encryption type byte not authenticated; CBC accepted | Loss of confidentiality † for items written afterwards (integrity kept) | 2 logins | AE |
| BW12 | Bitwarden | Downgrade to Legacy (§4.4.1) | As BW11, with a 32-byte key, so the client drops the MAC key and writes CBC-only; with BW10, a padding oracle follows (SC-08) | Key-length-dependent fallback to CBC | Full vault compromise † (padding-oracle stage not built as a proof of concept; Bitwarden acknowledged it is feasible) | 2 logins | AE |
| DLb1 | Dashlane | CBC Padding Oracle gadget (§4.4.2) | Send Setting transactions in the Flexible format with CBC-only mode and observe distinguishable errors (SC-08) | CBC-only still accepted; distinguishable decryption errors | Decrypts one block in about 14 days at one sync every 5 minutes | 256 oracle queries per byte | AE |
| DLb2 | Dashlane | Encryption Oracle gadget (§4.4.2) | Use DLb1 to encrypt chosen plaintext under the CBC key (Rizzo and Duong technique) | As DLb1 | Chosen-plaintext encryption | 1 DLb1 run per block | AE |
| DL03 | Dashlane | Item Injection (§4.4.2) | Forge transactions of any type with DLb2 (SC-02) | CBC support | Loss of vault integrity; plants credentials and changes settings | about 10^4 syncs | AE |
| DL04 | Dashlane | Remove KDF Iterations (§4.4.2) | Drop Setting transactions (DL01) and forge one (DL03) with PBKDF2 = 1 (default 200,000) (SC-08) | KDF parameters held in forgeable vault settings | No brute-force protection (forging the 9-block setting takes "more than 126 days" at normal speed) | about 10^4 syncs | AE |
| DL05 | Dashlane | CBC-Only Downgrade (§4.4.2) | Forge settings that make new transactions use CBC-only, then decrypt them with DLb1 (SC-08) | Cipher mode held in forgeable settings | Loss of confidentiality ‡ | about 10^5 syncs | AE |
| DL06 | Dashlane | Lucky 64 (§4.4.2) | With DL04, choose "noderivation" for a user whose master password is exactly 64 bytes, splitting it into two independently guessable 32-byte keys (SC-08) | A no-KDF mode selected by password length | Brute-force cost falls from about 2^119 to about 2^60 for a 10-word, 64-byte passphrase | about 10^4 syncs | AE |

**Arg**

| ID | Arg mechanism that prevents it | Verdict | Spec requirement or gap |
|---|---|---|---|
| BW10 | M6: per-item keys and every format are fixed by the suite, and nothing the server supplies switches a feature. | Covered, spec rule needed | G-5: widen PLAN §3 rule 3 from "no cipher negotiation" to "no security-relevant behaviour selected by server-supplied data". |
| BWb1 | ARG-S1 has no CBC mode, and only AEAD is used. 00-overview §10.1: fail closed, with no legacy path. | Covered, spec rule needed | G-6: if expected key material is missing or malformed, the client stops. It never regenerates long-term keys or runs a migration because the server said so. |
| BW11 | M6: no type byte selects a weaker mode, and the suite is pinned by each genesis (00-overview §3.2). M4 AEAD. M8 inner AEAD under `KEK_mp`. Strict decoding with fixed key lengths (00-overview §4.3). | Covered | — |
| BW12 | As BW11; no behaviour depends on key length. | Covered | — |
| DLb1 | AEAD has no padding, and every failure returns the single result `DecryptFailed` (00-overview §2.2). Ciphertexts are opened only after their signed statement verifies (00-overview §10.1 item 3), so there is no decryption oracle on unauthenticated input. | Covered | — |
| DLb2 | No CBC mode | Covered | — |
| DL03 | M4 AEAD and M5 signed writes | Covered | — |
| DL04 | M6: KDF parameters are compiled constants, not vault settings | Covered | — |
| DL05 | M6: the cipher is not a setting | Covered | — |
| DL06 | M6, M7: there is no "no-derivation" path; OPAQUE always runs Argon2id. | Covered | The M6 SSO design must not add a password-length-dependent or no-KDF path. |

### 3.7 ETH finding outside the paper's table

Bitwarden's report (Issue 10, "Access Violation in Organisation Collections", rated Low and accepted as by design) records a finding that is not in the paper. Every member holds the organization symmetric key, so access to a collection is enforced only by the server.

| ID | Arg mechanism | Verdict | Note |
|---|---|---|---|
| BW-Issue 10 | One key per vault, per-item grants that seal the item key directly, and rotation of group and vault keys on removal (M13) | Covered | Inside one vault every member holds the vault key by design. View-only members cannot write because writes are signed and checked against roles (M5). |

### 3.8 The paper's general anti-patterns, and Arg's position

| # | Anti-pattern (paper section) | Attacks | Arg's position |
|---|---|---|---|
| AP-1 | Public keys are not authenticated; the server supplies them (§1, §4.3, §6 "Share with care") | BW01, BW02, BW03, LP01, LP07, DL02, 1P01, 1P05, DL-note | M1, M2, M11; G-8 (names bound to members). Residual: G-3 (freeze), G-10 (optional user verification). |
| AP-2 | Assuming a public-key ciphertext authenticates its sender: "no PKE scheme can offer data origin authentication" (§1, §5.1 SC, §6) | BW02, BW03, BW08, BW09, 1P03, 1P06 | M3 (signed wraps) and M15 (symmetric self-encryption). G-1 and G-4. |
| AP-3 | No ciphertext integrity (§3.2, §4.2.2) | LP05, LP02, LP03, LP06 | M4, M6 |
| AP-4 | Legacy code paths the server can trigger ("A burdensome legacy", §4.4, §6) | BW10, BWb1, BW11, BW12, DLb1 to DL06, the KDF downgrades | M6; 00-overview §10.1 items 2 and 5 |
| AP-5 | Integrity per field or item but not for the vault; weak key separation; data not bound to metadata (§1, §4.2) | BW04, BW05, BW06, LP02, LP03, LP06, DL01, 1P02 | M4, M5 |
| AP-6 | Security-critical settings unauthenticated: KDF parameters, organization policies, server version, an SSO claim in a login token (§4.1.1, §4.2, §4.4.1, §5.1 "KDF") | BW01, BW03, BW07, BW10, LP04, 1P04, DL04, DL05 | M6, M14; G-5 |
| AP-7 | Key escrow ("Securing a 'backdoor'"): recovery is safe only once key authentication is solved (§6) | BW01, BW02, BW03, LP01, 1P01 | M12; G-1, G-2, G-9 |
| AP-8 | Code for paid features ships in every client, so attacks reach all users (footnotes 7, 8 and 10; LP01 sends recovery ciphertexts "independently of enrolment status") | BW01, BW03, LP01 | Escrow and admin features must be gated by signed roster state, never by plan or tier claims from the server (part of G-5). |
| AP-9 | The client sends decrypted data to the server (icon fetch) (§4.2.1, §4.2.2) | BW06, LP03 | G-7 |
| AP-10 | Membership pushed by the server is accepted silently (§4.3.1) | BW08 | M11; spec rule in section 3.5 |
| AP-11 | The server controls UI text inside a security decision and can remove the "decline" option (§4.1.1, Figure 3). A variant is the member-label swap: the server maps a name or email to the `user_id` of another member | BW03; LP07, DL02, 1P05 (recipient names) | G-8; spec 03 §3.11 (members from the verified roster, fingerprints, a signed directory) |
| AP-12 | No out-of-band key verification for users (§4.3) | all sharing attacks | Invite and enrollment ceremonies (M10, M11); G-10 |
| AP-13 | Distinguishable decryption errors (§4.4.2) | DLb1 | One error; verify before decrypting (00-overview §10.1) |
| AP-14 | Behaviour depends on key or password length (Bitwarden falls back to CBC for a 32-byte key; Dashlane skips the KDF for a 64-byte password) (§3.1, §4.4) | BW12, DL06 | Strict, fixed-length decoding; M6 |
| AP-15 | Self-addressed public-key encryption used where symmetric AE would do (§5.1 SC) | 1P06, BW02 | M15. Exceptions: the per-device wrap (protected by M8's inner AEAD) and the Recovery Kit wrap (G-1) |

### 3.9 Lessons and recommendations in the paper, and Arg's position

| # | Lesson (paper section) | Arg's position |
|---|---|---|
| L-1 | The malicious-server model is the right one for cloud password managers (§2, §7). | Adopted: PLAN §2, trust boundary 4. |
| L-2 | Use AE everywhere and AEAD for metadata (§5.1 AE, AD). | M4, M6 |
| L-3 | Separate keys per item and per field with context strings (§5.1 KS, §5.2). | Per-item keys plus whole-record AEAD with a bound AD. No per-field keys are needed, because fields are never encrypted separately. |
| L-4 | Authenticate the whole vault state (a MAC or a Merkle tree). Rollback cannot be prevented without client state or a trusted third party, and a stateless client is the problem case (§5.1, §6 "Integrity in motion"). | M5, M9. Residual risk 8 accepted. Key transparency is on the roadmap for M8. |
| L-5 | Protect KDF parameters by allowing only secure values in clients. Authenticating server-held parameters is "highly nontrivial" and circular (§5.1 KDF, citing [74]). | M6, M7 |
| L-6 | Some form of PKI cannot be avoided. Stop-gaps: trust on first use (TOFU) with optional out-of-band checks, or a certificate authority that the server operator does not control. Verified key directories make tampering evident (§5.1 PKA, §6). | Signed device lists and rosters with invite anchors, a TOFU-plus-ceremony model. Key transparency in M8. G-10. |
| L-7 | Bind ciphertexts to senders with signcryption, or use symmetric AE for self-addressed data (§5.1 SC, §6). | M3, M15; G-4 |
| L-8 | Make clean breaking changes; ship dedicated migration clients instead of keeping legacy decoders (§5.1, §6). | M6. 00-overview §3.2 item 5 needs a signed migration statement for any future suite change. |
| L-9 | For recovery, hardware security modules in the cloud are a direction worth studying (Signal, WhatsApp, Apple ADP) (§6). | Not adopted. Arg authenticates recovery keys through signed state instead. Worth noting for the external review. |
| L-10 | Formal definitions and proofs are needed; the attack list is incomplete (§4, §5.2). | PLAN §9 already plans ProVerif or Tamarin models and an external review. |
| L-11 | The design sketch (§5.2): a password-derived key; KDF-derived per-item keys; AEAD; only unavoidable metadata (KDF parameters) left as AD; certificates for public keys; signatures on ciphertexts. | Arg matches the sketch, with two differences: per-item keys are random and wrapped rather than derived, and KDF parameters are compiled in rather than sent as AD. |

### 3.10 Gaps and proposed fixes

Priority 1 means the gap must be fixed before the formats freeze. Priority 2 means a rule for spec v0.1. Priority 3 means a rule or feature that can wait until later. The table records the gaps as found against the plan; section 3.12 gives the status of G-1 to G-3 in spec v0.1.

| # | Gap | Related attack | Proposed fix | Owner | Priority |
|---|---|---|---|---|---|
| G-1 | **The Recovery Kit has no trust anchor.** A device restoring from the kit has no pinned state. 00-overview §8.3 item 5 lists no anchor source for this path, so the device cannot authenticate the device list it is served or the signed wrap of `AK_n` to the kit key. The server can serve a forged device list (it knows the kit's public key, so it can list it) and a wrap of a server-chosen `AK'`. Confidentiality of the real wrap is not affected; authenticity is. Impact as in 1P06. | 1P06, BW11 (key substitution) | Print on the kit, next to the 256-bit secret, the account's device-list anchor (the `StatementHash` of the genesis entry). The recovering client verifies the device list from that anchor and opens only a key-wrap statement signed by a device in that list (or by the kit key itself, for its own entries). Add "Recovery Kit anchor" to the anchor sources in 00-overview §8.3 item 5. Alternatively, derive a symmetric key from the kit secret and add an inner AEAD layer, as M8 does. That would be a format change to weigh against ARG-S1's fixed two-layer design. | Spec 01, 06; 00-overview §8.3 | 1 |
| G-2 | **Organizer and admin recovery hand-over.** PLAN §3.6 ends recovery with a new account-key generation, but does not say how the recovered user's new device obtains pinned heads. | 1P06, BW08 | The recovering organizer's or admin's device performs an enrollment hand-over (the statement type `0x0009`) to the new device, carrying the user's device-list anchor and head and the roster head, by QR code or short code. | Spec 06 | 1 |
| G-3 | **A frozen device list can hide a revocation.** A sender verifies the recipient's device list "back to the heads it has pinned" (PLAN §3.4 step 1). A server can keep serving an older, validly signed list that omits a "remove device" entry (SC-04, SC-06), so the sender keeps wrapping keys to a revoked device. Admin checkpoints cover the roster, but the plan does not say that they cover members' device lists. | LP07, DL02, 1P05 (the related "withheld revocation" test in PLAN §9) | Each admin checkpoint commits to the current head of every member's device list, for example as a sorted list or Merkle root. Before wrapping, a sender requires the recipient's device-list head to be at least the one in the newest fresh checkpoint. Users with no organization have no checkpoint, which should be stated as a residual risk. | Spec 03, 04 | 1 |
| G-4 | **The signed HPKE wrap is Arg's own composition** (encrypt, then sign a statement that commits to the ciphertext). The paper recommends signcryption. A generic encrypt-then-sign construction lets an insider strip the signature and re-sign another member's ciphertext under their own name. | 1P06, BW02 root cause (AP-2) | HPKE `aad` (`ctx` in 00-overview §2.2) must include the purpose, sender user id, sender device id, object id, key version and recipient `KeyHash`. The signed statement must commit to `CiphertextHash`. Recipients open a wrap only after verification (00-overview §10.1 item 3). A ciphertext then cannot be reused under another signer or in another context. List this composition explicitly among the review targets in PLAN §3.7, last paragraph. | Spec 01, 04; PLAN §3.7 | 1 (for review) |
| G-5 | **Server-supplied data must not switch security behaviour.** PLAN §3 rule 3 covers cipher negotiation only. | BW01, BW03, BW10, AP-6, AP-8 | Rule: every setting that changes cryptography, escrow recipients, recovery enrollment, offline window, fill-only delivery, tier requirements or SSO mode is read only from signed roster or device-list state, or from compiled-in constants. Server configuration, version numbers, feature flags and login-token claims may change the UI only. | 00-overview §3.2 and §10; spec 03 | 2 |
| G-6 | **Fail closed on missing key material.** | BWb1 | If the server omits, nulls or changes expected key material, the client errors. Identity keys are created only at sign-up and enrollment, inside signed statements. No automatic "repair", regeneration or migration is triggered by a server response. | Spec 01, 02 | 2 |
| G-7 | **No network request derived from decrypted content.** The plan is silent on website icons. | BW06, LP03 | Rule: the core sends no request whose destination or content comes from decrypted item data, except a fill or "open site" that the user starts. Icons: ship none in the MVP, or fetch from the item's own origin only on user action, never through Arg's servers. The breached-password check uses k-anonymity (PLAN §3.2). | PLAN §4 or §7; extension spec | 2 |
| G-8 | **Server-controlled text in security dialogs.** | BW03; LP07, DL02, 1P05 (recipient names) | Dialogs for joining an organization, approving a device, enrolling in recovery, approving a recovery or choosing a share recipient take the member from the verified roster, never as a `user_id` the server maps from a name or email. They show only names and fingerprints from verified signed statements, and label any unsigned text as such. The server cannot remove a "decline" action. This also covers the member-label swap, in which the server maps a name or email to another member's `user_id`. | UI spec; spec 03 §3.9.2 step 5, §3.11; spec 06 | 2 |
| G-9 | **Escrow recipient set.** | BW01 (amplification), LP01 | Seal `AK` only to individually designated organizer or recovery-admin identities (or a recovery group that contains only them), never to a group key that ordinary members hold. Show the user the recipient set when it first appears and whenever it changes, and notify all of the user's devices. | Spec 03, 06 | 2 |
| G-10 | **Optional out-of-band verification for users.** | All sharing attacks (AP-12) | Show each member a "safety number" derived from their device-list anchor, which other members can compare in person. Alert on changes to a member's device list. This costs little and is the paper's PKA stop-gap. | Spec 03; UI | 3 |

**Checked and found adequate (no gap):** future suite downgrade at login. 00-overview §3.1 binds the suite into the OPAQUE `Context` (`arg/S1/opaque/context`), and §3.2 pins the suite at each genesis and requires a signed migration statement to change it. Rule to keep when a second suite exists: password re-registration (PLAN §3.5, revocation step 2) is allowed only under the account's pinned suite.

### 3.11 What the paper says about 1Password

1. **Two-secret key derivation gives 1Password a head start:** "thanks to the involvement of the secret key, brute-force attacks should be out of reach" (paper §3.4). The 1P04 downgrade from 650,000 to 10,000 iterations does not make brute force feasible "because the secret key still contributes enough entropy" (paper §4.2.4).
2. **The analysis is less thorough** because no source code was available. The authors reverse-engineered web client build 2285 and browser extension 8.11.4.27 (paper §1 "Target Selection", Table 2).
3. **Key hierarchy as analysed** (paper §3.4, Figure 2): PBKDF2 with 650,000 iterations is XORed with an HKDF-SHA-256 stream from the Secret Key to form the Account Unlock Key (AUK). The AUK encrypts the keyset's symmetric key with AES-GCM. RSA-OAEP wraps vault keys to the keyset's public key, and AES-GCM encrypts items. The keyset also holds a signing key pair.
4. **New devices receive the Secret Key** by a setup QR code that contains it, by a QR-bootstrapped secure channel ("Mycelium"), or, for SSO accounts, by a CPace short-code exchange (paper §3.4 footnote 3).
5. **Recovery group:** clients encrypt vault keys, and the user's own keyset, to the recovery group's public key. For Individual accounts the group is generated client-side at setup. For Family and Team accounts it is an account-level group whose private key is delegated to admins and owners (paper §3.4 and footnote 5). Encryption to the group happens "by default and unconditionally", whether or not recovery is enabled (paper §4.1.4).
6. **Transport:** a custom secure channel based on SRP-6a, with JWT messages under AES-GCM, terminates only at the 1Password server (paper §3.4).
7. **Item encryption:** each item is an AES-GCM blob with the overview encrypted separately. The only plaintext metadata is creation and modification time. KDF parameters are stored unencrypted and unauthenticated (paper §4.2.4).
8. **Attacks:** 1P01 (malicious recovery group), 1P02 (item dropping and duplication), 1P03 (vault injection), 1P04 (KDF iterations), 1P05 (sharing key overwrite), 1P06 (vault substitution). The white paper acknowledges 1P01 and 1P05 (its Appendix C, quoted by the paper). "Unlike Attacks 1P01 and 1P05, this attack [1P06] is not mentioned in the 1Password white paper" (paper §4.3.4).
9. **1Password's stated position:** it "explicitly notes that they don't verify public keys, and confirmed that they view the server as trusted when it comes to providing authentic public keys or authentic public encryption ciphertexts" (paper §2 footnote 2).
10. **On the fix:** 1Password argued that signcryption would be hard because "access to vaults must remain valid across key rotation, recovery workflows, and membership transitions", and said it is investing in a solution that also authenticates other users' public keys. The authors reply that non-shared vaults would still benefit (paper §5.1 footnote 15).
11. **Disclosure:** reported to 1Password on 2025-11-21. 1Password did not ask for an embargo and said that 1P04 and 1P06 "arise from already known architectural limitations". "They remain unfixed." The other 1Password attacks were found after this disclosure, and the authors did not open a second disclosure round (paper Appendix A).
12. **Usability:** the authors found the Secret Key system "quite easy to use" in practice (paper §3.4 footnote 4).
13. The USENIX proceedings version contains none of this material (verified by text search of `usenix-final/final.pdf`).

### 3.12 Status of the protocol gaps in spec v0.1

Sections 1.1 and 3.10 record the gaps as found against the plan on 2026-11-28. Spec v0.1, as revised on 2026-12-08, addresses the three gaps that needed protocol changes, two of them by mechanisms other than the fixes proposed in section 3.10. `docs/THREAT_MODEL.md` section 6 tracks the status of every gap.

| Gap | Status in spec v0.1 | Where |
|---|---|---|
| G-1 | Closed, by another mechanism. The kit holds its secret and `user_id` but no anchor, and no inner AEAD layer is added (Q-5). The kit's possession signature names the real first device, so a forged genesis fails. A recovering device replays the device list from its genesis, accepts it only if the kit's derived keys are its active kit slot, and opens only the kit wrap in that list's account-key generation record. Freshness still rests on the server (PLAN §2, residual risk 8). | 00-overview §8.3 item 5; 01 §2.6, §3.7 steps 3 to 6; 03 §2.1, §3.10 steps 1 to 4; 06 §2.1 |
| G-2 | Closed, by the approval offer and the `RecoveryRelease` instead of an enrollment handover. The designee's device authenticates the new device's request by QR code or short authentication string, as in enrollment, and its offer gives the new device the user's device-list anchor and head and the designation's roster. The signed `RecoveryRelease` pins the user's other rosters. For a roster the designee does not pin, the new device applies 03 §3.10 step 3 and trusts the server for freshness. | 00-overview §8.3 item 5; 03 §3.10; 06 §2.3, §2.7, §3.9 steps 1, 2 and 7 |
| G-3 | Closed for organization members, by another mechanism. Checkpoints do not list device-list heads. Instead, device-list notices fence each removal into the roster, a checkpoint commits to the roster head, and before wrapping a sender replays the recipient's device list to the newest head the roster names. A freeze is then bounded by the maximum checkpoint age `M` once the removal is fenced; a server that refuses the fence is detected only by the removing user's own devices (03 §5.3 item 5). Open for users outside any organization. | 03 §3.6, §3.7.3, §3.7.4; open in 03 §6.5 question 2 |

---

## 4. Part B details: comparison table re-check (PLAN §3.8)

### 4.1 Cell-by-cell verdicts

"Plan says" quotes PLAN §3.8. Sources are numbered as in section 8.

#### 4.1.1 Bitwarden

| Row | Plan says | Verdict | Correct value | Source |
|---|---|---|---|---|
| Password KDF | PBKDF2-SHA256, 600,000 iterations by default; Argon2id optional | **corrected** | Two account formats now exist. **Version 1** (accounts created before November 2026): PBKDF2-SHA256 with 600,000 client iterations by default; release 2026.2.1 raised the minimum to 600,000 (users below it are prompted or upgraded automatically); Argon2id is optional, with defaults of 32 MiB, 6 iterations and 4 threads. **Version 2** (accounts created during or after November 2026): Argon2id by default, 6 iterations and 32 MiB. The whitepaper's "Master password authentication" paragraph still calls PBKDF2 the default, which contradicts its own version-2 section. | [S5], [S6] |
| Login | Password-derived hash sent over TLS | confirmed | The "Master Password Hash" is PBKDF2-SHA256 of the master key, salted with the master password, at 1 iteration. It is sent to the server and compared with a stored value. The server adds iterations (a "total default of 700,000"). | [S5], [S6] |
| Second secret | None | confirmed | None for master-password accounts. "SSO with trusted devices" replaces the password with a device key that "never leaves the client"; it is a replacement, not an extra secret. | [S5] |
| Public-key authenticity | Supplied by the server; optional fingerprint check | **corrected** | Still supplied by the server. Fingerprint phrases exist for confirming organization members and log-in-with-device requests. After the ETH disclosure, "fingerprint verification steps have been added to key rotation operations involving emergency access and organization account recovery" and are "being added" to recovery enrollment. "Transparent signing of organization and user keys is under development". Version-2 accounts receive an ML-DSA-44 signing key pair, but the whitepaper does not say that it authenticates sharing keys. | [S7], [S8], [S5] |
| Sharing | Organization key wrapped with RSA | confirmed | The Organization Symmetric Key is wrapped with each member's RSA public key using RSA-OAEP (2048-bit modulus per the ETH paper §3.1). Organization data is still protected with AES-256-CBC-HMAC. Organization keys "cannot be rotated". | [S5], [S1] |
| Hidden-password sharing | "Hide passwords", documented as not preventing access | **corrected** (name) | The permissions are now named "View items, hidden passwords" and "Edit items, hidden passwords". The documentation says: "Hidden fields limit but don't prevent access. Treat hidden passwords as shared credentials" and "Users may still use passwords via autofill." | [S9] |
| Recovery | Admin account recovery; emergency access | confirmed | Account recovery (Enterprise; administrators reset the master password using the Account Recovery Key wrapped to the organization's RSA key) and emergency access (the user key is RSA-wrapped to a grantee and released after a wait or on approval). SSO with trusted devices requires account recovery. | [S5] |

#### 4.1.2 1Password

| Row | Plan says | Verdict | Correct value | Source |
|---|---|---|---|---|
| Password KDF | PBKDF2-HMAC-SHA256 combined with a 128-bit Secret Key | confirmed | PBKDF2-HMAC-SHA256 with 650,000 iterations (accounts created before 2023-01-27 that have not changed password or Secret Key use fewer). The result is XORed with HKDF output from the Secret Key: 26 characters from a 31-symbol alphabet, "a tad over 128 bits". | [S10] §3.2, §5.1, §8.2 |
| Login | SRP | confirmed | Secure Remote Password (SRP-6a per the ETH paper §3.4), with SRP-x derived by the same two-secret derivation under an independent salt, plus an extra transport-encryption layer. Passkey and SSO accounts use a "credential bundle" (a random SRP-x and AUK) encrypted under a per-device key. | [S10] §4, §8.2.6, §9.1 |
| Second secret | Secret Key stored on each device, exportable | **corrected** (more precise) | The Secret Key is stored on each enrolled device in software: "may be stored on the device using some of the protections offered by the operating system and lightly obfuscated. But it should be assumed that an attacker who gains read access to the user's disk will acquire the Secret Key". It is also printed on the Emergency Kit. Passkey and SSO accounts store a per-device key instead, protected by hardware on iOS, macOS and Android and "lightly obfuscated" elsewhere. | [S10] App. A.10.2, A.10.3 |
| Public-key authenticity | Supplied by the server, and the white paper says so | confirmed | "At present there's no practical method for a user to verify the public key they're encrypting data to belongs to their intended recipient" (App. A.3; Appendix C "The problem remains"). This is unchanged in release 0.5.3 (2026-10-28). | [S10], [S11] |
| Sharing | Vault keys wrapped with RSA public keys | confirmed | RSA-OAEP, 2048-bit modulus, public exponent 65537. Each vault key is also wrapped to the Recovery Group. | [S10] §5.2, §12.3 |
| Hidden-password sharing | Enforced by the client, documented as such | confirmed | "Revealing a password for an item" is a client-enforced control: "A user may still obtain the password by examining a web page using the developers' tools" (§11.3; Story 9: "Client policy controls are easily evaded"). | [S10] §11.3 |
| Recovery | Emergency Kit; recovery by organizers or admins; recovery codes | confirmed | Emergency Kit (§3.3). Recovery Group, which Owners, Organizers and Administrators join automatically in most configurations (§12.2). Recovery keys, and recovery codes (a recovery key that also requires email verification) (§12.6). | [S10] |

#### 4.1.3 Keeper

| Row | Plan says | Verdict | Correct value | Source |
|---|---|---|---|---|
| Password KDF | PBKDF2, 1,000,000 iterations | confirmed | PBKDF2-HMAC-SHA256, 1,000,000 iterations, 128-bit random salt. The offline cache uses PBKDF2-HMAC-SHA512 with 1,000,000 iterations. | [S13] |
| Login | Password-derived verifier plus device approval | **corrected** | An "Authentication Hash": SHA-256 of a second PBKDF2-HMAC-SHA256 key (1,000,000 iterations, separate salt), compared with a stored hash. It is a password-equivalent hash, not a PAKE verifier, and the server stores it encrypted under an HSM-protected key. Device verification and 2FA must succeed before the master password can be entered. | [S13] |
| Second secret | Per-device EC key pair | **corrected** | Only for **SSO Connect Cloud** users: a per-device secp256r1 key pair, with the private key held as a "non-exportable CryptoKey" in Chromium browsers and Keeper Desktop, in the Keychain on iOS and Mac, and under Android Keystore. Master-password users have no second secret in key derivation; device verification (email code, push, 2FA) is a server-side gate. The page is internally inconsistent: one passage says the device key decrypts the data key, another that it "is not directly utilized to encrypt or decrypt vault data". | [S13] |
| Public-key authenticity | Supplied by the server | confirmed | "Keeper first requests the user's Elliptic Curve Public Key from the Cloud Security Vault." No verification mechanism is documented. | [S13] |
| Sharing | Record and folder keys wrapped with EC or RSA public keys | confirmed | The record key is encrypted with the recipient's EC public key. A 2048-bit RSA key pair is kept for legacy "general" records. Record keys in shared folders are wrapped by a 256-bit AES shared-folder key. | [S13] |
| Hidden-password sharing | Masking; remote browser isolation in its privileged-access product | confirmed | "Privacy Screen" masking "is only visual in nature and the password is still stored in the user's vault and accessible via API communication and browser inspection". Remote browser isolation runs through Keeper Connection Manager or the Keeper Gateway. That these components are sold as part of the privileged-access product is [unverified] beyond Keeper's own wording. | [S14], [S13] |
| Recovery | Recovery phrase; admin account transfer | confirmed; incomplete | A 24-word BIP39 recovery phrase (256 bits) that also requires an email code and 2FA, and the Account Transfer Policy. **Add:** Emergency Access ("Digital Legacy", up to 5 contacts, RSA-2048), and admin device approval for SSO users, which escrows each user's data key to the Enterprise public key. | [S13] |

#### 4.1.4 Arg column (checked against the plan)

| Row | Verdict | Note |
|---|---|---|
| Password KDF | confirmed | PLAN §3.2; ARG-S1 (m = 64 MiB, t = 3, p = 4) |
| Login | confirmed | PLAN §3.2 |
| Second secret | **corrected** | True for tier A and B devices only. Tier C uses an OS-keystore key (PLAN "Hard limits", D-04). The Recovery Kit deliberately bypasses device binding (PLAN §3.6). Proposed text: "Chip-held non-exportable device key on tier A and B devices (OS keystore on tier C), plus the server's rate-limited step". |
| Public-key authenticity | confirmed | PLAN §3.1, §3.4. Gaps G-1 and G-3 qualify it until fixed (status in section 3.12). |
| Sharing | confirmed | PLAN §3.4 |
| Hidden-password sharing | confirmed | PLAN "Hard limits" |
| Recovery | confirmed | PLAN §3.6 |

### 4.2 Statements around the table

| Plan statement | Verdict | Correct value | Source |
|---|---|---|---|
| PLAN §3 intro: the analysis "broke Bitwarden, LastPass and Dashlane" | corrected | True of the USENIX version. The full ePrint version also presents 6 attacks on 1Password (31 in total). | [S1], [S2] |
| PLAN §3.8: "All three vendors are changing their designs in response to the 2026 paper" | refuted for Keeper; overstated for 1Password | Bitwarden: yes (section 4.3). 1Password: no fix; it lists public-key verification as future work. Keeper: not studied; advisory only; no design change announced. | [S8], [S11], [S15] |
| PLAN §3.8: "The 1Password column and the sharing and recovery rows are from my memory" | resolved | Re-read against [S5], [S9], [S10] and [S13] in this file. | — |
| PLAN Sources: 1Password white paper at `agilebits.github.io/security-design/1Password_Security_Design.pdf` | confirmed | The URL serves release 0.5.3 of 2026-10-28. | [S10] |

### 4.3 Vendor changes in response to the ETH paper

| Vendor | Disclosed (paper App. A) | Change or status | Date | Source |
|---|---|---|---|---|
| Bitwarden | 2025-01-27 | BW01, BW03, BW11 and BW12 addressed; minimum KDF iterations for BW07 set to 5,000; roadmap: remove CBC-only, enforce per-item keys, new vault format for integrity; draft signed-organization-membership scheme shared on 2025-12-22 | Paper revision of 2026-08-12 | [S1] |
| Bitwarden | — | Report: 7 of 10 issues "resolved or in active remediation"; 3 accepted as design decisions (KDF parameters, malleable vault format and metadata, organization collections). Fingerprint steps added to key rotation; destination URL shown in the Key Connector flow; legacy encryption types "effectively totally removed", with server rejection planned after migration; per-item keys rolling out; "transparent signing of organization and user keys" under development; account recovery to be limited to claimed domains | 2026-02-16 | [S8] |
| Bitwarden | — | Minimum PBKDF2 raised to 600,000 in release 2026.2.1 | 2026 | [S6] |
| Bitwarden | — | Encryption version 2 for new accounts: XAES-GCM vault data, ML-DSA-44 signing keys, Argon2id by default. "Automated migration from version 1 to version 2 is not available yet." Organization data is still AES-256-CBC-HMAC. | 2026-11-23 | [S5] |
| 1Password | 2025-11-21 | No embargo requested. 1P04 and 1P06 are "already known architectural limitations" and "remain unfixed" | Paper revision of 2026-08-12 | [S1] |
| 1Password | — | Blog: "we did not identify any new attack vectors impacting 1Password". Names as needed work "a mechanism for public key verification" and "a group encryption and management model that separates trust in long-term vault data from trust in user-owned keys". No dates. | 2026-02-16 | [S11] |
| 1Password | — | White paper 0.5.3 still states no public-key verification (App. A.3, App. C). The changelog shows no ETH-related change. | 2026-10-28 | [S10] |
| Keeper | not studied | Advisory: the study did not mention Keeper; Keeper is "analyzing it". No technical change stated. | 2026-02-16 | [S15] |
| LastPass | 2025-06-04 (clock reset after the report sat in a spam filter until 2025-06-26) | LP03 addressed (paper). Blog: icon-URL mitigation completed; work in progress on authenticating admin-reset public keys and recipient keys and on item integrity; migration for parameter validation "planned for March 2026" | 2026-02-16 | [S1], [S16] |
| Dashlane | 2025-08-29 (first email lost); 2025-09-05 | DL03 to DL06 mitigated by disallowing CBC-only in Flexible payloads (paper). Blog: legacy cryptography removed in extension 6.2544.1, released 2025-11-05; "actively evaluating approaches such as Key Transparency"; transaction replay (DL01) accepted as a trade-off. Per the paper, no fix is planned for DL01 and DL02. | 2026-02-16 | [S1], [S17] |

### 4.4 Proposed replacement for the PLAN §3.8 table

| | Bitwarden | 1Password | Keeper | Arg |
|---|---|---|---|---|
| Password KDF | Accounts before Nov 2026: PBKDF2-SHA256, 600,000 iterations (also the minimum since 2026.2.1), Argon2id optional. Accounts from Nov 2026: Argon2id (32 MiB, 6 iterations) | PBKDF2-HMAC-SHA256, 650,000 iterations, XORed with HKDF output from a 128-bit Secret Key | PBKDF2-HMAC-SHA256, 1,000,000 iterations | Argon2id (64 MiB, t = 3, p = 4) inside OPAQUE |
| Login | Password-derived hash sent over TLS | SRP with two-secret derivation | Password-derived hash sent to the server, after device verification and 2FA | OPAQUE plus a device signature |
| Second secret | None (SSO trusted devices replace the password with a device key) | Secret Key stored in software on each device and on the Emergency Kit | Per-device P-256 key for SSO Cloud users only; none for master-password users | Chip-held non-exportable device key on tier A and B devices (OS keystore on tier C), plus the server's rate-limited step |
| Public-key authenticity | Supplied by the server; fingerprint phrases in some flows; key signing under development | Supplied by the server, as the white paper states | Supplied by the server | Signed roster and device lists pinned by clients |
| Sharing | Organization key wrapped with RSA-OAEP; organization keys cannot be rotated | Vault keys wrapped with RSA-OAEP-2048 | Record keys wrapped with EC keys (RSA-2048 for legacy records); folder keys symmetric | HPKE, every wrap signed, optionally to specific devices |
| Hidden-password sharing | "Hidden passwords" permissions, documented as not preventing access | Client-enforced, documented as bypassable | Privacy Screen, "only visual"; remote browser isolation | Three labelled modes |
| Recovery | Admin account recovery; emergency access | Emergency Kit; Recovery Group (organizers, admins); recovery keys and codes | Recovery phrase; account transfer; emergency access; admin device approval (SSO) | Recovery Kit as a listed key; organizer or admin recovery |

---

## 5. Part C details: compliance facts (PLAN §8)

### 5.1 EU Cyber Resilience Act, Regulation (EU) 2024/2847

| # | Question | Verdict | Answer | Source (EUR-Lex CELEX 32024R2847) |
|---|---|---|---|---|
| C-1 | When do reporting obligations apply? | confirmed | Art. 14 applies from **11 September 2026** (Art. 71(2)). It also covers products placed on the market before 11 December 2027 (Art. 69(3)). | Art. 71(2), 69(3) |
| C-2 | What must be reported, and how fast? | corrected (the plan names only vulnerabilities) | Both actively exploited vulnerabilities **and severe incidents**. Vulnerabilities: early warning within 24 hours, notification within 72 hours, final report within 14 days after a fix is available. Severe incidents: 24 hours, 72 hours, final report within one month. Reports go through ENISA's single reporting platform to the CSIRT coordinator of the member state of main establishment (Art. 14(1) to (7)). Users must also be informed, where appropriate in machine-readable form (Art. 14(8)). | Art. 14 |
| C-3 | When do the full obligations apply? | confirmed | **11 December 2027** (Art. 71(2)). Chapter IV (notified bodies) has applied since **11 June 2026**. The regulation entered into force on **10 December 2024**: published in the Official Journal on 20.11.2024, in force 20 days later (Art. 71(1)), consistent with Art. 61(2), "five years from 10 December 2024". | Art. 71, 61(2) |
| C-4 | Are password managers in Annex III, and in which class? | confirmed | **Annex III, Class I, item 3: "Password managers"**. They are not in Class II or Annex IV. | Annex III |
| C-5 | Is there an official description of the category? | confirmed (new) | Commission Implementing Regulation (EU) 2025/2392 of 28 November 2025 (OJ 1.12.2025, in force 20 days later): "Products with digital elements that store passwords, locally on a device or on a remote server, including activities such as generation of passwords as well as password sharing and integration with local or third-party applications for usage of passwords. This category includes but is not limited to local password managers, password managers provided as browser extensions, enterprise password managers as well as hardware-based password managers." Classification follows the product's **core functionality** (recitals). | CELEX 32025R2392, Annex I item 3 |
| C-6 | Which conformity assessment does Class I require? | corrected (missing from the plan) | Module A (internal control) is allowed **only if** harmonised standards, common specifications or a European cybersecurity certification scheme at assurance level at least "substantial" are applied **in full**. Otherwise the manufacturer must use **module B with module C** (EU-type examination) or **module H** (full quality assurance), both of which involve a notified body (Art. 32(2)). Art. 32(5) lets products that qualify as free and open-source software use module A if their technical documentation is public. Whether it applies to Arg is **unclear**, because the closed-source server is part of the product (C-8). | Art. 32(1), (2), (5) |
| C-7 | What are the SBOM obligations? | confirmed | Draw up an SBOM "in a commonly used and machine-readable format covering at the very least the top-level dependencies" (Annex I Part II(1)). It belongs in the technical documentation (Annex VII point 2(b)) and must be given to a market-surveillance authority on reasoned request (Annex VII point 8). Publishing it is optional; if it is published, users must be told where (Annex II point 9). The Commission may set its format by implementing act (Art. 13(24)); whether one has been adopted is [unverified]. | Annex I Part II(1); Annex VII; Annex II(9); Art. 13(24) |
| C-8 | Does the CRA cover Arg's backend? | missing from the plan | **Yes.** A "product with digital elements" includes "its remote data processing solutions" (Art. 3(1)), meaning remote processing designed by the manufacturer without which the product cannot perform a function (Art. 3(2); recital 11: an API or database the app needs). Arg's sync, OPAQUE and directory services qualify. NIS2, not the CRA, covers the provider's network and information systems as a whole (recitals 11 and 12). | Art. 3(1), 3(2); recitals 11 and 12 |
| C-9 | What are the support-period obligations? | confirmed | The support period must reflect expected use time and be **at least five years**, unless expected use is shorter (Art. 13(8)). Its end date, at least month and year, must be shown at purchase (Art. 13(19)). Each security update must stay available for **at least 10 years** after release, or for the rest of the support period if longer (Art. 13(9)). Recital 60 notes that subscription software may become unusable when the subscription ends. | Art. 13(8), (9), (19); recital 60 |
| C-10 | Other essential requirements that touch PLAN §7 | new | Automatic security updates **on by default**, with an easy opt-out (Annex I Part I(2)(c)). Security updates separate from feature updates where technically feasible (Part II(2)). Public disclosure of fixed vulnerabilities (Part II(4)). A coordinated vulnerability disclosure policy (Part II(5)). Secure update distribution (Part II(7)). Secure, permanent deletion of user data and settings (Part I(2)(m)). | Annex I |
| C-11 | Can Arg run a beta before conformity assessment? | new | Yes: member states "shall not prevent" unfinished software being made available "for a limited period required for testing purposes with a visible sign clearly indicating that it does not comply" (Art. 4(3); recital 37 names alpha and beta versions). This fits the M4 closed beta. | Art. 4(3) |
| C-12 | What are the penalties? | new | Breaching Annex I or Art. 13 or 14: up to €15 million or 2.5 % of worldwide annual turnover, whichever is higher (Art. 64(2)). | Art. 64(2) |
| C-13 | Timeline consequence for Arg | new (analysis) | The plan was accepted on 2026-11-26, and the family launch is "about 13 months" later (PLAN §10), so around January 2028, after 11 December 2027. General availability therefore needs Annex I compliance, technical documentation, a risk assessment, conformity assessment (probably through a notified body, unless harmonised standards for password managers are cited in the Official Journal by then, which is [unverified]), an EU declaration of conformity and CE marking. | PLAN §10; Art. 32(2) |

**PLAN §8 CRA paragraph, checked:** "Password managers are listed as 'important products', class I": confirmed. "Reporting of actively exploited vulnerabilities has applied since 11 September 2026": confirmed but incomplete (severe incidents too). "Full obligations ... apply from 11 December 2027": confirmed. "This is from memory": now verified against the Official Journal text.

### 5.2 NIS2, Directive (EU) 2022/2555

| # | Question | Verdict | Answer | Source (CELEX 32022L2555 unless stated) |
|---|---|---|---|---|
| N-1 | Can a password-manager SaaS be a "cloud computing service"? | **likely yes** (interpretation for counsel) | Definition: "a digital service that enables on-demand administration and broad remote access to a scalable and elastic pool of shareable computing resources" (Art. 6(30)). Recital 33: computing resources include "software, storage, applications and services", and the service models include "Software as a Service (SaaS)". CRA recital 12 repeats that NIS2 applies to SaaS. Cloud computing service providers are in Annex I, sector 8 "Digital infrastructure". | Art. 6(30); recital 33; Annex I(8); CRA recital 12 |
| N-2 | Managed service provider (MSP) or managed security service provider (MSSP)? | **unlikely** (interpretation for counsel) | An MSP provides "services related to the installation, management, operation or maintenance of ICT products, networks, infrastructure, applications or any other network and information systems, via assistance or active administration" (Art. 6(39)); an MSSP is an MSP doing so for "cybersecurity risk management" (Art. 6(40)). Both are in Annex I, sector 9 "ICT service management (business-to-business)". Selling a self-service product is not administering customers' systems. Arg would move towards MSP or MSSP status if it operated or administered customer systems, for example by running the M7 gateway or rotation connectors for customers. D-06 rules out Arg-hosted gateways. | Art. 6(39), (40); Annex I(9) |
| N-3 | Does size matter? | confirmed | NIS2 applies to Annex I and II entities that are **medium-sized or larger** (Art. 2(1)), except for listed types regardless of size (Art. 2(2)(a): telecoms, trust service providers, TLD registries and DNS) and entities a member state designates (Art. 2(2)(b) to (e)). Under Recommendation 2003/361/EC a small enterprise has fewer than 50 staff and turnover and/or balance sheet of no more than €10 million, so an enterprise is medium-sized or larger once it has 50 or more staff, or turnover and balance sheet both above €10 million. | Art. 2(1), (2); CELEX 32003H0361 Annex Art. 2 |
| N-4 | Is Arg in scope at launch? | **no, unless designated** | About eight staff (PLAN assumption 3) makes Arg a small enterprise. | Art. 2(1) |
| N-5 | And once Arg grows? | confirmed (conditional) | As a medium-sized cloud computing service provider, Arg would be an **important entity**; once it exceeds the medium-sized ceilings (250 or more staff, or turnover above €50 million and balance sheet above €43 million) it would be an **essential entity** (Art. 3(1)(a), 3(2)). Duties: risk-management measures (Art. 21) as detailed for cloud providers by Implementing Regulation (EU) 2024/2690; incident reporting within 24 hours, 72 hours and one month (Art. 23); jurisdiction of the main establishment (Art. 26); fines of at least €7 million or 1.4 % (important) and €10 million or 2 % (essential) as maximums (Art. 34). | Art. 3, 21, 23, 26, 34; CELEX 32024R2690 |
| N-6 | Will customers pass requirements down? | confirmed | Covered entities must address "supply chain security, including security-related aspects concerning the relationships between each entity and its direct suppliers or service providers" (Art. 21(2)(d)), taking into account suppliers' product quality and practices (Art. 21(3)). | Art. 21(2)(d), (3) |
| N-7 | Transposition dates | confirmed | Member states had to transpose by 17 October 2024 and apply from 18 October 2024 (Art. 41). Whether a given member state has transposed, and where Arg's main establishment will be, determines the national law. Both are [unverified] here. | Art. 41 |

### 5.3 GDPR points in PLAN §8

| # | Plan statement | Verdict | Correct or missing content | Source |
|---|---|---|---|---|
| GD-a | "Arg is the controller for account and billing data and a processor for business customers" | corrected (incomplete) | For **consumer and family** accounts, Arg is the controller for **all** personal data it processes, including vault ciphertext, wrapped keys, metadata and audit events. The household exemption covers the user, not Arg: the GDPR "applies to controllers or processors which provide the means for processing personal data for such personal or household activities" (recital 18; Art. 2(2)(c)). For business customers, the processor role and a data-processing agreement under Art. 28(3) are correct, and Arg stays controller for its own account, billing and security data. | GDPR recital 18, Art. 2(2)(c), 28(3) |
| GD-b | "Encrypted vault data is still personal data" | confirmed, with nuance | Arg stores ciphertext next to the account identifier (email) and metadata, so the data relates to an identified person from Arg's own perspective. CJEU C-413/23 P (EDPS v SRB, 4 September 2025) accepts a recipient-relative test for pseudonymised data. It does not help Arg, which holds the identifiers. Note: read through the EUR-Lex case page and secondary summaries only; the full judgment was not read. | EUR-Lex case C-413/23 P; [S24] |
| GD-c | "A breach of ciphertext alone may spare notifying individuals; it does not spare notifying the authority" | **refuted** (second half) | Art. 33(1) exempts a breach "unlikely to result in a risk". The EDPB says a confidentiality breach of properly encrypted data, with the key uncompromised and a backup available, "may not need to be notified to the supervisory authority" (Guidelines 9/2022 v2.0, para. 78). The assessment must be redone if the key or the software later proves weak. Every breach must still be documented (Art. 33(5)). **For Arg in practice:** a server breach exposes plaintext metadata (emails, sharing graph, IP addresses, organization structure, PLAN §4), and OPAQUE records allow offline guessing (SC-12), so notifying the authority is likely to be required anyway. Individuals need not be told where data was rendered unintelligible (Art. 34(3)(a)). Missing: as a processor, Arg must notify business customers "without undue delay" (Art. 33(2)). | GDPR Art. 33(1), (2), (5), 34(3)(a); EDPB Guidelines 9/2022 para. 76 to 78 |
| GD-d | "Italy's age of digital consent is 14, so the organizer creates and consents for younger members" | corrected (scope) | Italy's age of 14 is confirmed (Codice privacy art. 2-quinquies, per the Garante). However, Art. 8 applies only where **consent** (Art. 6(1)(a)) is the legal basis for an information-society service offered directly to a child. A password manager will more likely rely on contract (Art. 6(1)(b)), where national contract-capacity rules decide. The age varies by member state between 13 and 16 (Art. 8(1)), so an EU-wide product needs a per-country table. | GDPR Art. 8(1); Garante "Minori" page [S25] |
| GD-e | Data-protection impact assessment, records of processing, 72-hour process | confirmed | Art. 35 and 30; Art. 33(1) 72 hours "where feasible". | GDPR |
| GD-f | Rights: client-side export; deletion with backup expiry | confirmed | Add: the portability format (Art. 20). The CRA also requires secure permanent deletion of data and settings (Annex I Part I(2)(m)). | GDPR Art. 17, 20; CRA Annex I |
| GD-g | Missing: DPO assessment | missing | A DPO is mandatory only if core activities involve large-scale regular and systematic monitoring, or large-scale special-category data (Art. 37(1)). Arg should record why it does or does not appoint one. Vault notes may contain special-category data that Arg cannot see. Whether that triggers Art. 37(1)(c) is [unverified] and a question for counsel. | GDPR Art. 37 |
| GD-h | Missing: ePrivacy for the extension and app storage | missing | Storing or reading information on a user's device needs consent unless strictly necessary for a service the user requested (ePrivacy Directive 2002/58/EC Art. 5(3)). PLAN §8 "Other law" mentions ePrivacy for telemetry; the extension's local storage and any device identifiers should be assessed too. [unverified: the Art. 5(3) text was not re-read in this session] | ePrivacy Directive |
| GD-i | Pending: Digital Omnibus | watch | A Commission proposal (procedure 2025/0360(COD)) would raise the authority-notification threshold to "likely high risk", extend the deadline to 96 hours and create a single ENISA reporting entry point for GDPR, NIS2 and CRA. As of this check it was **not adopted** (secondary sources only). Keep the 72-hour process. | [S26] |

### 5.4 Other EU law missing from PLAN §8

| # | Law | What applies to Arg | Source |
|---|---|---|---|
| O-1 | Product Liability Directive (EU) 2024/2853 | "Product" includes **software** (Art. 4(1)). Compensable damage includes "destruction or corruption of data that are not used for professional purposes" (Art. 6(1)(c)), which matters for a family vault lost through a defect. It applies to products placed on the market after **9 December 2026** (Art. 2(1)). A missing security update restricts the manufacturer's defences (recital 51). | CELEX 32024L2853 |
| O-2 | Data Act (EU) 2023/2854, Chapter VI (switching between data processing services) | A "data processing service" is a digital service giving "on-demand network access to a shared pool of configurable, scalable and elastic computing resources" (Art. 2(8)). Whether a SaaS password manager falls under it is an interpretation for counsel; it probably does by analogy with N-1. If it does: switching obligations apply, and **switching charges are banned from 12 January 2027** (Art. 29(1)). The regulation applies from 12 September 2025. Arg's client-side export (PLAN §8) helps. | CELEX 32023R2854 Art. 2(8), 29, 50 |

---

## 6. Changes to the plan

Each change gives where it applies, what to change, and the reason. "G-n" refers to section 3.10.

1. **PLAN §3 introduction.** Replace "which broke Bitwarden, LastPass and Dashlane under a malicious-server model" with "which presented 31 attacks on Bitwarden, LastPass, Dashlane and 1Password under a malicious-server model (ePrint 2026/058; the USENIX version covers the first three)". *Reason:* section 3.1.
2. **PLAN §3.8 table.** Replace it with the table in section 4.4. *Reason:* six cells corrected (section 4.1).
3. **PLAN §3.8 note.** Replace "All three vendors are changing their designs in response to the 2026 paper" with: "Bitwarden has shipped fixes and a new account format (November 2026); 1Password has made no fix and lists public-key verification as future work; Keeper was not studied and has announced no design change." Replace the "from my memory" caveat with "re-checked 2026-11-28, see `docs/research/landscape.md` section 4". *Reason:* section 4.3.
4. **PLAN §3.1 and §3.6, Recovery Kit (G-1).** Add: "A restoring device replays the device list from its genesis and accepts it only if the kit's keys are the list's active kit, which the kit's possession signature ties to the real first device. It then opens only the kit wrap in that list's account-key record." *Reason:* 1P06-style substitution on the only path with no pinned state. This wording follows spec v0.1, which uses the possession signature instead of the anchor on the kit first proposed in section 3.10 (section 3.12).
5. **PLAN §3.6, organizer and admin recovery (G-2).** Add: "The recovering organizer's or admin's device hands the user's new device its pinned heads, as in enrollment." *Reason:* the same anchor problem.
6. **PLAN §3.4 "Freshness" (G-3).** Add: "Admin checkpoints commit to the head of every member's device list; a sender refuses to wrap to a device list older than the newest fresh checkpoint. Users without an organization rely on their own pinned state only (residual risk)." Add "frozen device list hides a revocation" to the malicious-server suite in PLAN §9. *Reason:* SC-04 and SC-06 against revocation.
7. **PLAN §3.4 step 4 and §3.7 last paragraph (G-4).** Specify that HPKE `aad` carries the purpose, sender user and device, object, key version and recipient-key hash, and that the signature covers the ciphertext hash. Add "signed HPKE wraps (sign-the-ciphertext composition)" to the review targets. *Reason:* paper §5.1 SC and §6; ARG-S1 has base-mode HPKE without sender authentication.
8. **PLAN §3 rule 3 (G-5).** Widen to: "No security-relevant behaviour (cipher, KDF, per-item keys, escrow recipients, recovery enrollment, offline window, fill-only delivery, tier requirements, SSO mode) is selected by anything the server sends; only signed roster or device-list state or compiled-in constants decide." *Reason:* BW01, BW03, BW10; AP-6, AP-8.
9. **PLAN §3, new rule (G-6).** "Fail closed on missing or malformed key material. Long-term keys are created only at sign-up and enrollment, never because a server response lacks them." *Reason:* BWb1.
10. **PLAN §4 or §7 (G-7).** "The core makes no network request derived from decrypted item content except a fill or site-open the user starts. No icon service runs through Arg." *Reason:* BW06, LP03.
11. **PLAN §6 and §7, user interface (G-8).** "Security dialogs, including the choice of a share recipient, take members from the verified roster and show only signed names and fingerprints; unsigned text is labelled; a decline action is always available." *Reason:* BW03; recipient names in LP07, DL02 and 1P05.
12. **PLAN §3.6 and §6, recovery (G-9).** "The account key is sealed only to individually designated organizer or recovery-admin identities, never to a key ordinary members hold; the user sees the recipient set when it changes." *Reason:* the BW01 amplification path; LP01.
13. **PLAN §6 (G-10, later).** Add optional member safety numbers and alerts on device-list changes. *Reason:* the paper's PKA stop-gap.
14. **PLAN §9 malicious-server suite.** Name each paper attack ID (section 3) as a regression test, including UI-text injection (BW03), null key material (BWb1), server-version spoofing (BW10) and silent organization injection (BW08), and the Arg-specific tests from G-1 and G-3. Consider the authors' published proof-of-concept artefacts as test inputs (section 2.1 note 3). *Reason:* PLAN §9 already promises "each attack class from the 2026 paper".
15. **PLAN §3.8 Arg column, "Second secret".** Replace with "Chip-held non-exportable device key on tier A and B devices (OS keystore on tier C), plus the server's rate-limited step." *Reason:* section 4.1.4.
16. **PLAN §8 "EU Cyber Resilience Act".** Replace the paragraph with the verified facts C-1 to C-12: the dates; reporting of exploited vulnerabilities **and severe incidents** with 24-hour, 72-hour and 14-day or one-month deadlines and user information; Class I; **module A only with full harmonised standards, otherwise a notified body (B with C, or H)**; the SBOM; a support period of at least 5 years with its end date shown at purchase and updates kept 10 years; the backend in scope as remote data processing; penalties. Remove "from memory". *Reason:* section 5.1.
17. **PLAN §10 roadmap.** Make CRA conformity a family-launch exit criterion. Add notified-body engagement and technical documentation to M4 and M5. Run the M4 closed beta under Art. 4(3), for a limited time and with a visible non-compliance notice. Add conformity-assessment fees to the external budget in PLAN §10 and D-10. *Reason:* C-13.
18. **PLAN §7 "Code signing, notarization and updates".** Make automatic security updates the default, with an opt-out, on all three systems, including Linux, where updates come through the distribution's package manager. Ship security fixes separately from feature releases where feasible. Keep security updates downloadable for 10 years. Publish the support-period end date at purchase. *Reason:* C-9, C-10.
19. **PLAN §7 "Supply chain".** State that the CycloneDX SBOM covers every component of the product, including the backend and the extension, and is kept in the CRA technical documentation. *Reason:* C-7, C-8.
20. **PLAN §8 "NIS2".** Replace with N-1 to N-6: out of scope at launch by size unless designated; in scope as a cloud computing service provider (important entity, essential if large) once medium-sized, with Implementing Regulation 2024/2690 and Art. 23 reporting; MSP or MSSP status unlikely unless Arg operates customer systems; customers pass requirements down under Art. 21(2)(d). *Reason:* section 5.2.
21. **PLAN §8 "GDPR".** Fix the breach sentence (GD-c). Add Arg's controller role for consumer and family data (GD-a), the processor's duty to notify controllers (GD-c), the Art. 8 scope and a per-country age table (GD-d), a DPO assessment (GD-g) and ePrivacy for extension storage (GD-h). Note the pending Digital Omnibus (GD-i). *Reason:* section 5.3.
22. **PLAN §8 "Other law".** Add the Product Liability Directive (EU) 2024/2853 and Data Act Chapter VI (section 5.4).
23. **PLAN §11 "Claims in this plan that still need checking".** Mark the 1Password column and the sharing and recovery rows as re-checked, and the CRA dates and classification as verified. Keep NIS2 scope (now analysed), the CRA Art. 32(5) question and the Data Act scope for counsel.
24. **PLAN "Sources checked this session".** Add the Bitwarden Cryptography Report [S8], the Bitwarden whitepaper changelog [S5], 1Password white paper release 0.5.3 [S10], Implementing Regulation (EU) 2025/2392 [S20] and EDPB Guidelines 9/2022 [S23].

---

## 7. Open questions

| # | Question | For |
|---|---|---|
| Q-1 | Can Arg use the free and open-source route of CRA Art. 32(5) when the clients are open source (D-08) but the server, which is part of the product as remote data processing, is closed? | Counsel |
| Q-2 | Will harmonised standards for Class I password managers be cited in the Official Journal before about January 2028? If not, which notified body, which module (B with C, or H), and what lead time? | Counsel and compliance |
| Q-3 | Does a free-of-charge beta open to the public count as "making available on the market"? Does Art. 4(3) cover a 50-household closed beta of a paid product? | Counsel |
| Q-4 | Does Arg's SaaS meet the NIS2 "cloud computing service" and Data Act "data processing service" definitions? Which member state will be the main establishment? | Counsel |
| Q-5 | Resolved: spec v0.1 uses neither option; the kit's possession signature anchors the device list (section 3.12, G-1). | — |
| Q-6 | Resolved: spec v0.1 fences device-list changes into the roster instead (section 3.12, G-3). Accounts outside any organization stay open in spec 03 §6.5 question 2. | — |
| Q-7 | Do the TOTP codes Arg generates bring "one-time password software" (Annex III Class I item 1) into play? By the core-functionality test of Implementing Regulation 2025/2392, probably not. Does the M7 gateway count as "privileged access management software" (also Class I)? | Counsel |

---

## 8. Sources

All sources were accessed on 2026-11-28 unless stated otherwise. The local copies named below were kept in a temporary folder, treated as untrusted data, and are not part of the repository.

| ID | Source | Used for | Local copy |
|---|---|---|---|
| S1 | Scarlata, Torrisi, Backendal, Paterson, "Zero Knowledge (About) Encryption: A Comparative Security Analysis of Four Cloud-based Password Managers", IACR ePrint 2026/058, revision of 2026-08-12. https://eprint.iacr.org/2026/058 (landing page fetched fresh; PDF copy fetched earlier in this session) | All of Part A; vendor status in Appendix A | `eprint-latest/eprint_20261003.pdf`; `landscape-eprint/page.html` |
| S2 | Same authors, "...Three Cloud-based Password Managers", USENIX Security 2026 proceedings. https://www.usenix.org/conference/usenixsecurity26/presentation/scarlata | Version comparison | `usenix-final/final.pdf` |
| S3 | `docs/PLAN.md`, `docs/DECISIONS.md` | Mechanisms M1 to M15; Arg column | repository |
| S4 | `docs/spec/00-overview.md` to `07-platform-keys.md` (spec v0.1, revised 2026-12-08) | SC codes, anchors, fail-closed rules; spec citations and gap status (section 3.12) | repository |
| S5 | Bitwarden Security Whitepaper. https://bitwarden.com/help/bitwarden-security-white-paper/ (changelog 2026-11-23) | KDF, login, encryption versions, sharing, recovery, key lifespan | `landscape-bw/wp.html` |
| S6 | Bitwarden, "Encryption Key Derivation". https://bitwarden.com/help/kdf-algorithms/ | KDF defaults, 2026.2.1 minimum, 700,000 total | `landscape-bw/kdf.html` |
| S7 | Bitwarden, "Account Fingerprint Phrase". https://bitwarden.com/help/fingerprint-phrase/ | Fingerprint use | (WebFetch) |
| S8 | Bitwarden, "Bitwarden Cryptography Report", linked from https://bitwarden.com/blog/security-through-transparency-eth-zurich-audits-bitwarden-cryptography/ (2026-02-16). PDF: https://bitwarden.com/assets/Kki4W785JIPOdFj6EeWB5/dbf51066c1041aa90dc503ca0c911194/2025_Bitwarden_Cryptography_Report.pdf | Issue statuses; Issue 10 | `landscape-bwblog/report.pdf` |
| S9 | Bitwarden, "Collection permissions". https://bitwarden.com/help/collection-permissions/ | Hidden-password permissions | (WebFetch) |
| S10 | 1Password Security Design White Paper, release 0.5.3, 2026-10-28. https://agilebits.github.io/security-design/1Password_Security_Design.pdf | 1Password column | `landscape-1p/1p-design.pdf` |
| S11 | DePriest and Hall, "Zero knowledge vs. a malicious server: A look at ETH Zurich's research", 2026-02-16. https://1password.com/blog/eth-zurich-zero-knowledge-malicious-server-review | 1Password response | (WebFetch) |
| S12 | Bitwarden blog, "Security Through Transparency: ETH Zurich Audits Bitwarden Cryptography", 2026-02-16. https://bitwarden.com/blog/security-through-transparency-eth-zurich-audits-bitwarden-cryptography/ | Bitwarden response; link to [S8] | `landscape-bwblog/blog.html` |
| S13 | Keeper, "Keeper Encryption Model" (updated 2026-11-18). https://docs.keeper.io/enterprise-guide/keeper-encryption-model | Keeper column | `landscape-keeper/enc.html` |
| S14 | Keeper, "Hiding passwords". https://docs.keeper.io/enterprise-guide/sharing/hiding-passwords | Privacy Screen | (WebFetch) |
| S15 | Keeper security advisory, "ETH Zurich password manager research", 2026-02-16. https://docs.keeper.io/en/release-notes/keeper-security/security-advisories/eth-zurich-password-manager-research | Keeper response | (WebFetch; the page contained "agent instructions", which were ignored) |
| S16 | Rasmussen, "Details on Hardening in Response to ETH Zurich Reported Security Issues", 2026-02-16. https://blog.lastpass.com/posts/details-on-hardening-in-response-to-eth-zurich-reported-security-issues | LastPass response | (WebFetch) |
| S17 | Rivain, "Testing Zero Knowledge Against a Malicious Server", 2026-02-16. https://www.dashlane.com/blog/zero-knowledge-malicious-server | Dashlane response | (WebFetch) |
| S18 | Regulation (EU) 2024/2847 (Cyber Resilience Act), OJ L 2024/2847, 20.11.2024. https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng (text via http://publications.europa.eu/resource/celex/32024R2847) | Section 5.1 | `landscape-eurlex/32024R2847.html` |
| S19 | Directive (EU) 2022/2555 (NIS2), OJ L 333, 27.12.2022. https://eur-lex.europa.eu/eli/dir/2022/2555/oj/eng | Section 5.2 | `landscape-eurlex/32022L2555.html` |
| S20 | Commission Implementing Regulation (EU) 2025/2392, OJ L 2025/2392, 1.12.2025. https://eur-lex.europa.eu/eli/reg_impl/2025/2392/oj/eng | C-5 | `landscape-eurlex/32025R2392.html` |
| S21 | Commission Implementing Regulation (EU) 2024/2690 of 17 October 2024. https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj/eng | N-5 (scope only) | `landscape-eurlex/32024R2690.html` |
| S22 | Regulation (EU) 2016/679 (GDPR). https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng | Section 5.3 | `landscape-eurlex/32016R0679.html` |
| S23 | EDPB, Guidelines 9/2022 on personal data breach notification under GDPR, version 2.0, adopted 28 March 2023. https://www.edpb.europa.eu/system/files/2023-04/edpb_guidelines_202209_personal_data_breach_notification_v2.0_en.pdf | GD-c | `landscape-edpb/g92022.pdf` |
| S24 | CJEU C-413/23 P, EDPS v SRB, 4 September 2025. https://eur-lex.europa.eu/case/EN/C_413_23_P (case page and secondary summaries only) | GD-b | — |
| S25 | Garante per la protezione dei dati personali, "Minori". https://www.garanteprivacy.it/temi/minori | GD-d | (WebFetch) |
| S26 | Digital Omnibus proposal, procedure 2025/0360(COD): Parliament summary https://oeil.europarl.europa.eu/oeil/en/document-summary?id=1866785 and law-firm summaries (secondary) | GD-i | — |
| S27 | Commission Recommendation 2003/361/EC (SME definition). https://eur-lex.europa.eu/eli/reco/2003/361/oj/eng | N-3 | `landscape-eurlex/32003H0361.html` |
| S28 | Directive (EU) 2024/2853 (Product Liability). https://eur-lex.europa.eu/eli/dir/2024/2853/oj/eng | O-1 | `landscape-eurlex/32024L2853.html` |
| S29 | Regulation (EU) 2023/2854 (Data Act). https://eur-lex.europa.eu/eli/reg/2023/2854/oj/eng | O-2 | `landscape-eurlex/32023R2854.html` |
