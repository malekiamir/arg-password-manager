# Arg threat model

| Field | Value |
|---|---|
| Milestone | M0, feasibility and specification |
| Status | Draft v0.13 for the external design review: v0.12 with the decisions for family sharing: device-bound keys that stay shut while Arg is locked (T-END-02), a log that one member can no longer stop (T-INS-08), a stolen invite (new T-INS-09), and a deletion that leaves no wrapped key (RR-03; spec v0.13). v0.12 is v0.11 with what the security review of the extension found (T-EXT-02, T-EXT-06; spec v0.12) and the answer on checking an extension that a store delivered (T-SUP-04). v0.11 is v0.10 with the caller check on every system (T-EXT-01, T-EXT-05) and how Arg on Linux learns of a locked screen (T-DEV-04; spec v0.11). v0.10 is v0.9 with names for devices (T-DEV-07), an idle lock that counts use of the whole computer (T-DEV-04) and one Arg at a time (T-EXT-07; spec v0.10). v0.9 is v0.8 with the rule that the extension's popup works only from its button (T-EXT-02; spec v0.9). v0.8 is v0.7 with typed logins that wait for the user (T-EXT-02, T-EXT-06; spec v0.8). v0.7 is v0.6 with the caller check as built on macOS (T-EXT-01, T-EXT-05; spec v0.7). v0.6 is v0.5 with the limit on changes through the channel (T-EXT-06; spec v0.6). v0.5 added the browser extension channel (spec v0.5, file 08). v0.4 added the vault pin and false fork evidence (spec v0.4). v0.3 added the local cache of M-08 and the M2 design decisions (`docs/DECISIONS.md`); v0.2 applied the M0 review decisions (P-01 to P-15) |
| Date | 2026-12-28 (v0.7: 2026-12-26; v0.5 and v0.6: 2026-12-25; v0.4: 2026-12-24; v0.3: 2026-12-13; v0.2: 2026-12-09; v0.1: 2026-11-28) |
| Ground truth | `docs/PLAN.md` (accepted 2026-11-26) and `docs/DECISIONS.md` (cipher suite ARG-S1) |
| Expands | PLAN.md section 2 |
| Cite as | "THREAT_MODEL.md section N.N", or by identifier (for example T-SRV-04, RR-08) |

This is the threat model reviewers and engineers work from. It expands plan section 2 and says where each mitigation is specified and tested. Where it disagrees with PLAN.md or DECISIONS.md, those win, and section 11 lists the disagreement.

## 0. Conventions

### 0.1 Terms

| Term | Meaning |
|---|---|
| STRIDE | Six threat categories: **S**poofing (pretending to be another party), **T**ampering (changing data or code), **R**epudiation (denying an action), **I**nformation disclosure, **D**enial of service, **E**levation of privilege |
| Element | A process, data store, external entity or data flow in the diagram of section 1.2 |
| Trust boundary (TB) | A line where data passes between parties that trust each other differently (section 4) |
| Residual risk | What remains after mitigation and is accepted (section 9.2) |
| Pinned head | The newest entry of a signed log that a client has verified from the log's first entry and stored (00 §8.3) |
| Freshness | Assurance that served state is current, not only authentic |
| Tier | A device's assurance level: A hardware and attested, B hardware and unattested, C software (plan "Hard limits") |
| Grant | A signed statement giving a recipient view, edit or fill-only access to an item or vault (04 §2.2) |
| Designee | An organizer or recovery admin to whom a user's account key is sealed for recovery |
| `W` | Offline window for local unlock; 14 days by default (D-03) |
| `M` | Maximum checkpoint age; 7 days for families, 72 hours for businesses by default (03 §2.4) |

### 0.2 Identifiers

| Prefix | Meaning | Section |
|---|---|---|
| A-nn | Asset | 2 |
| ADV-nn | Adversary profile | 3 |
| TB-n | Trust boundary | 4 |
| T-AREA-nn | Threat. T-SRV-01 to T-SRV-12 match server capabilities SC-01 to SC-12 of 00 §12 one to one | 5 |
| AB-F*n*, AB-B*n* | Family and business abuse cases | 7 |
| L-nn | Limit of requirements 3 and 4 | 8 |
| AS-nn, RR-nn | Assumption, residual risk | 9 |
| G-n | Gap in landscape.md §3.10 | 6 |

### 0.3 Documents cited

"03 §3.7" means `docs/spec/03-logs.md` section 3.7. Spec files 00 to 08 are cited by section, so "07 §3.9" means `docs/spec/07-platform-keys.md` section 3.9. Rows that cite `07-platform-keys.md` by file name, or as "07" without a section, mean the whole file. Research notes in `docs/research/` are cited by file name.

### 0.4 Verification codes

Codes V-* are the test layers of plan section 9. Codes X-* are checks that the plan names only as milestone exits (plan section 10) or in section 7; section 11 proposes adding them to section 9.

| Code | Test | Source |
|---|---|---|
| V-KAT | Known-answer vectors (RFC 9180, 9106, 9807, Wycheproof) and negative tests: any change to context, key version or signature fails | Plan §9 |
| V-PROP | Property tests (round trips, log-chain invariants) | Plan §9 |
| V-INT | Multi-device integration, cross-OS seal and open matrix, hardware lab | Plan §9 |
| V-MAL | Malicious-server suite: substitution, injection, rollback, freeze, fork, swap, withheld revocation; every ETH attack as a regression test | Plan §9 |
| V-COPY | Copy-the-files test, including a VM clone without the virtual TPM's state. A clone that carries that state is the same device and outside this test; the counter and own-signature checks detect it (T-DEV-06; P-13 (a)) | Plan §9 |
| V-FUZZ | `cargo-fuzz` on every parser | Plan §9 |
| V-SAST | Clippy, `cargo-geiger`, Miri, sanitizers, Semgrep, CodeQL | Plan §9 |
| V-EXT | Extension clickjacking and frame tests; top-sites fill corpus | Plan §9 |
| V-FORM | ProVerif or Tamarin models | Plan §9 |
| V-REV | Independent cryptography review (design after M0, code after M4) | Plan §9 |
| V-PEN | Penetration tests | Plan §9 |
| X-DISK | No plaintext reaches disk | M1 exit |
| X-REVOKE | Revocation takes effect within seconds online | M2 exit |
| X-DRILL | Recovery drill on each OS; restore-from-backup drill | M2, M5 exits |
| X-REPRO | A third party reproduces the build | M5 exit, plan §7 |
| X-OFFB | Offboarding drill yields a complete rotation list | M6 exit |

## 1. System overview

### 1.1 Elements

| ID | Element | Kind | Trust |
|---|---|---|---|
| E1 | User at the keyboard | External entity | Trusted for their own data only |
| E2 | Websites and apps: page DOM and scripts | External entity | Hostile |
| E3 | Other members' Arg devices | External entity | Trusted only as far as the signed roster grants |
| E4 | Identity provider: SSO and SCIM (business, M6) | External entity | Proposes; never decides |
| E5 | Build pipeline and release signers | External entity | Trusted under a signing threshold |
| P1 | Arg core (Rust): keys, crypto, vault, sync, policy | Process | Trusted |
| P2 | Desktop UI (Tauri webview); CLI later | Process | Untrusted, presentation only |
| P3 | Security chip: TPM 2.0 or Secure Enclave; OS keystore at tier C | Process | Trusted to keep keys non-exportable (tiers A, B) |
| P4 | Browser extension: service worker, popup and content scripts; the helper `arg-host` that the browser starts for it | Process | Holds one channel key (08 §2.8) and no key that opens the vault. The helper is trusted with nothing |
| P5a–P5f | Arg cloud: Edge and Auth, Directory, Vault sync, Organization and policy, Audit, Notifications | Process | Untrusted for confidentiality and key authenticity; relied on for availability |
| P6 | Customer gateway (M7) | Process | Trusted by its customer only |
| D1 | Local cache (SQLite with every value sealed under the cache key, M-08) | Data store | Protected by a key wrapped like the account key |
| D2 | Local-unlock record and chip key blobs | Data store | Protected by chip and Argon2id |
| D3 | OS clipboard | Data store | Shared with every application |
| D4 | PostgreSQL | Data store | Ciphertext and metadata |
| D5 | KMS or HSM: OPRF seed, OPAQUE server key, enumeration key | Data store | Server-side secrets only |
| D6 | Update repository: TUF metadata and releases | Data store | Verified by clients |

### 1.2 Data-flow diagram

Subgraphs labelled TB-n are trust boundaries. TB-6 (members and non-members) is logical: it is enforced by signed rosters, not by a network line.

```mermaid
flowchart LR
    USER(["E1 User"])
    PEER(["E3 Other members' Arg devices"])

    subgraph DEVICE["User device, one OS account"]
        subgraph TB1["TB-1 webview, presentation only"]
            UI["P2 Desktop UI"]
        end
        CORE["P1 Arg core<br/>keys, crypto, vault, sync, policy"]
        subgraph TB5["TB-5 security chip"]
            CHIP["P3 TPM 2.0 or Secure Enclave<br/>DK_sig, DK_enc, LK"]
        end
        CACHE[("D1 Local cache<br/>SQLite, sealed values")]
        LUR[("D2 Local-unlock record<br/>chip key blobs")]
        CLIP[("D3 OS clipboard")]
        subgraph TB2["TB-2 browser"]
            EXT["P4 Extension<br/>service worker, content scripts"]
            subgraph TB3["TB-3 web page, hostile"]
                PAGE["E2 Website DOM and scripts"]
            end
        end
    end

    subgraph TB4["TB-4 Arg cloud, untrusted for confidentiality and key authenticity"]
        EDGE["P5a Edge and Auth<br/>TLS 1.3, OPAQUE, rate limits"]
        DIR["P5b Directory<br/>device lists, rosters, wraps, grants"]
        SYNC["P5c Vault sync<br/>signed vault logs"]
        ORG["P5d Organization and policy"]
        AUD["P5e Audit log"]
        NOTIF["P5f Notifications"]
        PG[("D4 PostgreSQL")]
        KMS[("D5 KMS or HSM")]
    end

    subgraph TB7["TB-7 source to binary"]
        CI(["E5 Build pipeline and signers"])
        UPD[("D6 Update repository, TUF")]
    end

    subgraph TB8["TB-8 customer environment, business"]
        GW["P6 Gateway<br/>enrolled as a device"]
        IDP(["E4 Identity provider, TB-9"])
    end

    USER -->|"master password, gestures, approvals"| UI
    UI <-->|"allow-listed commands, minimum data"| CORE
    CORE <-->|"sign, key agreement, unseal"| CHIP
    CORE <-->|"ciphertext"| CACHE
    CORE <-->|"sealed record"| LUR
    CORE -->|"copied password, cleared after 30 s"| CLIP
    EXT <-->|"native messaging, Noise channel, one item"| CORE
    EXT -->|"fill on gesture, exact origin"| PAGE
    CORE <-->|"OPAQUE, signed requests, statements, ciphertext"| EDGE
    EDGE --> DIR
    EDGE --> SYNC
    EDGE --> ORG
    EDGE --> AUD
    EDGE --> KMS
    DIR --> PG
    SYNC --> PG
    ORG --> PG
    AUD --> PG
    ORG --> NOTIF
    NOTIF -->|"alerts, no secrets"| USER
    PEER <-->|"same protocol, TB-6 checked against signed roster"| EDGE
    USER -.->|"invite token or QR, out of band"| PEER
    CI -->|"threshold-signed releases"| UPD
    UPD -->|"verified before install"| CORE
    GW <-->|"same protocol as any device"| EDGE
    GW -->|"injects credential"| PAGE
    IDP -->|"SSO, SCIM proposals"| ORG
```

### 1.3 Principal flows

1. **Sign-up:** chip keys, OPAQUE registration, `AK_1`, Recovery Kit, device-list genesis (01 §3.1; 06 §3.1).
2. **Online unlock:** OPAQUE plus a device signature gives `KEK_mp`; the chip opens the device wrap; `UEK_n` confirms the key (02 §3.2; 01 §3.2).
3. **Local unlock:** within `W`, a chip-gated record plus local Argon2id (02 §3.8–3.9; 07-platform-keys.md).
4. **Enrollment:** pending session, approval by full-hash QR or commit-then-reveal code, hand-over of pinned heads (02 §3.3; 06 §3.4).
5. **Sharing:** verify roster and recipient list, check freshness, seal with HPKE, sign (plan §3.4; 03 §3.7.4; 04 §3.3, §3.5).
6. **Fill:** one item per gesture over the Noise channel, filled on the exact origin (plan §7).
7. **Sync:** pull vault-log entries after the pinned head; push signed writes (05 §3.5, §3.6).
8. **Revocation:** remove, delete wraps, re-register, rotate keys, queue credentials (plan §3.5; 01 §3.6).
9. **Recovery:** Recovery Kit, designee, emergency access later (01 §3.7–3.8; 03 §3.2.1).
10. **Update:** TUF-verified install (plan §7).

## 2. Assets

Properties: C confidentiality, I integrity, A availability, F freshness, Au authenticity.

| ID | Asset | Examples | Needs | Owner |
|---|---|---|---|---|
| A-01 | Vault secrets | Passwords, TOTP seeds, notes; passkeys later | C, I, A | Item owner (user or organization) |
| A-02 | Item metadata inside records | Titles, URLs, tags, flags | C, I | Item owner |
| A-03 | Master password | Typed text | C | User |
| A-04 | Password-derived keys | `export_key`, `KEK_mp` | C | User |
| A-05 | Account keys | `AK_n`, `AWK_n`, `UEK_n` private keys | C, I | User |
| A-06 | Vault and item keys; group keys | `VK_v`, `IK` | C, I | Vault owner or organization |
| A-07 | Device keys | `DK_sig`, `DK_enc`, `LK`, `BK` | C (non-export), I, A | Device's user |
| A-08 | Recovery material | Recovery Kit secret, designee wraps | C, A | User |
| A-09 | Device lists | Devices, generations, kit slot, designations | I, Au, F, A | User |
| A-10 | Rosters | Members, roles, groups, policies, designees, invites | I, Au, F | Organization (organizer or owners) |
| A-11 | Grants and key wraps | Signed wraps, permissions, expiry | I, Au, F | Granting member |
| A-12 | Vault logs | Writes, heads, item history | I, Au, F, A | Vault owner and managers |
| A-13 | Metadata | Sharing graph, sizes, timing, IP addresses, emails, attestation identifiers | C (best effort) | Users; Arg as controller or processor |
| A-14 | Local state | Cache, local-unlock record, pinned heads, counters | C, I, A | User |
| A-15 | Server-side secrets | OPRF seed, OPAQUE server key pair | C, I | Arg |
| A-16 | Sessions | `session_key`, `request_key`, nonces | C, I | Device and Arg |
| A-17 | Audit log | Completeness and order | I, Au, A | Organization; operated by Arg |
| A-18 | Release channel | Signing keys, pipeline, TUF metadata, extension store accounts | I, Au, F | Arg |
| A-19 | Access to the user's own accounts | Being able to log in to things | A | User |
| A-20 | Invite secrets, enrollment codes | 128-bit invite secret, QR hash | C until used, I | Inviter or approver |
| A-21 | Credentials held by a gateway | Brokered passwords and TOTP seeds | C | Customer |

## 3. Adversaries

### 3.1 Profiles

| ID | Adversary | Capabilities | Goals | Arg promises |
|---|---|---|---|---|
| ADV-01 | External network attacker | Observe and modify traffic; guess passwords online; replay | Read vaults, take over accounts, lock users out | Learns nothing; guessing is rate-limited and needs an enrolled device |
| ADV-02 | Compromised server, rogue Arg employee, legal demand | SC-01 to SC-12 (00 §12); suppress or forge notifications; compel metadata; pressure release signers | Read vaults, plant data, track users | No plaintext; substitution and rollback detected; a guessed password opens nothing without a device key. Can deny service and see metadata. A compelled signed update is RR-04 |
| ADV-03 | Malicious insider (section 3.2) | Legitimate access; admins change membership | Read beyond grants, keep access after removal | Sees only what was granted; admin actions signed, visible, logged |
| ADV-04 | Curious recipient | Full control of their own enrolled device | Obtain a shared secret | View: no protection intended. Fill-only: deterrent. Brokered and device passkey: cannot obtain it |
| ADV-05 | Thief, device locked or off | Disk access; local guessing; physical chip attacks | Unlock the vault | Needs the master password, with guesses limited by the server or the chip |
| ADV-06 | Thief, device unlocked or running | Everything on screen; the OS biometric if they are enrolled on it | Read, add a device, lock the owner out | Full access until auto-lock |
| ADV-07 | Compromised endpoint | Code as the user or as administrator | Steal keys and secrets | Hardware keys stop key theft, not key use |
| ADV-08 | Hostile website or extension | Phishing, clickjacking, scripts, messages to the extension | Obtain filled credentials | No fill off-origin or without a gesture; no interactive Arg UI in the page |
| ADV-09 | Supply-chain attacker | Poison a dependency, the pipeline, an update or a store listing | Ship code that leaks keys | Pinning, reproducible builds, quorum-signed releases |
| ADV-10 | Compromised identity provider or SCIM channel (added here) | Authenticate as any user; propose provisioning; deprovision | Join an organization, gain access | Proposals need an admin signature; the identity provider never holds keys (M6 design rule) |

### 3.2 Insider variants

| ID | Variant | Can | Cannot |
|---|---|---|---|
| ADV-03a | Family organizer acting against a member, including an ex-partner | Remove members; revoke own grants; change roles and policies; see members' devices, tiers and the activity feed; request organizer recovery (48 h, notified); keep secrets already shared | Read a personal vault without recovery; forge or extend a member's device list; become a designee without the member's own entry (03 §3.2.1) |
| ADV-03b | Family adult or restricted member (child, guest) | Use grants; attempt fill-only extraction | Change the roster (03 §3.3) |
| ADV-03c | Business admin acting alone | Invite and remove in-scope members; manage groups; set non-owner-only policies; bar or approve devices; sign checkpoints | Act on Owners, Admins or Recovery admins; set owner-only policies; recover accounts unless also Recovery admin (03 §3.3) |
| ADV-03d | Business owner acting alone | Every roster action, including owner-only policies and designees | Read personal accounts (D-12; 06 §3.3, Separate accounts); forge device lists |
| ADV-03e | Recovery admin acting alone | Open a member's account-key wrap after the server-enforced delay | Act without the member's designation; v0.1 has no cryptographic quorum (01 §3.8) |
| ADV-03f | Contractor (External) or departing employee | Use and remember what was granted; keep an offline device | Hold additive roles (03 §2.4); decrypt new data after removal |
| ADV-03g | Coercer | Force a user to unlock, share, approve a device or hand over the kit | Act without the coerced user |

## 4. Trust boundaries

TB-1 to TB-8 are plan section 2's; TB-9 is added here.

| TB | Boundary | What crosses | Controls on the crossing |
|---|---|---|---|
| TB-1 | Rust core (trusted) and UI webview | Commands; display fields; a password on explicit reveal of a viewable item; the typed master password. Never keys or fill-only secrets | Command allow-list; local bundled assets; strict CSP |
| TB-2 | Desktop app and extension | One credential per request; origin and frame claims; typed logins to save; titles and user names of the logins that match | Native-messaging allow-list of extension IDs; browser signature check where the OS allows; Noise channel with pairing, limits and a list of fills (08) |
| TB-3 | Extension and web page | Filled values; page structure; gestures | Gesture; exact origin; frame rules; isolated world; no web-accessible resources; no interactive in-page UI |
| TB-4 | Client and server | OPAQUE messages, signed statements, ciphertext, request MACs, metadata | Keys resolved from pinned state; contexts in every AEAD and HPKE call; pinned OPAQUE server key; TLS 1.3 |
| TB-5 | Process memory and chip | Digests to sign, HPKE `enc` points, sealed blobs, password-derived authorization values | Non-exportable keys; point validation before the chip; salted encrypted TPM sessions; lockout |
| TB-6 | Members and non-members | Invites, roster entries, wraps, grants | Invite MACs; roles checked at each entry's position; rotation on removal |
| TB-7 | Source code and shipped binary | Dependencies, builds, releases, TUF metadata, store packages | Pinning, reproducible builds, threshold signing, TUF |
| TB-8 | Customer gateway and Arg | Same protocol as any device; plaintext stays in the customer environment | Gateway enrolled as a device; verifies signed state; never hosted by Arg (D-06) |
| TB-9 | Identity provider and Arg (business, M6) | SSO assertions, SCIM proposals, key-binding tokens | Effect only after an admin device signs; no security state from token claims (G-5) |

## 5. STRIDE analysis

### 5.1 Coverage per element

A dash means no threat was identified for that category in this pass.

| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| P1 core | T-EXT-01, T-DEV-07 | T-END-04 | — | T-END-01, T-END-05, T-SRV-14, T-NET-06 | T-SRV-15 | T-DEV-04, T-DEV-07 |
| P2 webview | T-UI-03 | T-UI-01, T-UI-05 | — | T-UI-02, T-END-03 | — | T-UI-01, T-UI-05 |
| P3 chip | T-DEV-05, T-RCP-02 | T-DEV-06 | — | T-DEV-03 | T-DEV-03 | T-END-02 |
| P4 extension | T-EXT-01 to -05 | T-SUP-04, T-EXT-06 | — | T-WEB-03, T-EXT-06 | T-EXT-07 | T-EXT-02, T-EXT-08 |
| P5a Edge, Auth | T-NET-02, T-NET-05 | T-NET-01 | — | T-NET-04, T-SRV-12 | T-NET-03 | T-SRV-08 |
| P5b Directory | T-SRV-01, -02, -05, -17 | T-SRV-03, -04, -06, -07, -11 | T-INS-03 | T-SRV-10 | T-SRV-04 | T-SRV-13, -16, -18 |
| P5c Vault sync | T-SRV-02 | T-SRV-03, -09 | — | T-SRV-09 | T-SRV-15 | — |
| P5d–P5f Org, Audit, Notifications | T-IDP-02 | T-SRV-13 | T-INS-03 | T-SRV-10 | T-IDP-03 | T-IDP-01 |
| P6 gateway | — | — | — | T-GW-01 | — | T-GW-02 |
| D1, D2 local stores | — | T-END-04, T-DEV-06 | — | T-DEV-01, T-DEV-03 | T-END-04 | — |
| D3 clipboard | — | — | — | T-UI-04 | — | — |
| D4, D5 server stores | — | T-SRV-16 | — | T-SRV-10, -12 | T-SRV-15 | — |
| D6, E5 release | T-SUP-03 | T-SUP-01, -02, -03 | — | — | T-SUP-03 | — |
| E2 web page | T-WEB-01 | T-WEB-04 | — | T-WEB-03 | — | T-WEB-02 |
| Rosters, grants (TB-6) | T-INS-05, -09 | T-INS-06 | T-INS-03, -05 | T-INS-04, -07, T-RCP-01 | T-REC-02, T-INS-08 | T-INS-01, -02, T-RCP-03 |

### 5.2 TB-4: client and server (ADV-02)

| ID | Element | STRIDE | Threat | Mitigation | Where specified | Verification | Residual |
|---|---|---|---|---|---|---|---|
| T-SRV-01 | P5b | S | Serves a public key that is not the member's or device's (SC-01) | Keys only from signed logs resolved from pinned state; possession signatures; invite MACs; 32-byte hashes only; key confirmation of `UEK_n` | 00 §7.4 step 4; 03 §2.1, §3.9; 01 §2.3, §3.2 | V-MAL, V-KAT, V-FORM | First contact rests on AS-07 |
| T-SRV-02 | P5b | S, T | Delivers a wrap, grant, vault or statement that no member made (SC-02; 1P03, BW08) | Wraps only inside signed statements authorized at their position; verify before decrypt; vault anchors only from own creation, a verified grant or seal, or the owner's adoption rules, whose result the device pins outside its cache | 00 §7.4, §8.3 item 5, §10.1 item 3; 01 §2.7; 04 §2.5, §3.5; 05 §3.4, §3.5 step 1, §3.16 | V-MAL, V-KAT | A wrong key signed by a compromised device of the same user is caught only by key confirmation (01 §3.2 step 10) |
| T-SRV-03 | P5b, P5c | T | Serves older heads, key versions or ciphertexts (SC-03) | Pinned heads move only forward (`RolledBack`); key versions never decrease | 00 §8.3; 01 §3.9 rule 1; 03 §3.10 | V-MAL | RR-08 |
| T-SRV-04 | P5b | T, D | Freezes state to hide a removal or revocation (SC-04, G-3) | Admin checkpoints with age limit `M`; no new wraps or grants when stale; fences carry removals into rosters; sender replays the recipient's list to the newest head the roster names | 03 §3.6, §3.7 | V-MAL | Up to `M` once the removal is fenced; for as long as the server refuses the fence (03 §5.3 item 5); RR-11 |
| T-SRV-05 | P5b | S, T | Shows members different, internally consistent histories (SC-05) | Observed heads in every statement; compare-and-swap appends; fork evidence; fingerprints | 00 §8.4–8.5; 03 §3.8 | V-MAL, V-FORM | Hidden until a statement crosses the partition; RR-14 |
| T-SRV-06 | P5b, P5c | T, D | Withholds chosen objects (SC-06) | A missing entry blocks every later entry; `Pending` warning after 24 h. An item whose content is missing is hidden, reported at once and asked for again | 00 §7.4 step 7; 03 §3.4; 05 §3.5 step 5 | V-MAL | Withholding the tail is T-SRV-04 |
| T-SRV-07 | P5b, P5c | T | Reorders objects (SC-07) | `seq`, `prev` and signer counters | 00 §7.5, §8.1 | V-PROP, V-MAL | Server picks the winner of concurrent appends |
| T-SRV-08 | P5a, P5b | T, E | Downgrades suite, KDF cost, format or tier (SC-08) | Suite pinned at each genesis; parameters compiled in; no negotiation or legacy decoder; tiers derived by verifiers | 00 §3.2, §10.1; 02 §2.1; 07-platform-keys.md | V-KAT, V-MAL | None known |
| T-SRV-09 | P5c | T, I | Moves a ciphertext into another context (SC-09) | One label per purpose; AD and aad bind ids, versions, key hashes; whole-record item encryption | 00 §6; 01 §2.3–2.5; 05 §2.4 | V-KAT, V-MAL | None known |
| T-SRV-10 | P5, D4 | I | Learns who shares with whom, when and how much (SC-10) | Encrypted titles and URLs; padded sizes; minimization | 05 §2.3, §5.3; plan §4, §8 | None (accepted) | RR-03 |
| T-SRV-11 | P5b | T | Re-delivers a superseded or revoked object (SC-11) | `StatementHash` de-duplication; counters; single-use nonces | 00 §7.4 step 6; 02 §3.4 | V-MAL | None known |
| T-SRV-12 | D4, D5 | I | Guesses passwords offline from OPAQUE records (SC-12) | One Argon2id per guess; a correct guess yields `KEK_mp`, whose boxes exist only inside seals to chip keys | 02 §5.1; 01 §5.1 | V-KAT, V-COPY | Password reuse elsewhere; RR-05 |
| T-SRV-13 | P5a, P5d, P2 | S, E | Server data switches security behaviour: escrow, recovery enrollment, "repair" of missing keys, dialog text (G-5, G-6, G-8; BW01, BW03, BW10, BWb1, LP01) | Policies only from the signed roster; parameters compiled; missing key material leaves the device locked; dialogs show verified names and fingerprints | 00 §10.4; 03 §2.4, §3.11; 02 §2.9; 01 §3.2 step 12 | V-MAL | The M6 identity-provider design must keep 00 §10.4 rule 1 (T-IDP-02) |
| T-SRV-14 | P1 | I | Client sends decrypted content to the network, as in icon fetching (G-7; BW06, LP03) | No request derived from decrypted data without a user action | 00 §10.4 rule 4 | V-MAL | None known |
| T-SRV-15 | P5, D4 | D | Outage, deletion, operator lock-out | Offline cache; local unlock within `W`; client-side export (plan §8, "Rights"; 05 §3.17; 06 §3.17) | 02 §3.9; 05 §3.13, §3.17; 06 §3.17 | X-DRILL, V-INT | RR-03 |
| T-SRV-16 | D4 | E | Keeps a deleted OPAQUE record or a revoked device's wraps | New account-key generation on every removal and re-registration | 01 §3.6, §4.3; 02 §3.6–3.7 | V-MAL | Data the device already held |
| T-SRV-17 | P5b | S | Serves a forged device list or key to a recovering device (1P06 style; G-1, G-2) | Kit possession signature ties the kit to the real genesis; signed, key-confirmed generation records; designee resets need consent in two logs; own-list anchors from the kit match or from the authenticated offer and release (03 §3.10); on the designee path, anchors from the authenticated approval offer, rosters pinned by the signed `RecoveryRelease`, and key confirmation | 03 §2.1, §3.2.1, §3.10; 01 §3.7; 06 §2.3, §2.7, §3.9 | V-MAL, X-DRILL | RR-08. The designee hand-over is defined (06 §2.3, §3.9 step 7); its review stays open |
| T-SRV-18 | P5b, P5d | E | Releases designee or emergency wraps early or silently | Server-enforced delay; the signed recovery entry is visible to every device afterwards | 01 §4.2 S-3; 06 §3.9 steps 4–5, §3.12, §3.15 | V-PEN | RR-07 |

### 5.3 Network (ADV-01)

| ID | Element | STRIDE | Threat | Mitigation | Where specified | Verification | Residual |
|---|---|---|---|---|---|---|---|
| T-NET-01 | TB-4 link | I, T | Reads or modifies traffic | TLS 1.3; OPAQUE with pinned server key; request MACs from `session_key` | 02 §2.4, §5.4 | V-PEN, V-FUZZ | TLS metadata |
| T-NET-02 | P5a | S | Guesses the password online | Device signature on every login; budgets B1–B6; alerts; success gives only a pending-device session | 02 §3.3, §4.3, §4.5 | V-INT, V-PEN | Guesses within budgets |
| T-NET-03 | P5a | D | Locks a victim out by failing logins | Enrolled-device budget separate from network and new-device budgets | 02 §3.12, §4.3 | V-INT | Enrollment of a new device can be delayed |
| T-NET-04 | P5a | I | Enumerates accounts | No pre-login salt; fake ids with identical responses | 02 §4.4 | V-INT | Sign-up and deletion transitions |
| T-NET-05 | P5a | S | Intercepts registration with a mis-issued certificate | Staged registration confirmed by a second login | 02 §3.1 | V-MAL | Guessable record for that interceptor (02 §5.3 item 6) |
| T-NET-06 | P1, breached-password range service (third party) | I | The range service learns a 20-bit SHA-1 prefix of the new master password and the client's IP address at sign-up and password change | Padded responses; separate connection; never via Arg's servers or with an Arg identifier | 02 §3.1 step 1 | V-INT | Accepted |

### 5.4 Device and chip, TB-5 (ADV-05, ADV-06)

| ID | Element | STRIDE | Threat | Mitigation | Where specified | Verification | Residual |
|---|---|---|---|---|---|---|---|
| T-DEV-01 | D1, D2 | I | Copies disk, profile or VM to another machine | Two-layer account-key wrap; non-exportable chip keys; cache key wrapped like `AK` | 01 §3.1; 05 §2.10; 07-platform-keys.md | V-COPY | Tier C with login password or admin rights; Recovery Kit by design; a VM copied with its virtual TPM state is the same device, as the plan says since P-13 (a): its chip keys load, it unlocks with the master password, and it is detected only when it signs (T-DEV-06) |
| T-DEV-02 | P5a | S | Thief with a locked device guesses online | Per-device backoff, 20 failures a day; revocation ends server answers; re-registration kills old wraps | 02 §3.7, §4.3; 06 §3.5 | X-REVOKE, V-INT | Guesses before revocation |
| T-DEV-03 | D2, P3 | I, D | Thief guesses against the local-unlock record, or exhausts the TPM lockout | TPM lockout; 5-failure cap; a TBS throttle refusal is `ChipLockedOut` and does not count toward the cap (02 §3.9 step 4); window `W` with clock high-water mark; Argon2id; tier lowered when lockout is weak; device keys stay usable in lockout, with `noDA` set on device keys and their parents and clear on the sealed object (02 §2.7, §3.12) | 02 §2.7, §3.8–3.9, §3.12; 07-platform-keys.md | V-INT, including a TPM-simulator case that drives the TPM into lockout and checks that `DK_sig` signs and `DK_enc` agrees keys, also when loaded under an Arg-created parent, while the sealed object returns `TPM_RC_LOCKOUT`; V-KAT | RR-12, RR-09 |
| T-DEV-04 | P1 | E | Thief with an unlocked device adds a device or removes the owner's | Auto-lock; re-authentication before device changes; alerts to all devices | 02 §2.9, §3.11; 03 §5.2 item 2; 06 §3.5, §3.15, §5.2 item 1 | V-INT | RR-01 until auto-lock. Whoever keeps using the unlocked computer keeps Arg open, unless the user chose that only use of Arg counts (M3-04). On Linux Arg locks with the screen if the desktop tells the system or the programs of the session that it is locked, as GNOME, KDE, Cinnamon, MATE and Xfce do. With another one it locks when it has been idle |
| T-DEV-05 | P3 | S | Another person enrolled in the OS biometric, or anyone who knows the macOS login password where 07 uses `.userPresence`, unlocks a running machine with quick unlock on | Opt-in; tier A or B only; expires after `N`; memory only | 02 §3.10 | V-INT | Accepted when enabled |
| T-DEV-06 | D2, P3 | T | Restores a cloned VM or TPM state | Reused counters show as `Equivocation` when both copies sign before syncing; otherwise the own-signature check alerts | 00 §7.5; 03 §5.2 item 3; 05 §3.13 | V-INT: an M2 counter and own-signature test. Manual tests L6 and W5 (`docs/m0/manual-tests.md`) record the clone outcomes. V-COPY cannot detect a clone that carries the virtual TPM's state (`docs/m0/plan-change-proposals.md` P-13) | Detected only when the clone signs |
| T-DEV-07 | P1 | S, E | A compromised device plants a Recovery Kit or devices that outlive its removal | Kit replacement as a coverage condition (01 §3.5 rule 5); the I(T) review at removal (06 §3.5 Step 0); a fresh-password step-up for kit replacement (02 §2.5.1, `0x000A`); the kit-replaced notice (06 §3.15); a device's name never stands without its id, because any of the user's devices can choose it (05 §2.2) | 01 §3.5; 02 §2.5.1; 06 §3.5, §3.7, §3.15 | V-KAT, X-REVOKE | Devices the user keeps after review |

### 5.5 Compromised endpoint (ADV-07)

| ID | Element | STRIDE | Threat | Mitigation | Where specified | Verification | Residual |
|---|---|---|---|---|---|---|---|
| T-END-01 | P1 | I | Reads memory while unlocked | Chip keys stay in the chip; lock zeroizes | 01 §3.10 | None | RR-01 |
| T-END-02 | P3 | E | Uses `DK_enc` while Arg is locked to open device-bound grants: no password factor, and Secure Enclave blobs are not bound to the app (platforms.md §9, item 3) | The key is sealed twice: what the chip opens is a box for the account key, which exists only while Arg is unlocked (M4-04) | 04 §2.4, §3.6 | V-KAT, V-INT | RR-01 while Arg is unlocked |
| T-END-03 | P2 | I | Captures the typed master password | None beyond the OS | 02 §5.3 item 4 | None | RR-01, RR-17 |
| T-END-04 | D1 | T, D | Edits the local database | Signatures, AEAD and pinned heads re-checked on read | 00 §10.1; 05 §3.13 | V-FUZZ, V-PROP | Denial of service |
| T-END-05 | P1 | I | Recovers secrets from swap, hibernation or dumps | Locked pages; core dumps off; nothing secret logged | 01 §3.10 Z-2, Z-3 | X-DISK | Best effort |

### 5.6 TB-1: core and webview

| ID | Element | STRIDE | Threat | Mitigation | Where specified | Verification | Residual |
|---|---|---|---|---|---|---|---|
| T-UI-01 | P2 | T, E | Injected script or a poisoned UI dependency calls privileged core commands | Allow-listed commands; no command returns a key or fill-only secret; bundled assets, strict CSP | Plan §4, §5, §7; IPC spec not in v0.1 | V-SAST, V-PEN. The Tauri spike's in-webview self-test is the basis for the allow-list test; it becomes the T-UI-01 test only when it runs on the release artifact with static capability files (spikes/tauri-shell/README.md §5.1). If that design is adopted (the spike README §5.1 proposes it for M1; the user decides before the M1 desktop-UI work), the `--self-test` flag, `ui/selftest.js` in the bundle and the 127.0.0.1 probe server that runs only during `--self-test` are accepted product surface | Can reveal viewable items |
| T-UI-02 | P2 | I | Revealed text lingers in webview memory | Minimum data, only on explicit reveal | Plan §7 | None | RR-17 |
| T-UI-03 | P2 | S | Server text misleads a security dialog (BW03), or the server maps a name or email to another member's `user_id` (member-label swap) | Only verified names and fingerprints; members taken from the verified roster, names only from the signed directory; other text labelled unverified (G-8; 03 §3.11) | 00 §10.4 rule 5; 03 §3.9.2 step 5, §3.11; UI spec | V-MAL | A user may still trust text labelled unverified |
| T-UI-04 | D3 | I | Clipboard history, cloud clipboard or X11 readers capture a password | Cleared after 30 s; excluded from history and sync; fill-only never copied | Plan §7 | None planned | X11 |
| T-UI-05 | P2 | T, E | Content the webview renders, such as item text from a shared vault or a compromised server (ADV-02), exploits a known but unpatched bug in the OS webview engine to bypass the CSP or run code in the webview process, then acts as in T-UI-01 | Bundled assets only, with no remote navigation, frames or fetch; the navigation filter compares scheme, host and port exactly per platform and refuses user names and passwords (spike README F-13); the allow-list as the last line (T-UI-01); only systems whose webview engine is patched (P-14 (a), D-11): Fedora and Debian stable on Linux, Ubuntu LTS on hold until the M1 Flatpak check on the GNOME runtime passes, Electron on Linux only if it fails and Ubuntu is required; Evergreen WebView2 on Windows | Plan §5, §11 "Linux parity"; D-11; `spikes/tauri-shell/README.md` §5 F-13, §8.2, §8.3, §9; `docs/m0/plan-change-proposals.md` P-14 | Manual test T1 and CI job (f) (`docs/m0/ci.md` §1) run the Tauri self-test, which checks that the CSP, the navigation filter (including a navigation to a loopback port) and the allow-list hold; both record the WebKitGTK version, and T1 the WebView2 version. No test detects an engine vulnerability | The engine is patched by the OS vendor, outside TUF and Arg's releases: exposed for the lag between an advisory and the OS fix, and a running WebView2 keeps the old engine until Arg restarts (Tauri spike README, F-12). Ubuntu 24.04 and 26.04 have no fix path today, so they are not supported (D-11; section 11, item 15) |

### 5.7 TB-2 and TB-3: extension and web page (ADV-08)

| ID | Element | STRIDE | Threat | Mitigation | Where specified | Verification | Residual |
|---|---|---|---|---|---|---|---|
| T-EXT-01 | P4, TB-2 | S | Local process without a pairing poses as the extension, or stands in the helper's or the app's place | Each session is a Noise `KK` handshake with both keys pinned at pairing; version, extension ID and pairing id bound into it; extension-ID allow-list; the local connection is open to this user of the computer only, by the rights on its socket and by a check of the other end; caller check as a second line | 08 §2.2, §3.2, §3.5, §5.4. `snow` constraints: no PSK pattern with a pre-message ephemeral key (TOB-SNOW-2), met by `XXpsk3`; `snow` does not zeroize all keys (TOB-SNOW-8), a residual risk to the channel's forward secrecy against memory reads (08 §3.11, §5.3 item 7; libraries.md §12) | V-KAT, V-FUZZ, V-PEN | Same-user malware (T-EXT-05, RR-01) |
| T-EXT-02 | P4 | S, E | Another extension or a page messages the service worker, or another extension opens Arg's popup page in a tab or a window and waits for the user's next key, or a page makes up typed logins as fast as it can, to use up what the browser may ask | Nothing externally connectable (Firefox has no such setting: there, nothing listens); no web-accessible resources. The one message there is, a typed login, comes from the extension's own script: the worker checks the sender's id, frame and origin as the browser reports them, and nothing is saved without the user's click. The popup page works only in the popup that the browser opens for Arg's button. Only four typed logins in 30 seconds go to Arg | Plan §7; 08 §3.9 (E-6, E-10, E-11) | V-EXT, V-PEN | Browser bugs |
| T-EXT-03 | TB-2 | S, I | A program in the middle while a browser is being connected puts its own key in place of either side's | The user carries 128 random bits from Arg's window to the extension; they enter the handshake as a pre-shared key, and neither side stores a key before the other has proved the code | 08 §2.1, §3.4 | V-KAT, V-REV | It can stop the pairing |
| T-EXT-04 | TB-2, D3 | S | Someone obtains the pairing code: from the clipboard, over the shoulder, or through a page that imitates the connect page | Valid for 120 seconds, once, only while Arg is unlocked; kept out of clipboard history; the user's own try then fails and Arg names the program that connected | 08 §3.4 | V-KAT, V-PEN | Someone who also runs a program as the user can pair in those 2 minutes |
| T-EXT-05 | P4 | S, I | A program running as the user copies the extension's key from the browser profile and asks for logins | Works only while Arg is unlocked, on this computer; limit per pairing; list of fills; caller check | 08 §2.8, §3.2, §3.8, §5.2 | V-KAT, V-PEN | RR-01: slowed and visible, not prevented. The caller check stops only a program that connects by itself. One that starts the real browser passes it, and on Linux also one that brings its own code into it |
| T-EXT-06 | P4 | I, T | A hijacked extension collects logins by naming their addresses, probes which sites the user has logins for, or overwrites passwords, or, where the automatic question is on, reads what the user types there, or keeps Arg unlocked by filling again and again | One login per request, second address check, limits on logins, on requests and on changes of one login, so that the old versions that are kept (D-20) still hold the real password for days; the user's yes to more logins lifts no limit on changes; a fill keeps Arg open only while somebody is at the computer; never a key, a TOTP secret or the vault | 08 §3.7, §3.8, §5.2 | V-EXT, V-PEN | Up to the limits; the app cannot verify the press or the address |
| T-EXT-07 | TB-2 | D | The helper, or a program in its place, sends false refusals, or connects over and over | A refusal changes nothing that is stored; limits on connections and time; the user can still copy from Arg's window | 08 §2.4, §3.3 | V-FUZZ | RR-01: a program that takes Arg's place on the local connection before Arg starts also keeps Arg from starting (08 §3.3 item 8) |
| T-EXT-08 | TB-2, TB-3 | E | Browser and app read the same address differently, so a login goes to the wrong site | The app accepts only the exact serialized origin and compares hosts in the parser's ASCII form; no user info, HTTPS only; whole-domain rules only by choice, with the suffix list's private part | 08 §3.6 | V-KAT, V-PROP, V-FUZZ | The suffix list is as old as the installed version |
| T-WEB-01 | E2 | S | Phishing or look-alike origin | Exact-origin, HTTPS-only matching; near-miss warning | Plan §7; 08 §3.6 | V-EXT | Viewable items can be copied by hand |
| T-WEB-02 | E2 | E | Clickjacking of injected UI | No interactive Arg UI in the page | Plan §7 | V-EXT | None known |
| T-WEB-03 | E2 | I | Page scripts or a cross-origin frame read the filled value | Fill only on the saved origin; cross-origin frames need confirmation in extension UI | Plan §7; 08 §3.6, §3.9 (E-3) | V-EXT | Script on the saved origin reads it (inherent) |
| T-WEB-04 | E2 | T | Fill without the user's knowledge (on load, hidden forms) | Fill only after a gesture | Plan §7; 08 §3.9 (E-1) | V-EXT | None known |

### 5.8 TB-6: members, recipients and recovery (ADV-03, ADV-04)

| ID | Element | STRIDE | Threat | Mitigation | Where specified | Verification | Residual |
|---|---|---|---|---|---|---|---|
| T-INS-01 | Roster | E | Member grants themself a role, group or vault | Rights checked against the signed roster at each entry's position | 03 §3.3; 04 §3.1 | V-KAT, V-MAL | None known |
| T-INS-02 | Roster | E | Admin or organizer alone adds an account they control or changes groups | Signed, attributable; Admins limited to in-scope subjects; owner-only policies | 03 §3.3, §5.2 | V-KAT | RR-15 |
| T-INS-03 | Audit | R | Actor denies sharing, removal or recovery | Actor-signed statements; hash-chained audit with reliability labels | 00 §7; plan §6 | V-INT | Client-reported events advisory |
| T-INS-04 | Shared vaults | I | Removed member reads new data | Rotation of group and vault keys; fresh item key on next write; rotation queue | 01 §3.9 rule 5; 03 §3.3; 04 §3.11, §3.12; 06 §3.13 | X-OFFB, V-MAL | Secrets already delivered |
| T-INS-05 | Grants | R | Insider re-signs another member's sealed key as their own (G-4) | Context binds recipient key hash; signature commits to the box; `WrapAad` binds the sealer's key hash and the grant | 01 §2.3; 04 §2.4 | V-REV, V-FORM | Review target (04 §5.4 item 1) |
| T-INS-06 | Roster, vault logs | E | Removed admin or device signs afterwards | Stale-signer rule; fences, carried into vault logs through roster notices and required fence notices; adoption rule for personal-vault geneses | 00 §8.6; 03 §3.6; 05 §2.9, §3.15, §3.16 | V-KAT | A designee removed after appending `recovery_started` (03 §5.3 item 2) |
| T-INS-07 | Recovery | I | Designee opens a member's account | Consent in user's list and roster; delay; alerts; designation removable | 03 §3.2.1; 01 §3.8; 06 §3.3, §3.9, §3.15 | X-DRILL | RR-07 |
| T-INS-08 | Logs | D | Member stops a log for everyone with false fork evidence: a statement naming a head that never existed, an entry they had no right to sign, or a valid entry for a place that is taken | Only a valid entry that somebody else vouches for proves a fork. Everything else warns and names the member, and an organizer can remove them (M4-10, M4-16) | 03 §2.7, §3.8, §5.3 item 7 | V-KAT, V-MAL | Two members together, or one organizer. For the reviewers: 03 §6.5 question 18. RR-14 |
| T-INS-09 | Roster | S | Somebody who read or forwarded an invite link accepts it before the right person | The link goes from person to person, is valid for 7 days and once; the inviter sees who accepted, with a fingerprint, and must confirm before the join | 03 §3.9.4 step 5, §5.3 item 8 | V-MAL | An inviter who confirms without asking |
| T-RCP-01 | Recipient's P1 | I | Recipient extracts a fill-only secret | Honest label; never to UI or clipboard; tier A or B only; rotation on revoke | Hard limits; 04 §3.7 | M3 fill-only path check | RR-02 |
| T-RCP-02 | Recipient's P3 | S | Recipient enrolls a modified client claiming hardware keys | Tier A only after credential activation run by someone other than the device's user (07 §3.9 step 7); a roster activation counts only when another user's Organizer, Owner or Admin device signed it, so roster tier A is only as trustworthy as those roles (07 §3.9 step 7.3, §5.3 item 12); Macs stay tier B; policy minimum tier | 07-platform-keys.md §3.8, §3.9 | V-INT | RR-05 |
| T-RCP-03 | Grants | E | Recipient keeps access after expiry or revocation | Server expiry; item-key rotation; rotation queue | 04 §3.8, §3.11, §3.12 | V-INT | Known secret (L-04) |
| T-REC-01 | Recovery Kit | S | Kit thief takes over the account | Loud recovery: alerts, a waiting period of at least 24 hours (06 §2.10, §3.8 step 7), all old devices removed; the user's devices can cancel | 01 §3.7; 06 §2.9, §2.10, §3.8 step 7, §3.10 | X-DRILL | RR-07. The kit opens `AK_n` at once, so during the wait only the server's withholding protects the data (06 §5.3 item 2) |
| T-REC-02 | Account | D | User loses every recovery path | Stated at sign-up; kit confirmation | 06 §3.1 steps 1, 5 | None | Data loss (D-05) |
| T-REC-03 | Emergency access | E | Contact gains access early | Server delay; owner's devices can refuse | 06 §3.12 (planned) | V-PEN | RR-07 |

### 5.9 TB-7: source and binary (ADV-09)

| ID | Element | STRIDE | Threat | Mitigation | Where specified | Verification | Residual |
|---|---|---|---|---|---|---|---|
| T-SUP-01 | E5 | T | Poisoned dependency | Lockfiles; `cargo-vet`, `cargo-deny`, `cargo-audit`; cooling-off; npm scripts off; SBOM | Plan §7 | V-SAST, X-REPRO | RR-04 |
| T-SUP-02 | E5 | T | Compromised CI or maintainer account | Two-person review; signed commits; hardware keys; SLSA 3 provenance; reproducible builds | Plan §7 | X-REPRO | RR-04 |
| T-SUP-03 | D6 | T, D | Malicious, rolled-back or frozen update | TUF with offline root, thresholds, expiring metadata; two signers; transparency log | Plan §7 | V-PEN; no TUF attack test planned | RR-04 |
| T-SUP-04 | P4 | T | Browser store delivers a malicious extension version | Extension holds no key that opens the vault; one login per request; limits (T-EXT-06) | Plan §4, §7; 08 §5.2 | V-PEN | Outside TUF and quorum (section 11). Arg does not check the installed files (`docs/m3/STORE_UPDATES.md`) |

### 5.10 TB-8 and TB-9: gateway and identity provider (ADV-10)

| ID | Element | STRIDE | Threat | Mitigation | Where specified | Verification | Residual |
|---|---|---|---|---|---|---|---|
| T-GW-01 | P6 | I | Gateway compromise exposes brokered credentials | Customer-run, enrolled with its own chip or HSM key; only brokered items wrapped to it | Hard limits; plan §4; M7 spec | V-PEN (gateway) | Plaintext exists there by design |
| T-GW-02 | P6 | E | Recipient misuses a brokered session | Gateway session policy and logs | Hard limits, approach B | V-PEN (gateway) | L-02 |
| T-IDP-01 | E4 | E | SCIM proposes membership or group changes | Effect only after an admin device signs | Plan §6 "Groups" | V-PEN (M6) | Approval fatigue |
| T-IDP-02 | E4 | S | Identity provider vouches for an attacker's key | Admin signs `member_joined`; identity provider never yields a key; no state from token claims | Plan §6; M6 spec | V-REV (M6) | Trust anchor for joining (AB-B5) |
| T-IDP-03 | E4 | D | Mass deprovisioning suspends many users | Suspension only; key changes need admin signatures | Plan §6 "Offboarding" | None planned | Denial of service |

## 6. ETH Zurich attack classes

Source: landscape.md §3 (31 attacks from IACR ePrint 2026/058, plus related items). "Prevented" means a mechanism in the plan or a spec draft stops the attack by design.

| Paper class | Attacks | Threat ids | Status in Arg | Where prevented |
|---|---|---|---|---|
| Escrow to a server-supplied key | BW01, LP01, 1P01, DL-note | T-SRV-01, T-SRV-13 | Prevented | 01 §3.4 step 7, §3.8; 03 §2.3, §3.2.1, §3.9; 00 §10.4 rule 1; 06 §3.3 |
| Recovery key fetched at rotation | BW02 | T-SRV-01 | Prevented: recipients come only from verified lists | 01 §3.4 steps 6–7 |
| Server-driven SSO conversion and dialog | BW03 | T-SRV-13, T-UI-03, T-IDP-02 | Prevented in the MVP (no such feature); constraint on M6 | 00 §10.4 rules 1, 5 |
| Unauthenticated item metadata | BW04, LP06 | T-SRV-09, T-SRV-10 | Integrity prevented; timing and size visible (RR-03) | 05 §2.4 whole-record AEAD |
| Field swapping | BW05, LP02 | T-SRV-09 | Prevented | 00 §6; 05 §2.4 |
| Icon-URL decryption | BW06, LP03 | T-SRV-09, T-SRV-14 | Prevented by whole-record AEAD and rule G-7 | 05 §2.4; 00 §10.4 rule 4 |
| KDF downgrade | BW07, LP04, 1P04, DL04, DL06 | T-SRV-08, T-SRV-12 | Prevented | 00 §3.1–3.2; 02 §2.1 |
| Malleable CBC vault | LP05 | T-SRV-09 | Prevented: AEAD only | 00 §3.1 |
| Replay, drop, duplicate, reorder | DL01, 1P02 | T-SRV-03, -06, -07, -11 | Prevented; stateless clients accepted (RR-08) | 00 §7.4, §8; 05 §3.4, §3.5 |
| Vault injection | 1P03 | T-SRV-02 | Prevented; 05 §3.16 adoption rule | 00 §8.3 item 5; 05 §3.16 |
| Organization injection and overwrite | BW08, BW09 | T-SRV-02, T-INS-01 | Prevented | 03 §3.3, §3.9, §3.10 |
| Sharing-key overwrite | LP07, DL02, 1P05 | T-SRV-01, T-SRV-04 | Prevented; freeze bounded by `M` once the removal is fenced in the roster; a refused fence is detected only by the removing user's devices (03 §5.3 item 5) | 03 §3.6, §3.7.4; 03 §3.11 (recipient chosen from the verified roster; names signed by admin devices); 04 §3.3 |
| Vault substitution | 1P06 | T-SRV-02, T-SRV-17 | Prevented on device-wrap and personal-vault paths; kit and designee recovery paths anchored (G-1, G-2) | 01 §3.2, §3.7, §3.9; 03 §2.1, §3.10; 06 §2.3, §3.9 |
| Legacy paths and repair | BW10, BWb1, BW11, BW12 | T-SRV-08, T-SRV-13 | Prevented | 00 §3.2, §4.3, §10.1, §10.4 rule 2 |
| CBC oracles and forged settings | DLb1, DLb2, DL03, DL05 | T-SRV-08, T-SRV-09 | Prevented: one error, verify before decrypt | 00 §2.2, §10.1 items 2–3 |
| Server-enforced collection access | BW-Issue 10 | T-INS-01, T-INS-04 | Prevented across vaults; inside a vault every member holds `VK` by design | 04 §3.1; 05 §2.9 |

Status of landscape.md's gaps against spec files 00 to 06:

| Gap | Status | Threat |
|---|---|---|
| G-1 Recovery Kit without anchor | Closed in draft: the kit's possession signature names the real first device (03 §2.1, §3.10; 01 §3.7 step 3), and 03 §2.2 carries 01's generation record | T-SRV-17 |
| G-2 Designee recovery hand-over | Closed in draft: the authenticated approval offer and the signed, key-confirmed `RecoveryRelease` give the new device its anchors and roster pins (06 §2.3, §2.7, §3.9 step 7; 00 §8.3 item 5; 03 §3.10). The hand-over is defined; its review stays open. Rosters the designee does not pin rest on RR-08 | T-SRV-17 |
| G-3 Frozen device list hides a revocation | Closed for organization members (03 §3.6, §3.7.4), bounded by `M` once the removal is fenced in the roster. A refused fence is detected only by the removing user's devices (03 §3.6 rule 5, §5.3 item 5). Open outside organizations (RR-11) | T-SRV-04 |
| G-4 Signed HPKE composition | Closed in draft: `WrapAad` binds the sealer's key hash and the grant (04 §2.4); review target (04 §5.4 item 1) | T-INS-05 |
| G-5, G-6, G-8 Server data must not switch behaviour, repair keys or write dialog text | Closed in draft: general rules in 00 §10.4 rules 1, 2 and 5, applied in 02 §2.9, 03 §2.4, §3.11 and 01 §3.2 | T-SRV-13, T-UI-03 |
| G-7 No request derived from decrypted content | Closed in draft (00 §10.4 rule 4) | T-SRV-14 |
| G-9 Escrow only to named designees, shown to the user | Applied: sealing (01 §3.4 step 7, §3.8; 03 §3.3) and display (06 §3.3, Add step 5; §3.15) | T-SRV-01 |
| G-10 Out-of-band verification | Fingerprints defined (03 §2.7) | T-SRV-01, T-SRV-05 |

## 7. Abuse cases

### 7.1 Families

| ID | Case | Arg prevents | Arg cannot prevent | Recommendations | Threats |
|---|---|---|---|---|---|
| AB-F1 | **Coercion.** A partner or relative forces the user to unlock, reveal, share, approve a device or hand over the kit | Silent persistence: every enrollment alerts all devices and the organizer, and every device and grant is in signed state | Anything the coerced user does (RR-18). No duress mode is planned | A device screen built from the signed list (who added each device, when); one action that removes all other devices and rotates; support playbook | T-DEV-04, T-REC-01 |
| AB-F2 | **Child accounts.** The organizer creates and consents for minors (plan §8). The child extracts a fill-only streaming password, or malware on the child's laptop reaches granted items | Decryption limited to named devices for device-bound grants; restricted members cannot change the roster (03 §3.3) | Extraction by a technical child (RR-02); malware on the child's device (RR-01) | Proposed for restricted members: fill-only, on named devices with a chip, without an end date (M4-08); refuse high-value grants to their tier C devices; show the child that organizer recovery is on | T-RCP-01, T-END-01, T-INS-07 |
| AB-F3 | **Separation; ex-partner organizer.** The organizer removes the member, revokes grants, watches the activity feed, or starts organizer recovery to read the member's personal vault | Reading the personal vault without a recovery that waits 48 hours and alerts every device; forging the member's device list; designation without the member's own entry | Secrets the partner already decrypted; a recovery the member does not notice in time; activity metadata | Exit flow: (1) remove the designation; (2) rotate the account key, which removing the designation forces (01 §3.6); (3) remove unknown devices; (4) replace an exposed kit; (5) change the master password; (6) leave; (7) work the rotation queue. Any active device, or the active Recovery Kit, can cancel a pending recovery; the server judges a cancel when it receives it, so a removed device cannot (06 §2.9). The feed omits personal-vault events | T-INS-02, T-INS-04, T-INS-07, T-SRV-18 |
| AB-F4 | **Organizer death.** The only Organizer disappears: nobody can invite, change roles or sign checkpoints. After `M` the family is stale and new wraps are refused (03 §3.7.4); reads and re-wraps continue | Takeover by anyone, Arg included, who claims the death | Loss of family management (RR-16); the organizer's vault opens only with their kit | Prompt for a second Organizer at setup and whenever only one remains (06 §3.2 step 4); the kit as the inheritance path until emergency access ships, and re-founding with no protocol change (06 §3.16) | T-REC-02, T-SRV-04 |

### 7.2 Businesses

| ID | Case | Arg prevents | Arg cannot prevent | Recommendations | Threats |
|---|---|---|---|---|---|
| AB-B1 | **Rogue admin acting alone.** Adds an account they control to groups whose key they hold, bars devices, weakens non-owner-only policies | Acting on Owners, Admins or Recovery admins; owner-only policies; reading personal accounts (D-12; 06 §3.3, Separate accounts); forging device lists; holding a group key without being a member (04 §3.9). Every action signed and logged | Additions within role (RR-15); denial of service by barring devices | Alert Owners and vault managers when flagged groups change; make every security-weakening sharing policy owner-only (04 §2.8); quorum recovery in M6 | T-INS-02, T-INS-03 |
| AB-B2 | **Contractor.** Extracts a fill-only secret or keeps using it after the contract | Decryption only by the recipient's account (all-devices grants) or by the named chips (device-bound grants, verified only at tier A); tier limits on all-devices grants are client and server rules (04 §3.7); fill-only and expiry by default for External (plan §6); no additive roles | Extraction (RR-02) | Brokered mode (M7) for sensitive systems; queue rotation on expiry as well as on revoke | T-RCP-01, T-RCP-03 |
| AB-B3 | **Departing employee.** Reveals many items, enrolls a personal device, or keeps a laptop offline before leaving | New data after removal (rotation, rotation queue); unapproved devices where policy requires approval | What they already know; cache and local unlock on an offline device until `W` (RR-09); a modified client hides reveal events | Shorter business `W`; server-observed key fetches in the audit log; the offboarding report lists devices that were offline at removal | T-INS-04, T-DEV-03, T-INS-03 |
| AB-B4 | **SCIM compromise.** An attacker with the SCIM token proposes adding themselves to groups, or deprovisions users | Any addition without an admin device's signature | An admin approving a batch blindly; mass session suspension | Show proposals with member fingerprints; rate-limit and alert automated suspensions; the M7 gateway signing agent never approves additions to flagged groups | T-IDP-01, T-IDP-03 |
| AB-B5 | **Identity-provider compromise.** The attacker signs in as anyone and vouches for keys (OpenPubkey pattern, plan §6) | M6 design rules: identity-provider login alone reaches only pending-device; enrollment still needs a device or admin approval; the provider never holds or releases keys | If provider binding replaces the invite secret, a compromised provider can introduce a member key | Keep fingerprint confirmation for joins to flagged organizations; label provider-vouched joins in the roster view | T-IDP-02 |

## 8. Honest limits of requirements 3 and 4

These are threats Arg accepts because no design can stop them (plan "Hard limits").

| ID | Threat | Why it cannot be prevented | What Arg does | Residual |
|---|---|---|---|---|
| L-01 | Fill-only recipient extracts the password: dev tools, a TLS-intercepting proxy, a debugger, a patched client, page scripts, another extension, the browser's save prompt | A bearer secret must be plaintext in the recipient's browser at login | The label "Stops casual viewing. A technical person can still extract it."; tier A or B and a current client; never to UI or clipboard; advisory use logs; rotation queued on revoke | RR-02 |
| L-02 | Brokered recipient misuses the live session: changes the password, adds a passkey, 2FA or recovery email, exports data, carries a session cookie | The session is the authority | Gateway policy and logs; the remote-browser shape keeps cookies on the gateway | Accepted |
| L-03 | Device-passkey recipient misuses the session | As L-02 | Revocation deletes the passkey at the site | Accepted |
| L-04 | A password decrypted on an enrolled device leaves with its user | The website cannot tell which machine typed it | Device binding protects decryption only. "Delivered means assume known": every credential a removed party could decrypt enters the rotation queue | Accepted |
| L-05 | Malware on an enrolled device uses the chip | A chip enforces non-export, not intent | Rotation after detection; with Arg locked, what the chip opens is another box (T-END-02) | RR-01 |
| L-06 | A revoked device that stays offline keeps its cache, and local unlock until `W` ends | No message reaches it | `W` binds an unmodified client; rotation protects later data | RR-09 |
| L-07 | Tier B and C binding rests on the client's claim | No attestation | Tiers shown; policy can require tier A; tier C excluded by default from device-bound and fill-only grants (D-04) | RR-05 |
| L-08 | The Recovery Kit restores the user's own data on any device; recovery designees and emergency contacts reach it too | Deliberate exceptions (D-05, RR-07), named in the plan's Requirement 4 since P-01 (a) | Loud recovery; waiting periods; never covers device-bound grants | RR-07 |
| L-09 | Rotation on consumer sites is a prompt, not automatic | No reliable API | `/.well-known/change-password`; item shown as "exposed" until changed | Accepted |

## 9. Assumptions and accepted residual risks

### 9.1 Assumptions

The model holds only while these are true.

| ID | Assumption | If false |
|---|---|---|
| AS-01 | ARG-S1's primitives are secure at their parameters: ECDSA and ECDH on P-256, HPKE base mode, XChaCha20-Poly1305, HKDF-SHA256, HMAC-SHA256, SHA-256, Argon2id, OPAQUE-3DH | Depends on the primitive; a hybrid suite is on the roadmap (RR-10) |
| AS-02 | Pinned implementations are correct. Several have no recent audit: `opaque-ke` and `voprf` as pinned (NCC Group's 2021 audit covered v0.5.0 with Ristretto255 and scrypt only; 7ASecurity examined 3.0.0-pre.4 through a wrapper in 2023), `p256` (including its hash-to-curve code) and `ecdsa`, `hpke`, `tss-esapi`, `tough` (libraries.md §1, §3.2) | Key or plaintext exposure; V-REV and the M4 code audit cover our use |
| AS-03 | The OS random generator, reached through `getrandom`, is sound | Every key is weak |
| AS-04 | Tier A and B chips keep private keys non-exportable against software attackers, and their firmware is genuine | Device binding fails (RR-06) |
| AS-05 | The OS and the user's account are not compromised at enrollment or unlock | RR-01 |
| AS-06 | Users run the reviewed, reproducible build (D-08) | RR-04 |
| AS-07 | Users compare enrollment codes, and pass invite tokens through channels the server does not read (03 §3.9.1 step 5) | Key substitution at first contact |
| AS-08 | Recovery Kits are kept offline, away from people who should not recover the account | T-REC-01 |
| AS-09 | At least one honest Organizer, Owner or Admin device is online at least every `M` | Sharing stops (AB-F4) or freezes go undetected |
| AS-10 | Honest users' clocks are roughly correct | Freshness checks misfire |
| AS-11 | Constants compiled into the client are correct: `DEPLOYMENT_ID`, pinned OPAQUE server keys, attestation roots, TUF root | Authentication of the server or of tiers fails |
| AS-12 | Browsers enforce extension isolation, extension IDs and native-messaging registration, and report a tab's and a frame's true address [unverified per browser] | T-EXT-01, T-EXT-02, T-EXT-08 widen |
| AS-13 | The customer secures the gateway's environment | T-GW-01 |
| AS-14 | Websites accept a credential only for their own origin | Origin matching protects less |

### 9.2 Residual risks

RR-01 to RR-10 are plan section 2's list, refined. RR-11 onward are added by this document.

| ID | Risk | Refinement and bound |
|---|---|---|
| RR-01 | A compromised, unlocked endpoint exposes everything that device can decrypt | Also the typed master password. Device-bound grants are exposed like everything else, and only while Arg is unlocked (T-END-02) |
| RR-02 | Fill-only can be bypassed by a technical recipient | Every path in L-01, including the browser's own save prompt |
| RR-03 | The server can deny service, delay delivery and observe metadata | Metadata includes organization structure, devices, attestation evidence that identifies hardware (03 §5.1), the sharing graph, sizes, timing and IP addresses. Also, in plaintext (the plan's list since P-09 (a)): grant terms (04 §5.1); rotation-queue entries, so which credentials are exposed and not yet rotated, by item id (04 §2.7, §4.1); recovery and emergency designations, requests, releases, cancellations and settings (06 §4.1, §5.1); logins and enrollments (02 §4.7); item ids, counts, versions, edit frequency and fetch patterns (05 §5.3); the reasons given for removals and rotations (03 §2.2, §2.3; 01 §5.1); each device's key-storage class, TPM maker and firmware, and invites (03 §5.1; 07 §4). That a device reported fills of fill-only logins, to whom and when, but not which (04 §3.14). Encrypting the rotation-queue details stays an option for M6. It can also suppress alerts. After an account is deleted, a device list that others still need keeps ids, public keys and times, but no wrapped key and no attestation evidence (06 §3.17) |
| RR-04 | A malicious signed update defeats everything | Includes an update compelled by legal demand. Extension updates through browser stores sit outside TUF and the signing quorum (section 11) |
| RR-05 | Tier B and C devices rest on the client's own claim | Unmanaged Macs stay tier B: no way was found for an app to prove its key is in the Secure Enclave (platforms.md §1 item 7). Tier A is granted only after credential activation run by someone other than the device's user (07 §3.9 step 7; platforms.md §8 change 3). A roster activation counts only when another user's Organizer, Owner or Admin device signed it, so roster tier A is only as trustworthy as those roles (07 §5.3 item 12) |
| RR-06 | Chip vulnerabilities and physical attacks are outside Arg's control | AMD firmware-TPM extraction with hours of physical access, TPM-Fail, discrete-TPM bus sniffing, T2 boot ROM (platforms.md §1 item 11) |
| RR-07 | Designees reach what recovery covers; waiting periods are server-enforced | No cryptographic quorum in v0.1 (01 §3.8). A removed designee may already hold `AK_n`; designee removal and designee exposure force rotation (01 §3.6 rules 4, 5; 06 §3.3); those rotations do not reach shared vault keys, group keys or grants, and designee exposure does not propagate (01 §5.5 items 7, 8) |
| RR-08 | Rollback and withholding are detected only by a client with newer state | Applies where a device takes heads from the server: joiners, kit-recovered devices, and rosters that a recovering designee does not pin (03 §3.10; 06 §5.1 SC-03). Own-list anchors come from the kit match or the authenticated offer and release (03 §3.10). Never to authenticity |
| RR-09 | A revoked device that stays offline keeps its cache | It also keeps local unlock until `W` ends (14 days default, 30 days proposed maximum); a modified client or rolled-back clock ignores `W` (02 §5.3 item 1) |
| RR-10 | Public-key algorithms are classical | Recorded ciphertext could be opened by a future quantum computer; hybrid design in M8 |
| RR-11 | A device list outside any organization has no freeze bound | 03 §6.5 question 2. Inside organizations the bound is `M` |
| RR-12 | Local-unlock guessing is weaker than the plan's "about 144 a day" on some systems; the plan claims the chip's limit only where the attacker cannot reset the counter (P-03 (A)) | Mac: offline guessing after one passed user-presence check, which under `.userPresence` (07 §3.1) is also the macOS login password (02 §2.7). Windows in v0.1: the local-unlock `LK` is a Platform Crypto Provider key without anti-hammering, so any process of the user can guess offline after one use (07 §3.5; P-03 (a)); once a TPM sealed object is enabled, an administrator can reset its lockout, so the record counts as weak without an active BitLocker TPM protector (07 §3.10). Linux TPM with empty lockout authorization: record labelled tier C. Tier C: Argon2id only |
| RR-13 | Withdrawn on 2027-01-01: same-user malware could open device-bound grants without the master password | Closed by the second seal (M4-04; 04 §2.4) |
| RR-14 | Forks are resolved by hand and stop writes to the affected log | A malicious server can use this to deny service (03 §5.3 item 3), and so can one organizer or two members together, who are named by their signatures (03 §5.3 item 7). A server that forks a log and hides the proof causes a warning instead of a stop |
| RR-15 | An admin or organizer acting within role is detected, not prevented | Signed, visible, logged; an admin who is not a member never holds a group key (04 §3.9) |
| RR-16 | A family whose only Organizer disappears stops being Fresh after `M`; a business that loses its last Owner stays Fresh while Admins sign checkpoints but loses every Owner-only action | Members keep reading; new family sharing stops (AB-F4); exits in 06 §3.16 |
| RR-17 | Text in the webview cannot be reliably zeroed | Plan §7; 02 §5.3 item 4 |
| RR-18 | A user coerced in person has no technical defence | AB-F1 |

## 10. Traceability

Gate is the milestone exit at which the planned test must first pass (plan section 10).

| Threat | Mitigation | Specified in | Test | Gate |
|---|---|---|---|---|
| T-SRV-01 | Pinned signed logs, possession, invite MACs | 00 §7.4; 03 §2.1, §3.9; 01 §3.2 | V-MAL, V-KAT, V-FORM | M2 |
| T-SRV-02 | Signed wraps, verify before decrypt, anchor rule | 00 §7.4, §10.1; 04 §2.5, §3.5; 05 §3.5, §3.16 | V-MAL, V-KAT | M2 |
| T-SRV-03 | Pinned heads, monotonic versions | 00 §8.3; 01 §3.9 | V-MAL | M2 |
| T-SRV-04 | Checkpoints, stale refusal, fences | 03 §3.6, §3.7 | V-MAL | M2 (M4 for rosters) |
| T-SRV-05 | Observed heads, fork evidence | 00 §8.4–8.5; 03 §3.8 | V-MAL, V-FORM | M4 |
| T-SRV-06 | Chain blocks gaps, `Pending` | 00 §7.4; 03 §3.4 | V-MAL | M2 |
| T-SRV-07 | Sequence numbers, counters | 00 §7.5, §8.1 | V-PROP, V-MAL | M1 |
| T-SRV-08 | Pinned suite, compiled parameters | 00 §3.2; 02 §2.1; 07 | V-KAT, V-MAL | M1 |
| T-SRV-09 | Bound contexts, whole-record AEAD | 00 §6; 01 §2.3; 05 §2.4 | V-KAT, V-MAL | M1 |
| T-SRV-10 | Encryption of names, padding | 05 §2.3, §5.3 | None | — |
| T-SRV-11 | De-duplication, nonces | 00 §7.4; 02 §3.4 | V-MAL | M2 |
| T-SRV-12 | Argon2id per guess, two-layer wrap | 02 §5.1; 01 §5.1 | V-KAT, V-COPY | M1 |
| T-SRV-13 | Signed policies, no repair, verified dialog text | 00 §10.4; 03 §2.4, §3.11; 02 §2.9 | V-MAL | M2 |
| T-SRV-14 | No content-derived requests | 00 §10.4 | V-MAL | M1 |
| T-SRV-15 | Offline cache, local unlock, client-side export | 02 §3.9; 05 §3.13, §3.17; 06 §3.17 | X-DRILL, V-INT | M5 |
| T-SRV-16 | Rotation on removal and re-registration | 01 §3.6; 02 §3.6–3.7 | V-MAL | M2 |
| T-SRV-17 | Kit possession anchor, designee consent, authenticated offer and release | 03 §2.1, §3.2.1, §3.10; 01 §3.7; 06 §2.3, §3.9 | V-MAL, X-DRILL | M2 |
| T-SRV-18 | Server delay, visible signed entry | 01 §4.2; 06 §3.9, §3.12, §3.15 | V-PEN | M5 |
| T-NET-01 | TLS, pinned OPAQUE key, request MACs | 02 §2.4, §5.4 | V-PEN, V-FUZZ | M5 |
| T-NET-02 | Device signature, budgets, alerts | 02 §4.3, §4.5 | V-INT, V-PEN | M2 |
| T-NET-03 | Separate budgets | 02 §3.12, §4.3 | V-INT | M2 |
| T-NET-04 | Fake ids | 02 §4.4 | V-INT | M2 |
| T-NET-05 | Staged registration | 02 §3.1 | V-MAL | M2 |
| T-NET-06 | Padded range query on a separate connection, no Arg identifier | 02 §3.1 step 1 | V-INT | M2 |
| T-DEV-01 | Chip-bound wraps | 01 §3.1; 05 §2.10; 07 | V-COPY (VM clones without the virtual TPM's state, P-13 (a)) | M0 |
| T-DEV-02 | Backoff, revocation, re-registration | 02 §3.7, §4.3; 06 §3.5 | X-REVOKE, V-INT | M2 |
| T-DEV-03 | TPM lockout, cap, `W`, `noDA` on device keys | 02 §3.8–3.9, §3.12; 07 | V-INT, V-KAT | M2 |
| T-DEV-04 | Auto-lock, re-authentication | 02 §3.11; 06 §3.5, §5.2 | V-INT | M2 |
| T-DEV-05 | Opt-in quick unlock | 02 §3.10 | V-INT | M2 |
| T-DEV-06 | Counter equivocation, own-signature check | 00 §7.5; 03 §5.2 item 3; 05 §3.13 | V-INT (counter and own-signature test); manual tests L6, W5 record clone outcomes | M2 |
| T-DEV-07 | Kit replacement as coverage, I(T) review, step-up, notice | 01 §3.5; 02 §2.5.1; 06 §3.5, §3.15 | V-KAT, X-REVOKE | M2 |
| T-END-01 | Chip keys, zeroize on lock | 01 §3.10 | None | — |
| T-END-02 | Two seals, one for the chip and one for the account key | 04 §2.4, §3.6 | V-KAT, V-INT | M4 |
| T-END-03 | None | 02 §5.3 | None | — |
| T-END-04 | Re-verification on read | 00 §10.1; 05 §3.13 | V-FUZZ, V-PROP | M1 |
| T-END-05 | Locked pages, no dumps | 01 §3.10 | X-DISK | M1 |
| T-UI-01 | Command allow-list, CSP | Plan §4, §7 | V-SAST, V-PEN | M5 |
| T-UI-02 | Minimum data | Plan §7 | None | — |
| T-UI-03 | Verified dialog text | 00 §10.4; 03 §3.9.2, §3.11; UI spec | V-MAL | M4 |
| T-UI-04 | Clipboard rules | Plan §7 | None | — |
| T-UI-05 | Bundled assets, allow-list, patched webview engines only | Plan §5; D-11; P-14 | Tauri self-test (T1, CI job (f)); no engine-vulnerability test | M0 |
| T-EXT-01 | Noise `KK` with pinned keys, ID allow-list | 08 §3.2, §3.5 | V-KAT, V-FUZZ, V-PEN | M3 |
| T-EXT-02 | No external connectivity; the popup only from the button | 08 §3.9 | V-EXT, V-PEN | M3 |
| T-EXT-03 | Pre-shared key from the code | 08 §3.4 | V-KAT, V-REV | M3 |
| T-EXT-04 | Code: 120 seconds, once | 08 §3.4 | V-KAT, V-PEN | M3 |
| T-EXT-05 | Limits, list of fills, caller check | 08 §3.2, §3.8 | V-KAT, V-PEN | M3 |
| T-EXT-06 | One login per request, limits | 08 §3.7, §3.8 | V-EXT, V-PEN | M3 |
| T-EXT-07 | Refusals change nothing | 08 §2.4, §3.3 | V-FUZZ | M3 |
| T-EXT-08 | Exact serialized origin | 08 §3.6 | V-KAT, V-PROP, V-FUZZ | M3 |
| T-WEB-01 | Exact origin, near-miss warning | 08 §3.6 | V-EXT | M3 |
| T-WEB-02 | No in-page UI | Plan §7 | V-EXT | M3 |
| T-WEB-03 | Origin and frame rules | 08 §3.6, §3.9 | V-EXT | M3 |
| T-WEB-04 | Gesture | 08 §3.9 | V-EXT | M3 |
| T-INS-01 | Position-based authorization | 03 §3.3; 04 §3.1 | V-KAT, V-MAL | M4 |
| T-INS-02 | Signed, scoped admin rights | 03 §3.3 | V-KAT | M4 |
| T-INS-03 | Signed statements, audit labels | 00 §7; plan §6 | V-INT | M6 |
| T-INS-04 | Rotation, rotation queue | 01 §3.9; 03 §3.3; 04 §3.11, §3.12; 06 §3.13 | X-OFFB, V-MAL | M4, M6 |
| T-INS-05 | Bound contexts, sealer in `WrapAad` | 01 §2.3; 04 §2.4 | V-REV, V-FORM | M0 review |
| T-INS-06 | Stale-signer rule, fences carried into vault logs, adoption rule | 00 §8.6; 03 §3.6; 05 §2.9, §3.15, §3.16 | V-KAT | M4 |
| T-INS-07 | Two-log consent, delay | 03 §3.2.1; 06 §3.3, §3.9 | X-DRILL | M4 |
| T-INS-08 | A fork needs a valid entry and a second witness | 03 §2.7, §3.8, §5.3 item 7, §6.5 question 18 | V-KAT, V-MAL | M4 |
| T-INS-09 | The inviter confirms who accepted | 03 §3.9.4, §5.3 item 8 | V-MAL | M4 |
| T-RCP-01 | Labelled fill-only | 04 §3.7 | M3 fill-only check | M3 |
| T-RCP-02 | Credential activation by someone other than the device's user, tier policy | 07 §3.8, §3.9 | V-INT | M6 |
| T-RCP-03 | Expiry, rotation | 04 §3.8, §3.11 | V-INT | M4 |
| T-REC-01 | Loud recovery: alerts, a waiting period of at least 24 hours, all old devices removed | 01 §3.7; 06 §2.10, §3.8 | X-DRILL | M2 |
| T-REC-02 | Disclosure at sign-up | 06 §3.1 | None | — |
| T-REC-03 | Server delay, refusal | 06 §3.12 | V-PEN | Later |
| T-SUP-01 | Dependency policy, SBOM | Plan §7 | V-SAST, X-REPRO | M0, M5 |
| T-SUP-02 | Provenance, reproducible builds | Plan §7 | X-REPRO | M5 |
| T-SUP-03 | TUF | Plan §7 | V-PEN | M5 |
| T-SUP-04 | No vault key in the extension; limits | Plan §4, §7; 08 §5.2 | V-PEN | M3 |
| T-GW-01 | Customer-run enrolled gateway | M7 spec | V-PEN | M7 |
| T-GW-02 | Gateway policy | Hard limits | V-PEN | M7 |
| T-IDP-01 | Admin signature | Plan §6 | V-PEN | M6 |
| T-IDP-02 | No keys from identity provider | Plan §6 | V-REV | M6 |
| T-IDP-03 | Suspension only | Plan §6 | None | — |

## 11. Problems found and open questions

The plan and ARG-S1 stay in force; these are raised for the M0 review.

1. *Decided 2026-12-09 (P-01 (a): the plan's thief row now says revocation stops the server path at once and local unlock lasts until `W` ends.)* **Plan thief row overstates revocation.** "Revoking the device stops password unlock outright" holds for the server path only; local unlock continues offline until `W` ends (02 §6.4 question 11; RR-09). The same decision is `docs/m0/plan-change-proposals.md` P-01.
2. *Decided 2027-01-01 (M4-04: a second seal inside the first, for the account key; 04 §2.4).* **Device-bound grants and same-user malware.** `DK_enc` needs no password factor and Secure Enclave blobs are not app-bound, so malware could have opened device-bound grants while Arg is locked, which is more than plan "Hard limits" says (platforms.md §9, item 3; T-END-02). The same decision is 04 §6.5 question 11.
3. *Decided 2026-12-09 (P-03 (A): the chip limit is claimed only where the counter cannot be reset; RR-12 is updated.)* **Windows lockout bound.** About 144 guesses a day holds only against a non-administrator; Windows keeps the lockout authorization (platforms.md §1 item 3; RR-12). The same decision is `docs/m0/plan-change-proposals.md` P-03.
4. *Decided 2026-12-13 (M2-04: accepted for v0.1; user-scoped checkpoints go to the external review as a proposal.)* **Freeze outside organizations** has no bound (RR-11).
5. *Addressed:* **Sole organizer.** One missing Organizer stops checkpoints and, after `M`, all new family sharing (AB-F4). 06 §3.2 step 4 prompts for a second Organizer, and 06 §3.16 defines the behaviour and the exits (the kit, re-founding); 06 §6.5 question 12 keeps a v0.2 protocol option open.
6. *Resolved:* **Separation flow** (AB-F3). Any active device, or the active Recovery Kit, can cancel a pending recovery; the server judges a cancel when it receives it, so a removed device cannot (06 §2.9, §3.9 step 4). Removing a designee forces a rotation at the next password entry (01 §3.6 rule 5; 06 §3.3), which resolves the rotation half. 01 §6.5 question 4 puts that rotation trigger to the user.
7. *Resolved; narrowed 2027-01-01 (M4-06):* **Family activity feed.** Only fills of fill-only logins are reported, sealed, to the person who shared the login or the vault's Managers, and the person who fills is told. A family Organizer receives none by role alone (04 §3.14).
8. *Decided 2026-12-09 (P-10 (A): the gap is named in the plan, store accounts are hardened and package hashes published; a host-side check (B) is M3 research. Answered 2027-01-01: possible, but it needs access to the browser's whole profile, so not in the app; signed uploads and a watch on the stores from M5 on instead, `docs/m3/STORE_UPDATES.md`.)* **Extension updates** arrive through browser stores, outside TUF and the two-signer rule (T-SUP-04) [unverified: store auto-update behaviour per browser]. The same decision is `docs/m0/plan-change-proposals.md` P-10.
9. *Resolved:* **Generation record.** 03 §2.2 embeds 01's `AccountKeyGeneration` unchanged (01 §2.6), so the device list names the `previous_wrap` and kit wrap that the kit recovery path (G-1) needs. Since v0.13 it names them by hash, and the server serves the kit wrap to a session that the kit has proven (03 §4.3).
10. *Resolved:* **Designee recovery bootstrap (G-2).** The authenticated approval offer gives the recovering device the user's, designee's and organization's anchors, and the designee's signed `RecoveryRelease` carries its roster pins and a key-confirmed `AK_n` (06 §2.3, §2.7, §3.9 steps 1–7; 03 §3.10). The hand-over is defined (06 §2.3, §3.9 step 7); its review stays open. Rosters the designee does not pin rest on RR-08.
11. *Resolved:* **Rules G-5 to G-8** are general rules in 00 §10.4 (T-SRV-13, T-SRV-14, T-UI-03).
12. *Decided 2026-12-09 (P-12 (a): six rows added to plan section 9.)* **Gaps in plan section 9.** No layer tests the UI command allow-list, TUF rollback and freeze, clipboard rules, or zeroization on lock. Reproducible builds and the X-* checks appear only in sections 7 and 10. Propose adding them to section 9. The same decision is `docs/m0/plan-change-proposals.md` P-12.
13. **Identity provider as a trust anchor (AB-B5).** The M6 design must say whether provider binding replaces the invite secret.
14. *Decided 2026-12-09 (P-11 (a): notices for other roster changes and a summary from verified state are deferred; the plan's rule G-10 says so.)* *Partly resolved:* **Alerts are server-delivered** and can be suppressed (RR-03). Each client shows its own notice on verifying the statements that 06 §3.15 lists: device, generation, kit, designation, recovery and member-removal events. Still open: notices for other roster changes, such as roles, policies and designee sets, and a summary from verified state at each unlock.
15. *Decided 2026-12-09 (P-14 (a): Fedora and Debian stable only; Ubuntu through Flatpak is checked in M1; D-11 is amended.)* **Tauri on Ubuntu LTS** (T-UI-05). D-11 names "current Ubuntu LTS". Ubuntu 24.04 and 26.04 ship WebKitGTK 2.52.6, without the fixes of WSA-2026-0006 (2026-09-29) and WSA-2026-0007 (2026-11-18), which include code-execution CVEs and a CSP bypass (CVE-2026-43670); Ubuntu says it can no longer update them. The spike's Electron trigger 2 fires on 2026-12-18 if Ubuntu LTS is still on the supported list (`spikes/tauri-shell/README.md` §8.3, §9). The same decision is `docs/m0/plan-change-proposals.md` P-14, due before 2026-12-18.
16. *Decided 2026-12-09 (M-03: shipped behind `--self-test`).* **Self-test in the shipped binary** (T-UI-01). Adopt the design of `spikes/tauri-shell/README.md` §5.1 or keep the self-test in a separate test build; user decision before the M1 desktop-UI work.

## 12. References

Files were first read on 2026-11-28 (the task template names 2026-11-26). Spec files 00 to 06 were read again on 2026-12-08, during the M0 review's first fix round, for this revision's statuses and section citations. During the second fix round, on the same date, 07 (§3.1, §3.8, §3.9, §5.3, §6.3, §6.4), 04 §6.5, plan sections 5 and 11, and, at the sections listed below, the `docs/m0/` files and `spikes/tauri-shell/README.md` were read for the citations that round added. External facts are taken from the research notes, which verified them and cite their own URLs.

| Source | Used for |
|---|---|
| `docs/PLAN.md` ("The plan in brief", "Hard limits", sections 2 to 11) | Baseline for every section |
| `docs/DECISIONS.md` (D-01 to D-12, ARG-S1) | Suite, defaults |
| `docs/spec/00-overview.md` (§3, §6–10, §12) | Envelope, verification, pinning, SC codes |
| `docs/spec/01-keys.md` (§2–6) | Wraps, generations, rotation, recovery keys |
| `docs/spec/02-auth-unlock.md` (§2–5) | OPAQUE, sessions, rate limits, unlock |
| `docs/spec/03-logs.md` (§2–5) | Logs, possession, checkpoints, forks, invites, names in dialogs |
| `docs/spec/04-sharing.md` (§2–6) | Wraps and their aad, grants, fill-only, expiry, rotation queue |
| `docs/spec/05-vault.md` (§2, §3, §5) | Item AEAD, padding, cache key, vault anchors, what the server sees |
| `docs/spec/06-lifecycle.md` (§2, §3, §5) | Enrollment, recovery paths and waiting periods, cancels, notifications |
| `docs/spec/07-platform-keys.md` (§2, §3, §5.3, §6.4) | Key storage, `noDA`, local-unlock protectors, credential activation and tiers; device-bound grants (T-END-02) |
| `docs/spec/08-extension.md` (§2, §3, §5) | The extension channel (T-EXT-01 to -08, T-WEB, T-SUP-04) |
| `docs/research/landscape.md` (§0, §3) | ETH catalogue, gaps G-1 to G-10 |
| `docs/research/platforms.md` (§1, §7–9) | Attestation, lockout, enclave blobs, physical attacks |
| `docs/research/libraries.md` (§1, §12) | Audit status of pinned crates |
| `docs/m0/plan-change-proposals.md` (P-01, P-03, P-10, P-12 to P-14) | Decisions for the user that section 11, V-COPY, T-DEV-01, T-DEV-06 and T-UI-05 point to |
| `docs/m0/manual-tests.md` (L6, W5, T1) | VM-clone outcomes (T-DEV-06); the Tauri self-test on desktops (T-UI-05) |
| `docs/m0/ci.md` (§1, job (f)) | The Tauri self-test in CI (T-UI-05) |
| `spikes/tauri-shell/README.md` (§5, §8.2, §8.3, §9) | The self-test as the allow-list test and its product surface (T-UI-01); the navigation filter (§5, F-13), webview patch status and the Electron triggers (T-UI-05) |
| IACR ePrint 2026/058, https://eprint.iacr.org/2026/058 | Through landscape.md §2.1; not re-read here |
