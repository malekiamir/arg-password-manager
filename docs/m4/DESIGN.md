# M4 design: family sharing

**Approved on 2027-01-01** with the recommended answer to every decision in section 13 (`docs/DECISIONS.md`, M4-01 to M4-15). Section 11 says what is built.

It applies `docs/PLAN.md` ("Hard limits", sections 3.4 to 3.6, 6, 9 and 10), `docs/DECISIONS.md`, `docs/THREAT_MODEL.md` section 5.8 and the specification (v0.12 when this was written; v0.13 since WP1, v0.14 since WP2). Where it disagrees with them, they win. Spec references read "04 §3.7" for section 3.7 of `docs/spec/04-sharing.md`.

## 1. Goal and exit criteria

**Goal (plan):** the family product, complete. A family has shared vaults, shares single logins with one person or only with that person's laptop, takes access back, and lets an organizer help a member who forgot the master password.

| Exit criterion (plan) | What M4 can do about it |
|---|---|
| The outside code audit has no open critical or high finding | I prepare the package for the auditors (WP14). The audit needs a firm and money (D-10), so it stays open until you engage one |
| A closed beta of about 50 households is running | **Not possible inside M4 as planned.** Households need signed installers, updates, a hosted server and email. All four are M5's. Decision 1 moves the beta behind them |
| The documents for the Cyber Resilience Act and the contact with a notified body have started | I draft the technical documents from what exists (WP14). The contact is yours, with counsel |

These three say nothing about whether sharing works. So M4 gets four criteria of its own, which I can show:

| Criterion | How M4 shows it |
|---|---|
| F-A. The family story works from beginning to end | One run with four people and six devices over the real server: found a family, invite, join, share in every way, take back, rotate, recover a member, leave. In tests on all three systems, and through the app's windows on this Mac |
| F-B. A hostile server and a hostile member get nothing | The attack suite of §10.2 |
| F-C. Who can open what is exactly who should | The access test of §10.3: thousands of random family histories, compared with a simple model after every step |
| F-D. Removing somebody gives a complete list of what they knew | The same test, and the offboarding drill of §10.4 |

## 2. Scope

| In M4 | Later |
|---|---|
| Families: Organizer, Adult, Restricted member (child or guest) | Businesses, groups, admin approval, barring a device, policies beyond a family's: M6. Until then the code refuses them |
| Inviting by a link that the organizer hands over, pasted into the new member's app | Opening the link with a click: M5, because macOS allows it only for an installed app (§3). QR codes: with the mobile apps |
| Shared vaults with view, edit or fill-only for each member | Vaults that only named devices may open (cut in P-08) |
| Single logins, from your own vault or a shared one: view or fill-only (decision 3) | |
| Sharing a login with named devices only | Checking by attestation that the device has a real chip, so tier A: M6. In M4, devices are tier B or C |
| Expiry dates; taking access back; keys and "exposed" logins renewed afterwards | Changing passwords at websites automatically: M7, for business systems only |
| Recovery of a member by an organizer, after 48 hours | Emergency access after a death: later (plan). Until then the Recovery Kit is that path |
| What happened in the family: a history made from signed entries | The full audit log with export: M6 |
| Names of members, encrypted, signed by an organizer | |
| Several vaults in the app, moving a login between them | Attachments, cards, passkeys |

## 3. Facts checked for this design

Checked on 2027-01-01 on this Mac, or read in the sources of §14.

| Question | Answer | Effect |
|---|---|---|
| What does the code have for families? | Reserved codes, and the labels of the cryptography. The core knows exactly one vault, in about 100 places of its main file, and the server has no table for families | A package of its own makes the core hold several vaults, before anything is shared (WP2) |
| A member who gets one login from your vault must check that vault's whole history (04 GV-10). Is that fast enough? | 0.21 ms for each signature in a release build. 10,000 changes take about 2 seconds, once | No snapshots are needed in M4 |
| Can a click on an invite link open Arg? | On macOS only for an app installed in `/Applications`. On Windows and Linux an installer registers it | Pasting in M4, clicking in M5 |
| Websites can offer a standard address for changing the password, `/.well-known/change-password`. How many do? | Of the 30 sites of M3, 7 in a way that a program can trust, 6 answer every address the same way, 17 do not | Not worth a connection from Arg to foreign sites. "Change password" opens the login's own address in your browser |
| Does the specification say who learns of a fill? | It contradicts itself. 04 §3.14 reports fills of shared logins to the vault's managers. 05 §5.3, rule 3, forbids the app to send anything about a fill | Decision 6 |
| Is the format for device-bound sharing settled? | No. Today's draft could be opened while Arg is locked, by a program of the same user (T-END-02) | Decision 4, before WP8 |
| Are tools for formal proofs at hand? | Neither ProVerif nor Tamarin is in Homebrew's main list | I ask before I install one (decision 9) |

## 4. How it works for a family

### 4.1 Founding and inviting

1. In **Family**, you choose "Create a family" and give it a name. You are its Organizer. Arg asks you to add a second Organizer soon, because a family without any Organizer cannot invite or share any more (06 §3.2).
2. "Invite" asks for a name and a role, and gives you a link. You hand it over yourself, in person or by your own messenger. Arg's server never sees the secret in it. It is valid for 7 days and for one person.
3. The new member pastes the link into Arg, sees the family's fingerprint, and agrees. Arg tells them plainly what an Organizer can do: see their devices, remove them, and recover their account after 48 hours. The last one can be switched off right there (D-05).
4. Your Arg then shows "Anna has accepted" and asks you to confirm. Only your device can complete this, so Anna waits until your Arg is open.

**Why the link matters:** both devices prove to each other that they know its secret. So the server can neither show Anna a false family nor give you a key of its own in Anna's place. Whoever steals the link before Anna uses it can join in her place. That is why you confirm.

### 4.2 Roles

| | Organizer | Adult | Restricted |
|---|---|---|---|
| Invite, remove, change roles | Yes | No | No |
| Create shared vaults | Yes | Yes | No |
| Share from their own vault | Yes | Yes | Yes, view or fill-only |
| Pass on what was shared with them | If allowed | If allowed | No (D-19) |
| Recover members | Yes, if they agreed | No | No |
| See members' devices and their tier | Yes | Yes | Yes |
| Read somebody's own vault | Only by a recovery that waits 48 hours and alerts every device | No | No |

### 4.3 Sharing

**A shared vault** is for what the family uses together. Each member has view, edit or fill-only in it. A new member sees everything in it, older versions included, and the dialog says so.

**A single login** stays in your vault. You choose one person, view or fill-only, an end date if you like, and "on all their devices" or "only on these". For a Restricted member, fill-only and "only on these" are chosen in advance (decision 8).

**What each word means,** in the dialog and in the help:

| Choice | The other person can | What protects it |
|---|---|---|
| View | See, copy and fill it | Nothing against them. It is theirs to know |
| Fill-only | Fill it with the extension. They see the title, the user name and the address | The app, not cryptography. The dialog says: "Stops casual viewing. A technical person can still extract it. Arg will ask you to change this password when you revoke access." |
| Only on these devices | Use it there, and nowhere else | The chip of that device. A recovery does not bring it back. Arg takes the device's word that it has a chip (tier B) |
| Edit (shared vaults) | All of that, and change it | Signatures: every device checks who was allowed to write |

Devices without a chip (tier C) get neither fill-only nor device-bound logins (D-04). The dialog shows which devices those are, before you share.

### 4.4 Taking access back

- **Remove a login, a vault or a person.** The server stops delivering at once. Your device then makes new keys, and what is written from then on is closed to them.
- **What they already had, they may know.** So every such login gets the mark **"Change this password"**, with a list in the sidebar, the most used first. "Change password" opens the site in your browser. The extension notices the new password and offers to save it, as since M3, and the mark goes away.
- You can also say "not needed", and the history shows who said so.
- **An end date** works the same way. The server stops on that day, and the first device of a manager that is online afterwards does the rest.
- **If a member loses a device,** or it is stolen, their shared logins get the same treatment.

### 4.5 When somebody leaves

They keep their own vault. They lose the shared vaults and what others shared with them. What they had shared from their own vault ends for the others. Shared vaults stay, and somebody who manages the vault takes over what they had arranged there (decision 7). If they alone managed it, an Organizer names a new manager, as long as somebody else can still open it. A vault that only they could open is lost to the family, and Arg says so before the removal.

### 4.6 Forgotten master password

1. The member installs Arg, or uses the computer they have, and chooses "Ask an organizer".
2. The organizer gives their own password and agrees. Their Arg shows six digits, which they read out by phone, and the member types them. So both know that no other computer is in between. All devices of the member and all organizers are told, and the member can cancel from any of them.
3. After 48 hours the organizer's Arg hands over the key, and the member chooses a new master password and gets a new Recovery Kit.

Only then does the member have everything back, except logins that were bound to their old devices. Those must be shared again. The organizer's Arg must be open twice, at the start and at the end.

**What this means between partners who separate:** an organizer can start this against the other's will. It takes 48 hours, every device shows it, and every device can stop it. A member can also withdraw the permission at any time, and Arg then renews their key.

### 4.7 History

**Family, History** shows who joined, left and changed role, who shared what with whom and ended it, and which logins were marked and settled. It is made on your device from signed entries, so the server cannot invent any. Each member sees what concerns the vaults they can open and the logins shared with them. Nothing else from anybody's own vault appears there. Fills are reported only as decision 6 says.

### 4.8 What M4 does not protect against

1. A person who may fill a login can extract its password with the browser's own tools. This cannot be prevented (plan, "Hard limits").
2. Arg believes a device that says it has a chip. Only attestation (M6) changes that.
3. The server sees who is in a family with whom, who shares with whom and when, and how many logins a vault has. It sees no names and no contents (05 §5.3).
4. A person with one login from your vault sees how many entries your vault has and when you change something, but not what.
5. End dates and the 48 hours are kept by the server and by honest apps, not by cryptography.
6. If no Organizer's Arg has been open for 7 days, new sharing pauses. Reading and filling go on.
7. An Organizer can remove anybody, and can change any role but the last Organizer's.

## 5. Specification v0.13

The specification describes sharing already. WP1 makes the changes that follow from section 13, before any code of M4:

| Part | Change | From |
|---|---|---|
| 01, 03, 06, 07 | A device list keeps only a hash of each wrapped account key and of each device's evidence. The content travels beside it, to the user's own devices. So it can be erased when an account is deleted | Decision 5 |
| 01, 04 | Device-bound sharing is sealed twice: for the chip of the device, and inside that for the user's key, which exists only while Arg is unlocked. One new label, one new kind | Decision 4 |
| 04, 05 | No edit right for a single item | Decision 3 |
| 04, 05 | Fill reports: who gets them, sealed how, sent when. One new label | Decision 6 |
| 03 | When two entries count as a fork; what an organizer's device says when it hears nothing from others | Decisions 10 and 11 |
| 03 | The inviter confirms who has accepted, before the new member is added. Today the device does it alone | §4.1 |
| 03, 04, 05 | What a version without businesses and groups answers to them | §2 |
| 05 | The full rule for several own vaults (§3.16, case 2), left open in M3 | `CHANGES.md` |

All formats stay provisional until outside reviewers have read them (M2-08). Before the beta, a change costs test data. After it, a change costs a migration. So the review has to come before the beta, and it may run while I build.

## 6. Client core

| Part | Plan |
|---|---|
| Several vaults | The core holds a set of vaults instead of one: your own, the shared ones, and for single shared logins the history of the vault they come from. Each has its own pin, its own queue and its own "held" state. A vault that fails a check is closed and named, and the others go on |
| Rosters | `arg-proto` gets the replay of a roster, used by the app and the server from the same source, as with device lists. New module `family.rs`: found, invite, join, roles, remove, leave, checkpoints, notices when somebody's devices change |
| Grants | `arg-proto` checks grants, revocations, wraps and queue entries. The state of a vault (05 §2.9) gains who may do what, at each entry. New module `share.rs` for sending, receiving and ending |
| Ending access | One module, `endings.rs`, finds what is not yet covered by a new key and does it: at each unlock, after each sync, and after each removal. It can stop anywhere and goes on later, as the generation code of M2 does |
| Recovery | `recover.rs` and `enroll.rs` get the organizer's path, on both sides |
| Lock | Keys of shared vaults live and die like those of your own. The gate of M3 covers them, and so does the memory scan |
| Fill-only | M3's mark on a test item becomes the real permission. No command returns a secret field of such an item. The user name can be shown and copied (decision 12) |
| Offline | Shared logins can be used offline for the same 14 days. A person whose access ended keeps what the device had until it is online again. The dialog says so |
| On disk | `profile.arg` gets format 3 with the pins of family and vaults |

## 7. Server

- **New tables:** rosters, invites and acceptances, checkpoints, grants with their revisions, revocations, queue entries, wraps for members, fill reports.
- **Who may read a vault's history and contents:** its owner, and everybody with a live grant, worked out from the signed entries with the code the client uses. A person with one shared login gets the whole history but only that login's content.
- **Who gets which key:** 04 §4.3. A fill-only or device-bound key goes only to devices of tier B.
- **Ends at once:** a removal deletes the person's keys and stops delivery in the same transaction. End dates are checked at each delivery and by a job.
- **Limits** for invites, recovery requests and reports, as for the existing calls. Requests from a member never make the server send free text to another.
- **Push:** new kinds of "something changed", without contents.
- **Never relied on:** 04 §4.4. The tests let a hostile server ignore every rule of this section.

## 8. App and extension

**New commands** go onto the allow-list, each with its check in the self-test. None returns a fill-only secret.

| Screen | Content |
|---|---|
| Sidebar | Your vault, each shared vault, "Shared with me", "Change these passwords" with a number |
| Family | Members with role, devices and tier; invites; "Add a second organizer"; leave |
| Joining | Paste the link; fingerprint; what an organizer can do; recovery yes or no |
| Share | Person, kind, devices, end date, and in one sentence what it does and does not prevent |
| Login | Who has it, since when, and how; stop sharing |
| Change these passwords | Login, why, since when; "Change password", "Not needed" |
| Recovery | For the member: the six digits and the time left. For the organizer: who asks, the digits, and the second step |
| History | §4.7 |
| Banners | "Sharing is paused: no organizer has been online for 7 days"; a recovery that runs; a fork |

**Extension:** shared logins appear in the same list, with "from Anna" or the vault's name. Fill-only ones have no "copy password". Saving asks for the vault if there is more than one, and your own is chosen in advance. Updating a login that you may only view or fill says why it cannot. No new permission is needed.

## 9. Repository changes

| Place | Change |
|---|---|
| `crates/arg-proto` | `roster.rs`, `invite.rs`, `grant.rs`, `queue.rs`; `vaultlog.rs` with grants |
| `crates/arg-crypto` | Two new labels; the others of 04 are there |
| `crates/arg-core` | §6 |
| `crates/arg-server` | `family.rs`, `grants.rs`; `vaults.rs` with readers |
| `crates/arg-connect`, `apps/extension` | Vault names, the origin of a login, permissions |
| `apps/desktop` | §8 |
| `docs/spec` | v0.13, and the test cases of 03, 04, 05 and 06 that waited for M4 |
| `formal/` (new, decision 9) | Models and their results |

No new outside package is planned. If one is needed after all, I ask first.

## 10. Testing

### 10.1 Layers

As in M2 and M3: test cases from the specification, checked by a second program that is written from the text alone; tests of the core against the real server and PostgreSQL; the self-test of the app; the browser tests. New: **a family in a box**, a helper that runs several people with several devices each in one test.

### 10.2 Attack suite

| Attack | Must end in |
|---|---|
| The server answers an invite with its own keys, or shows a false family | The secret of the link does not fit; nothing is stored |
| A stolen link is used by somebody else first | The inviter sees another person's fingerprint and name to confirm. The real guest is told that the link is used |
| The server gives a false key for a member, or swaps two members' keys | Keys come only from signed lists |
| The server hides that somebody was removed | New sharing stops after 7 days at the latest; a device that has seen the newer state stops at once |
| The server shows two members different families | Found at the first statement that crosses between them; both see a warning |
| The server hands out keys after the end, or to a tier C device | The app refuses what it can check. What it cannot is covered by new keys and the list |
| The server withholds a grant, a revocation or a key | "Waiting", never a wrong state; the warning after 24 hours as in M3 |
| A member gives themself a role, a vault or a right | Refused by every device |
| A removed member, or a removed device, signs afterwards, also with an old date | Refused |
| A member passes on more than they have, or passes on a fill-only login | Refused |
| A member signs somebody else's sealed key as their own | Refused (T-INS-05) |
| A Restricted member writes into a shared vault they may only see | Refused, also if the server accepts it |
| A member claims a fork to stop the family | Ends as decision 10 says |
| An organizer recovers a member who never agreed, or has withdrawn | Refused |
| An organizer recovers a member in secret, or before the 48 hours | Every device shows it. The time rests on the server, and the test records that |
| A device-bound login on another device, or while Arg is locked | Cannot be opened |
| A page or a hijacked extension asks for shared and fill-only logins | The limits of M3 hold over all vaults together |
| The app's own page asks for a fill-only secret by any command | Refused by each one |

### 10.3 The access test (F-C, F-D)

A program plays random histories: up to five people with two devices each, four vaults, and every step of section 4, with devices going offline and coming back in any order. Beside it runs a model of a few lines that says who should have what.

After every step three questions are asked:
1. Can each person open exactly what the model says?
2. Somebody with **everything the server ever had**, and the keys of a removed person: can they open anything written after the new keys?
3. Is every login that a person could ever open, and may no longer, on the list?

Short runs happen in every CI run, and a long one weekly with the fuzz job. Both are free.

### 10.4 Drills, disk, memory, fuzzing

- **Offboarding drill:** remove a member with access of every kind; the list is complete; new contents are closed to them; the time is measured.
- **No plaintext on disk** and **nothing in memory after a lock,** extended to shared vaults, invites and reports.
- **New fuzz targets:** roster entries, grants, invite links.

### 10.5 Formal models

If you agree (decision 9), I model two flows in which Arg composes cryptography on its own and where a mistake would be worst: joining by invite, and recovery by an organizer. A model finds orders of events that nobody thought of. It does not replace the reviewers, who get it too.

### 10.6 Security review

As in M3, I review the finished code against the plan, T-INS, T-RCP, T-SRV and T-REC, and write it up. I also write the code, so the outside audit stays necessary.

### 10.7 Every work package

As in M3 (`docs/m3/DESIGN.md` §9.6): formatting, lints for three systems, all tests, `deny`, `vet`, `npm audit`, type checks. For each new rule I undo it once and see a test fail.

## 11. Work packages, in order

| WP | Content | Done when |
|---|---|---|
| 1 | Specification v0.13. Device lists with hashes (decision 5), in the code too | Test cases for the new forms pass; an account deletion leaves no wrapped key on the server |
| 2 | The core holds several vaults | All tests of M1 to M3 pass unchanged; a second own vault works in tests, with a fill from both |
| 3 | Rosters, invites and checkpoints in `arg-proto`, and the server's part | The test cases of 03 pass, and the second checker agrees |
| 4 | Founding, inviting, joining, roles, leaving, in the core | Two people join over the real server; the attacks on invites fail. The model of joining, if you agree |
| 5 | Grants and shared vaults; names | Three people read and write a shared vault by their rights; cases of 04 and 05 pass |
| 6 | Single logins: view and fill-only | Shared logins are filled by the extension; no command returns a fill-only secret |
| 7 | Ending access: revoke, end dates, new keys, removal of a member, the list | The access test passes for everything up to here |
| 8 | Device-bound logins | They open only in the named chip and only while unlocked. **Needs the run on your Windows PC first** (§12) |
| 9 | Recovery by an organizer | The drill passes, with cancelling and withdrawing. The model of it, if you agree |
| 10 | App, first half: vaults, family, inviting, joining | Two copies of the app on this Mac found a family by hand |
| 11 | App, second half: share, list, recovery, history; the extension; fill reports | The family story (F-A) through the windows; self-test and browser tests pass |
| 12 | The whole attack suite; long runs of the access test; fuzzing; disk and memory | §10.2 to §10.4 pass |
| 13 | Windows and Linux; a family over two computers | CI passes on all three systems; the kit for your PC is ready |
| 14 | Security review; the package for the auditors; drafts for the Cyber Resilience Act; the report | Then stop for your review |

I stop after each package, as before.

### As built

**WP1, 2027-01-01.** Specification v0.13 and the device list with hashes are done. `docs/spec/CHANGES.md` lists what changed, and DECISIONS M4-16 to M4-21 list my own choices.

- **Format:** a generation record is 136 or 168 bytes instead of 221 or 297. What it names travels beside the entry (03 §2.2), and the server refuses an entry without it.
- **Server:** two new tables hold wrapped account keys and device evidence, apart from the list. A deletion empties both. A test then finds every table empty, except the one that counts requests. Today the list goes too, because nobody else needs it yet. So the test also looks into the list before the deletion: no entry holds a wrapped key. The case of a list that must stay gets its test with rosters (WP3).
- **Client:** it fetches the older keys it lacks, checks each against the list and keeps them in its cache (`arg-core`, new module `chain.rs`).
- **Accounts made before this package no longer open.** There were only test accounts.
- **Test cases:** one new file, 66 in all, and 22 changed. A second checker, written in Python from the specification and not part of the repository, agrees with the changed ones. Each new rule was undone once, 14 in all, and a test noticed each time.
- **Text without code yet:** everything else in v0.13. The later packages build it.

**WP2, 2027-01-02.** The core holds several vaults of your own. Shared ones use the same parts from WP5 on. Specification v0.14 has a few sentences more, and DECISIONS M4-22 to M4-26 list my own choices. The app has no window for a second vault yet (WP10), so nothing looks different today.

- **Core:** the new module `vaults.rs` opens each vault, checks how this device came by it, and decides whether it is open, unconfirmed or closed. What is wrong with one vault stays with that vault. Each has its own pin, queue and rows in the cache. Files from before this package are read and converted.
- **Commands:** list the vaults, create one, rename one, confirm one, list the items of one, move an item. An item of the first vault keeps its plain id; any other one carries its vault's id too, because two vaults can hold the same item id.
- **Browser:** it gets logins from every confirmed vault, and new logins go to the first one. The limits of M3 count over all vaults together.
- **Server:** one more case of an existing call, for a vault that is created after the sign-up.
- **Done when:** a second vault of one's own works in tests, with a fill from both. All tests of M1 to M3 pass, but **one of them is not unchanged**. It cuts a profile down to the form of M2, and had to learn how long the new form is. What it checks is the same.
- **New tests:** 28, and the memory scan now has a second vault too. They include a removal, a recovery, a broken vault, a server that hides or denies a vault, work without a connection, and a lost cache. Each new rule was undone once, 40 in all, and a test noticed each time.
- **Left for WP10, the windows:** the list of vaults with their state; the question before an unconfirmed vault is used; the vaults that a recovery took over (05 §3.16, case 4: after showing them); the names of vaults that only this device has, before it removes itself; the choice of a vault when something is saved.

## 12. What M4 needs from you

| What | By when | Why |
|---|---|---|
| The run on your Windows PC (`docs/m1/hardware-runs.md`, `docs/m2/cross-machine.md`) | Before WP8 | It shows whether Arg can use the chip of a real Windows computer. If it cannot, Windows computers are tier C, and no Windows user could receive a fill-only or device-bound login |
| Outside reviewers for the specification | The sooner the better, at the latest before the beta | §5 |
| A firm for the code audit, counsel for the Cyber Resilience Act | The end of M4 | Exit criteria of the plan |
| For the beta: a hosting provider in the EU, an email provider, developer accounts for signing | Before M5 | Decision 1. Accounts and contracts take time |

**This machine and CI:** 8.9 GB are free. Builds stop below 3 GB. M4 needs about 1 GB more, by the experience of M3. CI stays on GitHub's free runners.

## 13. Decisions

All decided on 2027-01-01 as recommended. Decision *n* of this table is M4-*n* in `docs/DECISIONS.md`, and the paragraph below it is M4-15.

| # | Decision | Options | Recommendation |
|---|---|---|---|
| 1 | The beta with about 50 households | (a) M4 ends with sharing built, tested and reviewed by me. The beta starts in M5, as soon as installers, updates, hosting and email exist, and after the outside review. (b) M4 takes those four things from M5 first: M4 gets much longer, and costs for hosting and signing begin earlier | (a). Nobody should trust Arg with real passwords before an outside review |
| 2 | Building before the outside review | (a) I build now, and the formats stay provisional. What the reviewers find may mean doing parts again. (b) M4 waits for them | (a), which you chose with "start m4". The review must come before the beta |
| 3 | Editing a single shared login | (a) Single logins are shared as view or fill-only. To edit together, use a shared vault. (b) Also edit for a single login: the other person's device then writes into your own vault | (a). Nobody but you ever writes into your vault, which removes a whole class of conflicts and attacks |
| 4 | The format for "only on these devices" | (a) Sealed twice, so the chip and an unlocked Arg are both needed. (b) A second chip key with a password of its own. (c) As today: a program of the same user could open such logins while Arg is locked | (a). It keeps the plan's promise, and is the same on all systems |
| 5 | What stays after an account is deleted | (a) Change the device list now, so that wrapped keys and device evidence can be erased. Existing test accounts become unusable. (b) Leave it, and say in the privacy text that they stay | (a). This is the last cheap moment: families make the server keep those lists |
| 6 | Who learns that a shared login was filled | (a) Only for fill-only logins: the person who shared it, or the managers of the vault. Sealed, so the server cannot read it, and sent in batches at most once an hour. The recipient is told so. (b) For every shared login. (c) Nobody | (a). The plan counts on it for fill-only. For a login that somebody may see anyway, it would only be surveillance inside a family |
| 7 | When a member leaves | (a) Shared vaults stay, and a manager's Arg takes over what the member had arranged there (§4.5). What they shared from their own vault ends. (b) Everything they had shared ends | (a) |
| 8 | What is chosen in advance for a Restricted member | (a) Fill-only, and only on named devices if they have a chip. No end date. (b) Also an end date. (c) Nothing in advance | (a). The threat model also names an end date, but a child's streaming login that stops every month teaches people to ignore the list |
| 9 | Formal models by me | (a) Two: joining, and recovery by an organizer. It needs a tool of some hundred megabytes, and I ask before installing it. (b) None; leave it to the reviewers | (a). Without reviewers so far, it is the only independent check of the order of events |
| 10 | A member who reports a false fork | (a) Only two contradicting entries, both by people who had the right to write them, stop the family. Anything less gives a warning that names the member. (b) Any contradiction stops it, so a child could block the family | (a), to be confirmed by the reviewers |
| 11 | An organizer's device that hears nothing from the family's other organizer devices for 7 days | (a) It warns, and sharing goes on. (b) It stops sharing, as the specification recommends | (a). An old laptop in a drawer would otherwise stop the family's sharing. In M6, businesses get (b) |
| 12 | The user name of a fill-only login | (a) It can be seen and copied. (b) Hidden too, as in M3 | (a). It is not a secret, and logins in two steps need it |
| 13 | Children without an email address | (a) In M4 each account needs an address; an alias of a parent's works. Names without email are decided before the beta. (b) Build them now | (a) |
| 14 | Branch and pushes | (a) Branch `m4`, one commit per package, and a standing yes to push **only this branch** after each package, so that CI tests Windows and Linux every time. `main` only with a new yes. (b) As before: every push needs its own yes | (a). In M3, faults on Windows and Linux showed only at the end, and it took seven rounds to fix them. CI is free now |

Also taken as the specification recommends, unless you object: the account key is renewed when an organizer's permission is withdrawn (OQ-01); if you are in two families, the members of one can see who is in the other, once an organizer of the other has recovered your account (OQ-18); the recovery request is not checked by every device (OQ-19). OQ-14, OQ-17, OQ-30 and OQ-32 concern businesses and wait for M6. OQ-31, a family whose only Organizer is gone, stays as it is: the Recovery Kit, or a new family.

## 14. Sources

- Deep links: https://v2.tauri.app/plugin/deep-linking/, read 2027-01-01.
- The standard address for changing a password: https://w3c.github.io/webappsec-change-password-url/. The 30 sites of `docs/m3/TOP_SITES.md` were asked for it on 2027-01-01 with plain requests, without an account. To see which answers can be trusted, each was also asked for an address that cannot exist.
- Speed: 2,000 signatures over 900 bytes with `arg-crypto` in a release build, three runs, 208 to 210 µs each, on this Mac.
- Everything else: the plan, the specification, the threat model and the decisions of this repository.
