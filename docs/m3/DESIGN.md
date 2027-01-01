# M3 design: browser extension

**Approved on 2026-12-24** with the recommended answer to every decision in section 12 (`docs/DECISIONS.md`, M3-01 to M3-11).

It applies `docs/PLAN.md` sections 7, 9 and 10 (M3), `docs/DECISIONS.md`, `docs/THREAT_MODEL.md` section 5.7 and the specification (v0.3 when this was written; v0.12 since WP13). Where it disagrees with them, they win. Decisions 4 and 5 would change two things M1 built. Spec references read "04 §3.7" for section 3.7 of `docs/spec/04-sharing.md`.

## 1. Goal and exit criteria

**Goal (plan):** safe autofill in Chromium browsers and Firefox.

| Exit criterion (plan) | How M3 shows it |
|---|---|
| The clickjacking and frame suite passes | The attack suite of §9.2, in Chrome and in Firefox. Every attack must end as its row says |
| Fill works on the agreed top-sites list | The 30 sites of §9.3: at least 27 filled correctly, and no password in a wrong field on any of them (decision 7) |
| An extension-specific security review is done | §9.5. I review it in WP13 and write it up. I also wrote the code, so the report keeps this criterion open until an outside reviewer has done it too (decision 8) |

M3 also carries work from earlier milestones:

| Task | Source |
|---|---|
| The warning after 24 hours of withheld data (03 §3.4) | M2-28 |
| The spec vectors deferred in M2-21 (g) | M2-28 |
| Spec v0.4 with the notes M2 left | M2-28 |
| Research: can the app check the installed extension's files? | P-10 (B) |

## 2. Scope

| In M3 | Later |
|---|---|
| Fill the user name, password and TOTP code when the user presses the Arg button or a keyboard shortcut | Filling without a press: never (plan §7) |
| Chrome, Edge, Brave, Vivaldi, Chromium and Firefox (decision 6) | Safari and mobile browsers; browsers installed as Snap or Flatpak |
| Save a login typed on a page, update a changed password, create a password at sign-up | Cards and addresses (no item type yet); passkeys (M7) |
| An optional automatic "save this login?" (decision 1) | |
| Exact address by default, whole domain per login (05 §2.2); a warning on look-alike domains | |
| The fill-only path: the core gives such a password to the fill channel and to nothing else, tested with a test item | Real fill-only items: M4 |
| A list of fills, kept on the device | Reporting fills of shared items (04 §3.14): M4 |
| The extension loaded by hand in developer mode | Browser stores and installers: M5 (decision 9) |
| The toolbar popup and the shortcut | The side panel that plan §7 also names: the popup and the shortcut cover M3 |

## 3. Facts checked for this design

Checked on 2026-12-24 in the browsers' documentation (§13) and with a probe on this Mac: Chrome 159 with a throwaway profile, outside the repository.

| Question | Answer | What follows |
|---|---|---|
| What can the extension reach without any site permission? | Before the button is pressed: nothing, not even the tab's address. After it: the page and its same-origin frames, until the tab leaves the site. Never cross-origin or sandboxed frames (probe). Firefox documents the same, but its access already ends when any new page loads | The browser itself enforces most of plan §7, and Arg asks for no site access at install |
| Can a fill land in the wrong page if the tab moves on? | No, if the script is sent to one document: after a reload Chrome refused it (probe). Firefox can do this since version 153, its current long-term release | Fills go to a document, not to a tab. Firefox 153 is the minimum |
| Does the list of allowed extension IDs prove who is calling? | No. The ID follows from a public key inside the extension, so any program can load its own extension under our ID into a genuine browser. The probe did this with a key of its own | Pairing with a secret key carries the weight. The ID and the browser's signature are a second line |
| Does the Noise library (`snow`) work in WebAssembly? It was unverified in `docs/research/libraries.md` | Yes. Pairing and session handshakes ran, about 1 ms each, and a wrong pairing code failed. 102 KB, and its only import is the browser's random numbers | The plan's choice stands. Two packages are new to the repository: `snow` and `curve25519-dalek` |
| Can tests run without touching your own browser? | Yes. Chrome looks for the helper program inside the throwaway profile (probe) | No browser download for the Chrome tests |
| Is the 2025 clickjacking research still current? | Two of the 11 password managers it tested were still listed as vulnerable in January 2026. Its author calls a separate window, outside the page, the safest fix | The plan's rule stands: no Arg interface inside a page |
| What if someone steals our Chrome store account? | The store can demand that every upload is signed with our own key | Adopt it when we publish (M5); it strengthens P-10 (A) |
| Does Firefox ask for consent at install? | Yes. Mozilla counts data handed to a program outside the browser as transmitted | The extension declares that it handles sign-in data |

Checked later: Firefox does not close the popup when it asks for a permission (WP8). Where Edge, Brave and Vivaldi look for the helper, and how each browser starts it on Windows (WP11, §10 and §13).

## 4. How it works

### 4.1 Parts

```
web page ◄── script, only after a press ── extension ── browser ── arg-host ── Arg app
                                               └─────── encrypted channel ────────┘
```

| Part | Job | What it holds |
|---|---|---|
| Extension | The popup; finds the login fields and fills them | One channel key per browser profile. No vault key. A password only while it fills it |
| `arg-host` | A small program the browser starts. It passes sealed messages to the app and back | Nothing |
| Arg app | Decides which logins match, hands them out one at a time, saves new ones | Everything, as today |

The extension needs the app. The master password is never typed in the browser.

### 4.2 Connecting a browser, once per browser profile

1. In Arg: Settings, Browsers, "Connect a browser". Arg shows a one-time code of 28 letters and digits, valid for 2 minutes, with a Copy button that follows the clipboard rules.
2. In the browser: the Arg button opens a page of the extension. The user pastes the code.
3. Each side proves that it knows the code, and they exchange keys.
4. Arg names the program that connected, for example "Google Chrome, signed by Google LLC". If it cannot identify the program, it says so and asks.

From then on each side accepts only the other's key, and Arg accepts it only from the same browser program. "Disconnect" in Arg or in the extension ends it.

### 4.3 Filling a login

1. The user presses the Arg button or the shortcut. Before that, nothing of Arg is in the page.
2. The extension reads the page's address and finds its login fields.
3. It asks the app which logins match. The app answers with titles and user names.
4. The user picks one; Enter takes the first.
5. The app checks the match again and sends that login's user name and password.
6. The extension fills the same document it read in step 2. If the page has changed, the browser refuses.

Rules:
- HTTPS pages only, with no exception. A saved `http://` address counts as the `https://` address of the same host.
- The password goes only into a visible password field, and never into a field for a new password. A TOTP code goes only into a one-time-code field.
- Arg never submits the form. A two-step login takes one press per step.
- A second shortcut fills at once if exactly one login matches, and opens the popup otherwise.
- The popup never shows a password. "Copy" in the popup makes the app put the value on the clipboard, so the extension does not see it.
- The popup has no search over the whole vault. It would invite filling a login on the wrong site, and it would show a hijacked extension every title.

### 4.4 Login forms inside another site's frame

Some sites show their login form in a frame from another address. The extension cannot reach it without permission (§3), and cannot know whether it holds a form. So if the page itself has no login form, the popup names both sites and asks: "This page shows a part of login.example inside shop.example. Is the login form there?" If the user agrees, the browser asks for access to that one site. The app then matches on the frame's own address, the popup says "This form belongs to login.example, inside shop.example", and the extension gives the access back when the popup closes.

### 4.5 Saving, updating and creating

- **Save:** if the page holds a typed login that Arg does not have, the popup offers to save it.
- **Update:** if the user name is known and the password differs, the popup offers to update that login. The old password stays in the item's history (D-20).
- **Create:** on a sign-up or password-change form, the app creates a password and saves it first. The extension then fills it, so a password is never lost.
- **Automatic question, off by default (decision 1):** the user can switch it on for one site or for all, and the browser asks for that access. A small script then notices when a login form is sent, passes the login to the app and marks the toolbar button. The question appears in the popup, never in the page. The app keeps the login in memory for at most 5 minutes. While Arg is locked, nothing is kept and nothing is asked. On a page where the user has already pressed the button, this works without extra access until that page is left.

### 4.6 What the popup shows

| Situation | Popup |
|---|---|
| Not connected | "Connect this browser to Arg" |
| Arg not running, or not installed | What to start, and that Arg does not work with Snap and Flatpak browsers |
| Arg locked | A button that brings Arg's window to the front |
| Logins match | Titles and user names; Enter fills the first |
| No match, but a login on the same domain | "Use your login for www.example.com on login.example.com too?" One click adds the address to that login |
| No match, but a look-alike | "You have a login for paypal.com. This page is paypa1.com." Nothing to fill |
| No match | Save the typed login, or create a password |
| Not HTTPS, or a browser page | Why Arg does not fill here |
| The page is open in a tab or a window instead (since WP9) | "This works only from Arg's button in the toolbar." Nothing to fill |

### 4.7 What M3 does not protect against

1. The page itself, and any other extension allowed on it, can read what was filled.
2. A program running under your user account can copy the extension's key and ask for logins while Arg is unlocked. The limit and the list of fills (§6) make that slower and visible, not impossible.
3. A malicious update of our own extension could do the same (T-SUP-04).
4. JavaScript cannot wipe memory, so a filled password can stay in the browser's memory for a while.
5. The browser itself may offer to save what Arg filled. From M4 on, that includes fill-only passwords (L-01).
6. If you click a certificate warning away, Arg treats that page like any other `https` page: an extension does not learn of the warning.
7. A login form in a frame of another site cannot see whether the page around it hides or covers it. Arg therefore asks first and names both sites (§4.4).
8. A picture, a canvas or generated content that lies over a field and lets clicks through is not recognised as a cover. The field still belongs to the site that the login is for.
9. Another extension can open Arg's connection page in a tab. It works there, because that is where it belongs, but it needs your clicks: "Disconnect" would be a nuisance, and access to all sites also needs a yes in the browser's own question.

## 5. The channel

A new spec part, 08, defines it (WP2). The browser and `arg-host` only carry it.

| Item | Choice |
|---|---|
| Pairing | `Noise_XXpsk3_25519_ChaChaPoly_SHA256`. The code's 128 random bits give the pre-shared key |
| Each connection | `Noise_KK_25519_ChaChaPoly_SHA256` with both keys pinned and fresh one-time keys |
| Bound into both | Protocol version, extension ID, pairing id. No negotiation: an unknown version is refused with "update Arg" or "update the extension" |
| Messages | Arg encoding (00 §4), at most 64 KiB, one request at a time. The app never sends anything unasked |
| The app's key | In the encrypted cache, so it is there only while Arg is unlocked |
| The extension's key | In the extension's own browser storage, out of reach of web pages and of the scripts Arg puts into them |
| While Arg is locked | No channel. Arg answers "locked" or "not connected" in the clear, and can bring its window forward |
| When Arg locks | Every channel ends |

Both patterns respect the audit's finding on pre-shared keys (T-EXT-01). `snow` does not wipe its keys from memory; that stays a recorded risk.

| Request from the extension | Answer |
|---|---|
| Match (page address; frame address if any) | Titles, user names, which fields exist; look-alike or same-domain hint |
| Fill (login, address, user name and password, or code) | Those values only |
| Copy (login, address, field) | Done; the app's clipboard holds it |
| Check (address, typed login) | New, changed or known |
| Save, update, or add an address | Done |
| Create a password (address, user name) | The new password, already saved |
| A new password for a login (address, login) | The same |
| Offer (address, typed login), only for the automatic question | New, changed or known. The app keeps it for 5 minutes |
| What waits | Addresses and user names of the typed logins, no passwords |
| Settle (one of them: save, update or drop) | Done |

## 6. Client core

| Part | Rule |
|---|---|
| Addresses | Compared as scheme, host and port, by the standard URL rules. A login set to "whole domain" compares the registrable domain, using a copy of the Public Suffix List that ships with the core (its private part included, so two `github.io` sites differ). "Never fill" is respected |
| Look-alikes | One or two changed letters, letters that look alike from other alphabets, a known name inside another domain, or another ending. Only a warning |
| Handing out a password | Only for one login at a time, after a second address check, and only to the fill channel. The core cannot check that a user pressed the button or that the address is true: it relies on the extension for both, and the spec says so |
| Limit (decision 3) | After 10 different logins in 10 minutes, or 50 in a day, per browser, Arg asks in its own window |
| List of fills | Login, browser and time; no web addresses. The last 500, in the encrypted cache. It never leaves the device (04 §3.14) |
| Fill-only | Each item carries the permission it was shared with; until M4 that is always "full". A test item marked fill-only must be refused by reveal, copy, export, history and every app command, and served by the fill channel |
| Speed | Today the app holds one lock during server requests, up to 40 seconds if the server does not answer. A fill must not wait for that, so the core keeps a read-only view of the logins that the fill channel reads on its own. Locking empties that view first, without waiting either |
| Auto-lock | A fill counts as use of Arg; an open channel does not. Decision 4 decides what else does |

## 7. Desktop app

**New commands.** The window stays untrusted, and none of them returns a password. The pairing code is shown there, but it works once and for 2 minutes.

| Command | Returns |
|---|---|
| `browsers()` | Browsers found, which can start Arg's helper and what stands in the way, which are connected, last use |
| `set_browser_enabled(browser, on)` | Writes or removes the small registration file that lets that browser start `arg-host`. Only on the user's switch, and only while Arg is unlocked |
| `pair_begin()`, `pair_status()`, `pair_copy_code()`, `pair_accept()`, `pair_cancel()` | The code, once; progress; the program that connected |
| `disconnect_browser(id)` | Outcome |
| `fills()` | The list of fills |
| `answer_limit(id, more)` | The answer to the question after a limit: one hour without limits, or leave the limit in force |
| `rename_device(id, name)` | A name for one of the user's devices (M3-20) |
| `quit()` | Ends Arg, which locks it. For the systems where closing only minimises the window |

**Screens:** Browsers in Settings, the list of fills, the limit question, and the settings of decisions 4 and 5.

**One Arg at a time:** starting Arg again brings the running one forward (08 §3.3, item 8).

| System | Local connection | Which program is calling | When the window is closed (decision 5) |
|---|---|---|---|
| macOS | Socket in Arg's own folder, this user only | The browser's code signature | Arg stays in the Dock |
| Windows | Socket in Arg's own folder, this user only (M3-70) | The browser's signature and the name of its file | Arg's icon in the notification area brings it back |
| Linux | Socket in the user's runtime folder, this user only | Only the program's path, and whether anybody but the administrator could change the program there: Linux has no signatures | The window minimises, since plain GNOME shows no such icons |

## 8. Repository changes

| Where | What |
|---|---|
| `apps/extension/` (new, WP5) | The extension in TypeScript, with the desktop UI's pinned tools (preact, esbuild, typescript) and no new npm package. One build for Chromium and one for Firefox |
| `crates/arg-channel` (new) | The Noise channel around `snow`, built for the app and for WebAssembly from the same source |
| `crates/arg-host` (new) | The helper program |
| `crates/arg-connect` (new, WP4) | The app's end: listens for the helper, pairs browsers, answers them. Apart from the window, so that the browser tests can use it |
| `arg-core` | §6 |
| `arg-proto` | 08's messages |
| `arg-platform` | Local connection, the caller check, idle time |
| `apps/desktop` | §7 |
| `docs/spec/08-extension.md` (new) | The channel, the messages, the address rules |

- **Permissions of the extension:** `activeTab`, `scripting` and `nativeMessaging`. Access to sites is optional and only ever asked for by the user's action. The build fails if this list grows, or if more than one script sends a message and more than one part listens (WP7).
- **Extension ID:** M3 uses a development ID, which release builds refuse. The real one comes with the stores (M5).
- **No outside code:** a strict content-security policy with WebAssembly as its only relaxation, nothing web pages can load, and no other extension or page may connect.
- **Supply chain:** `snow =0.10.3` is past the 14-day rule. Both new packages go through `cargo vet`. The SBOM covers the extension.

## 9. Testing

### 9.1 Layers

- **Rust:** unit and property tests for addresses, the domain list (with its official test cases), look-alikes, limits and messages; 08's vectors on both builds.
- **Real browsers:** a small driver without packages starts Chrome and Firefox with throwaway profiles, presses the real toolbar button and reads the result. Test sites run on this machine over HTTPS under made-up names such as `bank.test`.
- **Form samples:** small hand-written copies of the form shapes the 30 sites use, so that CI needs no outside site.

### 9.2 Attack suite (exit criterion)

"B" is a test that runs in Chrome and in Firefox (`apps/extension/test/browser`). The others are Rust tests of `arg-channel`, `arg-host`, `arg-platform` and `arg-core`.

| Attack | Must end in | Shown by |
|---|---|---|
| The page fakes clicks, focus or messages to start a fill | Nothing. No Arg code is in the page | B: *a page pretends to be the user, and talks to Arg*; *a press alone changes nothing in the page* |
| Every method of the 2025 clickjacking research (six, plus its top-layer variant) | Nothing to click. The page is unchanged before and after the button is pressed | B: *clickjacking finds nothing of Arg to click on*, also with the automatic question on for all sites |
| Hidden, covered or off-screen login fields | Not filled | B: *fields that nobody sees are not filled* |
| The page replaces built-in functions or swaps the field's type | A correct fill, or none | B: *pages that are built differently, or that get in the way, are filled*; *a password field that changes meanwhile stays empty* |
| Another port, `http`, a subdomain, a trailing dot, a user name in the address, look-alike letters | No match; the warning where §6 says so | B: *addresses that are not the one of the login*; *addresses without a login* |
| The tab reloads or moves to another site between reading and filling | Refused | B: *a tab that has moved on gets nothing* |
| A hostile page frames the real login page | Nothing without the second question, which names both sites | B: *a form in a frame of another site is filled only after a second question* |
| The real page contains a hostile frame with a login form | Never offered as the page's own form | B: *a hostile frame in the real page* |
| Sandboxed, `srcdoc`, `blob:` and `data:` frames | Not filled | B: *forms in frames of the same site* |
| The frame changes after the user agreed | Refused | B: *frames of another site that are not what they seem* |
| A page or another extension sends messages to Arg's extension or its helper | No answer | B: *another extension talks to Arg and to its helper*, and the first row's test |
| A page makes up logins after a click, as many as it can | At most four in 30 seconds reach Arg, and the newest counts | B: *a page makes up logins after a click, as many as it can* |
| A page names its elements like things of Arg, or fills its fields with what Arg cannot take | Arg works as on any other page | B: *a page names its elements like things of Arg*; *a page fills its form with what Arg cannot take* |
| A page or another extension opens Arg's pages | A page cannot. An extension can, but Arg's popup does nothing outside the popup of its button (M3-56) | B: *another extension opens the popup in a tab or a window*, and the first row's test |
| A program connects to the app without pairing | "Not connected", and nothing else | `connect.rs`: `other_programs_and_extensions_are_refused` |
| A genuine browser runs a copy of the extension under the same ID, without its key | The handshake fails | B: *the same extension without its key, or with another one* |
| A program in the middle during pairing; an expired or used code | Pairing fails | `channel.rs`: `a_program_in_the_middle_cannot_pair`, `a_code_works_once`, `a_code_ends_with_time_and_with_a_new_one`; `connect.rs`: `pairings_that_do_not_come_about` |
| Replayed, altered or oversized messages; another version | The connection closes | `channel.rs`: `a_changed_bit_in_any_handshake_message`, `transport_messages_replayed_reordered_changed`, `a_replayed_first_message_leads_nowhere`, `hostile_bytes`; fuzz target `channel` |
| Another user of the same computer connects | Refused by the system | `local.rs`: `one_app_listens_and_only_for_this_user`, which checks the access rights, and `another_user_is_turned_away`, which runs a program as a second user. That one runs in CI only, on all three systems |
| A paired extension asks for a login under an address that does not match | Refused | `fill.rs`: `a_browser_is_given_one_login`; fuzz target `address` |
| A paired extension collects logins | Arg asks at the limit | `fill.rs`: `limits_hold_across_a_lock_and_a_restart`; B: *a browser that asks for many logins has to wait for the user* |
| A paired extension uses the user's yes to one limit for another one | Only what was asked about is allowed | `browsers.rs`: `a_yes_lifts_the_limit_on_changes_only_if_it_was_about_changes`, `a_question_about_a_limit_stays_until_it_is_answered` |
| A paired extension fills again and again so that Arg never locks | Arg locks as if nothing had been filled | `fill.rs`: `fills_without_a_person_do_not_keep_arg_unlocked` |
| Any command, export or copy of a fill-only item | Refused; only the fill channel serves it | `fill.rs`: `a_fill_only_login_leaves_only_through_the_channel` |
| Arg locks in the middle of a request | No password; the channel ends | `channel.rs`: `a_lock_ends_the_answer`; B: *Arg is locked, has quit or cannot be reached* |

### 9.3 Top sites (exit criterion)

Proposed list; change it freely (decision 7). The Italian sites are my guess, because plan §8 mentions Italy's rules.

- **International (25):** Google, Microsoft, Apple, Amazon, Facebook, Instagram, X, LinkedIn, GitHub, Netflix, Spotify, Disney+, PayPal, eBay, Booking.com, Airbnb, Dropbox, Adobe, Reddit, Wikipedia, Steam, Discord, OpenAI, Zoom, WordPress.com.
- **Shops and Italian services (5):** IKEA, Zalando, Poste Italiane, Intesa Sanpaolo, Trenitalia.

**How:** a real browser on this Mac opens each public login page, Arg fills a made-up login, and a check reads which fields hold it. The form is never submitted and no account is used. Sites that block automation are done by hand. The report lists every site with its result.

### 9.4 Disk, memory and fuzzing

- **No plaintext on disk** (M1 §8.5): extended to pairing, filling, saving and updating. Arg's folders and the test browser's whole folder are searched for every test password and pairing code.
- **Lock scan:** after a lock, no channel key and no handed-out password is left in the app's memory, except what `snow` leaves (§5), which the report states.
- **Fuzzing:** two new targets, channel messages and addresses.

### 9.5 Security review (exit criterion)

A checklist built from plan §7, T-EXT, T-WEB and T-SUP-04, applied line by line to the finished code, with findings and fixes in `docs/m3/SECURITY_REVIEW.md`.

### 9.6 Every work package

As in M2: fmt, clippy on macOS with the Windows and Linux cross-checks, tests, deny and vet, and now the TypeScript check and the extension's build.

## 10. Work packages, in order

| WP | Content | Done when |
|---|---|---|
| 1 | Carried work: the 24-hour warning, the deferred vectors, spec v0.4 | Tests and vectors pass; `docs/spec/CHANGES.md` lists v0.4. The outside reviewers can then get a complete spec |
| 2 | Spec part 08; `arg-channel` for both builds; new threat-model rows | 08's vectors pass on both builds; a program in the middle fails |
| 3 | Core: §6; the extra server call for an interrupted recovery (M3-21) | Its tests pass; the fill-only test item leaves the core only through the fill channel; a fill and a lock both work while a server request hangs |
| 4 | App side: `arg-host`, local connection, caller check on macOS, pairing | A test client pairs and fetches one login from the running app on this Mac |
| 5 | Extension for Chromium: popup, connect page, fill on the page itself; the test driver | A first complete fill in Chrome on this Mac |
| 6 | Forms: two-step logins, sign-up and change forms, TOTP, frames | The form samples pass |
| 7 | Save, update, create; the optional automatic question | Their browser tests pass |
| 8 | Firefox | The tests of WP5 to WP7 pass in Firefox |
| 9 | Attack suite, disk and lock scans, fuzz targets | §9.2 and §9.4 pass in both browsers |
| 10 | Desktop screens; decisions 4 and 5; device names (M3-20); self-test extended | The self-test passes, and you can connect your own browser |
| 11 | Windows and Linux; two CI jobs; the lock events of both (M3-53) | The suites pass in CI on both systems |
| 12 | The top-sites run | §9.3 is met |
| 13 | Security review; a note on P-10 (B); the M3 report | Then stop for your review |

### As built

**WP1, 2026-12-24.** The 24-hour warning, the vectors of M2-21 (g) and spec v0.4 are done. `docs/spec/CHANGES.md` lists what changed in the spec, and DECISIONS M3-12 to M3-19 list the choices and the bugs found on the way.

- **Core:** a new module `held.rs` records logs that wait for data. `profile.arg` has format 2. Format 1 is read and rewritten at the next unlock, but an app built before WP1 cannot read format 2.
- **App:** the sidebar and three banners show a sync problem. The other new texts are the conflict mark, recovery contacts and the offline-unlock failures.
- **Vectors:** nine new files, 59 in all. A second checker, written in Python from the spec and not part of the repository, agrees with them. `docs/spec/vectors/README.md` lists what still waits for M4 and M6. Items 1 and 5 of 07 section 6.2 have code but no file.
- **Not done, found while testing:** the lost commit answer of a recovery (M3-16, c). It needs one more server call.

**WP2, 2026-12-25.** Spec part 08, `arg-channel` for both builds and the threat-model rows T-EXT-01 to T-EXT-08 are done. DECISIONS M3-22 to M3-27 list the choices.

- **Test cases:** 190 in five files. The app's build passes all of them, and the WebAssembly module passes the 162 that concern the extension. A second checker, written in Python from the published standards and not part of the repository, agrees with all 190.
- **A program in the middle:** the tests play one, at pairing and in a session. It fails at both.
- **Do the tests notice?** 50 changes, each breaking one check or limit, were tried one at a time. The tests noticed 45; I added tests for the other five, and all 50 are noticed now.
- **Different from this design:** five new outside packages instead of two (§3), 122 KB instead of 102, a new copy of the module for each connection, and a second limit, on the number of requests (M3-24, d).
- **Not in this package:** the core's address rules, limits and list of fills, with `addresses.json` (WP3); the helper, the local connection and the check of the calling program (WP4).

**WP3, 2026-12-25.** The core answers a browser, the lock no longer waits for the server, and an interrupted recovery finishes with the password alone. Spec v0.6. DECISIONS M3-28 to M3-34 list the choices.

- **Core:** six new modules. `address` compares addresses, `browsers` keeps pairings, counts and the list of fills, `fill` answers requests, `gate` holds what must not wait for the core, `line` makes server requests that a lock can end, and the data folder has the suffix list and the look-alike letters.
- **Measured with a server that gives no answer:** a fill takes less than half a second, and a lock is complete within four seconds. Before, both could wait 40. A login that is saved from the browser still can.
- **Fill-only:** the test item is refused by every command that names an item, and left out of an export. The fill channel fills it, and refuses to copy or change it.
- **Test cases:** 102 for addresses. A second checker, written with the browsers' own URL parser and not part of the repository, agrees with them and with the code on 202,300 generated inputs.
- **Do the tests notice?** Ten rules of this package were broken one at a time. The tests noticed nine. The tenth was still refused by a second check, and has a test of its own now.
- **App:** the lock button, the lock events, the idle timer and quitting go through the gate. The push stream connects without holding the core. The recovery page asks for the password again when the last answer is missing.
- **Found on the way:** the lock scan missed copies in freed memory, on both systems, because the memory manager partly clears them. Its test now keeps freed memory as it was. That showed a leak that was new in this package and is fixed: a request to the server could carry leftovers of a signature key into memory. It also confirmed another fix: decoded texts are now wiped, because a password can be in them.
- **Not in this package:** `arg-host`, the local connection and pairing (WP4); the windows that show browsers, limits and the list (WP10).

**WP4, 2026-12-26.** A test client starts the real helper, pairs and fetches a login. It does so against the app's end in the tests, and against the app's own code with this Mac's Secure Enclave (`scripts/dev-desktop.sh --smoke`). Spec v0.7. DECISIONS M3-35 to M3-39 list the choices.

- **The app with its window:** started with an empty profile, it answers the helper with "locked", brings its window in front of another program, and refuses a foreign extension. Pairing in the window itself needs its screen (WP10).
- **Who is calling:** Chrome and Vivaldi, started with throwaway profiles, are recognised by their makers' signatures in about 10 ms, the first time in up to 0.3 s. A program that only claims Chrome's name is not.
- **Found on the way:** a browser that has updated its files while it runs fails the usual signature check. Filling would have stopped until the browser's next restart. Arg now falls back to what the kernel verified when the program started.
- **Do the tests notice?** Ten rules were broken one at a time, and the tests noticed all ten.
- **Not in this package:** the pairing screen and the switch that registers the helper with a browser (WP10; the browser tests register it themselves from WP5 on), and Windows and Linux (WP11).

**WP5, 2026-12-26.** The extension for Chromium browsers fills a login in Chrome on this Mac. The spec is unchanged: the extension follows v0.7 as it stands. DECISIONS M3-40 to M3-44 list the choices.

- **The first fill:** a test starts Chrome with a throwaway profile, connects it with a code, presses the real toolbar button and then Enter. The user name and the password are in the page's form, and nothing was sent.
- **Popup:** every row of §4.6 except saving and creating a login, which come in WP7. It also copies a user name, a password or a one-time code through Arg.
- **Page script:** 3 KB, in the page only after a press. The page is the same before and after the press, and its own changed functions neither see nor stop the fill.
- **Tests:** 17 fast ones for messages, channel and page access, with the spec's vectors, and 15 in the browser. They run in about 15 seconds.
- **Do the tests notice?** Sixteen rules were broken one at a time, and the tests noticed all of them. One of my first sixteen went unnoticed because it changed nothing: Chrome itself keeps a page from hiding the functions of `document` from Arg's script. I broke the rule for forms instead, where a page can.
- **Found on the way:** Chrome on the Mac had silently not assigned the shortcut that I had chosen first (M3-42). The connect page still said "connected" after Arg had forgotten the browser. The popup could miss an Enter that came at once.
- **Not tested in Vivaldi:** its tabs do not answer the interface that drives the tests. I check it by hand in WP10, when Arg's window can connect a browser. Edge, Brave and Chromium are not on this Mac.
- **Not in this package:** forms spread over two pages, one-time codes in a page, forms in frames and in shadow DOM (WP6); saving (WP7); connecting your own browser, which needs Arg's screen and the helper's registration (WP10).

**WP6, 2026-12-26.** The extension fills logins in steps, one-time codes, forms for changing a password, and forms in shadow trees and frames. The spec is unchanged. DECISIONS M3-45 to M3-48 list the choices.

- **Form samples:** 54 small copies of real forms, and all pass. For the first steps I looked at the public login pages of the 30 sites in §9.3 with the test browser, which typed and sent nothing. Pages behind a first step need an account, so those samples are written from experience.
- **The same 30 pages, with Arg's page script only looking:** it finds the form on 14: Google, Microsoft, Amazon, LinkedIn, GitHub, Netflix, Spotify, Booking.com, Airbnb, Dropbox, Wikipedia, Steam, Discord and IKEA. On four more a question about cookies lies over the form, and Arg says so: Facebook, Instagram, Disney+ and Zoom. Apple's form is in a frame from another address, which Arg offers and then finds. The other 11 blocked the test browser or show their form only after a click. This is no replacement for WP12, which fills.
- **Found on the real pages:** a user name field that is transparent under its label (Airbnb), fields in a part of the page that scrolls by itself, and a covered user name field that counted as "no form". All three are fixed and among the samples.
- **Frames:** in a window, Chrome's own question about access closes the popup. Arg opens it again after a yes, for the same document only. A frame that never finishes loading does not hold up the fill.
- **Tests:** 19 fast ones and 20 in the browser. The popup that comes back was also tested in a visible window.
- **Do the tests notice?** 38 rules were broken one at a time, and all 38 are noticed. Four were not at first, and I added tests for them. One of those tests found a real mistake: Arg did not give the access to a frame back when the popup closed, because the browser drops what a closing popup asks for. The extension's background part does it now, within half a second.
- **Speed:** looking at a page takes about 10 ms, and half a second on one with 50,000 elements.
- **Found on the way:** Chrome starts the helper as a program of its own, so macOS asks whether `arg-host` may use the folder it is in, if that is the desktop, the documents or the downloads. It asks again after a rebuild. Until somebody answers, the helper does not start, and no program can list that folder. This stopped the browser tests on this Mac, so they now start a copy of the helper from a temporary folder. Arg in the Applications folder should not cause the question. WP10 checks this, and the connect screen must say so if Arg runs from one of the three folders.
- **Also fixed, from WP5:** on the connect page the line about the shortcuts came a moment late and moved the "Disconnect" button, so a click could miss it. The block now appears in one piece. No test fails reliably without this fix.
- **Not tested:** a person pressing "Allow" in Chrome's question, which no test can do. The tests give the same access in another way. By hand in WP10.
- **Not in this package:** new passwords for sign-up and change forms (WP7). Until then the popup says that Arg does not put the current password there.

**WP7, 2026-12-28.** The extension saves and updates logins, creates passwords, and asks by itself whether to save a login where you switch that on. The spec is now v0.8, and `docs/spec/CHANGES.md` lists what changed. DECISIONS M3-49 to M3-52 list the choices.

- **Popup:** every row of §4.6 works now. "New password" for a login that you already have needs a second click.
- **Channel:** three new requests, `offer`, `offers` and `settle`. A typed login waits in the app's memory, not in the browser: at most 5 minutes, at most five, and only while Arg is unlocked.
- **The automatic question:** off until you switch it on, for one site or for all. A small script then notices when you send a login form, and Arg's button shows a number. The page itself never shows a question.
- **Tests:** 25 fast ones, 27 in the browser and 57 form samples. The switch for the automatic question was also tested in a visible window, because Chrome's own question closes the popup there.
- **Do the tests notice?** 95 rules were broken one at a time, 81 in the extension and 14 in the app, and all 95 are noticed. Some were not at first, and I added tests for them.
- **Found while testing, and fixed:**
  - Arg's connection page, open while Chrome asked its question, took the setting back before you could answer.
  - Enter in a page's search field counted as sending the login form next to it.
  - A waiting login whose user name you correct to one that Arg has would have become a second login.
- **Also fixed, from WP6:** with two equally good login forms in different frames, the popup said that there is more than one, but its buttons still worked and would have filled the first. Now they fill nothing.
- **A correction to WP6:** two of its 38 results proved nothing, because those tests also fail alone on code that is not broken. I ran both again with the whole suite, and both rules are noticed.
- **Not tested:** a person pressing "Allow" in Chrome's question (by hand in WP10, as for WP6), and the popup's words for a question that is older than 5 minutes.
- **Known gaps:** the automatic question misses forms in closed shadow trees. After a fill with the shortcut alone, Arg does not watch that page, so it asks nothing there unless the switch is on.
- **Open at the end of this package:** `cargo deny` failed because of a new advisory for `zbus` on Linux. The next entry has the fix.

**Before WP8, 2026-12-28: locking on Linux.** DECISIONS M3-53 lists the choices.

- **The advisory:** RUSTSEC-2026-0724 for `zbus` 6.6.0. One message with an unknown field cuts a program off from the message bus, from which Arg on Linux hears about sleep and screen lock. Arg did not notice that the connection had ended.
- **Worse, and older:** the app's timer stopped together with those events, and also on a system that has none. Arg on Linux then no longer locked after a time without use and no longer cleared the clipboard. It has been so since M1. macOS and Windows are not affected.
- **Now:** Arg locks when the connection ends and asks for it again every 5 seconds. The timer goes on in every case, and a test checks that. `zbus` is at 6.9.0.
- **Checked on this Mac:** the Linux listener, old and new, against a small program that plays the bus. The old one goes deaf after such a message. The new one hears the next screen lock, locks when the bus goes away, and hears a screen lock again on the new connection. Not yet run on a real Linux (WP11).

**WP8, 2026-12-28.** The extension works in Firefox, and all browser tests of WP5 to WP7 pass there. The spec is unchanged. DECISIONS M3-54 and M3-55 list the choices.

- **Two builds from one source:** they differ in the manifest and in two places in the code. In Firefox, Arg closes its popup itself when the browser asks for access, and it names a Mac's Command key correctly, which Firefox calls `Ctrl`.
- **Firefox's question about access** opens partly under Arg's popup and does not close it. So Arg closes the popup, and opens it again after a yes, as in Chrome.
- **Who is calling:** Arg recognises Firefox by its signature and connects it without a question, as "Firefox, signed by Mozilla Corporation".
- **Tests:** the same 27 as in Chrome, with the same 57 form samples, side by side in one command, in about a minute and a half. In Firefox the tests press the real "Allow" and "Deny", which no test can do in Chrome. They also passed once in a visible window. Tested version: 153.9.0, the oldest that Arg supports.
- **Do the tests notice?** Nine rules were broken one at a time, and all nine are noticed. A test that agrees to a frame several times in a row is new, and so is one for a frame that the browser already lets Arg into.
- **Found in Firefox, but in both browsers, since WP6:** the background part takes the access to a frame back after the popup has closed. If you agreed to a frame again within about 0.3 seconds, it could take back the new access as well, and Arg asked once more. Now only the last one takes it back. The tests see this mistake only in Firefox.
- **Firefox's background page** ends after 30 idle seconds. In the tests it ends after two (one until WP11), so that nothing can come to rely on it.
- **Not tested:** other versions of Firefox, private windows (Firefox keeps extensions out of them until the user allows it), and a click with a real mouse on the question, since the tests make the clicks inside the browser.
- **For WP11:** the second shortcut may belong to Firefox's list of downloads on Linux. (It does, and the first one belongs to Firefox everywhere: M3-76.)

**WP9, 2026-12-28.** Every attack of §9.2 ends as it must in Chrome and in Firefox, and the disk and lock scans of §9.4 pass. The suite found one real hole, which is fixed. Spec v0.9. DECISIONS M3-56 to M3-60 list the choices.

- **The hole:** another extension could make Arg fill a login. It opened Arg's popup page in a tab or a window, and your next Enter there filled the password into the site's page, if Arg still had access to that page, for example because you had pressed its button there. This design had said that the browser blocks that, and neither browser does. The popup page now works only as the popup of Arg's button. The password went only into the real site's page, but an extension that may read that page would have had it without your wish.
- **Tried with the same aim:** another extension's own popup and Firefox's sidebar refuse Arg's page, and Chrome's side panel stays empty.
- **Three gaps in "hidden or covered":** a solid cover that lets clicks through, a field made invisible with a filter, and one made invisible from inside a closed shadow tree counted as visible. None of the three gave a password to another site. All are closed, and five pages that only look similar are still filled.
- **Tests:** 35 in each browser, 8 of them new, and 14 new pages for the older ones. The new tests use a second extension that attacks Arg.
- **Disk:** the test pairs, fills, saves, updates and creates logins. Then it searches the browser's whole folder and Arg's folders for twelve passwords and pairing codes, while the browser runs and after it has closed. It finds none of them. To show that the search works, it must also find something that is there: the extension's own key.
- **Memory after a lock:** no password and no transport key is left. What is left is what 08 §3.11 says that `snow` leaves: the chaining key, the last handshake key and the pre-shared key.
- **Fuzzing:** two new targets, `channel` and `address`, started from the spec's test cases. Each ran twice for a minute without a finding. They share the time that the other eight had in CI, so CI costs the same.
- **Do the tests notice?** 13 rules were broken one at a time, 7 in the extension and 6 in Rust, and all 13 are noticed.
- **Speed:** filling a page takes about 5 ms instead of 3, and a quarter of a second on one with 50,000 elements.
- **Not covered:** items 6 to 9 of §4.7, and a second user account on the same computer (§9.2).

**WP10, 2026-12-28.** Arg's window has the screens for browsers, and you can connect your own browser: `apps/extension/README.md` says how. The app's self-test passes with 72 checks. Spec v0.10. DECISIONS M3-61 to M3-68 list the choices.

- **Settings, Browsers:** a switch for every browser that Arg finds, the code for connecting one, the connected browsers with "Disconnect", and the list of what browsers got.
- **After a limit:** the question stands above every view of Arg's window until you answer it or Arg locks. The answers are: disconnect, keep the limit, or no limits for one hour.
- **Idle and closing:** decisions 4 and 5 are built, with a setting for each. On a Mac a closed window leaves Arg in the Dock. On Windows and Linux it minimises, and "Quit Arg" is in the sidebar.
- **Names for devices:** they are in one item of your vault that no list shows. A name always stands next to the device's id, because any of your devices could have chosen it.
- **One Arg:** a second start brings the first one forward and ends, in 0.03 seconds on this Mac. If the first one hangs, the second gives up after 3 seconds and does not touch the profile.
- **The question about arg-host on a Mac:** macOS protects Desktop, Documents, Downloads, iCloud Drive and network drives. The Applications folder is not among them, and in the tests the helper started from a folder outside them without a question. If Arg is in one of the first three, the screen says that macOS will ask. The repository on this Mac is on the Desktop, so here macOS asks, and again after a rebuild. Arg inside Applications itself was not tried, because there is no installer yet.
- **A complete run, 2026-12-28:** Arg's real window, a server on this Mac, and Chrome with an empty profile, all in a temporary home folder. A script pressed the buttons: it made an account, turned Chrome on, connected it with a code, saved and filled a login, asked for 11 logins, answered the question both ways, closed the window and got it back, turned Chrome off and on, locked, unlocked, disconnected and quit. All 31 checks pass, in 31 seconds. For this run the app had a remote control, which is not in the repository.
- **Vivaldi, the same way:** it finds the helper through its own folder and connects, and Arg knows it by its signature without a question. The command that presses a toolbar button for the script hangs Vivaldi, so filling there was not tried.
- **Tests:** the browser tests now start the helper through the file that Arg's own switch writes, and check that Firefox looks in that folder. The self-test closes Arg's window, sees that Arg still runs and that the page was told, and gets the window back. The new pages were looked at in pictures with made-up data, and 16 scripted uses of them called the right commands. Those 16 are not part of the repository.
- **Do the tests notice?** 11 rules were broken on purpose, and all 11 are noticed.
- **Found on the way:** a deadlock of my own in the core's status call, fixed before it was committed. Naming a device failed while the server was away; now the name waits like any other change. When you removed a device, the screen counted the devices that it had approved instead of naming them, and only for a lost or stolen one. It now lists them every time, with fingerprints, as 06 §3.5 asks. The complete run found two more. A change made in the settings right after they opened was lost, because the page filled its form twice. And two sentences did not fit the full name of a browser, "Google Chrome, signed by Google LLC", which the made-up data had left out.
- **Leaving full screen:** macOS takes 0.55 seconds for it, and a window that is hidden before it ends comes back by itself. So Arg waits 1.2 seconds. On a Mac that needs longer, the window would only stay open.
- **Left for you to try,** because it needs your browser and your hands: the first connection in Chrome or Vivaldi with macOS's question, a fill in Vivaldi, a click on Arg in the Dock after closing its window, and locking the screen while the window is closed.
- **Not in this package:** Windows and Linux (WP11): browsers in the registry, the icon in the notification area, and the idle time on Linux.

**WP11, 2027-01-01.** Arg connects with browsers on Windows and Linux too, and on Linux it locks with the screen. The tests pass in CI on Windows and Linux themselves, the browser tests in Chrome and in Firefox. Spec v0.11. DECISIONS M3-70 to M3-79 list the choices.

- **Windows:** browsers reach Arg through a Unix socket in Arg's own folder. Arg knows the browser by its signature, also behind the command interpreter that Chrome puts in between. The switch in Settings writes a file and an entry in the user's part of the registry. Arg's icon in the notification area brings a closed window back.
- **Linux:** Arg locks when the screen locks or another user takes over the computer. GNOME or X11 tells it when the computer was last used. It knows a browser by where it is installed, and by nobody but the administrator being able to change it there.
- **Found on the way:** on GNOME and KDE Arg had not locked with the screen, although M3-53 says so. It waited for a message that these desktops never send. Brave on a Mac looks for the helper in Chrome's folder, so its switch had done nothing. Firefox on Linux uses Ctrl+Shift+Y itself. And Arg's text said that a browser from Snap cannot reach Arg at all, which is not quite so for Ubuntu's Firefox (M3-74, d).
- **Tests that are new:** a program of a second user tries to connect, on all three systems. On Linux, a play of the login service and of a screen locker sends every message that matters, and some that only look like them. Others ask the real ones. On Windows the hidden window gets every message, and one test locks the screen. All but the plays run only in CI.
- **Newer Firefox versions:** GitHub's machines have Firefox 161 and 162, and the private copy on this Mac is the oldest that Arg supports, 153.9.0. With 162 the tests could not start: Firefox now takes the permission to press its own buttons from the environment instead of from a switch. With that changed, all 37 browser tests pass in 153.9.0 and in 162 on this Mac.
- **What CI found:** four faults of Arg. In Firefox the shortcut Ctrl+Shift+X did nothing, because Firefox uses it itself: always on Windows and Linux, and on a Mac while the cursor is in a field, as it is on most login pages. The tests had never put the cursor there, and now they do. In Firefox the shortcut is Ctrl+Shift+L now (M3-76). And on Windows the answer "busy" got lost, because Arg closed the connection right after it. Now Arg waits up to a second for the other end (08 section 3.2, item 3). And if you switched the question about saving on for all sites a second time, Arg's page could say that it was off although it was on, because Chrome's yes came before Chrome had registered Arg's script. Now Arg waits for both. The fourth is the most serious one: the question whether to save a login could be missing. Browsers put Arg's background part to sleep after 30 seconds without work. If you sent a login form after that and the next page came quickly, the login was gone before the background part was awake. In Firefox this hit every form in a frame, and in Chrome also normal pages. Now a script keeps the background part awake while you are at a login form (M3-79). `docs/m0/ci.md` section 7.3 has the runs, and the faults that were in the tests.
- **Do the tests notice?** 21 rules were broken on purpose, one at a time: 13 in the part for Linux, run on this Mac against real message buses, and 8 in the parts that macOS shares. The tests noticed 20. For the other one, the end of the system's bus while the session goes on, I added a test. The rules that only Windows or Linux can break were not tried this way.
- **Not tested, even after CI:** KDE, Cinnamon, MATE, Xfce and any Wayland session; Edge, Brave and Vivaldi on Windows and Linux; Windows 10 and 11, since GitHub's machine is a Windows Server; how Arg's icon looks.

**WP12, 2027-01-01.** Arg fills 27 of the 30 real sites of §9.3 correctly, and on none of them was a password in a wrong field. So the criterion is met, with nothing to spare. `TOP_SITES.md` has the result for each site. The spec is unchanged. DECISIONS M3-80 lists the choices.

- **The other three** are PayPal, eBay and Reddit. They ask whether the visitor is a robot, and the test does not answer that. They are still to be done by hand.
- **User name only on 17 of the 27:** the password comes on a second page that needs an account. On real sites Arg has filled the password on 10. Second pages are covered by form samples only.
- **No change to Arg:** the run found no fault that needed one. The test at first missed a login that a page had cut because its fields were too short. Now it reports that.
- **Run it again** with `scripts/top-sites.sh`, by hand only. It takes a few minutes, and about two of them need this Mac's keyboard and mouse to be left alone.
- **Not tested:** Firefox on these sites, and every page behind a first step.

**WP13, 2027-01-01.** The security review (`SECURITY_REVIEW.md`), the answer to P-10 (B) (`STORE_UPDATES.md`) and the report on M3 (`REPORT.md`). Spec v0.12. DECISIONS M3-81 to M3-87 list the choices.

- **Found:** no way to a password for a page, another extension or an unpaired program. Seven faults, all fixed. The two that matter most: a page could use up what the browser may ask of Arg, and a yes to one limit also lifted the one that protects a login's history.
- **Extension:** a new small part, `pace.ts`, holds back logins that a page makes up. What the user typed counts, also if the page replaces it when its button is pressed.
- **macOS 27** may keep Arg out of the folders of some browsers. Arg now says so, and where to allow it. Not tried, because this Mac has macOS 26.3.
- **Do the tests notice?** The fixes in Rust were undone one at a time, eight changes in all. One rule had no test: that a question about a limit stays until it is answered. I added one, and now all eight are noticed.

## 11. This machine and CI

| Need | Size |
|---|---|
| WebAssembly target for Rust | 99 MB, installed on 2026-12-24 for the check in §3 |
| Firefox, a private copy for tests (decision 10) | 169 MB download, about 0.5 GB unpacked |
| New builds | About 0.5 GB |

- **Free space:** 4.6 GB. This fits above the 3 GB stop line, but with little room. Another 2 GB would avoid pauses. M2-30 asked you to free space for test browsers; Chrome no longer needs any.
- **CI:** GitHub's Linux and Windows machines already have Chrome and Firefox. I estimate $0.20 more per run. December has used $3.21 of the free $12. (Free since the repository is public, M3-69.)

## 12. Decisions

Decided on 2026-12-24: you chose the recommended option of each, recorded as M3-01 to M3-11 in `docs/DECISIONS.md`.

| # | Decision | Options | Recommendation |
|---|---|---|---|
| 1 | When may the extension look at a page? | (a) Only when you press its button or shortcut. The automatic "save this login?" is off, and can be switched on for one site or all. (b) On every page, all the time: the question comes by itself, as in other managers, but our code then runs in every page | (a). It is the plan's rule, and the browser enforces it |
| 2 | Connecting a browser | (a) Paste a one-time code from Arg into the extension, once per browser. (b) Only click "Allow" in Arg: quicker, but another program on the computer could slip in its own key. (c) Compare six digits, as for a new device: this needs protocol steps of our own on top of the standard handshake | (a) |
| 3 | A limit, in case the extension is hijacked | (a) After 10 different logins in 10 minutes, or 50 in a day, Arg asks before it gives more. (b) No limit. (c) Arg confirms every fill in its own window | (a) |
| 4 | What counts as idle for auto-lock? M1 counts only use of Arg itself | (a) 10 minutes without touching the computer; M1's stricter rule stays as a setting. (b) Keep M1's rule: while you browse, Arg locks every 10 minutes, and you unlock it many times a day | (a). Constant unlocking pushes people to weak master passwords. Sleep, screen lock and user switch still lock at once |
| 5 | Closing Arg's window | (a) Arg keeps running, so that filling works. Quit still quits and locks. (b) Closing quits Arg, as today, and filling stops | (a) |
| 6 | Browsers | (a) Chrome, Edge, Brave, Vivaldi and Chromium from version 127, and Firefox from 153. The automated suites run in Chrome and Firefox; I check Vivaldi by hand, since you have it. (b) Chrome and Firefox only | (a). The Chromium browsers share one build |
| 7 | Top sites | (a) The list and method of §9.3: 27 of 30, and never a password in a wrong field. (b) Your own list. (c) Only the form samples, with no real site opened | (a), with your changes to the list |
| 8 | Security review | (a) I review and write it up now; the outside reviewers of M2-27 also get the extension, and the criterion stays open until they report. (b) M3 does not end before the outside review | (a) |
| 9 | Browser stores | (a) None in M3: you load the extension in developer mode. Firefox forgets such an extension when it restarts. Stores come with M5's signing and installers. (b) Open store accounts now | (a). Arg is not ready for other people's passwords |
| 10 | Firefox on this Mac | (a) I download a private copy into `target/`, used only for tests. (b) Firefox is tested only in CI, so its problems show up late | (a) |
| 11 | Branch, commits and pushes | (a) As before: local branch `m3`, one commit per work package, nothing pushed without your yes. In WP11 I ask for one push, whose run is limited to the two new CI jobs and stays within the free amount. (b) Push after every work package | (a) |

## 13. Sources

Read on 2026-12-24:

- Chrome, native messaging: https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging
- Chrome, `activeTab`: https://developer.chrome.com/docs/extensions/develop/concepts/activeTab
- Chrome, which extensions may connect: https://developer.chrome.com/docs/extensions/reference/manifest/externally-connectable
- Chrome, service worker lifetime: https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle
- Chrome Web Store, verified uploads: https://developer.chrome.com/blog/verified-uploads-cws
- Chrome DevTools protocol, `Extensions`: https://github.com/ChromeDevTools/devtools-protocol
- MDN, `activeTab`: https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/activeTab_permission
- MDN, `documentId`, native messaging and browser support tables: https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions
- Mozilla, consent for data collection: https://extensionworkshop.com/documentation/develop/firefox-builtin-data-consent/
- Mozilla, current Firefox versions: https://product-details.mozilla.org/1.0/firefox_versions.json
- Marek Tóth, DOM-based extension clickjacking (updated 2026-01-14): https://marektoth.com/blog/dom-based-extension-clickjacking/
- GitHub, software on its CI machines: https://github.com/actions/runner-images

Added for WP4, read on 2026-12-26. The team ids of Chrome and Vivaldi were read from the installed programs with `codesign`.

- Edge's team id: https://appcatalog.cloud/apps/microsoft-edge and https://desktopinsights.com/apps/edge-dev
- Brave's team id: https://community.brave.com/t/checksum-for-brave-download-info-how-to-do-it/528209
- Firefox's identifier and team id: read from the signature of the test copy in WP8 (`org.mozilla.firefox`, `43AQ936H96`)

Added for WP5, read on 2026-12-26:

- Chrome, `scripting`, `action`, `commands`: https://developer.chrome.com/docs/extensions/reference/api/scripting, https://developer.chrome.com/docs/extensions/reference/api/action, https://developer.chrome.com/docs/extensions/reference/api/commands
- Chrome, the policy for an extension's pages: https://developer.chrome.com/docs/extensions/reference/manifest/content-security-policy
- Chrome DevTools protocol, `Extensions`: https://raw.githubusercontent.com/ChromeDevTools/devtools-protocol/master/pdl/domains/Extensions.pdl
- Shortcuts that Chrome and Edge use themselves: https://support.google.com/chrome/answer/157179 and https://support.microsoft.com/en-us/microsoft-edge/keyboard-shortcuts-in-microsoft-edge-50d3edab-30d9-c7e4-21ce-37fe2713cfad. Which ones Chrome gives to an extension was tried on this Mac
- What the kernel keeps of a signature: the macOS SDK's `EndpointSecurity/ESTypes.h` (`ES_CS_VALIDATION_CATEGORY_…`), and a test on macOS 26.3

Added for WP10, read on 2026-12-28:

- Where browsers look for the helper's file: https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging, https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging, https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests. Chromium's and Brave's own source, which Vivaldi builds on: https://chromium.googlesource.com/chromium/src/+/refs/heads/main/chrome/common/chrome_paths.cc, https://github.com/brave/brave-core/blob/master/chromium_src/chrome/common/chrome_paths.cc. Brave and Vivaldi on Linux are from memory, to be checked in WP11
- Which folders macOS protects: https://support.apple.com/guide/security/controlling-app-access-to-files-secddd1d86a6/web and https://support.apple.com/guide/mac-help/control-access-to-files-and-folders-on-mac-mchld5a35146/mac
- The time of the last input, on Windows: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getlastinputinfo. On macOS: the SDK's `CGEventSource.h`, and how Chromium uses it: https://chromium.googlesource.com/chromium/src/+/refs/heads/main/ui/base/idle/idle_mac.mm
- When macOS delivers the screen-lock notification to a hidden app: the SDK's `NSDistributedNotificationCenter.h`

Added for WP11, read on 2026-12-28:

- Unix sockets on Windows: https://devblogs.microsoft.com/commandline/af_unix-comes-to-windows/ and https://devblogs.microsoft.com/commandline/windowswsl-interop-with-af_unix/. Rust's own support for them: https://github.com/rust-lang/rust/issues/150487
- How Chrome starts a helper on Windows, and where it looks: https://chromium.googlesource.com/chromium/src/+/refs/heads/main/chrome/browser/extensions/api/messaging/launch_context_win.cc and `native_process_launcher_win.cc` beside it. Brave: https://github.com/brave/brave-core/blob/master/app/brave_main_delegate.cc and https://github.com/brave/brave-core/blob/master/chromium_src/chrome/common/chrome_paths_linux.cc. Edge: https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging
- The same for Firefox: `toolkit/components/extensions/NativeManifests.sys.mjs`, `toolkit/xre/nsXREDirProvider.cpp` and `toolkit/modules/subprocess/subprocess_win.worker.js` in https://github.com/mozilla-firefox/firefox, and https://bugzilla.mozilla.org/show_bug.cgi?id=2005167
- Firefox from Snap or Flatpak: https://source.firefox.dev/docs/toolkit/components/extensions/webextensions/native-messaging-portal-design.html
- Where Linux puts the browsers: https://packages.debian.org/stable/amd64/chromium/filelist, https://packages.debian.org/stable/amd64/firefox-esr/filelist, https://archlinux.org/packages/extra/x86_64/firefox/files/, https://archlinux.org/packages/extra/x86_64/chromium/files/, https://src.fedoraproject.org/rpms/chromium/raw/rawhide/f/chromium.spec, https://src.fedoraproject.org/rpms/firefox/raw/rawhide/f/firefox.spec, https://github.com/brave/brave-core (`chromium_src/chrome/installer/linux/common/brave-browser/chromium-browser.info`), and for Chrome, Edge and Vivaldi the packages of https://github.com/NixOS/nixpkgs
- Who signs Vivaldi and Brave on Windows: https://help.vivaldi.com/article/obtaining-official-builds and https://www.freefixer.com/library/publisher/Brave%20Software,%20Inc.
- What Linux says about a locked screen: https://man7.org/linux/man-pages/man5/org.freedesktop.login1.5.html and https://github.com/systemd/systemd. Who says it: https://github.com/GNOME/gnome-shell/blob/main/js/ui/screenShield.js, https://github.com/KDE/kscreenlocker, https://github.com/linuxmint/cinnamon-screensaver, https://github.com/mate-desktop/mate-screensaver, https://github.com/xfce-mirror/xfce4-screensaver
- The time of the last input on Linux: https://github.com/GNOME/mutter/blob/main/data/dbus-interfaces/org.gnome.Mutter.IdleMonitor.xml. KDE has none: https://bugs.kde.org/show_bug.cgi?id=449488
- The shortcuts that Firefox uses itself: `browser/base/content/browser-sets.inc.xhtml`, `browser/base/content/browser.js` and `browser/locales/en-US/browser/browserSets.ftl` in https://github.com/mozilla-firefox/firefox, at the tags of 153.9.0, 161.0 and 162.0. The one for downloads on Linux: https://support.mozilla.org/ms/questions/1390334. Those of other password managers: https://bitwarden.com/help/keyboard-shortcuts/ and https://1password.community/discussion/comment/487189
