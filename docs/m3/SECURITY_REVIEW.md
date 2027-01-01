# Security review of the browser extension (M3 WP13)

Done on 2027-01-01, on the code of commit `e9e0566`. This is the review of `DESIGN.md` section 9.5: the finished code, line by line, against the plan's list (`docs/PLAN.md` section 7), the threats T-EXT-01 to -08, T-WEB-01 to -04 and T-SUP-04 (`docs/THREAT_MODEL.md`), and the rules E-1 to E-11 (`docs/spec/08-extension.md` section 3.9).

**The reviewer wrote the code.** I am Claude, and I also wrote the extension, its channel and the app's end. I can miss twice what I missed once. So this review does not close the exit criterion. It stays open until the outside reviewers have reported (M3-08).

**Result.** No way was found for a page, another extension or an unpaired program to get a password. Seven faults were found and fixed. Two of them weakened a limit that is there for the case that the extension itself is hijacked (F-2, F-3). One let any page use up what the browser may ask (F-1).

## 1. Findings

F-1, F-4, F-5 and F-6 were first shown by a hostile page in the browser. F-2, F-3 and F-7 I read from the code. Every test named here fails without its fix: I saw that before the fix, or by undoing it.

| # | Weight | What was wrong | Who could use it | Now | Test |
|---|---|---|---|---|---|
| F-1 | Medium | Where the automatic question is on, a page could make up logins after any click and send its form again and again. One click caused about 170 connections, some 340 requests, in three seconds. Arg stops a browser at 200 requests in 10 minutes, so nothing would have filled on any site until the user answered in Arg's window. Five such logins also pushed out the real ones that waited | A web page | At most four typed logins in 30 seconds go to Arg. A page's own ones make room first | B: *a page makes up logins after a click*; `pace.test.ts`; `fill.rs`: `a_typed_login_waits_for_the_user` |
| F-2 | Medium | The user's yes to one limit lifted all of them for an hour, the one on changes too. In that hour a login could be changed 32 times, and the real password would have left its history (05 section 3.9) | A hijacked extension | A yes never lifts the limit on changes. If the question was about that one, it allows 10 more. A question stays until it is answered | `browsers.rs`: `a_yes_lifts_the_limit_on_changes_only_if_it_was_about_changes`, `a_question_about_a_limit_stays_until_it_is_answered` |
| F-3 | Low | Every fill put off the automatic lock. By filling one login every few minutes, Arg could be kept unlocked while nobody was there. A locked screen still locked it | A hijacked extension | A fill counts only if somebody touched the computer within the last minute | `fill.rs`: `fills_without_a_person_do_not_keep_arg_unlocked` |
| F-4 | Low | In Chrome, a page with an element named `argWatch` switched off the automatic question on itself: the browser shows such names to the extension's script | A web page, against itself | The script accepts only its own mark | B: *a page names its elements like things of Arg* |
| F-5 | Low | A NUL character in a field of the page ended the connection, and the popup said that something was wrong with Arg | A web page, against itself | Such text is ignored | B: *a page fills its form with what Arg cannot take* |
| F-6 | Fault, no attack | A page that replaces the typed password when its button is pressed, for example by an encrypted one, made Arg offer to save that text | Nobody. The saved login would not have worked | What the user typed counts | B: *the password that counts is the typed one, not what the page makes of it* |
| F-7 | Fault, no attack | macOS 27 may keep Arg out of the folders of Chrome, Brave and Edge until the user allows it. Arg would have blamed another copy of Arg, or its own files | Nobody | Arg says what is wrong and where to allow it | `registration.rs`: `a_folder_that_arg_may_not_enter`. Not tried on macOS 27 |

"B" is a test that runs in Chrome and in Firefox (`apps/extension/test/browser`).

F-1 to F-3 changed rules of the specification (v0.12). DECISIONS M3-81 to M3-87 have the choices.

## 2. The plan's list (section 7)

| Point | Where | Shown by | Result |
|---|---|---|---|
| Fill only after the user's gesture, never on page load | `popup.tsx`, `worker.ts` (the shortcut), `press.ts` | B: *a press alone changes nothing in the page*; *a page pretends to be the user* | Holds |
| Exact origin and HTTPS only; wider rules by choice for each login | `arg-core/src/address.rs`, `gate.rs`; `tab.ts` | `address.rs`: `rules_match_as_the_table_says`; B: *addresses that are not the one of the login* | Holds. Exact is the default for new logins |
| A frame of another site only if its own origin matches and the user agrees in Arg's popup | `frame.ts`, `tab.ts` | B: *a form in a frame of another site is filled only after a second question*; *frames of another site that are not what they seem* | Holds |
| Nothing of Arg to click on in a page | No script adds or changes an element | B: *clickjacking finds nothing of Arg to click on*: the page is the same before and after | Holds |
| Small scripts in pages, in an isolated world, that hold nothing before a fill; sender, frame and origin checked on every message | `page.ts`, `watch.ts`; `heard` in `typed.ts` | B: *what a page does by itself, or in another site, is no reason to ask* | Holds, with two remarks in section 5 |
| No vault key in the worker; one login at a time | `store.ts` keeps the channel's key and the settings; a request names one login | `fill.rs`: `a_browser_is_given_one_login` | Holds |
| The helper accepts only our extension, the app checks the calling browser, and the channel is encrypted and paired | `arg-host`, `arg-connect`, `arg-channel` | `connect.rs`: `other_programs_and_extensions_are_refused`; `channel.rs` | Holds. A release build knows no extension yet (M5) |
| Few permissions, no code from elsewhere, a strict content policy, nothing for pages to load or to connect to | `manifest.json`; `build.mjs` fails on anything more | The build; B: *a page pretends to be the user, and talks to Arg*; *another extension talks to Arg and to its helper* | Holds. At install: `activeTab`, `scripting`, `nativeMessaging` |
| A warning if the address is a near miss | `address.rs` | `look_alikes_that_must_be_noticed`, `what_is_no_look_alike` | Holds |
| Clipboard: cleared, kept out of its history, never for fill-only items | The app copies, the extension never sees the value | `fill.rs`: `a_browser_is_given_one_login`, `a_fill_only_login_leaves_only_through_the_channel` | Holds |
| A lock ends everything | `gate.rs`, `arg-connect` | `lock_scan.rs`: `a_lock_leaves_no_key_and_no_password_of_a_browser`; `channel.rs`: `a_lock_ends_the_answer` | Holds, except what `snow` leaves (section 5) |
| Packages from the lockfile, without install scripts, checked | `.npmrc`; one package ships, `preact`; two build | `npm audit` finds nothing. It now runs in CI too. The Rust parts: deny, vet, audit, with one exception that does not concern Arg (M3-87) | Holds. A list of the npm packages for each release (SBOM) comes with M5 |

## 3. The threats

| Threat | What stands against it | Shown by | Result |
|---|---|---|---|
| T-EXT-01 A program poses as the extension, or stands in between | Both keys pinned, version and ids in the handshake | `channel.rs`: `a_program_in_the_middle_cannot_enter_a_session`, `a_changed_bit_in_any_handshake_message`; `local.rs`: `another_user_is_turned_away` (CI) | Holds |
| T-EXT-02 Another extension or a page talks to Arg | Nothing listens to them; the popup works only from its button | B: the five tests named *attack: another extension …*, *… talks to Arg* and *the same extension without its key* | Held, except for F-1 |
| T-EXT-03 Someone in the middle while connecting | 128 bits that the user carries over | `channel.rs`: `a_program_in_the_middle_cannot_pair` | Holds |
| T-EXT-04 Someone gets the code | Two minutes, once, and Arg names who connected | `channel.rs`: `a_code_works_once`, `a_code_ends_with_time_and_with_a_new_one` | Holds. The rest of the risk is in the threat model |
| T-EXT-05 A program of the user copies the extension's key | Limits, the list of fills, the check of the caller | `connect.rs`; `local.rs`: `the_caller_is_who_started_the_helper` | Slowed and visible, not prevented, as written (RR-01) |
| T-EXT-06 A hijacked extension | One login for each request, a second check of the address, limits | `fill.rs`: `limits_hold_across_a_lock_and_a_restart`, `nothing_is_given_that_cannot_be_noted` | Held less than written: F-2, F-3. Now as written |
| T-EXT-07 False refusals, many connections | A refusal changes nothing; eight connections at most | `connect.rs`: `the_window_comes_forward_and_nine_are_too_many`; `channel.rs`: `time_limits` | Holds |
| T-EXT-08 Browser and app read an address differently | One exact form is accepted | `address.rs`: `a_page_is_an_origin_in_exactly_one_form`; fuzz target `address` | Holds |
| T-WEB-01 Look-alike site | Exact origin, warning | B: *addresses that are not the one of the login* | Holds |
| T-WEB-02 Clickjacking | Nothing to click on | B: *clickjacking finds nothing of Arg to click on* | Holds |
| T-WEB-03 Scripts or frames read a filled value | The saved origin only | B: *a hostile frame in the real page* | Holds. The page itself can read it, as any password it is given |
| T-WEB-04 A fill without the user's knowledge | Only after a press; hidden and covered fields are left out | B: *fields that nobody sees are not filled* | Holds |
| T-SUP-04 A store delivers a bad version | Limits; nothing in the extension opens the vault | As T-EXT-06 | Stays. `STORE_UPDATES.md` has the two measures for M5 |

## 4. The rules for the extension (08 section 3.9)

| Rule | Where | Result |
|---|---|---|
| E-1 Values only after a press, one login | `press.ts` `fill`, called by the popup's button and by the shortcut | Holds |
| E-2 The address from the browser, never from the page | `tab.ts` `look`: the tab's address and the answering document's origin must be the same | Holds |
| E-3 The question for another site's frame | `frame.ts` `ask`, `agreed`, bound to the very document | Holds |
| E-4 Written only into the document that was looked at | `tab.ts` `run`, by the browser's id of the document | Holds |
| E-5 Values in memory only | No storage call near them; `console` is not used; disk scans after every run | Holds |
| E-6 No messages from pages or other extensions | One listener, in `worker.ts`; the build allows `sendMessage` only in `watch.js` | Holds |
| E-7 Stores only its record and the settings | `store.ts` | Holds |
| E-8 Texts as text | Preact escapes; no `innerHTML`, no `dangerouslySetInnerHTML` | Holds |
| E-9 Typed text only after a press or as E-10 allows | `popup.tsx`, `watch.ts` | Holds |
| E-10 The automatic question | `sites.ts`, `watch.ts`, `heard` | Held, but without a limit on the number (F-1) |
| E-11 The popup page works only as the popup | `popup.tsx` | Holds |

## 5. What stays, and is accepted or open

1. **`snow` leaves keys in memory.** After a lock, the chaining key, the last handshake key and the pre-shared key of ended connections can still be in the app's memory. Somebody who recorded a connection and can then read that memory can open the recording (08 section 5.3, item 7). The lock scan finds nothing else.
2. **One check rests on the page's script.** A frame of the same site, with another site in between, is told apart only by `watch.ts`, not by the worker. The worker knows the frame and the tab, but not what lies between. An attacker would need to control the extension's own script, and then needs no such trick.
3. **The last typed login stays in the page's script** until the page is left, to send nothing twice. The page has it anyway.
4. **A connection that says nothing holds up others** for up to a second. Only programs of the same user can do that.
5. **JavaScript cannot wipe memory.** Passwords, the pasted code and the extension's key can stay in the browser's memory.
6. **Not looked at:** the browsers themselves; `snow` beyond its use here (its Noise vectors pass); Edge and Brave; private windows.
7. **The known limits** of `DESIGN.md` section 4.7 are unchanged.

## 6. How it was done

- **Read:** all of `apps/extension` (source, manifest, build), `arg-channel`, `arg-channel-wasm`, `arg-host`, `arg-connect`, and of `arg-core`, `arg-platform`, `arg-proto` and the desktop app what belongs to browsers.
- **Tried:** each suspicion got a hostile page or a test, in Chrome 159 and Firefox 153.9 on a Mac, before anything was changed.
- **Not done:** a penetration test by somebody else, new long fuzzing runs, and anything on Windows or Linux by hand.
