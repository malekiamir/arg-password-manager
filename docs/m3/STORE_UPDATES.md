# Can Arg check the extension that a browser store delivered?

Research note for P-10 (B), 2027-01-01 (M3, work package 13). The question comes from `docs/THREAT_MODEL.md` T-SUP-04 and `docs/m0/plan-change-proposals.md` section 2.10.

**Answer in short.** The comparison itself works: a store delivers a maker's files unchanged, apart from a line in the manifest and its own signatures. But the app is the wrong place for it. On a Mac it would need access to the browser's whole profile, cookies included, and macOS 27 refuses that by default. Watching the stores from outside finds the same attack, unless it is aimed at single users, and asks nothing of them. Recommended: two measures that start with the first version in a store (section 4), and no check in the app.

## 1. The problem

Browser stores sign and deliver the extension's updates, and browsers install them without asking. Arg's release signatures do not cover them. Whoever takes over the store account, or the store itself, could ship an extension that asks Arg for logins without a press and with false addresses. Arg's limits slow it down (08 section 3.8), and it never gets the vault or a key (08 section 5.2).

P-10 (A) was decided in M0: protect the store accounts, and publish each package's hash. P-10 (B) asks for more: the app refuses to fill unless the installed extension's files match a hash that Arg has signed.

## 2. What a store changes in a package

Tried on 2027-01-01 with uBlock Origin Lite, an open-source extension whose maker publishes the same package on GitHub. Version 2026.1228.1533, the maker's file for Chromium against the file that the Chrome Web Store sends to a browser:

| | Result |
|---|---|
| Files | 939 from the maker, all of them in the store's package, and one more |
| Changed | One: `manifest.json` has the line `update_url` in addition |
| Added | `_metadata/verified_contents.json`: a hash of each file, signed by the store |
| Those hashes | All 939 match the files: SHA-256 over blocks of 4,096 bytes, in a tree |

Firefox's store adds its signatures as five files in `META-INF`. Whether it changes anything else was not compared, and neither was Edge's store.

So a list of hashes made at the build can be compared with what a store delivers. For Chromium browsers the signed list alone is enough. It is small, and it covers every file.

## 3. Why the app is the wrong place

1. **It would have to read the browser's profile.** The installed files lie in it, next to cookies, history and saved passwords. Since version 27, macOS [may deny such access by default](https://developer.apple.com/documentation/macos-release-notes/macos-27-release-notes) for data that malware often goes after; the user can allow it in the system's settings. Reports name [Chrome, Brave, Edge and Firefox](https://macsouverain.com/en/macos-27-application-support-protection/), and [no question is shown](https://github.com/johnste/finicky/issues/556). A password manager should not ask for access to the browser's cookies, and users should not learn to give it.
2. **It cannot tell which copy is calling.** The app knows the browser's program, not the profile. It would have to find every profile, and a browser can be started with a profile anywhere.
3. **It would be wrong at the worst time.** The stores decide when a version goes out. If Arg's signed list is older than the browser's extension, Arg either refuses to fill, or only warns. Users would soon learn to click the warning away.
4. **Nothing to build on yet.** Signed release data (TUF) comes with M5.

What speaks for it: it would also catch a bad version that a store gives only to chosen users. Section 4 does not.

No password manager was found that does this. [1Password's check for businesses](https://1password.com/blog/new-device-trust-check-makes-browser-extension-enforcement-easier) looks at whether the extension is there and switched on.

## 4. What to do instead

1. **Sign the uploads.** The Chrome Web Store takes a public key from the maker and then [rejects every upload that this key has not signed](https://developer.chrome.com/blog/verified-uploads-cws). A stolen account alone can then publish nothing. The key belongs on a hardware token, not in the store account. Open: the store's documents do not say whether the account's owner can switch this off again. It does not help against the store itself. No such offer was looked for at Edge's and Firefox's stores yet.
2. **Watch the stores.** A job downloads Arg's extension from each store several times a day, as any browser would, and compares it with the published hashes as in section 2. On a difference it raises an alarm. This makes "a store build that differs is detectable" (P-10 (A)) a check that somebody really makes. It costs nothing on GitHub's free runners. It does not find a version given only to chosen users.
3. **Keep the damage small.** The limits, and what this work package's review tightened (`docs/m3/SECURITY_REVIEW.md`, F-2 and F-3).

**When.** Both measures start with the first version in a store. The plan has signing and updates in M5.

**What stays open.** A check in the app for Windows and Linux, where profiles can be read without a question, after M5. It would be worth it only as one more line of defence, and only as a warning.

## 5. What was not checked

- Where each browser keeps an installed extension, and whether its files there equal the package. The comparison used the packages as the stores send them.
- macOS 27 itself. The computer that Arg is built on has macOS 26.3, so this rests on Apple's release notes and on other projects' reports.
