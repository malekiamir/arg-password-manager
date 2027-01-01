# Arg browser extension (M3)

It fills logins from the Arg app into web pages, only when the user presses its button or a
shortcut, and saves, updates and creates logins (docs/m3/DESIGN.md). It holds no vault key: one key
for its encrypted channel to the app (docs/spec/08-extension.md), and a password only while it takes
it from a page to the app or the other way. There is a build for Chromium browsers from version 127,
and one for Firefox from version 153. They differ in the manifest and where the source says `FIREFOX`.

| Part | Job |
|---|---|
| `src/popup.tsx` | The toolbar button's popup: which logins match, fill, copy, save, update, create, and what is wrong if something is |
| `src/connect.tsx` | The extension's own page that connects the browser with a one-time code, and lists the sites on which Arg asks by itself |
| `src/worker.ts` | The second shortcut, which fills at once if exactly one login matches; opens the popup again after the browser's question about a frame, and gives the access back; hands typed logins from `src/watch.ts` to the app |
| `src/page.ts` | The script that goes into a web page after a press: finds the login form, reads what was typed, and writes into it |
| `src/watch.ts` | Notices when the user sends a login form: in the page that they pressed the button on, and on sites where they switched the automatic question on |
| `src/words.ts` | What a field is for: user name, current or new password, one-time code |
| `src/tab.ts`, `src/press.ts` | The page in the pressed tab with its frames, one fill, and one new password |
| `src/typed.ts`, `src/sites.ts` | What of a typed login goes to the app; where the automatic question is on |
| `src/pace.ts` | At most so many of something in a time, and the newest waits: for typed logins that a page could make up |
| `src/access.ts` | The browser's question about access to a site |
| `src/frame.ts` | Access to one other site whose frame holds the login form, until the popup closes |
| `src/channel.ts`, `src/wire.ts` | The connection to the app, around the WebAssembly module of `crates/arg-channel-wasm`, and the messages in it |
| `src/store.ts` | What is stored: the pairing, and the sites with the automatic question |
| `src/chrome.d.ts` | The browser interfaces that are used, and no others |

Only `src/watch.ts` sends messages, and only to the worker: a typed login, or that there may be one
soon, which keeps the worker awake. The extension listens to none from pages or other extensions. `build.mjs` fixes this, the permissions, the
content-security policy and the list of files: if one of them grows, the build fails.

## Build and test

```sh
scripts/ci/extension-browser.sh     # everything below, from the repository root
```

- `scripts/ci/extension-wasm.sh` builds the channel module into `target/extension`.
- On Windows, run the scripts in Git Bash.
- In this folder: `npm ci`, `npm run check` (types), `npm test` (messages and channel against the
  spec's vectors, in Node 22 or later), `npm run build` (into `target/extension/chromium` and
  `target/extension/firefox`).
- `scripts/get-firefox.sh` puts a private copy of Firefox into `target/firefox` on a Mac, for these
  tests only.
- `test/browser/samples.mjs` has the shapes of real login forms, each with the fields that Arg must
  fill.
- `test/browser` runs the built extension in Chrome and in Firefox, with throwaway profiles, against
  the real helper and the app's end. `crates/arg-host/tests/extension.rs` starts it. `run.mjs` lists
  the variables that choose another program, show its window, or save pictures of the popup.
  `chrome.mjs` and `firefox.mjs` drive the two browsers through one interface. CI runs this on Linux
  and Windows, with the browsers of GitHub's machines. On Windows the test writes where the user's
  own browsers look for the helper, so there it runs in CI only.
- `scripts/top-sites.sh` lets Arg fill a made-up login on the login pages of real sites, in Chrome.
  Run it by hand, and not often: it visits other people's sites. It sends no form, uses no account
  and answers no check for robots. `docs/m3/TOP_SITES.md` has the results, and
  `test/browser/top-sites.mjs` the list.

The shortcuts, where a Mac has Command instead of Ctrl. The browser's settings can change them.

| | Chrome and its relatives | Firefox |
|---|---|---|
| The popup | Ctrl+Shift+X | Ctrl+Shift+L |
| Fill at once if exactly one login matches | Ctrl+Shift+Y | Ctrl+Shift+Y, on Linux Alt+Shift+Y |

## Connect your own browser

Not for real passwords yet: nobody outside has reviewed Arg.

1. Start Arg.
   - On a Mac: run `scripts/dev-desktop.sh`. It starts Arg with a server on this computer, and
     prints where the extension is and the code that a sign-up asks for.
   - On Windows and Linux there is no such script. `apps/desktop/README.md` says how to build and
     start the app and a server. Also build the helper, which has to lie next to the app
     (`cargo build -p arg-host` in the repository's root), and the extension, as above.

   Sign up or unlock.
2. In Arg, go to Settings, Browsers, and turn your browser on.
3. Load the extension.
   - Chrome, Edge, Brave and Vivaldi: open `chrome://extensions`, turn "Developer mode" on, press
     "Load unpacked" and choose the folder `target/extension/chromium`. Chrome hides new buttons
     behind the puzzle piece; pin Arg's there.
   - Firefox from version 153: open `about:debugging#/runtime/this-firefox`, press "Load Temporary
     Add-on" and choose `target/extension/firefox/manifest.json`. Firefox forgets it when it quits,
     and then you load and connect it again.
4. In Arg, press "Connect a browser", then "Copy". In the browser, press Arg's button, choose
   "Connect this browser to Arg", and paste the code within two minutes.
5. If this repository is in Desktop, Documents or Downloads, macOS asks whether "arg-host" may use
   files in that folder. Choose "Allow", and press "Connect" again if the first try has failed. macOS
   asks again after a build that changed `arg-host`.
6. Save a login in Arg with the address of a website. On its login page press Arg's button, then
   Enter.

To undo it: press "Disconnect" in Arg, turn the browser off there, and remove the extension in the
browser.
