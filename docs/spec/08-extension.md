# 08. Browser extension channel

Arg protocol specification v0.14, file 08 of 09. 2027-01-02: unchanged except this line (`CHANGES.md`). v0.13, 2027-01-01: unchanged except this line (`CHANGES.md`). v0.12, 2027-01-01: a yes to a limit does not lift the one on changes (3.8), which typed login makes room for a new one (3.7), and how many of them the extension passes on (E-10) (`CHANGES.md`). v0.11, 2026-12-28: the local connection and the caller check as built on Windows and Linux (3.1, 3.2) (`CHANGES.md`). v0.10, 2026-12-28: a second start of Arg asks the running one to come forward (3.3, item 8), and what ends a code (3.4) (`CHANGES.md`). v0.9, 2026-12-28: the popup works only as the popup of its button (E-11) (`CHANGES.md`). v0.8, 2026-12-28: a typed login can wait in the app for the user (`offer`, `offers`, `settle`), and rules for what the extension reads (`CHANGES.md`). v0.7, 2026-12-26: the helper, the local connection and the caller check as built on macOS (`CHANGES.md`). v0.6, 2026-12-25: the exact rules for hints, a third limit, what an answer waits for, and `addresses.json` (`CHANGES.md`). v0.5, 2026-12-25: new (`docs/DECISIONS.md`, M3-01 to M3-11 and M3-22 to M3-27; `CHANGES.md`).

This file is normative except paragraphs headed "Reason" or "Note". It uses the conventions of `00-overview.md` (cited as "00 section X.Y") and applies `docs/PLAN.md` (sections 3.7, 4 and 7) and `docs/m3/DESIGN.md` (sections 4 to 6). Where this file contradicts the plan or the decisions, they win. The channel's cryptography lies outside suite ARG-S1 (`docs/DECISIONS.md`, "Cryptography outside ARG-S1").

## 1. Purpose and scope

### 1.1 What this section owns

| Item | Where |
|---|---|
| The pairing code, and the key derived from it | 2.1, 2.2 |
| Frames, refusals, and how the browser and the helper carry them | 2.3, 2.4, 3.1, 3.2 |
| Requests, answers and outcomes | 2.5 to 2.7, 3.7 |
| What each side stores | 2.8 |
| Pairing and sessions | 3.3 to 3.5 |
| How addresses are read and compared, including `UrlRule` (05 section 2.2) | 3.6 |
| The fill channel that 04 section 3.7 (FO-1) names; limits; the list of fills | 3.7, 3.8 |
| What the app relies on the extension for | 3.9 |

Out of scope: how the extension finds login forms and writes into them, except where 3.9 makes a rule of it; and the extension's updates (THREAT_MODEL T-SUP-04).

### 1.2 What it relies on

00 (encoding, labels, `LH`, `Derive`, errors); 01 section 3.10 (memory rules Z-1 to Z-5); 04 section 3.7 (fill-only); 05 (item record, writes, the local cache); 07 for nothing. Assumptions are listed in 6.4.

The server takes no part in this channel, and nothing here is ever sent to it.

### 1.3 Terms

| Term | Meaning |
|---|---|
| App (A) | The Arg core on the desktop, holding the unlocked vault |
| Extension (E) | Arg's browser extension: its service worker, popup and own pages. The scripts it puts into web pages are not part of E here |
| Helper (H) | `arg-host`, the small program that the browser starts to talk to the app (native messaging). It carries frames and is trusted with nothing |
| Pairing | The lasting connection between one installation of the extension and one Arg profile |
| Session | One encrypted connection of a pairing |
| Port | One native-messaging connection. The browser starts one helper for it |
| Origin | Scheme, host and port of a URL, in the URL Standard's ASCII serialization, such as `https://login.example` |
| Press | The user's click on the extension's toolbar button or in its popup, or its keyboard shortcut |

### 1.4 Where this section composes primitives

No new primitive. For the external review (00 section 2.3, item 9):

1. `Noise_XXpsk3` with a pre-shared key derived from 128 random bits that the user carries from one window to the other (2.2, 3.4).
2. Noise prologues built as `EncLabel(l) || Encode(ChannelContext)` (2.2).
3. One static key pair on each side, used in the pairing handshake and then, pinned, in `Noise_KK` (3.5).
4. A 12-bit labelled hash that only catches typing errors (2.1).

## 2. Data structures

All structures follow 00 section 4. **Code fields** (00 section 4.2, rule 1): `Frame.frame_type` and `reason`, `Request.request_type`, `Answer.outcome`, `field`, `CheckAnswer.state` and `decision`. An unlisted value is `Malformed`. The one field that is checked before anything else is `version` (2.3).

### 2.1 Pairing code

```
secret     = Random(16)
code_check = first 12 bits of LH("arg/S1/hash/pairing-code-checksum", secret)
code_bits  = secret || code_check                       // 128 + 12 = 140 bits
```

**Text form:** `code_bits` in Crockford Base32, 28 symbols, most significant bits first, no padding, as 7 groups of 4 joined by `-`. Encoders emit upper case. Decoders accept either case, ignore hyphens and spaces, and read `I`, `L` as 1 and `O` as 0, as for the Recovery Kit (06 section 2.1).

**Decode checks, in order:** 28 valid symbols (`Malformed`); `code_check` in constant time (`CodeChecksumFailed`).

If a pasted text starts with `ARGK1`, the extension MUST NOT keep it and MUST warn: "This looks like your Recovery Kit. Never paste it into a browser." A draws a new `secret` if the code's own text would start that way.

**Reason for 128 bits.** A program in the middle that answers E with keys of its own gets a message 3 on which it can try codes offline. With 128 random bits that search has no practical end, and its result would be worthless: the code ends after 2 minutes and works once (3.4), and it protects no recorded secret, because the keys of every session come from later X25519 exchanges. A short code of a few digits would need a different protocol.

### 2.2 Contexts and keys

```
struct {
    u16        version;         // 0x0001
    text<128>  extension_id;    // the extension's id, as the browser names it
    Id         pairing_id;      // Random(16), drawn by the extension for each try to pair
} ChannelContext;

ctx      = Encode(ChannelContext)
psk      = Derive("arg/S1/kdf/pairing-psk", secret, "", ctx, 32)
prologue = EncLabel(l) || ctx
```

| Handshake | Noise protocol name | `l` | Initiator | Responder | Pre-shared key |
|---|---|---|---|---|---|
| Pairing | `Noise_XXpsk3_25519_ChaChaPoly_SHA256` | `arg/S1/noise/pairing` | E | A | `psk` |
| Session | `Noise_KK_25519_ChaChaPoly_SHA256` | `arg/S1/noise/session` | E | A | none |

1. The handshakes and transport messages are those of the Noise Protocol Framework, revision 34, without change. Every handshake payload is empty.
2. Static keys are X25519 key pairs. Each side makes a fresh pair, `Random(32)` as the private key, for every try to pair. A private key is used for nothing but this channel's two protocols.
3. An all-zero X25519 result is not an error, as Noise section 12.1 advises.
4. Nothing is negotiated. The version, the extension's id and the pairing's id enter the hash of both handshakes, so two sides that disagree about one of them do not connect.

Sizes: pairing messages 48, 96 and 64 bytes; session messages 48 and 48 bytes. A handshake message of another length does not verify (`HandshakeFailed`). A transport message is the plaintext plus 16 bytes, at most 65,535 bytes, so the plaintext is at most 65,519 bytes.

### 2.3 Frames

```
struct {
    u16  version;                                                  // 0x0001
    u16  frame_type;
    select (frame_type) {
        case 0x0001: struct { Id pairing_id; bytes[48] message; }; // pair: E to A, pairing message 1
        case 0x0002: struct { Id pairing_id; bytes[48] message; }; // connect: E to A, session message 1
        case 0x0003: bytes<65535> message;                         // noise: every later Noise message
        case 0x0004: struct { };                                   // show: E to A, bring Arg's window forward
        case 0x0005: u16 reason;                                   // refused: A or H to E (2.4)
        case 0x0006: struct { };                                   // shown: A to E, answers show
    } body;
} Frame;                                                           // at most 65,543 bytes

struct {
    u16        version;         // 0x0001
    text<128>  extension_id;    // what the browser passed to the helper; empty for a second start
                                // of Arg (3.3, item 8)
} HostHello;                    // H to A, once, before the first frame
```

**Version.** In every version of this protocol a frame starts with these two bytes. A receiver reads them before anything else, and a value other than its own is `UnsupportedVersion`, whatever follows. The side with the lower number is the one to update, and the extension tells the user which: "Update Arg" or "Update the extension".

### 2.4 Refusals

| Code | Reason | Meaning | Local error code |
|---|---|---|---|
| `0x0001` | `version` | The app does not speak this version | `UnsupportedVersion` |
| `0x0002` | `not_running` | Sent by the helper: no Arg app answers | — |
| `0x0003` | `locked` | Arg is locked | — |
| `0x0004` | `not_paired` | The app knows no such pairing | — |
| `0x0005` | `no_code` | No pairing code is valid now | — |
| `0x0006` | `not_allowed` | Not one of Arg's extensions, or a program that this pairing does not belong to | — |
| `0x0007` | `busy` | Too many open connections | — |
| `0x0008` | `failed` | A frame that does not decode, does not belong here, does not verify or comes too late | `Malformed`, `UnexpectedFrame`, `HandshakeFailed`, `Duplicate` |

A refusal is not authenticated: the helper, or any program in its place, can make one. So the extension only shows it. It MUST NOT delete or change its pairing because of one.

### 2.5 Shared parts of requests and answers

```
struct { Id vault_id; Id item_id; } LoginRef;                     // 32 bytes

struct {
    text<300>            page;     // origin of the tab's page
    optional<text<300>>  frame;    // origin of the frame that holds the form, only if it is not the page's
} PageAddress;

struct {
    LoginRef   login;
    text<256>  title;
    text<256>  username;
    bool       has_password;
    bool       has_code;           // the login has a TOTP secret
    bool       may_copy;
    bool       may_change;
} LoginEntry;
```

1. **The address that counts** is `frame` if present, otherwise `page`. A `frame` that equals `page` is `Malformed`.
2. `LoginEntry.title` and `username` are for display. A longer text is cut at a character boundary so that it fits with `…` (U+2026) at its end.
3. `may_copy` is false for a fill-only login. `may_change` is false for a login that the user may not edit (04).
4. **Fields:** `0x0001` user name, `0x0002` password, `0x0003` the current one-time code. The TOTP secret has no code: it never leaves the core (04 FO-3).

### 2.6 Requests

Each transport message from E to A is one `Encode(Request)`.

```
struct {
    u16  request_type;
    select (request_type) {
        case 0x0002: PageAddress address;                                                   // match
        case 0x0003: struct { PageAddress address; LoginRef login; set<u16; 3> fields; };   // fill
        case 0x0004: struct { PageAddress address; LoginRef login; u16 field; };            // copy
        case 0x0005: struct { PageAddress address;
                              text<1024> username; text<1024> password; };                  // check
        case 0x0006: struct { PageAddress address; text<1024> title;
                              text<1024> username; text<1024> password; };                  // save
        case 0x0007: struct { PageAddress address; LoginRef login; text<1024> password; };  // update
        case 0x0008: struct { PageAddress address; LoginRef login; };                       // add_address
        case 0x0009: struct { PageAddress address; text<1024> title;
                              text<1024> username; u16 max_length; };                       // create
        case 0x000A: struct { PageAddress address; LoginRef login; u16 max_length; };       // renew
        case 0x000B: struct { };                                                            // disconnect
        case 0x000C: struct { PageAddress address; text<1024> username;
                              text<1024> old_password; text<1024> password; };              // offer
        case 0x000D: struct { };                                                            // offers
        case 0x000E: struct { Id offer_id; u16 decision; text<1024> username; };            // settle
    } body;
} Request;
```

1. `0x0001` (`pair`) names the app's answer to pairing message 3 (3.4) and is never a request.
2. An empty `fields`, and an empty `password` in `check`, `save`, `update` or `offer`, are `Malformed`.
3. `max_length` is the length limit that the page's password field sets, or 0 if it sets none.
4. `old_password` is what was typed as the current password on a form that changes it, otherwise empty.
5. **Decisions:** `0x0001` save it as a new login, `0x0002` update the login it changes, `0x0003` drop it. `username` is the user name to save; with another decision than `0x0001` it MUST be empty (`Malformed`).

### 2.7 Answers

Each transport message from A to E is one `Encode(Answer)`.

```
struct {
    u16  request_type;             // the request it answers
    u16  outcome;
    select (outcome) {
        case 0x0001: select (request_type) {                       // done
            case 0x0001: struct { };                               // pair
            case 0x0002: MatchAnswer match;
            case 0x0003: list<FieldValue; 3> values;               // fill: the fields asked for, in that order
            case 0x0004: struct { };                               // copy
            case 0x0005: CheckAnswer check;
            case 0x0006: LoginRef login;                           // save: the new login
            case 0x0007: struct { };                               // update
            case 0x0008: struct { };                               // add_address
            case 0x0009: struct { LoginRef login; text<1024> password; };   // create
            case 0x000A: text<1024> password;                      // renew
            case 0x000B: struct { };                               // disconnect
            case 0x000C: CheckAnswer offer;                        // offer: how it compares
            case 0x000D: list<OfferEntry; 5> waiting;              // offers: the newest first
            case 0x000E: struct { };                               // settle
        };
        case 0x0002 to 0x0008: struct { };
    } body;
} Answer;

struct { u16 field; text<1024> value; } FieldValue;

struct {
    list<LoginEntry; 100>     logins;       // the logins that match, in the order of 3.7
    bool                      more;         // others matched and were left out; false if logins is empty
    list<DomainEntry; 10>     same_domain;  // only if logins is empty (3.6.4)
    optional<text<300>>       look_alike;   // only if both lists are empty (3.6.4)
} MatchAnswer;

struct { LoginEntry entry; text<300> host; } DomainEntry;      // host: where that login is saved

struct {
    u16                   state;            // 0x0001 new, 0x0002 changed, 0x0003 known
    optional<LoginEntry>  login;            // present unless state is new
} CheckAnswer;

struct {
    Id                    offer_id;         // Random(16), drawn by A
    text<300>             host;             // where it was typed
    text<1024>            username;         // as it was typed
    optional<LoginEntry>  changes;          // the login whose password it would change; absent if it is new
} OfferEntry;                               // the password is never sent back
```

| Code | Outcome | When | Local error code |
|---|---|---|---|
| `0x0001` | `done` | The request was carried out | — |
| `0x0002` | `bad_address` | The address is not one Arg fills on (3.6.1) | `AddressRejected` |
| `0x0003` | `no_match` | The login does not exist, or does not match the address. A login whose content is missing or needs a newer version (05) counts as one that does not exist. For `settle`: the typed login no longer waits, or there is nothing it would update | `AddressMismatch` |
| `0x0004` | `not_permitted` | The user's permission for this login does not allow it | — |
| `0x0005` | `limit` | A limit of 3.8 is reached. Arg asks in its own window | `LimitReached` |
| `0x0006` | `declined` | The user refused in Arg's window (`pair` only) | — |
| `0x0007` | `not_available` | The login has no such value or an empty one, Arg cannot use a clipboard on this computer, no password fits `max_length`, or the page of an `offer` only resembles a saved address (3.6.4, item 2) | — |
| `0x0008` | `not_saved` | A could not store what the request needs: the change, the new pairing, or the counts and the list entry of 3.8. Nothing was changed or handed out | 05's codes |

These are `Malformed` too: a `MatchAnswer` that breaks a rule in its comments above; a `CheckAnswer` whose `login` does not fit its `state`; an answer whose `request_type` is not that of the open request; and a `fill` answer whose fields are not exactly those asked for, in that order.

### 2.8 What each side stores

| Side | Record, one per pairing | Where |
|---|---|---|
| A | Version, `pairing_id`, `extension_id`, its private key, E's public key, the program that was identified (3.2), when it was paired and last used, the counts and the list of 3.8 | The encrypted cache (05 section 3.13), so it can be read only while Arg is unlocked. At most 32 pairings; storing one more fails (3.4, step 5) |
| E | Version, `pairing_id`, its private key, A's public key | The extension's own storage, which neither web pages nor the scripts it puts into them can read: a database of the extension's origin, or its local storage limited to trusted contexts |

The encoding of both records is local to each side. The extension holds one pairing, and a new one replaces it.

The extension's private key lies unencrypted in the browser's profile. 5.2 says what a thief can do with it.

## 3. Procedures

### 3.1 Carriage

1. **Browser and helper.** One native message is one JSON object with exactly one member, `{"frame":"<base64>"}`: `Encode(Frame)` in standard Base64 with padding and no line breaks. The JSON text is at most 87,404 bytes. The helper checks the length that the browser announces before it allocates memory.
2. **Helper and app.** A local connection that only this user of the computer can open: `u32` length and `Encode(HostHello)`, then for every frame, in both directions, a `u32` length and `Encode(Frame)`. On every system it is a Unix socket that only its owner may use: in Arg's own folder (macOS), in the user's runtime folder (Linux), or in Arg's folder of the user's local application data (Windows, which has such sockets since Windows 10 version 1803). To connect, a program needs the right to write to the socket's file. A also asks the system which user runs the process at the other end, and drops a connection from another one. One Arg of a user listens. A second one leaves its socket alone, asks it to come forward (3.3, item 8) and ends.

   Reason: on Windows a named pipe is more usual. But its name belongs to the whole computer, so another user can take it first, and other computers can reach a pipe that does not forbid it.
3. Both carriers deliver bytes in order. A receiver that sees a length above its maximum closes the connection.

### 3.2 The helper and the program that calls

1. The browser starts the helper only for extensions that its registration file names. The app writes that file only when the user switches a browser on in its window, while Arg is unlocked, and removes it when the user switches it off. On Windows an entry in the user's part of the registry names the file, and the app writes and removes both. Browsers that look in the same place are switched on and off together. Switching a browser off ends no pairing. From version 27 on, macOS may keep the app out of a browser's folder until the user allows it in the system's settings; the app then says so and changes nothing.
2. The helper waits for the extension's first frame. It takes the extension's id from what the browser passes to it and checks that it is one of Arg's compiled-in ids. If not, it sends `refused` with `not_allowed` and ends. Then it connects to the app and sends `HostHello`. If no app answers, it sends `refused` with `not_running` and ends. It never starts Arg.
3. The helper only passes frames on. It never logs one. It ends when either side closes. To close, A stops sending and waits up to one second for the helper to end: closed at once, a connection can lose A's last frame, as it does on Windows.
4. The app checks `extension_id` against its own compiled-in list, on the first frame of every port and right after the frame's version (`not_allowed`). Release builds accept no development id.
5. The app finds out which program started the helper, through the operating system and not through anything the helper says. It is the parent of the process at the other end of the connection.
   - **macOS** (built, and checked with Chrome and Vivaldi on 2026-12-26): by the code signature of the running program, as the system verifies it. A browser that has updated its files while it runs no longer passes that check. A then takes the team and the identifier that the kernel verified when the program started.
   - **Windows:** by the signature of the program's file, and the file's name. A asks nobody over the network for this, so it does not notice a revoked certificate. Browsers built on Chromium start the helper through the command interpreter, `cmd.exe`. Then A takes the program that started that one.
   - **Linux:** only by its path. A program counts as installed if the running file belongs to the administrator, nobody else may write to it, and it is the file that A itself sees under that path, or was until an update replaced it. No other program is ever on A's list.

   A records the signer and the program's identifier (macOS) or file name (Windows), or the path of a program without a valid signature. On Linux it records the path, and whether the program counted as installed. A pairing belongs to that program. A program on A's list of browsers counts as **identified**. One about which the system says nothing cannot be paired (`not_saved`), because A would not recognize it again.
6. This check is a second line. No property in section 5 rests on it, because a program that runs as the user can start a real browser or change one. On Linux it can start a real browser with its own code inside, which this check cannot see.

### 3.3 Connections

1. A port carries one thing: a pairing, a session, or one `show`. Its first frame decides, and any other first frame is `UnexpectedFrame`.
2. E sends one frame, and A answers it with exactly one. A never sends anything unasked, and E sends nothing while an answer is open. A frame out of turn, or from the wrong side, is `UnexpectedFrame`.
3. **Failure.** On any error a side drops all state of the connection, zeroizes it (3.11) and closes the port. Until E's last handshake message has verified (pairing message 3, session message 1), A first sends one `refused`. After that it reports problems inside the channel, or only closes. E accepts `refused` only as the answer to `show` or to a handshake message; anywhere else it is `UnexpectedFrame`.
4. Nothing continues after a failure. E MAY open a new port and start again, once for each press.
5. A connection that ends while an answer is open is a failure. No partial result is used.
6. **Time limits,** kept by A: 10 seconds for a handshake, except for the user's answer in 3.4, step 5; 5 minutes without a request; 1 hour in all. Above the first one A answers `failed`, above the others it only closes. A allows at most 8 open connections, then `busy`.
7. `show` needs no pairing. A brings its window forward and answers `shown`. It MAY ignore repeated ones.
8. **A second start of Arg** connects like the helper and sends a `HostHello` with an empty `extension_id`, and nothing else. A brings its window forward, as for `show`, and closes the connection without an answer, whether or not it is locked. The program that asked then ends. If A does not close the connection within 3 seconds, or answers `busy`, that program says that Arg runs but does not answer. It never opens the profile that the running Arg uses.

### 3.4 Pairing

**The code.** A makes one only when the user asks for it in Arg's window while Arg is unlocked. One code exists at a time. It ends:

- after 120 seconds, on a clock that does not go back;
- when it is used (step 5), or after five failed tries;
- when the user asks for a new one, leaves that screen or closes Arg's window, and when Arg locks or quits.

A shows the code and MAY put it on the clipboard when the user presses "Copy", kept out of clipboard history and synchronization and removed when the code ends. It is never stored, logged or sent.

| Step | Side | Does |
|---|---|---|
| 1 | E | The user opens the extension's own connect page and pastes the code. E decodes it (2.1) |
| 2 | E | Draws `pairing_id` and its static key pair, starts the pairing handshake, and sends `pair` with message 1 |
| 3 | A | Checks, in this order: `version`; the extension's id (`not_allowed`); unlocked (`locked`); a code is valid (`no_code`); `pairing_id` is new to A (`Duplicate`, answered with `failed`); message 1 verifies (`failed`). Draws its static key pair and answers with message 2 |
| 4 | E | Verifies message 2 (`HandshakeFailed`) and sends message 3. The code enters the handshake here |
| 5 | A | Checks again that it is unlocked (`locked`) and that a code is valid (`no_code`), and verifies message 3 with the code that is valid now. If it fails, the try counts, and A answers `failed`. If it verifies, the code is used up at once. If the caller is not identified (3.2), A names what it knows and asks the user, for at most 120 seconds. Then it stores its record and answers with its first transport message, an `Answer` for `pair`: `done`; `declined` if the user refused or gave no answer; `not_saved` if A could not store the record |
| 6 | E | Stores its record only if that answer decrypts and says `done`. Otherwise it drops everything |
| 7 | Both | Close the port. E opens a session at once (3.5). A deletes a pairing that has had no session 10 minutes after step 5 |

1. **What each side knows.** After step 5, A knows that the sender of message 3 had the code. After step 6, E knows the same of A, because only a side with the code can compute the transport keys. Before step 6, E MUST NOT show the pairing as done.
2. **The user sees it.** Arg's window says which program connected. After five failed tries it says: "Something tried to connect with a wrong code. Make a new one if that was you."
3. The connect page is a page of the extension that no website can open or frame.
4. While A asks the user (step 5), a new code or a closed screen counts as a no.

**Reason for `XXpsk3`.** Neither side knows the other's key yet, so the code has to prove each side to the other. A program in the middle can run messages 1 and 2 with keys of its own and then read E's public key in message 3. But the code enters at the end of that message, so the program can neither make a message 3 that A accepts nor compute the keys for step 5. The pattern has no key known in advance next to a pre-shared key, which respects the finding TOB-SNOW-2 (THREAT_MODEL T-EXT-01).

### 3.5 Session

| Step | Side | Does |
|---|---|---|
| 1 | E | Starts the session handshake with its private key and A's public key, and sends `connect` with message 1 |
| 2 | A | Checks, in this order: `version`; the extension's id (`not_allowed`); unlocked (`locked`); a record for `pairing_id` with this `extension_id` (`not_paired`); the program that called is the recorded one (`not_allowed`); message 1 (`failed`). Answers with message 2 |
| 3 | E | Verifies message 2 (`HandshakeFailed`). E now knows that it talks to A |
| 4 | E | Sends requests, one at a time (3.7) |

1. Message 1 can be replayed (Noise section 7.7), so A changes nothing it has stored, and shows nothing, until the first request of the connection has decrypted.
2. Transport messages carry their position in the Noise nonce. A replayed, reordered, dropped or altered one does not decrypt (`DecryptFailed`).
3. Each session has fresh one-time keys on both sides.

### 3.6 Addresses

The app decides whether a login belongs to a page. The extension only reports the address.

#### 3.6.1 The address of a page

`page` and `frame` are origins that the browser itself reports (3.9, E-2). For the address that counts, and for `page` if `frame` is present, A:

1. parses the text with the URL Standard's parser, without a base URL;
2. requires the scheme `https`;
3. requires that the origin of the result, in ASCII serialization, equals the text byte for byte.

Any failure is `AddressRejected`. Step 3 leaves no room for a path, a query, a user name, an upper-case letter, a default port or a letter that is not ASCII, and none for two parsers that read the same text differently. An opaque origin serializes to `null` and fails.

#### 3.6.2 Saved addresses

`UrlRule.url` (05 section 2.2) is text that a person typed or an import brought. A reads it in this order:

1. Remove spaces, tabs and line breaks at both ends. If the text contains no `://`, put `https://` in front.
2. Parse it with the URL Standard's parser. On failure the rule matches nothing.
3. If it has a user name or a password, the rule matches nothing. *Reason:* `https://bank.example@other.example/` is an address of `other.example`, and the person who saved it may have read it differently.
4. If the scheme is `http`, read it as `https` on the same host. Its default port becomes the default port of `https`; any other port stays.
5. If the scheme is then not `https`, the rule matches nothing.
6. Keep the host and the port. Path, query and fragment do not count.

#### 3.6.3 When a rule matches

Let `P` be the address of the page and `S` the saved address.

| `match_mode` | Matches when |
|---|---|
| `0x0001` exact origin | Host and port of `P` and `S` are equal |
| `0x0002` registrable domain | The ports are equal, and either the hosts are equal or both have a registrable domain and it is the same |
| `0x0003` never fill | Host and port are equal. The login then does not match `P`, whatever its other rules say |

1. A login matches if one of its rules of the first two modes matches and none of mode `0x0003` does.
2. Hosts are compared in the ASCII form that the parser gives. A host that ends with a dot is another host than the one without it, and matches only in mode `0x0001` or by equality.
3. **Registrable domain:** by the Public Suffix List, its ICANN and private sections both. An IP address, a public suffix and a host that ends with a dot have none. The list is compiled into the core and changes only with Arg's updates; nothing downloads it.
4. Only the user, or for a shared login someone who may edit it, creates a rule (04 FO-2).

*Reason for step 3's list.* The URL Standard warns that a registrable domain is no hard security boundary, because copies of the list differ. It is therefore never the default: `0x0002` applies only where the user chose it for a login.

#### 3.6.4 Hints

Hints never fill anything.

They come from the saved addresses of mode `0x0001` or `0x0002` of every login that no rule of mode `0x0003` keeps from `P`. A hint names the saved host, with its port unless that is 443.

1. **Same domain.** If no login matches, up to 10 logins that have a saved address with the registrable domain of `P`, in the order of `match` (3.7). The user can add the address with one press (`add_address`).
2. **Look-alike.** If there is none of those either, one saved host that `P` resembles. Both need a registrable domain for this, read without a final dot, and either the two domains differ or only one of the hosts ends with a dot. The **name** of a host is the label before its public suffix: `bank` in `www.bank.example`. The first line that applies to a pair counts; of several saved hosts, A shows the one with the earliest line.

| `P` resembles a saved host if | Example, with `paypal.com` saved |
|---|---|
| their names are the same, or look the same: without marks, with letters of other alphabets read as the Latin letters they resemble, `rn` as `m` and `vv` as `w`. Here `P` differs in its public suffix, in such letters or in a final dot | `paypal.net`, `paypa1.com` |
| the saved registrable domain stands in the host of `P`, label by label; or the saved name does, as a whole label or as a part of one between hyphens, or, from five letters on, anywhere in the name of `P` | `paypal.com.login.test`, `secure-paypal.test`, `securepaypal.test` |
| the saved name has five letters or more, and one letter is changed, added, left out or swapped with its neighbour | `paypol.com` |
| the same with two letters | `peypol.com` |

These are the cases that A MUST catch. Another client MAY find more, and a miss is not an error. Which characters resemble which comes from Unicode's `confusables.txt`.

### 3.7 Requests

For every request A does the following, in this order, and answers with the first check that fails:

1. The request decodes (`Malformed`: the connection ends).
2. The address (`bad_address`), for requests that carry one.
3. The number of requests (3.8, `limit`).
4. The login exists and matches the address (`no_match`), for requests that name one. For `settle`, the typed login waits for this pairing.
5. The permission (`not_permitted`), then the field or the length (`not_available`).
6. The number of logins (3.8, `limit`).
7. A stores the counts, the list entry of 3.8 and, for a request that changes something, the change (`not_saved`). A change and its entry are stored in one step, both or neither. Then A carries the request out.
8. Just before the answer is encrypted, A checks that Arg is still unlocked and the pairing still there. If not, the connection ends without an answer.

**Waiting for the server.** A `match`, `fill`, `copy`, `check`, `offer` or `offers`, and a `settle` that drops, MUST NOT wait for Arg's server, or for another operation of the app that does. A change waits until an operation that is under way has ended, but not for its own way to the server: it is queued like any other write (05 section 3.8) and sent after the answer.

| Request | A does | Notes |
|---|---|---|
| `match` | Returns the logins that match the address: exact ones first, then by last use, then by title. Otherwise the hints of 3.6.4 | No secret field |
| `fill` | Returns the values of `fields` and nothing else | One login. The only request that hands out an existing password |
| `copy` | Puts the value of `field` on the clipboard under the app's clipboard rules | E never sees the value. `not_permitted` for a fill-only login |
| `check` | Compares a typed login with those that match: `new`, `changed` (the user name is known, the password differs) or `known` | See below |
| `save` | Creates a login in the user's personal vault, with the address as an exact origin | A title that is empty or only spaces becomes the host |
| `update` | Writes a new version with this password. The old one stays in the history (05 section 3.9) | Needs `may_change` |
| `add_address` | Adds the address to the login as an exact origin | Only if a saved address of the login has the same registrable domain; otherwise `no_match`. Needs `may_change`. If the login matches already, only the entry of 3.8 is written |
| `create` | Creates a password and a login with it, stores it, then answers | 20 characters, or `max_length` if that is less. Below 8, `not_available` |
| `renew` | Creates a password, writes it as the login's new version, then answers | As `create` and `update` |
| `disconnect` | Deletes the pairing, answers, closes | E deletes its record whatever the answer is |
| `offer` | Compares a typed login as `check` does, and keeps it until the user decides | See "A typed login that waits" |
| `offers` | Returns what waits for this pairing | Without those that the vault has meanwhile |
| `settle` | Carries out the user's decision about one of them: as `save`, as `update`, or drops it | Counts as `save` or `update` in 3.8 and stands as that in the list of fills |

**Check.** User names are compared exactly. If the typed one is not empty: `new` if no matching login has it, `known` if one with it has the same password, otherwise `changed` with the first of them. If it is empty: `known` if a matching login has the password, `changed` if exactly one login matches, otherwise `new`.

**A typed login that waits.** With `offer`, A keeps the address, the user name and both passwords in memory, under a new `offer_id`.

1. If `old_password` is not empty, the login meant is the first matching one that has that password and, if a user name was typed, that user name. If there is none, or `old_password` is empty, A compares `username` and `password` as in `check`.
2. If the answer is `known`, A keeps nothing, and drops what waits with the same address and user name: the user has typed the right password after a wrong one.
3. Otherwise the new one replaces what waits with the same address and user name. At most five wait for a pairing. A sixth replaces one that the vault has meanwhile; without one, the oldest from its own address; without that, the oldest. *Reason:* a page can make up logins, and must not push out those of other sites.
4. It ends after 5 minutes, when the user has decided, on lock, and with the pairing. If the clock was set back since, it ends too.
5. `settle` may save it under another user name than the typed one. A then takes that name over and compares again. If a login with that name has the password, there is nothing to save, and it is done. If one has another password, the answer is `no_match`, and `offers` then names the login it would change.
6. It is never stored, synced or listed, and only the pairing that sent it can see or settle it. An `offer` is no use of Arg: it does not put off the automatic lock.
7. A does not keep a login typed on a page that only resembles a saved address. *Reason:* the user would be asked to save the password for a page that may have stolen it.

**What A cannot check.** The app cannot see the browser. It cannot verify that the user pressed anything, or that the address is the real one: for both it relies on the extension (3.9). Section 5.2 says what follows if the extension is hijacked, and 3.8 limits it.

### 3.8 Limits and the list of fills

Per pairing, over the last 10 minutes and the last 24 hours:

| Limit | 10 minutes | 24 hours | Counts |
|---|---|---|---|
| Logins | 10 | 50 | Different logins named in a `fill`, `copy`, `save`, `update`, `add_address`, `create`, `renew` or a `settle` that saves or updates, if it reached step 7 |
| Requests | 200 | 1,000 | Every request but `disconnect` |
| Changes | — | 10 for one login | `update`, `add_address`, `renew` and a `settle` that updates that login |

1. Above a limit the answer is `limit`, and Arg asks in its own window, naming the browser and the limit. If the user agrees to more logins or requests, those two limits are lifted for that pairing for one hour, in which A keeps counting. The limit on changes is never lifted: if the question was about that one, a yes allows 10 more changes of each login. The other choices are to leave the limit in force and to disconnect the browser. The question stays as it is until the user answers it or Arg locks, also if the browser reaches another limit meanwhile.
2. The counts survive a lock and a restart. An entry dated in the future counts as made now. A request that fails at step 2 or 3 of 3.7 is not counted. A MAY count requests by the minute; a window then covers the minute under way and the full ones before it.
3. **Why a limit on changes.** 05 section 3.9 keeps the newest 32 versions of a login. Without this limit, or with a yes to another limit that lifted this one too, a hijacked extension could push the real password out of them in one go.
4. **The list of fills** holds, for the last 500 entries: the login, the pairing, what was done and when. It holds no address and no title. A shows it in its window, with the title that the login has now. It is kept in the encrypted cache and never leaves the device; for shared items, 04 section 3.14 decides from M4 on what is reported.
5. An entry is written before the answer is sent. A request that is refused has none.

### 3.9 Rules for the extension

The app relies on these. 5.2 says what holds if they fail.

- **E-1.** It asks for a login's values only after a press, for the login the user chose or the only one that matches.
- **E-2.** It takes the address from what the browser reports for the tab and the frame, never from the page's text or scripts. It sends no address that is not `https`.
- **E-3.** If the form is in a frame of another origin, the popup names both sites and the user agrees before the request is sent. `frame` is then set.
- **E-4.** It writes the values only into the document it read the address from. If the tab has moved on, it drops them.
- **E-5.** It keeps handed-out values in memory only, and drops its references as soon as they are written. It stores and logs none.
- **E-6.** It accepts no message from web pages or other extensions. The scripts it puts into pages see only what they must read or write, and send nothing but the two messages of E-10.
- **E-7.** It stores nothing but the record of 2.8 and the user's settings.
- **E-8.** It shows an answer's texts as text, never as markup.
- **E-9.** It reads what the user typed into a page's form only after a press, or as E-10 allows, and sends it to A alone. A password that A creates goes into the page only after A's answer, and so after A has stored it.
- **E-10.** The automatic question is off until the user switches it on, for one site or for all, and the browser then gives E access to those and no others. Where it is on, a script sends a typed login to E's service worker when the user themselves has just sent the form. The worker accepts it only from the tab's page, or from a frame with nothing but its own site around it, and takes the address from what the browser reports about the sender, never from the message. The message says which origin it comes from, and the worker drops it if the browser reports another one. It passes the login to A (`offer`), at most four in any 30 seconds; if there are more, the newest waits in memory and the others are dropped. It stores nothing, and asks in E's popup, never in the page. After a press the same works in the document that was pressed, until the user leaves it. While the user is at a login form, the script also sends the worker a message without any content: once a second at most, and every 20 seconds until 5 minutes after the user last touched the form.
- **E-11.** Its popup page works only in the popup that the browser opens for E's button. Anywhere else, such as in a tab or in a window, it asks A for nothing and writes nothing.

Reason for the number in E-10: after any click, a page can make up logins and send its form as often as it likes for some seconds. Each `offer` counts as a request (3.8), so without it one click could use up what the browser may ask.

Reason for the message without content in E-10: browsers put an extension's worker to sleep after 30 idle seconds. If a page sends the login while it closes and the worker must wake up first, the login gets lost, or arrives without its sender's origin and is refused.

Reason for E-11: a browser lets any extension open another extension's page in a tab or a window. That page would look at the tab next to it, and the user's next Enter would count as the press of E-1.

### 3.10 When a pairing or a session ends

1. **Lock.** Every connection ends at once, without a message, and A zeroizes all channel state. It does not wait for a request to Arg's server that is under way (01 section 3.10, Z-5). Typed logins that wait are zeroized too. A connection that waits for a frame may take up to a second to notice, and nothing is sent in it after the lock (3.7, step 8). The pairing stays.
2. **Disconnect.** The user can end a pairing on either side. A deletes its record and closes its connections. If that happens in Arg, E learns it at its next `connect` (`not_paired`) and offers to connect again.
3. **Removal.** Removing the extension deletes E's record. A's stays until the user removes it; without E's key it is useless.
4. A's records are part of the cache, so a cache that is lost or rebuilt (05 section 3.13) ends every pairing. So does the wipe of a removed device (06 section 3.14), which ends the connections first.

### 3.11 Memory

01 section 3.10, rules Z-1 to Z-5, apply to A's keys here.

| Value | In A's memory | Zeroized |
|---|---|---|
| `secret`, the code's text, `psk` | While the code is valid | When it ends |
| Static private key | While a handshake runs | After it |
| One-time private keys, handshake state | During the handshake | After it, except what `snow` leaves (below) |
| Transport keys | While the connection is open | When it ends, and on lock |
| Request and answer plaintext | While one request is handled | After it |
| A typed login that waits (3.7) | At most 5 minutes | When it ends |

Arg supplies X25519, ChaCha20-Poly1305 and SHA-256 to `snow` itself, and wipes the keys these hold. `snow` keeps copies that it does not wipe: the chaining key, from which the transport keys of that one connection can be computed, the last handshake key and the pre-shared key (TOB-SNOW-8; 5.3, item 7).

E runs its end of the channel in WebAssembly, in a new instance for each port. When the port ends, E MUST overwrite the instance's whole memory, with what `snow` left in it. What JavaScript itself has handled cannot be overwritten: the code as it was pasted, the stored record, and the texts of requests and answers (5.3, item 4).

## 4. Server-side rules

None. No request, answer, address, pairing or list entry reaches the server. A login that is saved or changed syncs as any other write (05), which tells the server nothing about the browser or the address.

## 5. Security considerations

### 5.1 Threat-model hooks

| Capability | Defence in this section | Residual |
|---|---|---|
| SC-01 Substitute keys | The channel's keys never pass the server. Each side pins the other's in the pairing | None |
| SC-02 Inject wraps | Not applicable: no wraps or statements | — |
| SC-03 Roll back | Not applicable to the channel. Logins come from verified vault state (05) | 05's |
| SC-04 Freeze, SC-06 Withhold | An old password could be filled if the server withholds a change; 05 section 5.1 covers it | 05's |
| SC-05 Fork, SC-07 Reorder | Not applicable | — |
| SC-08 Downgrade parameters | One version, bound into both handshakes, and no negotiation (2.2, 2.3). The suffix list is compiled in | None known |
| SC-09 Swap ciphertexts | Prologues bind version, extension and pairing; two labels keep the handshakes apart | None known |
| SC-10 Observe metadata | Nothing is sent. The list of fills stays on the device (3.8) | A saved login is a visible write (05 section 5.3) |
| SC-11 Replay | One-time keys and Noise nonces; a replayed first message changes nothing (3.5) | None known |
| SC-12 Guess passwords offline | Not applicable | — |

### 5.2 Other adversaries

| Adversary | Outcome |
|---|---|
| **A program in the middle at pairing,** such as one in the helper's place | Cannot pair with either side without the code (3.4). It can stop the pairing |
| **Someone who gets the code** within 2 minutes, from the clipboard, over the shoulder or through a page that asks for it | Can pair in the user's place, if they also run a program on this computer as this user. The user's own try then fails, and Arg's window names the program that connected |
| **A program in the middle of a session** | Sees sizes, times, `pairing_id` and refusals. Reads and changes nothing. It can block |
| **A program running as the user** | Can copy E's key from the browser's profile and then act as the extension while Arg is unlocked. The limits (3.8) and the caller check (3.2) slow it and leave a trace; they do not stop it. The same program could read the page or the browser's memory (THREAT_MODEL RR-01) |
| **A thief with the disk or a copied browser profile** | Has E's key. It is useless without an unlocked Arg on this computer, and it opens no recorded session, because the one-time keys are gone |
| **A hijacked extension,** by a flaw or a malicious update | Gets the logins it asks for by naming their addresses, up to the limits; learns titles and user names of the addresses it tries; can overwrite passwords, up to 10 times a day for each login unless the user agrees to more of exactly that. The old versions stay in the history, so the real password is there for at least three days and the user can restore it. It cannot keep Arg unlocked once nobody is at the computer (02 section 2.9). Typed logins that it makes up only ask the user for what it could do itself. Where the automatic question is on, it also sees what the user types there. It never gets the vault, a key, a TOTP secret, or anything while Arg is locked |
| **A web page** | Reaches neither the helper nor the extension's pages, and cannot start a fill (3.9). It reads what is filled into it. Where the automatic question is on, it can at most cause questions about logins for its own address, at the pace of E-10 |
| **A look-alike site** | Gets nothing: only the saved origin matches. The hint of 3.6.4 warns the user, and A keeps no login typed there (3.7) |
| **Another extension** | The browser starts the helper for no other id. It can open E's pages in a tab or a window, but the popup page does nothing there (E-11). An extension allowed on the page can read what was filled |
| **Another user of the computer** | Cannot open the local connection (3.1) |

### 5.3 Residual risks

1. A program running as the user, and a hijacked extension, as above (THREAT_MODEL RR-01, RR-04).
2. The app trusts the extension for the press and the address (3.7).
3. The page, scripts it loads and other extensions allowed on it can read a filled value. So can the browser's own "save password" feature.
4. The extension cannot wipe from the browser's memory what its JavaScript has handled: a password, also one that the user typed, the pasted code, its own key as read from storage (3.11).
5. Anyone who sees the extension's traffic learns the length of each message, and so roughly that of a password (6.5, question 1). Only the browser and programs of the same user are in that position.
6. A cache restored from an old copy of the profile brings back a pairing that was removed since.
7. Someone who recorded a connection and later reads A's memory may find what `snow` left there (3.11) and open that recording. Someone who can read Arg's memory while it is unlocked can read the vault itself (THREAT_MODEL RR-01).

### 5.4 Properties for the external review

| Claim | Rests on |
|---|---|
| P1. A pairing is completed only between two sides that both have the code | The pre-shared key at the end of message 3; A verifies message 3; E waits for A's transport message (3.4) |
| P2. After pairing, only a holder of E's private key can send requests, and only a holder of A's can answer | `KK` with both keys pinned: source property 2 in both directions (Noise section 7.7) |
| P3. Keys stolen later open no recorded session | One-time keys on both sides: every transport message has destination property 5 (Noise section 7.7). A sends none before E's first one has decrypted (3.3, 3.5), which Noise section 7.5 names as the condition for patterns that start with `K` |
| P4. A request or answer cannot be altered, replayed, reordered or moved to another connection, version, extension or pairing | Transport AEAD with nonces; prologues; strict turns |
| P5. A's static key serves two Noise protocols | Allowed by Noise section 14, since both use SHA-256; the prologue labels differ |

Not claimed: that the user is present, that the reported address is true, or anything against a program that can read the memory of the browser or of Arg.

## 6. Labels, errors, vectors, dependencies and open questions

### 6.1 Labels used

| Label | Class | Context | Purpose | Status |
|---|---|---|---|---|
| `arg/S1/hash/pairing-code-checksum` | hash | `secret` | `code_check`, truncated by design (2.1) | Assigned (00) |
| `arg/S1/kdf/pairing-psk` | kdf | `ChannelContext` | `psk` (2.2) | Assigned (00) |
| `arg/S1/noise/pairing` | noise | `ChannelContext` | Prologue of the pairing handshake | Assigned (00) |
| `arg/S1/noise/session` | noise | `ChannelContext` | Prologue of the session handshake | Assigned (00) |

### 6.2 Error codes added

| Code | Meaning |
|---|---|
| `CodeChecksumFailed` | The pairing code was typed or copied wrongly |
| `UnsupportedVersion` | A frame, `HostHello` or `ChannelContext` of another version |
| `HandshakeFailed` | A handshake message does not verify |
| `UnexpectedFrame` | A frame that the state of the connection does not allow |
| `AddressRejected` | Not an `https` origin in the exact form of 3.6.1 |
| `AddressMismatch` | The login's rules do not match the address |
| `LimitReached` | A limit of 3.8 |

A transport message that does not decrypt is `DecryptFailed` (00). All of these stay on the device; the other side learns only the reasons of 2.4 and the outcomes of 2.7.

### 6.3 Test vectors

In `docs/spec/vectors/08-extension/`, each with the negatives of 00 section 11, rule 6, that apply. A handshake or session that fails is given as one end's view: `side` is that end, `received` lists the frames that reach it, and the last of them causes the error.

1. `pairing-code.json`: secret, checksum, text; lower case, spaces, missing hyphens, `I`/`L`/`O`; a changed symbol, 27 and 29 symbols, `U`, a Recovery Kit.
2. `pairing.json`: context, `psk`, prologue, every message, the handshake hash, and A's answer. Negatives: another code, `pairing_id`, extension id, version or label on one side; a changed bit in each message; a program in the middle that answers with its own keys.
3. `session.json`: the same for a session, with one request and one answer. Negatives: another static key on either side; another pairing; a replayed, reordered, shortened or altered transport message.
4. `frames.json`: every frame and `HostHello`; another version; an unlisted type and reason; wrong lengths; trailing bytes.
5. `messages.json`: every request and every answer, with each outcome; the limits of every field; an unlisted code; the rules of 2.5 to 2.7.
6. `addresses.json`: pages (3.6.1), saved addresses (3.6.2) and pairs of both (3.6.3) with the expected result, and the version of the Public Suffix List behind it. The hints of 3.6.4 have none.

### 6.4 Dependencies on other sections

| ID | On | Assumption |
|---|---|---|
| DEP-00-01 | 00 | Label class `noise` (00 section 6.1); the four labels of 6.1 are in 00 section 6.2; `pairing_id` in 00 section 5 |
| DEP-01-01 | 01 | Z-1 to Z-5 cover A's channel keys; Z-2 allows an item's secret fields to leave the core by this file's requests |
| DEP-04-01 | 04 | FO-1's "fill channel" is `fill` (3.7); FO-2 follows 3.6; a permission decides `may_copy` and `may_change` |
| DEP-05-01 | 05 | `UrlRule` is read by 3.6.2 and 3.6.3; changes are ordinary vault writes; records and list are cache values (05 section 3.13) |

### 6.5 Open questions

1. **For the external review: two departures from Noise's advice.** Noise section 14 asks for pre-shared keys with 256 bits of entropy; the code has 128 (2.1 gives the reason, and P1 the claim to check). Noise section 13 recommends padding; there is none, because only the browser and programs of the same user see the sizes, and the browser gets the password anyway. Confirm both, or ask for a longer code or for size steps.
2. Closed in v0.11: how the calling program is identified is settled and built for all three systems (3.2, item 5).
3. **The extension's key.** Browsers can hold an X25519 key that scripts cannot export. It would not stop a program that copies the profile, and the handshake would have to leave `snow`. Keep the key as 2.8 has it?
4. Closed in v0.8: the automatic question has its requests `offer`, `offers` and `settle` (3.7) and rule E-10.

### 6.6 References

Read on 2026-12-24 and 2026-12-25.

| Reference | Facts relied on | Status |
|---|---|---|
| The Noise Protocol Framework, revision 34, 2018-07-11, https://noiseprotocol.org/noise.html | Patterns `XX` and `KK`, `psk3` (sections 7.5, 9); security properties (7.7); X25519 (12.1); padding, truncation (13); pre-shared keys, static key reuse, rollback (14); messages of at most 65,535 bytes (3) | Verified |
| Trail of Bits' findings on `snow`, TOB-SNOW-2 and TOB-SNOW-8 | 3.4, 3.11 | As cited in `docs/research/libraries.md` section 12 |
| `snow` 0.10.3, source | A failed read or write restores the old state; which values are not wiped; no check for an all-zero result | Read |
| Chrome, native messaging, https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging | JSON with a 32-bit length in native byte order; 1 MB from the helper, 64 MiB to it; the caller's origin as first argument; `allowed_origins` | Verified |
| MDN, native messaging, https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging | The same for Firefox; the add-on's id as second argument; `allowed_extensions` | Verified |
| Chrome, storage, https://developer.chrome.com/docs/extensions/reference/api/storage | Local storage is open to content scripts unless `setAccessLevel()` changes it | Verified |
| WHATWG URL Standard, 8 December 2026, https://url.spec.whatwg.org/ | Parser; origin serialization; `example.com` and `example.com.` differ; registrable domain is no security boundary | Verified |
| Public Suffix List, format, https://github.com/publicsuffix/list/wiki/Format | Rules, wildcards, exceptions, private section | Verified |
| RFC 7748, https://www.rfc-editor.org/rfc/rfc7748 | X25519 (section 5); test vector (section 6.1) | Verified |
| `cacophony`'s test vectors for Noise, as shipped with `snow` 0.10.3 | An independent implementation's `KK` and `XXpsk3`, which `arg-channel` reproduces | Used as a test |
| RFC 8439, 4648; Crockford Base32 | ChaCha20-Poly1305, Base64, the code's alphabet, by name | Not re-read this session |
