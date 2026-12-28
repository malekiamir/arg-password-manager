# Spike: macOS Secure Enclave (`arg-spike-macos-se`)

Milestone M0. Throwaway code (docs/DECISIONS.md E-04); nothing here moves into product crates without review in M1.

Every result below comes from a command run on this Mac, with its output quoted. Sources were read on 2026-11-28. That is the date on the machine's clock when the work ran; the task brief assumed 2026-11-26. The whole test suite, lint and cross-target checks were re-run on 2026-12-08, after the second review's fixes; results from that day say so. The release-build timings (Argon2id, SE latency) are from 2026-11-28 and were not re-run. Anything not run or read here is marked [unverified].

## What it tests

Plan "Hard limits, Requirement 4", section 3.1 (`DK_enc`, `DK_sig`, `LK`), section 3.2 (local unlock) and section 3.7 ("CryptoKit's HPKE on macOS, which accepts Secure Enclave keys directly").

| # | Question | Test | Result on this Mac |
|---|---|---|---|
| a | Can Swift built with Command Line Tools (no Xcode) be linked into Rust? | `build.rs` | **Yes.** A static library from `swiftc` links directly. The subprocess fallback was not needed |
| b | Do CryptoKit Secure Enclave (SE) keys work without the keychain and without prompts? | t0, t8 | **Yes.** `dataRepresentation` blobs, no keychain, no prompt, including creation of `.userPresence` and `.biometryCurrentSet` keys (t8, re-run 2026-12-08) |
| b | Does CryptoKit HPKE support ARG-S1 (DHKEM P-256, HKDF-SHA256, ChaChaPoly)? | t0, t1, t2b | **Yes**, on macOS 14+, via `HPKE.Ciphersuite(kem:kdf:aead:)`. It is not one of the predefined suites. t0 shows a CryptoKit-only software round trip; t1 and t2b show interoperability with the Rust `hpke` crate |
| b | Is the raw ECDH secret Z available? | t2 | **Yes.** `sharedSecretFromKeyAgreement` gives 32 bytes, big-endian x, equal to the software result |
| c1 | Rust seals, CryptoKit `HPKE.Recipient` with the SE key opens | t1 | Passes: 4 cases, plaintext up to 64 KiB |
| c2 | Rust seals, SE raw Z, `hpke-core` external-Z opens; same plaintext as c1 | t2 | Passes: 20 messages, three paths agree |
| c3 | SE signs, Rust verifies after low-S normalization; tampered message fails | t3 | Passes. The SE produced high-S in 18, 17 and 19 of 40 signatures in three runs on 2026-11-28; 25 and 22 of 40 in two runs on 2026-12-08 |
| c4 | Tampered enc, ciphertext, info or aad fails on every path | t4 | Passes: 11 tamper cases × 2 paths |
| c5 | The blob on disk is not a usable private key; a fresh process can use it only through the SE | t5, t5b | Passes. **New finding:** a blob loads even after it has been edited; only private-key operations check it |
| c6 | Local unlock needs both the master password (Argon2id) and the SE key; every header field is bound into each layer | t6, unit tests | Passes. Argon2id with ARG-S1 parameters: **0.083 s** median in a release build (one thread). The inner-layer binding is tested by re-sealing `inner` (section "Local-unlock composition") |
| c7 | Entitlement, provisioning profile or special signing needed? | t7 | **None.** Ad-hoc, linker-signed binaries with no entitlements did all of the above |
| c8 | Does every shim call drain its own autorelease pool? | t10 | **Yes, since 2026-12-08.** Before, `bench-se --runs 2` under `OBJC_DEBUG_MISSING_POOLS=YES` printed 410 "MISSING POOLS" lines and memory grew about 2.6 KB per SE operation (finding 12) |
| c9 | Cross-OS matrix files: seal to any P-256 key with Rust and with CryptoKit; open such files inside this SE | t11 | Passes on this Mac, with two SE keys and a software key as recipients (2026-12-08). No file from another machine has been opened |
| c10 | Are state files user-only? | t5, unit test | **Yes, since 2026-12-08**: files 0600, created directories 0700 (finding 6) |
| d | Touch ID keys (`.userPresence`, `.biometryCurrentSet`; CryptoKit and external-Z open; load only); copy to another Mac | manual | Steps in docs/m0/manual-tests.md. **Not run here**: they need a person at the Mac |

Terms:
- **SE**: Secure Enclave, the key store on Apple silicon and T2 Macs. Its private keys never leave it.
- **blob**: CryptoKit's `dataRepresentation` of an SE private key. It holds the private key wrapped by a key that only this SE has.
- **Z**: the raw ECDH shared secret, the 32-byte big-endian x-coordinate of `sk · P`.
- **enc**: the HPKE sender's ephemeral public key, 65-byte uncompressed SEC1.
- **external-Z path**: `arg-spike-hpke-core`'s `external_z::open_with`. The chip returns Z, and our RFC 9180 composition does the rest (spikes/hpke-core/README.md).
- **ACL**: access-control list, the conditions (such as Touch ID) for using a key.
- **high-S / low-S**: an ECDSA signature `(r, s)` with `s > n/2` or `s ≤ n/2`. Arg accepts only low-S.

## How to run

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cd /path/to/Arg
cargo test -p arg-spike-macos-se -j 4                         # SE tests print "skipped" and pass
ARG_TEST_SE=1 cargo test -p arg-spike-macos-se -j 4 -- --nocapture --test-threads=1
cargo build -p arg-spike-macos-se -j 4 --release --bin arg-se-spike
target/release/arg-se-spike bench-argon2 --runs 10
target/release/arg-se-spike bench-se --runs 50
cargo clippy -p arg-spike-macos-se -j 4 --all-targets -- -D warnings
cargo fmt -p arg-spike-macos-se --check
```

Needs macOS with Command Line Tools (`xcrun`, `swiftc`). On other targets `build.rs` does nothing and only the `local_unlock` module (with its software-key unit tests) is built. `ARG_TEST_SE=1` on a Mac without an SE makes the tests fail on purpose instead of skipping.

No automated test triggers a Touch ID or password prompt. Keys used in tests have no ACL. Every SE call passes an `LAContext` with `interactionNotAllowed = true`. The `.userPresence` and `.biometryCurrentSet` keys are only created (t8), never loaded or used: loading or using them may show a dialog, which needs a person (manual test A).

`arg-se-spike` (src/bin) is the command-line driver for test 5's fresh process, for the manual tests, for the cross-OS matrix and for the timings. Run it with no arguments to see the commands; section "Commands for the manual tests and the cross-OS matrix" lists them.

## Build and link approach

`build.rs` runs:

```text
swiftc -parse-as-library -emit-library -static -swift-version 6 -module-name ArgSE -O \
       -target arm64-apple-macos11.0 -sdk <xcrun --show-sdk-path> -o $OUT_DIR/libArgSE.a swift/ArgSE.swift
```

It then emits:

| Cargo instruction | Why |
|---|---|
| `rustc-link-lib=static=ArgSE` and `rustc-link-search=$OUT_DIR` | The shim's object file |
| `rustc-link-search=<SDK>/usr/lib/swift` | `.tbd` stubs for `libswiftCore`, `libswiftFoundation` and the rest. The object's `LC_LINKER_OPTION` load commands ask for them (autolinking) |
| `rustc-link-search=<toolchain>/usr/lib/swift/macosx` | `libswiftCompatibility56.a`, `libswiftCompatibilityConcurrency.a` and `libswiftCompatibilityPacks.a`, which autolinking asks for at a macOS 11 deployment target |
| `rustc-link-lib=framework=` Foundation, CryptoKit, Security, LocalAuthentication | Named explicitly rather than relying on autolinking |
| `rustc-link-arg=-Wl,-rpath,/usr/lib/swift` | For Swift libraries whose install name is `@rpath/…` when back-deployed |

The Swift deployment target follows `MACOSX_DEPLOYMENT_TARGET`, defaulting to 11.0 on arm64 to match rustc's default, so the linker sees one minimum OS version. HPKE calls are guarded with `#available(macOS 14.0, *)`.

Evidence:

```text
$ otool -l ArgSE-1.o | grep -A4 LC_LINKER_OPTION | grep string     (trimmed)
  -framework Security, -lswiftCore, -lswiftFoundation, -framework CryptoKit, -framework LocalAuthentication,
  -lswiftCompatibilityConcurrency, -lswiftCompatibility56, -lswiftCompatibilityPacks, ...
$ otool -L target/debug/arg-se-spike                                (trimmed)
  /System/Library/Frameworks/CryptoKit.framework/Versions/A/CryptoKit
  /System/Library/Frameworks/LocalAuthentication.framework/Versions/A/LocalAuthentication
  /usr/lib/swift/libswiftCore.dylib
  /usr/lib/swift/libswiftFoundation.dylib
  ...
$ target/debug/arg-se-spike info                                    (2026-12-08)
SecureEnclave.isAvailable: true
CryptoKit HPKE round trip with the ARG-S1 suite (software key): true
build profile: debug
```

The second line is a real round trip since 2026-12-08: a fresh software P-256 key, `HPKE.Sender` seals, `HPKE.Recipient` opens, and the plaintext, the 65-byte `enc` and the 16-byte tag are checked. Before, `arg_se_hpke_available` only built the suite from constants and compared two of its fields with the same constants, so it returned 1 on any macOS 14 or later and proved nothing beyond the OS version. It still does not show agreement with RFC 9180 or with the Rust `hpke` crate, and it does not use the SE; t1 and t2b do.

The binaries load the Swift runtime that ships with macOS (`/usr/lib/swift`, part of the OS since 10.14.4 [unverified version number]), and they link without warnings. Building needs Command Line Tools at build time. Running needs nothing extra.

### C ABI (swift/ArgSE.swift → src/se.rs)

Every function returns 0 or a negative code. A per-thread message is available from `arg_se_last_error`. Every function runs its whole body inside `autoreleasepool { }`, drained before it returns, so it can be called from any Rust thread (finding 12).

| Function | CryptoKit call |
|---|---|
| `arg_se_is_available`, `arg_se_hpke_available` | `SecureEnclave.isAvailable`; `#available(macOS 14)` and a software `HPKE.Sender`/`HPKE.Recipient` round trip with the ARG-S1 `Ciphersuite` |
| `arg_se_create_key(kind, access, …)` | `SecureEnclave.P256.KeyAgreement/Signing.PrivateKey(accessControl:)` → `dataRepresentation`, `publicKey.x963Representation` |
| `arg_se_public_key(kind, blob, interaction, …)` | `PrivateKey(dataRepresentation:authenticationContext:)` → public key |
| `arg_se_ecdh_z(blob, peer, interaction, z_out)` | `sharedSecretFromKeyAgreement(with:)` → `withUnsafeBytes`, copied straight into the Rust buffer |
| `arg_se_sign(blob, msg, interaction, raw_out, der_out…)` | `signature(for: Data)` (SHA-256 inside) → `rawRepresentation` (r‖s) and `derRepresentation` |
| `arg_se_hpke_open(blob, enc, info, aad, ct, interaction, …)` | `HPKE.Recipient(privateKey:ciphersuite:info:encapsulatedKey:)` → `open(_:authenticating:)` |
| `arg_sw_hpke_seal(pk, info, aad, pt, …)` | Software `HPKE.Sender`, for interop data only |
| `arg_sw_private_key_parsers(bytes)` | Test 5: which software P-256 private-key parsers accept the bytes |

The access-control values are `0`, CryptoKit's default (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, no flags), `1` (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `[.privateKeyUsage, .userPresence]`) and `2` (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `[.privateKeyUsage, .biometryCurrentSet]`, the value docs/spec/07-platform-keys.md section 3.1 gives `LK` and `BK` when Touch ID is enrolled; added 2026-12-08). The interaction values are `0` (no `LAContext`), `1` (`interactionNotAllowed = true`) and `2` (may prompt).

## CryptoKit HPKE and ARG-S1

Source: `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/System/Library/Frameworks/CryptoKit.framework/Modules/CryptoKit.swiftmodule/arm64e-apple-macos.swiftinterface` (SDK 26.2, read 2026-11-28).

| Item | Interface text | Meaning |
|---|---|---|
| Predefined suites | `P256_SHA256_AES_GCM_256`, `P384_SHA384_AES_GCM_256`, `P521_SHA512_AES_GCM_256`, `Curve25519_SHA256_ChachaPoly`, `XWingMLKEM768X25519_SHA256_AES_GCM_256` (macOS 26) | No predefined P-256 + ChaChaPoly suite |
| Custom suite | `public init(kem: HPKE.KEM, kdf: HPKE.KDF, aead: HPKE.AEAD)` with `KEM.P256_HKDF_SHA256`, `KDF.HKDF_SHA256`, `AEAD.chaChaPoly` | ARG-S1 can be built. All of these are `@available(macOS 14.0)` |
| SE key as recipient | `extension SecureEnclave.P256.KeyAgreement.PrivateKey : HPKEDiffieHellmanPrivateKey`, `@available(macOS 14.0)` | `HPKE.Recipient` takes the SE key directly |
| Raw ECDH | `SecureEnclave.P256.KeyAgreement.PrivateKey.sharedSecretFromKeyAgreement(with:)`, `@available(macOS 10.15)`; `SharedSecret : ContiguousBytes` | Z is available on every macOS that D-11 allows |

At run time, the ARG-S1 suite interoperates with the RustCrypto `hpke` crate in both directions (t1, t2b). CryptoKit rejects compressed and off-curve `enc` values by itself (t4).

## Local-unlock composition (plan section 3.2)

Code: `src/local_unlock.rs`. **This is our own composition and needs external review** (docs/spec/00-overview.md section 2.3, item 7). It uses only vetted primitives: Argon2id (`argon2`), HKDF-SHA256 (`hkdf`), XChaCha20-Poly1305 (`chacha20poly1305`) and HPKE base mode (`hpke` through `arg-spike-hpke-core`, or CryptoKit to open). The helper functions are the spec's `EncLabel`, `Derive`, `AeadSeal` and `HpkeSeal` (docs/spec/00-overview.md section 2.2).

```text
header  = u16(0x0001) || record_id[16] || user_id[16] || device_id[16] || u16(0x0002 = SE) || lu_salt[16]   (68 B)
S_pw    = Argon2id(P = password, S = lu_salt, m = 65536 KiB, t = 3, p = 4, T = 32, v = 0x13)
K_pw    = Derive("arg/S1/kdf/local-unlock-key", S_pw, "", header, 32)
inner   = AeadSeal("arg/S1/aead/local-unlock", K_pw, header, AK)                     (24 + 32 + 16 = 72 B)
(enc, outer) = HpkeSeal("arg/S1/hpke/local-unlock", pk_LK, header, inner)            (65 B + 88 B)
record  = header || enc || outer                                                        (221 B)
```

To open: (1) the SE opens `outer` (CryptoKit, or raw Z and the external-Z path); (2) Argon2id(password) gives `K_pw`; (3) `K_pw` opens `inner` and yields `AK`.

Why this shape:

1. It is the plan's own two-layer device wrap, `HPKE.Seal(DK_enc, AEAD(KEK_mp, AK_n))`, with a local Argon2id output in place of `KEK_mp` and a dedicated SE key `LK`. It adds no new way to combine secrets (no KDF combiner over chip output and password output).
2. The SE layer must be the outer one. The inner AEAD tag is what confirms a password guess. With the SE outside, nobody can test a guess without getting the SE to open `outer`. With the order reversed, anyone holding the file could test guesses offline.
3. Every header field is bound into all three layers: the `Derive` context, the inner AEAD's associated data and the HPKE aad. Three unit tests (2026-12-08) show this, each for a different layer:
   - `tampered_header_fails_at_outer_layer`: a byte flipped in `record_id`, `user_id`, `device_id` or `lu_salt` fails at the HPKE aad with `Protector(..)`, before Argon2id runs. It says nothing about the inner layers, which are never reached. (Until 2026-12-08 this was the only test, named `every_header_field_is_bound`, and this README cited it for all three layers.)
   - `inner_layer_binds_header`: the attack the inner binding exists for. HPKE base mode does not authenticate the sender, so whoever has had the SE open `outer` once holds `inner` and can re-seal it to the public `lk_pub` under an edited header. The test does exactly that for `record_id`, `user_id` and `device_id`; each gives `WrongPassword`, and re-sealing under the unchanged header (the control) opens to `AK`. `lu_salt` is left out because it is also the Argon2id salt and would fail whatever the binding.
   - `each_inner_layer_binds_header_alone`: for every one of the 68 header bytes, flipping it changes `K_pw` (Derive context), and the right `K_pw` refuses `inner` under the flipped header (AEAD associated data). So each inner layer binds the header on its own.

   Checked by mutation on 2026-12-08: with the header dropped from `Derive`, from the inner AEAD, or from both, `tampered_header_fails_at_outer_layer` still passed every time; `each_inner_layer_binds_header_alone` failed in all three cases and `inner_layer_binds_header` failed when both were dropped. The code was then restored.

Its limit is the one plan section 3.2 already states. After the SE has opened `outer` once (for a Touch ID-gated `LK`, after one Touch ID), `inner` is fixed and can be attacked offline at one Argon2id per guess. The SE does not count password failures.

Mapping to the specification: in docs/spec/02-auth-unlock.md section 2.7 the protector wraps `LUK` and `LUK` wraps `AK`. docs/spec/07-platform-keys.md section 3.5 (`chip_hpke`) adopts this composition's shape with `LUK` in place of `AK`, but **the spike's bytes are not the 07 format**, and the spike is not a template to copy:
- the spike's inner label is `arg/S1/aead/local-unlock`, which docs/spec/00-overview.md assigns to 02's `LUK`-to-`AK_n` record layer. 07 uses `arg/S1/aead/local-unlock-luk` for this layer, so that one label does not serve two purposes;
- the spike's `inner` is raw `nonce || ciphertext` (72 bytes). 07 seals `Encode(AeadBox)` (76 bytes, with the ciphertext's length prefix), so 07's HPKE ciphertext is 92 bytes where the spike's is 88;
- the spike's 68-byte header has the same fields in the same order as 07's `ProtectorContext` (`Id` is `bytes[16]`), so `ctx` is the same bytes; the two items above are the differences found (compared 2026-12-08 against 00 sections 2.2, 4 and 6 and 07 sections 2.6 and 3.5).

Tests (t6 and unit tests):

| Case | CryptoKit path | External-Z path |
|---|---|---|
| Right password, right `LK` | `AK` recovered | `AK` recovered |
| Wrong password, right `LK` | `WrongPassword` | `WrongPassword` |
| Right password, another SE key | `Protector(..)` | `Protector(..)` |
| Header byte changed | `Protector(..)` (before Argon2id runs) | (unit test, software key) |
| Header changed and `inner` re-sealed to `lk_pub` | `WrongPassword` (unit test `inner_layer_binds_header`, software key) | (same unit test: the SE layer opens, so the path does not matter) |

### Argon2id timing (ARG-S1: m = 64 MiB, t = 3, p = 4)

Release build of `arg-se-spike` on this M1:

```text
$ target/release/arg-se-spike bench-argon2 --runs 10
Argon2id m = 65536 KiB, t = 3, p = 4, output 32 bytes; argon2 0.6.0 without the parallel feature (lanes run sequentially on one thread); build profile: release
run 1: 0.113 s
run 2: 0.083 s
... (runs 3-10: 0.083 s each)
min 0.083 s, median 0.083 s, max 0.113 s over 10 runs

$ <same binary built with --features argon2-parallel> bench-argon2 --runs 10
Argon2id ... with the parallel feature (lanes on rayon threads); build profile: release
run 1: 0.047 s
run 2: 0.030 s
... (runs 3-10: 0.025-0.028 s)
min 0.025 s, median 0.026 s, max 0.047 s over 10 runs

$ /usr/bin/time -l target/release/arg-se-spike bench-argon2 --runs 1     (trimmed)
run 1: 0.103 s
            73302016  maximum resident set size
$ /usr/bin/time -l target/release/arg-se-spike info                      (trimmed)
             7602176  maximum resident set size
```

Checks that the number is real:
- `argon2id_matches_rfc9106_vector` reproduces the RFC 9106 section 5.3 Argon2id tag `0d640df5…6b01e659` with the same pinned crate. Source: https://www.rfc-editor.org/rfc/rfc9106.txt, downloaded to the scratchpad, SHA-256 `855c06f060379e34285e83a217e9069b5c72e161a1e54df9af5cd88dbb231f31`. The test also passes with `--features argon2-parallel`.
- `argon2id_parameters_are_applied`: halving m, lowering t to 2 or p to 1 changes the output.
- Peak resident memory is 73.3 MB against 7.6 MB for `info`, which is consistent with the 64 MiB (67.1 MB) block array.

The first run is slower (0.103–0.119 s across runs) because it pays for page faults on the new 64 MiB. The machine was swapping during the measurement (`vm.swapusage: used = 3901.31M` of 5120M).

In the dev profile, with dependencies at opt-level 2, t6 measured `create 0.096 s, open (SE + Argon2id) 0.101 s`.

### SE operation latency (release, keys without ACL)

```text
$ target/release/arg-se-spike bench-se --runs 50
create KeyAgreement key: 13.67 ms per operation over 50 runs
raw ECDH (Z): 10.34 ms per operation over 50 runs
sign (SHA-256 + ECDSA): 11.22 ms per operation over 50 runs
HPKE open, CryptoKit HPKE.Recipient: 11.72 ms per operation over 50 runs
HPKE open, SE Z + hpke-core external-Z: 12.18 ms per operation over 50 runs
```

Each call reloads the key from its blob. Whether keeping a loaded key object is faster was not measured.

## The key blob

Structure, decoded with a small DER walker (`python3 -I derwalk.py dk_enc.blob`, scratchpad). The field names are CryptoTokenKit's; **their meanings are my inference [unverified]**.

```text
OCTET STRING (280)
  SET
    SEQUENCE "rk"               -- key record
      "bid" 4 bytes, "pub" 65 bytes (the public key, in clear), "rko" 0, "kt" 4,
      "wk"  40 bytes            -- wrapped private key (40 = 32 + 8, consistent with AES key wrap) [inference]
      "bc" 10, "kv" 2, "kid" 16 bytes, "rkm" 32 bytes   -- "rkm" may be a MAC over the record [inference]
    SEQUENCE "ed"
      "acl" { "dacl": true }    -- no-ACL key. A .userPresence key (427-byte blob) has instead
                                   "ock", "osgn", "okd" -> "cpo": "DeviceOwnerAuthentication", "odel": true, "oa": true
```

A `.biometryCurrentSet` key's blob is 569 bytes (t8, 2026-12-08); its `ed` section was not decoded. `touchid-strip-acl` re-encodes and grafts it without error (run 2026-12-08 on a fresh `touchid-create --biometry-current-set` state; no private key was used).

Results (t5, t5b, t9):

| Question | Result |
|---|---|
| Is it a raw scalar? | No: 284 bytes. Of its 253 windows of 32 bytes, all 253 are valid scalars, and none gives the SE public key |
| Is it PKCS#8 or SEC1 DER? | No: `p256::SecretKey::from_pkcs8_der` and `from_sec1_der` fail. All four CryptoKit software parsers (raw, x9.63, DER, PEM) refuse it; the probe accepts a real scalar |
| Can a fresh process use it? | Yes, through the SE. `arg-se-spike check-state` in a new process: `chip operations passed 4/4` |
| One byte flipped in `wk` (middle of the blob) | The blob **still loads and returns its public key**. Every private-key operation fails: `CryptoTokenKit Code=-3 "... unable to compute shared secret" ... AKSError=-536362989` (meaning of the AKS code [unverified]) |
| Key B's public key written into key A's blob | Loads and **reports key B's public key**. ECDH then fails with the same error |
| All-zero or empty blob | `KeyLoad: ... "corrupted objectID detected"` |
| Bound to the binary that created it? | No. The test binary (identifier `se-…`) created the blobs, and the CLI binary (identifier `arg_se_spike`) used them. Both are ad-hoc signed by the same user. This agrees with docs/research/platforms.md [A7] |

## Entitlements and signing (t7)

```text
$ codesign -dv --verbose=2 target/debug/arg-se-spike
Identifier=arg_se_spike
Format=Mach-O thin (arm64)
CodeDirectory v=20400 size=11528 flags=0x20002(adhoc,linker-signed) hashes=357+0 location=embedded
Signature=adhoc
Info.plist=not bound
TeamIdentifier=not set
Sealed Resources=none
Internal requirements=none
$ codesign -d --entitlements - target/debug/arg-se-spike        # stdout empty: no entitlements
```

The test binary shows the same (`flags=0x20002(adhoc,linker-signed)`, `TeamIdentifier=not set`, no entitlements). These two binaries created SE keys, used them for ECDH, HPKE and signing, and created `.userPresence` keys. **No entitlement, no provisioning profile and no Developer ID signing is needed for SE keys kept as `dataRepresentation` blobs.** Developer ID signing and notarization were not tested; no change is expected, because no entitlement is involved [unverified].

## Results on this machine

MacBook Pro M1 (`Apple M1`, 4 performance and 4 efficiency cores, 8 GB), macOS 26.3 (25D125), Swift 6.2.3 (Command Line Tools, SDK 26.2), rustc and cargo 1.100.0. First run on 2026-11-28; the run below is the re-run of 2026-12-08, after the second review's fixes.

```text
$ ARG_TEST_SE=1 cargo test -j 4 -p arg-spike-macos-se -- --nocapture --test-threads=1     (2026-12-08; trimmed; long lines cut)
test local_unlock::tests::argon2id_matches_rfc9106_vector ... ok
test local_unlock::tests::argon2id_parameters_are_applied ... ok
test local_unlock::tests::each_inner_layer_binds_header_alone ... ok
test local_unlock::tests::enc_label_is_length_prefixed ... ok
test local_unlock::tests::header_round_trips_and_rejects_unknown_values ... ok
test local_unlock::tests::inner_layer_binds_header ... ok
test local_unlock::tests::right_password_and_key_open_wrong_ones_fail ... ok
test local_unlock::tests::tampered_header_fails_at_outer_layer ... ok
test state::tests::files_are_user_only ... ok
test state::tests::public_key_hex_parsing ... ok
test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.30s
test t0_availability_and_suite ... KeyAgreement public key: 65 bytes, first byte 0x04; blob 284 bytes
test t10_every_shim_call_runs_in_an_autorelease_pool ... info: exit 0, MISSING POOLS lines: 0
bench-se: exit 0, MISSING POOLS lines: 0
make-state: exit 0, MISSING POOLS lines: 0
check-state: exit 0, MISSING POOLS lines: 0
seal: exit 0, MISSING POOLS lines: 0
open-xos: exit 0, MISSING POOLS lines: 0
touchid-load: exit 0, MISSING POOLS lines: 0
touchid-unlock: exit 0, MISSING POOLS lines: 0
check-state with edited blobs: exit 1, MISSING POOLS lines: 0
test t11_cross_os_files_and_touchid_commands_on_keys_without_acl ... seal: 6 files (Rust + CryptoKit to A, B and a software key); the software key opens its 2
open-xos A:
DK_enc public key (pinned, dk_enc.pub): 04e6ace1b8ed9ad7...
PASS  macos-cryptokit-to-9db84815-d1ac3ca9.xos.json (sealer cryptokit, sealing OS macos): external-Z open PASS; CryptoKit open PASS; tampered copy refused PASS
SKIP  macos-cryptokit-to-9eab6e81-937c3bdc.xos.json (sealer cryptokit, sealing OS macos): addressed to another key
SKIP  macos-cryptokit-to-c3140786-baad8747.xos.json (sealer cryptokit, sealing OS macos): addressed to another key
PASS  macos-rust-hpke-to-9db84815-d1eefe8b.xos.json (sealer rust-hpke, sealing OS macos): external-Z open PASS; CryptoKit open PASS; tampered copy refused PASS
SKIP  ... (two more files for other keys)
summary: 6 files; addressed to this DK_enc 2; failed 0; skipped (other key) 4
open-xos B: (the same, with B's two files PASS)
open-xos A on a wrong-plaintext file and a malformed file:
FAIL  broken.xos.json: malformed: field `format` is missing or invalid
FAIL  macos-rust-hpke-to-9db84815-a70b7314.xos.json (sealer rust-hpke, sealing OS macos): external-Z open FAIL (WrongPlaintext); CryptoKit open FAIL (opened, but not to the fixed plaintext); tampered copy refused PASS
summary: 2 files; addressed to this DK_enc 1; failed 2; skipped (other key) 0
touchid-unlock pw=t11 --external-z: open path: SE raw Z + hpke-core external-Z | elapsed: 0.11 s | OK: local unlock succeeded: AK recovered
touchid-unlock pw=wrong --external-z: open path: SE raw Z + hpke-core external-Z | elapsed: 0.11 s | FAILED: wrong password
touchid-unlock pw=t11 : open path: CryptoKit HPKE.Recipient | elapsed: 0.12 s | OK: local unlock succeeded: AK recovered
test t1_rust_seals_cryptokit_se_opens ... Rust seal -> CryptoKit HPKE.Recipient(SE key) open: 4 cases OK
test t2_rust_seals_se_raw_z_external_z_opens_same_plaintext ... SE raw Z == software Z: 32 bytes
20 messages: CryptoKit path and external-Z path give the same plaintext
test t2b_interop_cryptokit_software_sender ... CryptoKit software sender -> SE (both paths) and -> Rust `hpke` open: OK
test t3_se_signs_rust_verifies_after_low_s ... SE signatures with high S: 22 of 40; all verify after normalization
test t4_tampering_fails_on_every_path ...
enc: x coordinate bit flipped: CryptoKit -> Operation; external-Z -> Hpke(InvalidPublicKey)
enc: tag byte 0x05: CryptoKit -> Operation; external-Z -> Hpke(InvalidPublicKey)
enc: other valid point: CryptoKit -> Open; external-Z -> Hpke(OpenFailed)
enc: compressed form of the right point: CryptoKit -> Operation; external-Z -> Hpke(InvalidPublicKey)
ciphertext: first byte flipped: CryptoKit -> Open; external-Z -> Hpke(OpenFailed)
ciphertext: tag byte flipped: CryptoKit -> Open; external-Z -> Hpke(OpenFailed)
ciphertext: truncated by one byte: CryptoKit -> Open; external-Z -> Hpke(OpenFailed)
info changed: CryptoKit -> Open; external-Z -> Hpke(OpenFailed)
aad changed: CryptoKit -> Open; external-Z -> Hpke(OpenFailed)
info and aad swapped: CryptoKit -> Open; external-Z -> Hpke(OpenFailed)
info empty: CryptoKit -> Open; external-Z -> Hpke(OpenFailed)
SE raw ECDH with off-curve point: PublicKey
SE raw ECDH with compressed point: PublicKey
SE raw ECDH with identity encoding 0x00: PublicKey
test t5_blob_on_disk_is_not_a_usable_private_key ... KeyAgreement blob: 284 bytes, first 16: 04820118318201143081f50c02726b31
  253 windows of 32 bytes; 253 are valid scalars; none matches the public key
  rejected by p256 PKCS#8 and SEC1 DER parsers and by all CryptoKit parsers
Signing blob: 284 bytes, first 16: 04820118318201143081f50c02726b31
  (same three lines)
state files, all mode 600: ak.sha256, dk_enc.blob, dk_enc.pub, dk_sig.blob, dk_sig.pub, hpke.ct, hpke.enc, lk.blob, lk.pub, lu.record, sig.rs
fresh process, intact state:
PASS  [info   ] Secure Enclave available
PASS  [info   ] DK_enc blob loads; public key matches
PASS  [info   ] DK_sig blob loads; public key matches
PASS  [info   ] LK blob loads; public key matches
PASS  [chip-op] HPKE open with CryptoKit HPKE.Recipient (DK_enc)
PASS  [chip-op] HPKE open with SE raw Z + hpke-core external-Z (DK_enc)
PASS  [chip-op] SE signs a new message; verifies under dk_sig.pub (DK_sig)
PASS  [chip-op] Local unlock with the password recovers AK (LK)
PASS  [control] Stored signature verifies in software
summary: chip operations passed 4/4; control checks passed 1/1; info checks passed 4/4 (not counted)
fresh process, one byte flipped in the middle of each blob:
PASS  [info   ] Secure Enclave available
PASS  [info   ] DK_enc blob loads; public key matches
PASS  [info   ] DK_sig blob loads; public key matches
PASS  [info   ] LK blob loads; public key matches
FAIL  [chip-op] HPKE open with CryptoKit HPKE.Recipient (DK_enc): Operation: HPKE.Recipient setup failed: Error Domain=CryptoTokenKit Code=-3 "<sepk:p256(u) kid=970bd9f27368ea2d>: unable to compute shared secret" ...
FAIL  [chip-op] HPKE open with SE raw Z + hpke-core external-Z (DK_enc): KeyAgreement(SeError { code: Operation, ... unable to compute shared secret ...
FAIL  [chip-op] SE signs a new message; verifies under dk_sig.pub (DK_sig): Operation: signature failed: ... "<sepk:p256(u) kid=d39ce8c6aeb20374>: unable to sign digest" ...
FAIL  [chip-op] Local unlock with the password recovers AK (LK): protector failed: Operation: HPKE.Recipient setup failed: ... unable to compute shared secret ...
PASS  [control] Stored signature verifies in software
summary: chip operations passed 0/4; control checks passed 1/1; info checks passed 4/4 (not counted)
test t5b_blob_public_key_is_not_authenticated_until_use ... edited blob loads; reported public key is key B's: true
ECDH with the edited blob: Operation: sharedSecretFromKeyAgreement failed: Error Domain=CryptoTokenKit Code=-3 "... unable to compute shared secret" ...
test t6_local_unlock_needs_password_and_se_key ... local unlock: create 0.095 s, open (SE + Argon2id) 0.099 s in this dev (dependencies at opt-level 2) build
test t7_no_entitlements_or_profile_needed ... (codesign output as in the section above; entitlements (stdout): "")
test t8_gated_key_creation_does_not_prompt ... KeyAgreement with [.privateKeyUsage, .userPresence]: created without a prompt; blob 427 bytes
Signing with [.privateKeyUsage, .userPresence]: created without a prompt; blob 427 bytes
KeyAgreement with [.privateKeyUsage, .biometryCurrentSet]: created without a prompt; blob 569 bytes
Signing with [.privateKeyUsage, .biometryCurrentSet]: created without a prompt; blob 569 bytes
test t9_errors_are_reported ... all-zero blob: KeyLoad: loading the key blob failed: Error Domain=CryptoTokenKit Code=-3 "corrupted objectID detected" ...
empty blob: KeyLoad: loading the key blob failed: Error Domain=CryptoTokenKit Code=-3 "corrupted objectID detected" ...
test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.17s
```

"Created without a prompt" means the run finished unattended: a dialog would have blocked it. The whole suite also passed with the default number of test threads on 2026-12-08 (10 and 14 passed, the SE tests in 1.92 s).

High-S counts: 18, 17 and 19 of 40 in the three runs of 2026-11-28, and 25 and 22 of 40 in the two `--nocapture` runs of 2026-12-08 (the first failed in t11 on a line-wrapping bug in `open-xos`'s summary line, since fixed; the second is quoted above): 101 of 200 (51%).

Without the variable (2026-12-08):

```text
$ cargo test -j 4 -p arg-spike-macos-se
test result: ok. 10 passed; ...                      # unit tests: no SE needed
test result: ok. 14 passed; ...                      # tests/se.rs: each prints "skipped: set ARG_TEST_SE=1 ..." and passes
```

Lint and cross-target type checks (the Windows and Linux lines prove only that the crate type-checks without the SE module), re-run on 2026-12-08:

```text
$ cargo fmt -p arg-spike-macos-se --check                                         # exit 0
$ cargo clippy -j 4 -p arg-spike-macos-se --all-targets -- -D warnings            # Finished, exit 0
$ cargo clippy -j 4 -p arg-spike-macos-se --all-targets --target x86_64-pc-windows-msvc -- -D warnings   # Finished, exit 0
$ cargo clippy -j 4 -p arg-spike-macos-se --all-targets --target x86_64-unknown-linux-gnu -- -D warnings # Finished, exit 0
```

The `--release` and `--features argon2-parallel` clippy runs were done on 2026-11-28 only.

## Dependencies

Every dependency is pinned exactly. Publish dates and yank status came from the crates.io API, and advisories from github.com/rustsec/advisory-db (`crates/<name>`); both were checked on 2026-11-28. Every newly added package is at least 14 days old and none is yanked.

| Crate | Version | Why |
|---|---|---|
| `arg-spike-hpke-core` | path | ARG-S1 seal, the external-Z open path, `validate_public_key` and the ECDSA low-S helpers; since 2026-12-08 also its `xos` module, the cross-OS sealed-message file used by `seal` and `open-xos` (which makes `serde_json` =1.0.157 a normal dependency of hpke-core; see its README). Reused, not copied. This crate added no dependency of its own on 2026-12-08 |
| `argon2` | =0.6.0 (2026-08-27) | Argon2id for the local-unlock composition. RustCrypto, the same family as the rest of the tree. Features `alloc` and `zeroize` only. No advisories |
| `chacha20poly1305` | =0.11.0 | XChaCha20-Poly1305 (ARG-S1 symmetric) for the inner layer. Same version as hpke-core |
| `hkdf` | =0.13.0 | `Derive()`. Same version as hpke-core |
| `sha2` | =0.11.1 | SHA-256 for HKDF and `ak.sha256`. Same version as hpke-core |
| `getrandom` | =0.4.3 | Salts, record ids, nonces, the test AK. Already in the tree |
| `zeroize` | =1.9.1 | `Zeroizing` buffers. Same version as hpke-core |
| `p256` (dev) | =0.14.0 | Test 5 only: an independent PKCS#8 and SEC1 DER parser. Adds `pkcs8` 0.11.0 (2026-04-27) and `spki` 0.8.1 (2026-10-05), neither with advisories |

Transitive additions: `blake2` 0.11.0 (2026-08-26; RUSTSEC-2019-0019 was patched in 0.8.1) and `base64ct` 1.8.3 (2026-01-12). Only with the optional `argon2-parallel` feature: `rayon` 1.12.0, `rayon-core` 1.13.0, `crossbeam-deque` 0.8.8, `crossbeam-epoch` 0.9.21, `crossbeam-utils` 0.8.23 and `either` 1.19.0. Their advisories RUSTSEC-2021-0093, RUSTSEC-2026-0204 and RUSTSEC-2022-0041 are patched in 0.8.1, 0.9.20 and 0.8.7. `password-hash` and `phc` appear in Cargo.lock as optional `argon2` dependencies but are not compiled.

## Findings and open questions

1. **ARG-S1 works with CryptoKit HPKE and an SE key**, on macOS 14+, through a custom `HPKE.Ciphersuite`. CryptoKit and the Rust `hpke` crate interoperate in both directions.
2. **Raw Z is available on macOS 10.15+** and needs no byte reversal (unlike CNG). The external-Z path gives the same plaintext as CryptoKit HPKE on every message tested. So **macOS 13 (D-11) can be supported** without CryptoKit HPKE. docs/research/platforms.md change 8 (raise the minimum to macOS 14) is not needed for HPKE.
3. **Which open path should the product use on macOS?** Two options:
   - The external-Z path everywhere: one HPKE implementation on all three systems, which is already needed for the TPM, and the plaintext stays in Rust memory.
   - CryptoKit HPKE on macOS: a vendor implementation instead of our composition, but the plaintext passes through Swift `Data`, which cannot be reliably wiped.

   Recommendation: the external-Z path in the product, with CryptoKit HPKE as the cross-check in tests.
4. **Loading a blob does not authenticate it.** An edited blob loads and reports whatever public key it carries. Only a private-key operation fails. The spec's platform section must say:
   - take `DK_enc` and `DK_sig` public keys from key creation and pin them in the device list;
   - never trust `publicKey` read back from a blob as the device's identity;
   - treat a successful load as no evidence that the key is usable. A self-test (sign a nonce and verify it under the pinned key) proves it.
5. **No entitlement, profile or special signing** is needed for CryptoKit SE keys kept as blobs. Plan "Requirement 4" (macOS row) and section 7 (macOS signing row) should drop "Enclave keys need a keychain-access-group entitlement and a provisioning profile" for device keys. A profile is still needed for other features (data-protection keychain, App Attest, AutoFill credential provider), according to docs/research/platforms.md; not re-checked here.
6. **Blobs are not bound to the creating binary.** A different ad-hoc-signed binary of the same user used them. With CryptoKit's default ACL (`AfterFirstUnlockThisDeviceOnly`, no flags), any process running as the user can use `DK_enc` and `DK_sig` whenever the user has logged in once since boot, whether or not Arg is unlocked. This is wider than plan "Requirement 4" ("can ask the chip to decrypt while the vault is unlocked"). It matters most for device-bound grants, which have no password layer. The blob file must be user-only (0600), and the spec should state this residual risk. Until 2026-12-08 the spike itself broke this rule: `state.rs` wrote every file with `fs::write` under the default umask, so blobs and `lu.record` were 0644 (world-readable). Since then every state file is created 0600 (an existing one is set to 0600 before it is rewritten) and every directory the spike creates is 0700; a directory that already exists keeps its mode (t5 checks the files of a `make-state` run, unit test `files_are_user_only` the rules). The `*.xos.json` files of `seal` hold only public data and keep the default mode.
7. **The SE does not produce low-S signatures**: 101 of 200 were high-S (five runs). The spec's rule (normalize at signing, reject high-S at verification) is required; it matches docs/spec/00-overview.md ("16 of 40").
8. **Local unlock**: the composition above is the smallest one that needs both secrets. It reuses the plan's two-layer wrap shape. It costs one SE operation (about 12 ms) plus one Argon2id run (0.083 s release, one thread). Ordering matters: the SE layer must be outside. It goes to external review with the rest of the compositions.
9. **`argon2` 0.6.0 computes p = 4 lanes on one thread** unless the `parallel` feature (rayon) is enabled: 0.083 s versus 0.026 s here. An attacker parallelizes anyway, so p = 4 helps the defender only with that feature. It is a choice for M1, as is the same question inside `opaque-ke`'s KSF [unverified how `opaque-ke` invokes it].
10. **The Touch ID gate is not a guess limit.** Its ACL lives in the blob's `ed` section. Whether the SE binds that ACL to the key (so that a same-user process cannot strip it) is open; manual test C answers it. Two options could make each guess of the local password need the SE, and both are unexplored [unverified]:
    - the `.applicationPassword` access-control flag (docs/research/platforms.md section 10, M0 probe 9: wrong-password behaviour and any delay). The spike has no access value or command for it yet; it is listed under "What remains to be run elsewhere";
    - an SE ECDH on a point derived from the password, which would be a new composition.
11. **SE latency** is about 10–12 ms per operation with the blob reloaded each time. Opening 1,000 device-bound grants one by one would take about 12 s. The spec should open device-bound wraps lazily, or keep opened item keys in locked memory while unlocked.
12. **Memory**: the shim copies Z straight from CryptoKit's buffer into Rust's. CryptoKit HPKE's plaintext is a Swift `Data`. The shim wipes its own copy, but copies inside CryptoKit and Foundation are out of reach.

    **Autorelease pools.** Until 2026-12-08 no shim function ran inside an autorelease pool, and the Rust threads that call the shim (the CLI's main thread, test threads; in the product, Tauri or tokio worker threads) have none of their own. Objects that CryptoKit, CryptoTokenKit and LocalAuthentication autorelease then sat in the thread's implicit pool until the thread exited: on the main thread or a long-lived worker, for the life of the process. Measured on 2026-12-08 with the debug binary:
    - `OBJC_DEBUG_MISSING_POOLS=YES arg-se-spike bench-se --runs 2` printed 410 "MISSING POOLS" lines, among them `NSXPCInterface` 74, `__NSSetI` 72, `__NSMallocBlock__` 47, `_NSInlineData` 42, `NSData` 33, `LAContext` 19, `NSConcreteData` 17, `Foundation.__NSSwiftData` 15 and `__NSCFData` 10; `info` printed 9.
    - `/usr/bin/time -l arg-se-spike bench-se`: peak memory footprint 4,326,784 bytes at 20 runs and 9,291,136 at 400, so about 2.6 KB per SE operation (5 operations per run), growing linearly.

    Every exported function now runs its whole body in `autoreleasepool { }`, drained before it returns. After the change: 0 "MISSING POOLS" lines for every command t10 runs, error paths included, and a flat footprint (4,081,024 bytes at 20 runs, 4,310,400 at 400). Draining a pool frees those objects but does not zero them: whether any of them held Z or plaintext was not determined, and any copy they held stays in freed heap memory until it is reused. The product rule: every entry point of the Swift shim runs its body inside an autorelease pool that is drained before it returns, whatever thread calls it.
13. `interactionNotAllowed = true` on an `LAContext` does not disturb operations on keys without an ACL: every automated call used it. Whether it suppresses the prompt for a `.userPresence` or `.biometryCurrentSet` key, and whether merely loading a gated blob (`touchid-load`) shows a dialog, is manual test A.
14. Resolved [unverified] items in spikes/hpke-core/README.md: SE ECDH returns Z through CryptoKit (`sharedSecretFromKeyAgreement`; the spike did not use `SecKeyCopyKeyExchangeResult`); CryptoKit HPKE accepts SE keys; the SE signature DER form converts to r‖s with `der_to_rs` and equals CryptoKit's `rawRepresentation` (t3).
15. **`.biometryCurrentSet` keys can be created without a prompt** (t8, 2026-12-08; also docs/research/platforms.md appendix A); their blob is 569 bytes. Using one, cancelling, the absence of a password fallback, and invalidation after a fingerprint change are not observed yet (manual test A, with `touchid-create --biometry-current-set`).
16. **The external-Z open path works for local unlock with an SE `LK`**, through the `touchid-unlock --external-z` command as well as in t6: on a key without an ACL it recovers `AK` and reports a wrong password as `WrongPassword` (t11). With a Touch ID-gated `LK` it is expected to show exactly one dialog (one SE ECDH); that is manual test A.

## Commands for the manual tests and the cross-OS matrix

Added on 2026-12-08. Each was run here only on keys without an ACL (t10, t11), or, for `touchid-create --biometry-current-set` and `touchid-strip-acl` on its result, without using the key. None was run on a Touch ID-gated key, because that needs a person at the Mac.

| Command | What it does |
|---|---|
| `touchid-create <dir> --password <pw> [--biometry-current-set]` | Creates `LK` with `[.privateKeyUsage, .userPresence]`, or `[.privateKeyUsage, .biometryCurrentSet]` with the flag (access value 2), both `WhenUnlockedThisDeviceOnly`, and a local-unlock record. Prints the access control and writes it to `lk.access`. Never uses the key |
| `touchid-unlock <dir> --password <pw> [--non-interactive] [--external-z]` | Opens the record. Without `--external-z`, the SE layer is opened by CryptoKit `HPKE.Recipient` (the cross-check); with it, by SE raw Z (`SeKeyAgreement`) and `arg-spike-hpke-core`'s `external_z::open_with` with the pinned `lk.pub` as `pkRm`, the path docs/spec/07-platform-keys.md section 3.2.3 requires. Prints `open path: ...`. Either path makes one SE call that uses the private key |
| `touchid-load <dir> [--non-interactive]` | Only loads `lk.blob` (`PrivateKey(dataRepresentation:authenticationContext:)`) and compares the public key it reports with `lk.pub`; uses no private key. The load that 07's open step (1) and health check perform. Expected: no dialog (unverified for a gated key) |
| `seal (--to <130 hex digits> \| --to-file <path>) --out <dir>` | Writes two `arg-spike-hpke-core` cross-OS sealed-message files (`*.xos.json`, spikes/hpke-core/README.md, "Cross-OS sealed-message file") to the given P-256 key: one sealed by the Rust `hpke` crate, one by CryptoKit's software `HPKE.Sender` (`se::software_hpke_seal`). `--to-file` takes 65 raw bytes (such as `dk_enc.pub`) or a text file with 130 hex digits. Each file is read back and parsed before the command reports success. Uses no SE key |
| `open-xos <state-dir> <message-dir>` | Opens, inside this Mac's SE, every `*.xos.json` in `<message-dir>` addressed to the `DK_enc` of the `make-state` directory `<state-dir>` (the pinned `dk_enc.pub` is the recipient key). For each: external-Z open and plaintext check (the product path), CryptoKit `HPKE.Recipient` open (cross-check), and the tampered copy (`SealedMessage::tampered`) refused with `OpenFailed`. Files for other keys are listed as `SKIP` and not counted; a malformed file fails. Exit 0 only if at least one file was addressed to this key and nothing failed |
| `make-state <dir> --password <pw>` | Unchanged, but now also prints `DK_enc public key (dk_enc.pub): 04...`, the key other machines seal to |

Unknown options are refused with exit 2 (`unknown option ...`), so a mistyped flag such as `--external_z` cannot silently select the CryptoKit path in a manual test.

On this Mac the matrix commands were checked end to end with two SE keys and a software key (t11): each `DK_enc` opened its own two files on both paths and skipped the other four, the tampered copies were refused, and the software key opened its Rust and CryptoKit files through `xos::SealedMessage::open_with`, as a Windows or Linux machine would. A file from another machine has not been opened here.

## What remains to be run elsewhere

| Item | Where |
|---|---|
| Touch ID-gated key (`.userPresence`): prompt, cancel, wrong password, password fallback, non-interactive behaviour; the same unlock with `--external-z` (expected: exactly one dialog); `touchid-load` on the gated blob (expected: no dialog) | This Mac, by a person (docs/m0/manual-tests.md, test A) |
| `.biometryCurrentSet` key (`touchid-create --biometry-current-set`): use, cancel, no password fallback, behaviour with the lid closed, invalidation after a fingerprint change. Adding or removing a fingerprint invalidates every `.biometryCurrentSet` item of every app on that Mac, so that step belongs on a lab Mac | This Mac or a lab Mac, by a person (manual test A) |
| `.applicationPassword` on an SE key: wrong-password behaviour, any delay or lockout (docs/research/platforms.md section 10, probe 9). The spike has no access value or command for it yet | This Mac (the M1 MacBook Pro); no milestone set (docs/m0/manual-tests.md, "Open questions", item 2) |
| Copy the blobs and state to another Mac: chip operations must fail | Two Macs (manual test B) |
| ACL binding: does stripping `LK`'s ACL from the blob remove the Touch ID gate? | This Mac, by a person (manual test C) |
| Second macOS user on the same Mac using the first user's blobs | Manual test B, variant |
| T2 Intel Mac; Mac without an SE (tier C); macOS 13 and 14 | Other hardware |
| Developer ID signed, hardened-runtime, notarized build; sandboxed app; launch from Finder instead of a terminal | Release pipeline (M5) |
| Erase All Content and Settings, macOS reinstall, Migration Assistant | Docs say the keys do not survive [unverified]; needs hardware to spare |
| Cross-OS matrix: open files sealed on Windows and Linux in this SE (`open-xos`); seal with Rust and CryptoKit to the Windows and Linux `DK_enc` keys (`seal`) and open them there | Three machines, with the Windows and Linux probes' commands (docs/m0/manual-tests.md) |
