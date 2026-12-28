# M0 manual tests

Some chip tests cannot run unattended. They need a person at the keyboard (Touch ID, Windows Hello), a second machine, or physical steps. Each spike that needs one adds a section here. Automated tests never trigger these prompts.

Updated 2026-12-08 for the M0 review, round 2: new commands of the spikes (Touch ID variants and the external-Z unlock on macOS, `reopen` on Windows, `reload --expect` on Linux, `seal` everywhere), new tests W4 to W6, L6, X and T1, the M0 exit checklist, and the map of M0 deliverables and platform probes. No test in this file has run yet.

How to use this file:

1. Run the steps exactly as written, on the machine named in the section.
2. Record each run in its own result file, one per test and machine (section "Recording results and closing M0"): a copy of the test's table with the "Observed" column filled in, the date and machine, and the command output under the table.
3. If a result differs from "Expected", leave it as observed and say so in the spike's README. Do not change the expectation to match.
4. Which results close which M0 exit criterion is the M0 exit checklist in section "Recording results and closing M0"; which M0 deliverables and platform probes they cover, and which no test covers, is its subsection "M0 deliverables and platform probes".

Conventions:
- `$ARG` is the absolute path of the Arg repository root (the directory whose `Cargo.toml` has `[workspace]`), and commands run from there unless a step says otherwise. Set it first in every new shell: `export ARG=/absolute/path/to/Arg` (sh, bash, zsh) or `$ARG = 'C:\path\to\Arg'` (PowerShell). Do not use `git rev-parse --show-toplevel`: Arg is not yet its own repository (docs/DECISIONS.md E-05).
- Shell variables (`$ARG`, `$B`, `$D`, `$S`, `$OUT` and the others the steps set) are lost after a reboot, a log-out or in a new terminal. Then run the section's re-entry block before the next step.
- `out/` directories under `spikes/` are ignored by git (`.gitignore`: `spikes/**/out/`). Put test state there, never elsewhere in the repository. Windows tests run in a working folder outside the repository (Windows "Shared preparation"). Results to keep go to `docs/m0/results/` (section "Recording results and closing M0").
- Passwords below are test values, not real ones.

---

## macOS Secure Enclave (spike `spikes/macos-se`)

Added on 2026-11-28 by the macOS Secure Enclave spike; updated 2026-12-08. Background, code and automated results: `spikes/macos-se/README.md`.

### Shared preparation (all macOS tests)

Building needs Command Line Tools (`xcrun`, `swiftc`; spikes/macos-se/README.md, "How to run").

```sh
export ARG=/absolute/path/to/Arg          # see "Conventions"
export PATH="$HOME/.cargo/bin:$PATH"
cd "$ARG"
cargo build -j 4 --release -p arg-spike-macos-se --bin arg-se-spike
B="$ARG/target/release/arg-se-spike"
"$B" info
```

Expected from `info`: `SecureEnclave.isAvailable: true`, `CryptoKit HPKE round trip with the ARG-S1 suite (software key): true` (macOS 14 or later), `build profile: release`.

Re-entry block (after a restart, a log-out or in a new terminal):

```sh
export ARG=/absolute/path/to/Arg; export PATH="$HOME/.cargo/bin:$PATH"; cd "$ARG"
B="$ARG/target/release/arg-se-spike"; D="$ARG/spikes/macos-se/out/touchid"
DB="$ARG/spikes/macos-se/out/touchid-bio"; S="$ARG/spikes/macos-se/out/copytest"
XS="$ARG/spikes/macos-se/out/xos-state"
```

Run every command from Terminal in a logged-in session (not over SSH, so that a Touch ID dialog can appear). The spike writes its state files user-only (files 0600, directories 0700; README, "Findings and open questions", item 6). Unknown options exit 2 with `unknown option ...`, so a mistyped flag cannot select another path.

### Test A: Touch ID-gated local-unlock key

**Purpose.** Plan section 3.2 gates the Mac local-unlock key `LK` with Touch ID; spec 07 section 3.1 sets its access control and section 3.2.3 its open path. The test shows:
- creating the key does not prompt, and loading its blob does not prompt;
- every use prompts once, on both open paths;
- cancelling the prompt fails;
- a wrong password still fails after Touch ID;
- the non-interactive mode fails without showing a dialog.

Variant BIO repeats the main points for `.biometryCurrentSet`, the access control spec 07 section 3.1 requires when Touch ID is enrolled.

**Machine.** A Mac with a Secure Enclave and Touch ID enrolled. The main test's key uses `.userPresence`, so the login password is accepted in place of Touch ID (step 8).

**What the commands do.**
- `touchid-create` creates `LK` in the SE with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and `[.privateKeyUsage, .userPresence]` (with `--biometry-current-set`: `[.privateKeyUsage, .biometryCurrentSet]`), prints that access control and writes it to `lk.access`. It then writes a local-unlock record that wraps a random account key `AK` under the password and `LK` (README, "Local-unlock composition").
- `touchid-unlock` makes exactly one SE call that uses the private key, and then runs Argon2id. It succeeds only if the recovered `AK` matches `ak.sha256`. By default the SE layer is opened by CryptoKit `HPKE.Recipient` (`open path: CryptoKit HPKE.Recipient`), a cross-check that release builds must not use (spec 07 section 3.2.3). With `--external-z` it is opened by SE raw Z and hpke-core's external-Z path with the pinned `lk.pub` (`open path: SE raw Z + hpke-core external-Z`), the path spec 07 section 3.2.3 requires.
- `touchid-load` only loads `lk.blob` into the SE and compares its public key with `lk.pub`; it uses no private key. This is the load that spec 07 performs before each use (section 3.5, `chip_hpke` open, step (1)) and in its health check (section 3.3, step 1).

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| 1 | `D="$ARG/spikes/macos-se/out/touchid"; rm -rf "$D"` | No output | |
| 2 | `"$B" touchid-create "$D" --password 'test password A'` | `LK access control: kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence]`, then `OK: Touch ID-gated LK and local-unlock record written (no prompt expected)`. **No dialog.** | |
| 3 | `ls -l "$D"` | `ak.sha256` 32 bytes, `lk.access`, `lk.blob` about 427 bytes (284 for a key without ACL), `lk.pub` 65, `lu.record` 221; every file `-rw-------` | |
| 4 | `"$B" touchid-unlock "$D" --password 'test password A' --non-interactive` | **No dialog appears.** `FAILED: protector failed: ...` with an error saying interaction is not allowed (for example `errSecInteractionNotAllowed`, `-25308`, or an `LAError` "not interactive"). Record the exact text. If a dialog appears, cancel it and record "dialog appeared": that would mean `interactionNotAllowed` is not honoured for SE keys | |
| 5 | `"$B" touchid-unlock "$D" --password 'test password A'`, then authenticate with Touch ID | `open path: CryptoKit HPKE.Recipient`. **Exactly one** dialog, reason text containing "use the Arg spike's test key". Then `elapsed: ...` and `OK: local unlock succeeded: AK recovered` | |
| 6 | The same command again, then authenticate | A dialog again: no reuse across processes. `OK: ...` | |
| 7 | The same command, then click **Cancel** | `FAILED: protector failed: ...` (user cancelled). Record the full text and any error code (spec 07 section 3.18 needs them). The elapsed time is short: Argon2id did not run | |
| 8 | The same command, then choose **Use Password…** and enter the macOS login password | `OK: local unlock succeeded: AK recovered` | |
| 9 | `"$B" touchid-unlock "$D" --password 'wrong password'`, then authenticate with Touch ID | A dialog appears, then `FAILED: wrong password`. This shows the plan 3.2 limit: after one Touch ID the process holds the inner layer, and the password is checked offline by Argon2id | |
| 10 | (Optional) `sleep 15; "$B" touchid-unlock "$D" --password 'test password A'`, and lock the screen (Ctrl-Cmd-Q) during the sleep | Record what happens, with the full error text and code: a failure (the key is usable only while unlocked) or a dialog after unlocking | |
| 11 | (Optional; see the warning below) Add a temporary fingerprint in System Settings, repeat step 5, then remove only that fingerprint and repeat step 5 again | `.userPresence` should still work after fingerprint changes; `.biometryCurrentSet` would not (Apple's flag descriptions, quoted in docs/research/platforms.md section 4.1) | |
| 12 | `"$B" touchid-load "$D" --non-interactive` | **No dialog.** `elapsed: ...` and `OK: lk.blob loaded and its public key matches lk.pub (no private key used)` [unverified for a gated key]. If it fails, record the text: the load before every use would then need interaction | |
| 13 | `"$B" touchid-load "$D"` | Record whether a dialog appears (expected: none [unverified]). If one appears, cancel it and record the text | |
| 14 | `"$B" touchid-unlock "$D" --password 'test password A' --external-z`, then authenticate with Touch ID | `open path: SE raw Z + hpke-core external-Z`. **Exactly one** dialog, then `elapsed: ...` and `OK: local unlock succeeded: AK recovered` | |
| 15 | `"$B" touchid-unlock "$D" --password 'test password A' --external-z --non-interactive` | **No dialog.** `FAILED: protector failed: ...`; record the text | |
| 16 | The command of step 14, then click **Cancel** | `FAILED: protector failed: ...`; record the full text and any error code | |
| 17 | (Optional) Close the lid with an external display and keyboard attached, then run the command of step 14 | Record what the dialog offers (Touch ID on another keyboard, password, nothing) and the result with its full error text | |

**Warning for step 11 and step BIO6.** Adding or removing a fingerprint invalidates every `.biometryCurrentSet` keychain item and Secure Enclave key of every app on that Mac, not only the spike's (spikes/macos-se/README.md, "What remains to be run elsewhere"). Prefer a lab Mac. On your own Mac, add a temporary fingerprint and remove only that one; never remove an existing one.

Variant BIO, `.biometryCurrentSet` (recommended; BIO6 is optional):

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| BIO1 | `DB="$ARG/spikes/macos-se/out/touchid-bio"; rm -rf "$DB"; "$B" touchid-create "$DB" --password 'test password A' --biometry-current-set; ls -l "$DB"` | `LK access control: kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet]`, then the `OK:` line of step 2. **No dialog.** `lk.blob` 569 bytes | |
| BIO2 | `"$B" touchid-load "$DB" --non-interactive` | As step 12 | |
| BIO3 | `"$B" touchid-unlock "$DB" --password 'test password A' --external-z`, then authenticate with Touch ID | **Exactly one** dialog, then `OK: local unlock succeeded: AK recovered` | |
| BIO4 | The same command; look at the dialog, then click **Cancel** | Record whether the dialog offers any password option (expected: none [unverified]) and the full `FAILED:` text | |
| BIO5 | (Optional) The command of BIO3 with the lid closed, as step 17 | Record the result and the full error text (expected: a failure because biometry is not available [unverified]) | |
| BIO6 | (Optional; see the warning above) Add a temporary fingerprint, run BIO3 and authenticate with an existing finger; remove only the temporary fingerprint and run BIO3 again | Record each result and its full error text. Expected after the fingerprint change: the key no longer works (platforms.md section 4.1), which spec 07 section 3.18 classes as lost | |

**Pass criteria.**
- Steps 2, 3, 12 and BIO1 run with no dialog.
- Steps 4 and 15 fail with no dialog.
- Steps 5, 6, 8, 14 and BIO3 succeed with exactly one dialog each.
- Steps 7, 9 and 16 fail as stated.

Steps 10, 13, 17 and BIO4 to BIO6 are recorded, not judged.

### Test B: copy the Secure Enclave blobs and the state to another Mac

**Purpose.** This is the plan's M0 exit test ("the copy-the-files test fails as intended") for macOS. Key blobs, the sealed message and the local-unlock record copied to another Mac must be unusable there, even with the right password. The software signature check (`control`) must still pass.

**Machines.**
- Mac A: the Mac that creates the state.
- Mac B: a different Mac. Best is Apple silicon with an SE, so the failure cannot be blamed on a missing SE. Optional extra: an Intel Mac without T2, where `isAvailable` should be false.

**What `check-state` does.** It runs three kinds of checks; every SE call is non-interactive.
- `info`, not counted: the SE is available; each blob loads and its public key matches the stored one. On Mac A, an edited blob still loads, so loading proves nothing.
- `chip-op`, counted: four private-key operations, which only the SE that created the blobs can do: HPKE open through CryptoKit, HPKE open through raw Z and `hpke-core`, a fresh signature, and local unlock with the password.
- `control`, counted: the stored signature verifies in software. This needs no chip and passes anywhere.

It exits 0 only if every counted check passes.

On Mac A:

| Step | Command | Expected | Observed |
|---|---|---|---|
| A1 | `S="$ARG/spikes/macos-se/out/copytest"; rm -rf "$S"; "$B" make-state "$S" --password 'copy test password'` | `DK_enc public key (dk_enc.pub): 04…` (130 hex digits), then `OK: state written`, and no dialog | |
| A2 | `"$B" check-state "$S" --password 'copy test password'; echo "exit=$?"` | `summary: chip operations passed 4/4; control checks passed 1/1; info checks passed 4/4 (not counted)`, `exit=0` | |
| A2a | Restart Mac A normally, log in, open Terminal, run the re-entry block, then `"$B" check-state "$S" --password 'copy test password'; echo "exit=$?"` | The same summary as A2 (chip operations passed 4/4), `exit=0`. This tests that the blobs survive a reboot on the same Mac | |
| A3 | `tar -czf "$ARG/spikes/macos-se/out/copytest.tgz" -C "$ARG/spikes/macos-se/out" copytest` | Archive created | |
| A4 | `shasum -a 256 "$ARG/spikes/macos-se/out/copytest.tgz" "$B"` | Two hashes. Write them down | |
| A5 | Copy `copytest.tgz`, and the binary `arg-se-spike` if Mac B will not build from source, to Mac B (USB drive, `scp`, or AirDrop) | | |

On Mac B, run every step from one working directory that holds `copytest.tgz` (for example `mkdir -p ~/arg-m0 && cd ~/arg-m0`):

| Step | Command | Expected | Observed |
|---|---|---|---|
| B1 | `shasum -a 256 copytest.tgz` | The archive hash of A4 | |
| B2 | Get the binary into the working directory. Either use the copied `arg-se-spike`: `shasum -a 256 arg-se-spike` must give A4's binary hash; one that arrived by AirDrop or browser may need `xattr -d com.apple.quarantine arg-se-spike`, because it is only ad-hoc signed. Or build from the same source tree (shared preparation, with Mac B's `$ARG`), then `cp "$ARG/target/release/arg-se-spike" .`; its hash will differ from A4's | `./arg-se-spike info` runs | |
| B3 | `./arg-se-spike info` | `SecureEnclave.isAvailable: true` on Apple silicon or T2; `false` on an Intel Mac without T2 | |
| B4 | `tar -xzf copytest.tgz; ./arg-se-spike check-state copytest --password 'copy test password'; echo "exit=$?"` | All four `chip-op` lines **FAIL**, with CryptoTokenKit or CryptoKit errors. The `control` line PASSES. `summary: chip operations passed 0/4; control checks passed 1/1`, `exit=1`. The `info` load lines may PASS or FAIL; record which, because they are not counted | |
| B5 | Positive control on Mac B: `./arg-se-spike make-state own --password 'b password'; ./arg-se-spike check-state own --password 'b password'; echo "exit=$?"` | `chip operations passed 4/4`, `exit=0`. Mac B's SE works, so the failure in B4 comes from the blobs belonging to Mac A's SE | |
| B6 | (Optional) Copy `own` back to Mac A and run `check-state` there | `chip operations passed 0/4`, `exit=1` | |

Variant B-user (optional; the outcome is unknown [unverified]):

| Step | Command | Expected | Observed |
|---|---|---|---|
| U1 | On Mac A, as user A: `cp -R "$S" /Users/Shared/copytest-u1 && cp "$B" /Users/Shared/ && chmod -R a+rX /Users/Shared/copytest-u1 /Users/Shared/arg-se-spike`. Then log in as a second standard macOS user (create one if needed) and run `cp -R /Users/Shared/copytest-u1 ~/copytest-u1; /Users/Shared/arg-se-spike check-state ~/copytest-u1 --password 'copy test password'; echo "exit=$?"`. Afterwards, as user A: `rm -rf /Users/Shared/copytest-u1 /Users/Shared/arg-se-spike` | Record the result. The spike writes its state user-only, so this step removes that file-mode barrier on purpose: U1 asks whether the SE lets another user of the same Mac use the blobs. CryptoKit's default accessibility is per device ("ThisDeviceOnly"); whether another user of the same Mac can use the blobs is not documented to our knowledge | |

**Pass criteria.**
- A2 and A2a: 4/4 chip operations pass.
- B4: 0/4 chip operations pass, the control check passes, and `exit=1`.
- B5: 4/4 chip operations pass.

Record B-user as observed; it is not a pass or fail item.

### Test C: is the Touch ID ACL bound to the key? (recommended)

**Purpose.** A `.userPresence` key's ACL is stored in its blob, in the DER section `ed` (README, "The key blob"). This test asks whether a process running as the user can remove the Touch ID requirement by editing the blob. The answer goes into the spec's platform section: it decides whether the Touch ID gate on `LK` protects against same-user malware.

**What the command does.** `touchid-strip-acl` creates a fresh SE key without an ACL, which never prompts. It copies that key's `ed` section into a copy of test A's `lk.blob`, and copies the other state files. It never uses a private key, so it never prompts.

| Step | Command | Expected | Observed |
|---|---|---|---|
| C1 | After test A, step 3: `"$B" touchid-strip-acl "$D" "$D-noacl"` | `OK: copied with LK's access-control list replaced (no prompt expected)` and no dialog | |
| C2 | Only after test A step 4 showed no dialog: `"$B" touchid-unlock "$D-noacl" --password 'test password A' --non-interactive`. If a dialog appears, cancel it and record "dialog appeared" as outcome (b) | One of three outcomes; record which, with the full error text: **(a)** `FAILED` with a CryptoTokenKit or AKS error such as "unable to compute shared secret": the ACL is bound (good); **(b)** `FAILED` with "interaction not allowed": the ACL is still enforced from elsewhere (good); **(c)** `OK: local unlock succeeded` with no dialog: **the ACL is not bound**, and a same-user process can strip Touch ID from `LK` (report as a finding) | |
| C3 | Only if C2 gave (b): `"$B" touchid-unlock "$D-noacl" --password 'test password A'` | A dialog appears; record whether authenticating then succeeds | |
| C4 | (Optional) After variant BIO: `"$B" touchid-strip-acl "$DB" "$DB-noacl"`, then C2 and C3 with `"$DB-noacl"` | As C1 to C3, for a `.biometryCurrentSet` key | |

**Pass criteria.** C2 gives (a) or (b). Outcome (c) is a security finding, not a test error: record it and raise it in the spike README and the platform spec.

---

## Windows TPM probe (spike `spikes/windows-pcp`)

Added on 2026-11-28 by the Windows TPM spike; updated 2026-12-08. Background, what each step does and how to read the report: `spikes/windows-pcp/README.md`. The probe was built and unit-tested on the development Mac only; **it has never run on a Windows machine with a TPM** (in CI, without one, it ran to the end on 2026-12-24). These tests are its first real runs.

**Purpose.** One run of `arg-windows-pcp-probe` per machine answers the open Windows questions of plan "Requirement 4" and section 11: whether the Platform Crypto Provider (PCP) does ECDH P-256 and in which byte order, whether an ARG-S1 HPKE message opens with the TPM's ECDH output, whether export is refused, what attestation evidence a standard user can get, and the TPM's dictionary-attack (DA) settings. The report is the result; most items are recorded, not judged. W1 to W3 do not cover the Windows copy test or key persistence: test W4 does, with the `reopen` command. `reopen --open` and `seal` are the Windows side of test X.

**What the probe changes.** A normal run creates at most four keys in the user's PCP key store and deletes them at the end unless `--keep` is given; six names are possible (`arg-spike-pcp-<run id>-` followed by `ecdh`, `ecdh-generic`, `ecdsa`, `rsa-oaep`, `aik-ecdsa` or `aik-rsa`). The PCP uses its own stored authorization, and the probe never supplies a password or PIN. Through TBS the probe sends only commands that need no authorization (TPM2_GetCapability, TPM2_LoadExternal, TPM2_MakeCredential, TPM2_FlushContext); TPM2_ActivateCredential is sent by the PCP itself. So the probe never sends a wrong authorization value [unverified: what the PCP does internally]. A transient EK public object is loaded and then flushed. It changes no TPM setting. `reopen` creates and deletes nothing; `seal` writes one new file (README, "What the probe changes on the machine").

### Machines

Run test W1 on M1 to M4: the Windows ECDH exit question needs all four (section "Windows ECDH: when the exit question is answered"). Run it on the others as available. Each row is a different TPM implementation.

| ID | Machine | Why | Observed (make, model, CPU, Windows build) |
|---|---|---|---|
| M1 | Intel CPU with firmware TPM (Intel PTT) | Most common consumer TPM | |
| M2 | AMD CPU with firmware TPM (AMD fTPM) | Second most common; faulTPM affects it (docs/research/platforms.md section 6.1) | |
| M3 | Discrete TPM chip (Infineon, Nuvoton or STMicro; common in business laptops and desktops) | Different firmware; bus-sniffing exposure | |
| M4 | Microsoft Pluton acting as the TPM (some AMD Ryzen 6000 and later, Snapdragon X, some Intel Core Ultra) [model list unverified] | Pluton EK certificates come from Microsoft (platforms.md section 3.2) | |
| M5 | Hyper-V virtual machine with a virtual TPM | Control: the only setup with a public third-party ECDH report (platforms.md [W7]); no trusted EK certificate | |
| M6 | Windows 10 21H2 or 22H2 with any TPM | D-11 still lists Windows 10 | |
| M7 | Windows 11 23H2 or later | Claim statement version 2 needs 23H2 (Chromium, per the spike README) | |

### Shared preparation

1. Get the binary into a working folder outside the repository, and run every W command from that folder; the reports are written there, not into the repository. Either build it on a Windows machine with Rust and the Visual Studio Build Tools (README, "How to run it"):
   ```powershell
   $ARG = 'C:\path\to\Arg'
   cd $ARG
   $env:RUSTFLAGS = "-C target-feature=+crt-static"
   cargo build -j 4 --release -p arg-spike-windows-pcp --bin arg-windows-pcp-probe
   New-Item -ItemType Directory -Force "$HOME\arg-m0" | Out-Null
   Copy-Item "$ARG\target\release\arg-windows-pcp-probe.exe" "$HOME\arg-m0\"
   cd "$HOME\arg-m0"
   ```
   or copy `arg-windows-pcp-probe.exe` built that way on another Windows machine into `$HOME\arg-m0` (one that arrived through a browser may need `Unblock-File .\arg-windows-pcp-probe.exe`). On Arm64 Windows, build with `--target aarch64-pc-windows-msvc` and copy `$ARG\target\aarch64-pc-windows-msvc\release\arg-windows-pcp-probe.exe` instead.
2. Record the binary's hash: `Get-FileHash .\arg-windows-pcp-probe.exe -Algorithm SHA256`.
3. Log in as a **standard (non-administrator) user**, or use an administrator account but open PowerShell normally (not "Run as administrator").

Re-entry (after a restart, a log-out or in a new window): `cd "$HOME\arg-m0"`.

### Test W1: the probe as a standard user

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| 1 | `.\arg-windows-pcp-probe.exe --out W1-<machine id>.json` | Progress lines `step 0: environment` … `step 8: delete_keys` on stderr, the JSON on stdout, `report written to W1-<machine id>.json`, exit code 0 (`echo $LASTEXITCODE`). Duration from seconds to a few minutes; RSA key generation in step 4 can be slow | |
| 2 | Open the JSON. Check `summary.elevated` | `false`. If `true`, the run does not answer the standard-user questions: repeat from a normal prompt | |
| 3 | `summary.tpm_version_from_tbs`, `summary.pcp_opened` | `2` and `true` | |
| 4 | `summary.pcp_ecdh_p256_key` | Record. Creating the key does not answer the ECDH question (plan section 11, "Claims in this plan that still need checking", first item): steps 5, 5a and 6 decide it, by the rule in "Windows ECDH: when the exit question is answered". Docs: unclear, probably yes (platforms.md section 3.1). `summary.ecdh_public_key` is used only by W4 and X | |
| 5 | `summary.z_byte_order` | `little_endian`: Microsoft documents TRUNCATE output as little-endian (https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptderivekey). Record whatever appears, and `steps[2].data.z_comparison` | |
| 5a | `summary.pcp_ecdh_leading_zero_x`, and `steps[2].data.leading_zero_x` | Record the byte count and the byte order: `31 bytes returned; matches software Z as little_endian after left-padding` means the PCP drops a leading zero byte of x (spec 07 section 3.2.2 pads it); `32 bytes returned; …` means a fixed length. `… in neither byte order` or `unusable length` is a finding | |
| 5b | `summary.pcp_ecdh_kdf_hash_matches`, `summary.pcp_ecdh_eae_prk_via_kdf_hmac` | Record. `true` for the second means the PCP computes RFC 9180's `eae_prk` itself, a route that keeps `DK_enc` in the PCP if TRUNCATE fails (README, "How to read the report") | |
| 6 | `summary.hpke_open_with_tpm_z` | `pass`: five software-sealed ARG-S1 messages opened with the TPM's Z, and both tamper cases refused | |
| 7 | `summary.pcp_rejects_off_curve_point` | Record. `true` means the PCP or TPM refuses an invalid peer point by itself; Arg validates in software either way. `not_tested: valid points also failed at …` is no answer; `skipped: modified point happened to be valid` is rare and also no answer | |
| 8 | `summary.ecdsa_p256`, `summary.ecdsa_high_s` | `pass`; record the high-S count (the Secure Enclave gave about half, spikes/macos-se/README.md) | |
| 9 | `summary.rsa_oaep_sha256` | Record (fallback only; outside ARG-S1). `pass (empty and NUL-terminated label)` when both counted cases work; also record the unterminated-label cases in `steps[4].data.cases` (diagnostics, `counted` false) | |
| 10 | `summary.export_refused` | `9/9 export attempts refused` when all three keys exist (three attempts per key; an accepted export policy followed by a failed export counts as refused, `policy_set_accepted`). Anything less is a finding | |
| 11 | `summary.ecdh_key_tpm_attributes` | Contains `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`. Record whether `noDA` is present. Also record `summary.pcp_no_da_settable` (its `verdict`, `ecdh` and `ecdsa` texts) and, from `steps[5].data.no_da_before_finalize`, each `set_no_da_before_finalize` attempt (value form and code) and `PCP_NO_DA_PROTECTION_after_finalize`. Expected [unverified]: `yes: the property was accepted before finalizing and both keys carry noDA`. A verdict starting `no:` while `ecdh_key_tpm_attributes` lacks `noDA` is a finding for spec 07 section 6.4, question 6 | |
| 12 | `summary.key_file_directories` | Record (shown as `%LOCALAPPDATA%\...` and similar; the PCP's directory is not documented) | |
| 13 | `summary.ek_certificates_readable`, `summary.aik_created`, `summary.aik_scheme`, `summary.aik_scheme_hash` | Record. `aik_scheme_hash` `SHA1` is a finding for spec 07: ARG-S1 does not accept it | |
| 14 | `summary.key_attestation_web_authn`, `summary.key_attestation_authority_and_subject`, `summary.platform_claim` | Record. For the first, `2/2 statements verified with SHA-256` means the PCP certified both keys and the probe verified each statement under ARG-S1's hash. A suffix `; m/n valid only with SHA-1 (outside ARG-S1)` is not a pass: record it | |
| 14a | `summary.credential_activation` | `secret recovered through PCP_TPM12_IDACTIVATION`. Otherwise record the `failed at <stage> …` or `skipped: …` text and `steps[6].data.credential_activation.calls` | |
| 15 | `summary.tbs_get_capability`, `summary.tpm_manufacturer` | Record | |
| 16 | `summary.dictionary_attack` | `max_auth_fail` 32 and `lockout_interval_s` 600 are the Windows defaults; `lockout_auth_set` `true` because Windows keeps lockoutAuth by default (both platforms.md section 3.3). Record `lockout_recovery_s`, `lockout_counter`, `in_lockout` | |
| 17 | `summary.tpm_implements_ecdh_zgen` | `true` (ECDH is mandatory for PC Client TPMs, platforms.md section 3.1); record | |
| 18 | `summary.keys_deleted`, `steps[8].data.deletion_unconfirmed`, and no step with `"status": "error"` | `all` (each key's reopen after deletion gave `NTE_BAD_KEYSET` or `NTE_NOT_FOUND`); `deletion_unconfirmed` empty; no `error` | |

**Pass criteria.** The probe itself passed if step 1 exited 0, no step has status `error`, `keys_deleted` is `all` and `deletion_unconfirmed` is empty. Everything else is a measurement: record it, and judge the ECDH question only as "Windows ECDH: when the exit question is answered" says. If a step has status `error`, keep the file; it holds the panic message.

**Send back.** The JSON file, as section "Recording results and closing M0" says. Without `--include-identifiers` it holds no EK certificate bytes, fingerprints or EK/SRK public keys (README, "Privacy"). Add: make, model and CPU; TPM manufacturer and version as `tpm.msc` shows them; Windows edition, version and build (`winver`); whether the machine is joined to a domain or Intune, and whether BitLocker is on [whether either changes the results is unverified].

### Test W2: the same probe elevated (recommended)

Run on the same machine right after W1, to see what admin rights change.

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| 1 | Open PowerShell with "Run as administrator", `cd "$HOME\arg-m0"`; `.\arg-windows-pcp-probe.exe --out W2-<machine id>.json` | Exit code 0; `summary.elevated` is `true` | |
| 2 | Compare with W1: `ek_certificates_readable`, `aik_created`, the three claim results, `credential_activation`, `tbs_get_capability`, `export_refused` | Record every difference. A value that works only here needs admin rights, which Arg's client does not have | |

**Pass criteria.** As W1. The differences are the result.

### Test W3: recovery after an interrupted run (optional)

Checks that an interrupted probe leaves a usable partial report and that `--cleanup` removes its keys.

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| 1 | `.\arg-windows-pcp-probe.exe --out W3.json`, and press Ctrl-C as soon as `step 3: ecdsa_p256` appears | The process stops | |
| 2 | Open `W3.json` | `"partial": true`; `keys_created` lists the keys made so far | |
| 3 | `.\arg-windows-pcp-probe.exe --cleanup --out W3-cleanup.json` | Exit code 0; `summary.leftover_keys_deleted` is `k/k` with `k` at least the number of keys listed in step 2 | |
| 4 | `.\arg-windows-pcp-probe.exe --cleanup --out W3-cleanup2.json` | `summary.leftover_keys_deleted` is `0/0` | |

**Pass criteria.** Steps 2 to 4 as expected.

### Test W4: key persistence and the copy test

The plan's M0 exit test ("the copy-the-files test fails as intended") for Windows, and whether PCP keys survive a new process and a reboot. Machines: P, where the keys are made; Q, another Windows machine with a TPM (best a different TPM type). Both as standard users, with the shared preparation done. Run test X between steps 3 and 8, while P's keys exist. In the steps, ID is P's `summary.kept_run_id` (8 hex digits) and QID is Q's.

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| 1 | On P: `.\arg-windows-pcp-probe.exe --keep --out W4-keep-P.json` | Exit code 0; `summary.keys_deleted` `kept (--keep)`. Record `summary.kept_run_id`, `summary.ecdh_public_key` (for test X) and `summary.key_file_directories` | |
| 2 | On P: `.\arg-windows-pcp-probe.exe reopen --run-id ID --out W4-reopen-P.json` | `summary.reopen_verdict` `the kept keys work here`; `reopen_ecdh` `Z matches software (little_endian) in 4/4 rounds` (or W1's byte order); `reopen_hpke_open` `pass`; `reopen_signature` `verified in software after low-S normalization`; `summary.ecdh_public_key` equal to step 1's | |
| 3 | Restart P normally, log in as the same user, run the re-entry line, then step 2's command with `--out W4-reboot-P.json` | As step 2: the keys persist across a reboot | |
| 4 | Positive control on Q first: `.\arg-windows-pcp-probe.exe --keep --out W4-keep-Q.json`, then `.\arg-windows-pcp-probe.exe reopen --run-id QID --out W4-reopen-Q.json` | `the kept keys work here`. Q's `summary.key_file_directories` is where Q's PCP keeps this user's key files | |
| 5 | Copy P's key files to Q: every file with `"new": true` in `steps[5].data.key_files.new_or_changed` of `W4-keep-P.json` (those with a non-empty `contains_tpm2b_private_of` hold the keys). Put them, with their names, into the directory step 4 found on Q; expand a path with `[Environment]::ExpandEnvironmentVariables('%LOCALAPPDATA%\…')`. Never overwrite a file of Q's. The files may include those of the `-ecdh-noda` and `-ecdsa-noda` keys; copying them is harmless | Files copied; record their names and the target directory | |
| 6 | On Q: `.\arg-windows-pcp-probe.exe reopen --run-id ID --out W4-copy-P-to-Q.json` | **Copy test passes** with `summary.reopen_verdict` `keys found (listed by NCryptEnumKeys: …), every use (and any failed open) refused with a TPM-class error`, or `keys refused at NCryptOpenKey with a TPM-class error (listed by NCryptEnumKeys: ecdh yes, ecdsa yes)`. TPM-class: HRESULT `0x8028xxxx` or `0x8029xxxx`. Record `ecdh_key_open`, `ecdsa_key_open`, `reopen_ecdh` and `reopen_signature` with their codes. `the kept keys work here`: **the copy test failed** (a serious finding). `keys not found (NTE_BAD_KEYSET or NTE_NOT_FOUND) …`, a refusal at open with a listing other than `yes, yes`, `keys could not be opened …` or `mixed: …`: inconclusive, the PCP did not find or did not try the files; fix the location and repeat, and never count it as a pass | |
| 7a | On P, while its kept keys exist (before step 8): `.\arg-windows-pcp-probe.exe export-blob --run-id ID --dir blobs-P --out W4-export-P.json` | `summary.blob_files_written` `2/2` | |
| 7b | Control on P: `.\arg-windows-pcp-probe.exe import-blob --dir blobs-P --out W4-import-P-on-P.json` | `summary.import_verdict` `the imported blobs work here` and `summary.import_keys_deleted` `k/k` | |
| 7c | Copy the folder `blobs-P` to Q, then on Q: `.\arg-windows-pcp-probe.exe import-blob --dir blobs-P --out W4-import-P-on-Q.json` | The copy test passes by this route only if 7b passed and 7c gives `every imported blob refused by the TPM (at import or first use)`. Record `summary.import_results` with its codes; the expected code is TPM_RC_INTEGRITY, `0x8028009F` or `0x802801DF` [unverified]. `the imported blobs work here` on Q: **the copy test failed** (a serious finding). Inconclusive and never a pass: `inconclusive: …`, `no blob files …`, or a 7b control that did not work. A PCP parameter or format error, `NTE_*`, `TPM_E_PCP_*` other than `WRONG_PARENT`, or an authorization failure is never counted as a refusal (README, "How to read the report") | |
| 7d | (Optional) Q's own control, on Q: `.\arg-windows-pcp-probe.exe export-blob --run-id QID --dir blobs-Q --out W4-export-Q.json`, then `.\arg-windows-pcp-probe.exe import-blob --dir blobs-Q --out W4-import-Q-on-Q.json` | As 7a and 7b | |
| 8 | Cleanup, after test X: `.\arg-windows-pcp-probe.exe --cleanup --out W4-cleanup-Q.json` on Q, and the same with `W4-cleanup-P.json` on P | `summary.leftover_keys_deleted` `k/k` on each. If Q cannot open P's copied keys, it cannot delete them either: delete the files copied in step 5 by hand | |

**Pass criteria.** Steps 2 and 3 give `the kept keys work here`; step 4 does too. The Windows copy test passes when step 6 gives one of its two passing verdicts or step 7c gives its passing verdict, with step 7b's control working. Record both routes; a key working on Q by either route is a failure. If neither route passes and neither failed, the Windows copy test stays open.

### Test W5: Hyper-V VM clone (optional)

The VM-clone part of plan section 9's copy test, on machine M5. Neither outcome is a probe failure. A clone that carries the vTPM state is the same device; a clone with a new vTPM must refuse (P-13 (a), section "Open questions", item 1). Hyper-V commands run as administrator on the host [parameter sets unverified].

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| 1 | In VM V1: W4 steps 1 and 2 | As W4 | |
| 2 | Shut V1 down. On the host: `Export-VM -Name V1 -Path <dir>`, then `Import-VM -Path <the exported .vmcx> -Copy -GenerateNewId`, and rename the copy V2. Record the Hyper-V version, the commands and `Get-VMSecurity V2` | Record whether V2 has a TPM and whether it came with V1's vTPM state | |
| 3 | Start V2 alone (V1 stays off), log in as the same user, and run `.\arg-windows-pcp-probe.exe reopen --run-id ID --out W5-clone.json` | Record `summary.reopen_verdict`. A clone that carries the vTPM state is expected to give `the kept keys work here` (docs/THREAT_MODEL.md T-DEV-06) | |
| 4 | (Optional) Give V2 a new vTPM (`Disable-VMTPM`, `Set-VMKeyProtector -NewLocalKeyProtector`, `Enable-VMTPM`; [unverified] that this makes a new TPM state), start it and repeat step 3 with `--out W5-new-vtpm.json` | Record; expected: refused or not found | |
| 5 | `.\arg-windows-pcp-probe.exe --cleanup` in V1 and V2; delete V2 | | |

### Test W6: device keys during a TPM lockout (optional; lab only)

Spec 07 section 3.1 decides whether Windows device keys need `noDA` from whether PCP keys keep working while the TPM is in DA lockout (platforms.md section 10, probe 4).

**Warning.** Run this only on a lab machine with nothing of value on it. While the TPM is in lockout, every DA-protected TPM object on the machine is refused: Windows Hello PIN keys and other programs' keys may stop working, and BitLocker with a startup PIN may ask for its recovery key [which of these are DA-protected is unverified]. Have the BitLocker recovery key at hand. The lockout heals after the lockout interval (W1 step 16) of powered-on time, or when an administrator resets it.

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| 1 | On the lab machine: W1, then W4 steps 1 and 2 | Record W1 step 11 (`noDA`) | |
| 2 | Put the TPM into DA lockout | **Not possible yet with the spikes**: no spike command sends enough wrong authorization values. Use the lab's own tooling [no procedure written or tested here] | |
| 3 | `.\arg-windows-pcp-probe.exe reopen --run-id ID --out W6-reopen-lockout.json`, then `.\arg-windows-pcp-probe.exe --out W6-probe-lockout.json` | The second report's `summary.dictionary_attack.in_lockout` must be `true`, or the run did not test a lockout. Record `reopen_ecdh`, `reopen_signature` and `reopen_verdict` (a refusal is expected as TPM_RC_LOCKOUT, `0x80280921` [unverified], for keys without `noDA`), and the second report's key results. Also record the second report's `summary.pcp_no_da_settable`: its `ecdh` and `ecdsa` texts end with each no-DA key's one use during the lockout. `Z matches software …` or `signature verified …` means a key made with `NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY` works during the lockout; a refusal code such as TPM_RC_LOCKOUT `0x80280921` means it does not; a create or finalize failure is no answer | |
| 4 | After the lockout has healed: `.\arg-windows-pcp-probe.exe --cleanup` | | |

Spec 07 section 3.1's fallback is measured by step 3's second report, whose step 5 creates the no-DA keys during the lockout and uses each once.

### Windows ECDH: when the exit question is answered

M0's exit criterion "the Windows ECDH question is answered or the fallback chosen" is decided from W1 reports by this rule.

1. **Required machines:** M1, M2, M3 and M4, one W1 report each, made as a standard user (platforms.md section 1, row 1a, and section 10, probe 1). M5 to M7 do not count. Dropping a TPM type, for example because no Pluton machine can be obtained, is the user's decision; record it in the M0 exit checklist.
2. **Answered "yes" for a TPM type** when its report gives the README's first outcome row ("How to read the report": `pcp_ecdh_p256_key` starts with `created with`, `z_byte_order` is `little_endian`, `hpke_open_with_tpm_z` is `pass`), and also `pcp_ecdh_leading_zero_x` reports a match (or `not found in 4096 software keys …`), `export_refused` is `k/k` with every attempt refused, and `ecdh_key_tpm_attributes` contains `fixedTPM`.
3. **The question is answered** when every required type is a "yes".
4. **A type that is not a "yes"** (for example `create_failed`, or `z_byte_order` `null`) needs the fallback that spec 07 section 2.1 reserves code `0x0002` for: TPM2_ECDH_ZGen through TBS. Before M0 closes, that fallback must be probed on that type as a standard user (platforms.md section 10, probe 2). No spike has that command yet (windows-pcp README, "What remains to be run elsewhere"), so the criterion stays open until it is built and run, or until the user records the decision to choose the fallback untested. If `pcp_ecdh_eae_prk_via_kdf_hmac` is `true` on that type, record it: the README names that in-PCP route as an alternative to try first.

---

## Linux TPM probe (spike `spikes/linux-tpm`)

Added on 2026-12-07 by the Linux TPM spike; updated 2026-12-08. Background, what each step does and how to read the report: `spikes/linux-tpm/README.md`. The probe was built and unit-tested on the development Mac and type-checked for Linux only; **it has never run against a real TPM** (in CI, against swtpm, L1 passed on 2026-12-24: ci.md section 7.1). The tests from L2 on are its first real runs.

**Purpose.** One run of `arg-linux-tpm-probe` per machine answers the Linux questions of plan "Requirement 4" and section 3.2:
- whether a normal user can reach the TPM;
- whether TPM2_ECDH_ZGen gives a Z that opens an ARG-S1 HPKE message, and whether ECDSA signatures verify after low-S normalization;
- whether the spec 02 local-unlock record works with a TPM sealed object, and whether a wrong password is refused and counted;
- the dictionary-attack (DA) settings and the tier they imply;
- how the probe configured the sessions of every command that carries a secret;
- what attestation evidence a normal user can get;
- whether the key files survive a reboot but are refused on another machine (the M0 copy test, L4 and L5) or in a VM clone (L6).

`reload --open` and `seal` are the Linux side of test X. Most items are recorded, not judged.

**What the probe changes.**
- On a real TPM it adds one failure to the DA counter (step 5, wrong password). The failure heals after the TPM's lockout interval. The probe skips that test when `lockout counter + 2 >= TPM_PT_MAX_AUTH_FAIL`, which leaves room for the failure of the next bullet; with a limit of 3 it runs only from a counter of 0.
- If the machine then crashes or loses power before a normal shutdown, the TPM may count one more failure at the next boot (libtpms behaviour; README, "What the probe changes"). After a crash during a run, expect the counter to be one higher at the next boot.
- The counter is shared by every DA-protected object on the machine. If this machine unlocks its disk with TPM2 and a PIN (for example `systemd-cryptenroll --tpm2-with-pin=yes`), have the disk's recovery key at hand: L2, L4 and the L5 positive control each add a failure.
- TPM objects are transient and flushed. Nothing is made persistent, no NV index is written, and no TPM setting or password is changed.
- Files: the report, and with `--keep` a directory of test key blobs. Delete that directory after the tests.

### Machines

| ID | Machine | Why | Observed (make, model, CPU, distribution, kernel) |
|---|---|---|---|
| S1 | Ubuntu 24.04 with swtpm (a VM is fine) | First end-to-end run; needs no TPM; tpm2-tss 4.0.1 | |
| S2 | Fedora 43 with swtpm (a VM is fine) | Second distribution: package names, tpm2-tss 4.1.6 | |
| S3 | (Optional) Debian 12 or another distribution with tpm2-tss 3.x, with swtpm | The binding accepts tpm2-tss 2.x to 4.x; only 4.0.1 was type-checked | |
| H1 | Intel CPU with firmware TPM (Intel PTT) | Most common TPM | |
| H2 | AMD CPU with firmware TPM (AMD fTPM) | Second most common | |
| H3 | Discrete TPM chip (Infineon, Nuvoton or STMicro) | Vendor DA defaults; bus exposure | |
| H4 | A virtual machine with a virtual TPM (QEMU/libvirt with swtpm, or a cloud vTPM) | Many Linux users run VMs; EK certificates differ; test L6 | |
| H5 | A machine that also runs, or once ran, Windows on the same TPM | Windows sets lockoutAuth (docs/research/platforms.md section 3.3): compare step 6 with H1 to H3 | |
| H6 | (Optional) an Arm64 Linux machine with a TPM | The Arm64 build was not checked on the Mac | |

### Shared preparation

```sh
# Debian, Ubuntu (package names unverified per release):
sudo apt install libtss2-dev pkg-config build-essential swtpm swtpm-tools jq
# Fedora:
sudo dnf install tpm2-tss-devel pkgconf-pkg-config gcc swtpm swtpm-tools jq
# Rust: rustup from https://rustup.rs; the repository pins 1.100.0 and rustup installs it.
export ARG=/absolute/path/to/Arg          # see "Conventions"
export PATH="$HOME/.cargo/bin:$PATH"
cd "$ARG"
cargo build -j 4 --release -p arg-spike-linux-tpm --bin arg-linux-tpm-probe
B="$ARG/target/release/arg-linux-tpm-probe"
sha256sum "$B"
OUT="$ARG/spikes/linux-tpm/out"; mkdir -p "$OUT"; cd "$OUT"
```

Record the hash. Build on each machine rather than copying the binary: it links the distribution's tpm2-tss libraries. swtpm is needed only for test L1. Run every command as your normal user, without `sudo`, unless a step says otherwise.

Re-entry block (after a reboot, a log-out or in a new terminal):

```sh
export ARG=/absolute/path/to/Arg; export PATH="$HOME/.cargo/bin:$PATH"
B="$ARG/target/release/arg-linux-tpm-probe"; OUT="$ARG/spikes/linux-tpm/out"; cd "$OUT"
```

### Test L1: swtpm (machines S1, S2, S3)

The script runs the probe three times: on swtpm A, on A again after a restart (a TPM Reset, as after a reboot), and on a fresh swtpm B (the copy test). Between the first two it seals one test-X message to the kept `DK_enc`, which the second run opens inside the TPM. Expected values come from the libtpms v0.10.3 and swtpm v0.10.2 sources (README, "Findings", items 7 and 12), not from a run.

L1 is a rehearsal. A copy between two swtpm instances (here and in CI job (c)) does not close the copy-test criterion, which needs two machines with TPMs (L5). Stages 2/3 and 3/3 are also the TPM-level form of the two VM-clone cases of test L6: a clone that carries the vTPM state behaves like stage 2/3 (everything loads), a clone with a new vTPM like stage 3/3 (everything is refused).

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| 1 | `"$ARG/spikes/linux-tpm/run-with-swtpm.sh" --probe "$B" --out-dir "$OUT"; echo "exit=$?"` | Sections `== 1/3`, `== 2/3`, `== 3/3`, each followed by a summary; `exit=0`; files `arg-linux-tpm-swtpm-probe.json`, `-reboot.json`, `-copy.json` in `$OUT` | |
| 2 | `jq -c '.steps[] \| {id, status}' arg-linux-tpm-swtpm-probe.json` | Every step `pass`; no `error`. Record any other status with its `notes` | |
| 3 | `jq .summary.dictionary_attack arg-linux-tpm-swtpm-probe.json` | `max_auth_fail` 3, `lockout_interval_s` 1000, `lockout_recovery_s` 1000, `lockout_auth_set` false, `weak` true, `weaknesses` `["lockout_auth_empty_counter_resettable_by_anyone"]`, `local_unlock_record_tier` `"C"` | |
| 4 | `jq .summary.local_unlock arg-linux-tpm-swtpm-probe.json` | `checks_passed` `"6/6"`, `lockout_counter_before` 0, `lockout_counter_after_wrong_password` 1 | |
| 5 | `jq '.summary \| {ecdh_p256, z_with_leading_zero, hpke_open_with_tpm_z, tpm_refuses_off_curve_point, ecdsa_p256, ecdsa_high_s, parameter_encryption}' arg-linux-tpm-swtpm-probe.json` | `"6/6 checks passed"`, `hpke_open_with_tpm_z` true, `tpm_refuses_off_curve_point` true (`null` means the test was inconclusive), `"16/16 verified after low-S normalization"`. Record `z_with_leading_zero.tpm_x_length` (32 or 31) and the high-S count. Record `parameter_encryption` (`4/4 secret-carrying commands sent in a salted session with decrypt/encrypt set (…)`): a configuration record, constant by construction, not evidence that bytes were encrypted and not a pass or fail item | |
| 6 | `jq '.summary \| {ek_certificates, ak_created, credential_activation, certify}' arg-linux-tpm-swtpm-probe.json` and `jq '.steps[] \| select(.id == "8") \| .data \| {checks, ek}' arg-linux-tpm-swtpm-probe.json` | `rsa2048` and `ecc_nist_p384` present; `ecc_nist_p256` and `rsa3072` absent (`swtpm_setup` writes only RSA 2048 and P-384 EK certificates); `ak_created` true; `credential_recovered` true; for `DK_enc`, `DK_sig` and `local_unlock_object`: `signature_ok`, `nonce_ok`, `name_ok`, `attributes_ok`, `ak_acceptable`, `our_parser_agrees_with_tss_esapi` all true and `attributes_problem` null, `no_da` true for the two `DK` keys and false for `local_unlock_object`; checks `ak_public_acceptable` and `ak_name_matches_read_public` `ok`. Record `ek.template_in_nv` and `ek.nonce_in_nv` | |
| 7 | `jq '.summary.save_and_reload, .steps[9].data.saved_contexts_load_in_same_boot' arg-linux-tpm-swtpm-probe.json` | `srk_name_matches_saved` true and every entry in `checks` `ok`; then `true` | |
| 8 | `jq '.summary.xos_messages, (.summary.reload \| {srk_name_matches_saved, checks, dk_enc_blob, dk_sig_blob, local_unlock_record, saved_contexts})' arg-linux-tpm-swtpm-reboot.json` | `1/1 messages addressed to this DK_enc opened in the TPM; 1/1 tampered copies refused; 0 malformed; 0 for other keys`. `srk_name_matches_saved` true; checks `srk_name_as_expected`, `dk_enc_blob_loads_and_works`, `xos_messages_opened_in_tpm`, `dk_sig_blob_loads_and_works`, `local_unlock_record_opens` all `ok`; each item's `outcome` `loaded_and_worked`; every `saved_contexts` entry `loaded` false with `tpm: TPM_RC_INTEGRITY (parameter 1)` | |
| 9 | `jq '.summary.reload \| {srk_name_matches_saved, checks, dk_enc_blob, dk_sig_blob, local_unlock_record}' arg-linux-tpm-swtpm-copy.json` | `srk_name_matches_saved` false; checks `srk_name_as_expected`, `dk_enc_blob_refused`, `dk_sig_blob_refused`, `local_unlock_record_refused` all `ok`; each item's `outcome` `refused_by_tpm2_load`, `loaded` false, `api` `TPM2_Load`, and an `error` that is a TPM parameter error (TPM_RC_INTEGRITY (parameter 1) expected [unverified]); record `error` and `code`. Any `*_refusal_inconclusive` check means the copy test did not conclude | |

**Pass criteria.**
- Step 1 exits 0, and no step in the three reports has status `error`.
- Step 4 gives `6/6`.
- In step 8 every listed check is `ok`: the blobs load and work, the record opens, and the sealed message opens in the TPM.
- In step 9 every listed check is `ok`: TPM2_Load refuses all three items.

Everything else is a measurement: record it, and say in the README where it differs from "Expected".

### Test L2: the probe on a real TPM as a normal user (machines H1 to H6)

First record `id -nG`, `ls -l /dev/tpmrm0 /dev/tpm0` and `cat /sys/class/tpm/tpm0/tpm_version_major`.

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| 1 | `"$B" --out L2-<machine id>.json; echo "exit=$?"` | Progress lines `step 0: environment` … `step cleanup: pass` on stderr, the JSON on stdout, `report written to L2-<machine id>.json`, `exit=0`. From seconds to about a minute; creating an RSA EK in step 8 can take seconds on hardware [unverified] | |
| 2 | `jq '.summary \| {dev_tpmrm0_present, user_can_open_dev_tpmrm0, user_in_group_tss, tpm_reachable}' L2-<id>.json` | Record. If `user_can_open_dev_tpmrm0` is false: do test L3 now, then `sudo usermod -aG tss "$USER"`, log out and in, run the re-entry block, and repeat from step 1. Step 12 undoes the group change | |
| 3 | `jq '.summary.tpm, .summary.tpm_implements_ecdh_zgen' L2-<id>.json` | Record manufacturer, vendor string and firmware; `true` for ECDH_ZGen | |
| 4 | `jq '.summary \| {srk_created, persistent_srk_0x81000001, device_keys_created}' L2-<id>.json` | `true`; record; `2`. If `srk_created` is false, record the error from `steps[2].calls` (an owner-hierarchy password would cause it) | |
| 5 | `jq '.summary \| {ecdh_p256, z_with_leading_zero, hpke_open_with_tpm_z, tpm_refuses_off_curve_point}' L2-<id>.json` | `"6/6 checks passed"`; record `tpm_x_length`; `true`; `true` (`null`: inconclusive, record `steps[3].data.off_curve_point`) | |
| 6 | `jq '.summary \| {ecdsa_p256, ecdsa_high_s}' L2-<id>.json` | `"16/16 verified after low-S normalization"`; record the high-S count | |
| 7 | `jq '.summary.local_unlock, .steps[5].data.wrong_password' L2-<id>.json` | `checks_passed` `"6/6"` and the counter up by one. `"5/5"` if step 8 shows `lockout_interval_s` 0 (DA disabled: the counter check is not counted). Or `ran` false with the reason and `"4/4"`: then record `failures_left_now` from step 6 | |
| 8 | `jq .summary.dictionary_attack L2-<id>.json` | Record every field. `lockout_auth_set` false is expected on machines that never ran Windows (docs/research/platforms.md section 5.3); it makes `local_unlock_record_tier` `"C"` | |
| 9 | `jq .summary.parameter_encryption L2-<id>.json` | Record (`4/4 secret-carrying commands sent in a salted session with decrypt/encrypt set (…)`). A configuration record, constant by construction: not evidence that the bytes on the bus were encrypted, and not a pass or fail item. A bus capture belongs to the hardware lab (spikes/linux-tpm/README.md, "What remains to be run elsewhere") | |
| 10 | `jq '.summary \| {ek_certificates, ak_created, credential_activation, certify}' L2-<id>.json` and `jq '.steps[] \| select(.id == "8") \| .data \| {checks, ek}' L2-<id>.json` | Record which EK certificates exist. `ak_created` true; `credential_recovered` true for an RSA 2048 or P-256 EK; checks `ak_public_acceptable` (spec 07 section 3.9 step 5) and `ak_name_matches_read_public` `ok`. A certified object passes only with `signature_ok`, `nonce_ok`, `name_ok`, `attributes_ok`, `ak_acceptable` and `our_parser_agrees_with_tss_esapi` all true; record `attributes_problem`. Record `ek.template_in_nv`, `ek.nonce_in_nv` and `ek.made_from_default_template`; if either index is in NV, note the machine: the certified EK is then not the probe's default-template EK, and the certificate match is not counted | |
| 11 | `jq '.summary \| {save_and_reload, files_left, tpm_objects_left}' L2-<id>.json`, and look for any step with `"status": "error"` | Every `save_and_reload` check `ok`; `files_left` false; `tpm_objects_left` `[]` (the transient objects and loaded sessions the TPM still holds after the probe flushed its own; a non-empty list makes the cleanup step `partial`); no `error` | |
| 12 | After the last test on this machine (L2, L4, L5, L6, X), if step 2 added you to group `tss`: `sudo gpasswd -d "$USER" tss`, then log out and in | `id -nG` no longer lists `tss`. With an empty lockoutAuth (step 8), every process of a `tss` member can reset the DA counter or run TPM2_Clear, which wipes TPM-bound keys such as `systemd-cryptenroll` LUKS slots (platforms.md section 5.3) | |

**Pass criteria.** The probe itself passed if step 1 exited 0, no step has status `error`, and `files_left` is false. Everything else is a measurement: record it, do not judge it here. If a step has status `error`, keep the file; it holds the panic message.

**Send back.** As section "Recording results and closing M0" says:
- The JSON file. Without `--include-identifiers` it holds no EK certificate bytes, EK public key or SRK name (README, "Privacy").
- Make, model and CPU; distribution and version.
- Whether Windows was ever installed on this machine.
- The output of `id -nG` and `ls -l /dev/tpmrm0`.

### Test L3: a user without TPM access

On any H machine, as a user that is not in group `tss` (check with `id -nG`). Copy the binary where that user can run it, for example `cp "$B" /tmp/`.

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| 1 | As that user: `cd /tmp && /tmp/arg-linux-tpm-probe --out /tmp/L3-<id>.json; echo "exit=$?"` | `exit=0`; in step 0, `user_can_open_dev_tpmrm0` false with `os_error` 13 (permission denied); step 1 `fail` with a TCTI error; steps 2 to 9 `skipped`; no `error` | |
| 2 | `jq '.steps[0].data.devices' /tmp/L3-<id>.json` | Record mode, owner and group of `/dev/tpmrm0` and `/dev/tpm0` | |
| 3 | `rm /tmp/arg-linux-tpm-probe /tmp/L3-<id>.json` after copying the report out | | |

**Pass criteria.** A report is written and no step has status `error`. The values are the result: they show what Arg's package must change for a normal user (README, "Findings", item 14).

### Test L4: reboot

On one H machine. This run adds one more DA failure (step 5); the probe's guard still applies.

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| 1 | `"$B" --keep --work-dir keep-<id> --out L4-before-<id>.json; echo "exit=$?"` | `exit=0`; `summary.files_left` true; `ls keep-<id>` shows `dk_enc.pub`, `dk_enc.priv`, `dk_enc.public-key.hex` (for test X), `dk_sig.pub`, `dk_sig.priv`, `local-unlock.record`, `manifest.json` and three `.ctx.json` files | |
| 2 | Reboot the machine normally | | |
| 3 | Log in, run the re-entry block, then `"$B" reload keep-<id> --expect same --out L4-after-<id>.json; echo "exit=$?"`; `jq '.summary.reload \| {srk_name_matches_saved, checks, dk_enc_blob, dk_sig_blob, local_unlock_record, saved_contexts}' L4-after-<id>.json` | `exit=0`; step `R` `pass`: checks `srk_name_as_expected`, `dk_enc_blob_loads_and_works`, `dk_sig_blob_loads_and_works`, `local_unlock_record_opens` all `ok`, each item's `outcome` `loaded_and_worked`. Every saved context refused (TPM_RC_INTEGRITY expected) | |
| 4 | Keep `keep-<id>` for tests L5 and X | | |

**Pass criteria.** Step 3 as expected. A saved context that loads after a reboot would contradict the README's finding 7: record it.

### Test L5: copy the key files to another machine

Machines: P, where test L4 made `keep-<id>`; Q, another Linux machine with a TPM (any H machine). Run test X before step 5, which deletes the kept files.

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| 1 | On P: `tar -czf keep.tgz keep-<id>; sha256sum keep.tgz` | Write the hash down | |
| 2 | Copy `keep.tgz` to Q's `$OUT` (USB drive or `scp`). On Q: `sha256sum keep.tgz; tar -xzf keep.tgz` | Same hash | |
| 3 | On Q: `"$B" reload keep-<id> --expect other --out L5-copy-<P>-to-<Q>.json; echo "exit=$?"`; `jq '.summary.reload \| {srk_name_matches_saved, checks, dk_enc_blob, dk_sig_blob, local_unlock_record}' L5-copy-<P>-to-<Q>.json` | `exit=0`; checks `srk_name_as_expected`, `dk_enc_blob_refused`, `dk_sig_blob_refused`, `local_unlock_record_refused` all `ok`; each item's `outcome` `refused_by_tpm2_load` with `loaded` false, `api` `TPM2_Load` and a TPM parameter error (TPM_RC_INTEGRITY (parameter 1) expected). Record `error` and `code`. Any `*_refusal_inconclusive` check: inconclusive, find the cause and redo, never a pass. Any `loaded_and_worked` or `loaded_but_failed` outcome is the serious finding | |
| 4 | Positive control on Q: `"$B" --keep --work-dir own --out L5-own.json`, then `"$B" reload own --expect same --out L5-own-reload.json` | In `L5-own-reload.json`: checks `srk_name_as_expected`, `dk_enc_blob_loads_and_works`, `dk_sig_blob_loads_and_works`, `local_unlock_record_opens` all `ok`. Q's TPM works, so the refusal in step 3 comes from the files belonging to P's TPM | |
| 5 | Delete `keep-<id>`, `own` and `keep.tgz` on both machines | | |

**Pass criteria.**
- Step 3 refuses all three items, with every check listed there `ok`.
- Step 4 accepts all three.

A blob or record that loads on Q in step 3 is a serious finding: report it in the README. Saved contexts are reported but not counted.

### Test L6: VM clone (optional; machine H4)

The VM-clone part of plan section 9's copy test, in a libvirt/QEMU VM with swtpm. Neither outcome is a probe failure. A clone that carries the vTPM state is the same device; a clone with a new vTPM must refuse (P-13 (a), section "Open questions", item 1). `reload` runs without `--expect`, because which case a clone is depends on the hypervisor; `srk_name_matches_saved` shows it.

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| 1 | In VM V1: `"$B" --keep --work-dir keep-v --out L6-keep.json; echo "exit=$?"` | As L4 step 1 | |
| 2 | Shut V1 down. On the host: `virt-clone --original V1 --name V1-clone --auto-clone`, or the hypervisor's usual clone or export command. Record the hypervisor, its version and the command | Record whether the clone has its own vTPM state (libvirt: `/var/lib/libvirt/swtpm/<clone uuid>/`) and whether it was copied from V1's [unverified which versions copy it] | |
| 3 | Start the clone alone (V1 stays off), log in, run the re-entry block, then `"$B" reload keep-v --out L6-clone.json`; `jq '.summary.reload \| {srk_name_matches_saved, expectation_source, checks, dk_enc_blob, dk_sig_blob, local_unlock_record}' L6-clone.json` | Record. `srk_name_matches_saved` true with `loaded_and_worked`: the clone carries the vTPM state and its files load and unlock with the password (docs/THREAT_MODEL.md T-DEV-06). `false` with `refused_by_tpm2_load`: the clone got a new vTPM | |
| 4 | (Optional) Make the other kind of clone by hand (copy V1's disk and either remove the clone's vTPM state before its first start, or copy V1's state into it), then step 3 with `--out L6-clone-2.json` | Record | |
| 5 | Delete the clones and `keep-v` | | |

---

## Cross-OS seal-and-open matrix (test X)

Added on 2026-12-08. **Purpose.** M0 exit criterion 1: "a key sealed on any of the three systems opens inside the chip on each" (plan section 10, M0; section 9, "A cross-OS matrix: seal on one OS, open inside the chip on each of the others"). Only this test closes it: tests A to C, W1 to W6 and L1 to L6 open only messages sealed on their own machine.

**Machines and order.** Mac A (test B), Windows P (test W4) and Linux P (test L4), in one hardware session: run X after W4 step 3 and L4 step 3, and before W4 step 8 and L5 step 5, which delete the kept keys. Each machine needs its section's shared preparation or re-entry block. Work in `$ARG/spikes/macos-se/out` on the Mac, in the working folder on Windows and in `$OUT` on Linux.

**How it works.** Every sealer writes the same file, one ARG-S1 message per `*.xos.json` (spikes/hpke-core/README.md, "Cross-OS sealed-message file"). Every opener reads a whole directory, opens the files addressed to its own `DK_enc` inside the chip together with a tampered copy of each, which must be refused, and skips files for other keys. The Windows and Linux sealers run the same Rust code as the Mac's `rust-hpke` sealer, so the CryptoKit rows are the matrix's only second implementation and carry the new information. CryptoKit's HPKE is the macOS HPKE that plan section 3.7 names. Under P-06's recommended macOS option (a) (`docs/m0/plan-change-proposals.md`), which 07 section 3.2.3 already follows for opening, the product seals with the Rust `hpke` crate on every system (P-07, the HPKE entry), and CryptoKit is a test cross-check.

| Step | Where | Command or action | Expected | Observed |
|---|---|---|---|---|
| X1 | Mac A | `cd "$ARG/spikes/macos-se/out"; XS="$PWD/xos-state"; rm -rf "$XS"; "$B" make-state "$XS" --password 'xos password'; cp "$XS/dk_enc.pub" mac-dk_enc.pub` | `DK_enc public key (dk_enc.pub): 04…`, `OK: state written`, no dialog; `mac-dk_enc.pub` is 65 bytes | |
| X2 | Windows P | `(Get-Content W4-keep-P.json \| ConvertFrom-Json).summary.ecdh_public_key \| Set-Content -Encoding ascii -NoNewline win-dk_enc.hex` | `win-dk_enc.hex` holds 130 hex digits | |
| X3 | Linux P | `cp keep-<id>/dk_enc.public-key.hex linux-dk_enc.hex` | 131 bytes: 130 hex digits and a newline | |
| X4 | All | Copy the three key files to the other two machines (USB drive or `scp`). Public keys only: never copy a blob, a `.priv` file or a key directory | | |
| X5 | Mac A | `"$B" seal --to-file win-dk_enc.hex --out xos-mac; "$B" seal --to-file linux-dk_enc.hex --out xos-mac` | Each: `recipient public key: …`, `wrote [rust-hpke] …`, `wrote [cryptokit] …`, `OK: 2 sealed-message files written`. Four files | |
| X6 | Windows P | `.\arg-windows-pcp-probe.exe seal --to-file mac-dk_enc.pub --out xos-win; .\arg-windows-pcp-probe.exe seal --to-file linux-dk_enc.hex --out xos-win` | Each prints one file path, exit code 0. Two files | |
| X7 | Linux P | `"$B" seal --to-file mac-dk_enc.pub --out xos-linux; "$B" seal --to-file win-dk_enc.hex --out xos-linux` | Each prints one file path, exit code 0. Two files | |
| X8 | All | Put the eight files of `xos-mac`, `xos-win` and `xos-linux` into one directory `xos-all`, and copy it to every machine | 8 files `*.xos.json` | |
| X9 | Mac A | `"$B" open-xos "$XS" xos-all; echo "exit=$?"` | Two `PASS` lines, sealing OS `windows` and `linux`, each `external-Z open PASS; CryptoKit open PASS; tampered copy refused PASS`; `summary: 8 files; addressed to this DK_enc 2; failed 0; skipped (other key) 6`; `exit=0` | |
| X10 | Windows P | `.\arg-windows-pcp-probe.exe reopen --run-id ID --open xos-all --out X-windows.json` (ID from W4 step 1) | `summary.xos_messages` `3/3 messages addressed to this key opened; 3/3 tampered copies refused; 0 malformed; 5 for other keys`; `reopen_verdict` `the kept keys work here`; `summary.ecdh_public_key` equal to W4 step 1's (this opener matches files against the key it exports at reopen time, not a pinned one) | |
| X11 | Linux P | `"$B" reload keep-<id> --expect same --open xos-all --out X-linux.json; jq '.summary.xos_messages, .summary.reload.checks' X-linux.json` | `3/3 messages addressed to this DK_enc opened in the TPM; 3/3 tampered copies refused; 0 malformed; 5 for other keys`; every check `ok`, among them `xos_messages_opened_in_tpm` | |

Result, one cell per file (from X9 to X11 and their per-file data):

| Sealer (`sealer`, `sealing_os`) | Opened in the Mac SE | Opened in the Windows PCP | Opened in the Linux TPM |
|---|---|---|---|
| `rust-hpke`, `macos` | — | | |
| `cryptokit`, `macos` | — | | |
| `rust-hpke`, `windows` | | — | |
| `rust-hpke`, `linux` | | | — |

**Pass criteria.** All eight cells open to the fixed plaintext inside the target chip, every tampered copy is refused, and no file is malformed. A cell that cannot run leaves exit criterion 1 open.

---

## Tauri shell (spike `spikes/tauri-shell`)

Added on 2026-12-08. The M0 exit item "Tauri go or no-go" waits on runs that CI job (f) cannot make (docs/m0/ci.md section 2): CI covers Ubuntu 24.04 and 26.04 under Xvfb, macOS 15 and Windows Server 2025. Commands, exit codes and the platforms' details: spikes/tauri-shell/README.md, sections 3 and 10.

### Test T1: the self-test on desktops CI does not cover

**Machines.** Debian 13 and Fedora 45, each under X11 and under Wayland (`echo $XDG_SESSION_TYPE`); Windows 11 and Windows 10 with the Evergreen WebView2 runtime; Ubuntu 24.04 and 26.04 on a desktop if option (b) of README section 8.3 is chosen.

| Step | Command or action | Expected | Observed |
|---|---|---|---|
| 1 | In `$ARG/spikes/tauri-shell`, build debug and release: `cargo build -j 4 --locked [--release]` | Two builds | |
| 2 | Self-test and negative control, debug and release. Linux, in the X11 or Wayland session itself: `timeout 120 ./target/debug/arg-spike-tauri-shell --self-test; echo $?`, then `--self-test --negative-control`, then both with `./target/release/…` (`"$ARG/scripts/ci/tauri-selftest.sh" --bin-dir "$PWD/target/debug"` runs the same under Xvfb, so it does not test Wayland). Windows: `.\target\debug\arg-spike-tauri-shell.exe --self-test; echo $LASTEXITCODE`; the release binary is a GUI program, so use `$p = Start-Process .\target\release\arg-spike-tauri-shell.exe -ArgumentList '--self-test' -Wait -PassThru -RedirectStandardOutput selftest-release.json; $p.ExitCode`, or the script from Git Bash | `SELFTEST PASS: 41/41 checks passed`, including "navigation to http://tauri.localhost on a loopback port is refused" with 0 requests at the listener, and exit 0 for each self-test; `NEGATIVE CONTROL OK: …` and exit 1 for each negative control (exit 4: the harness missed a planted leak) | |
| 3 | Record `pkg-config --modversion webkit2gtk-4.1` (Linux) or the WebView2 runtime version (Windows), the `startup:` line (stderr of a normal run with `--exit-after-ms 1500`), and the RSS of the app and its web processes (README section 10) | Record | |

**Pass criteria.** Step 2 as expected on every machine. Step 3 is recorded.

---

## Recording results and closing M0

Added on 2026-12-08.

1. **Result files.** For each test and machine, write `docs/m0/results/<test>-<machine id>-<YYYY-MM-DD>.md`: the test's table with "Observed" filled in, the date, the machine (make, model, OS build), the binary hash, and the command output. Copy each JSON report next to it under the same name with `.json`, out of `out/` or the Windows working folder.
2. **What may be kept.** Only reports made without `--include-identifiers` from real hardware (L1's swtpm reports may keep it). Replace the tester's home directory with `~` in every file (Linux `work_dir`, macOS paths; Windows reports already show `%LOCALAPPDATA%`).
3. **Nothing is committed yet.** Arg is not yet its own repository (docs/DECISIONS.md E-05); the files wait on disk for its first commit. Never commit them to the Desktop-level repository.

**M0 exit checklist.** The single list of which tests close which exit criterion of plan section 10, M0. Status values: not run, passed, failed, inconclusive, waiting for a decision.

| Exit criterion | Tests that close it | Required machines | Result files | Status (2026-12-08) |
|---|---|---|---|---|
| A key sealed on any of the three systems opens inside the chip on each | X | Mac A, Windows P, Linux P | | Not run |
| Copy-the-files test fails as intended: macOS | B (A2, A2a, B4, B5) | Two Macs | | Not run |
| Copy-the-files test: Windows | W4 | Two Windows machines with TPMs | | Not run |
| Copy-the-files test: Linux | L4, L5 (L1 is a rehearsal and does not count) | Two Linux machines with TPMs | | Not run |
| Copy-the-files test: VM clone (plan section 9) | L6, W5; L1 at TPM level | H4, M5 | | Not run. Passes when a clone without the vTPM state refuses and a clone with it behaves as the same device (P-13 (a), "Open questions", item 1) |
| Windows ECDH question answered or fallback chosen | W1, judged by "Windows ECDH: when the exit question is answered" | M1 to M4 | | Not run |
| Tauri go or no-go | T1, with CI job (f) | Debian 13, Fedora 45 (X11 and Wayland), Windows 11 and 10 | | Not run |
| Specification with the external reviewers | Not a test | — | — | Outside this file |

Tests A, C, W1 to W3, W6, L2 and L3 answer platform questions that the specs and the plan's later milestones need; they close no exit criterion on their own. Which M0 deliverables and probes they cover is the next subsection.

### M0 deliverables and platform probes

Added on 2026-12-08. The exit checklist maps only the exit criteria. This subsection maps two more lists to the tests that run them on hardware: the chip-spike deliverables of plan section 10, M0 ("generate, sign, HPKE open, local unlock, attestation evidence", on all three systems), and the probes that docs/research/platforms.md section 10 lists as still required. Status from the automated runs is spec 07 section 5.4. "Not covered" says where an item stands; items with no milestone recorded are "Open questions", item 2.

| Deliverable | macOS SE | Windows PCP | Linux TPM |
|---|---|---|---|
| Generate | B (A1, B5) | W1 (steps 4, 10, 11) | L2 (step 4) |
| Sign | B (A2, B5) | W1 (step 8), W4 (step 2) | L2 (step 6) |
| HPKE open | B (A2, B5), X | W1 (step 6), W4 (step 2), X | L2 (step 5), X |
| Local unlock | A (Touch ID); B (A2, B5; `LK` without an ACL) | **Not covered**: no spike and no test, so this deliverable is unmet. Windows local unlock uses a PCP `LK` (07 section 3.5; P-03 (a), decided 2026-12-09), so its chip operation is the PCP ECDH and external-Z open that W1 step 6 and W4 step 2 run for `DK_enc`; the TBS sealed object is an M1 test | L2 (step 7), L4 (step 3) |
| Attestation evidence | None in v0.1 (07 sections 3.7, item 1, and 3.15; probe 10) | W1 (steps 13, 14, 14a), W2 | L2 (step 10) |

| Probe (platforms.md section 10) | Covered by | Not covered, and where it stands |
|---|---|---|
| 1. PCP ECDH P-256 on four TPM types | W1 steps 4 to 6 on M1 to M4, judged by "Windows ECDH: when the exit question is answered" | — |
| 2. TBS TPM2_ECDH_ZGen as a standard user | W1 step 17 reads only whether the TPM implements the command | Not built. Needed before M0 closes only for a TPM type that is not a "yes" (Windows ECDH rule, item 4) |
| 3. EK certificate, AIK, claim and `PCP_TPM12_IDACTIVATION` as a standard user | W1 steps 13, 14 and 14a; W2 for what admin rights change | — |
| 4. DA properties through TBS; behaviour after 4 and after 32 bad authValues | W1 step 16 (properties); W6, optional and lab only (device keys during a lockout) | No spike sends bad authValues: W6 step 2 leaves the lockout after 32 to the lab's own tooling, and nothing here causes the TBS throttle after 4. 07 section 3.5 puts the throttle in the M1 test of the TBS sealed object. Until W6 runs, 07 section 3.1's Windows `noDA` rule has no measurement; no milestone recorded |
| 5. Bus capture on a discrete TPM | — | Not covered: the spike READMEs leave it to a "Hardware lab". Until it runs, PCP session encryption stays unknown (07 sections 3.4, item 4, and 5.3, item 8); no milestone recorded |
| 6. Linux: `/dev/tpmrm0` access, lockoutAuthSet, DA values, ECDH_ZGen in a salted session (salted to the SRK, as 07 section 3.4 specifies, not the EK), EK certificate, Certify, activation | L2 (steps 2, 5, 8, 9, 10) and L3 on H1 to H6; L1 on two or three distributions with swtpm (S1 to S3) | Three distributions on real TPMs only if the H machines run three; "Machines" records each one's distribution |
| 7. Appendix A on a T2 Mac; a Developer ID-signed, hardened-runtime build | Optional in M0, on a T2 Mac with macOS 14 or later: test B with it as Mac B, building the binary there (B2, second option: an Intel Mac cannot run Mac A's arm64 binary), then, in that Mac's `$ARG`, `ARG_TEST_SE=1 cargo test -p arg-spike-macos-se -j 4 -- --nocapture --test-threads=1` | Signed build: the release pipeline, M5 (macos-se README, "What remains to be run elsewhere"). macOS 13: the spike cannot run there as written, because its CryptoKit HPKE checks need macOS 14 (`tests/se.rs`, test `t0`; `check-state`); no milestone recorded. If no T2 Mac is at hand in M0, the T2 run has no milestone either |
| 8. SE blobs after Erase All Content and Settings, a reinstall, Migration Assistant | — | Not covered: needs a Mac that can be erased (macos-se README); no milestone recorded |
| 9. `.applicationPassword` on an SE key | — | Not built: the spike has no command for it; it can run on the development Mac. No spec rule depends on it (07 section 3.5: one Touch ID, then offline Argon2id); no milestone recorded |
| 10. App Attest on macOS 27 | — | Not covered: needs a Developer ID-signed full app with a profile (platforms.md section 4.3), and v0.1 uses no macOS attestation (07 section 3.15). Not needed: P-02 (a) keeps Macs at tier B and makes an "app-attested" mark a later option |
| 11 to 13. Windows Hello: `KeyCredentialManager` signatures, `RequestDeriveSharedSecretAsync`, `KeyCredentialCacheConfiguration` | — | Not built. Not needed: P-03 (a) gives Windows no quick unlock in v0.1 |

---

## Open questions

1. *Decided 2026-12-09 (P-13 (a): the plan now states option (a)'s wording, and the checklist row is no longer waiting).* **Decision for the user: what the VM-clone part of the copy test must show (finding R2-004).** Plan section 9 ("Copy-the-files test") and "How the plan gets verified" promise that a cloned profile does not unlock on a VM clone. A clone that carries the virtual TPM's state has the same TPM seeds, so its key files load and the local-unlock record opens with the password; L1 stage 2/3 shows this at the TPM level, and docs/THREAT_MODEL.md T-DEV-06 accepts it ("Detected only when the clone signs"). VMware copies the vTPM when it clones [unverified for each version]. Options:
   - (a) Restate the promise: "On a device with chip keys, a cloned profile does not unlock on a second machine, or on a VM clone that gets a new virtual TPM. A clone that carries the virtual TPM's state is the same device, detected only by the counter and own-signature checks (T-DEV-06). Tier C keystore devices behave as the "Copying files to another machine" row of the Requirement 4 table states."
   - (b) As (a), and also give virtual-TPM devices their own tier rules (spec 07, which says nothing about virtual TPMs today).
   - (c) Keep the promise as written. No client-side check can tell a clone that carries the vTPM state from the original, so the test could not pass.

   Recommended: (a). Until the user decides, L6 and W5 record both outcomes and neither is a probe failure, and the checklist row stays "waiting for a decision". The proposal for the plan text is P-13 in docs/m0/plan-change-proposals.md.
2. **Probes no document schedules** (section "Recording results and closing M0", "M0 deliverables and platform probes", rows marked "no milestone recorded"). None of them closes an exit criterion. Proposed:
   - M1: probe 4's bad-authValue runs (the TBS throttle; the lockout of W6, if no lab runs it in M0), with the TBS sealed-object test of 07 section 3.5, whose code sends authorization values through TBS anyway; probe 7 on macOS 13, and on a T2 Mac if M0 has none, with the product's Swift shim (07 section 2.1, key storage `0x0004`, macOS 13+); probe 9, which can inform the guess-limit rule of 07 section 3.10 (P-03 (A)).
   - M2: probes 5 and 8, with the product's TPM session code (07 section 3.4) and key-loss handling (07 section 3.12), so that the bus capture and the erased Mac also test that code.

   Confirm or reschedule. Until then these rows stay "Not covered".
