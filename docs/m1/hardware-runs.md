# M1 hardware runs (WP8)

M1 work package 8 runs tests that need hardware this Mac does not have. You chose on 2026-12-11 (DECISIONS M-07):

- the **Windows PC with a TPM 2.0** is the only other machine; the tests are **built there** from a source archive;
- the TPM sealed-object test is the **basic** one (password sessions, no encrypted session);
- the **Flatpak** check moves to M5;
- there is no Linux PC with a TPM and no separate slow machine, so the Linux TPM code runs only against swtpm in CI, and unlock time is measured on this Mac and on the Windows PC.

Results go into `docs/m1/REPORT.md`, section "Hardware runs".

## 1. What runs on the Windows PC

One script, `scripts\hw\windows-wp8.ps1`, does everything and writes `wp8-results-<time>.zip`.

| Step | What it checks | What it changes on the PC |
|---|---|---|
| `tpmtool` | TPM vendor, firmware and readiness | Nothing |
| `platform` | Device keys in the TPM through the Platform Crypto Provider (create, sign, HPKE open, health check, delete) and the DPAPI fallback | Creates test keys in your PCP key store and files in `%LOCALAPPDATA%\Arg\keystore`; the tests delete them |
| `tbs` | Part 1: as a standard user, create, load and unseal a TPM sealed object through TPM Base Services (spec 07 §3.5) | Nothing lasting: the object is never stored in the TPM |
| `clipboard` | The clipboard rules on the real Windows clipboard (DESIGN §4.7) | Overwrites your clipboard and leaves it empty. Skip with `-SkipClipboard` |
| `bench-default`, `bench-parallel` | Unlock time: Argon2id at 64 MiB, t = 3, p = 4, without and with argon2's `parallel` feature | Nothing |
| `m0-probe` | The M0 Windows probe, test W1 of `docs/m0/manual-tests.md`, which answers the open question of whether the TPM does ECDH through CNG | Creates and deletes its own test keys. Skip with `-SkipProbe` |

The script sends no wrong passwords to the TPM unless you ask for part 2 (section 4).

## 2. Before you start (once)

1. Check that the PC has a TPM 2.0. Press Win+R and run `tpm.msc`. It should say "The TPM is ready for use" with specification version 2.0.
2. Have about 10 GB free on `C:`. The C++ build tools take about 6 GB, and the build about 2 GB.
3. Install Rust. Download `rustup-init.exe` from https://rustup.rs and run it. When it says the Visual C++ build tools are missing, choose **"Quick install via the Visual Studio Community installer"**. In that installer, keep **"Desktop development with C++"** selected, install, then return to the rustup window and accept the defaults. Then close and reopen PowerShell.
4. The first run needs internet. It downloads Rust 1.100.0, the version the project pins, and the crates.

## 3. Run

1. Copy `target/wp8/arg-wp8-src.zip` from the Mac to the PC (USB stick or file share). You can make a fresh one with `scripts/hw/make-source-archive.sh`. It leaves out what the run does not need, such as the desktop app.
2. Extract it to **`C:\arg-wp8`**: a short path without spaces, because Windows build paths get long.
3. Open PowerShell normally, **not** "Run as administrator", and run:

   ```powershell
   cd C:\arg-wp8
   powershell -ExecutionPolicy Bypass -File scripts\hw\windows-wp8.ps1
   ```

   The first run takes about 10 to 20 minutes, mostly downloading and compiling. Each step prints `step <name>: exit=<code>`. A failing step does not stop the others.
4. Bring back the zip named at the end: `C:\arg-wp8\wp8-results-<time>.zip`.

## 4. Optional part 2: how Windows answers wrong passwords (OQ-63)

This measures whether Windows throttles a standard user after wrong TPM passwords. The spec cites 4 failures per 8 hours, but that figure has not been checked for TPM 2.0. It also checks whether the right password and the device keys still work afterwards. Do it only after the run in section 3 has passed the `tbs` step.

What it does to the PC:

- each wrong value raises the TPM's failure counter by one. Your BitLocker PIN and Windows Hello share that counter. It drops by one every 10 minutes by default, so 5 wrong values are gone after about 50 minutes. The test refuses to start if the counter could pass half of the TPM's limit, which is usually 32;
- Windows may block that account's TPM use for up to 8 hours.

So use a separate account:

1. Settings > Accounts > Other users > Add account. Choose a **standard user**, not an administrator, for example a local account named `argtest`.
2. Log in as `argtest`. Install Rust there with `rustup-init.exe`. The build tools are already on the PC, so this is quick.
3. In a normal PowerShell:

   ```powershell
   cd C:\arg-wp8
   powershell -ExecutionPolicy Bypass -File scripts\hw\windows-wp8.ps1 -Wrong 5 -SkipProbe -SkipClipboard
   ```

   5 is one more than the cited throttle of 4. Afterwards, the script runs the device-key tests again (`platform-after`).
4. Bring back that results zip as well. You can delete the account afterwards.

## 5. Afterwards

- The tests delete the keys and files they create. If a run was interrupted, tell me. The probe's leftovers go with `cargo run --release -p arg-spike-windows-pcp --bin arg-windows-pcp-probe -- --cleanup --out cleanup.json`.
- Delete `C:\arg-wp8` when we are done. Rust is uninstalled with `rustup self uninstall`, and the build tools from Settings > Apps.
- **The results zip identifies your hardware.** It holds the TPM vendor and firmware, the CPU, key file paths, and possibly the TPM's endorsement-key certificate in `W1.json`. Keep it private. `REPORT.md` quotes the results without identifiers.

## 6. What the results decide

| Result | Decides |
|---|---|
| `platform` passes | The Windows device-key backend works on real hardware (WP2's lint-only code) |
| `tbs` part 1 | Whether a standard user can use a TPM sealed object through TBS at all, which is the first condition in 07 §3.5 "Windows enablement". The encrypted session it also needs stays open, so Windows keeps PCP local unlock (P-03) in M1 |
| `tbs` part 2 | OQ-63: whether the throttle applies; if it does, the consecutive-failure cap changes to a cap within the lockout duration |
| `bench-*` | Whether the unlock stays under 1.5 s on this PC, and whether to turn on argon2's `parallel` feature (02 §6.4, question 2) |
| `m0-probe` | The M0 exit question on Windows ECDH, through `docs/m0/manual-tests.md` "Windows ECDH: when the exit question is answered" |
