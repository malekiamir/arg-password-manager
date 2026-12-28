# M2 cross-machine drills (WP12)

This Mac and your Windows PC, on the same network, run the four drills of DESIGN §7 against a server on the Mac:

1. The PC joins the account, approved from the Mac with the six-digit code.
2. The Mac removes the PC, and the PC wipes itself within 5 seconds.
3. The PC recovers the account with the Recovery Kit, and the Mac wipes itself.
4. The PC unlocks with its network off.

One program, `lan_drill`, plays both halves with the app's own core and network code, and each computer's real security chip. It uses a throwaway account, and deletes the account, its files and its keys at the end. Results go into `docs/m2/REPORT.md`.

You need about 45 minutes, most of it the PC downloading and building.

## 1. Prepare the PC (once)

If you have already prepared it for the M1 run (`docs/m1/hardware-runs.md`, section 2), skip to section 2.

1. Press Win+R and run `tpm.msc`. It should say "The TPM is ready for use", specification version 2.0.
2. Have about 12 GB free on `C:`.
3. Install Rust: download `rustup-init.exe` from https://rustup.rs and run it. When it says the Visual C++ build tools are missing, choose **"Quick install via the Visual Studio Community installer"** and keep **"Desktop development with C++"** selected. Then close and reopen PowerShell.

## 2. Pack the kit on the Mac

Put both computers on the same network. A home router is best: some phone hotspots and guest networks keep devices from reaching each other. Then, in the Arg folder:

```sh
deploy/lan.sh --kit
```

Copy `target/lan/arg-m2-kit.zip` to the PC and extract it to **`C:\arg-m2`** (a short path without spaces).

## 3. Build on the PC

Open PowerShell normally, **not** as administrator:

```powershell
cd C:\arg-m2
powershell -ExecutionPolicy Bypass -File scripts\hw\windows-m2.ps1 -BuildOnly
```

The first build takes about 10 to 20 minutes.

## 4. Run the drills

1. On the Mac:

   ```sh
   deploy/lan.sh --drill
   ```

   macOS may ask whether `arg-server` may accept incoming connections. Choose **Allow**. Wait for "Now start the drill on the other computer".
2. On the PC:

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\hw\windows-m2.ps1 -App
   ```

   `-App` also builds the desktop app afterwards and runs its security self-test. Leave it out to skip that.
3. The Mac shows six digits. Type them on the PC and confirm. When the PC says "Code accepted", press Enter on the Mac.
4. The removal and the recovery then run by themselves, in about a minute. The drill server waits 30 seconds before a recovery; a real one waits 48 hours.
5. The PC asks you to turn its network off, and later on again.
6. Both end with `result: PASS`.

Bring back `C:\arg-m2\m2-results-<time>.zip`. The Mac's half is already in `target/lan/results/`.

While the drill runs, the server is reachable by anyone on your network. It holds only the drill's test account, and stops at the end.

## 5. If something fails

| What you see | What to do |
|---|---|
| The PC says the server does not answer | Check that both are on the same network. On the Mac: System Settings > Network > Firewall > Options, and allow `arg-server` |
| The Mac's address changed since the kit was made | The Mac prints `serving https://<address>:8443`. Add `-Server https://<address>:8443` on the PC |
| A drill failed or was interrupted | Start both halves again with the next number: `deploy/lan.sh --drill --run 2` and `... windows-m2.ps1 -Run 2` |
| "this machine's keys would live in Dpapi, not in a chip" | The PC has no usable TPM. `-AnyKeystore` runs the drills anyway, but drill 3 then does not count for the exit criterion |

Bring the results zip back in every case: a failure is a result too.

## 6. While you are at the PC

- **The M1 run**, still open (DECISIONS M-12), works from the same folder: `scripts\hw\windows-wp8.ps1`, described in `docs/m1/hardware-runs.md`, section 3. Use `C:\arg-m2` instead of `C:\arg-wp8`.
- **The app by hand:** `deploy/lan.sh` on the Mac, without a mode, serves until Ctrl-C and prints how to start the app there. On the PC, `scripts\hw\windows-m2.ps1 -OpenApp` opens the app against it.

Delete `C:\arg-m2` when we are done.
