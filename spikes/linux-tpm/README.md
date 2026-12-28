# Spike: Linux TPM probe (`arg-spike-linux-tpm`)

Milestone M0. Throwaway code (docs/DECISIONS.md E-04); nothing here moves into product crates without review in M1.

**Status: built and unit-tested on the development Mac, type-checked and linted for x86_64 Linux; never run on Linux, never run against a TPM or swtpm.** This Mac has no Linux, no TPM, no tpm2-tss libraries and no swtpm. Every result below is a command run on the Mac; the section "Results on this machine" was re-run on 2026-12-08 after the review fixes (the `reload` checks, the attestation verifier, the cleanup step, the wrong-password rule, the `seal` and `reload --open` commands). Nothing in this README claims a Linux or TPM result: "compiles for Linux" says nothing about whether the TPM behaves as the code expects. The probe exists so that one run on Linux answers the open Linux questions; docs/m0/manual-tests.md, section "Linux TPM probe", says who runs it where.

**Update, 2026-12-24:** the probe ran for the first time, in CI on Ubuntu 24.04 against swtpm, and passed (docs/m0/ci.md, section 7.1). It has still not run against a real TPM.

Sources were read on 2026-12-07; for the 2026-12-08 fixes, swtpm v0.10.2's `src/swtpm_setup/swtpm.c` and `man/man8/swtpm_setup.pod` (EK template indices, `--allow-signing`) and `spikes/hpke-core/src/xos.rs` were read again. Claims not checked against a source or a run are marked [unverified].

## What it answers

The binary `arg-linux-tpm-probe` runs ten steps against a TPM 2.0 through the tpm2-tss Enhanced System API (ESAPI), using the `tss-esapi` crate, and writes one JSON report in the same shape as the Windows probe's (spikes/windows-pcp/README.md). A second command, `reload DIR`, loads the key files that an earlier run kept and uses them: the reboot test and the copy test; with `--open MSGDIR` it also opens cross-OS sealed messages inside the TPM. A third, `seal`, writes such messages to any P-256 public key (software only, any OS). The last two are the Linux side of the cross-OS seal-and-open matrix (M0 exit criterion 1). Its procedure is docs/m0/manual-tests.md, "Cross-OS seal-and-open matrix (test X)"; the commands below are what it needs from this probe.

| Step | Question | Plan reference | Report keys (`summary`) |
|---|---|---|---|
| 0 | Which distribution and kernel? Is there a `/dev/tpmrm0`, may this user open it, is the user in group `tss`, is the process in Flatpak, Snap or a container? Which TCTI is used, and where did it come from? | "Requirement 4", Linux row (device permissions, sandboxes) | `dev_tpmrm0_present`, `user_can_open_dev_tpmrm0`, `user_in_group_tss` |
| 1 | Does ESAPI connect? Manufacturer, vendor string, firmware, specification revision. Are TPM2_ECDH_ZGen, TPM2_Certify, TPM2_Unseal and TPM2_ContextSave implemented? | "Requirement 4" | `tpm_reachable`, `tpm`, `tpm_implements_ecdh_zgen` |
| 2 | Can this user create an ECC P-256 storage root key (SRK), and under it `DK_enc` (ECDH) and `DK_sig` (ECDSA-SHA256), both fixedTPM, fixedParent and noDA with a random authValue, through a salted session? Is a persistent SRK at `0x81000001` the same key? | Section 3.1 (`DK_enc`, `DK_sig`); M0 deliverable "generate" | `srk_created`, `persistent_srk_0x81000001`, `device_keys_created` |
| 3 | Does TPM2_ECDH_ZGen on `DK_enc` give the same Z as software? How long is the x-coordinate the TPM returns when Z starts with a zero byte? Does an ARG-S1 HPKE message sealed in software open through hpke-core's external-Z path with the TPM's Z, and are a tampered ciphertext and a wrong `info` refused? Does the TPM refuse an off-curve point? | Section 3.7 (HPKE with chip-side key agreement); M0 exit ("a key sealed on any of the three systems opens inside the chip") | `ecdh_p256`, `z_with_leading_zero`, `hpke_open_with_tpm_z`, `tpm_refuses_off_curve_point` |
| 4 | Does `DK_sig` sign SHA-256 digests? How often is S high? Do the signatures verify in software after low-S normalization, is high-S refused before it, and is another digest refused? | Section 3.1; docs/spec/00-overview.md section 3.5 | `ecdsa_p256`, `ecdsa_high_s` |
| 5 | The local-unlock record of docs/spec/02-auth-unlock.md section 2.7 with a TPM sealed data object as protector: does the right password open it, is a wrong one refused with TPM_RC_AUTH_FAIL, does TPM_PT_LOCKOUT_COUNTER go up by one, and does the right password still work afterwards? | Section 3.2 (local unlock); spec 02 sections 2.7, 3.8, 3.9 | `local_unlock` |
| 6 | TPM_PT_MAX_AUTH_FAIL, TPM_PT_LOCKOUT_INTERVAL, TPM_PT_LOCKOUT_RECOVERY, lockoutAuthSet: weak or not, and which tier would a local-unlock record get? | Section 3.2, "Limits of local unlock"; spec 02 section 3.8 step 4 | `dictionary_attack` |
| 7 | Did every command that carries a secret use a salted session with parameter encryption in the direction the secret travels? | Section 3.7, TPM row ("Encrypted TPM sessions against bus sniffing") | `parameter_encryption` |
| 8 | Which EK certificates are in NV (RSA 2048 and ECC P-256 in the low range, ECC P-384 and RSA 3072 in the high range)? Does the EK made from the default template match its certificate (not counted when an EK template or nonce is in NV)? Can this user create an AK that passes spec 07 section 3.9 step 5, activate a credential with the AK name the verifier computed, and get TPM2_Certify statements for `DK_enc`, `DK_sig` and the sealed object that verify in software? | "Requirement 4", Linux row ("Endorsement-key certificate plus `TPM2_Certify`"); section 3.5 (tiers) | `ek_certificates`, `ak_created`, `credential_activation`, `certify` |
| 9 | After writing the TPM-wrapped blobs, the record and TPM2_ContextSave blobs to disk, flushing everything and re-creating the SRK: do the blobs load and work, does the record open, and do the saved contexts load again in the same boot? | M0 exit (durable keys) | `save_and_reload` |
| R | `reload DIR [--expect same\|other] [--open MSGDIR]`: after a reboot, a TPM restart, or on another TPM, does the re-created SRK have the saved name, and are the blobs and the record accepted, or refused by TPM2_Load, as expected? Do the saved contexts load? With `--open`: do cross-OS messages sealed to the kept `DK_enc` open inside the TPM? | M0 exit ("the copy-the-files test fails as intended"; "a key sealed on any of the three systems opens inside the chip on each") | `reload`, `xos_messages` |
| cleanup | Which transient objects and loaded sessions does the TPM still hold after the probe flushed its own? Are its files removed (unless `--keep`)? | Hygiene | `tpm_objects_left`, `files_left` |

Terms:
- **ESAPI**: the tpm2-tss Enhanced System API. It computes session HMACs and does parameter encryption. `tss-esapi` is its Rust wrapper.
- **TCTI**: how ESAPI reaches the TPM. `device:/dev/tpmrm0` is the kernel's resource manager; `swtpm:host=127.0.0.1,port=2321` is the swtpm simulator over TCP; `mssim:` and `tabrmd:` also exist.
- **/dev/tpmrm0 and /dev/tpm0**: the kernel's resource-managed device (each open file gets its own view of handles and sessions) and the raw device (one user at a time, no resource management).
- **SRK**: storage root key. Here a transient ECC P-256 primary key in the owner hierarchy, re-created from the same template whenever needed; the storage seed makes it the same key every time.
- **authValue, noDA, fixedTPM, fixedParent**: an object's password; the attribute that exempts it from dictionary-attack counting; the attributes that stop it from being duplicated to another TPM or another parent.
- **Salted session**: an HMAC session whose session key comes from a random salt that ESAPI encrypts to a TPM key (here the SRK, by ECDH). With the `decrypt` and `encrypt` attributes, the first command and response parameter are encrypted with AES-128-CFB under a key derived from the session key.
- **EK, AK, credential activation**: the endorsement key (its certificate comes from the TPM maker); an attestation key, a restricted signing key that signs only TPM-generated statements; the TPM2_MakeCredential / TPM2_ActivateCredential exchange that proves to a verifier that the AK sits in the same TPM as the EK.
- **Z**: the ECDH shared secret, the 32-byte big-endian x-coordinate of `sk · P`. RFC 9180 DHKEM(P-256) needs exactly this.
- **external-Z path**: `arg-spike-hpke-core`'s `external_z::open_with`: the chip returns Z, and our RFC 9180 composition does the rest (spikes/hpke-core/README.md).
- **DA**: the TPM's dictionary-attack protection (failure counter and lockout). lockoutAuth is the password of the lockout hierarchy, which can reset the counter.
- **TPM Reset**: TPM2_Startup(CLEAR) after TPM2_Shutdown(CLEAR) or with no shutdown before it (libtpms v0.10.3 `StartupCommands.c`: "Will do a TPM reset if Shutdown(CLEAR) and Startup(CLEAR) or no shutdown"). A reboot is one.

## How to run it (on Linux)

### Prerequisites

- Linux with a TPM 2.0 (`ls -l /dev/tpmrm0`), or swtpm for the simulator run.
- Packages [names unverified per release; check with `apt-cache policy` or `dnf info`]:
  - Debian, Ubuntu: `sudo apt install libtss2-dev pkg-config build-essential`, plus `swtpm swtpm-tools` for the simulator and optionally `jq tpm2-tools`.
  - Fedora: `sudo dnf install tpm2-tss-devel pkgconf-pkg-config gcc`, plus `swtpm swtpm-tools` and optionally `jq tpm2-tools`.
- tpm2-tss 2.4.6 or later: `tss-esapi-sys` 0.6.0 asks pkg-config for `tss2-sys`, `tss2-esys`, `tss2-tctildr` and `tss2-mu` at that minimum (its `build.rs`, `MINIMUM_VERSION`). docs/research/platforms.md section 5.1 lists 4.0.1 (Ubuntu 24.04) to 4.1.6 (Fedora 43). `tss-esapi` 7.7.0 accepts major versions 2, 3 and 4 (its `build.rs`); this spike was type-checked against a stub that says 4.0.1 only.
- Rust through rustup; the repository's `rust-toolchain.toml` pins 1.100.0 and rustup installs it.
- Access to `/dev/tpmrm0`. Upstream and Debian/Ubuntu rules make it mode 0660, group `tss`, and desktop users are not in `tss` (docs/research/platforms.md section 5.2). Run the probe as yourself first, without `sudo`: whether a normal user gets in is one of the questions. To grant access: `sudo usermod -aG tss "$USER"`, then log out and in.

### Build

From the repository root:

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cargo build -j 4 --release -p arg-spike-linux-tpm --bin arg-linux-tpm-probe
```

`aarch64-unknown-linux-gnu` should build the same way: `tss-esapi-sys` 0.6.0 ships pre-generated bindings for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` and `arm-unknown-linux-gnueabi` (its `src/bindings`). Not checked here: that target is not installed on this Mac.

### Run against the machine's TPM

```sh
mkdir -p spikes/linux-tpm/out && cd spikes/linux-tpm/out
../../../target/release/arg-linux-tpm-probe --out probe.json
```

It prints progress to stderr (`step 2: create_keys` … `step 2: pass`), the report to stdout, and writes the report file. The default TCTI is `device:/dev/tpmrm0`; `--tcti`, or `$TPM2TOOLS_TCTI`, `$TCTI` or `$TEST_TCTI` (in that order) override it, and the report says which was used.

Options: `--out PATH`; `--work-dir DIR` (where step 9 writes key files; must not exist); `--keep` (keep those files for `reload`); `--include-identifiers` (also record EK certificates, the EK public key, the SRK name and the raw attestation evidence; see "Privacy"); `--ecdh-rounds N` and `--sign-rounds N` (1 to 1000, defaults 8 and 16); `--allow-lockout-risk` (run the wrong-password test even when it could lock the TPM out; see "What the probe changes"); `--tpm-shutdown` (send TPM2_Shutdown(CLEAR) at the end; refused unless the TCTI is a simulator); `--help`. `reload` also takes `--expect same|other` and `--open MSGDIR` (below). Exit code 0 means the probe ran to the end, whatever it found; 1 means the report file (for `seal`, the message file) could not be written; 2 means bad arguments, a bad public key for `seal`, or the probe or `reload` off Linux.

Reboot and copy tests:

```sh
../../../target/release/arg-linux-tpm-probe --keep --work-dir keep --out before.json
# reboot, then:
../../../target/release/arg-linux-tpm-probe reload keep --expect same --out after-reboot.json
# copy the directory "keep" to another Linux machine with a TPM, then there:
./arg-linux-tpm-probe reload keep --expect other --out copy.json
```

`reload` re-creates the SRK and compares its name with the one saved in `keep/manifest.json` (`srk_name_matches_saved`). `--expect` says which case the person is testing; the probe then also checks the name (`srk_name_as_expected`), so a reboot that changed the SRK fails the reboot test instead of passing as a copy test. Without `--expect` the probe takes the expectation from the SRK name and says so (`expectation_source`, and a note).

- **Same TPM** (`--expect same`): each blob must load and work (`dk_enc_blob_loads_and_works`, `dk_sig_blob_loads_and_works`) and the record must open (`local_unlock_record_opens`).
- **Another TPM** (`--expect other`): TPM2_Load must refuse each item with a TPM error on a parameter; TPM_RC_INTEGRITY (parameter 1) is the expected one. Only that counts as `dk_enc_blob_refused`, `dk_sig_blob_refused` or `local_unlock_record_refused` being `ok`. An item that loads fails its `*_refused` check whatever its use gave (a blob that loads on another TPM is the serious finding). Any other failure (a file or the manifest, the session, the TCTI, Argon2id, a TPM warning such as TPM_RC_OBJECT_MEMORY) is recorded as a failed check named `*_refusal_inconclusive`, and the `*_refused` check is then absent: inconclusive, never a pass.

Each item's report object has `outcome` (`loaded_and_worked`, `loaded_but_failed`, `refused_by_tpm2_load`, `inconclusive`), `loaded`, and for a failure `api`, `error` and `code`. TPM2_Load is sent on its own (the authValue is set in ESAPI afterwards), so a failure after a successful load is never taken for a refusal. The rules are pure functions in `src/report.rs` (`classify_load_failure`, `reload_check`) and `src/rc.rs` (`is_tpm_parameter_error`), unit-tested here. Saved contexts are reported but not counted: they are expected to fail after any TPM Reset (see "Findings", item 7).

Cross-OS matrix (the procedure is docs/m0/manual-tests.md, manual test X). A `--keep` run also writes `keep/dk_enc.public-key.hex`: `DK_enc`'s public key as 130 hex digits, with no authValue, so it can be copied to the other machines instead of `manifest.json`. Any probe's `seal` writes a message to it, and `reload --open` opens the messages inside this TPM:

```sh
# on any machine (software only; the Windows and macOS probes have the same seal command):
./arg-linux-tpm-probe seal --to-file dk_enc.public-key.hex --out msgs     # or --to <130 hex>
# back on the Linux machine that made "keep":
../../../target/release/arg-linux-tpm-probe reload keep --expect same --open msgs --out xos.json
```

`seal` writes one hpke-core `xos` file (`<os>-rust-hpke-to-<key>-<enc>.xos.json`; format in spikes/hpke-core/README.md, "Cross-OS sealed-message file") and prints its path. `--open` opens every `*.xos.json` in the directory addressed to the kept `DK_enc` (the pinned public key from the manifest) through hpke-core's external-Z path with TPM2_ECDH_ZGen, checks the plaintext against the file's hash, and also opens a copy with one ciphertext bit flipped, which must fail with `OpenFailed`. Files for other keys are listed and not opened; malformed files are listed and counted as failures. Result: `summary.xos_messages` (one line) and `reload.xos_messages.files`, and the check `xos_messages_opened_in_tpm`: at least one message addressed here, all of them opened, every tampered copy refused, no malformed file. Messages are opened only while `DK_enc` is loaded, so on another TPM they are reported as not opened.

The gated test runs the whole probe and checks the probe's own integrity (no step ends in `error`, no files left behind) and that it reached the TPM and created an SRK (`summary.tpm_reachable` and `summary.srk_created` true; without them every later step is skipped and the run proves nothing). Those two are the only findings it judges:

```sh
ARG_TEST_TPM=1 cargo test -j 4 -p arg-spike-linux-tpm --test tpm_probe -- --nocapture
# against swtpm instead: ARG_TEST_TPM=1 TCTI=swtpm:host=127.0.0.1,port=2321 cargo test ...
```

### Run against swtpm

`spikes/linux-tpm/run-with-swtpm.sh` needs no TPM and no root. It lists the packages in its header. It:

1. makes a temporary 0700 directory with two swtpm state directories, A and B;
2. provisions A with EK certificates through `swtpm_setup --create-ek-cert`, with the local CA's files under a temporary `XDG_CONFIG_HOME`, so nothing is written to `~/.config` (swtpm_setup(8) v0.10.2: `statedir = ${XDG_CONFIG_HOME}/var/lib/swtpm-localca`);
3. starts `swtpm socket --tpm2` on 127.0.0.1:2321 (control channel 2322) with `--flags not-need-init,startup-clear`, and runs the probe with `--keep --tpm-shutdown --include-identifiers` (a throwaway virtual TPM identifies nothing);
4. seals one cross-OS message to the kept `DK_enc` (`seal --to-file WORK/dk_enc.public-key.hex`), stops A and starts it again on the same state, which is a TPM Reset as after a reboot, and runs `reload --expect same --open` (the message must open inside the TPM; its tampered copy must not);
5. starts a fresh B (new seeds) and runs `reload --expect other` on the same files: the copy test;
6. stops swtpm and deletes the temporary directory unless `--keep-temp`.

```sh
spikes/linux-tpm/run-with-swtpm.sh --out-dir spikes/linux-tpm/out          # builds with cargo first
spikes/linux-tpm/run-with-swtpm.sh --probe target/release/arg-linux-tpm-probe --out-dir spikes/linux-tpm/out
```

Reports: `arg-linux-tpm-swtpm-probe.json`, `arg-linux-tpm-swtpm-reboot.json`, `arg-linux-tpm-swtpm-copy.json`; with `jq` installed, each one's summary and step statuses are printed. Other options: `--port N`, `--no-ek-cert`, `--help`. The probe sends TPM2_Shutdown(CLEAR) itself before each stop, so the run does not depend on swtpm's own automatic shutdown, which exists since swtpm 0.8 (swtpm(8) v0.10.2, `flags-opt-disable-auto-shutdown`).

### What the probe changes on the machine

- **One dictionary-attack failure.** Step 5 tries one wrong password on a DA-protected sealed object. That adds one to TPM_PT_LOCKOUT_COUNTER, which heals after TPM_PT_LOCKOUT_INTERVAL seconds of TPM run time. The counter is shared by every DA-protected object on the machine, so it also counts against other programs' TPM secrets, such as a TPM-and-PIN disk key [which programs use DA-protected objects on a given distribution is unverified]. The probe skips the wrong password, and says why, if the TPM is in lockout or if that failure plus the one an unclean shutdown may add (next bullet) would reach TPM_PT_MAX_AUTH_FAIL, that is when `lockout counter + 2 >= maxTries` (`src/da.rs`, `wrong_guess_is_safe`). With the reference defaults (maxTries 3) it runs only from a counter of 0. `--allow-lockout-risk` overrides that.
- **Possibly one more after an unclean shutdown.** In libtpms v0.10.3, the first use of a DA-protected object after startup marks the boot as "DA used" in NV (`CheckLockedOut`, `USE_DA_USED` YES in `TpmBuildSwitches.h`); if no TPM2_Shutdown follows, the next startup sees that mark and adds one failure (`StartupCommands.c`, `DAStartup` in `DA.c`). Step 5's right-password opens use such an object, so this applies even when the wrong password is skipped: a probe run on a TPM whose counter is already at `maxTries - 1`, followed by a crash, locks it at the next boot. libtpms follows the TCG reference code; whether a given hardware TPM does the same is [unverified]. A normal Linux shutdown sends TPM2_Shutdown [unverified].
- **Transient TPM objects only.** The SRK, `DK_enc`, `DK_sig`, the sealed object, the EK and the AK are loaded only while a step needs them and flushed afterwards. The cleanup step then lists the transient objects and loaded sessions the TPM still holds (TPM2_GetCapability, TPM_CAP_HANDLES) as `tpm_objects_left`; an empty list is clean. Through `/dev/tpmrm0` the kernel flushes a connection's objects when it closes; through swtpm, mssim or `/dev/tpm0` there is no resource manager, and anything left stays loaded until flushed or until the TPM restarts. The probe never makes an object persistent (no TPM2_EvictControl), never writes NV, never changes an authorization or the DA parameters, and never sends TPM2_Clear, TPM2_DictionaryAttackLockReset or TPM2_HierarchyChangeAuth.
- **TPM2_Startup and TPM2_Shutdown only for simulators.** Step 1 sends TPM2_Startup(CLEAR) only if a simulator answers TPM_RC_INITIALIZE; `--tpm-shutdown` is refused for a real TPM.
- **Files.** The report (default `arg-linux-tpm-report-<UTC time>.json` in the current directory), rewritten after every step with `"partial": true` until the run ends. The step 9 work directory (mode 0700, files 0600): TPM-wrapped blobs of the test keys, the local-unlock record, context blobs, `dk_enc.public-key.hex` and `manifest.json`, which holds the test keys' authValues and the SRK name. It is deleted at the end unless `--keep`. `seal` writes one `*.xos.json` file into the directory given, creating it if needed, and never overwrites. `reload` deletes nothing. Step 0 opens `/dev/tpmrm0` read-write and closes it without sending a command.

The probe holds at most three objects (the SRK, the EK and the AK in step 8) and one or two sessions at a time, because without a resource manager libtpms v0.10.3 holds only `MAX_LOADED_OBJECTS 3` and `MAX_LOADED_SESSIONS 3` (`src/tpm2/TpmProfile_Misc.h`). Arg's TPM code will need the same discipline wherever there is no resource manager (swtpm and mssim TCTIs, `/dev/tpm0`).

## What each step does

| Step | TPM commands (through ESAPI) and software checks | Recorded |
|---|---|---|
| 0 | No TPM command. Reads `/etc/os-release`, `/proc/sys/kernel/osrelease`, `/proc/self/status` (uid, gid, groups), `/etc/group`; stats `/dev/tpmrm0` and `/dev/tpm0`; opens `/dev/tpmrm0` read-write and closes it; reads `/sys/class/tpm/tpm0/tpm_version_major` and the driver link; looks for Flatpak, Snap and container markers | Distribution, kernel, architecture, TCTI and its source, ids and group names, each device's mode, owner and group, whether the open worked (with the OS error), TPM major version, driver, sandbox flags |
| 1 | `Context::new` (Tss2_TctiLdr_Initialize, Esys_Initialize); TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES), read without tss-esapi's cache; TPM2_Startup(CLEAR) only for a simulator that answers TPM_RC_INITIALIZE; TPM2_GetCapability(TPM_CAP_COMMANDS) for four command codes | Manufacturer as four characters, vendor string, firmware version, specification revision, year and day; which of TPM2_ECDH_ZGen, TPM2_Certify, TPM2_Unseal, TPM2_ContextSave are implemented |
| 2 | TPM2_CreatePrimary(owner) of the SRK (ECC P-256, restricted decryption, AES-128-CFB, fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, empty `unique`) in a null-auth session; TPM2_ReadPublic of `0x81000001` if it exists; TPM2_StartAuthSession (HMAC, salted to the SRK, AES-128-CFB, SHA-256; `decrypt`, `encrypt`, `continueSession`); TPM2_Create of `DK_enc` (ECC P-256, decrypt, scheme ECDH-SHA256) and `DK_sig` (ECC P-256, sign, ECDSA-SHA256), both fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, with a random 32-byte authValue | Whether the SRK's name equals `0x000B ‖ SHA-256(TPMT_PUBLIC)` computed by our parser; whether a persistent SRK exists and is the same key; the session's attributes; per key: public key, attribute names, TPM2B_PRIVATE length. Our TPMT_PUBLIC parser is compared with tss-esapi's for each key |
| 3 | TPM2_Load(`DK_enc`); TPM2_ECDH_ZGen N times (default 8) against fresh software keys, compared with software ECDH; up to 8192 software keys tried to find one whose Z starts with `0x00`, then one TPM2_ECDH_ZGen with it; an HPKE message (48 random bytes) sealed in software to `DK_enc` with `info` = `EncLabel("arg/S1/test/linux-tpm-spike")`, opened by `external_z::open_with` whose key agreement is TPM2_ECDH_ZGen; the same with a flipped ciphertext bit and with another `info`; one TPM2_ECDH_ZGen with an off-curve point (last bit of y flipped) | Matches out of rounds, the x-coordinate lengths the TPM returned, mean latency; for the leading-zero case the TPM's length and whether Z matches after left-padding; each HPKE result; the TPM's response code for the off-curve point. Only an error the TPM itself returned for TPM2_ECDH_ZGen (not a warning) counts as refusing the point; any other failure is the failed check `tpm_off_curve_test_inconclusive` |
| 4 | TPM2_Load(`DK_sig`); TPM2_Sign N times (default 16) over SHA-256 digests with the key's scheme and a null ticket; hpke-core `rs_from_components`, `is_low_s`, `normalize_low_s`, `verify_prehash` | Signed, verified after normalization, high-S count as returned, whether high-S was refused before normalization, r or s shorter than 32 bytes, malformed, whether another digest is refused, mean latency |
| 5 | Software: Argon2id with the ARG-S1 parameters on the fixed test password, then `Derive` → `auth_value`; TPM2_Create of a KeyedHash sealed object (data = random 32-byte `LUK`, authValue = `auth_value`, fixedTPM, fixedParent, userWithAuth, noDA clear) in a salted session; the record built as spec 02 section 2.7 says. Then three opens, each with Argon2id, TPM2_Load and TPM2_Unseal in a fresh salted session, and the AEAD open: right password, wrong password (one character longer; skipped if unsafe), right password again. TPM_PT_LOCKOUT_COUNTER is read before and after each | Record and protector sizes, the sealed object's attributes, Argon2id time; per open: result, response code and name, the spec 02 error it maps to (`LocalUnlockFailed` or `ChipLockedOut`); the counter before and after each open |
| 6 | TPM2_GetCapability of TPM_PT_PERMANENT, TPM_PT_LOCKOUT_COUNTER, TPM_PT_MAX_AUTH_FAIL, TPM_PT_LOCKOUT_INTERVAL, TPM_PT_LOCKOUT_RECOVERY, uncached | Raw values, TPMA_PERMANENT bit names, guesses allowed in the first 24 hours and per day after (arithmetic: `maxTries + 86400 / interval`, assuming nobody resets the counter), failures left now, the weaknesses found, the tier a local-unlock record would get |
| 7 | No TPM command | A configuration record, not a measurement: the secret-carrying commands sent in steps 2, 3 and 5 (TPM2_Create of a key, TPM2_ECDH_ZGen, TPM2_Create of the sealed object, TPM2_Unseal): the secret, its direction, the session, the `decrypt` and `encrypt` attributes ESAPI held after the command. The probe sets both flags on every salted session and ESAPI restores them after each command, so the count cannot fail while the probe sets them (unless reading the attributes back fails). Also the commands judged to carry no secret, with the reason |
| 8 | TPM2_GetCapability(TPM_CAP_HANDLES from `0x01C00000`); TPM2_NV_Read of each EK certificate index present (`retrieve_ek_pubcert`); TPM2_CreatePrimary(endorsement) of the EK for the first certificate found, in the order P-256, RSA 2048, P-384, RSA 3072, else P-256 (`create_ek_object_2`, the default template); TPM2_ReadPublic(EK); TPM2_Create and TPM2_Load of an ECC P-256 ECDSA-SHA256 AK under the EK (`create_ak_2` with noDA set, `load_ak`); TPM2_ReadPublic(AK); for a low-range EK, TPM2_MakeCredential (on this TPM, standing in for a verifier) with the AK name computed from the AK's TPMT_PUBLIC, and TPM2_ActivateCredential with a PolicySecret(endorsement) session; TPM2_FlushContext(EK); for `DK_enc`, `DK_sig` and the sealed object: TPM2_Load and TPM2_Certify by the AK with a 32-byte random nonce | Per certificate index: present, length, whether it starts like DER; whether the EK's public key occurs in its certificate, and whether the EK template or EK nonce NV index for that algorithm exists (if one does, the default-template EK need not be the certified key, and the match is reported but not counted); the AK's attributes, public key, whether its TPMT_PUBLIC passes spec 07 section 3.9 step 5 (`tpm_wire::check_ak_public`; check `ak_public_acceptable`) and whether the name computed from it equals TPM2_ReadPublic's (`ak_name_matches_read_public`); whether the credential came back; per certified object: AK signature (verified after low-S normalization, with the point from our parser of the checked AK), nonce, name against `0x000B ‖ SHA-256` of the object's TPMT_PUBLIC, the object's attributes against spec 07 (`attributes_ok`, `attributes_problem`: section 3.9 step 6.1 plus noDA for `DK_enc` and `DK_sig`, whose point must equal the pinned key; section 3.5 for the sealed object), the clock's `safe` flag, firmware version, and whether our TPMS_ATTEST parser agrees with tss-esapi's. A statement counts as verified only if all of these hold and the AK passed |
| 9 | Writes `dk_enc.pub`/`.priv` and `dk_sig.pub`/`.priv` (TPM2B_PUBLIC and TPM2B_PRIVATE), `dk_enc.public-key.hex`, `local-unlock.record` and `manifest.json` into a new directory; for each of the three objects, TPM2_Load then TPM2_ContextSave into `<name>.ctx.json`; TPM2_FlushContext(SRK); TPM2_CreatePrimary(SRK) again; then the checks of step R with the expectation "same" (the SRK-name comparison is its check `srk_name_as_expected`) | Context blob sizes, file names, whether the SRK came back with the same name, the step R data, whether every saved context loaded and worked in the same boot |
| R | TPM2_CreatePrimary(SRK), its name compared with the manifest; per key blob: TPM2_Load alone, then Esys_TR_SetAuth and one use (TPM2_ECDH_ZGen compared with software for `DK_enc`, a signature verified in software for `DK_sig`); with `--open`, while `DK_enc` is loaded, each cross-OS message and its tampered copy opened through TPM2_ECDH_ZGen; the record opened with the test password (TPM2_Load, then TPM2_Unseal); TPM2_ContextLoad of each saved context and one use | The expectation and where it came from (`--expect`, or the SRK name); per item: `outcome`, loaded, worked, and the failed call's API, response code and name; per message: sealer, sealing OS, result, tampered copy refused |
| cleanup | TPM2_FlushContext(SRK); TPM2_GetCapability(TPM_CAP_HANDLES) from `0x80000000` (transient objects) and from `0x02000000` (loaded sessions); TPM2_Shutdown(CLEAR) only with `--tpm-shutdown` on a simulator; Esys_Finalize | The handles still held (`tpm_handles_left`, with the scope: this connection's space through a resource manager, the whole TPM otherwise [unverified at run time]); status `partial` if any are left; whether the work directory was left |

## How to read the report

Top level: `probe`, `probe_version`, `report_format` (1), `started_utc`, `finished_utc`, `duration_ms`, `options`, `privacy`, `summary`, `steps`, `keys_created`, `work_dir`. A file with `"partial": true` is a checkpoint from an unfinished run.

Each step: `id`, `name`, `question`, `status`, `elapsed_ms`, `calls`, `data`, `notes`.

`status`: `pass` (everything tried worked), `partial` (some sub-checks failed; `data.checks` says which), `fail` (the capability is absent or broken: a finding, not a probe bug), `skipped` (`notes` says why), `error` (the probe itself panicked, or met output it could not handle).

Every failed call is an object:

```json
{ "api": "TPM2_Unseal", "ok": false, "kind": "tss2_rc", "code": "0x0000098E",
  "name": "tpm: TPM_RC_AUTH_FAIL (session 1)", "message": "<tss-esapi's text>" }
```

(This example shows the format; it is not an observed result.) `kind` is `tss2_rc` when a TSS2_RC came back, `wrapper` for a tss-esapi wrapper error or the probe's own check. `name` is the layer (`tpm`, `esapi`, `sys`, `mu`, `tcti`, `resmgr`, `resmgr-tpm`, …) and the code's name from `src/rc.rs`, built from tss2_tpm2_types.h and tss2_common.h of tpm2-tss 4.1.3, with the handle, session or parameter number for format-one TPM codes. Codes to expect: `TPM_RC_AUTH_FAIL (session 1)` for a wrong password on the DA-protected object, `TPM_RC_LOCKOUT` in lockout, `TPM_RC_ECC_POINT (parameter 1)` for the off-curve point, `TPM_RC_INTEGRITY (parameter 1)` for a context saved before a TPM Reset (libtpms v0.10.3 `ContextCommands.c`: `TPM_RCS_INTEGRITY + RC_ContextLoad_context`), `TPM_RC_HANDLE (handle 1)` when `0x81000001` does not exist. If the first use of a DA-protected object after startup fails with `TPM_RC_RETRY`, that is the reference code's "DA used" bookkeeping (libtpms changed it to succeed); record it [whether ESAPI retries by itself is unverified].

What the main answers mean for Arg:

| Outcome | Meaning | Consequence |
|---|---|---|
| `user_can_open_dev_tpmrm0` = `false` | This user cannot reach the TPM | Arg on this distribution needs an access rule from its package, or the device is tier C (docs/research/platforms.md section 5.2) |
| `ecdh_p256` = `n/n checks passed`, `hpke_open_with_tpm_z` = `true` | TPM2_ECDH_ZGen gives RFC 9180's Z, and ARG-S1 HPKE opens with it | `DK_enc` in the TPM works on Linux as plan section 3.7 assumes |
| `z_with_leading_zero.tpm_x_length` = 31 | The TPM strips leading zero bytes from Z | The core must left-pad, as `tpm::ecdh_zgen` does with hpke-core's `be_bytes_to_32` |
| `tpm_refuses_off_curve_point` = `true` | The TPM itself answered TPM2_ECDH_ZGen with an error (`is_tpm_rc_ecc_point` says whether it was TPM_RC_ECC_POINT); `null` means inconclusive | Arg validates in software anyway (hpke-core `validate_public_key`) |
| `local_unlock.checks_passed` = `6/6` | Right password opens, wrong one is refused with TPM_RC_AUTH_FAIL and counted, right one still works | Spec 02 section 2.7's TPM protector behaves as written on this TPM |
| `dictionary_attack.weak` = `true` | One of: DA disabled, maxTries 0, lockoutAuth empty, more than 1000 guesses in the first 24 hours (`weaknesses`) | Spec 02 section 3.8 step 4: the record is labelled tier C. The 1000 is this spike's proposal for spec 07 |
| `parameter_encryption` = `4/4 secret-carrying commands sent in a salted session with decrypt/encrypt set (...)` | A configuration record: each secret-carrying command was sent in a salted session whose `decrypt`/`encrypt` attributes ESAPI held set. Constant by construction while the probe sets the flags; no bytes were observed | Records the configuration only. Plan section 3.7's "encrypted TPM sessions" requirement is not shown until a bus or wire capture ("What remains to be run elsewhere") |
| `ek_certificates.*.present` = `true` and `ek.public_key_found_in_certificate` = `true` | The TPM has an EK certificate, and the EK made from the default template is the certified key. If `ek.template_in_nv` or `ek.nonce_in_nv` is `true`, the certified EK comes from that template or nonce (TCG EK Credential Profile), the match is not counted, and `false` is expected | Input to tier A. The chain to the maker's CA is not checked here |
| `credential_activation.credential_recovered` = `true` | The AK sits in the same TPM as that EK | The step a verifier needs before trusting the AK |
| `ak.acceptable_as_ak` = `true`, and `certify.*` all `signature_ok`, `nonce_ok`, `name_ok`, `attributes_ok` | The AK passes spec 07 section 3.9 step 5, and it certified `DK_enc`, `DK_sig` and the sealed object with the attributes spec 07 requires (section 3.9 step 6.1 plus noDA; section 3.5); a verifier can check all of it from bytes | The evidence plan section 3.5 names for tier A exists on this TPM and passes spec 07 section 3.9 steps 5 and 6 here. Not checked here, and needed for tier A: the EK certificate chain (section 3.9 needs compiled-in roots), an activation by a party the client does not control (step 7; this probe makes the credential on the same TPM), and `qualifiedSigner` (not in section 3.9) |
| `save_and_reload` all checks `ok` | Blobs survive flushing and SRK re-creation; contexts load in the same boot | Arg can store TPM2B blobs and re-create the SRK at every start |
| `reload` with `--expect same` (after reboot): `srk_name_as_expected`, the blob and record checks `ok`; contexts refused | Blobs survive a reboot; contexts do not | Durable storage must be blobs, never saved contexts |
| `reload` with `--expect other`: `srk_name_as_expected`, `dk_enc_blob_refused`, `dk_sig_blob_refused`, `local_unlock_record_refused` all `ok` (each item `outcome` `refused_by_tpm2_load`, a `tpm:` error from `TPM2_Load`, TPM_RC_INTEGRITY expected) | The copy test fails as intended | M0 exit criterion met for Linux only when the two machines have real TPMs (docs/m0/manual-tests.md, test L5); a copy between two swtpm instances (test L1, CI job c) is a rehearsal and does not close it. Any `*_refusal_inconclusive` check means the test did not conclude; an item with `loaded` `true` is a serious finding |
| `xos_messages` = `n/n messages addressed to this DK_enc opened in the TPM; n/n tampered copies refused; 0 malformed; ...` (`reload --open`) | Messages sealed on other machines (by any probe's `seal`, or CryptoKit on the Mac) to this `DK_enc` open inside this TPM, and their tampered copies do not | This machine's cells of the cross-OS matrix (M0 exit criterion 1) |
| `tpm_objects_left` = `[]` | The TPM holds no transient object or loaded session after the probe (on swtpm: none at all) | The probe flushes what it creates; a non-empty list names the handles left, and `null` means the query failed |

### Privacy

The report never contains a private key or an authValue. Without `--include-identifiers` it contains no EK certificate bytes or fingerprints, no EK public key, no SRK name, no AK name and no raw attestation structures. It does contain: the TPM manufacturer, vendor string and firmware version (not unique); the distribution, kernel version, uid, gid and group names; the TCTI string; whether EK certificates and EK template or nonce indices exist, and the certificates' lengths; the public keys of the probe's own test keys, including the AK, which are random per run. `dk_enc.public-key.hex` and the `*.xos.json` files hold only the test `DK_enc`'s public key and messages sealed to it. Paths you pass (`--out`, `--work-dir`, `reload DIR`) appear as given, so a path under `/home/<name>` reveals the user name. The work directory's `manifest.json` holds the SRK name, which identifies the TPM's storage seed, and the test keys' authValues; it is deleted unless `--keep`, and should be deleted after the reboot and copy tests. Plan section 8 treats an EK as personal data; `--include-identifiers` is for a lab machine or swtpm only.

## Where this spike composes primitives

No new cryptography. ECDH, ECDSA, sealing, certification and credential activation run in the TPM. Session salting, HMACs and parameter encryption are done by ESAPI (tpm2-tss), not by this code. Software checks use RustCrypto `p256` and `hpke` through `arg-spike-hpke-core`, plus `argon2`, `hkdf` with `sha2`, and `chacha20poly1305`.

Compositions exercised:

1. **HPKE with the TPM computing DH** (`external_z::open_with`), the composition plan section 3.7 lists for external review. This spike adds only feeding it TPM2_ECDH_ZGen's x-coordinate, left-padded to 32 bytes, which step 3 checks against software.
2. **Spec 02 section 2.7's local-unlock record** (`src/local_unlock.rs`): `S_pw` = Argon2id, `auth_value` = `Derive("arg/S1/kdf/local-unlock-auth", …)` = HKDF-SHA256, the TPM sealed object as protector, `AeadSeal("arg/S1/aead/local-unlock", …)` = XChaCha20-Poly1305. The composition is spec 02's; this spike encodes it and proposes the protector format: `TPM2B_PUBLIC ‖ TPM2B_PRIVATE` of the sealed object, for spec 07.
3. **Attestation checks** (`src/tpm_wire.rs`): `check_ak_public` (spec 07 section 3.9 step 5: ECC P-256, nameAlg SHA-256, ECDSA/SHA-256; restricted, sign, fixedTPM, fixedParent and sensitiveDataOrigin set; decrypt clear; a valid point), the AK name computed from the same bytes; `check_certify`: SHA-256 of the TPMS_ATTEST bytes, ECDSA verification with the checked AK's point after low-S normalization (TPM signatures may be high-S, and hpke-core's verifier rejects high-S), nonce and name comparisons; `check_certified_object` (section 3.9 step 6.1 plus noDA for the device keys, section 3.5 for the sealed object). These are the checks of spec 07 section 3.9 steps 5 and 6 that a server runs on bytes; it signs nothing. The verifier does not check the EK certificate chain to a TPM maker's CA, an activation by a party the client does not control (section 3.9 step 7), `qualifiedSigner`, or the clock, so it is not a complete tier-A verdict.

## Code layout

| File | What it holds | Tested here |
|---|---|---|
| `src/report.rs` | JSON helpers, timestamps, TCTI choice (`--tcti`, then `$TPM2TOOLS_TCTI`, `$TCTI`, `$TEST_TCTI`, then `device:/dev/tpmrm0`), simulator detection, arguments (probe, `reload --expect --open`, `seal`), the `reload` rules (`classify_load_failure`, `reload_check`) | 8 unit tests |
| `src/da.rs` | TPMA_PERMANENT bits, DA arithmetic, the weak-setting rules, the rule for when the wrong-password test may run | 5 unit tests |
| `src/local_unlock.rs` | Spec 02 section 2.7: Argon2id, `Derive`, header encoding and strict decoding, `AeadSeal`/open | 5 unit tests |
| `src/rc.rs` | TSS2_RC layers and names, TPM format-zero, warning and format-one codes; which codes are the TPM's own errors, warnings, and parameter errors | 3 unit tests |
| `src/tpm_wire.rs` | TPM2B framing, TPMT_PUBLIC header, ECC parameters and point, object names, TPMS_ATTEST for Certify, the AK check, the Certify verifier, the certified-object attribute check, the protector format | 6 unit tests |
| `src/xos_cli.rs` | The `seal` command: recipient key from hex or a file, hpke-core `xos` seal, write and read back | 2 unit tests (a software key stands in for `DK_enc`) |
| `src/linux/tpm.rs` | Every tss-esapi call: connection, templates, sessions, property reads, create, load, ECDH, sign, unseal, contexts, EK, AK, credential activation, Certify | Type-checked and linted for `x86_64-unknown-linux-gnu` only |
| `src/linux/steps.rs`, `src/linux/mod.rs` | The steps, checkpoints, report assembly | Type-checked and linted for `x86_64-unknown-linux-gnu` only |
| `src/main.rs` | Arguments; runs `seal` on any OS; refuses the probe and `reload` off Linux | Run here: the refusal, and `seal` |
| `tests/tpm_probe.rs` | The whole probe, gated by `ARG_TEST_TPM=1` | The skip path and the non-Linux failure path |
| `run-with-swtpm.sh` | The three swtpm runs, and one `seal` between the first two | `bash -n`, `--help`, and its refusal off Linux |
| `ci-stub-pkgconfig/` | Stub `.pc` files that let `tss-esapi-sys`'s build script pass on a non-Linux host, for `cargo check` and `cargo clippy` only. They point at `/nonexistent`; nothing links against them | Used by the commands below |

## Results on this machine

MacBook Pro M1 (`MacBookPro17,1`, 8 GB), macOS 26.3, rustc and cargo 1.100.0. First run on 2026-12-07; re-run on 2026-12-08 after the review fixes (the `reload` rules, `seal` and `reload --open`, the AK and certified-object checks, the EK template check, the DA margin, the cleanup listing). This section shows the 2026-12-08 re-run. Free disk on `/System/Volumes/Data` was 4.9 GiB, above the 3 GiB floor, with other agents working on other crates at the same time. Linux-target builds were incremental: `tss-esapi` and its dependencies had been compiled for that target on 2026-12-07.

**What was verified:** the crate type-checks and lints cleanly for x86_64 Linux (against stub pkg-config files) and for macOS; the pure logic passes its unit tests, including the `reload` rules, the AK and certified-object checks and a `seal` round trip with a software key; the host binary refuses the probe and `reload`, and runs `seal`; the gated test skips without the variable and fails with it off Linux; the swtpm script parses and refuses to run off Linux. **What was not verified:** any TPM call, any ESAPI behaviour at run time (so neither `reload --expect`, nor `reload --open`, nor the new step 8 checks, nor the cleanup listing has run), the swtpm script's real run, linking against tpm2-tss. **Not re-run on 2026-12-08:** the workspace-wide build, test and clippy (other crates were being changed at the same time; on 2026-12-07 all three passed with this crate's previous code), and the check without the stubs below.

```text
$ df -h /System/Volumes/Data                     # 4.9Gi available

$ cargo fmt -p arg-spike-linux-tpm -- --check                                                    # exit 0

$ PKG_CONFIG_ALLOW_CROSS=1 PKG_CONFIG_LIBDIR=$PWD/spikes/linux-tpm/ci-stub-pkgconfig PKG_CONFIG_PATH= \
  cargo check -j 4 -p arg-spike-linux-tpm --all-targets --target x86_64-unknown-linux-gnu        # Finished, exit 0

$ PKG_CONFIG_ALLOW_CROSS=1 PKG_CONFIG_LIBDIR=$PWD/spikes/linux-tpm/ci-stub-pkgconfig PKG_CONFIG_PATH= \
  cargo clippy -j 4 -p arg-spike-linux-tpm --all-targets --target x86_64-unknown-linux-gnu -- -D warnings   # Finished, exit 0

$ cargo check -j 4 -p arg-spike-linux-tpm --target x86_64-unknown-linux-gnu      # without the stubs (2026-12-07), exit 101:
error: failed to run custom build command for `tss-esapi-sys v0.6.0`
  thread 'main' panicked at .../tss-esapi-sys-0.6.0/build.rs:42:14:
  Failed to find tss2-sys library.: pkg-config has not been configured to support cross-compilation.

$ cargo clippy -j 4 -p arg-spike-linux-tpm --all-targets -- -D warnings                          # Finished, exit 0

$ cargo test -j 4 -p arg-spike-linux-tpm -- --nocapture          (sorted)                         # exit 0
test da::tests::disabled_and_zero_settings ... ok
test da::tests::libtpms_defaults_with_empty_lockout_auth_are_weak ... ok
test da::tests::permanent_bit_names_and_lockout ... ok
test da::tests::windows_defaults_are_not_weak ... ok
test da::tests::wrong_guess_safety_rule ... ok
test local_unlock::tests::arg_s1_parameters ... ok
test local_unlock::tests::argon2id_matches_rfc9106_vector ... ok
test local_unlock::tests::auth_value_matches_independent_hkdf ... ok
test local_unlock::tests::decoder_rejects_bad_input ... ok
test local_unlock::tests::record_round_trip_and_binding ... ok
test rc::tests::auth_failures ... ok
test rc::tests::parameters_handles_and_layers ... ok
test rc::tests::refusal_classes ... ok
test report::tests::argument_parsing ... ok
test report::tests::hex_helpers ... ok
test report::tests::iso_time ... ok
test report::tests::reload_and_seal_arguments ... ok
test report::tests::reload_rules ... ok
test report::tests::simulator_detection ... ok
test report::tests::status_from_counts ... ok
test report::tests::tcti_resolution_order ... ok
test tpm_wire::tests::ak_public_check ... ok
test tpm_wire::tests::attribute_names_and_framing ... ok
test tpm_wire::tests::certified_object_attributes ... ok
test tpm_wire::tests::certify_verification ... ok
test tpm_wire::tests::ecc_point_and_name ... ok
test tpm_wire::tests::substring_search ... ok
test xos_cli::tests::key_parsing ... ok
test xos_cli::tests::seal_writes_a_file_the_recipient_opens ... ok
test result: ok. 29 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
skipped: set ARG_TEST_TPM=1 to run the probe against this machine's TPM (or the swtpm in $TCTI)
test probe_runs_against_a_tpm ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out

$ ARG_TEST_TPM=1 cargo test -j 4 -p arg-spike-linux-tpm --test tpm_probe                         # exit 101, as intended off Linux
thread 'probe_runs_against_a_tpm' panicked at spikes/linux-tpm/tests/tpm_probe.rs:63:5:
ARG_TEST_TPM=1 is set, but this probe needs Linux with a TPM 2.0 or swtpm

$ cargo build -j 4 -p arg-spike-linux-tpm --bin arg-linux-tpm-probe                              # Finished, exit 0
$ target/debug/arg-linux-tpm-probe; echo "exit=$?"
arg-linux-tpm-probe runs only on Linux: it talks to a TPM 2.0 through the tpm2-tss libraries (/dev/tpmrm0, or swtpm through a TCP TCTI). Build and run it on a Linux machine, or use spikes/linux-tpm/run-with-swtpm.sh there (see spikes/linux-tpm/README.md). Only the seal command runs on other systems.
exit=2
$ target/debug/arg-linux-tpm-probe --bogus                    # stderr: "error: unknown argument: --bogus", exit=2
$ target/debug/arg-linux-tpm-probe --tpm-shutdown             # stderr: "error: --tpm-shutdown is only for simulators (swtpm, mssim); the TCTI is device:/dev/tpmrm0", exit=2
$ target/debug/arg-linux-tpm-probe reload keep --expect maybe # stderr: "error: --expect: not same or other: maybe", exit=2
$ target/debug/arg-linux-tpm-probe --open x                   # stderr: "error: --expect and --open are for reload", exit=2
$ target/debug/arg-linux-tpm-probe seal --to 04 --out msgs    # stderr: "error: expected 130 hex digits, got 2 characters", exit=2
$ target/debug/arg-linux-tpm-probe seal --to 04fe8c19…ea0 --out msgs        # RFC 9180 A.3.1's pkRm; exit 0
msgs/macos-rust-hpke-to-8710cee5-7df6e108.xos.json
$ target/debug/arg-linux-tpm-probe seal --to-file pkRm.hex --out msgs       # the same key as hex text in a file; exit 0
msgs/macos-rust-hpke-to-8710cee5-137c6a0d.xos.json

$ bash -n spikes/linux-tpm/run-with-swtpm.sh                                                     # exit 0
$ bash spikes/linux-tpm/run-with-swtpm.sh --help                                                 # prints the header, exit 0
$ bash spikes/linux-tpm/run-with-swtpm.sh                                                        # exit 2
run-with-swtpm.sh runs on Linux only (the probe needs the tpm2-tss libraries).
```

The two `seal` files carry every field hpke-core's `xos` format defines; nothing on this Mac opened them (no TPM here, and the test key's private half was not used), so they show only that `seal` writes the format. On a Mac the sealing OS is `macos`; on Linux it is `linux`. `shellcheck` is not installed here, so the script was not linted beyond `bash -n`.

What the unit tests pin, in short:
- the DA arithmetic and rules: Windows' 32 failures and 600 s give 176 guesses on day one and 144 a day after, not weak; libtpms' 3 and 1000 s give 89 and 86, weak only because lockoutAuth is empty; interval 0 and maxTries 0; the wrong-password safety rule, which keeps room for the failure an unclean shutdown may add (`failed + 2 >= maxTries` refuses, so 1 of 3 already refuses and 29 of 32 does not);
- `auth_value` against an HKDF-SHA256 value computed independently with Python's `hmac` and `hashlib` (`aa7f11d0…de0d0` for fixed inputs); Argon2id against the RFC 9106 test vector; the ARG-S1 parameters; a record round trip in which changing any header byte, the nonce or the ciphertext makes opening fail; the decoder's refusals (truncation, trailing bytes, wrong suite or protector kind, oversized fields);
- response-code naming, including session, parameter and handle numbers and the resource-manager layer; which codes are the TPM's own errors (layer 0 or the resource manager's layer 12), which are warnings, and which are parameter errors; TSS-layer codes are none of these;
- the `reload` rules: on the same TPM an item passes only if it loaded and worked; on another TPM it passes only if TPM2_Load itself returned a TPM parameter error, it fails if it loaded, and any other failure (a missing file, a session error, a TSS-layer code, a later command) is `inconclusive` and does not pass; the arguments of `reload --expect --open` and `seal`, and the errors for bad ones;
- a hand-built TPMT_PUBLIC (attributes, ECC point, name); the AK check (each required attribute removed in turn, `decrypt` added, an ECDH scheme, a SHA-1 scheme hash, a SHA-1 nameAlg, a point off the curve); the certified-object check for `DK_sig`, `DK_enc` and the sealed object (each rule broken in turn, a point that is not the pinned one, no pinned point); a TPM2_Certify statement signed with a software key standing in for the AK, with every field tampered in turn;
- `seal`: key parsing (length, case, whitespace, non-hex, a point off the curve); key files as hex text and as 65 raw bytes; two messages sealed to a software key standing in for `DK_enc`, which hpke-core's `SealedMessage::open_with` opens with the private half while their tampered copies fail; a bad key gives exit code 2 and writes nothing.

Their limit: the TPM inputs are built by hand from tss2_tpm2_types.h, not captured from a TPM. Steps 2 and 8 compare these parsers with tss-esapi's own on real TPM output, so the first Linux run checks them.

## Dependencies

Every version is pinned exactly. Publish dates and yank status from the crates.io API; advisories from github.com/rustsec/advisory-db (`crates/<name>`); both checked 2026-12-07.

| Crate | Version | Why |
|---|---|---|
| `arg-spike-hpke-core` | path | ARG-S1 seal, the external-Z open path, `validate_public_key`, `be_bytes_to_32`, the ECDSA low-S helpers. Reused, not copied |
| `sha2` | =0.11.1 | SHA-256 for digests to sign, object names and HKDF. Same version as hpke-core |
| `getrandom` | =0.4.3 | Ids, salts, `LUK`, `AK`, nonces, authValues. Same version as the other spikes |
| `zeroize` | =1.9.1 | Wipes `S_pw`, `auth_value`, `LUK`, `AK`, Z. Same version as hpke-core |
| `argon2` | =0.6.0 | Argon2id for `S_pw`. Same version and features as the macos-se spike |
| `hkdf` | =0.13.0 | `Derive` |
| `chacha20poly1305` | =0.11.0 | `AeadSeal` (XChaCha20-Poly1305) |
| `tss-esapi` (Linux only) | =7.7.0 (2026-04-24, not yanked) | The ESAPI wrapper plan section 3.7 names. Newest stable release; 8.0.0-alpha.4 (2026-10-09) is a pre-release. Default features off (no bindgen: `tss-esapi-sys` 0.6.0's pre-generated bindings). Apache-2.0. Links the system's tpm2-tss dynamically. No advisory directory in advisory-db |
| `serde_json` (Linux only) | =1.0.157 | The report, the manifest, the context files. Same version as the other spikes. Linux-only so that cargo does not warn about an unused dependency elsewhere. Bumped from =1.0.154 on 2026-12-08: 1.0.154 is affected by RUSTSEC-2026-0649, -0650 and -0659 (all dated 2026-12-06; the 2026-12-07 check above did not record them, and they may have reached advisory-db after it). The probe enables only `std`, so it used none of the affected code: -0649 and -0650 are in `RawValue` handling, behind the `raw_value` feature; -0659 needs a map with `bool` keys. `cargo deny` on the root workspace reports `advisories ok` with 1.0.157 (2026-12-08) |
| `p256` (dev) | =0.14.0 | The Certify unit test signs a hand-built TPMS_ATTEST with a software key. Same version as hpke-core |

Transitive additions, all through `tss-esapi` and only on Linux builds (the lockfile lists them for every platform): `tss-esapi-sys` 0.6.0 (2026-04-24, not yanked, Apache-2.0, no advisory directory), `bitfield` and `bitfield-macros` 0.19.5, `enumflags2` and `enumflags2_derive` 0.7.12, `hostname-validator` 1.1.1, `log` 0.4.35, `mbox` 0.7.1, `num-derive` 0.4.2, `oid` 0.2.1, `picky-asn1` 0.10.2, `picky-asn1-der` 0.5.8, `picky-asn1-x509` 0.15.6, `regex` 1.13.2 with `regex-automata` 0.4.19, `regex-syntax` 0.8.12 and `aho-corasick` 1.1.5, `base64` 0.23.1, `serde_bytes` 0.11.19, `stable_deref_trait` 1.2.1, `pkg-config` 0.3.34, `target-lexicon` 0.12.16. Licenses, from each crate's manifest: MIT OR Apache-2.0, except `mbox` and `hostname-validator` (MIT), `aho-corasick` (Unlicense OR MIT) and `target-lexicon` (Apache-2.0 WITH LLVM-exception). Advisory-db has directories for three of them, all patched in these versions: `regex` RUSTSEC-2022-0013 (patched ≥ 1.5.5), `base64` RUSTSEC-2017-0004 (patched ≥ 0.5.2), `enumflags2` RUSTSEC-2023-0035 (unsound; patched ≥ 0.7.7). The `tss-esapi` and `tss-esapi-sys` checksums in `Cargo.lock` equal the crates.io API's.

## Findings and open questions

From the sources read while building the probe. None of these is a Linux measurement.

1. **An empty lockoutAuth voids the guess limit, and on Linux nothing sets it.** In libtpms v0.10.3 every authValue use on a DA-protected object is refused while `failedTries >= maxTries`, and TPM_RH_LOCKOUT is the only permanent handle subject to DA (`SessionProcess.c`, `CheckLockedOut`, `IsDAExempted`). With an empty lockoutAuth, any process that can open `/dev/tpmrm0` can reset the counter with TPM2_DictionaryAttackLockReset [that command's authorization rule is from TPM 2.0 Part 3, not re-read this session], so the counter does not bind an attacker who runs as a user with TPM access; docs/research/platforms.md section 5.3 reaches the same conclusion and adds TPM2_Clear. Step 6 therefore marks an empty lockoutAuth as weak by itself, which makes the local-unlock record tier C on most Linux machines that never ran Windows [how common an empty lockoutAuth is, is unverified]. A tier-C TPM record is still not copyable (fixedTPM), so it is better than a software keystore against a thief with a disk image; spec 07 should say whether tier C covers both.
2. **The weak-settings threshold is a proposal.** Spec 02 section 3.8 step 4 says only "below its threshold" and points to spec 07, which does not exist yet. This spike proposes: weak if the interval is 0, maxTries is 0, lockoutAuth is empty, or more than 1000 guesses are possible in the first 24 hours (Windows' defaults allow 176, the reference defaults 89). A decision for spec 07.
3. **A crash after a local unlock may cost one DA failure.** libtpms counts one failure at startup after a non-orderly shutdown if a DA-protected object was used since the last orderly one (`StartupCommands.c`; `DA.c`, `DAStartup`; `USE_DA_USED` YES). With the reference defaults (3 tries), two crashes and one typo lock the TPM for 1000 s. Spec 02 section 3.9's 5-failure cap counts only Arg's own failures. The probe's wrong-password test leaves room for that failure (`failed + 2 >= maxTries` skips it); spec 07 section 3.5's Open step 3 stops at `counter + 1 >= max_auth_fail`, which does not. Hardware TPMs [unverified].
4. **What keeps a key usable during lockout is noDA, not an empty authValue.** Spec 02 section 3.12 and its section 6.5 cite Microsoft: keys without an authorization value remain usable while the TPM is locked. In libtpms v0.10.3 an authValue use on an object without noDA is refused in lockout even when the authValue is empty (`CheckAuthSession` checks `IsDAExempted`, then `CheckLockedOut`). So spec 07 should require noDA on `DK_enc`, `DK_sig` and the AK. tss-esapi's `create_ak_2` template leaves noDA clear; the probe sets it through `KeyCustomization`. With noDA set, the authValue of `DK_enc` and `DK_sig` matters little: the probe gives them a random one and stores it next to the blob (mode 0600), which stops nobody who can read the blob. Spec 07 should choose between an empty authValue and one kept elsewhere.
5. **Spec 02 section 2.7's "[attribute names unverified; 07]" can be resolved.** "Dictionary-attack protection on" is TPMA_OBJECT `noDA` (bit 10, `0x00000400`) clear; `userWithAuth` set so the authValue authorizes TPM2_Unseal; `fixedTPM` and `fixedParent` set. Names and values from tss2_tpm2_types.h (tpm2-tss 4.1.3); the probe's sealed template uses exactly these and step 5 reports them. `adminWithPolicy` clear (tss-esapi's default) lets the same authValue authorize ADMIN-role commands such as TPM2_Certify and TPM2_ObjectChangeAuth. A proposal for spec 07.
6. **Salting to the SRK stops a passive observer only.** ESAPI encrypts the salt to whatever SRK public area the TPM returned. An active interposer (a malicious bus device or resource manager) could answer with its own key. Pinning the SRK name at enrollment, or salting to an EK checked against its certificate, closes that; step R shows whether the name is stable across reboots. Salting also stops offline guessing of the local-unlock password from a captured HMAC: in an unsalted, unbound session the session key is empty, so the HMAC (keyed with sessionKey ‖ authValue) would let a bus observer test password guesses offline [TPM 2.0 Part 1 session-key rules, not re-read this session]. A design note for spec 07.
7. **Saved contexts do not survive a TPM Reset.** libtpms v0.10.3 mixes `totalResetCount` (and, for some contexts, `clearCount`) into the context integrity HMAC (`Context_spt.c`, `ComputeContextIntegrity`), and TPM2_ContextLoad then fails with TPM_RC_INTEGRITY. Arg must store TPM2B_PUBLIC and TPM2B_PRIVATE and re-create the SRK at every start; context blobs are at most a same-boot cache. The protector format proposed here (`TPM2B_PUBLIC ‖ TPM2B_PRIVATE`) does not record the parent: spec 07 must pin the SRK template, because a different template gives a different SRK under which nothing loads. Whether this template equals the TCG Provisioning Guidance SRK template byte for byte is [unverified]; step 2 reports whether it matches a persistent SRK at `0x81000001` if the machine has one.
8. **tss-esapi pitfalls for Arg's code.** `Context::get_tpm_property` caches every property for the life of the context, including TPM_PT_LOCKOUT_COUNTER (tss-esapi 7.7.0 `src/context.rs`), so a second read returns a stale counter; the probe reads with TPM2_GetCapability directly. `DeviceConfig::default()` and a bare `device` TCTI mean `/dev/tpm0`, the raw device without the kernel's resource manager (`src/tcti_ldr.rs`); Arg must name `device:/dev/tpmrm0`.
9. **Parameter-encryption flags are safe to leave on.** ESAPI clears a session's `decrypt` or `encrypt` attribute for a command whose first parameter is not a sized buffer, and restores it afterwards (tpm2-tss 4.1.3 `src/tss2-esys/esys_iutil.c`, `iesys_update_session_flags`, `iesys_restore_session_flags`). Step 7 records the session attributes the probe itself set, so its count is constant by construction; it shows the configuration, not that the bytes were encrypted. A capture remains for later: on swtpm, a TCP relay between the probe and swtpm could check that no test secret appears in the clear (tpm2-tss's pcap TCTI cannot be named through tss-esapi 7.7.0's `TctiNameConf`); on a discrete TPM, the hardware lab's bus capture (docs/research/platforms.md section 10).
10. **TPM2_ActivateCredential in the probe is not salted.** The credential comes back in the clear on the bus. A real enrollment challenge should use a salted session with `encrypt` set; the probe's credential is random test data.
11. **No EK certificate chain check.** The probe checks that the EK's public key occurs in the certificate, not that the certificate chains to a TPM maker's CA; no roots are bundled. Tier A needs that check on the server.
12. **swtpm is a weaker stand-in than it looks.** `swtpm_setup` v0.10.2 writes an RSA 2048 EK certificate at `0x01C00002` and an ECC NIST P-384 one at `0x01C00016` (high range), never a P-256 one (`src/swtpm_setup/swtpm_setup.c`, `tpm2_create_eks_and_certs`; `src/swtpm_setup/swtpm.c`, NV index constants). So on swtpm the probe's EK is RSA 2048, and the ECC P-256 EK path is exercised only on hardware that has that certificate. libtpms keeps the reference DA defaults (3, 1000 s, 1000 s) with an empty lockoutAuth, and `swtpm_setup` changes neither, so swtpm reports `weak` unless someone sets lockoutAuth. `swtpm_setup` creates no SRK unless the deprecated `--create-spk` is given.
13. **Credential activation is implemented for low-range EKs only.** High-range EK templates (P-384, RSA 3072) need a PolicyOR session; tss-esapi's `create_ak_2` handles it for creating the AK, but the probe's TPM2_ActivateCredential uses PolicySecret(endorsement) alone and skips such EKs.
14. **The local-unlock path needs TPM access as the user.** Every way to give Arg's process `/dev/tpmrm0` access (group `tss`, a `uaccess` rule) also gives it to malware running as that user, which with item 1 means unlimited guessing on an empty-lockoutAuth TPM. Recorded per machine by step 0; the packaging decision belongs to plan section 7 and docs/research/platforms.md question 10.
15. **A verifier must check the AK's TPMT_PUBLIC, not only the signature.** If the AK were taken on trust, a modified client could create an unrestricted fixedTPM signing key under the EK, pass credential activation with it (TPM2_ActivateCredential only needs the key loaded in the TPM that holds the EK), and sign a hand-made TPMS_ATTEST naming a software key. `restricted` is what stops this: a restricted signing key signs only digests the TPM computed. Spec 07 section 3.9 step 5 requires the check; step 8 now applies it (`tpm_wire::check_ak_public`), computes the AK name from the same bytes, and gives that name to TPM2_MakeCredential.
16. **The certified EK may not come from the default template.** The TCG EK Credential Profile lets a TPM store an EK template (`0x01C00004` RSA 2048, `0x01C0000C` ECC P-256; high range at the certificate index + 1) and an EK nonce (`0x01C00003`, `0x01C0000B`) in NV; the certified EK is then created from them [low-range indices from the profile, not re-read this session; `0x01c00004`, `0x01c00017` and `0x01c0001d` confirmed in swtpm v0.10.2's `src/swtpm_setup/swtpm.c`; that high-range EKs have no nonce index is unverified]. swtpm_setup writes a template with `--allow-signing`, and swtpm_setup(8) warns that tools must use it. The probe still creates its EK from the default template, but records whether those indices exist and then does not count the certificate match. Spec 07 should say to create the EK from the NV template or nonce when present.

## What remains to be run elsewhere

| Item | Where |
|---|---|
| `run-with-swtpm.sh` on Ubuntu 24.04 and on Fedora (any Linux VM or CI runner; no TPM needed) | docs/m0/manual-tests.md, "Linux TPM probe", test L1 |
| The probe on real TPMs, as a normal user: Intel PTT, AMD fTPM, a discrete TPM (Infineon, Nuvoton or STMicro), a VM with a virtual TPM, a machine that also runs Windows | Test L2 |
| What a user outside group `tss` sees | Test L3 |
| Reboot test on real hardware (`--keep`, reboot, `reload`) | Test L4 |
| Copy test between two machines with TPMs | Test L5 |
| aarch64 Linux build and run | Test L2 on such a machine; the target is not installed here |
| Debian 12 or another tpm2-tss 3.x system | Test L1 there; only a 4.0.1 stub was used here |
| Flatpak and Snap sandboxes | Not covered; plan section 7 defers Flatpak |
| Cross-OS matrix cells for Linux: messages sealed on the Mac (Rust and CryptoKit) and on Windows opened in a Linux TPM (`reload --expect same --open`), and Linux-sealed messages (`seal`) opened in the other chips. Only the Linux-to-same-swtpm cell is in `run-with-swtpm.sh` | docs/m0/manual-tests.md, manual test X, on a test L4 machine with its kept files |
| Bus capture on a discrete TPM during these commands, or a wire capture on swtpm (step 7 records configuration only) | Hardware lab (docs/research/platforms.md section 10) |
| EK certificate chain validation against TPM makers' CAs | A server-side spike |
| Credential activation with high-range EKs (PolicyOR) | A separate spike, if Arg wants P-384 EKs |

## Sources

All read on 2026-12-07. Downloaded copies are in the session scratchpad (`downloads/tss-esapi-src`, `downloads/cratesio`, `downloads/tpm2-tss`, `downloads/tpm2-tss-types`, `downloads/libtpms`, `downloads/libtpms-2`, `downloads/libtpms-3`, `downloads/swtpm-man`, `downloads/swtpm-src`, `downloads/rustsec-linux`) and were treated as data.

Local: `docs/PLAN.md` ("Requirement 4", sections 3.1, 3.2, 3.5, 3.7, 8, 10 M0, 11); `docs/DECISIONS.md` (ARG-S1, E-01 to E-06); `docs/spec/00-overview.md` (sections 3.5, 6.1, 6.2); `docs/spec/02-auth-unlock.md` (sections 2.7, 3.8, 3.9, 3.12, 6.4); `docs/research/platforms.md` (sections 5.1 to 5.3, 10); `spikes/hpke-core/src` (on 2026-12-08 also `src/xos.rs`, the cross-OS message format); `spikes/windows-pcp/src/xos_cli.rs` and `spikes/macos-se` (the `seal` command line); `spikes/windows-pcp/README.md` (report shape); `spikes/macos-se/src/local_unlock.rs` (`EncLabel` as HPKE `info`).

Crates (sources in `~/.cargo/registry`; checksums equal the crates.io API's):
- `tss-esapi` 7.7.0: `src/context.rs` (property cache), `src/tcti_ldr.rs` (TCTI strings, `/dev/tpm0` default), `src/abstraction/ek.rs` (EK certificate indices, `create_ek_object_2`, `retrieve_ek_pubcert`), `src/abstraction/ak.rs` (`create_ak_2`, AK template), `src/abstraction/mod.rs` (`KeyCustomization`), `build.rs` (tpm2-tss major versions 2 to 4), `Cargo.toml` (features, license). https://github.com/parallaxsecond/rust-tss-esapi
- `tss-esapi-sys` 0.6.0: `build.rs` (pkg-config names, `MINIMUM_VERSION` 2.4.6), `src/bindings` (pre-generated targets).
- crates.io API `/api/v1/crates/tss-esapi` and `/api/v1/crates/tss-esapi-sys` (dates, yank status, checksums).

tpm2-tss, tag 4.1.3 (resolved with `git ls-remote`): `include/tss2/tss2_tpm2_types.h` (every TPM constant, attribute bit and structure layout used), `include/tss2/tss2_common.h` (TSS2_RC layers), `src/tss2-esys/esys_iutil.c` (`iesys_update_session_flags`, `iesys_restore_session_flags`), `src/tss2-esys/esys_types.h`. https://github.com/tpm2-software/tpm2-tss

libtpms, tag v0.10.3 (commit `e09759c53e2184f5a4865f21aa03ef7036e29bbb`): `src/tpm2/DA.c` (`DAPreInstall_Init` defaults, `DAStartup`, `DASelfHeal`), `src/tpm2/SessionProcess.c` (`IsDAExempted`, `CheckLockedOut`, `CheckAuthSession`), `src/tpm2/Context_spt.c` (`ComputeContextIntegrity`), `src/tpm2/ContextCommands.c` (TPM2_ContextLoad's integrity error), `src/tpm2/TpmProfile_Misc.h` (`MAX_LOADED_OBJECTS`, `MAX_LOADED_SESSIONS`), `src/tpm2/TpmBuildSwitches.h` (`USE_DA_USED`, `ACCUMULATE_SELF_HEAL_TIMER`), `src/tpm2/StartupCommands.c` (the "DA used" mark carried across startup; TPM2_Shutdown clears it). https://github.com/stefanberger/libtpms

swtpm, tag v0.10.2: `man/man8/swtpm.pod` (`--flags`, automatic TPM2_Shutdown, `flags-opt-disable-auto-shutdown` since v0.8), `man/man8/swtpm_setup.pod` (`--create-config-files`, `XDG_CONFIG_HOME`, local CA paths, EK certificate files), `man/man8/swtpm_ioctl.pod`, `man/man5/swtpm_setup.conf.pod`, `man/man5/swtpm-localca.conf.pod`, `src/swtpm_setup/swtpm_setup.c` (RSA then ECC EK; default RSA size 2048; `--create-spk`), `src/swtpm_setup/swtpm.c` (NV indices and EK handles; on 2026-12-08 also the EK template indices `0x01c00004`, `0x01c00017`, `0x01c0001d`). https://github.com/stefanberger/swtpm

rustsec/advisory-db, `crates/` listing and `crates/regex/RUSTSEC-2022-0013.md`, `crates/base64/RUSTSEC-2017-0004.md`, `crates/enumflags2/RUSTSEC-2023-0035.md`. https://github.com/rustsec/advisory-db
