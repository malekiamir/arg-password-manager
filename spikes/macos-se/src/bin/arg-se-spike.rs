//! `arg-se-spike`: command-line driver for the macOS Secure Enclave spike.
//!
//! Used by test 5 (a fresh process opens state written by another process), by the manual tests
//! in docs/m0/manual-tests.md (Touch ID, copy to another Mac, the cross-OS seal-and-open
//! matrix), and for the timings. Run with no arguments for usage.

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("arg-se-spike runs only on macOS");
    std::process::exit(2);
}

#[cfg(target_os = "macos")]
fn main() {
    std::process::exit(macos::main());
}

#[cfg(target_os = "macos")]
mod macos {
    use std::collections::{HashMap, HashSet};
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    use arg_spike_macos_se::se::{self, Access, Interaction};
    use arg_spike_macos_se::{hex, local_unlock, state};

    const USAGE: &str = "\
usage:
  arg-se-spike info
  arg-se-spike make-state <dir> --password <pw>
  arg-se-spike check-state <dir> --password <pw>
  arg-se-spike touchid-create <dir> --password <pw> [--biometry-current-set]
  arg-se-spike touchid-unlock <dir> --password <pw> [--non-interactive] [--external-z]
  arg-se-spike touchid-load <dir> [--non-interactive]
  arg-se-spike touchid-strip-acl <src-dir> <dst-dir>
  arg-se-spike seal (--to <130 hex digits> | --to-file <path>) --out <dir>
  arg-se-spike open-xos <state-dir> <message-dir>
  arg-se-spike bench-argon2 [--runs <n>]
  arg-se-spike bench-se [--runs <n>]

make-state creates DK_enc, DK_sig and LK without access control and prints DK_enc's public key.
check-state exits 0 when every chip operation and control check passes, 1 otherwise.
touchid-create makes LK with [.privateKeyUsage, .userPresence], or with
  [.privateKeyUsage, .biometryCurrentSet] when --biometry-current-set is given. Creating either
  has not prompted on the M1 (test t8).
touchid-unlock prompts for Touch ID (or the login password under .userPresence) unless
  --non-interactive is given. It opens the SE layer with CryptoKit HPKE.Recipient, or with SE raw
  Z and hpke-core's external-Z path when --external-z is given.
touchid-load only loads lk.blob into the SE and compares its public key with lk.pub; it uses no
  private key. It passes an LAContext that may prompt, or one with interactionNotAllowed when
  --non-interactive is given.
touchid-strip-acl copies a touchid-create state with LK's access-control list replaced by that
  of a key without access control (manual test C). It never prompts.
seal writes two hpke-core cross-OS sealed-message files (*.xos.json) to the given P-256 public
  key, one sealed by the Rust hpke crate and one by CryptoKit's HPKE.Sender. --to-file takes 65
  raw bytes (such as make-state's dk_enc.pub) or a text file with 130 hex digits. No SE key used.
open-xos opens, inside this Mac's SE, every *.xos.json in <message-dir> addressed to the DK_enc
  of the make-state directory <state-dir>; files for other keys are listed and skipped. It exits
  0 only if at least one file was addressed to this key, every such file opened on both paths,
  every tampered copy was refused, and no file was malformed.";

    /// Parsed command line after the command name: positional arguments, `--flag value` pairs
    /// and bare `--flag`s. Unknown flags are an error, so a mistyped flag cannot silently select
    /// a different path in a manual test.
    struct Args {
        positional: Vec<String>,
        values: HashMap<String, String>,
        flags: HashSet<String>,
    }

    impl Args {
        fn parse(raw: &[String], value_flags: &[&str], bool_flags: &[&str]) -> Option<Self> {
            let mut args = Args {
                positional: Vec::new(),
                values: HashMap::new(),
                flags: HashSet::new(),
            };
            let mut it = raw.iter();
            while let Some(arg) = it.next() {
                if value_flags.contains(&arg.as_str()) {
                    let value = it.next()?;
                    if args.values.insert(arg.clone(), value.clone()).is_some() {
                        eprintln!("{arg} given twice");
                        return None;
                    }
                } else if bool_flags.contains(&arg.as_str()) {
                    args.flags.insert(arg.clone());
                } else if arg.starts_with("--") {
                    eprintln!("unknown option {arg}");
                    return None;
                } else {
                    args.positional.push(arg.clone());
                }
            }
            Some(args)
        }

        fn value(&self, name: &str) -> Option<&str> {
            self.values.get(name).map(String::as_str)
        }

        fn flag(&self, name: &str) -> bool {
            self.flags.contains(name)
        }

        fn password(&self) -> Option<Vec<u8>> {
            self.value("--password").map(|p| p.as_bytes().to_vec())
        }
    }

    fn usage() -> i32 {
        eprintln!("{USAGE}");
        2
    }

    fn interaction(args: &Args) -> Interaction {
        if args.flag("--non-interactive") {
            Interaction::NonInteractive
        } else {
            Interaction::MayPrompt
        }
    }

    pub fn main() -> i32 {
        let all: Vec<String> = std::env::args().skip(1).collect();
        let Some(command) = all.first() else {
            return usage();
        };
        let rest = &all[1..];
        let (value_flags, bool_flags): (&[&str], &[&str]) = match command.as_str() {
            "info" => (&[], &[]),
            "make-state" | "check-state" => (&["--password"], &[]),
            "touchid-create" => (&["--password"], &["--biometry-current-set"]),
            "touchid-unlock" => (&["--password"], &["--non-interactive", "--external-z"]),
            "touchid-load" => (&[], &["--non-interactive"]),
            "touchid-strip-acl" | "open-xos" => (&[], &[]),
            "seal" => (&["--to", "--to-file", "--out"], &[]),
            "bench-argon2" | "bench-se" => (&["--runs"], &[]),
            _ => return usage(),
        };
        let Some(args) = Args::parse(rest, value_flags, bool_flags) else {
            return usage();
        };
        let pos = |n: usize| args.positional.get(n).map(PathBuf::from);
        let positional_count = args.positional.len();
        match command.as_str() {
            "info" if positional_count == 0 => info(),
            "bench-argon2" | "bench-se" if positional_count == 0 => {
                let runs = match args.value("--runs").map(str::parse::<usize>) {
                    None => {
                        if command == "bench-se" {
                            50
                        } else {
                            5
                        }
                    }
                    Some(Ok(n)) => n.max(1),
                    Some(Err(_)) => return usage(),
                };
                if command == "bench-se" {
                    bench_se(runs)
                } else {
                    bench_argon2(runs)
                }
            }
            "touchid-strip-acl" if positional_count == 2 => {
                let (Some(src), Some(dst)) = (pos(0), pos(1)) else {
                    return usage();
                };
                report(
                    state::strip_acl(&src, &dst),
                    "copied with LK's access-control list replaced (no prompt expected)",
                )
            }
            "touchid-load" if positional_count == 1 => {
                let Some(dir) = pos(0) else { return usage() };
                let start = Instant::now();
                let result = state::load_lk(&dir, interaction(&args));
                println!("elapsed: {:.2} s", start.elapsed().as_secs_f64());
                report(
                    result,
                    "lk.blob loaded and its public key matches lk.pub (no private key used)",
                )
            }
            "seal" if positional_count == 0 => seal(&args),
            "open-xos" if positional_count == 2 => {
                let (Some(state_dir), Some(msg_dir)) = (pos(0), pos(1)) else {
                    return usage();
                };
                open_xos(&state_dir, &msg_dir)
            }
            "make-state" | "check-state" | "touchid-create" | "touchid-unlock"
                if positional_count == 1 =>
            {
                let (Some(dir), Some(pw)) = (pos(0), args.password()) else {
                    return usage();
                };
                match command.as_str() {
                    "make-state" => make_state(&dir, &pw),
                    "check-state" => check_state(&dir, &pw),
                    "touchid-create" => {
                        let access = if args.flag("--biometry-current-set") {
                            println!(
                                "LK access control: kSecAttrAccessibleWhenUnlockedThisDeviceOnly, \
                                 [.privateKeyUsage, .biometryCurrentSet]"
                            );
                            Access::BiometryCurrentSet
                        } else {
                            println!(
                                "LK access control: kSecAttrAccessibleWhenUnlockedThisDeviceOnly, \
                                 [.privateKeyUsage, .userPresence]"
                            );
                            Access::UserPresence
                        };
                        report(
                            state::make_touchid_state_with(&dir, &pw, access),
                            "Touch ID-gated LK and local-unlock record written (no prompt expected)",
                        )
                    }
                    _ => {
                        let path = if args.flag("--external-z") {
                            println!("open path: SE raw Z + hpke-core external-Z");
                            state::OpenPath::ExternalZ
                        } else {
                            println!("open path: CryptoKit HPKE.Recipient");
                            state::OpenPath::CryptoKit
                        };
                        let start = Instant::now();
                        let result = state::local_unlock_via(&dir, &pw, interaction(&args), path);
                        println!("elapsed: {:.2} s", start.elapsed().as_secs_f64());
                        report(result, "local unlock succeeded: AK recovered")
                    }
                }
            }
            _ => usage(),
        }
    }

    fn report(result: Result<(), state::BoxError>, success: &str) -> i32 {
        match result {
            Ok(()) => {
                println!("OK: {success}");
                0
            }
            Err(e) => {
                println!("FAILED: {e}");
                1
            }
        }
    }

    fn info() -> i32 {
        println!("SecureEnclave.isAvailable: {}", se::is_available());
        println!(
            "CryptoKit HPKE round trip with the ARG-S1 suite (software key): {}",
            se::hpke_available()
        );
        println!(
            "build profile: {}",
            if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            }
        );
        0
    }

    fn make_state(dir: &Path, password: &[u8]) -> i32 {
        let result = state::make_state(dir, password);
        if result.is_ok() {
            match std::fs::read(dir.join(state::DK_ENC_PUB)) {
                Ok(pk) => println!("DK_enc public key (dk_enc.pub): {}", hex(&pk)),
                Err(e) => println!("could not read back dk_enc.pub: {e}"),
            }
        }
        report(result, "state written")
    }

    fn seal(args: &Args) -> i32 {
        let recipient = match (args.value("--to"), args.value("--to-file")) {
            (Some(text), None) => state::parse_public_key_hex(text),
            (None, Some(path)) => state::read_public_key_file(Path::new(path)),
            _ => return usage(),
        };
        let Some(out) = args.value("--out") else {
            return usage();
        };
        let recipient = match recipient {
            Ok(pk) => pk,
            Err(e) => {
                println!("FAILED: {e}");
                return 1;
            }
        };
        println!("recipient public key: {}", hex(&recipient));
        match state::seal_xos(&recipient, Path::new(out)) {
            Ok(written) => {
                for (sealer, path) in &written {
                    println!("wrote [{}] {}", sealer.as_str(), path.display());
                }
                println!("OK: {} sealed-message files written", written.len());
                0
            }
            Err(e) => {
                println!("FAILED: {e}");
                1
            }
        }
    }

    fn open_xos(state_dir: &Path, msg_dir: &Path) -> i32 {
        use state::XosOutcome;
        let results = match state::open_xos(state_dir, msg_dir) {
            Ok(r) => r,
            Err(e) => {
                println!("FAILED: {e}");
                return 1;
            }
        };
        match std::fs::read(state_dir.join(state::DK_ENC_PUB)) {
            Ok(pk) => println!("DK_enc public key (pinned, dk_enc.pub): {}", hex(&pk)),
            Err(e) => println!("could not read dk_enc.pub: {e}"),
        }
        let line = |r: &Result<(), String>| match r {
            Ok(()) => "PASS".to_string(),
            Err(e) => format!("FAIL ({e})"),
        };
        let (mut addressed, mut failed, mut skipped) = (0, 0, 0);
        for r in &results {
            let name = r
                .file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let origin = format!(
                "sealer {}, sealing OS {}",
                r.sealer.as_deref().unwrap_or("?"),
                r.sealing_os.as_deref().unwrap_or("?")
            );
            match &r.outcome {
                XosOutcome::Malformed(e) => println!("FAIL  {name}: malformed: {e}"),
                XosOutcome::NotForThisKey => {
                    skipped += 1;
                    println!("SKIP  {name} ({origin}): addressed to another key");
                }
                XosOutcome::Opened {
                    external_z,
                    cryptokit,
                    tampered_refused,
                } => {
                    addressed += 1;
                    println!(
                        "{}  {name} ({origin}): external-Z open {}; CryptoKit open {}; \
                         tampered copy refused {}",
                        if r.failed() { "FAIL" } else { "PASS" },
                        line(external_z),
                        line(cryptokit),
                        line(tampered_refused)
                    );
                }
            }
            if r.failed() {
                failed += 1;
            }
        }
        println!(
            "summary: {} files; addressed to this DK_enc {addressed}; failed {failed}; \
             skipped (other key) {skipped}",
            results.len()
        );
        if addressed > 0 && failed == 0 { 0 } else { 1 }
    }

    fn check_state(dir: &Path, password: &[u8]) -> i32 {
        use state::Category;
        let checks = state::check_state(dir, password);
        for check in &checks {
            let label = match check.category {
                Category::Info => "info   ",
                Category::ChipOperation => "chip-op",
                Category::Control => "control",
            };
            match &check.result {
                Ok(()) => println!("PASS  [{label}] {}", check.name),
                Err(e) => println!("FAIL  [{label}] {}: {e}", check.name),
            }
        }
        let count = |category: Category| {
            let all = checks.iter().filter(|c| c.category == category);
            let total = all.clone().count();
            let passed = all.filter(|c| c.result.is_ok()).count();
            (passed, total)
        };
        let (chip_ok, chip_total) = count(Category::ChipOperation);
        let (control_ok, control_total) = count(Category::Control);
        let (info_ok, info_total) = count(Category::Info);
        println!(
            "summary: chip operations passed {chip_ok}/{chip_total}; control checks passed \
             {control_ok}/{control_total}; info checks passed {info_ok}/{info_total} (not counted)"
        );
        if chip_ok == chip_total && control_ok == control_total {
            0
        } else {
            1
        }
    }

    /// Latency of each SE operation, keys without access control (never prompts).
    fn bench_se(runs: usize) -> i32 {
        use arg_spike_hpke_core::{external_z, hpke_suite};
        use se::{KeyKind, SeKey, SeKeyAgreement};
        let ni = Interaction::NonInteractive;
        let time = |name: &str, f: &mut dyn FnMut()| {
            let start = Instant::now();
            for _ in 0..runs {
                f();
            }
            let per = start.elapsed().as_secs_f64() * 1000.0 / runs as f64;
            println!("{name}: {per:.2} ms per operation over {runs} runs");
        };
        let ka = SeKey::create(KeyKind::KeyAgreement, Access::None).expect("create");
        let sig = SeKey::create(KeyKind::Signing, Access::None).expect("create");
        let peer = hpke_suite::generate_key_pair().public_key;
        let (enc, ct) = hpke_suite::seal(&ka.public_key(), b"i", b"a", &[7u8; 32]).expect("seal");
        time("create KeyAgreement key", &mut || {
            SeKey::create(KeyKind::KeyAgreement, Access::None).expect("create");
        });
        time("raw ECDH (Z)", &mut || {
            ka.ecdh_z(&peer, ni).expect("ecdh");
        });
        time("sign (SHA-256 + ECDSA)", &mut || {
            sig.sign(b"message", ni).expect("sign");
        });
        time("HPKE open, CryptoKit HPKE.Recipient", &mut || {
            ka.hpke_open(&enc, b"i", b"a", &ct, ni).expect("open");
        });
        time("HPKE open, SE Z + hpke-core external-Z", &mut || {
            let agreement = SeKeyAgreement {
                key: &ka,
                interaction: ni,
            };
            external_z::open_with(&agreement, &enc, b"i", b"a", &ct).expect("open");
        });
        0
    }

    fn bench_argon2(runs: usize) -> i32 {
        println!(
            "Argon2id m = {} KiB, t = {}, p = {}, output {} bytes; argon2 0.6.0 {}; build \
             profile: {}",
            local_unlock::ARGON2_M_KIB,
            local_unlock::ARGON2_T,
            local_unlock::ARGON2_P,
            local_unlock::S_PW_LEN,
            if cfg!(feature = "argon2-parallel") {
                "with the parallel feature (lanes on rayon threads)"
            } else {
                "without the parallel feature (lanes run sequentially on one thread)"
            },
            if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            }
        );
        let salt = [0x5au8; 16];
        let mut times = Vec::with_capacity(runs);
        for i in 0..runs {
            let start = Instant::now();
            let out = local_unlock::argon2id(b"correct horse battery staple", &salt)
                .expect("Argon2id parameters are valid");
            let t = start.elapsed().as_secs_f64();
            std::hint::black_box(&out);
            println!("run {}: {:.3} s", i + 1, t);
            times.push(t);
        }
        times.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
        if let (Some(min), Some(max)) = (times.first(), times.last()) {
            println!(
                "min {:.3} s, median {:.3} s, max {:.3} s over {} runs",
                min,
                times[times.len() / 2],
                max,
                runs
            );
        }
        0
    }
}
