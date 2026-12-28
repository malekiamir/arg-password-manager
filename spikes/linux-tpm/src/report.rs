//! Helpers for the JSON report and the command line. Pure functions, no TPM calls.
//!
//! The report layout mirrors `arg-windows-pcp-probe` (spikes/windows-pcp/src/report.rs and
//! src/win/mod.rs) so both probes' output can be read the same way.

/// Version of the report layout. Bump it when a field changes meaning.
pub const REPORT_FORMAT: u32 = 1;

/// The TCTI used when neither `--tcti` nor an environment variable names one: the kernel's
/// in-kernel resource manager. tss-esapi's own `device` default is `/dev/tpm0`, which allows
/// only one user at a time and has no resource manager (tss-esapi 7.7.0,
/// src/tcti_ldr.rs, `DeviceConfig::default`).
pub const DEFAULT_TCTI: &str = "device:/dev/tpmrm0";

/// Environment variables consulted for the TCTI, in order. The same order as tss-esapi's
/// `TctiNameConf::from_environment_variable` (tss-esapi 7.7.0, src/tcti_ldr.rs).
pub const TCTI_ENV_VARS: [&str; 3] = ["TPM2TOOLS_TCTI", "TCTI", "TEST_TCTI"];

/// Outcome of one probe step or sub-check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Everything the step tried worked.
    Pass,
    /// Some sub-checks worked and some did not. The step's data says which.
    Partial,
    /// The step ran and the capability is absent or broken. This is a finding, not a bug.
    Fail,
    /// The step did not run, usually because an earlier step failed. `notes` says why.
    Skipped,
    /// The probe itself hit something unexpected (malformed output, a panic).
    Error,
}

impl Status {
    /// The string written to the report.
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Partial => "partial",
            Status::Fail => "fail",
            Status::Skipped => "skipped",
            Status::Error => "error",
        }
    }

    /// Combines sub-check outcomes: all pass gives pass, none pass gives fail, else partial.
    pub fn from_counts(passed: usize, total: usize) -> Status {
        if total == 0 {
            Status::Skipped
        } else if passed == total {
            Status::Pass
        } else if passed == 0 {
            Status::Fail
        } else {
            Status::Partial
        }
    }
}

/// Lowercase hex of all bytes.
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Lowercase hex of at most `max` bytes, with "..." appended when bytes were left out.
pub fn hex_prefix(bytes: &[u8], max: usize) -> String {
    if bytes.len() <= max {
        hex(bytes)
    } else {
        format!("{}...", hex(&bytes[..max]))
    }
}

/// Parses lowercase or uppercase hex with no separators.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// A 32-bit code as `0x` and eight uppercase hex digits (the form the Windows probe uses).
pub fn code_hex(code: u32) -> String {
    format!("0x{code:08X}")
}

/// Formats Unix seconds as `YYYY-MM-DDTHH:MM:SSZ` (proleptic Gregorian, UTC).
pub fn unix_to_iso8601(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Compact form for file names: `YYYYMMDDTHHMMSSZ`.
pub fn unix_to_compact(secs: i64) -> String {
    unix_to_iso8601(secs).replace(['-', ':'], "")
}

/// Days since 1970-01-01 to (year, month, day). Howard Hinnant's `civil_from_days` algorithm
/// (public domain, https://howardhinnant.github.io/date_algorithms.html).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Where the TCTI string came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TctiSource {
    /// `--tcti`.
    Argument,
    /// One of [`TCTI_ENV_VARS`].
    Environment(&'static str),
    /// [`DEFAULT_TCTI`].
    Default,
}

impl TctiSource {
    /// Text for the report.
    pub fn describe(self) -> String {
        match self {
            TctiSource::Argument => "--tcti".into(),
            TctiSource::Environment(v) => format!("environment variable {v}"),
            TctiSource::Default => "default".into(),
        }
    }
}

/// Chooses the TCTI: `--tcti`, then the environment variables in [`TCTI_ENV_VARS`] order, then
/// [`DEFAULT_TCTI`]. Empty values are ignored. `env` is `std::env::var` in the binary.
pub fn resolve_tcti(
    arg: Option<&str>,
    env: impl Fn(&str) -> Option<String>,
) -> (String, TctiSource) {
    if let Some(a) = arg.filter(|a| !a.is_empty()) {
        return (a.to_string(), TctiSource::Argument);
    }
    for var in TCTI_ENV_VARS {
        if let Some(v) = env(var).filter(|v| !v.is_empty()) {
            return (v, TctiSource::Environment(var));
        }
    }
    (DEFAULT_TCTI.to_string(), TctiSource::Default)
}

/// True for TCTIs that talk to a TPM simulator (swtpm, or the Microsoft/IBM simulator through
/// `mssim`). Only for these does the probe send TPM2_Startup or TPM2_Shutdown itself: on a
/// real TPM the firmware and the kernel own those commands.
pub fn tcti_is_simulator(tcti: &str) -> bool {
    let name = tcti.split(':').next().unwrap_or("");
    matches!(name, "swtpm" | "mssim")
}

/// What the binary does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    /// The full probe (steps 0 to 9).
    Probe,
    /// Load the key files a previous `--keep` run left in this directory, after a reboot, a
    /// TPM restart, or on another TPM (the copy test).
    Reload(String),
    /// `seal`: write one hpke-core cross-OS sealed-message file (`*.xos.json`) to a P-256 public
    /// key, for the cross-OS matrix. Software only; runs on every OS ([`crate::xos_cli`]).
    Seal {
        /// The recipient public key.
        to: SealTarget,
        /// Directory to write the file to (created if missing).
        out_dir: String,
    },
}

/// Where `seal` reads the recipient public key from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealTarget {
    /// `--to`: 130 hex digits (65-byte uncompressed SEC1).
    Hex(String),
    /// `--to-file`: a file holding the 65 raw bytes or the 130 hex digits.
    File(String),
}

/// What `reload --expect` says about the TPM it runs on. The expectation comes from the person
/// running the test, not from what the probe observes, so a reboot that changed the SRK is
/// caught by the probe itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    /// The TPM (and storage seed) that made the files: after a reboot or a TPM restart.
    Same,
    /// Another TPM, or this one after TPM2_Clear: the copy test.
    Other,
}

impl Expect {
    /// The argument value and report string.
    pub fn as_str(self) -> &'static str {
        match self {
            Expect::Same => "same",
            Expect::Other => "other",
        }
    }
}

/// What happened to one saved item (a key blob or the local-unlock record) in `reload`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemOutcome {
    /// TPM2_Load accepted the item and using it gave the right result.
    LoadedAndWorked,
    /// TPM2_Load accepted the item, but using it failed or gave a wrong result.
    LoadedButFailed,
    /// TPM2_Load refused the item with a TPM error on a parameter (TPM_RC_INTEGRITY
    /// (parameter 1) is the expected one): the copy test's refusal.
    RefusedByLoad,
    /// Something else failed (a file, the manifest, the session, the TCTI, Argon2id, or a
    /// TPM2_Load answer that is not a parameter error, such as a warning). Says nothing about
    /// whether this TPM accepts the item.
    Inconclusive,
}

impl ItemOutcome {
    /// The report string.
    pub fn as_str(self) -> &'static str {
        match self {
            ItemOutcome::LoadedAndWorked => "loaded_and_worked",
            ItemOutcome::LoadedButFailed => "loaded_but_failed",
            ItemOutcome::RefusedByLoad => "refused_by_tpm2_load",
            ItemOutcome::Inconclusive => "inconclusive",
        }
    }
}

/// The outcome of a failure that happened before the item was loaded: `api` and `rc` of the
/// failed call. Only TPM2_Load answering with a TPM parameter error counts as a refusal.
pub fn classify_load_failure(api: &str, rc: Option<u32>) -> ItemOutcome {
    if api == "TPM2_Load" && rc.is_some_and(crate::rc::is_tpm_parameter_error) {
        ItemOutcome::RefusedByLoad
    } else {
        ItemOutcome::Inconclusive
    }
}

/// The `reload` check for one item: (check name, ok). `item` is e.g. `dk_enc_blob`,
/// `same_suffix` what "accepted" means for it (`loads_and_works`, `opens`).
/// - Same TPM: `<item>_<same_suffix>`, ok only if it loaded and worked.
/// - Other TPM: `<item>_refused`, ok only if TPM2_Load refused it; an item that loaded fails
///   this check whatever its use gave. Any other failure is the failed check
///   `<item>_refusal_inconclusive`, so `<item>_refused` is absent from the report.
pub fn reload_check(
    item: &str,
    same_suffix: &str,
    expect: Expect,
    outcome: ItemOutcome,
) -> (String, bool) {
    match (expect, outcome) {
        (Expect::Same, o) => (
            format!("{item}_{same_suffix}"),
            o == ItemOutcome::LoadedAndWorked,
        ),
        (Expect::Other, ItemOutcome::RefusedByLoad) => (format!("{item}_refused"), true),
        (Expect::Other, ItemOutcome::LoadedAndWorked | ItemOutcome::LoadedButFailed) => {
            (format!("{item}_refused"), false)
        }
        (Expect::Other, ItemOutcome::Inconclusive) => {
            (format!("{item}_refusal_inconclusive"), false)
        }
    }
}

/// Command-line options of the probe binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// Probe or reload.
    pub mode: Mode,
    /// TCTI configuration string, as tss-esapi parses it (`device:/dev/tpmrm0`,
    /// `swtpm:host=localhost,port=2321`, `tabrmd:`, ...). See [`resolve_tcti`].
    pub tcti: Option<String>,
    /// Where to write the report. Default: `arg-linux-tpm-report-<UTC time>.json` in the
    /// current directory.
    pub out: Option<String>,
    /// Directory for the key files of step 9. Default: `arg-linux-tpm-work-<UTC time>` in the
    /// current directory. Must not exist yet (probe mode).
    pub work_dir: Option<String>,
    /// Keep the key files of step 9 (for `reload`). They are deleted otherwise.
    pub keep: bool,
    /// Include machine identifiers: EK certificates and EK/SRK public keys, raw attestation
    /// evidence. Off by default (plan section 8: an EK identifies hardware).
    pub include_identifiers: bool,
    /// Number of ECDH comparisons against software (step 3).
    pub ecdh_rounds: usize,
    /// Number of signatures (step 4).
    pub sign_rounds: usize,
    /// Run the wrong-password test (step 5) even when it could put the TPM into lockout.
    pub allow_lockout_risk: bool,
    /// Send TPM2_Shutdown(CLEAR) at the end, so a simulator restart is orderly. Refused unless
    /// the TCTI is a simulator ([`tcti_is_simulator`]).
    pub tpm_shutdown: bool,
    /// `reload --expect same|other`: which TPM the person says this is. Without it the
    /// expectation is derived from the SRK name, and the report says so.
    pub expect: Option<Expect>,
    /// `reload --open DIR`: also open, inside the TPM with the kept `DK_enc`, every hpke-core
    /// cross-OS message (`*.xos.json`) in DIR.
    pub open_dir: Option<String>,
    /// Print the usage text and exit.
    pub help: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            mode: Mode::Probe,
            tcti: None,
            out: None,
            work_dir: None,
            keep: false,
            include_identifiers: false,
            ecdh_rounds: 8,
            sign_rounds: 16,
            allow_lockout_risk: false,
            tpm_shutdown: false,
            expect: None,
            open_dir: None,
            help: false,
        }
    }
}

/// Usage text for `--help`.
pub const USAGE: &str = "\
arg-linux-tpm-probe: one-shot probe of a Linux TPM 2.0 (or swtpm) through tpm2-tss ESAPI.
Run it as a user who can open the TPM device (on most distributions: a member of group tss).

Usage: arg-linux-tpm-probe [options]
       arg-linux-tpm-probe reload DIR [--expect same|other] [--open MSGDIR] [options]
       arg-linux-tpm-probe seal (--to HEX | --to-file PATH) --out DIR

  (no command)            run the probe, steps 0-9
  reload DIR              load the key files a --keep run left in DIR and use them (reboot,
                          TPM restart and copy tests); nothing in DIR is deleted
    --expect same         this is the TPM that made DIR (after a reboot or TPM restart): the
                          SRK name must match and everything must load and work
    --expect other        this is another TPM (copy test): the SRK name must differ and
                          TPM2_Load must refuse every item; without --expect the probe takes
                          the expectation from the SRK name and says so in the report
    --open MSGDIR         also open, inside the TPM with the kept DK_enc, every hpke-core
                          cross-OS message (*.xos.json) in MSGDIR, and a tampered copy of each
  seal                    write one hpke-core cross-OS sealed-message file (*.xos.json) to a
                          P-256 public key; software only, runs on any OS
    --to HEX              the key as 130 hex digits (65-byte uncompressed SEC1)
    --to-file PATH        a file with those digits or the 65 raw bytes (a --keep run writes
                          DIR/dk_enc.public-key.hex)
    --out DIR             where to write the file (created if missing; never overwrites)

Options (probe and reload):
  --tcti CONF             TPM connection (default: $TPM2TOOLS_TCTI, $TCTI, $TEST_TCTI, else
                          device:/dev/tpmrm0); for swtpm: swtpm:host=localhost,port=2321
  --out PATH              write the JSON report to PATH (default:
                          arg-linux-tpm-report-<UTC time>.json in the current directory)
  --work-dir DIR          where step 9 writes key files (default:
                          arg-linux-tpm-work-<UTC time>); must not exist
  --keep                  keep the key files of step 9 for a later reload
  --include-identifiers   also record EK certificates, EK and SRK public keys and the raw
                          attestation evidence (these identify the TPM)
  --ecdh-rounds N         ECDH comparisons against software, 1-1000 (default 8)
  --sign-rounds N         ECDSA signatures, 1-1000 (default 16)
  --allow-lockout-risk    run the wrong-password test even if it could lock the TPM out
  --tpm-shutdown          send TPM2_Shutdown(CLEAR) at the end (simulators only)
  --help                  print this text

The report goes to stdout and to the file. Exit code 0 means the probe ran to the end; read
the report for what worked. Exit code 1: the report (or, for seal, the message) file could
not be written. Exit code 2: bad arguments, a bad public key for seal, or the probe or reload
off Linux.
";

fn value(it: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    match it.next() {
        Some(v) if !v.is_empty() => Ok(v),
        _ => Err(format!("{flag} needs a value")),
    }
}

/// `seal (--to HEX | --to-file PATH) --out DIR`.
fn parse_seal(mut it: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut opts = Options::default();
    let (mut to, mut out_dir) = (None, None);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--to" | "--to-file" if to.is_some() => {
                return Err("seal takes one of --to and --to-file".into());
            }
            "--to" => to = Some(SealTarget::Hex(value(&mut it, "--to")?)),
            "--to-file" => to = Some(SealTarget::File(value(&mut it, "--to-file")?)),
            "--out" => out_dir = Some(value(&mut it, "--out")?),
            "--help" | "-h" => opts.help = true,
            other => return Err(format!("seal: unknown argument: {other}")),
        }
    }
    match (to, out_dir) {
        (Some(to), Some(out_dir)) => opts.mode = Mode::Seal { to, out_dir },
        _ if opts.help => {}
        _ => return Err("seal needs --to or --to-file, and --out".into()),
    }
    Ok(opts)
}

/// Parses the arguments after the program name.
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Options, String> {
    let mut opts = Options::default();
    let mut it = args.into_iter().peekable();
    match it.peek().map(String::as_str) {
        Some("reload") => {
            it.next();
            let dir = it.next().ok_or("reload needs a directory")?;
            if dir.is_empty() || dir.starts_with("--") {
                return Err("reload needs a directory".into());
            }
            opts.mode = Mode::Reload(dir);
        }
        Some("seal") => {
            it.next();
            return parse_seal(it);
        }
        _ => {}
    }
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--keep" => opts.keep = true,
            "--include-identifiers" => opts.include_identifiers = true,
            "--allow-lockout-risk" => opts.allow_lockout_risk = true,
            "--tpm-shutdown" => opts.tpm_shutdown = true,
            "--help" | "-h" => opts.help = true,
            "--out" | "--tcti" | "--work-dir" | "--open" => {
                let v = value(&mut it, &arg)?;
                match arg.as_str() {
                    "--out" => opts.out = Some(v),
                    "--tcti" => opts.tcti = Some(v),
                    "--open" => opts.open_dir = Some(v),
                    _ => opts.work_dir = Some(v),
                }
            }
            "--expect" => {
                opts.expect = Some(match value(&mut it, "--expect")?.as_str() {
                    "same" => Expect::Same,
                    "other" => Expect::Other,
                    v => return Err(format!("--expect: not same or other: {v}")),
                });
            }
            "--ecdh-rounds" | "--sign-rounds" => {
                let v = it.next().ok_or_else(|| format!("{arg} needs a number"))?;
                let n: usize = v.parse().map_err(|_| format!("{arg}: not a number: {v}"))?;
                if !(1..=1000).contains(&n) {
                    return Err(format!("{arg}: must be between 1 and 1000"));
                }
                if arg == "--ecdh-rounds" {
                    opts.ecdh_rounds = n;
                } else {
                    opts.sign_rounds = n;
                }
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    if opts.work_dir.is_some() && matches!(opts.mode, Mode::Reload(_)) {
        return Err(
            "--work-dir is for the probe; reload takes the directory as its argument".into(),
        );
    }
    if (opts.expect.is_some() || opts.open_dir.is_some()) && opts.mode == Mode::Probe {
        return Err("--expect and --open are for reload".into());
    }
    if opts.tpm_shutdown {
        let (tcti, _) = resolve_tcti(opts.tcti.as_deref(), |v| std::env::var(v).ok());
        if !tcti_is_simulator(&tcti) {
            return Err(format!(
                "--tpm-shutdown is only for simulators (swtpm, mssim); the TCTI is {tcti}"
            ));
        }
    }
    Ok(opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_helpers() {
        assert_eq!(hex(&[0x00, 0xab, 0x10]), "00ab10");
        assert_eq!(hex_prefix(&[1, 2, 3], 3), "010203");
        assert_eq!(hex_prefix(&[1, 2, 3], 2), "0102...");
        assert_eq!(code_hex(0x98E), "0x0000098E");
        assert_eq!(from_hex("00aBff").unwrap(), vec![0, 0xab, 0xff]);
        assert!(from_hex("abc").is_none());
        assert!(from_hex("zz").is_none());
        assert_eq!(from_hex("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn iso_time() {
        assert_eq!(unix_to_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_to_iso8601(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(unix_to_iso8601(1_795_699_845), "2026-11-26T13:30:45Z");
        assert_eq!(unix_to_compact(1_795_699_845), "20261126T133045Z");
        assert_eq!(unix_to_iso8601(-1), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn status_from_counts() {
        assert_eq!(Status::from_counts(0, 0), Status::Skipped);
        assert_eq!(Status::from_counts(3, 3), Status::Pass);
        assert_eq!(Status::from_counts(0, 3), Status::Fail);
        assert_eq!(Status::from_counts(1, 3), Status::Partial);
        assert_eq!(Status::Error.as_str(), "error");
    }

    #[test]
    fn tcti_resolution_order() {
        let none = |_: &str| None;
        assert_eq!(
            resolve_tcti(None, none),
            (DEFAULT_TCTI.to_string(), TctiSource::Default)
        );
        let env = |v: &str| match v {
            "TCTI" => Some("swtpm:port=2321".to_string()),
            "TEST_TCTI" => Some("mssim:".to_string()),
            "TPM2TOOLS_TCTI" => Some(String::new()),
            _ => None,
        };
        assert_eq!(
            resolve_tcti(None, env),
            (
                "swtpm:port=2321".to_string(),
                TctiSource::Environment("TCTI")
            )
        );
        assert_eq!(
            resolve_tcti(Some("device:/dev/tpm0"), env),
            ("device:/dev/tpm0".to_string(), TctiSource::Argument)
        );
        assert_eq!(
            resolve_tcti(Some(""), none),
            (DEFAULT_TCTI.to_string(), TctiSource::Default)
        );
    }

    #[test]
    fn simulator_detection() {
        assert!(tcti_is_simulator("swtpm:host=localhost,port=2321"));
        assert!(tcti_is_simulator("swtpm"));
        assert!(tcti_is_simulator("mssim:"));
        assert!(!tcti_is_simulator("device:/dev/tpmrm0"));
        assert!(!tcti_is_simulator("tabrmd:"));
        assert!(!tcti_is_simulator("swtpmx:"));
    }

    #[test]
    fn argument_parsing() {
        let a = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()));
        assert_eq!(a(&[]).unwrap(), Options::default());
        let o = a(&[
            "--keep",
            "--out",
            "r.json",
            "--include-identifiers",
            "--ecdh-rounds",
            "4",
            "--sign-rounds",
            "1000",
            "--tcti",
            "swtpm:host=localhost,port=2321",
            "--tpm-shutdown",
            "--work-dir",
            "w",
            "--allow-lockout-risk",
        ])
        .unwrap();
        assert!(o.keep && o.include_identifiers && o.tpm_shutdown && o.allow_lockout_risk);
        assert_eq!(o.out.as_deref(), Some("r.json"));
        assert_eq!(o.work_dir.as_deref(), Some("w"));
        assert_eq!(o.tcti.as_deref(), Some("swtpm:host=localhost,port=2321"));
        assert_eq!((o.ecdh_rounds, o.sign_rounds), (4, 1000));
        let r = a(&["reload", "dir", "--tcti", "mssim:"]).unwrap();
        assert_eq!(r.mode, Mode::Reload("dir".into()));
        assert!(a(&["reload"]).is_err());
        assert!(a(&["reload", "--keep"]).is_err());
        assert!(a(&["reload", "d", "--work-dir", "x"]).is_err());
        assert!(a(&["--help"]).unwrap().help);
        assert!(a(&["--out"]).is_err());
        assert!(a(&["--tcti", ""]).is_err());
        assert!(a(&["--ecdh-rounds", "0"]).is_err());
        assert!(a(&["--sign-rounds", "x"]).is_err());
        assert!(a(&["--bogus"]).is_err());
        // A device TCTI never gets a TPM2_Shutdown from the probe.
        assert!(a(&["--tcti", "device:/dev/tpmrm0", "--tpm-shutdown"]).is_err());
    }

    #[test]
    fn reload_and_seal_arguments() {
        let a = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()));
        let r = a(&["reload", "keep", "--expect", "other", "--open", "msgs"]).unwrap();
        assert_eq!(r.mode, Mode::Reload("keep".into()));
        assert_eq!(r.expect, Some(Expect::Other));
        assert_eq!(r.open_dir.as_deref(), Some("msgs"));
        assert_eq!(
            a(&["reload", "keep", "--expect", "same"]).unwrap().expect,
            Some(Expect::Same)
        );
        assert_eq!(a(&["reload", "keep"]).unwrap().expect, None);
        assert!(a(&["reload", "keep", "--expect", "Same"]).is_err());
        assert!(a(&["reload", "keep", "--expect"]).is_err());
        assert!(a(&["reload", "keep", "--open", ""]).is_err());
        assert!(a(&["--expect", "same"]).is_err(), "probe mode");
        assert!(a(&["--open", "msgs"]).is_err(), "probe mode");

        let hex = "04".to_string() + &"ab".repeat(64);
        let s = a(&["seal", "--to", &hex, "--out", "d"]).unwrap();
        assert_eq!(
            s.mode,
            Mode::Seal {
                to: SealTarget::Hex(hex.clone()),
                out_dir: "d".into()
            }
        );
        let s = a(&["seal", "--to-file", "k.hex", "--out", "d"]).unwrap();
        assert_eq!(
            s.mode,
            Mode::Seal {
                to: SealTarget::File("k.hex".into()),
                out_dir: "d".into()
            }
        );
        assert!(a(&["seal", "--to", &hex]).is_err(), "no --out");
        assert!(a(&["seal", "--out", "d"]).is_err(), "no key");
        assert!(a(&["seal", "--to", &hex, "--to-file", "k", "--out", "d"]).is_err());
        assert!(a(&["seal", "--to", "", "--out", "d"]).is_err());
        assert!(a(&["seal", "--to", &hex, "--out", "d", "--keep"]).is_err());
        assert!(a(&["seal", "--help"]).unwrap().help);
    }

    #[test]
    fn reload_rules() {
        use ItemOutcome::*;
        // Only TPM2_Load answering with a TPM parameter error is a refusal.
        assert_eq!(
            classify_load_failure("TPM2_Load", Some(0x1DF)),
            RefusedByLoad
        );
        assert_eq!(
            classify_load_failure("TPM2_Load", Some(0x000C_01DF)),
            RefusedByLoad
        );
        for (api, rc) in [
            ("TPM2_Load", Some(0x902)),       // TPM_RC_OBJECT_MEMORY: a warning
            ("TPM2_Load", Some(0x18B)),       // TPM_RC_HANDLE (handle 1): the parent
            ("TPM2_Load", Some(0x000A_000A)), // TCTI I/O error
            ("TPM2_Load", None),              // wrapper error
            (
                "TPM2_StartAuthSession(HMAC, salted with SRK, AES-128-CFB, SHA-256)",
                Some(0x1DF),
            ),
            ("manifest", None),
            ("read key file", None),
        ] {
            assert_eq!(classify_load_failure(api, rc), Inconclusive, "{api} {rc:?}");
        }
        // Same TPM: only "loaded and worked" passes.
        assert_eq!(
            reload_check(
                "dk_enc_blob",
                "loads_and_works",
                Expect::Same,
                LoadedAndWorked
            ),
            ("dk_enc_blob_loads_and_works".to_string(), true)
        );
        for o in [LoadedButFailed, RefusedByLoad, Inconclusive] {
            assert_eq!(
                reload_check("local_unlock_record", "opens", Expect::Same, o),
                ("local_unlock_record_opens".to_string(), false)
            );
        }
        // Other TPM: only a refusal by TPM2_Load passes; a blob that loaded fails whatever it
        // gave; anything else is a failed check under its own name.
        assert_eq!(
            reload_check(
                "dk_sig_blob",
                "loads_and_works",
                Expect::Other,
                RefusedByLoad
            ),
            ("dk_sig_blob_refused".to_string(), true)
        );
        for o in [LoadedAndWorked, LoadedButFailed] {
            assert_eq!(
                reload_check("dk_sig_blob", "loads_and_works", Expect::Other, o),
                ("dk_sig_blob_refused".to_string(), false)
            );
        }
        assert_eq!(
            reload_check("local_unlock_record", "opens", Expect::Other, Inconclusive),
            (
                "local_unlock_record_refusal_inconclusive".to_string(),
                false
            )
        );
    }
}
