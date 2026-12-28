//! Helpers for the JSON report and the command line. Pure functions, no Windows calls.

use serde_json::{Value, json};

/// Version of the report layout. Bump it when a field changes meaning.
pub const REPORT_FORMAT: u32 = 1;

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

/// A 32-bit status code as `0x` and eight uppercase hex digits, the form Microsoft documents
/// HRESULT, NTSTATUS and TBS_RESULT values in.
pub fn code_hex(code: u32) -> String {
    format!("0x{code:08X}")
}

/// Decodes UTF-16LE bytes, dropping trailing NUL characters. `None` if the length is odd or the
/// text is not valid UTF-16.
pub fn utf16le_to_string(bytes: &[u8]) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16(&units).ok()
}

/// Describes a CNG property value whose type is not known in advance.
///
/// Always gives `len`. Adds `u32` (little-endian) for 4-byte values, `string` when the bytes are
/// UTF-16LE text made only of printable ASCII, and `hex_prefix` (first 32 bytes) when
/// `show_bytes` is true. Pass `show_bytes = false` for values that identify the machine.
///
/// The ASCII rule matters: random binary data (an EK public key, say) often decodes as valid
/// UTF-16 made of CJK characters, which would print the bytes in a reversible form. Paths, which
/// may contain non-ASCII user names, are handled by the caller with [`redact_path`].
pub fn describe_property(bytes: &[u8], show_bytes: bool) -> Value {
    let mut v = json!({ "len": bytes.len() });
    if bytes.len() == 4 {
        v["u32"] = json!(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
    }
    if bytes.len() >= 2
        && let Some(s) = utf16le_to_string(bytes)
        && !s.is_empty()
        && s.chars().all(|c| c == ' ' || c.is_ascii_graphic())
    {
        v["string"] = json!(s);
    }
    if show_bytes {
        v["hex_prefix"] = json!(hex_prefix(bytes, 32));
    }
    v
}

/// Seconds between 1601-01-01 (the FILETIME epoch) and 1970-01-01.
const FILETIME_UNIX_OFFSET_S: i64 = 11_644_473_600;

/// Converts a Windows FILETIME (100-nanosecond intervals since 1601-01-01 UTC) to Unix seconds.
pub fn filetime_to_unix(filetime: u64) -> i64 {
    (filetime / 10_000_000) as i64 - FILETIME_UNIX_OFFSET_S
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

/// Replaces a leading directory (compared case-insensitively, as Windows paths are) with a
/// placeholder such as `%LOCALAPPDATA%`, so the report does not carry the user's name.
/// The first matching prefix wins; give longer prefixes first.
pub fn redact_path(path: &str, prefixes: &[(String, &str)]) -> String {
    for (prefix, placeholder) in prefixes {
        if prefix.is_empty() || path.len() < prefix.len() || !path.is_char_boundary(prefix.len()) {
            continue;
        }
        let (head, tail) = path.split_at(prefix.len());
        if head.eq_ignore_ascii_case(prefix) {
            return format!("{placeholder}{tail}");
        }
    }
    path.to_string()
}

/// What the binary does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// The eight-step probe (or `--cleanup`).
    #[default]
    Probe,
    /// `reopen`: open, in a later process or on another machine, the `-ecdh` and `-ecdsa` keys
    /// an earlier `--keep` run left, and use each once (persistence and copy tests).
    Reopen {
        /// The run id of the `--keep` run (8 lowercase hex digits, from its report).
        run_id: String,
        /// Also open, inside the PCP, every hpke-core cross-OS message (`*.xos.json`) in this
        /// directory that is addressed to the kept ECDH key.
        open_dir: Option<String>,
    },
    /// `export-blob`: write the `OpaqueKeyBlob` of each key an earlier `--keep` run left (its
    /// `-ecdh` or `-ecdh-generic` key and its `-ecdsa` key) to a file in a directory, for
    /// `import-blob` (the copy test without the PCP's undocumented key directory).
    ExportBlob {
        /// The run id of the `--keep` run.
        run_id: String,
        /// Directory to write the `*.opaque.json` files to (created if missing).
        dir: String,
    },
    /// `import-blob`: import every `*.opaque.json` file in a directory into this machine's PCP
    /// (`NCryptImportKey`, `BCRYPT_OPAQUE_KEY_BLOB`) and use each imported key once.
    ImportBlob {
        /// Directory holding the files `export-blob` wrote.
        dir: String,
    },
    /// `seal`: write one hpke-core cross-OS sealed-message file to a P-256 public key. Pure
    /// software; works on every OS.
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

/// Command-line options of the probe binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// Probe, reopen or seal.
    pub mode: Mode,
    /// Keep the keys the probe created (step 8 is skipped).
    pub keep: bool,
    /// Where to write the report. Default: `arg-windows-pcp-report-<UTC time>.json` in the
    /// current directory.
    pub out: Option<String>,
    /// Include machine identifiers: EK certificates and EK/SRK public keys in hex, certificate
    /// fingerprints. Off by default (plan section 8: an EK identifies hardware).
    pub include_identifiers: bool,
    /// Only delete keys left over from earlier runs (names starting with
    /// [`crate::KEY_NAME_PREFIX`]), then write a short report.
    pub cleanup_only: bool,
    /// Number of ECDH comparisons against software (step 2).
    pub ecdh_rounds: usize,
    /// Number of signatures (step 3).
    pub sign_rounds: usize,
    /// Print the usage text and exit.
    pub help: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            mode: Mode::Probe,
            keep: false,
            out: None,
            include_identifiers: false,
            cleanup_only: false,
            ecdh_rounds: 16,
            sign_rounds: 40,
            help: false,
        }
    }
}

/// Usage text for `--help`.
pub const USAGE: &str = "\
arg-windows-pcp-probe: one-shot probe of the Windows TPM through the Microsoft Platform Crypto
Provider and TPM Base Services. Run it once as a standard (non-administrator) user.

Usage: arg-windows-pcp-probe [options]
       arg-windows-pcp-probe reopen --run-id ID [--open DIR] [--out PATH]
       arg-windows-pcp-probe export-blob --run-id ID --dir DIR [--out PATH]
       arg-windows-pcp-probe import-blob --dir DIR [--out PATH]
       arg-windows-pcp-probe seal (--to HEX | --to-file PATH) --out DIR

Options (probe):
  --out PATH              write the JSON report to PATH (default:
                          arg-windows-pcp-report-<UTC time>.json in the current directory)
  --keep                  do not delete the keys the probe created (for reopen, export-blob)
  --include-identifiers   also record EK certificates and EK/SRK public keys (identify the machine)
  --cleanup               only delete keys left by earlier runs (names starting arg-spike-pcp-)
  --ecdh-rounds N         ECDH comparisons against software, 1-1000 (default 16)
  --sign-rounds N         ECDSA signatures, 1-1000 (default 40)
  --help                  print this text

reopen opens the -ecdh and -ecdsa keys that a --keep run with run id ID (summary.kept_run_id,
8 hex digits) left in the PCP, and uses each once: one ECDH compared with software, one HPKE
open, one signature verified in software. With --open DIR it also opens, inside the PCP, every
*.xos.json cross-OS message in DIR addressed to that ECDH key. It writes a JSON report (--out,
default arg-windows-pcp-reopen-<UTC time>.json) and deletes nothing.

export-blob opens the same kept keys and writes each one's OpaqueKeyBlob, with its public key,
to DIR as arg-pcp-<ID>-<role>.opaque.json (never overwriting a file). import-blob imports every
*.opaque.json file in DIR into this machine's PCP, uses each imported key once (ECDH compared
with software, one signature verified in software), and deletes the imported copy. Run
import-blob on the exporting machine first (control), then on another machine (copy test).
Both write a JSON report (--out, default arg-windows-pcp-<command>-<UTC time>.json).

seal writes one hpke-core cross-OS sealed-message file (*.xos.json) to the given P-256 public
key (--to: 130 hex digits; --to-file: a file with those digits or the 65 raw bytes) into DIR.
It is software only and runs on any OS.

The report goes to stdout and to the file. Exit code 0 means the run reached the end; read
the report for what worked. Exit code 1: the report or message file could not be written.
Exit code 2: bad arguments, or a Windows-only mode on another OS.
";

/// A run id as the probe makes them: 8 lowercase hex digits.
pub fn is_run_id(s: &str) -> bool {
    s.len() == 8 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn value(it: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    match it.next() {
        Some(v) if !v.is_empty() => Ok(v),
        _ => Err(format!("{flag} needs a value")),
    }
}

fn parse_reopen(mut it: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut opts = Options::default();
    let (mut run_id, mut open_dir) = (None, None);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--run-id" => run_id = Some(value(&mut it, "--run-id")?),
            "--open" => open_dir = Some(value(&mut it, "--open")?),
            "--out" => opts.out = Some(value(&mut it, "--out")?),
            "--help" | "-h" => opts.help = true,
            other => return Err(format!("reopen: unknown argument: {other}")),
        }
    }
    let run_id = match run_id {
        Some(id) if is_run_id(&id) => id,
        Some(id) => return Err(format!("--run-id: not 8 lowercase hex digits: {id}")),
        None if opts.help => String::new(),
        None => return Err("reopen needs --run-id".into()),
    };
    opts.mode = Mode::Reopen { run_id, open_dir };
    Ok(opts)
}

/// `export-blob --run-id ID --dir DIR [--out PATH]` and `import-blob --dir DIR [--out PATH]`.
fn parse_blob(export: bool, mut it: impl Iterator<Item = String>) -> Result<Options, String> {
    let cmd = if export { "export-blob" } else { "import-blob" };
    let mut opts = Options::default();
    let (mut run_id, mut dir) = (None, None);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--run-id" if export => run_id = Some(value(&mut it, "--run-id")?),
            "--dir" => dir = Some(value(&mut it, "--dir")?),
            "--out" => opts.out = Some(value(&mut it, "--out")?),
            "--help" | "-h" => opts.help = true,
            other => return Err(format!("{cmd}: unknown argument: {other}")),
        }
    }
    if opts.help {
        return Ok(opts);
    }
    let dir = dir.ok_or_else(|| format!("{cmd} needs --dir"))?;
    opts.mode = if export {
        match run_id {
            Some(id) if is_run_id(&id) => Mode::ExportBlob { run_id: id, dir },
            Some(id) => return Err(format!("--run-id: not 8 lowercase hex digits: {id}")),
            None => return Err("export-blob needs --run-id".into()),
        }
    } else {
        Mode::ImportBlob { dir }
    };
    Ok(opts)
}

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
    let mut it = args.into_iter().peekable();
    match it.peek().map(String::as_str) {
        Some("reopen") => {
            it.next();
            return parse_reopen(it);
        }
        Some("seal") => {
            it.next();
            return parse_seal(it);
        }
        Some(cmd @ ("export-blob" | "import-blob")) => {
            let export = cmd == "export-blob";
            it.next();
            return parse_blob(export, it);
        }
        _ => {}
    }
    let mut opts = Options::default();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--keep" => opts.keep = true,
            "--include-identifiers" => opts.include_identifiers = true,
            "--cleanup" => opts.cleanup_only = true,
            "--help" | "-h" => opts.help = true,
            "--out" => {
                let v = it.next().ok_or("--out needs a path")?;
                if v.is_empty() {
                    return Err("--out needs a path".into());
                }
                opts.out = Some(v);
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
    Ok(opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_prefix() {
        assert_eq!(hex(&[0x00, 0xab, 0x10]), "00ab10");
        assert_eq!(hex_prefix(&[1, 2, 3], 3), "010203");
        assert_eq!(hex_prefix(&[1, 2, 3], 2), "0102...");
        assert_eq!(code_hex(0x8009_0029), "0x80090029");
        assert_eq!(code_hex(0), "0x00000000");
    }

    #[test]
    fn utf16_decoding() {
        // "TPM" followed by a NUL terminator, as CNG string properties are stored.
        let bytes = [b'T', 0, b'P', 0, b'M', 0, 0, 0];
        assert_eq!(utf16le_to_string(&bytes).as_deref(), Some("TPM"));
        assert_eq!(utf16le_to_string(&[1, 2, 3]), None);
        // Unpaired surrogate.
        assert_eq!(utf16le_to_string(&[0x00, 0xd8]), None);
    }

    #[test]
    fn property_description() {
        let v = describe_property(&[2, 0, 0, 0], false);
        assert_eq!(v["len"], 4);
        assert_eq!(v["u32"], 2);
        assert!(v.get("hex_prefix").is_none());
        let s: Vec<u8> = "2.0\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let v = describe_property(&s, true);
        assert_eq!(v["string"], "2.0");
        assert_eq!(v["hex_prefix"], "32002e0030000000");
        // Control characters are not reported as text.
        let v = describe_property(&[1, 0, 2, 0, 3, 0], false);
        assert!(v.get("string").is_none());
        // Binary that happens to be valid UTF-16 (here U+4E2D U+6587) is not reported as text.
        let v = describe_property(&[0x2D, 0x4E, 0x87, 0x65], false);
        assert_eq!(
            utf16le_to_string(&[0x2D, 0x4E, 0x87, 0x65]).as_deref(),
            Some("中文")
        );
        assert!(v.get("string").is_none());
        assert!(v.get("hex_prefix").is_none());
    }

    #[test]
    fn filetime_and_iso() {
        // 2026-11-26T00:00:00Z = 1795651200 Unix seconds.
        let unix = 1_795_651_200i64;
        let ft = ((unix + 11_644_473_600) as u64) * 10_000_000;
        assert_eq!(filetime_to_unix(ft), unix);
        assert_eq!(unix_to_iso8601(unix), "2026-11-26T00:00:00Z");
        assert_eq!(unix_to_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_to_iso8601(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(unix_to_iso8601(1_795_699_845), "2026-11-26T13:30:45Z");
        assert_eq!(unix_to_compact(1_795_699_845), "20261126T133045Z");
        assert_eq!(unix_to_iso8601(-1), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn path_redaction() {
        let prefixes = vec![
            (
                r"C:\Users\alice\AppData\Local".to_string(),
                "%LOCALAPPDATA%",
            ),
            (r"C:\Users\alice".to_string(), "%USERPROFILE%"),
        ];
        assert_eq!(
            redact_path(
                r"c:\users\ALICE\AppData\Local\Microsoft\Crypto\PCPKSP\x",
                &prefixes
            ),
            r"%LOCALAPPDATA%\Microsoft\Crypto\PCPKSP\x"
        );
        assert_eq!(
            redact_path(r"C:\Users\alice\Desktop", &prefixes),
            r"%USERPROFILE%\Desktop"
        );
        assert_eq!(redact_path(r"D:\other", &prefixes), r"D:\other");
        assert_eq!(redact_path("", &prefixes), "");
    }

    #[test]
    fn status_from_counts() {
        assert_eq!(Status::from_counts(0, 0), Status::Skipped);
        assert_eq!(Status::from_counts(3, 3), Status::Pass);
        assert_eq!(Status::from_counts(0, 3), Status::Fail);
        assert_eq!(Status::from_counts(1, 3), Status::Partial);
        assert_eq!(Status::Partial.as_str(), "partial");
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
        ])
        .unwrap();
        assert!(o.keep && o.include_identifiers && !o.cleanup_only);
        assert_eq!(o.out.as_deref(), Some("r.json"));
        assert_eq!((o.ecdh_rounds, o.sign_rounds), (4, 1000));
        assert!(a(&["--cleanup"]).unwrap().cleanup_only);
        assert!(a(&["--help"]).unwrap().help);
        assert!(a(&["--out"]).is_err());
        assert!(a(&["--ecdh-rounds", "0"]).is_err());
        assert!(a(&["--sign-rounds", "x"]).is_err());
        assert!(a(&["--bogus"]).is_err());
        assert_eq!(a(&[]).unwrap().mode, Mode::Probe);
    }

    #[test]
    fn reopen_and_seal_arguments() {
        let a = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()));
        let o = a(&[
            "reopen", "--run-id", "0a1b2c3d", "--open", "msgs", "--out", "r.json",
        ])
        .unwrap();
        assert_eq!(
            o.mode,
            Mode::Reopen {
                run_id: "0a1b2c3d".into(),
                open_dir: Some("msgs".into())
            }
        );
        assert_eq!(o.out.as_deref(), Some("r.json"));
        assert!(a(&["reopen"]).is_err());
        assert!(a(&["reopen", "--run-id", "0A1B2C3D"]).is_err(), "uppercase");
        assert!(a(&["reopen", "--run-id", "0a1b2c3"]).is_err(), "7 digits");
        assert!(a(&["reopen", "--run-id", "0a1b2c3d", "--keep"]).is_err());
        assert!(a(&["reopen", "--help"]).unwrap().help);

        let hex = "04".to_string() + &"ab".repeat(64);
        let o = a(&["seal", "--to", &hex, "--out", "d"]).unwrap();
        assert_eq!(
            o.mode,
            Mode::Seal {
                to: SealTarget::Hex(hex.clone()),
                out_dir: "d".into()
            }
        );
        let o = a(&["seal", "--to-file", "pk", "--out", "d"]).unwrap();
        assert!(matches!(
            o.mode,
            Mode::Seal {
                to: SealTarget::File(_),
                ..
            }
        ));
        assert!(a(&["seal", "--to", &hex]).is_err(), "no --out");
        assert!(a(&["seal", "--out", "d"]).is_err(), "no key");
        assert!(a(&["seal", "--to", &hex, "--to-file", "pk", "--out", "d"]).is_err());
        assert!(a(&["seal", "--to", "", "--out", "d"]).is_err());
        assert!(is_run_id("deadbeef") && !is_run_id("deadbeeg"));
    }

    #[test]
    fn blob_arguments() {
        let a = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()));
        let o = a(&[
            "export-blob",
            "--run-id",
            "0a1b2c3d",
            "--dir",
            "blobs",
            "--out",
            "e.json",
        ])
        .unwrap();
        assert_eq!(
            o.mode,
            Mode::ExportBlob {
                run_id: "0a1b2c3d".into(),
                dir: "blobs".into()
            }
        );
        assert_eq!(o.out.as_deref(), Some("e.json"));
        let o = a(&["import-blob", "--dir", "blobs"]).unwrap();
        assert_eq!(
            o.mode,
            Mode::ImportBlob {
                dir: "blobs".into()
            }
        );
        assert!(a(&["export-blob", "--dir", "blobs"]).is_err(), "no run id");
        assert!(
            a(&["export-blob", "--run-id", "0a1b2c3d"]).is_err(),
            "no dir"
        );
        assert!(a(&["export-blob", "--run-id", "xyz", "--dir", "d"]).is_err());
        assert!(a(&["import-blob"]).is_err(), "no dir");
        assert!(
            a(&["import-blob", "--run-id", "0a1b2c3d", "--dir", "d"]).is_err(),
            "import-blob takes no run id"
        );
        assert!(a(&["import-blob", "--dir", "d", "--keep"]).is_err());
        assert!(a(&["import-blob", "--help"]).unwrap().help);
    }
}
