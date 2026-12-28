//! The Windows side of the probe: environment, the eight steps, cleanup, `reopen`,
//! `export-blob`, `import-blob`, and the report file.
//!
//! Every step catches its own errors and records them; a failed call is a finding, not a crash.
//! A panic inside a step is caught, recorded as an `error` step, and the remaining steps (and
//! the key cleanup) still run.

mod steps;
mod sys;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use windows::Win32::Security::Cryptography::{
    BCRYPT_ECDH_PUBLIC_P256_MAGIC, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, BCRYPT_RSAPUBLIC_MAGIC,
    MS_PLATFORM_CRYPTO_PROVIDER,
};

use crate::KEY_NAME_PREFIX;
use crate::blobs;
use crate::report::{Mode, Options, REPORT_FORMAT, Status, unix_to_compact, unix_to_iso8601};
use sys::{Key, Provider, WinErr};

// The pure module's magic values must equal the `windows` crate's.
const _: () = assert!(blobs::BCRYPT_ECDH_PUBLIC_P256_MAGIC == BCRYPT_ECDH_PUBLIC_P256_MAGIC);
const _: () = assert!(blobs::BCRYPT_ECDSA_PUBLIC_P256_MAGIC == BCRYPT_ECDSA_PUBLIC_P256_MAGIC);
const _: () = assert!(blobs::BCRYPT_RSAPUBLIC_MAGIC == BCRYPT_RSAPUBLIC_MAGIC.0);

/// One probe step's record, turned into JSON by [`Step::finish`].
pub(crate) struct Step {
    id: &'static str,
    name: &'static str,
    question: &'static str,
    calls: Vec<Value>,
    data: Map<String, Value>,
    notes: Vec<String>,
    started: Instant,
}

impl Step {
    pub(crate) fn new(id: &'static str, name: &'static str, question: &'static str) -> Step {
        eprintln!("step {id}: {name}");
        Step {
            id,
            name,
            question,
            calls: Vec::new(),
            data: Map::new(),
            notes: Vec::new(),
            started: Instant::now(),
        }
    }

    /// Records a call result and returns the value on success.
    pub(crate) fn track<T>(&mut self, ok_label: &str, r: Result<T, WinErr>) -> Option<T> {
        match r {
            Ok(v) => {
                self.calls.push(json!({ "api": ok_label, "ok": true }));
                Some(v)
            }
            Err(e) => {
                self.calls.push(e.to_json());
                None
            }
        }
    }

    pub(crate) fn err(&mut self, e: &WinErr) {
        self.calls.push(e.to_json());
    }

    pub(crate) fn ok(&mut self, label: &str) {
        self.calls.push(json!({ "api": label, "ok": true }));
    }

    pub(crate) fn set(&mut self, key: &str, v: Value) {
        self.data.insert(key.to_string(), v);
    }

    pub(crate) fn note(&mut self, s: impl Into<String>) {
        self.notes.push(s.into());
    }

    pub(crate) fn finish(self, status: Status) -> Value {
        eprintln!("step {}: {}", self.id, status.as_str());
        json!({
            "id": self.id,
            "name": self.name,
            "question": self.question,
            "status": status.as_str(),
            "elapsed_ms": self.started.elapsed().as_millis() as u64,
            "calls": self.calls,
            "data": self.data,
            "notes": self.notes,
        })
    }
}

/// A key the probe created (or tried to), by name, so it can be deleted even after a failure.
pub(crate) struct CreatedKey {
    pub(crate) name: String,
    pub(crate) role: &'static str,
    pub(crate) algorithm: String,
    pub(crate) finalized: bool,
}

/// Snapshot of files in the candidate key directories.
pub(crate) type FileSnap = sys::FileSnapshot;

/// State shared by the steps.
pub(crate) struct State {
    pub(crate) run_id: String,
    pub(crate) created: Vec<CreatedKey>,
    pub(crate) ecdh: Option<(Key, [u8; 65])>,
    pub(crate) ecdsa: Option<(Key, [u8; 65])>,
    pub(crate) rsa: Option<(Key, Vec<u8>)>,
    pub(crate) aik: Option<steps::Aik>,
    /// Step 5's keys made with `NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY` (role, key), deleted in
    /// step 8 with the others.
    pub(crate) no_da: Vec<(&'static str, Key)>,
    /// Keys opened by `reopen` (step R1 to step R2).
    pub(crate) kept: Option<steps::Kept>,
    pub(crate) files_before: Option<FileSnap>,
    pub(crate) new_files: Vec<PathBuf>,
    pub(crate) opaque_privates: Vec<(&'static str, Vec<u8>)>,
    pub(crate) redact: Vec<(String, &'static str)>,
    pub(crate) summary: Map<String, Value>,
}

impl State {
    pub(crate) fn answer(&mut self, key: &str, v: Value) {
        self.summary.insert(key.to_string(), v);
    }

    pub(crate) fn redact(&self, p: &std::path::Path) -> String {
        crate::report::redact_path(&p.display().to_string(), &self.redact)
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("OS random number generator");
    crate::report::hex(&b)
}

/// Directories redacted to placeholders in the report, longest first.
fn redaction_prefixes() -> Vec<(String, &'static str)> {
    let mut v: Vec<(String, &'static str)> = [
        ("LOCALAPPDATA", "%LOCALAPPDATA%"),
        ("APPDATA", "%APPDATA%"),
        ("ALLUSERSPROFILE", "%ALLUSERSPROFILE%"),
        ("USERPROFILE", "%USERPROFILE%"),
    ]
    .iter()
    .filter_map(|(var, ph)| std::env::var(var).ok().map(|p| (p, *ph)))
    .filter(|(p, _)| !p.is_empty())
    .collect();
    v.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
    v
}

/// Where the PCP may keep key files. Microsoft documents the software KSP's directories
/// (https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-and-retrieval) but not
/// the PCP's, so the probe watches all of `Microsoft\Crypto` in the three profile locations.
pub(crate) fn key_dirs() -> Vec<PathBuf> {
    ["LOCALAPPDATA", "APPDATA", "ALLUSERSPROFILE"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .map(|p| PathBuf::from(p).join("Microsoft").join("Crypto"))
        .collect()
}

/// Runs a step, turning a panic into an `error` step record.
fn guarded(id: &'static str, name: &'static str, f: impl FnOnce() -> Value) -> Value {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(p) => {
            let msg = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "panic".into());
            eprintln!("step {id}: panicked: {msg}");
            json!({ "id": id, "name": name, "status": Status::Error.as_str(), "notes": [format!("panic: {msg}")] })
        }
    }
}

/// Runs the probe and returns the report. Writes nothing to disk except the keys it creates
/// (deleted in step 8 unless `opts.keep`).
pub fn probe(opts: &Options) -> Value {
    probe_with_checkpoint(opts, None)
}

/// Writes what is known so far, so that a crash (an access violation is not a Rust panic and
/// cannot be caught) still leaves a report and the names of keys to delete.
fn write_partial(path: &str, st: &State, steps: &[Value]) {
    let partial = json!({
        "probe": "arg-windows-pcp-probe",
        "probe_version": env!("CARGO_PKG_VERSION"),
        "report_format": REPORT_FORMAT,
        "partial": true,
        "run_id": st.run_id,
        "note": "The probe has not finished, or it crashed after the last step listed. This file is replaced when it finishes. If it crashed, run arg-windows-pcp-probe --cleanup to delete the keys listed below.",
        "summary": Value::Object(st.summary.clone()),
        "steps": steps,
        "keys_created": st.created.iter().map(|k| k.name.clone()).collect::<Vec<_>>(),
    });
    if let Ok(text) = serde_json::to_string_pretty(&partial) {
        let _ = std::fs::write(path, text.as_bytes());
    }
}

fn new_state() -> State {
    State {
        run_id: random_hex(4),
        created: Vec::new(),
        ecdh: None,
        ecdsa: None,
        rsa: None,
        aik: None,
        no_da: Vec::new(),
        kept: None,
        files_before: None,
        new_files: Vec::new(),
        opaque_privates: Vec::new(),
        redact: redaction_prefixes(),
        summary: Map::new(),
    }
}

/// `reopen`: open the keys a `--keep` run left and use each once (no key is created or
/// deleted). Step 0 is the same as the probe's, so the report shows the user and machine.
fn reopen_with_checkpoint(
    opts: &Options,
    run_id: &str,
    open_dir: Option<&str>,
    checkpoint: Option<&str>,
) -> Value {
    let started = now_unix();
    let t0 = Instant::now();
    let mut st = new_state();
    let mut step_values = Vec::new();
    macro_rules! step {
        ($id:expr, $name:expr, $body:expr) => {{
            let v = guarded($id, $name, || $body);
            step_values.push(v);
            if let Some(p) = checkpoint {
                write_partial(p, &st, &step_values);
            }
        }};
    }
    step!("0", "environment", steps::environment(&mut st, opts));
    let prov = match Provider::open(MS_PLATFORM_CRYPTO_PROVIDER) {
        Ok(p) => Some(p),
        Err(e) => {
            st.answer("pcp_opened", json!(e.to_json()));
            None
        }
    };
    step!(
        "R1",
        "open_kept_keys",
        steps::reopen_open(prov.as_ref(), &mut st, run_id)
    );
    step!(
        "R2",
        "use_kept_keys",
        steps::reopen_use(prov.as_ref(), &mut st, open_dir)
    );
    let finished = now_unix();
    json!({
        "probe": "arg-windows-pcp-probe",
        "probe_version": env!("CARGO_PKG_VERSION"),
        "report_format": REPORT_FORMAT,
        "mode": "reopen",
        "started_utc": unix_to_iso8601(started),
        "finished_utc": unix_to_iso8601(finished),
        "duration_ms": t0.elapsed().as_millis() as u64,
        "options": { "run_id": run_id, "open_dir_given": open_dir.is_some() },
        "privacy": "No private key is ever included. The report holds the kept test keys' public keys, key names, and Windows and TPM version information; no EK material.",
        "summary": Value::Object(st.summary.clone()),
        "steps": step_values,
        "key_name_prefix": KEY_NAME_PREFIX,
    })
}

/// `export-blob` (steps 0, R1 and B1) and `import-blob` (steps 0 and I1). Neither deletes a
/// kept key; `import-blob` deletes the copies it imports.
fn blob_with_checkpoint(opts: &Options, checkpoint: Option<&str>) -> Value {
    let started = now_unix();
    let t0 = Instant::now();
    let mut st = new_state();
    let mut step_values = Vec::new();
    macro_rules! step {
        ($id:expr, $name:expr, $body:expr) => {{
            let v = guarded($id, $name, || $body);
            step_values.push(v);
            if let Some(p) = checkpoint {
                write_partial(p, &st, &step_values);
            }
        }};
    }
    step!("0", "environment", steps::environment(&mut st, opts));
    let prov = match Provider::open(MS_PLATFORM_CRYPTO_PROVIDER) {
        Ok(p) => Some(p),
        Err(e) => {
            st.answer("pcp_opened", json!(e.to_json()));
            None
        }
    };
    let (mode, options) = match &opts.mode {
        Mode::ExportBlob { run_id, dir } => {
            step!(
                "R1",
                "open_kept_keys",
                steps::reopen_open(prov.as_ref(), &mut st, run_id)
            );
            step!(
                "B1",
                "export_opaque_key_blobs",
                steps::export_blobs(&mut st, run_id, dir)
            );
            ("export-blob", json!({ "run_id": run_id }))
        }
        Mode::ImportBlob { dir } => {
            step!(
                "I1",
                "import_opaque_key_blobs",
                steps::import_blobs(prov.as_ref(), &mut st, dir)
            );
            ("import-blob", json!({}))
        }
        _ => unreachable!("blob_with_checkpoint is called only for export-blob and import-blob"),
    };
    let keys: Vec<Value> = st
        .created
        .iter()
        .map(|k| {
            json!({ "name": k.name, "role": k.role, "algorithm": k.algorithm, "finalized": k.finalized })
        })
        .collect();
    let finished = now_unix();
    json!({
        "probe": "arg-windows-pcp-probe",
        "probe_version": env!("CARGO_PKG_VERSION"),
        "report_format": REPORT_FORMAT,
        "mode": mode,
        "run_id": st.run_id,
        "started_utc": unix_to_iso8601(started),
        "finished_utc": unix_to_iso8601(finished),
        "duration_ms": t0.elapsed().as_millis() as u64,
        "options": options,
        "privacy": "No private key is ever included. The report holds the test keys' public keys, key names, and Windows and TPM version information; no EK material. The blob files hold each test key's OpaqueKeyBlob, whose private area only the exporting TPM can load.",
        "summary": Value::Object(st.summary.clone()),
        "steps": step_values,
        "keys_created": keys,
        "key_name_prefix": KEY_NAME_PREFIX,
    })
}

fn probe_with_checkpoint(opts: &Options, checkpoint: Option<&str>) -> Value {
    match &opts.mode {
        Mode::Reopen { run_id, open_dir } => {
            return reopen_with_checkpoint(opts, run_id, open_dir.as_deref(), checkpoint);
        }
        Mode::ExportBlob { .. } | Mode::ImportBlob { .. } => {
            return blob_with_checkpoint(opts, checkpoint);
        }
        _ => {}
    }
    let started = now_unix();
    let t0 = Instant::now();
    let mut st = new_state();
    let mut step_values = Vec::new();
    macro_rules! step {
        ($id:expr, $name:expr, $body:expr) => {{
            let v = guarded($id, $name, || $body);
            step_values.push(v);
            if let Some(p) = checkpoint {
                write_partial(p, &st, &step_values);
            }
        }};
    }

    step!("0", "environment", steps::environment(&mut st, opts));

    let prov = match Provider::open(MS_PLATFORM_CRYPTO_PROVIDER) {
        Ok(p) => Some(p),
        Err(e) => {
            st.answer("pcp_opened", json!(e.to_json()));
            None
        }
    };

    if opts.cleanup_only {
        step!(
            "cleanup",
            "delete_leftover_keys",
            steps::cleanup_leftovers(prov.as_ref(), &mut st)
        );
    } else {
        st.files_before = Some(sys::snapshot_files(&key_dirs(), 6, 20_000).0);
        step!(
            "1",
            "enumerate_algorithms",
            steps::enumerate(prov.as_ref(), &mut st)
        );
        if let Some(p) = prov.as_ref() {
            step!("2", "ecdh_p256", steps::ecdh(p, &mut st, opts));
            step!("3", "ecdsa_p256", steps::ecdsa(p, &mut st, opts));
            step!("4", "rsa_oaep_fallback", steps::rsa_oaep(p, &mut st));
            step!(
                "5",
                "key_properties_and_storage",
                steps::properties(p, &mut st, opts)
            );
            step!(
                "6",
                "attestation_evidence",
                steps::attestation(p, &mut st, opts)
            );
        }
        // Step 7 sends raw TPM commands; run it after the key steps so a TBS problem cannot
        // stop them, but before deletion.
        step!(
            "7",
            "dictionary_attack_parameters",
            steps::tbs_capabilities(&mut st)
        );
        step!(
            "8",
            "delete_keys",
            steps::delete_keys(prov.as_ref(), &mut st, opts)
        );
    }

    let keys: Vec<Value> = st
        .created
        .iter()
        .map(|k| {
            json!({ "name": k.name, "role": k.role, "algorithm": k.algorithm, "finalized": k.finalized })
        })
        .collect();
    let finished = now_unix();
    let report = json!({
        "probe": "arg-windows-pcp-probe",
        "probe_version": env!("CARGO_PKG_VERSION"),
        "report_format": REPORT_FORMAT,
        "mode": "probe",
        "run_id": st.run_id,
        "started_utc": unix_to_iso8601(started),
        "finished_utc": unix_to_iso8601(finished),
        "duration_ms": t0.elapsed().as_millis() as u64,
        "options": {
            "keep": opts.keep,
            "include_identifiers": opts.include_identifiers,
            "cleanup_only": opts.cleanup_only,
            "ecdh_rounds": opts.ecdh_rounds,
            "sign_rounds": opts.sign_rounds,
        },
        "privacy": "No private key is ever included. Without --include-identifiers the report has no EK certificate bytes, no certificate fingerprint, no EK or SRK public key, and certificate validity dates are cut to the day; it does include the EK certificates' issuer, subject and subject-alternative-name text (TPM maker, model and firmware version, which are not unique). Paths under the user profile are shown as %LOCALAPPDATA%, %APPDATA% or %USERPROFILE%. Public keys of the probe's own test keys are included; those keys are deleted at the end unless --keep was given.",
        "summary": Value::Object(st.summary.clone()),
        "steps": step_values,
        "keys_created": keys,
        "key_name_prefix": KEY_NAME_PREFIX,
    });

    report
}

/// Entry point from `main`: runs the probe, prints the report to stdout and writes it to a file.
/// Returns the process exit code.
pub fn run(opts: &Options) -> u8 {
    let started = now_unix();
    let kind = match opts.mode {
        Mode::Reopen { .. } => "reopen",
        Mode::ExportBlob { .. } => "export-blob",
        Mode::ImportBlob { .. } => "import-blob",
        _ => "report",
    };
    let path = opts
        .out
        .clone()
        .unwrap_or_else(|| format!("arg-windows-pcp-{kind}-{}.json", unix_to_compact(started)));
    eprintln!("writing the report to {path} (a partial report is kept there after every step)");
    let report = probe_with_checkpoint(opts, Some(&path));
    let text = serde_json::to_string_pretty(&report).expect("JSON serialization");
    println!("{text}");
    match std::fs::write(&path, text.as_bytes()) {
        Ok(()) => {
            eprintln!("report written to {path}");
            0
        }
        Err(e) => {
            eprintln!("could not write the report to {path}: {e}");
            1
        }
    }
}
