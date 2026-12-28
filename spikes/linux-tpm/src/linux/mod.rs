//! The Linux side of the probe: the TPM connection, the steps, cleanup, and the report file.
//!
//! Every step catches its own errors and records them; a failed TPM call is a finding, not a
//! crash. A panic inside a step is caught, recorded as an `error` step, and the remaining steps
//! (and the cleanup) still run.
//!
//! Resource rule: with no resource manager in between (swtpm and mssim TCTIs), the TPM holds
//! only a few objects and sessions at a time; libtpms v0.10.3 is built with
//! `MAX_LOADED_OBJECTS 3` and `MAX_LOADED_SESSIONS 3` (src/tpm2/TpmProfile_Misc.h, read
//! 2026-12-07). So the probe keeps only the SRK loaded, loads every other key when a step
//! needs it and flushes it right after, and starts one salted session per step.

mod steps;
mod tpm;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use tss_esapi::Context;
use tss_esapi::handles::KeyHandle;
use tss_esapi::structures::{Private, Public};
use zeroize::Zeroizing;

use crate::da::DaParams;
use crate::rc;
use crate::report::{
    Mode, Options, REPORT_FORMAT, Status, TctiSource, code_hex, resolve_tcti, unix_to_compact,
    unix_to_iso8601,
};

/// Error from a TPM or library call, for the report.
#[derive(Clone, Debug)]
pub(crate) struct TpmErr {
    /// What was called, e.g. `TPM2_Unseal`.
    pub(crate) api: String,
    /// The TSS2_RC, when the failure came from the TPM or the TSS.
    pub(crate) rc: Option<u32>,
    /// tss-esapi's or the probe's message.
    pub(crate) message: String,
}

impl TpmErr {
    /// From a tss-esapi error.
    pub(crate) fn new(api: &str, e: &tss_esapi::Error) -> TpmErr {
        use tss_esapi::constants::Tss2ResponseCode;
        let rc = match e {
            tss_esapi::Error::Tss2Error(Tss2ResponseCode::Success) => Some(0),
            tss_esapi::Error::Tss2Error(Tss2ResponseCode::FormatZero(f)) => Some(f.0),
            tss_esapi::Error::Tss2Error(Tss2ResponseCode::FormatOne(f)) => Some(f.0),
            tss_esapi::Error::WrapperError(_) => None,
        };
        TpmErr {
            api: api.to_string(),
            rc,
            message: e.to_string(),
        }
    }

    /// A failure detected by the probe itself (wrong value, parse error).
    pub(crate) fn local(api: &str, message: impl Into<String>) -> TpmErr {
        TpmErr {
            api: api.to_string(),
            rc: None,
            message: message.into(),
        }
    }

    /// True if this is the TPM's response code `base` (any handle/session/parameter number).
    pub(crate) fn is_tpm(&self, base: u32) -> bool {
        self.rc.is_some_and(|c| rc::is_tpm(c, base))
    }

    /// Short name, e.g. `tpm: TPM_RC_AUTH_FAIL (session 1)`.
    pub(crate) fn name(&self) -> String {
        match self.rc {
            Some(c) => rc::describe(c),
            None => "probe or wrapper error".into(),
        }
    }

    /// The `calls[]` entry of a failed call.
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "api": self.api,
            "ok": false,
            "kind": if self.rc.is_some() { "tss2_rc" } else { "wrapper" },
            "code": self.rc.map(code_hex),
            "name": self.name(),
            "message": self.message,
        })
    }
}

impl std::fmt::Display for TpmErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {} ({})", self.api, self.name(), self.message)
    }
}

/// One probe step's record, turned into JSON by [`Step::finish`]. Same shape as the Windows
/// probe's.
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
    pub(crate) fn track<T>(&mut self, label: &str, r: Result<T, TpmErr>) -> Option<T> {
        match r {
            Ok(v) => {
                self.calls.push(json!({ "api": label, "ok": true }));
                Some(v)
            }
            Err(e) => {
                self.calls.push(e.to_json());
                None
            }
        }
    }

    pub(crate) fn err(&mut self, e: &TpmErr) {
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

/// A device key the probe created: its TPM-wrapped blob (only this TPM can load it), the
/// random authValue, and the public key.
#[derive(Clone)]
pub(crate) struct KeyBlob {
    pub(crate) role: &'static str,
    pub(crate) public: Public,
    pub(crate) private: Private,
    pub(crate) auth: Zeroizing<[u8; 32]>,
    /// 65-byte uncompressed SEC1 point (ECC keys).
    pub(crate) point: [u8; 65],
}

/// The local-unlock record of step 5 and what is needed to use it again.
#[derive(Clone)]
pub(crate) struct LocalUnlock {
    pub(crate) record: Vec<u8>,
    /// The test password (not a real one; printed in the README).
    pub(crate) password: Vec<u8>,
    /// The account key the record wraps, to check that opening gives it back.
    pub(crate) ak: Zeroizing<[u8; 32]>,
}

/// What the probe created, for `keys_created` and cleanup.
pub(crate) struct Created {
    pub(crate) role: &'static str,
    pub(crate) kind: &'static str,
    pub(crate) detail: String,
    pub(crate) removed: bool,
}

/// One use of a session for a command that carries a secret (step 7's evidence).
pub(crate) struct SecretCommand {
    pub(crate) command: &'static str,
    pub(crate) secret: &'static str,
    pub(crate) direction: &'static str,
    pub(crate) session: &'static str,
    pub(crate) decrypt: bool,
    pub(crate) encrypt: bool,
}

/// State shared by the steps.
pub(crate) struct State {
    pub(crate) ctx: Option<Context>,
    pub(crate) tcti: String,
    pub(crate) tcti_source: TctiSource,
    pub(crate) simulator: bool,
    pub(crate) include_identifiers: bool,
    pub(crate) srk: Option<KeyHandle>,
    pub(crate) srk_name: Option<Vec<u8>>,
    pub(crate) dk_enc: Option<KeyBlob>,
    pub(crate) dk_sig: Option<KeyBlob>,
    pub(crate) local_unlock: Option<LocalUnlock>,
    pub(crate) da: Option<DaParams>,
    pub(crate) secret_commands: Vec<SecretCommand>,
    pub(crate) work_dir: PathBuf,
    pub(crate) created: Vec<Created>,
    pub(crate) summary: Map<String, Value>,
}

impl State {
    pub(crate) fn answer(&mut self, key: &str, v: Value) {
        self.summary.insert(key.to_string(), v);
    }

    /// Records a secret-carrying command and the session attributes it was sent with.
    pub(crate) fn secret_command(&mut self, c: SecretCommand) {
        if !self
            .secret_commands
            .iter()
            .any(|e| e.command == c.command && e.secret == c.secret)
        {
            self.secret_commands.push(c);
        }
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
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

/// Writes what is known so far, so that a crash still leaves a report.
fn write_partial(path: &str, st: &State, steps: &[Value]) {
    let partial = json!({
        "probe": "arg-linux-tpm-probe",
        "probe_version": env!("CARGO_PKG_VERSION"),
        "report_format": REPORT_FORMAT,
        "partial": true,
        "note": "The probe has not finished, or it crashed after the last step listed. This file is replaced when it finishes. TPM objects the probe created are transient (never made persistent, NV never written). Through /dev/tpmrm0 the kernel flushes them when the connection closes; through swtpm, mssim or /dev/tpm0 there is no resource manager, so they stay loaded until flushed or until the TPM restarts. Files are in work_dir.",
        "summary": Value::Object(st.summary.clone()),
        "steps": steps,
        "work_dir": st.work_dir.display().to_string(),
    });
    if let Ok(text) = serde_json::to_string_pretty(&partial) {
        let _ = std::fs::write(path, text.as_bytes());
    }
}

/// Runs the probe (or the reload) and returns the report.
pub fn probe(opts: &Options) -> Value {
    probe_with_checkpoint(opts, None)
}

fn probe_with_checkpoint(opts: &Options, checkpoint: Option<&str>) -> Value {
    if let Mode::Seal { .. } = opts.mode {
        // main runs `seal` (software only) before it gets here.
        return json!({
            "probe": "arg-linux-tpm-probe",
            "error": "seal is not a TPM mode; the binary runs it without the probe",
        });
    }
    let started = now_unix();
    let t0 = Instant::now();
    let (tcti, tcti_source) = resolve_tcti(opts.tcti.as_deref(), |v| std::env::var(v).ok());
    let work_dir = match &opts.mode {
        Mode::Reload(d) => PathBuf::from(d),
        Mode::Probe | Mode::Seal { .. } => PathBuf::from(
            opts.work_dir
                .clone()
                .unwrap_or_else(|| format!("arg-linux-tpm-work-{}", unix_to_compact(started))),
        ),
    };
    let mut st = State {
        ctx: None,
        simulator: crate::report::tcti_is_simulator(&tcti),
        tcti,
        tcti_source,
        include_identifiers: opts.include_identifiers,
        srk: None,
        srk_name: None,
        dk_enc: None,
        dk_sig: None,
        local_unlock: None,
        da: None,
        secret_commands: Vec::new(),
        work_dir,
        created: Vec::new(),
        summary: Map::new(),
    };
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

    step!("0", "environment", steps::environment(&mut st));
    step!("1", "connect_and_capabilities", steps::connect(&mut st));
    match &opts.mode {
        Mode::Reload(_) => {
            step!("R", "reload_saved_keys", steps::reload(&mut st, opts));
        }
        Mode::Seal { .. } => {}
        Mode::Probe => {
            step!("2", "create_keys", steps::create_keys(&mut st));
            step!("3", "ecdh_and_hpke", steps::ecdh(&mut st, opts));
            step!("4", "ecdsa_p256", steps::ecdsa(&mut st, opts));
            step!(
                "5",
                "local_unlock_object",
                steps::local_unlock(&mut st, opts)
            );
            step!(
                "6",
                "dictionary_attack_parameters",
                steps::dictionary_attack(&mut st)
            );
            step!(
                "7",
                "parameter_encryption",
                steps::parameter_encryption(&mut st)
            );
            step!("8", "attestation_evidence", steps::attestation(&mut st));
            step!(
                "9",
                "save_and_reload",
                steps::save_and_reload(&mut st, opts)
            );
        }
    }
    step!("cleanup", "cleanup", steps::cleanup(&mut st, opts));

    let created: Vec<Value> = st
        .created
        .iter()
        .map(
            |c| json!({ "role": c.role, "kind": c.kind, "detail": c.detail, "removed": c.removed }),
        )
        .collect();
    json!({
        "probe": "arg-linux-tpm-probe",
        "probe_version": env!("CARGO_PKG_VERSION"),
        "report_format": REPORT_FORMAT,
        "started_utc": unix_to_iso8601(started),
        "finished_utc": unix_to_iso8601(now_unix()),
        "duration_ms": t0.elapsed().as_millis() as u64,
        "options": {
            "mode": match &opts.mode {
                Mode::Probe => "probe",
                Mode::Reload(_) => "reload",
                Mode::Seal { .. } => "seal",
            },
            "expect": opts.expect.map(|e| e.as_str()),
            "open_dir": opts.open_dir,
            "tcti": st.tcti,
            "tcti_source": st.tcti_source.describe(),
            "keep": opts.keep,
            "include_identifiers": opts.include_identifiers,
            "ecdh_rounds": opts.ecdh_rounds,
            "sign_rounds": opts.sign_rounds,
            "allow_lockout_risk": opts.allow_lockout_risk,
            "tpm_shutdown": opts.tpm_shutdown,
        },
        "privacy": "No private key and no authValue is ever included. Without --include-identifiers the report has no EK certificate bytes or fingerprints, no EK or SRK public key or name, and no raw attestation structures (their qualified names derive from the SRK); it does include the TPM manufacturer, vendor strings and firmware version, which are not unique. Public keys of the probe's own random test keys are included; those keys exist only for the run unless --keep was given.",
        "summary": Value::Object(st.summary.clone()),
        "steps": step_values,
        "keys_created": created,
        "work_dir": st.work_dir.display().to_string(),
    })
}

/// Entry point from `main`: runs the probe, prints the report to stdout and writes it to a file.
/// Returns the process exit code.
pub fn run(opts: &Options) -> u8 {
    let started = now_unix();
    let path = opts
        .out
        .clone()
        .unwrap_or_else(|| format!("arg-linux-tpm-report-{}.json", unix_to_compact(started)));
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
