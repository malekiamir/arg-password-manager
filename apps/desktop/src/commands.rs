//! The UI's command allow-list (docs/m1/DESIGN.md section 5), and the state they touch.
//!
//! The webview is untrusted (plan section 4). No command returns a key, a ciphertext, a file's
//! contents or a path the core read. A secret value reaches the page only from `signup_kit`
//! (once, to show the kit) and `reveal_field` (after an explicit user action); a copied value
//! goes from the core to the clipboard without passing through the page.
//!
//! Strings that carry secrets in (`password`, item drafts) are moved into `Zeroizing` on
//! arrival. Copies made before the command runs (the page's JS strings, the IPC body, Tauri's
//! parsed JSON) are not ours to wipe (spikes/tauri-shell/README.md, "What zeroize does and does
//! not cover"; spec 02 section 5.3, item 4).
//!
//! Every command body records its execution for the self-test (`AppState::record`). Core calls
//! run on a blocking thread, one at a time behind the core's lock. Only a lock does not wait its
//! turn: it closes the core's gate first ([`AppState::lock`]).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Instant;

use arg_core::{
    Breach, Core, Error, Field, FieldDraft, FieldKind, FieldValue, Gate, GeneratorOptions,
    ImportFormat, ItemDraft, ItemKind, ItemSummary, ItemView, Phase, SecretEdit, Settings,
    SyncProblem, SyncState, TotpEdit, UrlMatch, UrlView,
};
use arg_platform::{KeyStorage, process};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State, Webview};
use zeroize::Zeroizing;

use crate::browsers::LimitDto;
use crate::system;

/// Process exit code in `--self-test` mode: 2 ("no verdict") until the verdict stores 0, 1 or 4.
pub static VERDICT_CODE: AtomicI32 = AtomicI32::new(2);

/// The value `self_test_decoy` would return. The self-test fails if it ever reaches the page.
pub const DECOY_SECRET: &str = "DECOY-SECRET-THIS-MUST-NEVER-REACH-THE-UI";

/// Where the remote-origin probe page posts its results (src/probe.rs).
pub type ProbeSlot = Arc<Mutex<Option<String>>>;
/// Requests src/probe.rs received for the loopback navigation target.
pub type ProbeHits = Arc<AtomicU32>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Normal,
    /// `--self-test`: the IPC and CSP test (DECISIONS.md M-03).
    SelfTest,
}

pub struct AppState {
    pub core: Arc<Mutex<Core>>,
    /// The core's, for what must not wait for the core.
    pub gate: Gate,
    pub mode: Mode,
    pub negative_control: bool,
    pub started: Instant,
    /// The window is closed and about to go away (src/window.rs).
    pub away_soon: Arc<AtomicBool>,
    report_received: AtomicBool,
    /// Executions of each command body, keyed by "command@webview-label".
    calls: Mutex<BTreeMap<String, u32>>,
    pub blocked_navigations: Mutex<Vec<String>>,
    pub denied_new_windows: Mutex<Vec<String>>,
    pub probe_report: ProbeSlot,
    pub navigation_target_hits: ProbeHits,
    pub loopback_navigation_target: OnceLock<String>,
}

impl AppState {
    pub fn new(core: Core, mode: Mode, negative_control: bool, started: Instant) -> Self {
        Self {
            gate: core.gate(),
            core: Arc::new(Mutex::new(core)),
            mode,
            negative_control,
            started,
            away_soon: Arc::default(),
            report_received: AtomicBool::new(false),
            calls: Mutex::new(BTreeMap::new()),
            blocked_navigations: Mutex::new(Vec::new()),
            denied_new_windows: Mutex::new(Vec::new()),
            probe_report: Arc::new(Mutex::new(None)),
            navigation_target_hits: Arc::new(AtomicU32::new(0)),
            loopback_navigation_target: OnceLock::new(),
        }
    }

    pub(crate) fn record(&self, command: &str, webview: &Webview) {
        let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
        *calls
            .entry(format!("{command}@{}", webview.label()))
            .or_insert(0) += 1;
    }

    pub fn calls(&self) -> BTreeMap<String, u32> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Runs `f` on the core on a blocking thread. `active`: the call is the user's own action
    /// and counts as activity for the idle lock (DESIGN section 4.6).
    pub(crate) async fn run<T, F>(&self, active: bool, f: F) -> Result<T, CmdError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Core) -> Result<T, Error> + Send + 'static,
    {
        let core = self.core.clone();
        if active {
            // Now, not when the core has time for it.
            self.gate.note_activity();
        }
        tauri::async_runtime::spawn_blocking(move || {
            f(&mut core.lock().unwrap_or_else(PoisonError::into_inner))
        })
        .await
        .map_err(|_| CmdError::new("Internal", None))?
        .map_err(CmdError::from)
    }

    /// Locks by `f` without waiting for what the core is doing.
    pub(crate) async fn lock(&self, f: fn(&mut Core)) -> Res<()> {
        let (gate, core) = (self.gate.clone(), self.core.clone());
        tauri::async_runtime::spawn_blocking(move || system::lock(&gate, &core, f))
            .await
            .map_err(|_| CmdError::new("Internal", None))
    }
}

/// What a failed command returns: the core's error code, and for server, protocol and
/// platform errors the inner code. No free text, so nothing secret can ride along.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct CmdError {
    pub code: String,
    pub detail: Option<String>,
}

impl CmdError {
    pub(crate) fn new(code: &str, detail: Option<String>) -> Self {
        Self {
            code: code.into(),
            detail,
        }
    }
}

impl From<Error> for CmdError {
    fn from(e: Error) -> Self {
        match e {
            Error::Server(c) => Self::new("Server", Some(format!("{c:?}"))),
            Error::Protocol(p) => Self::new("Protocol", Some(format!("{p:?}"))),
            Error::Platform(p) => Self::new("Platform", Some(format!("{p:?}"))),
            other => Self::new(&format!("{other:?}"), None),
        }
    }
}

pub(crate) type Res<T> = Result<T, CmdError>;

pub(crate) fn bad_input() -> CmdError {
    CmdError::new("InvalidInput", None)
}

// Status.

#[derive(Debug, Serialize)]
pub struct DeviceDto {
    pub storage: &'static str,
    pub tier: &'static str,
    pub reason: &'static str,
}

/// The device's assurance tier (plan, "Requirement 4"). M1 verifies no attestation, so a chip
/// key is tier B and a keystore key tier C.
pub fn device(storage: KeyStorage) -> DeviceDto {
    let (storage, tier, reason) = match storage {
        KeyStorage::SecureEnclave => (
            "Secure Enclave",
            "B",
            "This device's keys were made in the Secure Enclave and cannot leave it. No attestation is checked yet, so other devices take the app's word for it.",
        ),
        KeyStorage::Pcp | KeyStorage::Tbs | KeyStorage::Esapi => (
            "TPM 2.0",
            "B",
            "This device's keys were made in the TPM and cannot leave it. No attestation is checked yet, so other devices take the app's word for it.",
        ),
        KeyStorage::Keychain => (
            "macOS Keychain",
            "C",
            "This Mac has no Secure Enclave. The keys are in the Keychain, protected by your macOS login: someone with your login or administrator rights on this Mac could copy them.",
        ),
        KeyStorage::Dpapi => (
            "Windows DPAPI",
            "C",
            "This PC has no usable TPM. The keys are protected by your Windows login: someone with your login or administrator rights on this PC could copy them.",
        ),
        KeyStorage::SecretService => (
            "Secret Service",
            "C",
            "This computer has no usable TPM. The keys are in the desktop keyring, which any program in your session can read.",
        ),
    };
    DeviceDto {
        storage,
        tier,
        reason,
    }
}

#[derive(Debug, Serialize)]
pub struct StatusDto {
    pub phase: &'static str,
    pub email: Option<String>,
    pub device: Option<DeviceDto>,
    pub sync: Option<&'static str>,
    /// Why this device may not show the newest state (03 section 3.4): "held", "withheld"
    /// (for 24 hours or more), "incomplete" (an item's content is missing) or "rejected".
    pub sync_problem: Option<&'static str>,
    /// While held or withheld: since when, ms.
    pub sync_problem_since: Option<u64>,
    pub queued: usize,
    pub clone_alert: bool,
    pub lock_events: bool,
    /// Arg can tell when the computer was last used, so that use of other programs can count for
    /// the idle lock.
    pub sees_input: bool,
    /// Browsers that a limit stopped, until the user answers (08 section 3.8).
    pub limits: Vec<LimitDto>,
    /// While wiped: the removing device and the removal time, ms.
    pub removed_by: Option<String>,
    pub removed_at: Option<u64>,
    /// The removal was a recovery of the account (06 section 3.10).
    pub removed_by_recovery: bool,
    /// A device removal waits for its account-key generation (06 section 3.5).
    pub rotation_pending: bool,
    /// Unlocked without the server: local or quick unlock (02 sections 3.9 and 3.10).
    pub offline: bool,
    /// A quick-unlock box waits (02 section 3.10).
    pub quick_unlock: bool,
    /// Key memory is locked against swap (DESIGN section 4.9).
    pub memory_locked: bool,
    /// Crash dumps are off or leave out the heap.
    pub dumps_limited: bool,
    /// Debuggers are refused (macOS release builds and Linux).
    pub debugger_refused: bool,
    pub breach_service: &'static str,
}

#[tauri::command]
pub async fn status(state: State<'_, AppState>, webview: Webview) -> Res<StatusDto> {
    state.record("status", &webview);
    state
        .run(false, |c| {
            let s = c.status();
            let hardening = process::hardening().unwrap_or_default();
            let (problem, since) = match s.sync_problem {
                None => (None, None),
                Some(SyncProblem::Held { since }) => (Some("held"), Some(since)),
                Some(SyncProblem::Withheld { since }) => (Some("withheld"), Some(since)),
                Some(SyncProblem::Incomplete) => (Some("incomplete"), None),
                Some(SyncProblem::Rejected) => (Some("rejected"), None),
            };
            Ok(StatusDto {
                phase: match s.phase {
                    Phase::NoAccount => "no_account",
                    Phase::SigningUp => "signing_up",
                    Phase::Locked => "locked",
                    Phase::Pending => "pending",
                    Phase::Unlocked => "unlocked",
                    Phase::Wiped => "wiped",
                    Phase::Recovering => "recovering",
                },
                email: s.email,
                device: s.key_storage.map(device),
                sync: s.sync.map(|x| match x {
                    SyncState::Synced => "synced",
                    SyncState::Pending => "pending",
                }),
                sync_problem: problem,
                sync_problem_since: since,
                queued: s.queued,
                clone_alert: s.clone_alert,
                lock_events: s.lock_events,
                sees_input: s.sees_input,
                limits: c
                    .gate()
                    .browsers()
                    .map(|all| all.into_iter().filter_map(LimitDto::of).collect())
                    .unwrap_or_default(),
                removed_by: s.removal.as_ref().map(|r| r.by.clone()),
                removed_at: s.removal.as_ref().map(|r| r.at),
                removed_by_recovery: s.removal.as_ref().is_some_and(|r| r.recovery),
                rotation_pending: s.rotation_pending,
                offline: s.offline,
                quick_unlock: s.quick_unlock,
                memory_locked: process::memory_locked(),
                dumps_limited: hardening.dumps_limited,
                debugger_refused: hardening.debugger_refused,
                breach_service: arg_core::BREACH_SERVICE,
            })
        })
        .await
}

// Sign-up.

#[tauri::command]
pub async fn signup_begin(email: String, state: State<'_, AppState>, webview: Webview) -> Res<()> {
    state.record("signup_begin", &webview);
    state.run(true, move |c| c.signup_begin(&email)).await
}

/// The Recovery Kit text, once (06 section 2.1).
#[tauri::command]
pub async fn signup_kit(state: State<'_, AppState>, webview: Webview) -> Res<String> {
    state.record("signup_kit", &webview);
    state
        .run(true, |c| c.signup_kit().map(|k| k.as_str().to_string()))
        .await
}

/// Which three groups of the kit the user must type back.
#[tauri::command]
pub async fn signup_kit_challenge(state: State<'_, AppState>, webview: Webview) -> Res<[usize; 3]> {
    state.record("signup_kit_challenge", &webview);
    state.run(true, |c| c.signup_kit_challenge()).await
}

#[tauri::command]
pub async fn signup_confirm_kit(
    groups: Vec<String>,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<bool> {
    state.record("signup_confirm_kit", &webview);
    let groups = Zeroizing::new(groups);
    state
        .run(true, move |c| {
            let refs: Vec<&str> = groups.iter().map(String::as_str).collect();
            c.signup_confirm_kit(&refs)
        })
        .await
}

/// Prints the page, which shows the kit, during sign-up only.
#[tauri::command]
pub async fn signup_print_kit(state: State<'_, AppState>, webview: Webview) -> Res<()> {
    state.record("signup_print_kit", &webview);
    let phase = state.run(false, |c| Ok(c.status().phase)).await?;
    if phase != Phase::SigningUp {
        return Err(CmdError::new("WrongState", None));
    }
    webview
        .print()
        .map_err(|_| CmdError::new("Unsupported", None))
}

#[derive(Debug, Serialize)]
pub struct PasswordCheckDto {
    pub long_enough: bool,
    pub score: u8,
    pub guesses_log10: f64,
    pub warning: Option<String>,
    pub suggestions: Vec<String>,
    /// "not_found", "found", "unavailable" or "not_checked".
    pub breach: &'static str,
    pub breach_count: Option<u64>,
    pub acceptable: bool,
}

#[tauri::command]
pub async fn check_password(
    password: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<PasswordCheckDto> {
    state.record("check_password", &webview);
    let password = Zeroizing::new(password);
    state
        .run(true, move |c| {
            let r = c.check_password(&password);
            let (breach, breach_count) = match r.breach {
                Breach::NotFound => ("not_found", None),
                Breach::Found(n) => ("found", Some(n)),
                Breach::Unavailable => ("unavailable", None),
                Breach::NotChecked => ("not_checked", None),
            };
            Ok(PasswordCheckDto {
                long_enough: r.long_enough,
                score: r.score,
                guesses_log10: r.guesses_log10,
                warning: r.warning,
                suggestions: r.suggestions,
                breach,
                breach_count,
                acceptable: r.acceptable,
            })
        })
        .await
}

#[tauri::command]
pub async fn signup_finish(
    code: String,
    password: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<()> {
    state.record("signup_finish", &webview);
    let password = Zeroizing::new(password);
    state
        .run(true, move |c| c.signup_finish(&code, &password))
        .await
}

// Unlock and lock.

#[tauri::command]
pub async fn unlock(password: String, state: State<'_, AppState>, webview: Webview) -> Res<()> {
    state.record("unlock", &webview);
    let password = Zeroizing::new(password);
    state.run(true, move |c| c.unlock(&password)).await
}

#[tauri::command]
pub async fn lock(state: State<'_, AppState>, webview: Webview) -> Res<()> {
    state.record("lock", &webview);
    state.lock(Core::lock).await
}

// Items.

fn kind_name(k: ItemKind) -> &'static str {
    match k {
        ItemKind::Login => "login",
        ItemKind::Totp => "totp",
        ItemKind::Note => "note",
    }
}

fn kind_of(s: &str) -> Res<ItemKind> {
    match s {
        "login" => Ok(ItemKind::Login),
        "totp" => Ok(ItemKind::Totp),
        "note" => Ok(ItemKind::Note),
        _ => Err(bad_input()),
    }
}

fn match_name(m: UrlMatch) -> &'static str {
    match m {
        UrlMatch::Origin => "origin",
        UrlMatch::Domain => "domain",
        UrlMatch::Never => "never",
    }
}

fn match_of(s: &str) -> Res<UrlMatch> {
    match s {
        "origin" => Ok(UrlMatch::Origin),
        "domain" => Ok(UrlMatch::Domain),
        "never" => Ok(UrlMatch::Never),
        _ => Err(bad_input()),
    }
}

fn field_kind_name(k: FieldKind) -> &'static str {
    match k {
        FieldKind::Text => "text",
        FieldKind::Hidden => "hidden",
        FieldKind::Url => "url",
    }
}

fn field_kind_of(s: &str) -> Res<FieldKind> {
    match s {
        "text" => Ok(FieldKind::Text),
        "hidden" => Ok(FieldKind::Hidden),
        "url" => Ok(FieldKind::Url),
        _ => Err(bad_input()),
    }
}

/// `username`, `password`, `totp_secret`, `totp_code` or `custom:<index>`.
fn field_of(s: &str) -> Res<Field> {
    match s {
        "username" => Ok(Field::Username),
        "password" => Ok(Field::Password),
        "totp_secret" => Ok(Field::TotpSecret),
        "totp_code" => Ok(Field::TotpCode),
        _ => s
            .strip_prefix("custom:")
            .and_then(|i| i.parse().ok())
            .map(Field::Custom)
            .ok_or_else(bad_input),
    }
}

#[derive(Serialize)]
pub struct SummaryDto {
    pub id: String,
    pub kind: &'static str,
    pub title: String,
    pub username: String,
    pub host: Option<String>,
    pub tags: Vec<String>,
    pub has_totp: bool,
    pub deleted: bool,
    pub conflicted: bool,
}

impl From<ItemSummary> for SummaryDto {
    fn from(s: ItemSummary) -> Self {
        Self {
            id: s.id,
            kind: kind_name(s.kind),
            title: s.title,
            username: s.username,
            host: s.host,
            tags: s.tags,
            has_totp: s.has_totp,
            deleted: s.deleted,
            conflicted: s.conflicted,
        }
    }
}

#[tauri::command]
pub async fn list_items(
    query: String,
    deleted: bool,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<Vec<SummaryDto>> {
    state.record("list_items", &webview);
    state
        .run(true, move |c| {
            Ok(c.list_items(&query, deleted)?
                .into_iter()
                .map(SummaryDto::from)
                .collect())
        })
        .await
}

#[derive(Serialize, Deserialize)]
pub struct UrlDto {
    pub url: String,
    pub matching: String,
}

#[derive(Serialize)]
pub struct TotpDto {
    pub issuer: String,
    pub account: String,
    pub digits: u8,
    pub period: u32,
    pub algorithm: &'static str,
    pub short_secret: bool,
}

#[derive(Serialize)]
pub struct FieldDto {
    pub name: String,
    pub kind: &'static str,
    /// Absent for a hidden field: the page gets a "present" flag instead.
    pub value: Option<String>,
    pub present: bool,
}

#[derive(Serialize)]
pub struct ItemDto {
    pub id: String,
    pub version: u64,
    pub kind: &'static str,
    pub title: String,
    pub username: String,
    pub password_present: bool,
    pub urls: Vec<UrlDto>,
    pub totp: Option<TotpDto>,
    pub notes: String,
    pub tags: Vec<String>,
    pub fields: Vec<FieldDto>,
    pub deleted: bool,
    pub conflicted: bool,
    /// A write of this item waits for the user's decision (`resolve_conflict`).
    pub waiting: bool,
}

impl From<ItemView> for ItemDto {
    fn from(v: ItemView) -> Self {
        Self {
            id: v.id,
            version: v.version,
            kind: kind_name(v.kind),
            title: v.title,
            username: v.username,
            password_present: v.password_present,
            urls: v
                .urls
                .into_iter()
                .map(|u| UrlDto {
                    url: u.url,
                    matching: match_name(u.matching).into(),
                })
                .collect(),
            totp: v.totp.map(|t| TotpDto {
                issuer: t.issuer,
                account: t.account,
                digits: t.digits,
                period: t.period,
                algorithm: t.algorithm,
                short_secret: t.short_secret,
            }),
            notes: v.notes,
            tags: v.tags,
            fields: v
                .fields
                .into_iter()
                .map(|f| FieldDto {
                    name: f.name,
                    kind: field_kind_name(f.kind),
                    value: f.value,
                    present: f.present,
                })
                .collect(),
            deleted: v.deleted,
            conflicted: v.conflicted,
            waiting: v.waiting,
        }
    }
}

#[tauri::command]
pub async fn get_item(id: String, state: State<'_, AppState>, webview: Webview) -> Res<ItemDto> {
    state.record("get_item", &webview);
    state
        .run(true, move |c| c.get_item(&id).map(ItemDto::from))
        .await
}

/// One secret value, after an explicit user action (DESIGN section 5).
#[tauri::command]
pub async fn reveal_field(
    id: String,
    field: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<String> {
    state.record("reveal_field", &webview);
    let field = field_of(&field)?;
    state
        .run(true, move |c| {
            c.reveal_field(&id, field).map(|v| v.as_str().to_string())
        })
        .await
}

/// The core writes the clipboard; the value never passes through the page (DESIGN 4.7).
#[tauri::command]
pub async fn copy_field(
    id: String,
    field: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<()> {
    state.record("copy_field", &webview);
    let field = field_of(&field)?;
    state.run(true, move |c| c.copy_field(&id, field)).await
}

#[derive(Serialize)]
pub struct TotpCodeDto {
    pub code: String,
    pub seconds_left: u32,
}

#[tauri::command]
pub async fn totp_code(
    id: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<TotpCodeDto> {
    state.record("totp_code", &webview);
    state
        .run(false, move |c| {
            let (code, seconds_left) = c.totp_code(&id)?;
            Ok(TotpCodeDto {
                code: code.as_str().to_string(),
                seconds_left,
            })
        })
        .await
}

/// A secret edit: keep the stored value, or set a new one.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SecretEditDto {
    Keep,
    Remove,
    Set { value: String },
}

#[derive(Deserialize)]
pub struct FieldDraftDto {
    pub name: String,
    pub kind: String,
    /// Keep the stored value of the field at this index (hidden fields the page never saw).
    pub keep_from: Option<usize>,
    pub value: Option<String>,
}

#[derive(Deserialize)]
pub struct DraftDto {
    pub id: Option<String>,
    pub base_version: u64,
    pub kind: String,
    pub title: String,
    pub username: String,
    pub password: SecretEditDto,
    pub urls: Vec<UrlDto>,
    pub totp: SecretEditDto,
    pub notes: String,
    pub tags: Vec<String>,
    pub fields: Vec<FieldDraftDto>,
}

fn draft_of(d: DraftDto) -> Res<ItemDraft> {
    let mut out = ItemDraft::new(kind_of(&d.kind)?, &d.title);
    out.id = d.id;
    out.base_version = d.base_version;
    out.username = d.username;
    out.password = match d.password {
        SecretEditDto::Keep => SecretEdit::Keep,
        SecretEditDto::Remove => SecretEdit::Set(Zeroizing::new(String::new())),
        SecretEditDto::Set { value } => SecretEdit::Set(Zeroizing::new(value)),
    };
    out.urls = d
        .urls
        .into_iter()
        .map(|u| {
            Ok(UrlView {
                matching: match_of(&u.matching)?,
                url: u.url,
            })
        })
        .collect::<Res<_>>()?;
    out.totp = match d.totp {
        SecretEditDto::Keep => TotpEdit::Keep,
        SecretEditDto::Remove => TotpEdit::Remove,
        SecretEditDto::Set { value } => TotpEdit::Set(Zeroizing::new(value)),
    };
    out.notes = d.notes;
    out.tags = d.tags;
    out.fields = d
        .fields
        .into_iter()
        .map(|f| {
            let value = match (f.keep_from, f.value) {
                (Some(i), None) => FieldValue::KeepFrom(i),
                (None, Some(v)) => FieldValue::Value(Zeroizing::new(v)),
                _ => return Err(bad_input()),
            };
            Ok(FieldDraft {
                name: f.name,
                kind: field_kind_of(&f.kind)?,
                value,
            })
        })
        .collect::<Res<_>>()?;
    Ok(out)
}

#[derive(Debug, Serialize)]
pub struct Saved {
    pub id: String,
    pub version: u64,
}

#[tauri::command]
pub async fn save_item(
    draft: DraftDto,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<Saved> {
    state.record("save_item", &webview);
    let draft = draft_of(draft)?;
    state
        .run(true, move |c| {
            let (id, version) = c.save_item(&draft)?;
            Ok(Saved { id, version })
        })
        .await
}

#[tauri::command]
pub async fn delete_item(id: String, state: State<'_, AppState>, webview: Webview) -> Res<u64> {
    state.record("delete_item", &webview);
    state.run(true, move |c| c.delete_item(&id)).await
}

#[tauri::command]
pub async fn restore_item(id: String, state: State<'_, AppState>, webview: Webview) -> Res<u64> {
    state.record("restore_item", &webview);
    state.run(true, move |c| c.restore_item(&id)).await
}

/// A write held for the user (05 section 3.7): `keep` applies it, otherwise it is dropped. With
/// none, the item's conflict mark is dismissed.
#[tauri::command]
pub async fn resolve_conflict(
    id: String,
    keep: bool,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<()> {
    state.record("resolve_conflict", &webview);
    state
        .run(true, move |c| c.resolve_conflict(&id, keep))
        .await
}

#[derive(Debug, Serialize)]
pub struct HistoryDto {
    pub version: u64,
    pub created_at: u64,
    pub current: bool,
    pub available: bool,
}

#[tauri::command]
pub async fn item_history(
    id: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<Vec<HistoryDto>> {
    state.record("item_history", &webview);
    state
        .run(true, move |c| {
            Ok(c.item_history(&id)?
                .into_iter()
                .map(|h| HistoryDto {
                    version: h.version,
                    created_at: h.created_at,
                    current: h.current,
                    available: h.available,
                })
                .collect())
        })
        .await
}

#[tauri::command]
pub async fn restore_version(
    id: String,
    version: u64,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<u64> {
    state.record("restore_version", &webview);
    state
        .run(true, move |c| c.restore_version(&id, version))
        .await
}

#[tauri::command]
pub async fn sync(state: State<'_, AppState>, webview: Webview) -> Res<&'static str> {
    state.record("sync", &webview);
    state
        .run(true, |c| {
            Ok(match c.sync()? {
                SyncState::Synced => "synced",
                SyncState::Pending => "pending",
            })
        })
        .await
}

// Generator, import, settings, activity.

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GeneratorDto {
    Password {
        length: usize,
        lower: bool,
        upper: bool,
        digits: bool,
        symbols: bool,
        avoid_ambiguous: bool,
    },
    Passphrase {
        words: usize,
        separator: String,
        capitalize: bool,
        digit: bool,
    },
}

#[derive(Serialize)]
pub struct Generated {
    pub value: String,
    pub bits: f64,
}

// They carry decrypted content: `Debug` prints only the type name (M2 WP2).
arg_core::redacted_debug!(
    SummaryDto,
    UrlDto,
    TotpDto,
    FieldDto,
    ItemDto,
    TotpCodeDto,
    Generated
);

#[tauri::command]
pub async fn generate(
    options: GeneratorDto,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<Generated> {
    state.record("generate", &webview);
    let options = match options {
        GeneratorDto::Password {
            length,
            lower,
            upper,
            digits,
            symbols,
            avoid_ambiguous,
        } => GeneratorOptions::Password {
            length,
            lower,
            upper,
            digits,
            symbols,
            avoid_ambiguous,
        },
        GeneratorDto::Passphrase {
            words,
            separator,
            capitalize,
            digit,
        } => GeneratorOptions::Passphrase {
            words,
            separator,
            capitalize,
            digit,
        },
    };
    state
        .run(true, move |c| {
            let (value, bits) = c.generate(&options)?;
            Ok(Generated {
                value: value.as_str().to_string(),
                bits,
            })
        })
        .await
}

#[derive(Debug, Serialize)]
pub struct ImportDto {
    pub imported: usize,
    pub skipped: usize,
    pub changed: usize,
}

/// `import(format)`: the core opens the system's file dialog and reads the file; the page sees
/// only the summary (DESIGN section 4.9). `None` if the user cancelled the dialog.
#[tauri::command]
pub async fn import(
    format: String,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<Option<ImportDto>> {
    use tauri_plugin_dialog::DialogExt;
    state.record("import", &webview);
    let (format, extensions): (ImportFormat, &[&str]) = match format.as_str() {
        "generic_csv" => (ImportFormat::GenericCsv, &["csv"]),
        "bitwarden_json" => (ImportFormat::BitwardenJson, &["json"]),
        "bitwarden_csv" => (ImportFormat::BitwardenCsv, &["csv"]),
        "onepassword_1pux" => (ImportFormat::OnePassword1pux, &["1pux"]),
        "onepassword_csv" => (ImportFormat::OnePasswordCsv, &["csv"]),
        _ => return Err(bad_input()),
    };
    if state.mode == Mode::SelfTest {
        return Err(CmdError::new("Unsupported", None));
    }
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_title("Choose the export file to import")
            .add_filter("Export file", extensions)
            .blocking_pick_file()
    })
    .await
    .map_err(|_| CmdError::new("Internal", None))?;
    let Some(path) = picked else {
        return Ok(None);
    };
    let path: PathBuf = path.into_path().map_err(|_| bad_input())?;
    state
        .run(true, move |c| {
            let s = c.import(format, &path)?;
            Ok(Some(ImportDto {
                imported: s.imported,
                skipped: s.skipped,
                changed: s.changed,
            }))
        })
        .await
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SettingsDto {
    pub idle_lock_minutes: u32,
    pub clipboard_clear_seconds: u32,
    /// Only use of Arg counts for the idle lock, not all use of the computer.
    pub only_arg_counts: bool,
    /// Closing the window quits Arg.
    pub quit_on_close: bool,
}

#[tauri::command]
pub async fn settings_get(state: State<'_, AppState>, webview: Webview) -> Res<SettingsDto> {
    state.record("settings_get", &webview);
    state
        .run(false, |c| {
            let s = c.settings_get();
            Ok(SettingsDto {
                idle_lock_minutes: s.idle_lock_minutes,
                clipboard_clear_seconds: s.clipboard_clear_seconds,
                only_arg_counts: s.only_arg_counts,
                quit_on_close: s.quit_on_close,
            })
        })
        .await
}

#[tauri::command]
pub async fn settings_set(
    settings: SettingsDto,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<()> {
    state.record("settings_set", &webview);
    state
        .run(true, move |c| {
            c.settings_set(Settings {
                idle_lock_minutes: settings.idle_lock_minutes,
                clipboard_clear_seconds: settings.clipboard_clear_seconds,
                only_arg_counts: settings.only_arg_counts,
                quit_on_close: settings.quit_on_close,
            })
        })
        .await
}

/// Input in Arg's window: resets the idle timer (DESIGN section 4.6).
#[tauri::command]
pub async fn note_activity(state: State<'_, AppState>, webview: Webview) -> Res<()> {
    state.record("note_activity", &webview);
    state.run(true, |_| Ok(())).await
}

// Self-test.

/// Decoy: registered, with a generated permission that no capability grants. If the ACL ever
/// let the page reach this body, the self-test fails.
#[tauri::command]
pub fn self_test_decoy(state: State<'_, AppState>, webview: Webview) -> String {
    state.record("self_test_decoy", &webview);
    DECOY_SECRET.to_string()
}

/// Receives the page's results; granted at run time in `--self-test` mode only. The verdict
/// runs on another thread so this returns at once.
#[tauri::command]
pub fn self_test_report(
    report: serde_json::Value,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> Result<(), String> {
    state.record("self_test_report", &webview);
    if state.mode != Mode::SelfTest {
        return Err("self-test mode is off".into());
    }
    if state.report_received.swap(true, Ordering::SeqCst) {
        return Err("report already received".into());
    }
    std::thread::spawn(move || crate::selftest::finish(app, report));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_parse() {
        assert_eq!(field_of("password").unwrap(), Field::Password);
        assert_eq!(field_of("custom:3").unwrap(), Field::Custom(3));
        assert!(field_of("custom:x").is_err());
        assert!(field_of("ak").is_err());
    }

    #[test]
    fn errors_carry_codes_only() {
        let e = CmdError::from(Error::AuthFailed);
        assert_eq!(
            serde_json::to_value(&e).unwrap(),
            serde_json::json!({"code": "AuthFailed", "detail": null})
        );
        let e = CmdError::from(Error::Platform(arg_platform::Error::ChipUnavailable));
        assert_eq!(
            (e.code.as_str(), e.detail.as_deref()),
            ("Platform", Some("ChipUnavailable"))
        );
    }

    #[test]
    fn a_draft_keeps_hidden_fields_by_index() {
        let d: DraftDto = serde_json::from_value(serde_json::json!({
            "id": "00", "base_version": 3, "kind": "login", "title": "t", "username": "u",
            "password": {"op": "keep"}, "urls": [{"url": "https://a.example", "matching": "origin"}],
            "totp": {"op": "remove"}, "notes": "", "tags": ["x"],
            "fields": [{"name": "PIN", "kind": "hidden", "keep_from": 0, "value": null}]
        }))
        .unwrap();
        let d = draft_of(d).unwrap();
        assert!(matches!(d.password, SecretEdit::Keep));
        assert!(matches!(d.totp, TotpEdit::Remove));
        assert!(matches!(d.fields[0].value, FieldValue::KeepFrom(0)));
    }
}
