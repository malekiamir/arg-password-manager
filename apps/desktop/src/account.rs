//! The M2 commands (docs/m2/DESIGN.md section 5): devices and removal, adding a device (both
//! roles), password change, the Recovery Kit, recovery, local and quick unlock, export, account
//! deletion and notices.
//!
//! The rules of src/commands.rs hold. No command returns a key, `KEK_mp`, a SAS commitment or a
//! nonce. The kit's text reaches the page only from `replace_kit` and `recover_kit`, to show a
//! new kit once. The six digits of `approve_status` are the SAS code the user compares, not a
//! secret. Passwords and kit text arrive into `Zeroizing`.

use std::path::PathBuf;

use arg_core::{
    ApproveProgress, Core, DeviceInfo, EnrollProgress, EnrollmentRequestInfo, GuessLimit, Notice,
    NoticeKind, Phase, RecoverProgress, RecoverState, RecoveryRequestInfo, RemovalOutcome,
    RemoveReason, Tier,
};
use serde::Serialize;
use tauri::{AppHandle, State, Webview};
use zeroize::Zeroizing;

use crate::commands::{AppState, CmdError, Mode, Res, bad_input, device};

fn tier_name(t: Tier) -> &'static str {
    match t {
        Tier::A => "A",
        Tier::B => "B",
        Tier::C => "C",
    }
}

fn reason_name(r: RemoveReason) -> &'static str {
    match r {
        RemoveReason::Retired => "retired",
        RemoveReason::Lost => "lost",
        RemoveReason::Compromised => "compromised",
        RemoveReason::Other => "other",
    }
}

fn reason_of(s: &str) -> Res<RemoveReason> {
    match s {
        "retired" => Ok(RemoveReason::Retired),
        "lost" => Ok(RemoveReason::Lost),
        "compromised" => Ok(RemoveReason::Compromised),
        "other" => Ok(RemoveReason::Other),
        _ => Err(bad_input()),
    }
}

fn recover_state(s: RecoverState) -> &'static str {
    match s {
        RecoverState::Waiting => "waiting",
        RecoverState::Ready => "ready",
        RecoverState::Closed => "closed",
        RecoverState::Unanswered => "unanswered",
    }
}

// Devices and removal.

#[derive(Debug, Serialize)]
pub struct DeviceRowDto {
    pub id: String,
    /// The name that the user gave it.
    pub name: Option<String>,
    pub storage: &'static str,
    pub tier: &'static str,
    /// What the tier means for this device.
    pub tier_reason: &'static str,
    pub fingerprint: String,
    pub added_by: Option<String>,
    pub added_at: u64,
    pub this_device: bool,
}

impl From<DeviceInfo> for DeviceRowDto {
    fn from(d: DeviceInfo) -> Self {
        let shown = device(d.key_storage);
        Self {
            id: d.id,
            name: d.name,
            storage: shown.storage,
            tier: tier_name(d.tier),
            tier_reason: shown.reason,
            fingerprint: d.fingerprint,
            added_by: d.added_by,
            added_at: d.added_at,
            this_device: d.this_device,
        }
    }
}

/// `devices()`: the active devices, after refreshing and verifying the list.
#[tauri::command]
pub async fn devices(state: State<'_, AppState>, webview: Webview) -> Res<Vec<DeviceRowDto>> {
    state.record("devices", &webview);
    state
        .run(true, |c| {
            Ok(c.devices()?.into_iter().map(DeviceRowDto::from).collect())
        })
        .await
}

/// `rename_device(id, name)`: a name that all of the user's devices show. An empty one takes it
/// back (05 section 2.2, rule 8).
#[tauri::command]
pub async fn rename_device(
    id: String,
    name: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<()> {
    state.record("rename_device", &webview);
    state.run(true, move |c| c.rename_device(&id, &name)).await
}

#[derive(Debug, Serialize)]
pub struct RemovalPreviewDto {
    pub device: DeviceRowDto,
    /// Removed with it when the reason is "lost" or "compromised".
    pub introduced: Vec<DeviceRowDto>,
    /// The Recovery Kit came from the removed devices: it must be replaced.
    pub kit_introduced: bool,
}

/// `removal_preview(id)`: what removing `id` takes with it, for the confirmation.
#[tauri::command]
pub async fn removal_preview(
    id: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<RemovalPreviewDto> {
    state.record("removal_preview", &webview);
    state
        .run(true, move |c| {
            let p = c.removal_preview(&id)?;
            Ok(RemovalPreviewDto {
                device: p.device.into(),
                introduced: p.introduced.into_iter().map(DeviceRowDto::from).collect(),
                kit_introduced: p.kit_introduced,
            })
        })
        .await
}

#[derive(Serialize)]
pub struct RemovalOutcomeDto {
    pub removed: Vec<String>,
    pub rotated: bool,
    pub kit_replacement_required: bool,
    /// Titles of the items the removed devices could read, to change (06 section 3.5, step 5).
    pub exposed: Vec<String>,
}

arg_core::redacted_debug!(RemovalOutcomeDto);

/// `remove_device(id, reason, used_unlocked, password, new_password)` (06 section 3.5).
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn remove_device(
    id: String,
    reason: String,
    used_unlocked: bool,
    password: String,
    new_password: Option<String>,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<RemovalOutcomeDto> {
    state.record("remove_device", &webview);
    let password = Zeroizing::new(password);
    let new_password = new_password.filter(|p| !p.is_empty()).map(Zeroizing::new);
    let reason = reason_of(&reason)?;
    state
        .run(true, move |c| {
            // Titles before the removal: removing this device itself wipes the vault.
            let titles: Vec<(String, String)> = c
                .list_items("", false)
                .map(|l| l.into_iter().map(|s| (s.id, s.title)).collect())
                .unwrap_or_default();
            let RemovalOutcome {
                removed,
                rotated,
                kit_replacement_required,
                exposed,
            } = c.remove_device(
                &id,
                reason,
                used_unlocked,
                &password,
                new_password.as_ref().map(|p| p.as_str()),
            )?;
            let exposed = exposed
                .iter()
                .map(|e| {
                    titles
                        .iter()
                        .find(|(i, _)| i == e)
                        .map_or_else(|| e.clone(), |(_, t)| t.clone())
                })
                .collect();
            Ok(RemovalOutcomeDto {
                removed,
                rotated,
                kit_replacement_required,
                exposed,
            })
        })
        .await
}

// Adding a device: the approver.

#[derive(Debug, Serialize)]
pub struct RequestDto {
    pub id: String,
    pub device_id: String,
    pub storage: &'static str,
    pub tier: &'static str,
    pub tier_reason: &'static str,
    /// Server-reported: when and from which network.
    pub requested_at: u64,
    pub network: String,
}

impl From<EnrollmentRequestInfo> for RequestDto {
    fn from(r: EnrollmentRequestInfo) -> Self {
        let shown = device(r.key_storage);
        Self {
            id: r.id,
            device_id: r.device_id,
            storage: shown.storage,
            tier: tier_name(r.tier),
            tier_reason: shown.reason,
            requested_at: r.requested_at,
            network: r.network,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ApproveDto {
    /// "waiting_for_code", "show_code", "waiting_for_device" or "done".
    pub state: &'static str,
    /// The six digits to show, in "show_code".
    pub code: Option<String>,
}

impl From<ApproveProgress> for ApproveDto {
    fn from(p: ApproveProgress) -> Self {
        let (state, code) = match p {
            ApproveProgress::WaitingForCode => ("waiting_for_code", None),
            ApproveProgress::ShowCode(c) => ("show_code", Some(c)),
            ApproveProgress::WaitingForDevice => ("waiting_for_device", None),
            ApproveProgress::Done => ("done", None),
        };
        Self { state, code }
    }
}

#[tauri::command]
pub async fn approve_requests(
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<Vec<RequestDto>> {
    state.record("approve_requests", &webview);
    // The page asks every two seconds while its screen is open, so this is no user activity.
    state
        .run(false, |c| {
            Ok(c.approve_requests()?
                .into_iter()
                .map(RequestDto::from)
                .collect())
        })
        .await
}

/// `approve_begin(id, password)`: a fresh password, then the offer.
#[tauri::command]
pub async fn approve_begin(
    id: String,
    password: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<RequestDto> {
    state.record("approve_begin", &webview);
    let password = Zeroizing::new(password);
    state
        .run(true, move |c| {
            c.approve_begin(&id, &password).map(RequestDto::from)
        })
        .await
}

#[tauri::command]
pub async fn approve_status(
    id: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<ApproveDto> {
    state.record("approve_status", &webview);
    state
        .run(false, move |c| c.approve_status(&id).map(ApproveDto::from))
        .await
}

/// `approve_confirm(id)`: the user saw "Code accepted" on the new device.
#[tauri::command]
pub async fn approve_confirm(
    id: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<ApproveDto> {
    state.record("approve_confirm", &webview);
    state
        .run(true, move |c| c.approve_confirm(&id).map(ApproveDto::from))
        .await
}

#[tauri::command]
pub async fn approve_cancel(id: String, state: State<'_, AppState>, webview: Webview) -> Res<()> {
    state.record("approve_cancel", &webview);
    state.run(true, move |c| c.approve_cancel(&id)).await
}

// Adding a device: the new device.

fn enroll_state(p: EnrollProgress) -> &'static str {
    match p {
        EnrollProgress::WaitingForApprover => "waiting_for_approver",
        EnrollProgress::EnterCode => "enter_code",
        EnrollProgress::WaitingForApproval => "waiting_for_approval",
        EnrollProgress::Done => "done",
    }
}

/// `enroll_begin(email, password)` (06 section 3.4.1, SAS mode).
#[tauri::command]
pub async fn enroll_begin(
    email: String,
    password: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<&'static str> {
    state.record("enroll_begin", &webview);
    let password = Zeroizing::new(password);
    state
        .run(true, move |c| {
            c.enroll_begin(&email, &password).map(enroll_state)
        })
        .await
}

#[tauri::command]
pub async fn enroll_status(state: State<'_, AppState>, webview: Webview) -> Res<&'static str> {
    state.record("enroll_status", &webview);
    state
        .run(false, |c| c.enroll_status().map(enroll_state))
        .await
}

#[tauri::command]
pub async fn enroll_enter_code(
    digits: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<&'static str> {
    state.record("enroll_enter_code", &webview);
    state
        .run(true, move |c| {
            c.enroll_enter_code(&digits).map(enroll_state)
        })
        .await
}

#[tauri::command]
pub async fn enroll_cancel(state: State<'_, AppState>, webview: Webview) -> Res<()> {
    state.record("enroll_cancel", &webview);
    state.run(true, |c| c.enroll_cancel()).await
}

// Password and Recovery Kit.

/// `change_password(current, new)` (02 section 3.6).
#[tauri::command]
pub async fn change_password(
    current: String,
    new: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<()> {
    state.record("change_password", &webview);
    let current = Zeroizing::new(current);
    let new = Zeroizing::new(new);
    state
        .run(true, move |c| c.change_password(&current, &new))
        .await
}

/// `replace_kit()`: the new kit's text, to show once (06 section 3.7).
#[tauri::command]
pub async fn replace_kit(state: State<'_, AppState>, webview: Webview) -> Res<String> {
    state.record("replace_kit", &webview);
    state
        .run(true, |c| c.replace_kit().map(|k| k.as_str().to_string()))
        .await
}

#[tauri::command]
pub async fn replace_kit_challenge(
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<[usize; 3]> {
    state.record("replace_kit_challenge", &webview);
    state.run(true, |c| c.replace_kit_challenge()).await
}

/// `replace_kit_confirm(groups, password)`: whether the groups matched; the replacement
/// commits when they did.
#[tauri::command]
pub async fn replace_kit_confirm(
    groups: Vec<String>,
    password: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<bool> {
    state.record("replace_kit_confirm", &webview);
    let groups = Zeroizing::new(groups);
    let password = Zeroizing::new(password);
    state
        .run(true, move |c| {
            let refs: Vec<&str> = groups.iter().map(String::as_str).collect();
            c.replace_kit_confirm(&refs, &password)
        })
        .await
}

/// Prints the page while it shows a new kit: during recovery, or unlocked for a replacement.
#[tauri::command]
pub async fn print_kit(state: State<'_, AppState>, webview: Webview) -> Res<()> {
    state.record("print_kit", &webview);
    let phase = state.run(false, |c| Ok(c.status().phase)).await?;
    if !matches!(phase, Phase::Recovering | Phase::Unlocked) {
        return Err(CmdError::new("WrongState", None));
    }
    webview
        .print()
        .map_err(|_| CmdError::new("Unsupported", None))
}

// Recovery with the kit.

#[derive(Debug, Serialize)]
pub struct RecoverDto {
    /// "waiting", "ready", "closed" or "unanswered".
    pub state: &'static str,
    pub end_time: u64,
}

impl From<RecoverProgress> for RecoverDto {
    fn from(p: RecoverProgress) -> Self {
        Self {
            state: recover_state(p.state),
            end_time: p.end_time,
        }
    }
}

/// `recover_begin(kit_text, password)` (06 section 3.8): the password is optional and shortens
/// the waiting period when it is right.
#[tauri::command]
pub async fn recover_begin(
    kit_text: String,
    password: Option<String>,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<RecoverDto> {
    state.record("recover_begin", &webview);
    let kit_text = Zeroizing::new(kit_text);
    let password = password.filter(|p| !p.is_empty()).map(Zeroizing::new);
    state
        .run(true, move |c| {
            c.recover_begin(&kit_text, password.as_ref().map(|p| p.as_str()))
                .map(RecoverDto::from)
        })
        .await
}

#[tauri::command]
pub async fn recover_status(state: State<'_, AppState>, webview: Webview) -> Res<RecoverDto> {
    state.record("recover_status", &webview);
    state
        .run(false, |c| c.recover_status().map(RecoverDto::from))
        .await
}

/// `recover_kit()`: the new kit's text, to show once (06 section 3.10, step 2).
#[tauri::command]
pub async fn recover_kit(state: State<'_, AppState>, webview: Webview) -> Res<String> {
    state.record("recover_kit", &webview);
    state
        .run(true, |c| c.recover_kit().map(|k| k.as_str().to_string()))
        .await
}

#[tauri::command]
pub async fn recover_kit_challenge(
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<[usize; 3]> {
    state.record("recover_kit_challenge", &webview);
    state.run(true, |c| c.recover_kit_challenge()).await
}

#[tauri::command]
pub async fn recover_confirm_kit(
    groups: Vec<String>,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<bool> {
    state.record("recover_confirm_kit", &webview);
    let groups = Zeroizing::new(groups);
    state
        .run(true, move |c| {
            let refs: Vec<&str> = groups.iter().map(String::as_str).collect();
            c.recover_confirm_kit(&refs)
        })
        .await
}

/// `recover_finish(password)`: the new master password; any that passes the policy (M2-07).
#[tauri::command]
pub async fn recover_finish(
    password: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<()> {
    state.record("recover_finish", &webview);
    let password = Zeroizing::new(password);
    state.run(true, move |c| c.recover_finish(&password)).await
}

#[tauri::command]
pub async fn recover_cancel(state: State<'_, AppState>, webview: Webview) -> Res<()> {
    state.record("recover_cancel", &webview);
    state.run(true, |c| c.recover_cancel()).await
}

/// `cancel_recovery(id, password)`: cancels another device's request, after a fresh password.
#[tauri::command]
pub async fn cancel_recovery(
    id: String,
    password: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<()> {
    state.record("cancel_recovery", &webview);
    let password = Zeroizing::new(password);
    state
        .run(true, move |c| c.cancel_recovery(&id, &password))
        .await
}

// Local and quick unlock.

#[derive(Debug, Serialize)]
pub struct LocalUnlockDto {
    /// The offline window `W` in days; 0 is off.
    pub window_days: u32,
    /// A local-unlock record exists now.
    pub record: bool,
    /// The record rests on the keystore or on a TPM without lockout: tier C protection.
    pub tier_c: bool,
    /// "no_record", "tpm_lockout", "presence_then_offline", "chip_then_offline" or "none".
    pub guess_limit: &'static str,
    pub max_auth_fail: Option<u32>,
    /// Seconds after which the TPM forgives one failure.
    pub lockout_interval: Option<u32>,
    pub quick_unlock: bool,
    /// 07 provides a presence-gated key here (macOS with a Secure Enclave).
    pub quick_available: bool,
}

#[tauri::command]
pub async fn local_unlock_settings(
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<LocalUnlockDto> {
    state.record("local_unlock_settings", &webview);
    state
        .run(false, |c| {
            let s = c.local_unlock_settings()?;
            let (guess_limit, max_auth_fail, lockout_interval) = match s.guess_limit {
                GuessLimit::NoRecord => ("no_record", None, None),
                GuessLimit::TpmLockout {
                    max_auth_fail,
                    lockout_interval,
                } => ("tpm_lockout", Some(max_auth_fail), Some(lockout_interval)),
                GuessLimit::PresenceThenOffline => ("presence_then_offline", None, None),
                GuessLimit::ChipThenOffline => ("chip_then_offline", None, None),
                GuessLimit::None => ("none", None, None),
            };
            Ok(LocalUnlockDto {
                window_days: s.window_days,
                record: s.record,
                tier_c: s.tier_c,
                guess_limit,
                max_auth_fail,
                lockout_interval,
                quick_unlock: s.quick_unlock,
                quick_available: s.quick_available,
            })
        })
        .await
}

#[tauri::command]
pub async fn set_offline_window(
    days: u32,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<()> {
    state.record("set_offline_window", &webview);
    state.run(true, move |c| c.set_offline_window(days)).await
}

#[tauri::command]
pub async fn set_quick_unlock(on: bool, state: State<'_, AppState>, webview: Webview) -> Res<()> {
    state.record("set_quick_unlock", &webview);
    state.run(true, move |c| c.set_quick_unlock(on)).await
}

/// `quick_unlock()` (02 section 3.10): Touch ID opens the box.
#[tauri::command]
pub async fn quick_unlock(state: State<'_, AppState>, webview: Webview) -> Res<()> {
    state.record("quick_unlock", &webview);
    state.run(true, |c| c.quick_unlock()).await
}

/// Lock so that the next unlock needs the master password (02 section 3.10, step 3).
#[tauri::command]
pub async fn lock_with_password(state: State<'_, AppState>, webview: Webview) -> Res<()> {
    state.record("lock_with_password", &webview);
    state.lock(Core::lock_with_password).await
}

// Export, deletion, notices.

#[derive(Debug, Serialize)]
pub struct ExportDto {
    pub items: usize,
    /// Left out: shared with the user as fill-only (05 section 3.17, rule 2).
    pub fill_only: usize,
    /// Vaults left out: closed or unconfirmed.
    pub vaults_left_out: usize,
}

/// `export(password)` (05 section 3.17; DESIGN section 4.8): the user picks the file in the
/// system's save dialog; the core writes it. `None` if the dialog was cancelled.
#[tauri::command]
pub async fn export(
    password: String,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<Option<ExportDto>> {
    use tauri_plugin_dialog::DialogExt;
    state.record("export", &webview);
    let password = Zeroizing::new(password);
    let phase = state.run(false, |c| Ok(c.status().phase)).await?;
    if phase != Phase::Unlocked {
        return Err(CmdError::new("Locked", None));
    }
    if state.mode == Mode::SelfTest {
        return Err(CmdError::new("Unsupported", None));
    }
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_title("Save the unencrypted export")
            .set_file_name("arg-export.json")
            .add_filter("JSON", &["json"])
            .blocking_save_file()
    })
    .await
    .map_err(|_| CmdError::new("Internal", None))?;
    let Some(path) = picked else {
        return Ok(None);
    };
    let path: PathBuf = path.into_path().map_err(|_| bad_input())?;
    state
        .run(true, move |c| {
            let s = c.export(&password, &path)?;
            Ok(Some(ExportDto {
                items: s.items,
                fill_only: s.fill_only,
                vaults_left_out: s.vaults_left_out,
            }))
        })
        .await
}

/// `delete_account(password)` (06 section 3.17).
#[tauri::command]
pub async fn delete_account(
    password: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<()> {
    state.record("delete_account", &webview);
    let password = Zeroizing::new(password);
    state.run(true, move |c| c.delete_account(&password)).await
}

#[derive(Debug, Serialize)]
pub struct RecoveryRequestDto {
    pub id: String,
    pub device_id: String,
    pub storage: &'static str,
    pub end_time: u64,
    pub state: &'static str,
    pub cancelled_by_kit: bool,
}

impl From<RecoveryRequestInfo> for RecoveryRequestDto {
    fn from(r: RecoveryRequestInfo) -> Self {
        Self {
            id: r.id,
            device_id: r.device_id,
            storage: device(r.key_storage).storage,
            end_time: r.end_time,
            state: recover_state(r.state),
            cancelled_by_kit: r.cancelled_by_kit,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct NoticeDto {
    /// "device_added", "device_removed", "kit_replaced", "recovery_contact_added",
    /// "recovery_contact_removed", "account_recovered", "new_generation", "recovery_request",
    /// "new_device_login" or "login_failures".
    pub kind: &'static str,
    pub at: u64,
    pub device: Option<String>,
    pub device_name: Option<String>,
    pub storage: Option<&'static str>,
    pub tier: Option<&'static str>,
    pub by: Option<String>,
    pub by_name: Option<String>,
    pub by_this_device: bool,
    pub active: bool,
    pub removal_reason: Option<&'static str>,
    pub request: Option<RecoveryRequestDto>,
    pub network: Option<String>,
    pub failures: u32,
    pub server_reported: bool,
    pub prominent: bool,
}

impl From<Notice> for NoticeDto {
    fn from(n: Notice) -> Self {
        Self {
            kind: match n.kind {
                NoticeKind::DeviceAdded => "device_added",
                NoticeKind::DeviceRemoved => "device_removed",
                NoticeKind::KitReplaced => "kit_replaced",
                NoticeKind::RecoveryContactAdded => "recovery_contact_added",
                NoticeKind::RecoveryContactRemoved => "recovery_contact_removed",
                NoticeKind::AccountRecovered => "account_recovered",
                NoticeKind::NewGeneration => "new_generation",
                NoticeKind::RecoveryRequest => "recovery_request",
                NoticeKind::NewDeviceLogin => "new_device_login",
                NoticeKind::LoginFailures => "login_failures",
            },
            at: n.at,
            device: n.device,
            device_name: n.device_name,
            storage: n.key_storage.map(|k| device(k).storage),
            tier: n.tier.map(tier_name),
            by: n.by,
            by_name: n.by_name,
            by_this_device: n.by_this_device,
            active: n.active,
            removal_reason: n.removal_reason.map(reason_name),
            request: n.request.map(RecoveryRequestDto::from),
            network: n.network,
            failures: n.failures,
            server_reported: n.server_reported,
            prominent: n.prominent,
        }
    }
}

/// `notices()` (06 section 3.15): verified notices, and the server's alerts labelled as such.
#[tauri::command]
pub async fn notices(state: State<'_, AppState>, webview: Webview) -> Res<Vec<NoticeDto>> {
    state.record("notices", &webview);
    state
        .run(false, |c| {
            Ok(c.notices()?.into_iter().map(NoticeDto::from).collect())
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_round_trip_and_refuse_others() {
        for r in ["retired", "lost", "compromised", "other"] {
            assert_eq!(reason_name(reason_of(r).unwrap()), r);
        }
        assert!(reason_of("stolen").is_err());
    }

    #[test]
    fn approve_progress_carries_the_code_only_when_shown() {
        let d = ApproveDto::from(ApproveProgress::ShowCode("123456".into()));
        assert_eq!((d.state, d.code.as_deref()), ("show_code", Some("123456")));
        assert_eq!(ApproveDto::from(ApproveProgress::Done).code, None);
    }
}
