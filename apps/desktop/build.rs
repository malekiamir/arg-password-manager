// Declaring the app's commands in an AppManifest is what puts them under the ACL. Without
// it, Tauri 2.13.0 lets any local window call any registered app command
// (tauri-2.13.0/src/webview/mod.rs, `Webview::on_message`; spikes/tauri-shell/README F-1).
//
// Each name here gets generated `allow-<name>` and `deny-<name>` permissions. Only
// capabilities/main.json, and src/main.rs in --self-test mode, decide which a window holds.
const APP_COMMANDS: &[&str] = &[
    // Granted to the "main" window by capabilities/main.json (DESIGN section 5).
    "status",
    "signup_begin",
    "signup_kit",
    "signup_kit_challenge",
    "signup_confirm_kit",
    "signup_print_kit",
    "check_password",
    "signup_finish",
    "unlock",
    "lock",
    "list_items",
    "get_item",
    "reveal_field",
    "copy_field",
    "totp_code",
    "save_item",
    "delete_item",
    "restore_item",
    "resolve_conflict",
    "item_history",
    "restore_version",
    "sync",
    "generate",
    "import",
    "settings_get",
    "settings_set",
    "note_activity",
    // M2 (docs/m2/DESIGN.md section 5).
    "devices",
    "removal_preview",
    "remove_device",
    "approve_requests",
    "approve_begin",
    "approve_status",
    "approve_confirm",
    "approve_cancel",
    "enroll_begin",
    "enroll_status",
    "enroll_enter_code",
    "enroll_cancel",
    "change_password",
    "replace_kit",
    "replace_kit_challenge",
    "replace_kit_confirm",
    "print_kit",
    "recover_begin",
    "recover_status",
    "recover_kit",
    "recover_kit_challenge",
    "recover_confirm_kit",
    "recover_finish",
    "recover_cancel",
    "cancel_recovery",
    "local_unlock_settings",
    "set_offline_window",
    "set_quick_unlock",
    "quick_unlock",
    "lock_with_password",
    "export",
    "delete_account",
    "notices",
    // M3 (docs/m3/DESIGN.md section 7).
    "rename_device",
    "browsers",
    "set_browser_enabled",
    "pair_begin",
    "pair_status",
    "pair_copy_code",
    "pair_accept",
    "pair_cancel",
    "disconnect_browser",
    "fills",
    "answer_limit",
    "quit",
    // Registered with the invoke handler but granted to nobody: the self-test proves the
    // ACL, not the absence of a handler, is what refuses it.
    "self_test_decoy",
    // Granted only at run time, only with --self-test (src/main.rs).
    "self_test_report",
];

fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(APP_COMMANDS)),
    )
    .expect("tauri-build failed");
}
