// Declaring the app's commands in an AppManifest is what puts them under the ACL.
// Without it, Tauri 2.13.0 lets any local window call any registered app command
// (tauri-2.13.0/src/webview/mod.rs, `Webview::on_message`: the ACL check runs only for
// plugin commands, remote origins, or when `has_app_acl_manifest` is true).
//
// Each name here gets generated `allow-<name>` and `deny-<name>` permissions. Only
// capabilities/main.json decides which of them the window holds.
const APP_COMMANDS: &[&str] = &[
    // Granted to the "main" window by capabilities/main.json.
    "vault_status",
    "unlock_stub",
    // Registered with the invoke handler but granted to nobody: the self-test proves
    // the ACL, not the absence of a handler, is what refuses it.
    "export_secret",
    // Granted only at runtime, only with --self-test (src/main.rs).
    "self_test_report",
];

fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(APP_COMMANDS)),
    )
    .expect("tauri-build failed");
}
