//! M2 WP9 (docs/m2/DESIGN.md section 4.8): export (05 section 3.17) and account deletion (06
//! section 3.17). The export file is Bitwarden's JSON layout with Arg's details under `arg`, and
//! Arg's import reads it back without loss. Deletion removes the other devices, deletes the
//! account on the server and wipes the deleting device.

mod common;

use std::path::Path;

use arg_core::{
    ApproveProgress, Core, EnrollProgress, Error, Field, FieldDraft, FieldKind, FieldValue,
    ImportFormat, ItemDraft, ItemKind, ItemView, Phase, SecretEdit, TotpEdit, UrlMatch, UrlView,
};
use arg_proto::Decode;
use arg_proto::keys::AccountKeyWraps;
use common::{Harness, harness, sign_up};
use zeroize::Zeroizing;

const PW: &str = "a fine horse battery staple";
const WRONG: &str = "not the password at all";

fn z(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_string())
}

fn enroll(e: &mut Core, n: &mut Core, email: &str) {
    assert_eq!(
        n.enroll_begin(email, PW).unwrap(),
        EnrollProgress::WaitingForApprover
    );
    let id = e.approve_requests().unwrap()[0].id.clone();
    e.approve_begin(&id, PW).unwrap();
    assert_eq!(
        e.approve_status(&id).unwrap(),
        ApproveProgress::WaitingForCode
    );
    assert_eq!(n.enroll_status().unwrap(), EnrollProgress::EnterCode);
    let ApproveProgress::ShowCode(code) = e.approve_status(&id).unwrap() else {
        panic!("no code");
    };
    n.enroll_enter_code(&code).unwrap();
    assert_eq!(e.approve_confirm(&id).unwrap(), ApproveProgress::Done);
    assert_eq!(n.enroll_status().unwrap(), EnrollProgress::Done);
}

/// The items by title, without ids and versions, with every secret revealed.
fn contents(core: &mut Core) -> Vec<(ItemView, Vec<String>)> {
    let mut out = Vec::new();
    for s in core.list_items("", false).unwrap() {
        let mut v = core.get_item(&s.id).unwrap();
        let mut secrets = Vec::new();
        if v.password_present {
            secrets.push(
                core.reveal_field(&s.id, Field::Password)
                    .unwrap()
                    .to_string(),
            );
        }
        if v.totp.is_some() {
            secrets.push(
                core.reveal_field(&s.id, Field::TotpSecret)
                    .unwrap()
                    .to_string(),
            );
        }
        for (i, f) in v.fields.iter().enumerate() {
            if f.kind == FieldKind::Hidden {
                secrets.push(
                    core.reveal_field(&s.id, Field::Custom(i))
                        .unwrap()
                        .to_string(),
                );
            }
        }
        v.id = String::new();
        v.version = 0;
        out.push((v, secrets));
    }
    out.sort_by(|a, b| a.0.title.cmp(&b.0.title));
    out
}

fn new_core(h: &Harness, name: &str) -> Core {
    let dir = h.dir.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    h.core_at(&dir)
}

#[test]
fn export_reads_back_without_loss() {
    let Some(h) = harness() else { return };
    let mut a = new_core(&h, "a");
    sign_up(&h, &mut a, "export@example.com", PW).unwrap();

    let mut login = ItemDraft::new(ItemKind::Login, "Bank \"main\" ✓");
    login.username = "ann".into();
    login.password = SecretEdit::Set(z("p\\w\n\"d\u{1}"));
    login.urls = vec![
        UrlView {
            url: "https://bank.example/login".into(),
            matching: UrlMatch::Origin,
        },
        UrlView {
            url: "https://example.org/".into(),
            matching: UrlMatch::Domain,
        },
        UrlView {
            url: "https://never.example/".into(),
            matching: UrlMatch::Never,
        },
    ];
    login.totp = TotpEdit::Set(z(
        "otpauth://totp/Bank%20%26%20Co:ann%40x?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Bank%20%26%20Co&algorithm=SHA256&digits=8&period=60",
    ));
    login.notes = "line one\nline \"two\"\ttabbed".into();
    login.tags = vec!["work".into(), "finance".into()];
    login.fields = vec![
        FieldDraft {
            name: "PIN".into(),
            kind: FieldKind::Hidden,
            value: FieldValue::Value(z("4321")),
        },
        FieldDraft {
            name: "Branch".into(),
            kind: FieldKind::Text,
            value: FieldValue::Value(z("North")),
        },
        FieldDraft {
            name: "Portal".into(),
            kind: FieldKind::Url,
            value: FieldValue::Value(z("https://portal.example/")),
        },
    ];
    a.save_item(&login).unwrap();
    let mut code = ItemDraft::new(ItemKind::Totp, "Mail code");
    code.totp = TotpEdit::Set(z("JBSWY3DPEHPK3PXP"));
    code.tags = vec!["finance".into()];
    a.save_item(&code).unwrap();
    // A note with a title only, and an item in the trash, which is not exported.
    a.save_item(&ItemDraft::new(ItemKind::Note, "Empty note"))
        .unwrap();
    let gone = a
        .save_item(&ItemDraft::new(ItemKind::Note, "Gone"))
        .unwrap()
        .0;
    a.delete_item(&gone).unwrap();

    let file = h.dir.join("export.json");
    // A fresh password, checked by the server.
    assert!(a.export(WRONG, &file).is_err());
    assert!(!file.exists());
    assert_eq!(a.export(PW, &file).unwrap().items, 3);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // The layout: Bitwarden's, with Arg's details under `arg`.
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(v["encrypted"], false);
    assert_eq!(v["arg"]["format"], "arg-export");
    assert_eq!(v["arg"]["version"], 1);
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    let bank = items.iter().find(|i| i["arg"]["kind"] == "login").unwrap();
    assert_eq!(bank["type"], 1);
    assert_eq!(bank["login"]["uris"][1]["match"], 0);
    assert_eq!(bank["login"]["uris"][2]["match"], 5);
    assert_eq!(bank["fields"][0]["type"], 1);
    let folder = bank["folderId"].as_str().unwrap();
    let folders = v["folders"].as_array().unwrap();
    assert!(
        folders
            .iter()
            .any(|f| f["id"] == folder && f["name"] == "work")
    );
    let note = items.iter().find(|i| i["arg"]["kind"] == "note").unwrap();
    assert_eq!(note["type"], 2);
    assert!(note["login"].is_null());

    // Another account imports it: the same items, secrets included.
    let mut b = new_core(&h, "b");
    sign_up(&h, &mut b, "import@example.com", PW).unwrap();
    let s = b.import(ImportFormat::BitwardenJson, &file).unwrap();
    assert_eq!((s.imported, s.skipped, s.changed), (3, 0, 0));
    let (left, right) = (contents(&mut a), contents(&mut b));
    assert_eq!(left.len(), 3);
    for (l, r) in left.iter().zip(&right) {
        assert!(l == r, "{} differs after the round trip", l.0.title);
    }

    // Offline (a local unlock), the fresh password cannot be checked.
    a.lock();
    h.set_offline(true);
    a.unlock(PW).unwrap();
    assert_eq!(a.export(PW, &file), Err(Error::Unreachable));
    h.set_offline(false);
}

/// Only the app's settings may stay in a deleted account's data directory.
fn assert_erased(dir: &Path) {
    for f in std::fs::read_dir(dir).unwrap() {
        let name = f.unwrap().file_name().into_string().unwrap();
        assert!(name.starts_with("settings"), "{name} survived the deletion");
    }
}

#[test]
fn deletion_removes_the_account() {
    let Some(h) = harness() else { return };
    let mut a = new_core(&h, "a");
    let mut b = new_core(&h, "b");
    sign_up(&h, &mut a, "delete@example.com", PW).unwrap();
    a.save_item(&ItemDraft::new(ItemKind::Note, "secret note"))
        .unwrap();
    enroll(&mut a, &mut b, "delete@example.com");
    assert_eq!(a.devices().unwrap().len(), 2);

    // A wrong password, or no server, deletes nothing.
    assert!(a.delete_account(WRONG).is_err());
    h.set_offline(true);
    assert_eq!(a.delete_account(PW), Err(Error::Unreachable));
    h.set_offline(false);
    assert_eq!(a.status().phase, Phase::Unlocked);
    assert_eq!(a.devices().unwrap().len(), 2);

    // Two generations of wrapped account keys. The device list, which has to stay where others
    // must still verify it (03 section 4.1), holds none of them.
    a.reregister(PW).unwrap();
    let (wraps, entries): (Vec<Vec<u8>>, Vec<Vec<u8>>) = h.rt.block_on(async {
        let all = |q| sqlx::query_scalar(q).fetch_all(&h.db);
        (
            all("SELECT wraps FROM account_key_wraps ORDER BY generation")
                .await
                .unwrap(),
            all("SELECT statement FROM log_entries").await.unwrap(),
        )
    });
    let mut secret = Vec::new();
    for w in &wraps {
        let w = AccountKeyWraps::from_bytes(w).unwrap();
        secret.extend(w.previous_wrap.map(|b| b.ciphertext.to_vec()));
        secret.push(w.recovery_wrap.ciphertext.to_vec());
    }
    assert_eq!(secret.len(), 3);
    for c in &secret {
        assert!(
            !entries.iter().any(|e| e.windows(c.len()).any(|w| w == c)),
            "a log entry holds a wrapped account key"
        );
    }

    // No client sends evidence about its chip yet (M6), but the server would keep it, and the
    // check below must see it go.
    h.rt.block_on(async {
        sqlx::raw_sql(
            "INSERT INTO device_evidence SELECT user_id, device_id, 'evidence' FROM devices",
        )
        .execute(&h.db)
        .await
        .unwrap()
    });

    a.delete_account(PW).unwrap();
    let st = a.status();
    assert_eq!(st.phase, Phase::NoAccount);
    assert!(st.removal.is_none());
    assert_erased(&h.dir.join("a"));

    // The server keeps nothing of the account: every table but the rate limits' is empty.
    let left: Vec<(String, i64)> = h.rt.block_on(async {
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT table_name::text FROM information_schema.tables WHERE table_schema = 'public'",
        )
        .fetch_all(&h.db)
        .await
        .unwrap();
        let mut out = Vec::new();
        for t in tables {
            let q = format!("SELECT count(*) FROM {t}");
            let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(q))
                .fetch_one(&h.db)
                .await
                .unwrap();
            if n > 0 && t != "rate_events" {
                out.push((t, n));
            }
        }
        out
    });
    assert!(left.is_empty(), "rows left: {left:?}");

    // B could not verify its removal before the deletion: it keeps its encrypted cache, as an
    // offline removed device does (06 section 3.17, step 6), and no password opens it again.
    assert!(b.sync().is_err());
    b.lock();
    assert!(b.unlock(PW).is_err());
    let st = b.status();
    assert_ne!(st.phase, Phase::Unlocked);

    // The address can sign up again.
    let mut c = new_core(&h, "c");
    sign_up(&h, &mut c, "delete@example.com", PW).unwrap();
    assert_eq!(c.list_items("", false).unwrap().len(), 0);
}
