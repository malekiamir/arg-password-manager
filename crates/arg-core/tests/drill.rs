//! The no-plaintext-on-disk drill (DESIGN section 8.5), headless with the software chip, or on a
//! Mac with the Secure Enclave: `ARG_TEST_CHIP=secure-enclave` (tests/common/mod.rs).
//!
//! 1. Through the command API: sign-up, ten items with a canary in every field type (title,
//!    user name, password, URL, notes, tags, TOTP seed, custom field names and values), an
//!    edit, a deletion, an import, sync, lock and quit.
//! 2. Scan the profile directory, every file written to the temporary directory during the
//!    test, and a dump of the server database.
//! 3. Look for each canary as UTF-8, UTF-16LE, base64, hex and lowercase. Any match fails.
//!
//! 4. M2: then an export, whose file must hold the live items' canaries and nothing older, and
//!    the account's deletion, after which the profile keeps only the app's settings and the
//!    server database no row but rate-limit events.
//!
//! 5. The server's log, of the whole run: every line holds only fields of the allow-list, and
//!    none holds a canary, the address, an id or a kit.
//!
//! 6. A second test does the scan for a device that joins, one that is lost and one that
//!    recovers, at each stage where a device could stop, with the kits as canaries too.
//!
//! The core writes no logs, so there are none to scan; the import file, which is the user's own
//! plaintext, is deleted before the scan as the app tells the user to.

mod common;

use std::path::Path;
use std::time::{Duration, SystemTime};

use arg_core::{
    Core, FieldDraft, FieldKind, FieldValue, ImportFormat, ItemDraft, ItemKind, Phase, SecretEdit,
    TotpEdit, UrlMatch, UrlView,
};
use arg_proto::lifecycle::RecoveryKit;
use common::{Harness, approve, confirm_new_kit, core_in, end_waiting, harness, sign_up};
use zeroize::Zeroizing;

const PW: &str = "drill horse battery staple violin";

fn z(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_string())
}

fn base32(b: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut buf, mut bits) = (String::new(), 0u32, 0u32);
    for &x in b {
        buf = (buf << 8) | u32::from(x);
        bits += 8;
        while bits >= 5 {
            out.push(A[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
        buf &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn b64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// Every form of `canary` the drill looks for.
fn forms(canary: &[u8]) -> Vec<Vec<u8>> {
    let mut v = vec![canary.to_vec(), canary.to_ascii_lowercase()];
    v.push(
        String::from_utf8_lossy(canary)
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect(),
    );
    let hex: String = canary.iter().map(|b| format!("{b:02x}")).collect();
    v.push(hex.clone().into_bytes());
    v.push(hex.to_uppercase().into_bytes());
    // Base64 at each of the three alignments, without the characters that depend on the
    // neighbouring bytes.
    for off in 0..3usize {
        let mut padded = vec![0u8; off];
        padded.extend_from_slice(canary);
        let e = b64(&padded);
        let skip = (off * 4).div_ceil(3);
        let core = &e[skip..e.len().saturating_sub(4)];
        if core.len() >= 8 {
            v.push(core.as_bytes().to_vec());
        }
    }
    v
}

/// Whether `needle` is in `hay`. With memchr, because on Linux the scan also reads PostgreSQL's
/// 16 MB log files in `/tmp`: comparing window by window took more than 100 seconds there.
fn find(hay: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(hay, needle).is_some()
}

fn files(dir: &Path, since: SystemTime, out: &mut Vec<std::path::PathBuf>, depth: usize) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if m.is_dir() && depth > 0 {
            files(&p, since, out, depth - 1);
        } else if m.is_file() && m.modified().is_ok_and(|t| t >= since) && m.len() < 64 << 20 {
            out.push(p);
        }
    }
}

/// What a run has written: the harness's data directories, every file written to the temporary
/// directory since `start`, and a dump of the server's database.
fn written(h: &Harness, start: SystemTime) -> Vec<(String, Vec<u8>)> {
    let mut targets = Vec::new();
    files(&h.dir, SystemTime::UNIX_EPOCH, &mut targets, 4);
    assert!(
        targets.iter().any(|p| p.ends_with("cache.sqlite")),
        "{targets:?}"
    );
    files(&std::env::temp_dir(), start, &mut targets, 3);
    let mut blobs: Vec<(String, Vec<u8>)> = targets
        .iter()
        .filter_map(|p| Some((p.display().to_string(), std::fs::read(p).ok()?)))
        .collect();
    let dump: Vec<String> = h.rt.block_on(async {
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT table_name::text FROM information_schema.tables WHERE table_schema = 'public'",
        )
        .fetch_all(&h.db)
        .await
        .unwrap();
        let mut rows = Vec::new();
        for t in tables {
            let q = format!("SELECT row_to_json(x)::text FROM {t} x");
            let r: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(q))
                .fetch_all(&h.db)
                .await
                .unwrap();
            rows.extend(r);
        }
        rows
    });
    assert!(dump.len() > 10, "the dump holds the account's rows");
    blobs.push(("server database".into(), dump.join("\n").into_bytes()));
    blobs
}

/// Where a canary is in `blobs`, in any form.
fn leaks(canaries: &[impl AsRef<[u8]>], blobs: &[(String, Vec<u8>)]) -> Vec<String> {
    let mut found = Vec::new();
    for canary in canaries {
        let canary = canary.as_ref();
        for form in forms(canary) {
            for (name, data) in blobs {
                if find(data, &form) {
                    found.push(format!(
                        "{} as {:?} in {name}",
                        String::from_utf8_lossy(canary),
                        String::from_utf8_lossy(&form)
                    ));
                }
            }
        }
    }
    found
}

#[test]
fn no_plaintext_reaches_disk() {
    let Some(h) = harness() else { return };
    let start = SystemTime::now() - Duration::from_secs(1);
    let tag = arg_proto::types::Id::random().unwrap().to_string()[..8].to_uppercase();
    let c = |what: &str, i: usize| format!("QX{tag}{what}{i:02}ZK");
    let mut canaries: Vec<String> = Vec::new();

    let mut core = h.core();
    let kit = sign_up(&h, &mut core, "drill@example.org", PW).unwrap();
    let mut ids = Vec::new();
    for i in 0..10 {
        let kind = match i {
            0..=5 => ItemKind::Login,
            6 | 7 => ItemKind::Note,
            _ => ItemKind::Totp,
        };
        let seed = format!("SEED{tag}{i:02}").into_bytes();
        let mut d = ItemDraft::new(kind, &c("TITLE", i));
        if kind == ItemKind::Login {
            d.username = c("USER", i);
            d.password = SecretEdit::Set(z(&c("PASS", i)));
            d.urls = vec![UrlView {
                url: format!("https://{}.example/", c("HOST", i).to_lowercase()),
                matching: UrlMatch::Origin,
            }];
            canaries.extend([c("USER", i), c("PASS", i), c("HOST", i)]);
        }
        if kind != ItemKind::Note {
            d.totp = TotpEdit::Set(z(&format!(
                "otpauth://totp/{}:{}?secret={}&issuer={}",
                c("ISSUER", i),
                c("ACCOUNT", i),
                base32(&seed),
                c("ISSUER", i)
            )));
            canaries.extend([
                c("ISSUER", i),
                c("ACCOUNT", i),
                String::from_utf8(seed.clone()).unwrap(),
                base32(&seed),
            ]);
        }
        d.notes = c("NOTES", i);
        d.tags = vec![c("TAG", i)];
        d.fields = vec![
            FieldDraft {
                name: c("FNAME", i),
                kind: FieldKind::Hidden,
                value: FieldValue::Value(z(&c("HIDDEN", i))),
            },
            FieldDraft {
                name: c("FTEXT", i),
                kind: FieldKind::Text,
                value: FieldValue::Value(z(&c("FVALUE", i))),
            },
        ];
        canaries.extend([
            c("TITLE", i),
            c("NOTES", i),
            c("TAG", i),
            c("FNAME", i),
            c("HIDDEN", i),
            c("FTEXT", i),
            c("FVALUE", i),
        ]);
        ids.push(core.save_item(&d).unwrap().0);
    }
    // An edit (history) and a deletion (tombstone).
    let v = core.get_item(&ids[0]).unwrap();
    let mut d = ItemDraft::new(ItemKind::Login, &c("EDITED", 0));
    d.id = Some(ids[0].clone());
    d.base_version = v.version;
    d.password = SecretEdit::Set(z(&c("NEWPASS", 0)));
    canaries.extend([c("EDITED", 0), c("NEWPASS", 0)]);
    core.save_item(&d).unwrap();
    core.delete_item(&ids[9]).unwrap();

    // An import, from a file the user then deletes.
    let file = h.dir.with_extension("import.csv");
    std::fs::write(
        &file,
        format!(
            "title,username,password,url,notes,extra secret\n{},{},{},https://{}.example,{},{}\n",
            c("ITITLE", 0),
            c("IUSER", 0),
            c("IPASS", 0),
            c("IHOST", 0).to_lowercase(),
            c("INOTES", 0),
            c("ISECRET", 0)
        ),
    )
    .unwrap();
    canaries.extend([
        c("ITITLE", 0),
        c("IUSER", 0),
        c("IPASS", 0),
        c("IHOST", 0),
        c("INOTES", 0),
        c("ISECRET", 0),
    ]);
    assert_eq!(
        core.import(ImportFormat::GenericCsv, &file)
            .unwrap()
            .imported,
        1
    );
    std::fs::remove_file(&file).unwrap();

    // Sync, lock, quit; a restart and unlock to read everything back from the cache.
    core.sync().unwrap();
    core.lock();
    drop(core);
    let mut core = h.core();
    core.unlock(PW).unwrap();
    assert_eq!(core.list_items("", false).unwrap().len(), 10);

    // Local and quick unlock (DESIGN section 8.3): the record, its failure counter, the
    // settings, and an edit made offline. The password itself is a canary too.
    core.set_quick_unlock(true).unwrap();
    core.lock();
    h.set_offline(true);
    assert!(core.unlock("not the password at all").is_err());
    core.unlock(PW).unwrap();
    assert!(core.status().offline);
    core.save_item(&ItemDraft::new(ItemKind::Note, &c("OFFLINE", 0)))
        .unwrap();
    canaries.extend([c("OFFLINE", 0), PW.to_string()]);
    core.lock();
    core.quick_unlock().unwrap();
    assert_eq!(core.list_items("", false).unwrap().len(), 11);
    core.lock();
    drop(core);
    h.set_offline(false);

    // The scan.
    let found = leaks(&canaries, &written(&h, start));
    assert!(found.is_empty(), "plaintext on disk:\n{}", found.join("\n"));
    // A control: the scan finds a canary planted in the profile, in each form.
    for form in forms(canaries[3].as_bytes()) {
        std::fs::write(
            h.dir.join("control.bin"),
            [&b"xx"[..], &form, b"yy"].concat(),
        )
        .unwrap();
        let mut again = Vec::new();
        files(&h.dir, SystemTime::UNIX_EPOCH, &mut again, 4);
        assert!(
            again
                .iter()
                .any(|p| find(&std::fs::read(p).unwrap(), &form))
        );
    }
    std::fs::remove_file(h.dir.join("control.bin")).unwrap();

    // Export and deletion (DESIGN sections 4.8 and 8.3). The export file is the one place the
    // canaries may be: it holds the live items at their current versions, and never the
    // password, an older version or an item in the trash.
    let mut core = h.core();
    core.unlock(PW).unwrap();
    let out = h.dir.with_extension("export.json");
    assert_eq!(core.export(PW, &out).unwrap().items, 11);
    let text = std::fs::read(&out).unwrap();
    for want in [
        c("EDITED", 0),
        c("NEWPASS", 0),
        c("USER", 1),
        c("PASS", 1),
        c("HIDDEN", 2),
        c("NOTES", 3),
        c("TAG", 4),
        c("ISECRET", 0),
        c("OFFLINE", 0),
    ] {
        assert!(
            find(&text, want.as_bytes()),
            "{want} missing from the export"
        );
    }
    for never in [PW.to_string(), c("PASS", 0), c("TITLE", 0), c("TITLE", 9)] {
        assert!(!find(&text, never.as_bytes()), "{never} in the export");
    }
    std::fs::remove_file(&out).unwrap();

    // After the deletion the profile keeps only the app's settings, and the server nothing.
    core.delete_account(PW).unwrap();
    drop(core);
    let mut left = Vec::new();
    files(&h.dir, SystemTime::UNIX_EPOCH, &mut left, 4);
    for p in &left {
        let name = p.file_name().unwrap().to_string_lossy();
        assert!(name.starts_with("settings"), "{} survived", p.display());
    }
    let rows: Vec<(String, i64)> = h.rt.block_on(async {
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
    assert!(rows.is_empty(), "rows left after the deletion: {rows:?}");

    // The server's log (docs/m2/DESIGN.md section 6, "Operations").
    let lines = h.logs.lock().unwrap().clone();
    assert!(lines.len() > 30, "{} log lines", lines.len());
    for l in &lines {
        let v: serde_json::Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("{l}: {e}"));
        for key in v.as_object().expect("an object").keys() {
            assert!(arg_server::LOG_KEYS.contains(&key.as_str()), "{key} in {l}");
        }
    }
    let log = lines.join("\n");
    let mut never = canaries;
    never.extend(kit.split('-').skip(1).map(str::to_string));
    never.extend(ids);
    never.extend(["drill@example.org".into(), "127.0.0.1".into()]);
    for canary in &never {
        for form in forms(canary.as_bytes()) {
            assert!(!find(log.as_bytes(), &form), "{canary} in the server's log");
        }
    }
}

/// A kit as text, without its hyphens, and as its secret's bytes.
fn kit_canaries(kit: &str) -> [Vec<u8>; 3] {
    let rks = RecoveryKit::parse(kit).unwrap().rks;
    [
        kit.into(),
        kit.replace('-', "").into(),
        rks.expose().to_vec(),
    ]
}

/// DESIGN section 8.3 extends the drill to a second device and to recovery. The scan runs at each
/// stage where a device could be switched off: N waiting for its approval, both devices in use,
/// R waiting for the end of the waiting period, and R recovered.
#[test]
fn no_plaintext_from_a_second_device_or_a_recovery() {
    let Some(h) = harness() else { return };
    let start = SystemTime::now() - Duration::from_secs(1);
    let email = "drill-two@example.org";
    let (pw, new_pw) = (
        "second drill horse battery staple",
        "recovered drill violin battery",
    );
    let tag = arg_proto::types::Id::random().unwrap().to_string()[..8].to_uppercase();
    let c = |what: &str| format!("QY{tag}{what}ZK");
    let login = |what: &str| {
        let mut d = ItemDraft::new(ItemKind::Login, &c(&format!("TITLE{what}")));
        d.username = c(&format!("USER{what}"));
        d.password = SecretEdit::Set(z(&c(&format!("PASS{what}"))));
        d.notes = c(&format!("NOTES{what}"));
        d
    };
    let mut canaries: Vec<Vec<u8>> = vec![pw.into(), new_pw.into()];
    for who in ["A", "N", "R"] {
        canaries.extend(
            ["TITLE", "USER", "PASS", "NOTES"].map(|f| c(&format!("{f}{who}")).into_bytes()),
        );
    }
    let clean = |stage: &str, canaries: &[Vec<u8>]| {
        let found = leaks(canaries, &written(&h, start));
        assert!(
            found.is_empty(),
            "plaintext on disk, {stage}:\n{}",
            found.join("\n")
        );
    };

    let mut a = core_in(&h, "a");
    let kit = sign_up(&h, &mut a, email, pw).unwrap();
    canaries.extend(kit_canaries(&kit));
    a.save_item(&login("A")).unwrap();
    a.sync().unwrap();

    let mut n = core_in(&h, "n");
    n.enroll_begin(email, pw).unwrap();
    assert_eq!(n.status().phase, Phase::Pending);
    clean("a second device waits for its approval", &canaries);
    approve(&mut a, &mut n, pw);
    n.save_item(&login("N")).unwrap();
    n.sync().unwrap();
    a.sync().unwrap();
    assert_eq!(a.list_items("", false).unwrap().len(), 2);
    clean("two devices are in use", &canaries);
    a.lock();
    n.lock();
    drop((a, n));

    // Both are lost. R recovers with the kit, and is restarted during the waiting period.
    let mut r = core_in(&h, "r");
    r.recover_begin(&kit, Some(pw)).unwrap();
    canaries.extend(kit_canaries(&new_kit(&mut r)));
    clean("a recovery waits", &canaries);
    drop(r);
    let mut r = core_in(&h, "r");
    r.recover_begin(&kit, None).unwrap();
    end_waiting(&h);
    canaries.extend(kit_canaries(&new_kit(&mut r)));
    r.recover_finish(new_pw).unwrap();
    r.save_item(&login("R")).unwrap();
    r.sync().unwrap();
    assert_eq!(r.list_items("", false).unwrap().len(), 3);
    r.lock();
    drop(r);
    clean("a device has recovered", &canaries);
    // A control: the same scan finds the kit's secret where it is planted.
    let planted = h.dir.join("n").join("control.bin");
    std::fs::write(&planted, &kit_canaries(&kit)[2]).unwrap();
    assert!(!leaks(&canaries, &written(&h, start)).is_empty());
    std::fs::remove_file(planted).unwrap();

    // The server's log of the run, as in the first test.
    let log = h.logs.lock().unwrap().join("\n").into_bytes();
    assert!(!log.is_empty());
    canaries.push(email.into());
    let found = leaks(&canaries, &[("the server's log".into(), log)]);
    assert!(found.is_empty(), "{}", found.join("\n"));
}

fn new_kit(r: &mut Core) -> String {
    confirm_new_kit(r, Core::recover_kit, Core::recover_kit_challenge, |c, g| {
        c.recover_confirm_kit(g)
    })
}
