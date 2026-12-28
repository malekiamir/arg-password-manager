//! 06 section 6.3 for M1: item 1 (`recovery-kit`) and item 9's sign-up trace. The other traces
//! are in `traces06`; emergency access comes later.

use arg_crypto::reg;
use arg_proto::Encode;
use arg_proto::auth::SessionClass;
use arg_proto::envelope::{HeadRef, SignedStatement};
use arg_proto::lifecycle::{LifecycleTraceState, RecoveryKit, kit_text};
use arg_proto::logs::DeviceListState;
use arg_proto::registry::{KeyStorage, LogKind};
use arg_proto::types::{Set, Signature};
use serde_json::Value;

use super::{CREATED_AT, File, Fx, V, bad_signatures, det, file, flip, hex, ok, scripted, u64s};
use crate::keys::AccountKey;
use crate::signup::{Inputs, assemble, self_verify};

pub(super) fn files() -> Vec<File> {
    vec![recovery_kit(), trace_sign_up()]
}

fn recovery_kit() -> File {
    let fx = Fx::new();
    let kit = RecoveryKit {
        user_id: fx.user,
        rks: arg_crypto::Secret::new(*fx.rks.expose()),
    };
    let text = kit.text().to_string();
    let payload = kit.payload().to_vec();
    let bytes = kit.kit_bytes().to_vec();
    let base = |id_: &str, d: &str, t: &str| {
        V::new(id_, d)
            .ih("rks", fx.rks.expose())
            .ih("user_id", fx.user.as_bytes())
            .i("text", t)
    };
    let mut v = vec![
        base(
            "recovery-kit-001",
            "Payload, checksum and text of a kit",
            &text,
        )
        .oh("payload", &payload)
        .oh("checksum", &bytes[50..])
        .o("text", text.as_str()),
    ];
    let accepts = [
        ("lower-case", "Lower case", text.to_lowercase()),
        (
            "ilo",
            "1 typed as i or l, 0 typed as o",
            format!(
                "ARGK1-{}",
                text["ARGK1-".len()..]
                    .replace('1', "i")
                    .replacen('i', "l", 1)
                    .replace('0', "o")
            ),
        ),
        (
            "no-hyphens",
            "Hyphens between groups left out",
            format!("ARGK1-{}", text["ARGK1-".len()..].replace('-', "")),
        ),
        (
            "spaces",
            "Spaces between groups instead of hyphens",
            format!("ARGK1-{}", text["ARGK1-".len()..].replace('-', " ")),
        ),
    ];
    for (name, d, t) in accepts {
        let parsed = ok(name, RecoveryKit::parse(&t));
        assert!(
            parsed.user_id == fx.user && parsed.rks.ct_eq(&fx.rks),
            "{name}"
        );
        v.push(base(&format!("recovery-kit-{name}"), d, &t).oh("payload", &payload));
    }
    let symbols = |t: &str| t.trim_start_matches("ARGK1-").replace('-', "");
    let last = text.chars().last().expect("symbol");
    let swapped = if last == 'A' { 'B' } else { 'A' };
    let mut bad_check = text.clone();
    bad_check.pop();
    bad_check.push(swapped);
    let s = symbols(&text);
    let short = format!("ARGK1-{}", &s[..87]);
    let long = format!("ARGK1-{s}0");
    let u = format!("ARGK1-U{}", &s[1..]);
    let mut v2 = payload.clone();
    v2[..2].copy_from_slice(&2u16.to_be_bytes());
    let version2 = kit_text(&v2).to_string();
    let mut zero = payload.clone();
    zero[2..18].copy_from_slice(&[0; 16]);
    let zero_id = kit_text(&zero).to_string();
    for (name, d, t, code) in [
        (
            "checksum",
            "Last symbol changed: the checksum fails",
            bad_check,
            "KitChecksumFailed",
        ),
        ("87-symbols", "87 symbols", short, "Malformed"),
        ("89-symbols", "89 symbols", long, "Malformed"),
        ("u", "U is not a Crockford symbol", u, "Malformed"),
        (
            "version-2",
            "Payload version 2 with a valid checksum",
            version2,
            "UnknownSuite",
        ),
        (
            "zero-id",
            "Payload with a zero user_id and a valid checksum",
            zero_id,
            "Malformed",
        ),
    ] {
        let r = RecoveryKit::parse(&t);
        v.push(base(&format!("recovery-kit-{name}"), d, &t).reject(code, r));
    }
    file("recovery-kit", "06-lifecycle.md", "2.1", v)
}

pub(super) fn digest(s: &LifecycleTraceState) -> (Vec<u8>, [u8; 32]) {
    let bytes = s.to_bytes();
    let d = arg_crypto::hash::lh_test(reg::TEST_STATE_DIGEST, &bytes);
    (bytes, d)
}

/// Sign-up's statements, built by the product's `assemble` with stated keys and randomness.
fn signed_up(fx: &Fx) -> ([SignedStatement; 3], Vec<Vec<u8>>) {
    let kek = fx.kek();
    let (statements, draws) = scripted(&[&det("signup-random", 216)], || {
        let ak = AccountKey::generate(fx.user)?;
        let inputs = Inputs {
            user: fx.user,
            device_id: fx.device_id,
            slot_id: fx.slot_id,
            rks: &fx.rks,
            kek: &kek,
            ak: &ak,
            sig_pk: fx.sig_pk(),
            enc_pk: fx.enc_pk(),
            key_storage: KeyStorage::SecureEnclave,
        };
        let mut counter = 0;
        let built = assemble(
            &inputs,
            &mut |m| {
                Ok(arg_crypto::ecdsa::sign(
                    &fx.dk_sig,
                    reg::SIG_KEY_POSSESSION,
                    m,
                )?)
            },
            &mut |ty, chain, observed, payload| {
                counter += 1;
                Ok(fx.sign(fx.statement(counter, ty, chain, observed, payload)))
            },
        )?;
        Ok::<_, crate::Error>(built.statements)
    });
    (ok("trace-sign-up", statements), draws)
}

fn trace_sign_up() -> File {
    let fx = Fx::new();
    let (statements, draws) = signed_up(&fx);
    let (verified, _, genesis) = ok(
        "trace-sign-up-001",
        self_verify(&fx.user, &fx.sig_pk(), statements.clone()),
    );
    let hash = |i: usize| verified[i].1.statement_hash;
    let list = ok(
        "trace-sign-up-001",
        DeviceListState::after_genesis(
            fx.user,
            HeadRef {
                log_kind: LogKind::DeviceList,
                log_id: fx.user,
                seq: 0,
                entry_hash: hash(0),
            },
            &genesis,
        ),
    );
    let vault_id = statements[2]
        .tbs
        .chain
        .as_ref()
        .expect("vault chain")
        .log_id;
    let vault_head = HeadRef {
        log_kind: LogKind::VaultLog,
        log_id: vault_id,
        seq: 0,
        entry_hash: hash(2),
    };
    let empty = |class: u16| LifecycleTraceState {
        subject_list: None,
        rosters: Set::default(),
        vault_heads: Set::default(),
        recovery_requests: Set::default(),
        session_class: class,
    };
    let committed = |class: u16| LifecycleTraceState {
        subject_list: Some(list.clone()),
        vault_heads: Set::new(vec![vault_head.clone()]).expect("heads"),
        ..empty(class)
    };
    let steps = [
        (
            "staged-login",
            "Registered; staged_confirmation session open; nothing committed",
            empty(SessionClass::StagedConfirmation.code()),
        ),
        (
            "commit",
            "The three statements committed; the staged session ended",
            committed(0),
        ),
        (
            "full-login",
            "Full login after the commit",
            committed(SessionClass::Full.code()),
        ),
    ];
    let mut names = Vec::new();
    let mut states = Vec::new();
    let mut digests = Vec::new();
    for (name, d, s) in &steps {
        let (bytes, dg) = digest(s);
        names.push(Value::String(format!("{name}: {d}")));
        states.push(hex(&bytes));
        digests.push(hex(&dg));
    }
    let base = |id_: &str, d: &str| {
        V::new(id_, d)
            .ih("user_id", fx.user.as_bytes())
            .ih("device_id", fx.device_id.as_bytes())
            .ih("slot_id", fx.slot_id.as_bytes())
            .ih("rks", fx.rks.expose())
            .ih("export_key", &fx.export_key)
            .ih("dk_sig_sk", fx.dk_sig.private().expose())
            .ih("dk_enc_sk", fx.dk_enc.private().expose())
            .i("key_storage", KeyStorage::SecureEnclave.code())
            .i("created_at", u64s(CREATED_AT))
            .r(&draws)
    };
    let mut v = vec![
        base(
            "trace-sign-up-001",
            "06 section 3.1: counters 1 to 3 (genesis, device wrap, personal vault genesis), each created_at = created_at + counter; randomness: AK_1, wrap nonce, wrap ikmE, kit ikmE, vault_id, VK_1, metadata nonce, owner_wrap nonce",
        )
        .m("steps", Value::Array(names))
        .m("statements", Value::Array(statements.iter().map(|s| hex(&s.to_bytes())).collect()))
        .m("states", Value::Array(states))
        .oh("anchor", &hash(0).0)
        .o("state_digests", Value::Array(digests)),
    ];
    let (_, bad) = bad_signatures(&statements[0].signature.0)[0];
    let mut s = statements.clone();
    s[0].signature = Signature(bad);
    v.push(
        base(
            "trace-sign-up-genesis-high-s",
            "The genesis signature replaced by its high-S variant: the commit is refused",
        )
        .m(
            "statements",
            Value::Array(s.iter().map(|x| hex(&x.to_bytes())).collect()),
        )
        .reject(
            "BadSignature",
            self_verify(&fx.user, &fx.sig_pk(), s.clone()),
        ),
    );
    let mut s = statements.clone();
    s[1].signature = Signature(flip(&statements[1].signature.0, 63).try_into().unwrap());
    v.push(
        base(
            "trace-sign-up-wrap-signature",
            "The device wrap's signature with its last bit flipped: the commit is refused",
        )
        .m(
            "statements",
            Value::Array(s.iter().map(|x| hex(&x.to_bytes())).collect()),
        )
        .reject(
            "BadSignature",
            self_verify(&fx.user, &fx.sig_pk(), s.clone()),
        ),
    );
    file("trace-sign-up", "06-lifecycle.md", "3.1", v)
}
