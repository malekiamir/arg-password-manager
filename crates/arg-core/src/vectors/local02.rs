//! 02 section 6.2, items 6 and 7 (docs/m2/DESIGN.md section 8.1): `S_pw`, `auth_value` and
//! `K_pw`; the local-unlock record with a `chip_hpke` protector and its negatives; the
//! quick-unlock box with a fixed `ikmE`; and the window decisions. Each is computed and checked
//! by the product's own functions (`crate::local`, `arg_proto::unlock`).

use std::num::NonZeroU32;

use arg_crypto::Secret;
use arg_crypto::label::reg;
use arg_platform::{DeviceKey, KeyRole, KeyStorage};
use arg_proto::registry::SUITE_S1;
use arg_proto::types::{Bytes, HpkeBox};
use arg_proto::unlock::{
    LocalUnlockHeader, LocalUnlockRecord, Protector, ProtectorKind, QuickUnlockContext, T_SKEW_MS,
    TpmSealed, W_DEFAULT_MS, check_binding, check_quick, check_window,
};
use arg_proto::{Decode, Encode};

use super::{CREATED_AT, File, V, det, det32, file, id, kp, pk, scripted, u64s};
use crate::keys::AccountKey;
use crate::local::{auth_value, k_pw, open_record, s_pw, seal_chip, seal_record};

pub(super) fn files() -> Vec<File> {
    vec![kdf(), record(), quick(), window()]
}

const PW: &str = "correct horse battery staple";

fn header(protector_kind: ProtectorKind) -> LocalUnlockHeader {
    LocalUnlockHeader {
        suite: SUITE_S1,
        record_id: id("record"),
        user_id: id("user"),
        device_id: id("device"),
        protector_kind,
        lu_salt: det("lu-salt", 16).try_into().unwrap(),
        protector: Bytes::default(),
        ak_generation: 2,
        issued_at: CREATED_AT,
        not_after: CREATED_AT + W_DEFAULT_MS,
        clock_hwm: CREATED_AT,
    }
}

/// Item 6, `local-unlock-kdf.json`.
fn kdf() -> File {
    let h = header(ProtectorKind::ChipAgreement);
    let s = s_pw(PW, &h.lu_salt).unwrap();
    let auth = auth_value(&s, &h.auth_context()).unwrap();
    let k = k_pw(&s, &h.protector_context()).unwrap();
    let mut v = vec![
        V::new(
            "local-unlock-kdf-001",
            "S_pw, then auth_value (TPM) and K_pw (chip_hpke) from it",
        )
        .i("password", PW)
        .ih("lu_salt", &h.lu_salt)
        .ih("auth_context", &h.auth_context().to_bytes())
        .ih("protector_context", &h.protector_context().to_bytes())
        .oh("s_pw", s.expose())
        .oh("auth_value", auth.expose())
        .oh("k_pw", k.expose()),
    ];
    // The password is NFKD-normalized first, as for OPAQUE (02 section 2.3).
    let ligature = "\u{FB01}ne horse battery staple";
    let plain = "fine horse battery staple";
    let a = s_pw(ligature, &h.lu_salt).unwrap();
    assert_eq!(a.expose(), s_pw(plain, &h.lu_salt).unwrap().expose());
    v.push(
        V::new(
            "local-unlock-kdf-002",
            "U+FB01 normalizes to \"fi\": the same S_pw as the plain spelling",
        )
        .i("password", ligature)
        .i("normalized", plain)
        .ih("lu_salt", &h.lu_salt)
        .oh("s_pw", a.expose()),
    );
    let mut other = h.clone();
    other.record_id = id("another-record");
    v.push(
        V::new(
            "local-unlock-kdf-003",
            "Another record_id: another auth_value from the same S_pw",
        )
        .ih("s_pw", s.expose())
        .ih("auth_context", &other.auth_context().to_bytes())
        .oh(
            "auth_value",
            auth_value(&s, &other.auth_context()).unwrap().expose(),
        ),
    );
    file("local-unlock-kdf", "02-auth-unlock.md", "2.7", v)
}

/// Item 6, `local-unlock-record.json`: a `chip_hpke` record with a software `LK`.
fn record() -> File {
    let lk_pair = kp("lk");
    let lk = DeviceKey::from_parts(
        KeyStorage::SecureEnclave,
        KeyRole::LocalUnlock,
        det("lk-blob", 64),
        pk(&lk_pair),
    );
    let luk = Secret::new(det32("luk"));
    let ak = AccountKey::from_local(
        id("user"),
        NonZeroU32::new(2).unwrap(),
        Secret::new(det32("ak")),
    );
    let mut h = header(ProtectorKind::ChipAgreement);
    let s = s_pw(PW, &h.lu_salt).unwrap();
    let (inner_nonce, ikm_e, outer_nonce) = (
        det("inner-nonce", 24),
        det32("ikm-e"),
        det("outer-nonce", 24),
    );
    let (chip, draws1) = scripted(&[&inner_nonce, &ikm_e], || {
        seal_chip(&lk, &s, &h.protector_context(), &luk).unwrap()
    });
    let protector = Protector::ChipHpke(chip.clone());
    h.protector = Bytes::new(protector.to_bytes()).unwrap();
    let (rec, draws2) = scripted(&[&outer_nonce], || {
        seal_record(h.clone(), &luk, &ak).unwrap()
    });
    let bytes = rec.to_bytes();
    // The product's opening path: binding, the chip layer, K_pw, then the record.
    let p = check_binding(
        &rec.header,
        &id("user"),
        &id("device"),
        ProtectorKind::ChipAgreement,
    )
    .unwrap();
    assert_eq!(p, protector);
    let inner = arg_crypto::hpke::open_software(
        reg::HPKE_LOCAL_UNLOCK,
        &lk_pair,
        &h.protector_context().to_bytes(),
        &chip.sealed.to_crypto(),
    )
    .unwrap();
    let inner = arg_proto::types::AeadBox::<48>::from_bytes(&inner).unwrap();
    let k = k_pw(&s, &h.protector_context()).unwrap();
    let opened = arg_crypto::aead::open(
        reg::AEAD_LOCAL_UNLOCK_LUK,
        &k,
        &h.protector_context().to_bytes(),
        &inner.to_crypto(),
    )
    .unwrap();
    assert_eq!(&opened[..], luk.expose());
    assert_eq!(open_record(&rec, &luk).unwrap().expose(), &det32("ak"));
    let mut v = vec![
        V::new(
            "local-unlock-record-001",
            "chip_hpke record: K_pw inside, the HPKE box to LK outside, then the record under LUK",
        )
        .i("password", PW)
        .ih("lk_private", lk_pair.private().expose())
        .ih("lk_pub", pk(&lk_pair).as_bytes())
        .ih("luk", luk.expose())
        .ih("ak", &det32("ak"))
        .r(&[draws1, draws2].concat())
        .mh("protector", &h.protector)
        .oh("record", &bytes),
    ];
    // Negatives: one changed header field, then the record's AEAD (step 5).
    let mut cases: Vec<(&str, LocalUnlockRecord)> = Vec::new();
    let mut r = rec.clone();
    r.header.not_after += 1;
    cases.push(("not_after one later", r));
    let mut r = rec.clone();
    r.header.record_id = id("another-record");
    cases.push(("Another record_id", r));
    let mut r = rec.clone();
    r.header.device_id = id("another-device");
    cases.push(("Another device_id", r));
    let mut r = rec.clone();
    let mut prot = r.header.protector.to_vec();
    let last = prot.len() - 1;
    prot[last] ^= 0x01;
    r.header.protector = Bytes::new(prot).unwrap();
    cases.push(("Last protector byte flipped", r));
    for (n, (d, r)) in cases.into_iter().enumerate() {
        v.push(
            V::new(format!("local-unlock-record-{:03}", n + 2), d)
                .ih("luk", luk.expose())
                .ih("record", &r.to_bytes())
                .reject("LocalRecordInvalid", open_record(&r, &luk)),
        );
    }
    v.push(
        V::new(
            "local-unlock-record-006",
            "protector_kind 0x0003 on a device whose protector is a chip key (step 1)",
        )
        .ih("record", &bytes)
        .i("expected_kind", "0x0003")
        .reject(
            "LocalRecordInvalid",
            check_binding(
                &rec.header,
                &id("user"),
                &id("device"),
                ProtectorKind::Keystore,
            ),
        ),
    );
    let sealed = Protector::TpmSealed(TpmSealed {
        parent_name: {
            let mut n = [0u8; 34];
            n[1] = 0x0b;
            n[2..].copy_from_slice(&det32("srk"));
            n
        },
        sealed_public: Bytes::new(det("tpm2b-public", 50)).unwrap(),
        sealed_private: Bytes::new(det("tpm2b-private", 130)).unwrap(),
    });
    let mut th = header(ProtectorKind::ChipAgreement);
    th.protector = Bytes::new(sealed.to_bytes()).unwrap();
    v.push(
        V::new(
            "local-unlock-record-007",
            "A tpm_sealed protector under protector_kind 0x0002 (07 section 2.6)",
        )
        .ih("header", &th.to_bytes())
        .reject(
            "LocalRecordInvalid",
            check_binding(
                &th,
                &id("user"),
                &id("device"),
                ProtectorKind::ChipAgreement,
            ),
        ),
    );
    file("local-unlock-record", "02-auth-unlock.md", "2.7", v)
}

/// Item 6, `quick-unlock.json`.
fn quick() -> File {
    let bk = kp("bk");
    let ctx = QuickUnlockContext {
        user_id: id("user"),
        device_id: id("device"),
        ak_generation: 2,
        created_at: CREATED_AT,
        expires_at: CREATED_AT + 3_600_000,
    };
    let ikm_e = det32("quick-ikm-e");
    let sealed: HpkeBox<64> = HpkeBox::from_crypto(
        arg_crypto::hpke::seal_with_ikm_e(
            reg::HPKE_QUICK_UNLOCK,
            pk(&bk).as_bytes(),
            &ctx.to_bytes(),
            &det32("ak"),
            &ikm_e,
        )
        .unwrap(),
    )
    .unwrap();
    let opened = arg_crypto::hpke::open_software(
        reg::HPKE_QUICK_UNLOCK,
        &bk,
        &ctx.to_bytes(),
        &sealed.to_crypto(),
    )
    .unwrap();
    assert_eq!(&opened[..], &det32("ak"));
    let now = CREATED_AT + 60_000;
    check_quick(&ctx, &id("user"), &id("device"), 2, now).unwrap();
    let mut v = vec![
        V::new("quick-unlock-001", "The box to BK_pub with a fixed ikmE")
            .ih("bk_private", bk.private().expose())
            .ih("bk_pub", pk(&bk).as_bytes())
            .ih("context", &ctx.to_bytes())
            .ih("ak", &det32("ak"))
            .ih("ikm_e", &ikm_e)
            .oh("box", &sealed.to_bytes()),
    ];
    let mut other = ctx.clone();
    other.expires_at += 1;
    v.push(
        V::new(
            "quick-unlock-002",
            "Opened under a context with another expires_at",
        )
        .ih("context", &other.to_bytes())
        .ih("box", &sealed.to_bytes())
        .reject(
            "DecryptFailed",
            arg_crypto::hpke::open_software(
                reg::HPKE_QUICK_UNLOCK,
                &bk,
                &other.to_bytes(),
                &sealed.to_crypto(),
            )
            .map_err(|_| arg_proto::Error::DecryptFailed),
        ),
    );
    for (n, (generation, now, d)) in [
        (2, ctx.expires_at, "now = expires_at"),
        (3, CREATED_AT + 60_000, "A newer generation is current"),
        (
            2,
            CREATED_AT - T_SKEW_MS - 1,
            "now + T_skew before created_at",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        v.push(
            V::new(format!("quick-unlock-{:03}", n + 3), d)
                .ih("context", &ctx.to_bytes())
                .i("current_generation", generation)
                .i("now", u64s(now))
                .reject(
                    "QuickUnlockUnavailable",
                    check_quick(&ctx, &id("user"), &id("device"), generation, now),
                ),
        );
    }
    file("quick-unlock", "02-auth-unlock.md", "3.10", v)
}

/// One window row: now, issued_at, not_after, clock_hwm, W, the expected error, the comment.
type WindowRow = (u64, u64, u64, u64, u64, Option<&'static str>, &'static str);

/// Item 7, `window-decisions.json`: 02 section 3.9, step 2.
fn window() -> File {
    let day = 86_400_000u64;
    let t = CREATED_AT;
    let w = W_DEFAULT_MS;
    let rows: [WindowRow; 9] = [
        (t + day, t, t + w, t, w, None, "One day in"),
        (t + w - 1, t, t + w, t, w, None, "The last millisecond"),
        (
            t + w,
            t,
            t + w,
            t,
            w,
            Some("WindowExpired"),
            "now = not_after",
        ),
        (
            t + 3 * day,
            t,
            t + w,
            t,
            2 * day,
            Some("WindowExpired"),
            "W_current shortened to 2 days",
        ),
        (
            t + day,
            t,
            t + w,
            t,
            0,
            Some("WindowExpired"),
            "W_current = 0: off",
        ),
        (
            t + day,
            t,
            t + w,
            t + day + T_SKEW_MS,
            w,
            None,
            "now + T_skew = clock_hwm",
        ),
        (
            t - T_SKEW_MS,
            t,
            t + w,
            t,
            w,
            None,
            "now + T_skew = issued_at",
        ),
        (
            t - T_SKEW_MS - 1,
            t,
            t + w,
            t,
            w,
            Some("ClockRollback"),
            "now + T_skew one before issued_at",
        ),
        (
            t + 2 * day,
            t,
            t + w,
            t + 3 * day,
            w,
            Some("ClockRollback"),
            "now one day behind clock_hwm",
        ),
    ];
    let mut v = Vec::new();
    for (n, (now, issued_at, not_after, clock_hwm, w_current, err, d)) in
        rows.into_iter().enumerate()
    {
        let mut h = header(ProtectorKind::ChipAgreement);
        h.issued_at = issued_at;
        h.not_after = not_after;
        h.clock_hwm = clock_hwm;
        let res = check_window(&h, now, w_current);
        let x = V::new(format!("window-decisions-{:03}", n + 1), d)
            .i("now", u64s(now))
            .i("issued_at", u64s(issued_at))
            .i("not_after", u64s(not_after))
            .i("clock_hwm", u64s(clock_hwm))
            .i("w_current", u64s(w_current));
        v.push(match err {
            None => {
                res.unwrap();
                x.o("result", "accept")
            }
            Some(code) => x.reject(code, res),
        });
    }
    file("window-decisions", "02-auth-unlock.md", "3.9", v)
}
