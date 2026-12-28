//! 01 section 6.3: items 1 to 5, item 7's kit and vault-key wraps, item 8's generation 1; M2's
//! generation 2, `ak-chain`, the removed-recipient negative and the rotation-cover traces come
//! from `generations01`. Item 7's designee file waits for M4.

use std::num::NonZeroU32;

use arg_crypto::{Secret, reg};
use arg_proto::Encode;
use arg_proto::keys::{
    AccountKeyRef, DeviceKeyRef, GroupKeyRef, KeyRef, KeyWrapBody, RecoveryKeyRef, UserKeyRef,
    UserRef, VaultKeyRef, WrapBox, WrapContext, WrapKind,
};
use arg_proto::registry::KeyUsage;
use arg_proto::types::{AeadBox, Bytes, Hash, HpkeBox, Id, PublicKey};
use arg_proto::vault::{CacheKeyRef, ItemKeyRef, OwnerKind, VaultOwner};
use zeroize::Zeroizing;

use super::{
    File, Fx, V, bad_signatures, decode, det, det32, file, flip, hex, id, kp, ok, pk, scripted,
};
use crate::keys::{
    AccountKey, VaultKey, aead_open_32, ctx_ak_to_device, ctx_ak_to_kit, ctx_ak_under_kek,
    ctx_vault_key_under_ak, kek_mp, kit_keys, open_device_wrap_with, open_recovery_wrap,
    same_account_key, seal_device_wrap, seal_recovery_wrap,
};

pub(super) fn files() -> Vec<File> {
    vec![
        kek_mp_file(),
        ak_wrap_key(),
        uek_derive(),
        recovery_keys(),
        key_ref_encoding(),
        ak_to_device(),
        ak_to_recovery_kit(),
        vault_key_under_ak(),
        account_key_generation(),
        super::generations01::ak_chain(),
        super::generations01::rotation_cover(),
    ]
}

fn g(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).expect("non-zero")
}

fn ak_ref(user: Id, n: u32) -> AccountKeyRef {
    AccountKeyRef {
        user_id: user,
        generation: g(n),
    }
}

/// `HKDF-Extract(zeros(32), ikm)` and `EncLabel(l) || ctx` of a `Derive`.
fn prk_info(ikm: &[u8], label: arg_crypto::label::KdfLabel, ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let prk = arg_crypto::kdf::hkdf_extract(&[], ikm).to_vec();
    (prk, [label.encoded(), ctx.to_vec()].concat())
}

fn kek_mp_file() -> File {
    let mut v = Vec::new();
    let cases = [
        ("export-key", "user", "KD-1"),
        (
            "export-key",
            "user-2",
            "KD-1 for another user: a different key",
        ),
        ("export-key-2", "user", "KD-1 from another export_key"),
    ];
    for (n, (ek_tag, user_tag, d)) in cases.iter().enumerate() {
        let ek = det(ek_tag, 64);
        let user = id(user_tag);
        let ctx = UserRef { user_id: user }.to_bytes();
        let (prk, info) = prk_info(&ek, reg::KDF_KEK_MP, &ctx);
        let id_ = format!("kek-mp-{:03}", n + 1);
        let kek = ok(&id_, kek_mp(&ek, &user));
        v.push(
            V::new(id_, *d)
                .ih("export_key", &ek)
                .ih("user_id", user.as_bytes())
                .mh("prk", &prk)
                .mh("info", &info)
                .oh("kek_mp", kek.expose()),
        );
    }
    file("kek-mp", "01-keys.md", "2.2", v)
}

fn ak_wrap_key() -> File {
    let mut v = Vec::new();
    let cases = [
        ("user", 1, "KD-2, generation 1"),
        (
            "user",
            2,
            "KD-2, same AK bytes as generation 2: a different key",
        ),
        ("user-2", 1, "KD-2 for another user"),
    ];
    for (n, (user_tag, gen_, d)) in cases.iter().enumerate() {
        let user = id(user_tag);
        let ak_bytes = det32("ak");
        let ak = AccountKey::from_parts(user, g(*gen_), Secret::new(ak_bytes));
        let (prk, info) = prk_info(&ak_bytes, reg::KDF_AK_WRAP, &ak.reference().to_bytes());
        let id_ = format!("ak-wrap-key-{:03}", n + 1);
        let awk = ok(&id_, ak.awk());
        v.push(
            V::new(id_, *d)
                .ih("ak", &ak_bytes)
                .ih("user_id", user.as_bytes())
                .i("generation", *gen_)
                .mh("prk", &prk)
                .mh("info", &info)
                .oh("awk", awk.expose()),
        );
    }
    file("ak-wrap-key", "01-keys.md", "2.2", v)
}

/// RFC 9180 section 7.1.3 with DHKEM(P-256, HKDF-SHA256): `dkp_prk` and candidate 0.
fn derive_key_pair_trace(ikm: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let suite_id = [b"KEM".as_slice(), &0x0010u16.to_be_bytes()].concat();
    let labeled_ikm = [b"HPKE-v1".as_slice(), &suite_id, b"dkp_prk", ikm].concat();
    let dkp_prk = arg_crypto::kdf::hkdf_extract(&[], &labeled_ikm).to_vec();
    let info = [
        &32u16.to_be_bytes()[..],
        b"HPKE-v1",
        &suite_id,
        b"candidate",
        &[0u8],
    ]
    .concat();
    let candidate = arg_crypto::kdf::hkdf_expand(&dkp_prk, &info, 32)
        .expect("expand")
        .to_vec();
    (dkp_prk, candidate)
}

fn uek_derive() -> File {
    let mut v = Vec::new();
    for (n, gen_) in [1u32, 2].iter().enumerate() {
        let fx = Fx::new();
        let ak_bytes = det32("ak");
        let ak = AccountKey::from_parts(fx.user, g(*gen_), Secret::new(ak_bytes));
        let ctx = ak.reference().to_bytes();
        let ikm = arg_crypto::kdf::derive(reg::KDF_UEK, &ak_bytes, &[], &ctx, 32).expect("derive");
        let (dkp_prk, candidate) = derive_key_pair_trace(&ikm);
        let id_ = format!("uek-derive-{:03}", n + 1);
        let uek = ok(&id_, ak.uek());
        assert_eq!(
            &candidate[..],
            &uek.private().expose()[..],
            "{id_}: counter 0"
        );
        let public = pk(&uek);
        v.push(
            V::new(
                id_,
                format!("KD-3, generation {gen_}; candidate 0 is accepted"),
            )
            .ih("ak", &ak_bytes)
            .ih("user_id", fx.user.as_bytes())
            .i("generation", *gen_)
            .mh("ikm", &ikm)
            .mh("dkp_prk", &dkp_prk)
            .m("candidates", vec![hex(&candidate)])
            .oh("sk", uek.private().expose())
            .oh("pk", public.as_bytes())
            .oh("key_hash", &public.key_hash(KeyUsage::UserEncryption).0),
        );
    }
    file("uek-derive", "01-keys.md", "2.2", v)
}

fn recovery_keys() -> File {
    let fx = Fx::new();
    let (sig, enc) = ok("recovery-keys", kit_keys(&fx.rks, &fx.user));
    let ctx = UserRef { user_id: fx.user }.to_bytes();
    let tbs = fx
        .possession_tbs(
            arg_proto::logs::PossessionPurpose::RecoveryKit,
            fx.user,
            fx.slot_id,
            pk(&sig),
            pk(&enc),
            fx.device_hash(),
        )
        .to_bytes();
    let signature = ok(
        "recovery-keys",
        arg_crypto::ecdsa::sign(&sig, reg::SIG_KEY_POSSESSION, &tbs),
    );
    let verify =
        |label, m: &[u8], s: &[u8]| arg_crypto::ecdsa::verify(pk(&sig).as_bytes(), label, m, s);
    let base = |id_: &str, d: &str| {
        V::new(id_, d)
            .ih("rks", fx.rks.expose())
            .ih("user_id", fx.user.as_bytes())
    };
    let sig_ikm =
        arg_crypto::kdf::derive(reg::KDF_RECOVERY_SIG, fx.rks.expose(), &[], &ctx, 32).unwrap();
    let enc_ikm =
        arg_crypto::kdf::derive(reg::KDF_RECOVERY_ENC, fx.rks.expose(), &[], &ctx, 32).unwrap();
    ok(
        "recovery-keys-001",
        verify(reg::SIG_KEY_POSSESSION, &tbs, &signature),
    );
    let mut v = vec![
        base(
            "recovery-keys-001",
            "KD-4 and KD-5, and an RFC 6979 low-S signature by RK_sig over the kit's genesis KeyPossessionTBS",
        )
        .ih("message", &tbs)
        .mh("rk_sig_ikm", &sig_ikm)
        .mh("rk_enc_ikm", &enc_ikm)
        .oh("rk_sig_sk", sig.private().expose())
        .oh("rk_sig_pk", sig.public())
        .oh("rk_sig_key_hash", &pk(&sig).key_hash(KeyUsage::KitSigning).0)
        .oh("rk_enc_sk", enc.private().expose())
        .oh("rk_enc_pk", enc.public())
        .oh("rk_enc_key_hash", &pk(&enc).key_hash(KeyUsage::KitEncryption).0)
        .oh("signature", &signature),
    ];
    for (k, bad) in bad_signatures(&signature) {
        v.push(
            base(
                &format!("recovery-keys-{k}"),
                &format!("Signature variant {k}"),
            )
            .ih("message", &tbs)
            .ih("signature", &bad)
            .reject("BadSignature", verify(reg::SIG_KEY_POSSESSION, &tbs, &bad)),
        );
    }
    v.push(
        base(
            "recovery-keys-wrong-label",
            "Verified under arg/S1/sig/session-auth",
        )
        .ih("message", &tbs)
        .ih("signature", &signature)
        .reject(
            "BadSignature",
            verify(reg::SIG_SESSION_AUTH, &tbs, &signature),
        ),
    );
    let changed = flip(&tbs, tbs.len() - 1);
    v.push(
        base(
            "recovery-keys-message-bit",
            "Last bit of the message flipped",
        )
        .ih("message", &changed)
        .ih("signature", &signature)
        .reject(
            "BadSignature",
            verify(reg::SIG_KEY_POSSESSION, &changed, &signature),
        ),
    );
    file("recovery-keys", "01-keys.md", "2.2", v)
}

fn key_ref_encoding() -> File {
    let fx = Fx::new();
    let user = fx.user;
    let h = |t: &str| Hash(det32(t));
    let refs: Vec<(&str, KeyRef)> = vec![
        ("account-key", KeyRef::AccountKey(ak_ref(user, 1))),
        ("user", KeyRef::User(UserRef { user_id: user })),
        ("device-key", KeyRef::DeviceKey(fx.enc_ref())),
        (
            "recovery-key",
            KeyRef::RecoveryKey(RecoveryKeyRef {
                user_id: user,
                device_id: fx.slot_id,
                key_hash: fx.kit_enc_pk().key_hash(KeyUsage::KitEncryption),
            }),
        ),
        (
            "user-key",
            KeyRef::UserKey(UserKeyRef {
                user_id: user,
                generation: g(1),
                key_hash: h("uek-hash"),
            }),
        ),
        (
            "vault-key",
            KeyRef::VaultKey(VaultKeyRef {
                vault_id: id("vault"),
                version: g(1),
            }),
        ),
        (
            "group-key",
            KeyRef::GroupKey(GroupKeyRef {
                org_id: id("org"),
                group_id: id("group"),
                key_version: 1,
                key_hash: h("group-hash"),
            }),
        ),
        (
            "item-key",
            KeyRef::ItemKey(ItemKeyRef {
                owner: VaultOwner {
                    owner_kind: OwnerKind::Personal,
                    owner_id: user,
                },
                vault_id: id("vault"),
                item_id: id("item"),
                ik_serial: g(1),
            }),
        ),
        (
            "cache-key",
            KeyRef::CacheKey(CacheKeyRef {
                user_id: user,
                device_id: fx.device_id,
            }),
        ),
    ];
    let mut v = Vec::new();
    for (name, r) in &refs {
        let bytes = r.to_bytes();
        let back: KeyRef = ok(name, decode(&bytes));
        assert_eq!(&back, r);
        v.push(
            V::new(
                format!("key-ref-{name}"),
                format!("KeyRef of class {:#06x}", r.key_class().code()),
            )
            .oh("encoding", &bytes),
        );
    }
    let ak1 = ak_ref(user, 1);
    let contexts = vec![
        ctx_ak_to_device(&ak1, fx.enc_ref()),
        ctx_ak_under_kek(&ak1),
        WrapContext {
            wrap_kind: WrapKind::AkChain,
            wrapped: KeyRef::AccountKey(ak1.clone()),
            wrapping: KeyRef::AccountKey(ak_ref(user, 2)),
        },
        ctx_ak_to_kit(&ak1, &fx.slot_id, &fx.kit_enc_pk()),
        WrapContext {
            wrap_kind: WrapKind::AkToRecoveryDesignee,
            wrapped: KeyRef::AccountKey(ak1.clone()),
            wrapping: KeyRef::UserKey(UserKeyRef {
                user_id: id("designee"),
                generation: g(1),
                key_hash: h("designee-uek-hash"),
            }),
        },
        ctx_vault_key_under_ak(
            &VaultKeyRef {
                vault_id: id("vault"),
                version: g(1),
            },
            &ak1,
        ),
    ];
    for c in &contexts {
        let bytes = c.to_bytes();
        let back: WrapContext = ok("wrap-context", decode(&bytes));
        assert_eq!(&back, c);
        v.push(
            V::new(
                format!("wrap-context-{:04x}", c.wrap_kind.code()),
                format!("WrapContext of kind {:#06x}", c.wrap_kind.code()),
            )
            .oh("encoding", &bytes),
        );
    }
    // Negatives on AccountKeyRef's KeyRef: u16 class, then user_id[16], then u32 generation.
    let good = refs[0].1.to_bytes();
    let mut class = good.clone();
    class[..2].copy_from_slice(&0x0007u16.to_be_bytes());
    let mut gen0 = good.clone();
    gen0[18..22].copy_from_slice(&[0; 4]);
    let mut zero_id = good.clone();
    zero_id[2..18].copy_from_slice(&[0; 16]);
    let truncated = good[..good.len() - 1].to_vec();
    let trailing = [good.clone(), vec![0]].concat();
    for (name, bytes, d) in [
        ("unknown-class", class, "key_class 0x0007 is unlisted"),
        ("generation-0", gen0, "AccountKeyRef with generation 0"),
        ("zero-id", zero_id, "AccountKeyRef with a zero user_id"),
        ("truncated", truncated, "Last byte missing"),
        ("trailing", trailing, "One byte after the structure"),
    ] {
        v.push(
            V::new(format!("key-ref-{name}"), d)
                .ih("encoding", &bytes)
                .reject("Malformed", decode::<KeyRef>(&bytes)),
        );
    }
    let mut kind = contexts[0].to_bytes();
    kind[..2].copy_from_slice(&0x00FFu16.to_be_bytes());
    v.push(
        V::new("wrap-context-unknown-kind", "wrap_kind 0x00FF is unlisted")
            .ih("encoding", &kind)
            .reject("UnknownType", decode::<WrapContext>(&kind)),
    );
    file("key-ref-encoding", "01-keys.md", "2.3", v)
}

/// Opens a device wrap with the software `DK_enc` through the product's opener.
fn open_device(
    fx: &Fx,
    enc_ref: DeviceKeyRef,
    record: &arg_proto::keys::AccountKeyGeneration,
    body: &KeyWrapBody,
    kek: &Secret<32>,
) -> Result<AccountKey, crate::Error> {
    open_device_wrap_with(enc_ref, &fx.user, record, body, kek, |ctx, outer| {
        Ok(arg_crypto::hpke::open_software(
            reg::HPKE_AK_TO_DEVICE,
            &fx.dk_enc,
            &ctx.to_bytes(),
            &outer.to_crypto(),
        )?)
    })
}

/// A device wrap built by hand: `inner_pt` under `inner_label`, sealed under `outer_label`.
fn custom_device_wrap(
    fx: &Fx,
    inner_label: arg_crypto::label::AeadLabel,
    inner_pt: &[u8],
    outer_label: arg_crypto::label::HpkeLabel,
) -> (KeyWrapBody, Vec<u8>) {
    let r = ak_ref(fx.user, 1);
    let inner = arg_crypto::aead::seal_with_nonce(
        inner_label,
        &fx.kek(),
        &ctx_ak_under_kek(&r).to_bytes(),
        inner_pt,
        det("device-wrap-nonce", 24).try_into().unwrap(),
    )
    .unwrap();
    let inner = AeadBox::<65536>::from_crypto(inner).unwrap().to_bytes();
    let context = ctx_ak_to_device(&r, fx.enc_ref());
    let outer = arg_crypto::hpke::seal_with_ikm_e(
        outer_label,
        fx.enc_pk().as_bytes(),
        &context.to_bytes(),
        &inner,
        &det32("device-wrap-ikme"),
    )
    .unwrap();
    let ct = outer.ciphertext.clone();
    let body = match HpkeBox::from_crypto(outer) {
        Ok(b) => KeyWrapBody {
            context,
            r#box: WrapBox::Hpke(b),
        },
        // Longer than the type allows: built as bytes by the caller.
        Err(_) => KeyWrapBody {
            context,
            r#box: WrapBox::Hpke(HpkeBox {
                enc: fx.enc_pk(),
                ciphertext: Bytes::new(Vec::new()).unwrap(),
            }),
        },
    };
    (body, ct)
}

fn ak_to_device() -> File {
    let fx = Fx::new();
    let ak = fx.ak();
    let kek = fx.kek();
    let (record, _) = fx.record();
    let nonce = det("device-wrap-nonce", 24);
    let ikm_e = det("device-wrap-ikme", 32);
    let (body, draws) = scripted(&[&nonce, &ikm_e], || {
        seal_device_wrap(&ak, &kek, fx.enc_ref(), &fx.enc_pk())
    });
    let body = ok("ak-to-device-001", body);
    let r = ak.reference();
    let inner = AeadBox::<48>::from_crypto(
        arg_crypto::aead::seal_with_nonce(
            reg::AEAD_AK_UNDER_KEK,
            &kek,
            &ctx_ak_under_kek(&r).to_bytes(),
            &det32("ak"),
            nonce.clone().try_into().unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let opened = ok(
        "ak-to-device-001",
        open_device(&fx, fx.enc_ref(), &record, &body, &kek),
    );
    assert!(same_account_key(&ak, &opened));

    let base = |id_: &str, d: &str| {
        V::new(id_, d)
            .ih("ak", &det32("ak"))
            .ih("kek_mp", kek.expose())
            .ih("user_id", fx.user.as_bytes())
            .i("generation", 1)
            .ih("device_id", fx.device_id.as_bytes())
            .ih("dk_enc_sk", fx.dk_enc.private().expose())
            .ih("dk_enc_pk", fx.enc_pk().as_bytes())
            .ih("uek_public_key", record.uek_public_key.as_bytes())
    };
    let mut v = vec![
        base(
            "ak-to-device-001",
            "Both layers of the device wrap, and its opening",
        )
        .r(&draws)
        .mh("inner_context", &ctx_ak_under_kek(&r).to_bytes())
        .mh("inner_box", &inner.to_bytes())
        .mh("outer_context", &body.context.to_bytes())
        .oh("key_wrap_body", &body.to_bytes()),
    ];
    let reject = |v: &mut Vec<V>, id_: &str, d: &str, code: &str, b: &KeyWrapBody| {
        let r = open_device(&fx, fx.enc_ref(), &record, b, &kek);
        v.push(
            base(id_, d)
                .ih("key_wrap_body", &b.to_bytes())
                .reject(code, r),
        );
    };
    // Each context field changed.
    let mut b = body.clone();
    b.context.wrap_kind = WrapKind::AkToRecoveryDesignee;
    reject(
        &mut v,
        "ak-to-device-ctx-kind",
        "wrap_kind changed to 0x0005",
        "UnknownType",
        &b,
    );
    let other = id("user-2");
    for (name, d, change) in [
        (
            "ctx-wrapped-user",
            "Wrapped AccountKeyRef names another user",
            0,
        ),
        (
            "ctx-generation",
            "Wrapped AccountKeyRef names generation 2",
            1,
        ),
        (
            "ctx-wrapping-user",
            "Wrapping DeviceKeyRef names another user",
            2,
        ),
        (
            "ctx-device",
            "Wrapping DeviceKeyRef names another device",
            3,
        ),
        (
            "ctx-key-hash",
            "Wrapping DeviceKeyRef names another key hash",
            4,
        ),
    ] {
        let mut b = body.clone();
        let mut wrapped = ak_ref(fx.user, 1);
        let mut wrapping = fx.enc_ref();
        match change {
            0 => wrapped.user_id = other,
            1 => wrapped.generation = g(2),
            2 => wrapping.user_id = other,
            3 => wrapping.device_id = id("device-2"),
            _ => wrapping.key_hash = Hash(det32("other-hash")),
        }
        b.context.wrapped = KeyRef::AccountKey(wrapped);
        b.context.wrapping = KeyRef::DeviceKey(wrapping);
        reject(
            &mut v,
            &format!("ak-to-device-{name}"),
            d,
            "WrongRecipient",
            &b,
        );
    }
    // Another device's wrap: the opener's own device differs.
    let mut other_ref = fx.enc_ref();
    other_ref.device_id = id("device-2");
    v.push(
        base(
            "ak-to-device-other-device",
            "A correct wrap, opened by another device",
        )
        .ih("opener_device_id", other_ref.device_id.as_bytes())
        .ih("key_wrap_body", &body.to_bytes())
        .reject(
            "WrongRecipient",
            open_device(&fx, other_ref, &record, &body, &kek),
        ),
    );
    // Box type and lengths.
    let WrapBox::Hpke(outer) = &body.r#box else {
        unreachable!()
    };
    let mut b = body.clone();
    b.r#box = WrapBox::Aead(AeadBox {
        nonce: [0; 24],
        ciphertext: outer.ciphertext.clone(),
    });
    reject(
        &mut v,
        "ak-to-device-box-type",
        "box_type 0x0001 (AEAD)",
        "Malformed",
        &b,
    );
    let mut b = body.clone();
    let mut short = outer.clone();
    short.ciphertext = Bytes::new(outer.ciphertext[..91].to_vec()).unwrap();
    b.r#box = WrapBox::Hpke(short);
    reject(
        &mut v,
        "ak-to-device-ct-91",
        "91-byte outer ciphertext",
        "Malformed",
        &b,
    );
    // 93 bytes do not fit the field: the body fails to decode.
    let long = long_body(&body, &[outer.ciphertext.to_vec(), vec![0]].concat());
    v.push(
        base("ak-to-device-ct-93", "93-byte outer ciphertext")
            .ih("key_wrap_body", &long)
            .reject("Malformed", decode::<KeyWrapBody>(&long)),
    );
    let (b, _) = custom_device_wrap(
        &fx,
        reg::AEAD_AK_UNDER_KEK,
        &det("ak", 31),
        reg::HPKE_AK_TO_DEVICE,
    );
    reject(
        &mut v,
        "ak-to-device-inner-31",
        "Inner plaintext of 31 bytes (91-byte outer ciphertext)",
        "Malformed",
        &b,
    );
    let (_, ct) = custom_device_wrap(
        &fx,
        reg::AEAD_AK_UNDER_KEK,
        &det("ak", 33),
        reg::HPKE_AK_TO_DEVICE,
    );
    let long = long_body(&body, &ct);
    v.push(
        base(
            "ak-to-device-inner-33",
            "Inner plaintext of 33 bytes (93-byte outer ciphertext)",
        )
        .ih("key_wrap_body", &long)
        .reject("Malformed", decode::<KeyWrapBody>(&long)),
    );
    // Labels.
    let (b, _) = custom_device_wrap(
        &fx,
        reg::AEAD_VAULT_KEY_UNDER_AK,
        &det32("ak"),
        reg::HPKE_AK_TO_DEVICE,
    );
    reject(
        &mut v,
        "ak-to-device-inner-label",
        "Inner box sealed under arg/S1/aead/vault-key-under-ak",
        "DecryptFailed",
        &b,
    );
    let (b, _) = custom_device_wrap(
        &fx,
        reg::AEAD_AK_UNDER_KEK,
        &det32("ak"),
        reg::HPKE_AK_TO_RECOVERY_KIT,
    );
    reject(
        &mut v,
        "ak-to-device-outer-label",
        "Outer box sealed under arg/S1/hpke/ak-to-recovery-kit",
        "DecryptFailed",
        &b,
    );
    // Ciphertext and enc.
    let mut b = body.clone();
    let mut bit = outer.clone();
    bit.ciphertext = Bytes::new(flip(&outer.ciphertext, 0)).unwrap();
    b.r#box = WrapBox::Hpke(bit);
    reject(
        &mut v,
        "ak-to-device-ct-bit",
        "First bit of the outer ciphertext flipped",
        "DecryptFailed",
        &b,
    );
    let bytes = body.to_bytes();
    let enc_at = bytes.len() - 4 - 92 - 65;
    let mut compressed = bytes.clone();
    compressed[enc_at] = 0x02;
    v.push(
        base("ak-to-device-enc-compressed", "enc with first byte 0x02")
            .ih("key_wrap_body", &compressed)
            .reject("Malformed", decode::<KeyWrapBody>(&compressed)),
    );
    // Wrong KEK and failed key confirmation.
    let other_kek = kek_mp(&det("export-key-2", 64), &fx.user).unwrap();
    v.push(
        base(
            "ak-to-device-other-kek",
            "Opened with KEK_mp from another export_key (wrong password)",
        )
        .ih("opener_kek_mp", other_kek.expose())
        .ih("key_wrap_body", &body.to_bytes())
        .reject(
            "DecryptFailed",
            open_device(&fx, fx.enc_ref(), &record, &body, &other_kek),
        ),
    );
    let mut wrong = record.clone();
    wrong.uek_public_key = pk(&kp("other-uek"));
    v.push(
        base(
            "ak-to-device-key-confirmation",
            "The record's uek_public_key is not UEK_1 of AK_1",
        )
        .ih("record_uek_public_key", wrong.uek_public_key.as_bytes())
        .ih("key_wrap_body", &body.to_bytes())
        .reject(
            "KeyMismatch",
            open_device(&fx, fx.enc_ref(), &wrong, &body, &kek),
        ),
    );
    v.extend(super::generations01::removed_recipient());
    file("ak-to-device", "01-keys.md", "3.2", v)
}

/// The body's encoding with its HPKE ciphertext replaced by `ct`, of any length.
fn long_body(body: &KeyWrapBody, ct: &[u8]) -> Vec<u8> {
    let bytes = body.to_bytes();
    let WrapBox::Hpke(outer) = &body.r#box else {
        unreachable!()
    };
    let head = bytes.len() - 4 - outer.ciphertext.len();
    let mut out = bytes[..head].to_vec();
    out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    out.extend_from_slice(ct);
    out
}

fn ak_to_recovery_kit() -> File {
    let fx = Fx::new();
    let ak = fx.ak();
    let r = ak.reference();
    let ikm_e = det("recovery-ikme", 32);
    let (wrap, draws) = scripted(&[&ikm_e], || {
        seal_recovery_wrap(&ak, &fx.slot_id, &fx.kit_enc_pk())
    });
    let wrap = ok("ak-to-recovery-kit-001", wrap);
    let opened = ok(
        "ak-to-recovery-kit-001",
        open_recovery_wrap(&r, &fx.slot_id, &fx.kit_enc, &wrap),
    );
    assert!(same_account_key(&ak, &opened));
    let base = |id_: &str, d: &str| {
        V::new(id_, d)
            .ih("ak", &det32("ak"))
            .ih("user_id", fx.user.as_bytes())
            .i("generation", 1)
            .ih("slot_id", fx.slot_id.as_bytes())
            .ih("rks", fx.rks.expose())
            .ih("rk_enc_pk", fx.kit_enc_pk().as_bytes())
    };
    let ctx = ctx_ak_to_kit(&r, &fx.slot_id, &fx.kit_enc_pk());
    let mut v = vec![
        base(
            "ak-to-recovery-kit-001",
            "AK_1 sealed to RK_enc, and opened with the kit",
        )
        .r(&draws)
        .mh("context", &ctx.to_bytes())
        .oh("recovery_wrap", &wrap.to_bytes()),
    ];
    let (_, other_enc) = kit_keys(&Secret::new(det32("rks-2")), &fx.user).unwrap();
    let cases: Vec<(&str, &str, Result<AccountKey, crate::Error>)> = vec![
        (
            "other-slot",
            "Opened as another slot_id",
            open_recovery_wrap(&r, &id("slot-2"), &fx.kit_enc, &wrap),
        ),
        (
            "other-generation",
            "Opened as generation 2",
            open_recovery_wrap(&ak_ref(fx.user, 2), &fx.slot_id, &fx.kit_enc, &wrap),
        ),
        (
            "other-kit",
            "Opened with another kit's RK_enc",
            open_recovery_wrap(&r, &fx.slot_id, &other_enc, &wrap),
        ),
    ];
    for (name, d, res) in cases {
        v.push(
            base(&format!("ak-to-recovery-kit-{name}"), d)
                .ih("recovery_wrap", &wrap.to_bytes())
                .reject("DecryptFailed", res),
        );
    }
    let mut bit = wrap.clone();
    bit.ciphertext = Bytes::new(flip(&wrap.ciphertext, 0)).unwrap();
    v.push(
        base("ak-to-recovery-kit-ct-bit", "First ciphertext bit flipped")
            .ih("recovery_wrap", &bit.to_bytes())
            .reject(
                "DecryptFailed",
                open_recovery_wrap(&r, &fx.slot_id, &fx.kit_enc, &bit),
            ),
    );
    let label = HpkeBox::<48>::from_crypto(
        arg_crypto::hpke::seal_with_ikm_e(
            reg::HPKE_AK_TO_DEVICE,
            fx.kit_enc_pk().as_bytes(),
            &ctx.to_bytes(),
            &det32("ak"),
            &det32("recovery-ikme"),
        )
        .unwrap(),
    )
    .unwrap();
    v.push(
        base(
            "ak-to-recovery-kit-label",
            "Sealed under arg/S1/hpke/ak-to-device",
        )
        .ih("recovery_wrap", &label.to_bytes())
        .reject(
            "DecryptFailed",
            open_recovery_wrap(&r, &fx.slot_id, &fx.kit_enc, &label),
        ),
    );
    let mut compressed = wrap.to_bytes();
    compressed[0] = 0x03;
    v.push(
        base(
            "ak-to-recovery-kit-enc-compressed",
            "enc with first byte 0x03",
        )
        .ih("recovery_wrap", &compressed)
        .reject("Malformed", decode::<HpkeBox<48>>(&compressed)),
    );
    file("ak-to-recovery-kit", "01-keys.md", "3.7", v)
}

fn vault_key_under_ak() -> File {
    let fx = Fx::new();
    let ak = fx.ak();
    let vault_id = id("vault");
    let vk = VaultKey {
        reference: VaultKeyRef {
            vault_id,
            version: g(1),
        },
        key: Secret::new(det32("vk")),
    };
    let nonce = det("vault-key-nonce", 24);
    let (body, draws) = scripted(&[&nonce], || vk.owner_wrap(&ak));
    let body = ok("vault-key-under-ak-001", body);
    let awk = ak.awk().unwrap();
    let expected = ctx_vault_key_under_ak(&vk.reference, &ak.reference());
    let open = |b: &KeyWrapBody, key: &Secret<32>| -> Result<Zeroizing<[u8; 32]>, crate::Error> {
        b.check(&expected)?;
        let WrapBox::Aead(sealed) = &b.r#box else {
            return Err(crate::Error::Protocol(arg_proto::Error::Malformed));
        };
        let k = aead_open_32(reg::AEAD_VAULT_KEY_UNDER_AK, key, &expected, sealed)?;
        Ok(Zeroizing::new(*k.expose()))
    };
    let opened = ok("vault-key-under-ak-001", open(&body, &awk));
    assert_eq!(*opened, det32("vk"));
    let base = |id_: &str, d: &str| {
        V::new(id_, d)
            .ih("vk", &det32("vk"))
            .ih("vault_id", vault_id.as_bytes())
            .i("version", 1)
            .ih("ak", &det32("ak"))
            .ih("user_id", fx.user.as_bytes())
            .i("generation", 1)
    };
    let mut v = vec![
        base(
            "vault-key-under-ak-001",
            "VK_1 under AWK_1 (the personal vault's owner_wrap)",
        )
        .r(&draws)
        .mh("awk", awk.expose())
        .mh("context", &expected.to_bytes())
        .oh("key_wrap_body", &body.to_bytes()),
    ];
    let WrapBox::Aead(sealed) = &body.r#box else {
        unreachable!()
    };
    let push = |v: &mut Vec<V>, name: &str, d: &str, code: &str, b: KeyWrapBody| {
        let r = open(&b, &awk);
        v.push(
            base(&format!("vault-key-under-ak-{name}"), d)
                .ih("key_wrap_body", &b.to_bytes())
                .reject(code, r),
        );
    };
    for (name, d, change) in [
        ("ctx-vault", "Wrapped VaultKeyRef names another vault", 0),
        ("ctx-version", "Wrapped VaultKeyRef names version 2", 1),
        ("ctx-user", "Wrapping AccountKeyRef names another user", 2),
        (
            "ctx-generation",
            "Wrapping AccountKeyRef names generation 2",
            3,
        ),
    ] {
        let mut b = body.clone();
        let mut wrapped = vk.reference.clone();
        let mut wrapping = ak.reference();
        match change {
            0 => wrapped.vault_id = id("vault-2"),
            1 => wrapped.version = g(2),
            2 => wrapping.user_id = id("user-2"),
            _ => wrapping.generation = g(2),
        }
        b.context.wrapped = KeyRef::VaultKey(wrapped);
        b.context.wrapping = KeyRef::AccountKey(wrapping);
        push(&mut v, name, d, "WrongRecipient", b);
    }
    let mut b = body.clone();
    b.r#box = WrapBox::Hpke(HpkeBox {
        enc: fx.enc_pk(),
        ciphertext: sealed.ciphertext.clone(),
    });
    push(&mut v, "box-type", "box_type 0x0002 (HPKE)", "Malformed", b);
    for n in [47usize, 49] {
        let mut b = body.clone();
        let mut s = sealed.clone();
        let mut ct = sealed.ciphertext.to_vec();
        ct.resize(n, 0);
        s.ciphertext = Bytes::new(ct).unwrap();
        b.r#box = WrapBox::Aead(s);
        push(
            &mut v,
            &format!("ct-{n}"),
            &format!("{n}-byte ciphertext"),
            "Malformed",
            b,
        );
    }
    let mut b = body.clone();
    let mut s = sealed.clone();
    s.ciphertext = Bytes::new(flip(&sealed.ciphertext, 47)).unwrap();
    b.r#box = WrapBox::Aead(s);
    push(
        &mut v,
        "tag-bit",
        "A bit of the tag flipped",
        "DecryptFailed",
        b,
    );
    let other = AccountKey::from_parts(fx.user, g(1), Secret::new(det32("ak-2")));
    v.push(
        base(
            "vault-key-under-ak-other-ak",
            "Opened under AWK_1 of another AK_1",
        )
        .ih("opener_ak", &det32("ak-2"))
        .ih("key_wrap_body", &body.to_bytes())
        .reject("DecryptFailed", open(&body, &other.awk().unwrap())),
    );
    let relabelled = AeadBox::<92>::from_crypto(
        arg_crypto::aead::seal_with_nonce(
            reg::AEAD_AK_UNDER_KEK,
            &awk,
            &expected.to_bytes(),
            &det32("vk"),
            nonce.clone().try_into().unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut b = body.clone();
    b.r#box = WrapBox::Aead(relabelled);
    push(
        &mut v,
        "label",
        "Sealed under arg/S1/aead/ak-under-kek",
        "DecryptFailed",
        b,
    );
    file("vault-key-under-ak", "01-keys.md", "2.4", v)
}

fn account_key_generation() -> File {
    let fx = Fx::new();
    let (record, draws) = fx.record();
    let bytes = record.to_bytes();
    assert_eq!(bytes.len(), 221, "generation 1 record");
    let device = fx.device_record(fx.device_hash());
    let kit = fx.kit_record(fx.kit_enc_pk(), fx.device_hash());
    let check = |r: arg_proto::keys::AccountKeyGeneration| {
        let tbs = fx.genesis(device.clone(), kit.clone(), r, Vec::new());
        arg_proto::logs::check_genesis(&tbs, &fx.user).map(|_| ())
    };
    ok("account-key-generation-001", check(record.clone()));
    let base = |id_: &str, d: &str| {
        V::new(id_, d)
            .ih("ak", &det32("ak"))
            .ih("user_id", fx.user.as_bytes())
            .ih("slot_id", fx.slot_id.as_bytes())
            .ih("rk_enc_pk", fx.kit_enc_pk().as_bytes())
            .ih("dk_enc_pk", fx.enc_pk().as_bytes())
    };
    let mut v = vec![
        base(
            "account-key-generation-001",
            "Generation 1's record (221 bytes), accepted in a device-list genesis",
        )
        .r(&draws)
        .oh("record", &bytes),
    ];
    let mut push = |name: &str, d: &str, code: &str, r: arg_proto::keys::AccountKeyGeneration| {
        let res = check(r.clone());
        v.push(
            base(&format!("account-key-generation-{name}"), d)
                .ih("record", &r.to_bytes())
                .reject(code, res),
        );
    };
    let mut r = record.clone();
    r.generation = g(2);
    push(
        "generation-2-first",
        "Generation 2 as the first record",
        "GenerationOutOfOrder",
        r,
    );
    let mut r = record.clone();
    r.previous_wrap = Some(AeadBox {
        nonce: [0; 24],
        ciphertext: Bytes::new(det("previous", 48)).unwrap(),
    });
    push(
        "previous-wrap-present",
        "previous_wrap present in generation 1",
        "Malformed",
        r,
    );
    let mut r = record.clone();
    r.recovery_wrap.ciphertext =
        Bytes::new(record.recovery_wrap.ciphertext[..47].to_vec()).unwrap();
    push(
        "recovery-wrap-47",
        "47-byte recovery_wrap ciphertext",
        "Malformed",
        r,
    );
    let mut r = record.clone();
    r.uek_public_key = fx.enc_pk();
    push(
        "duplicate-key",
        "uek_public_key equal to the device's DK_enc",
        "Duplicate",
        r,
    );
    let mut r = record.clone();
    let (_, other_enc) = kit_keys(&Secret::new(det32("rks-2")), &fx.user).unwrap();
    r.recovery_key_hash = pk(&other_enc).key_hash(KeyUsage::KitEncryption);
    push(
        "recovery-key-hash",
        "recovery_key_hash of another kit",
        "WrongRecipient",
        r,
    );
    let mut r = record.clone();
    r.reason = arg_proto::keys::RotationReason::DeviceRemoved;
    push(
        "reason-device-removed",
        "Generation 1 with reason 0x0002 (01 V-4: Malformed; see SPEC note in check_genesis)",
        "Malformed",
        r,
    );
    // Encodings: u32 generation, then the 65-byte uek_public_key, then u16 reason.
    let mut compressed = bytes.clone();
    compressed[4] = 0x02;
    v.push(
        base(
            "account-key-generation-compressed-key",
            "uek_public_key with first byte 0x02",
        )
        .ih("record", &compressed)
        .reject(
            "Malformed",
            decode::<arg_proto::keys::AccountKeyGeneration>(&compressed),
        ),
    );
    let mut reason = bytes.clone();
    reason[69..71].copy_from_slice(&0x0009u16.to_be_bytes());
    v.push(
        base(
            "account-key-generation-reason-0009",
            "reason 0x0009 is unlisted",
        )
        .ih("record", &reason)
        .reject(
            "Malformed",
            decode::<arg_proto::keys::AccountKeyGeneration>(&reason),
        ),
    );
    let _ = PublicKey::new;
    v.extend(super::generations01::generation_2());
    file("account-key-generation", "01-keys.md", "2.6", v)
}
