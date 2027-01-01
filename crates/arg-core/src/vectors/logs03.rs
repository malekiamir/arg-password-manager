//! 03 section 6.3: items 1 (`key-possession`) and 2 (`device-list-genesis`) from M1, and item 13
//! (`code-fields`) for the fields built so far, and item 14 (`detached`). Items 3 (replay of later entries) and 10 (fork
//! evidence, fingerprints, rollback) are in `replay03`; rosters, checkpoints and invites wait
//! for M4.

use arg_crypto::reg;
use arg_proto::Encode;
use arg_proto::envelope::{HeadRef, SignedStatement};
use arg_proto::logs::{
    DesignationAction, Detached, DeviceListPayload, DeviceRecord, FingerprintInput,
    FingerprintKind, ForkEvidence, ForkKind, KeyPossessionTBS, PossessionPurpose,
    RemoveDeviceReason, evidence_hash,
};
use arg_proto::registry::{KeyUsage, LogKind};
use arg_proto::types::{Bytes, Hash, Signature};

use super::{
    File, Fx, Tweak, V, bad_signatures, decode, det, det32, file, flip, id, kit_keys_of, kp, ok, pk,
};

pub(super) fn files() -> Vec<File> {
    vec![
        key_possession(),
        device_list_genesis(),
        detached(),
        code_fields(),
    ]
}

fn key_possession() -> File {
    let fx = Fx::new();
    let device_tbs = fx.possession_tbs(
        PossessionPurpose::Device,
        fx.user,
        fx.device_id,
        fx.sig_pk(),
        fx.enc_pk(),
        fx.device_hash(),
    );
    let kit_tbs = fx.possession_tbs(
        PossessionPurpose::RecoveryKit,
        fx.user,
        fx.slot_id,
        fx.kit_sig_pk(),
        fx.kit_enc_pk(),
        fx.device_hash(),
    );
    let device = fx.device_record(fx.device_hash());
    let kit = fx.kit_record(fx.kit_enc_pk(), fx.device_hash());
    ok(
        "key-possession-device",
        device_tbs.verify(&device.possession),
    );
    ok("key-possession-kit", kit_tbs.verify(&kit.possession));
    let show = |v: V, t: &KeyPossessionTBS| {
        v.i("purpose", t.purpose.code())
            .ih("user_id", t.user_id.as_bytes())
            .ih("slot_id", t.slot_id.as_bytes())
            .ih("sig_pk", t.sig_pk.as_bytes())
            .ih("enc_pk", t.enc_pk.as_bytes())
            .ih("introducer", &t.introducer.0)
            .ih("prev", &t.prev.0)
    };
    let mut v = vec![
        show(V::new("key-possession-device", "The first device's possession signature (genesis: prev zero, introducer its own key hash)"), &device_tbs)
            .ih("signing_sk", fx.dk_sig.private().expose())
            .mh("tbs", &device_tbs.to_bytes())
            .oh("possession", &device.possession.0),
        show(V::new("key-possession-kit", "The first kit's possession signature, by RK_sig"), &kit_tbs)
            .ih("signing_sk", fx.kit_sig.private().expose())
            .mh("tbs", &kit_tbs.to_bytes())
            .oh("possession", &kit.possession.0),
    ];
    let sig = device.possession;
    let reject =
        |v: &mut Vec<V>, name: &str, d: &str, code: &str, t: &KeyPossessionTBS, s: &Signature| {
            v.push(
                show(V::new(format!("key-possession-{name}"), d), t)
                    .ih("possession", &s.0)
                    .reject(code, t.verify(s)),
            );
        };
    let changes: [(&str, &str, Tweak<KeyPossessionTBS>); 5] = [
        (
            "lifted",
            "The device's record lifted into another user's list",
            |t| t.user_id = id("user-2"),
        ),
        ("slot", "slot_id changed", |t| t.slot_id = id("device-2")),
        ("enc-key", "enc_pk replaced by another key", |t| {
            t.enc_pk = pk(&kp("other-enc"))
        }),
        ("introducer", "introducer changed", |t| {
            t.introducer = Hash(det32("other-hash"))
        }),
        ("prev", "prev changed", |t| {
            t.prev = Hash(det32("other-head"))
        }),
    ];
    for (name, d, f) in changes {
        let mut t = device_tbs.clone();
        f(&mut t);
        reject(&mut v, name, d, "BadPossession", &t, &sig);
    }
    let mut t = device_tbs.clone();
    t.purpose = PossessionPurpose::RecoveryKit;
    reject(
        &mut v,
        "purpose",
        "purpose changed to recovery_kit",
        "BadPossession",
        &t,
        &sig,
    );
    let mut t = kit_tbs.clone();
    t.user_id = id("user-2");
    reject(
        &mut v,
        "kit-lifted",
        "The kit's record lifted into another user's list",
        "BadPossession",
        &t,
        &kit.possession,
    );
    let relabelled = Signature(
        arg_crypto::ecdsa::sign(&fx.dk_sig, reg::SIG_SESSION_AUTH, &device_tbs.to_bytes()).unwrap(),
    );
    reject(
        &mut v,
        "wrong-label",
        "Signed under arg/S1/sig/session-auth",
        "BadPossession",
        &device_tbs,
        &relabelled,
    );
    for (k, bad) in bad_signatures(&sig.0) {
        reject(
            &mut v,
            k,
            "Signature variant (00 section 11, rule 6)",
            "BadSignature",
            &device_tbs,
            &Signature(bad),
        );
    }
    // Encodings: DeviceRecord is device_id[16], then sig_pk[65]; the TBS starts u16 suite, u16 purpose.
    let mut compressed = device.to_bytes();
    compressed[16] = 0x02;
    v.push(
        V::new(
            "key-possession-compressed-key",
            "DeviceRecord whose sig_pk has first byte 0x02",
        )
        .ih("device_record", &compressed)
        .reject("Malformed", decode::<DeviceRecord>(&compressed)),
    );
    let mut purpose = device_tbs.to_bytes();
    purpose[2..4].copy_from_slice(&0x0009u16.to_be_bytes());
    v.push(
        V::new(
            "key-possession-unlisted-purpose",
            "purpose 0x0009 is unlisted",
        )
        .ih("tbs", &purpose)
        .reject("Malformed", decode::<KeyPossessionTBS>(&purpose)),
    );
    file("key-possession", "03-logs.md", "2.1", v)
}

/// Item 14: what comes beside an entry (2.2) is accepted only if it is exactly what the entry
/// names. 01's `account-key-generation.json` has the cases of the wraps themselves.
fn detached() -> File {
    let fx = Fx::new();
    let (record, wraps, _) = fx.record();
    let evidence = det("evidence", 200);
    let with = |hash| DeviceRecord {
        attestation_hash: hash,
        ..fx.device_record(fx.device_hash())
    };
    let named = evidence_hash(&evidence);
    let genesis = |device| DeviceListPayload::Genesis {
        first_device: device,
        recovery_kit: fx.kit_record(fx.kit_enc_pk(), fx.device_hash()),
        record: record.clone(),
    };
    let both = Detached {
        wraps: Some(wraps.clone()),
        evidence: Some(Bytes::new(evidence.clone()).expect("short")),
    };
    let case = |name: &str, d: &str, p: &DeviceListPayload, x: &Detached| {
        let v = V::new(format!("detached-{name}"), d)
            .ih("payload", &p.to_bytes())
            .ih("detached", &x.to_bytes());
        (v, p.check_detached(x))
    };
    let mut v = Vec::new();
    for (name, d, p, x) in [
        (
            "001",
            "A genesis with evidence, and both parts it names. The evidence is a placeholder: its bytes are hashed and not read",
            genesis(with(named)),
            both.clone(),
        ),
        (
            "no-evidence",
            "A genesis without evidence: attestation_hash is absent",
            genesis(with(None)),
            Detached::wraps(wraps.clone()),
        ),
        (
            "remove-device",
            "An entry that names nothing",
            DeviceListPayload::RemoveDevice {
                device_id: id("device-2"),
                reason: RemoveDeviceReason::Lost,
            },
            Detached::none(),
        ),
    ] {
        let (case, r) = case(name, d, &p, &x);
        ok("detached", r);
        v.push(match (name, named) {
            ("001", Some(h)) => case.ih("evidence", &evidence).oh("attestation_hash", &h.0),
            _ => case,
        });
    }
    let mut push = |name: &str, d: &str, code: &str, p: DeviceListPayload, x: Detached| {
        let (case, r) = case(name, d, &p, &x);
        v.push(case.reject(code, r));
    };
    let mut other = evidence.clone();
    other[0] ^= 1;
    push(
        "other-evidence",
        "One bit of the evidence changed",
        "HashMismatch",
        genesis(with(named)),
        Detached {
            evidence: Some(Bytes::new(other).expect("short")),
            ..both.clone()
        },
    );
    push(
        "evidence-missing",
        "The evidence that the entry names is missing",
        "Malformed",
        genesis(with(named)),
        Detached::wraps(wraps.clone()),
    );
    push(
        "evidence-not-named",
        "Evidence beside an entry that names none",
        "Malformed",
        genesis(with(None)),
        both.clone(),
    );
    push(
        "evidence-empty",
        "Zero bytes of evidence, which mean none, where the entry names some",
        "HashMismatch",
        genesis(with(named)),
        Detached {
            evidence: Some(Bytes::default()),
            ..both.clone()
        },
    );
    push(
        "wraps-missing",
        "The wraps of the generation are missing",
        "Malformed",
        genesis(with(None)),
        Detached::none(),
    );
    push(
        "wraps-not-named",
        "Wraps beside an add_device, which brings no generation",
        "Malformed",
        DeviceListPayload::AddDevice { device: with(None) },
        Detached::wraps(wraps.clone()),
    );
    file("detached", "03-logs.md", "2.2", v)
}

fn device_list_genesis() -> File {
    let fx = Fx::new();
    let (record, _, draws) = fx.record();
    let device = fx.device_record(fx.device_hash());
    let kit = fx.kit_record(fx.kit_enc_pk(), fx.device_hash());
    let signed = fx.sign(fx.genesis(device.clone(), kit.clone(), record.clone(), Vec::new()));
    let bytes = signed.to_bytes();
    ok("device-list-genesis-001", fx.verify_genesis(&bytes));
    let base = |id_: &str, d: &str| {
        V::new(id_, d)
            .ih("user_id", fx.user.as_bytes())
            .ih("dk_sig_sk", fx.dk_sig.private().expose())
            .ih("dk_sig_pk", fx.sig_pk().as_bytes())
    };
    let mut v = vec![
        base(
            "device-list-genesis-001",
            "Sign-up's genesis: first device, first kit, generation 1's record; counter 1",
        )
        .r(&draws)
        .mh("tbs", &signed.tbs.to_bytes())
        .oh("statement", &bytes)
        .oh("anchor", &signed.tbs.statement_hash().0),
    ];
    let mut push = |name: &str, d: &str, code: &str, s: SignedStatement| {
        let b = s.to_bytes();
        let r = fx.verify_genesis(&b);
        v.push(
            base(&format!("device-list-genesis-{name}"), d)
                .ih("statement", &b)
                .reject(code, r),
        );
    };
    let g = |dev, k, r, o| fx.sign(fx.genesis(dev, k, r, o));
    push(
        "wrong-introducer",
        "The device's possession names the kit's key hash as introducer",
        "BadPossession",
        g(
            fx.device_record(fx.kit_sig_pk().key_hash(KeyUsage::KitSigning)),
            kit.clone(),
            record.clone(),
            Vec::new(),
        ),
    );
    push(
        "duplicate-key",
        "The kit's enc_pk equals the device's DK_enc",
        "Duplicate",
        g(
            device.clone(),
            fx.kit_record(fx.enc_pk(), fx.device_hash()),
            record.clone(),
            Vec::new(),
        ),
    );
    let head = HeadRef {
        log_kind: LogKind::DeviceList,
        log_id: id("user-2"),
        seq: 0,
        entry_hash: Hash(det32("other-head")),
    };
    push(
        "observed-heads",
        "A genesis with a non-empty observed_heads",
        "InvalidTransition",
        g(device.clone(), kit.clone(), record.clone(), vec![head]),
    );
    let mut r = record.clone();
    r.reason = arg_proto::keys::RotationReason::Manual;
    push(
        "reason",
        "Generation 1's record with reason 0x0007",
        "Malformed",
        g(device.clone(), kit.clone(), r, Vec::new()),
    );
    let mut r = record.clone();
    r.recovery_key_hash = pk(&kit_keys_of("rks-2", &fx.user).1).key_hash(KeyUsage::KitEncryption);
    push(
        "recovery-key-hash",
        "The record's recovery_key_hash names another kit",
        "WrongRecipient",
        g(device.clone(), kit.clone(), r, Vec::new()),
    );
    let mut t = signed.tbs.clone();
    t.suite = 0x0002;
    push("wrong-suite", "suite 0x0002", "UnknownSuite", fx.sign(t));
    for (k, bad) in bad_signatures(&signed.signature.0) {
        let mut s = signed.clone();
        s.signature = Signature(bad);
        push(
            k,
            "Signature variant (00 section 11, rule 6)",
            "BadSignature",
            s,
        );
    }
    let mut s = signed.clone();
    s.signature = Signature(flip(&signed.signature.0, 63).try_into().unwrap());
    push(
        "signature-bit",
        "Last bit of the signature flipped",
        "BadSignature",
        s,
    );
    let trailing = [bytes.clone(), vec![0]].concat();
    v.push(
        base(
            "device-list-genesis-trailing",
            "One byte after the statement",
        )
        .ih("statement", &trailing)
        .reject("Malformed", fx.verify_genesis(&trailing)),
    );
    // The payload is signed as bytes, so a compressed key must be signed to reach decoding.
    let payload = signed.tbs.payload.to_vec();
    let at = payload
        .windows(65)
        .position(|w| w == fx.sig_pk().as_bytes())
        .expect("sig_pk in the payload");
    let mut compressed = payload.clone();
    compressed[at] = 0x03;
    let mut t = signed.tbs.clone();
    t.payload = arg_proto::types::Bytes::new(compressed).unwrap();
    let s = fx.sign(t).to_bytes();
    v.push(
        base(
            "device-list-genesis-compressed-key",
            "The device record's sig_pk with first byte 0x03, in a signed statement",
        )
        .ih("statement", &s)
        .reject("Malformed", fx.verify_genesis(&s)),
    );
    file("device-list-genesis", "03-logs.md", "3.2", v)
}

/// Item 13 (`code-fields.json`) for the fields M2 reaches: one `Malformed` vector per field and
/// unlisted value. The roster's fields (`genesis.org_kind`, role, policy code,
/// `device_status.status`, `member_removed.reason`) and `InviteToken.version` come with M4.
fn code_fields() -> File {
    let fx = Fx::new();
    let device = fx.device_record(fx.device_hash());
    let add = DeviceListPayload::AddDevice {
        device: device.clone(),
    }
    .to_bytes();
    let remove = DeviceListPayload::RemoveDevice {
        device_id: fx.device_id,
        reason: RemoveDeviceReason::Lost,
    }
    .to_bytes();
    let designation = DeviceListPayload::RecoveryDesignation {
        action: DesignationAction::Add,
        org_id: id("org"),
        roster_anchor: Hash(det32("roster-anchor")),
        designee_user_id: id("user-2"),
        designee_anchor: Hash(det32("designee-anchor")),
    }
    .to_bytes();
    let record = device.to_bytes();
    let possession = fx
        .possession_tbs(
            PossessionPurpose::Device,
            fx.user,
            fx.device_id,
            fx.sig_pk(),
            fx.enc_pk(),
            fx.device_hash(),
        )
        .to_bytes();
    let fingerprint = FingerprintInput {
        kind: FingerprintKind::User,
        head: HeadRef {
            log_kind: LogKind::DeviceList,
            log_id: fx.user,
            seq: 0,
            entry_hash: Hash(det32("user-anchor")),
        },
    }
    .to_bytes();
    // The two statements stay opaque here: the kind is read before them.
    let statement = |b: &[u8]| arg_proto::types::Bytes::new(b.to_vec()).expect("bytes");
    let evidence = ForkEvidence {
        kind: ForkKind::Equivocation,
        first: statement(b"first"),
        second: statement(b"second"),
    }
    .to_bytes();
    let payload = |b: &[u8]| decode::<DeviceListPayload>(b).map(|_| ());
    type Case<'a> = (
        &'a str,
        &'a str,
        &'a [u8],
        usize,
        u16,
        &'a [u16],
        &'a dyn Fn(&[u8]) -> Result<(), arg_proto::Error>,
    );
    let cases: [Case<'_>; 7] = [
        (
            "DeviceListEntryType",
            "device-list entry type, at offset 0 of an add_device payload",
            &add,
            0,
            0x0002,
            &[0x0000, 0x0009, 0xffff],
            &payload,
        ),
        (
            "remove_device.reason",
            "remove_device.reason, at offset 18 of a remove_device payload",
            &remove,
            18,
            0x0002,
            &[0x0000, 0x0005],
            &payload,
        ),
        (
            "recovery_designation.action",
            "recovery_designation.action, at offset 2 of a recovery_designation payload",
            &designation,
            2,
            0x0001,
            &[0x0000, 0x0003],
            &payload,
        ),
        (
            "key_storage",
            "DeviceRecord.key_storage, at offset 146 of a device record",
            &record,
            146,
            device.key_storage.code(),
            &[0x0000, 0x0005, 0x0100, 0x0104],
            &|b: &[u8]| decode::<DeviceRecord>(b).map(|_| ()),
        ),
        (
            "possession purpose",
            "KeyPossessionTBS.purpose, at offset 2 of a possession TBS",
            &possession,
            2,
            0x0001,
            &[0x0000, 0x0003],
            &|b: &[u8]| decode::<KeyPossessionTBS>(b).map(|_| ()),
        ),
        (
            "FingerprintInput.kind",
            "FingerprintInput.kind, at offset 0",
            &fingerprint,
            0,
            0x0001,
            &[0x0000, 0x0004],
            &|b: &[u8]| decode::<FingerprintInput>(b).map(|_| ()),
        ),
        (
            "ForkEvidence.kind",
            "ForkEvidence.kind, at offset 0",
            &evidence,
            0,
            0x0002,
            &[0x0000, 0x0004],
            &|b: &[u8]| decode::<ForkEvidence>(b).map(|_| ()),
        ),
    ];
    let mut v = Vec::new();
    for (field, d, bytes, at, code, unlisted, dec) in cases {
        assert_eq!(u16::from_be_bytes([bytes[at], bytes[at + 1]]), code);
        ok("code-fields", dec(bytes));
        for &u in unlisted {
            let mut b = bytes.to_vec();
            b[at..at + 2].copy_from_slice(&u.to_be_bytes());
            v.push(
                V::new(
                    format!("code-fields-{:03}", v.len() + 1),
                    format!("{d}: unlisted value 0x{u:04x}"),
                )
                .i("field", field)
                .i("offset", at)
                .ih("encoding", &b)
                .reject("Malformed", dec(&b)),
            );
        }
    }
    file("code-fields", "03-logs.md", "6.3", v)
}
