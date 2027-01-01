//! Structures of specs 01 (keys), 03 (device lists) and 05 (vault): the worked examples and
//! sizes the specs give, rejection of unlisted codes and selectors, the padding of 05 section
//! 2.3, and property tests for round trips and rule 6 of 00 section 4.3.

use std::fmt::Debug;
use std::num::NonZeroU32;
use std::sync::OnceLock;

use arg_crypto::keys::SoftwareKeyPair;
use arg_proto::envelope::HeadRef;
use arg_proto::keys::{
    AccountKeyGeneration, AccountKeyRef, AccountKeyWraps, BoxType, DeviceKeyRef, GroupKeyRef,
    KeyClass, KeyRef, KeyWrapBody, RecoveryKeyRef, RotationReason, UserKeyRef, UserRef,
    VaultKeyRef, WrapBox, WrapContext, WrapKind,
};
use arg_proto::logs::{
    DesignationAction, Detached, DeviceListEntryType, DeviceListPayload, DeviceRecord,
    DirectoryEntry, DirectoryEntryKind, FingerprintInput, FingerprintKind, ForkEvidence, ForkKind,
    KeyPossessionTBS, PossessionPurpose, RecoveryKitRecord, RemoveDeviceReason, fingerprint_text,
};
use arg_proto::platform::ActivationRecord;
use arg_proto::registry::{KeyStorage, LogKind};
use arg_proto::vault::{
    BadPadding, CacheKeyFile, CacheKeyFormat, CacheKeyRef, CustomField, CustomFieldKind,
    ITEM_BUCKETS, ItemAeadContext, ItemBody, ItemKeyIntro, ItemKeyRef, ItemOrigin, ItemRecordV1,
    ItemType, ItemVersion, METADATA_BUCKETS, MatchMode, NoticeReason, OwnerKind, TotpAlgorithm,
    TotpParams, UrlRule, VaultEntryType, VaultMetadataContext, VaultMetadataV1, VaultOwner,
    VaultPayload, bucket, pad, plaintext_schema, unpad,
};
use arg_proto::{
    AeadBox, Bytes, Decode, Encode, Error, Hash, HpkeBox, Id, List, PublicKey, Set, Signature, Text,
};
use proptest::prelude::*;

use Error::{Malformed, UnknownType};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `b` with the bytes at `at` replaced by `v`.
fn patch(b: &[u8], at: usize, v: &[u8]) -> Vec<u8> {
    let mut b = b.to_vec();
    b[at..at + v.len()].copy_from_slice(v);
    b
}

// Fixed values.

fn id(x: u8) -> Id {
    Id::new([x; 16]).unwrap()
}

fn nz(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap()
}

/// The P-256 base point.
fn g() -> PublicKey {
    PublicKey::new(&hex(
        "04 6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
            4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    ))
    .unwrap()
}

fn aead<const M: u32>(len: usize) -> AeadBox<M> {
    AeadBox {
        nonce: [7; 24],
        ciphertext: Bytes::new(vec![9; len]).unwrap(),
    }
}

fn hpke<const M: u32>(len: usize) -> HpkeBox<M> {
    HpkeBox {
        enc: g(),
        ciphertext: Bytes::new(vec![9; len]).unwrap(),
    }
}

fn text<const M: u32>(s: &str) -> Text<M> {
    Text::new(s.to_owned()).unwrap()
}

fn record(n: u32) -> AccountKeyGeneration {
    AccountKeyGeneration {
        generation: nz(n),
        uek_public_key: g(),
        reason: if n == 1 {
            RotationReason::SignUp
        } else {
            RotationReason::Manual
        },
        previous_wrap_hash: (n > 1).then_some(Hash([2; 32])),
        recovery_key_hash: Hash([3; 32]),
        recovery_wrap_hash: Hash([4; 32]),
    }
}

fn device_record() -> DeviceRecord {
    DeviceRecord {
        device_id: id(1),
        sig_pk: g(),
        enc_pk: g(),
        key_storage: KeyStorage::SecureEnclave,
        attestation_hash: None,
        possession: Signature([5; 64]),
    }
}

fn kit_record() -> RecoveryKitRecord {
    RecoveryKitRecord {
        slot_id: id(2),
        sig_pk: g(),
        enc_pk: g(),
        possession: Signature([6; 64]),
    }
}

fn owner() -> VaultOwner {
    VaultOwner {
        owner_kind: OwnerKind::Personal,
        owner_id: id(1),
    }
}

fn totp(secret_len: usize, digits: u8, period: u32) -> TotpParams {
    TotpParams {
        secret: Bytes::new(vec![0x42; secret_len]).unwrap(),
        algorithm: TotpAlgorithm::HmacSha1,
        digits,
        period,
        issuer: text("Example"),
        account: text("a@example.com"),
    }
}

fn wrap_body(kind: WrapKind) -> KeyWrapBody {
    KeyWrapBody {
        context: WrapContext {
            wrap_kind: kind,
            wrapped: KeyRef::VaultKey(VaultKeyRef {
                vault_id: id(4),
                version: nz(1),
            }),
            wrapping: KeyRef::AccountKey(AccountKeyRef {
                user_id: id(1),
                generation: nz(1),
            }),
        },
        r#box: WrapBox::Aead(aead(48)),
    }
}

// Worked examples and sizes.

/// 00 section 4.5, item 6: `KeyRef{0x0001, AccountKeyRef{00112233…eeff, 2}}` is 22 bytes and
/// `key_class` appears once.
#[test]
fn key_ref_example_00_4_5_item_6() {
    let k = KeyRef::AccountKey(AccountKeyRef {
        user_id: Id::new(hex("00112233445566778899aabbccddeeff").try_into().unwrap()).unwrap(),
        generation: nz(2),
    });
    let enc = k.to_bytes();
    assert_eq!(enc, hex("0001 00112233445566778899aabbccddeeff 00000002"));
    assert_eq!(enc.len(), 22);
    assert_eq!(k.key_class(), KeyClass::AccountKey);
    assert_eq!(KeyRef::from_bytes(&enc).unwrap(), k);
}

/// 01 section 2.6: 136 bytes for generation 1, 168 otherwise. 03 section 2.2 embeds it
/// unchanged.
#[test]
fn account_key_generation_sizes() {
    assert_eq!(record(1).to_bytes().len(), 136);
    assert_eq!(record(2).to_bytes().len(), 168);
    for n in [1, 2] {
        let r = record(n);
        assert_eq!(AccountKeyGeneration::from_bytes(&r.to_bytes()).unwrap(), r);
        let entry = DeviceListPayload::AccountKeyGeneration { record: r };
        assert_eq!(entry.to_bytes().len(), 2 + if n == 1 { 136 } else { 168 });
    }
}

/// 01 section 2.4: the inner box of kind `0x0001` encodes to 76 bytes (32-byte plaintext,
/// 48-byte ciphertext), sealed to 92.
#[test]
fn inner_box_is_76_bytes() {
    assert_eq!(aead::<92>(48).to_bytes().len(), 76);
    let body = KeyWrapBody {
        r#box: WrapBox::Hpke(hpke(92)),
        ..wrap_body(WrapKind::AkToDevice)
    };
    assert_eq!(KeyWrapBody::from_bytes(&body.to_bytes()).unwrap(), body);
}

/// 05 section 2.4: `ItemAeadContext` is 66 bytes.
#[test]
fn item_aead_context_is_66_bytes() {
    let c = ItemAeadContext {
        owner: owner(),
        vault_id: id(2),
        item_id: id(3),
        item_version: 4,
        ik_serial: 5,
        vk_version: 6,
    };
    let enc = c.to_bytes();
    assert_eq!(enc.len(), 66);
    assert_eq!(ItemAeadContext::from_bytes(&enc).unwrap(), c);
}

/// 05 sections 2.5, 2.6 and 2.10 written out: contexts nest `KeyRef`s with their classes.
#[test]
fn vault_wrap_contexts() {
    let ik = WrapContext {
        wrap_kind: WrapKind::ItemKey,
        wrapped: KeyRef::ItemKey(ItemKeyRef {
            owner: owner(),
            vault_id: id(2),
            item_id: id(3),
            ik_serial: nz(1),
        }),
        wrapping: KeyRef::VaultKey(VaultKeyRef {
            vault_id: id(2),
            version: nz(1),
        }),
    };
    let enc = ik.to_bytes();
    // wrap_kind, class 0x0020 with a 54-byte ItemKeyRef, class 0x0006 with a 20-byte ref.
    assert_eq!(enc.len(), 2 + 2 + 54 + 2 + 20);
    assert_eq!(enc[..4], hex("0008 0020")[..]);
    assert_eq!(enc[58..60], hex("0006")[..]);
    let ck = KeyRef::CacheKey(CacheKeyRef {
        user_id: id(1),
        device_id: id(2),
    });
    assert_eq!(ck.to_bytes()[..2], hex("0021")[..]);
    assert_eq!(ck.to_bytes().len(), 34);
}

// Padding (05 section 2.3).

#[test]
fn padding_buckets() {
    // 508- and 509-byte records, and the largest one.
    assert_eq!(bucket(508, &ITEM_BUCKETS), Some(512));
    assert_eq!(bucket(509, &ITEM_BUCKETS), Some(1024));
    assert_eq!(bucket(65_532, &ITEM_BUCKETS), Some(65_536));
    assert_eq!(bucket(65_533, &ITEM_BUCKETS), None);
    assert_eq!(bucket(4_092, &METADATA_BUCKETS), Some(4_096));
    assert_eq!(bucket(4_093, &METADATA_BUCKETS), None);
    for len in [0, 508, 509, 65_532] {
        let r = vec![0xab; len];
        let p = pad(&r, &ITEM_BUCKETS).unwrap();
        assert_eq!(Some(p.len()), bucket(len, &ITEM_BUCKETS));
        assert_eq!(p[..4], (len as u32).to_be_bytes());
        assert_eq!(unpad(&p, &ITEM_BUCKETS), Ok(&r[..]));
    }
    assert_eq!(pad(&[0; 65_533], &ITEM_BUCKETS), Err(Malformed));
    assert_eq!(pad(&[0; 4_093], &METADATA_BUCKETS), Err(Malformed));
}

#[test]
fn padding_rejects() {
    let p = pad(&[1; 100], &ITEM_BUCKETS).unwrap();
    // 1. Not a bucket.
    assert_eq!(unpad(&p[..511], &ITEM_BUCKETS), Err(BadPadding));
    assert_eq!(
        unpad(&[p.clone(), vec![0]].concat(), &ITEM_BUCKETS),
        Err(BadPadding)
    );
    // 2. An oversized length prefix.
    assert_eq!(
        unpad(&patch(&p, 0, &hex("000001fd")), &ITEM_BUCKETS),
        Err(BadPadding)
    );
    assert_eq!(
        unpad(&patch(&p, 0, &hex("ffffffff")), &ITEM_BUCKETS),
        Err(BadPadding)
    );
    // 3. Non-zero padding.
    assert_eq!(unpad(&patch(&p, 511, &[1]), &ITEM_BUCKETS), Err(BadPadding));
    // 4. A non-minimal bucket.
    let mut big = p.clone();
    big.resize(1024, 0);
    assert_eq!(unpad(&big, &ITEM_BUCKETS), Err(BadPadding));
    // A metadata plaintext is held to the metadata buckets.
    let m = pad(&[1; 100], &METADATA_BUCKETS).unwrap();
    assert_eq!(unpad(&m, &METADATA_BUCKETS), Ok(&[1u8; 100][..]));
    let p8k = pad(&[1; 5000], &ITEM_BUCKETS).unwrap();
    assert_eq!(unpad(&p8k, &METADATA_BUCKETS), Err(BadPadding));
}

// Unlisted codes and selectors.

#[test]
fn key_refs_reject() {
    let k = KeyRef::AccountKey(AccountKeyRef {
        user_id: id(1),
        generation: nz(2),
    })
    .to_bytes();
    // Unassigned classes, among them a key-usage code and the unassigned 0x0010.
    for c in ["0007", "0010", "0022", "0000", "ffff"] {
        assert_eq!(KeyRef::from_bytes(&patch(&k, 0, &hex(c))), Err(Malformed));
    }
    // Generation 0, zero id, truncation, trailing bytes.
    assert_eq!(KeyRef::from_bytes(&patch(&k, 18, &[0; 4])), Err(Malformed));
    assert_eq!(KeyRef::from_bytes(&patch(&k, 2, &[0; 16])), Err(Malformed));
    assert_eq!(KeyRef::from_bytes(&k[..21]), Err(Malformed));
    assert_eq!(
        KeyRef::from_bytes(&[k.clone(), vec![0]].concat()),
        Err(Malformed)
    );
    // Version 0 and serial 0.
    let v = KeyRef::VaultKey(VaultKeyRef {
        vault_id: id(1),
        version: nz(1),
    })
    .to_bytes();
    assert_eq!(KeyRef::from_bytes(&patch(&v, 18, &[0; 4])), Err(Malformed));
    let i = ItemKeyRef {
        owner: owner(),
        vault_id: id(2),
        item_id: id(3),
        ik_serial: nz(1),
    }
    .to_bytes();
    assert_eq!(
        ItemKeyRef::from_bytes(&patch(&i, 50, &[0; 4])),
        Err(Malformed)
    );
    assert_eq!(
        ItemKeyRef::from_bytes(&patch(&i, 0, &hex("0003"))),
        Err(Malformed)
    );
    let u = UserKeyRef {
        user_id: id(1),
        generation: nz(1),
        key_hash: Hash([1; 32]),
    }
    .to_bytes();
    assert_eq!(
        UserKeyRef::from_bytes(&patch(&u, 16, &[0; 4])),
        Err(Malformed)
    );
}

#[test]
fn wraps_reject() {
    let b = wrap_body(WrapKind::VaultKeyUnderAk).to_bytes();
    // Unregistered wrap kinds are UnknownType (00 section 10.2), including the test range.
    for c in ["0000", "0012", "ff00", "ffff"] {
        assert_eq!(
            KeyWrapBody::from_bytes(&patch(&b, 0, &hex(c))),
            Err(UnknownType)
        );
    }
    // box_type sits after the context: 2 + (2 + 20) + (2 + 20).
    assert_eq!(b[46..48], hex("0001")[..]);
    assert_eq!(
        KeyWrapBody::from_bytes(&patch(&b, 46, &hex("0003"))),
        Err(Malformed)
    );
    // An AEAD box read as HPKE: its nonce is no valid enc.
    assert_eq!(
        KeyWrapBody::from_bytes(&patch(&b, 46, &hex("0002"))),
        Err(Malformed)
    );
    // Ciphertext over M = 92.
    let mut over = b.clone();
    over.truncate(48 + 24);
    over.extend_from_slice(&hex("0000005d"));
    over.extend_from_slice(&[0; 93]);
    assert_eq!(KeyWrapBody::from_bytes(&over), Err(Malformed));
}

#[test]
fn account_key_generation_rejects() {
    let r = record(2).to_bytes();
    // RotationReason 0x0009 and 0x0000 (01 section 6.3, item 8).
    assert_eq!(
        AccountKeyGeneration::from_bytes(&patch(&r, 69, &hex("0009"))),
        Err(Malformed)
    );
    assert_eq!(
        AccountKeyGeneration::from_bytes(&patch(&r, 69, &hex("0000"))),
        Err(Malformed)
    );
    // Generation 0.
    assert_eq!(
        AccountKeyGeneration::from_bytes(&patch(&r, 0, &[0; 4])),
        Err(Malformed)
    );
    // A key that is not a valid uncompressed point.
    assert_eq!(
        AccountKeyGeneration::from_bytes(&patch(&r, 4, &[2])),
        Err(Malformed)
    );
    // The chain wrap's ciphertext over M = 48, in the wraps that travel beside the record.
    let mut b = nz(2).get().to_be_bytes().to_vec();
    b.extend_from_slice(&[1]);
    b.extend_from_slice(&[7; 24]);
    b.extend_from_slice(&hex("00000031"));
    b.extend_from_slice(&[9; 49]);
    b.extend_from_slice(&hpke::<48>(48).to_bytes());
    assert_eq!(AccountKeyWraps::from_bytes(&b), Err(Malformed));
}

#[test]
fn device_list_rejects() {
    let rm = DeviceListPayload::RemoveDevice {
        device_id: id(1),
        reason: RemoveDeviceReason::Lost,
    }
    .to_bytes();
    assert_eq!(rm, [hex("0003"), vec![1; 16], hex("0002")].concat());
    // Entry type, remove_device.reason.
    for c in ["0000", "0009", "ffff"] {
        assert_eq!(
            DeviceListPayload::from_bytes(&patch(&rm, 0, &hex(c))),
            Err(Malformed)
        );
    }
    assert_eq!(
        DeviceListPayload::from_bytes(&patch(&rm, 18, &hex("0005"))),
        Err(Malformed)
    );
    // recovery_designation.action.
    let d = DeviceListPayload::RecoveryDesignation {
        action: DesignationAction::Add,
        org_id: id(2),
        roster_anchor: Hash([1; 32]),
        designee_user_id: id(3),
        designee_anchor: Hash([2; 32]),
    }
    .to_bytes();
    assert_eq!(d.len(), 2 + 2 + 16 + 32 + 16 + 32);
    assert_eq!(
        DeviceListPayload::from_bytes(&patch(&d, 2, &hex("0003"))),
        Err(Malformed)
    );
    // key_storage: 0x0005 and 0x0100 are unlisted (07 section 2.1).
    let dr = device_record().to_bytes();
    assert_eq!(dr[146..148], hex("0004")[..]);
    for c in ["0005", "0100", "0000"] {
        assert_eq!(
            DeviceRecord::from_bytes(&patch(&dr, 146, &hex(c))),
            Err(Malformed)
        );
    }
    // Possession purpose.
    let tbs = KeyPossessionTBS {
        suite: 1,
        purpose: PossessionPurpose::Device,
        user_id: id(1),
        slot_id: id(2),
        sig_pk: g(),
        enc_pk: g(),
        introducer: Hash([1; 32]),
        prev: Hash::ZERO,
    }
    .to_bytes();
    assert_eq!(tbs.len(), 2 + 2 + 16 + 16 + 65 + 65 + 32 + 32);
    assert_eq!(
        KeyPossessionTBS::from_bytes(&patch(&tbs, 2, &hex("0003"))),
        Err(Malformed)
    );
    // An unknown suite decodes; the verifier reports it.
    assert!(KeyPossessionTBS::from_bytes(&patch(&tbs, 0, &hex("0002"))).is_ok());
    // A recovery_reset without its new kit (03 section 6.3, item 3).
    let reset = DeviceListPayload::RecoveryReset {
        device: device_record(),
        record: record(2),
        recovery_kit: kit_record(),
        recovery_request: Hash([4; 32]),
    }
    .to_bytes();
    let short = [&reset[..reset.len() - 32 - 210], &reset[reset.len() - 32..]].concat();
    assert_eq!(DeviceListPayload::from_bytes(&short), Err(Malformed));
    // device_activation over 256 bytes.
    let act = DeviceListPayload::DeviceActivation {
        device_id: id(1),
        activation: Bytes::new(vec![0; 170]).unwrap(),
    }
    .to_bytes();
    assert_eq!(act.len(), 2 + 16 + 4 + 170);
    let mut over = act[..18].to_vec();
    over.extend_from_slice(&hex("00000101"));
    over.extend_from_slice(&[0; 257]);
    assert_eq!(DeviceListPayload::from_bytes(&over), Err(Malformed));
    // DirectoryEntry.kind.
    let de = DirectoryEntry {
        kind: DirectoryEntryKind::Member,
        id: id(1),
        name: text("Ann"),
        email: text("ann@example.com"),
    }
    .to_bytes();
    assert_eq!(
        DirectoryEntry::from_bytes(&patch(&de, 0, &hex("0004"))),
        Err(Malformed)
    );
}

#[test]
fn vault_payload_rejects() {
    let n = VaultPayload::Notice {
        reason: NoticeReason::Fence,
        subjects: Set::new(vec![id(1)]).unwrap(),
        ended_grants: Set::default(),
    }
    .to_bytes();
    assert_eq!(
        n,
        [hex("000a 0001 00000010"), vec![1; 16], hex("00000000")].concat()
    );
    for c in ["0000", "000b", "ffff"] {
        assert_eq!(
            VaultPayload::from_bytes(&patch(&n, 0, &hex(c))),
            Err(Malformed)
        );
    }
    // notice.reason (05 section 2.7, rule 6).
    for c in ["0000", "0003"] {
        assert_eq!(
            VaultPayload::from_bytes(&patch(&n, 2, &hex(c))),
            Err(Malformed)
        );
    }
    // More than 14 subjects.
    let ids: Vec<Id> = (1..=15).map(id).collect();
    let mut over = hex("000a 0001 000000f0");
    ids.iter()
        .for_each(|i| over.extend_from_slice(i.as_bytes()));
    over.extend_from_slice(&hex("00000000"));
    assert_eq!(VaultPayload::from_bytes(&over), Err(Malformed));
    // owner_kind in a genesis.
    let g = VaultPayload::Genesis {
        owner: owner(),
        vk_commit: Hash([1; 32]),
        owner_wrap: Some(wrap_body(WrapKind::VaultKeyUnderAk)),
        root_grant_id: None,
        metadata: aead(512 + 16),
    }
    .to_bytes();
    assert_eq!(
        VaultPayload::from_bytes(&patch(&g, 2, &hex("0003"))),
        Err(Malformed)
    );
    assert_eq!(
        VaultPayload::from_bytes(&patch(&g, 2, &hex("0002")))
            .unwrap()
            .entry_type(),
        VaultEntryType::Genesis
    );
    // CacheKeyFile.format.
    let ck = CacheKeyFile {
        format: CacheKeyFormat::V1,
        r#ref: CacheKeyRef {
            user_id: id(1),
            device_id: id(2),
        },
        generation: 3,
        outer: hpke(92),
    }
    .to_bytes();
    assert_eq!(ck.len(), 2 + 32 + 4 + 65 + 4 + 92);
    assert_eq!(CacheKeyFile::from_bytes(&ck).unwrap().generation, 3);
    assert_eq!(
        CacheKeyFile::from_bytes(&patch(&ck, 0, &hex("0002"))),
        Err(Malformed)
    );
}

/// Decrypted content prints as its type name only (M2 WP2), so a stray `{:?}` leaks nothing.
#[test]
fn plaintext_debug_is_redacted() {
    let item = login();
    let ItemBody::Login { urls, totp, .. } = &item.body else {
        unreachable!()
    };
    let shown = [
        format!("{item:?}"),
        format!("{:?}", item.body),
        format!("{:?}", urls[0]),
        format!("{:?}", totp.as_ref().unwrap()),
    ];
    assert_eq!(shown[0], "ItemRecordV1 { .. }");
    for s in &shown {
        for canary in ["hunter2", "ann", "example.com", "Example"] {
            assert!(!s.contains(canary), "{canary} in {s}");
        }
    }
}

fn login() -> ItemRecordV1 {
    ItemRecordV1 {
        title: text("Example"),
        body: ItemBody::Login {
            username: text("ann"),
            password: text("hunter2"),
            urls: List::new(vec![UrlRule {
                url: text("https://example.com"),
                match_mode: MatchMode::ExactOrigin,
            }])
            .unwrap(),
            totp: Some(totp(20, 6, 30)),
        },
        notes: text(""),
        tags: Set::new(vec![text("work"), text("bank")]).unwrap(),
        fields: List::new(vec![CustomField {
            name: text("pin"),
            kind: CustomFieldKind::Hidden,
            value: text("1234"),
        }])
        .unwrap(),
        moved_from: Some(ItemOrigin {
            vault_id: id(8),
            item_id: id(9),
        }),
    }
}

#[test]
fn item_records() {
    let r = login();
    let enc = r.to_bytes();
    assert_eq!(enc[..4], hex("0001 0001")[..]);
    assert_eq!(plaintext_schema(&enc), Ok(1));
    assert_eq!(ItemRecordV1::from_bytes(&enc).unwrap(), r);
    // A note's body is `struct { }`: zero bytes between the title and the notes.
    let note = ItemRecordV1 {
        title: text("t"),
        body: ItemBody::Note,
        notes: text("n"),
        tags: Set::default(),
        fields: List::default(),
        moved_from: None,
    };
    assert_eq!(
        note.to_bytes(),
        hex("0001 0003 00000001 74 00000001 6e 00000000 00000000 00")
    );
    // An unknown schema: plaintext_schema reports it, the V1 decoder refuses it.
    let v2 = patch(&enc, 0, &hex("0002"));
    assert_eq!(plaintext_schema(&v2), Ok(2));
    assert_eq!(ItemRecordV1::from_bytes(&v2), Err(Malformed));
    assert_eq!(plaintext_schema(&[0]), Err(Malformed));
    // item_type.
    for c in ["0000", "0005"] {
        assert_eq!(
            ItemRecordV1::from_bytes(&patch(&enc, 2, &hex(c))),
            Err(Malformed)
        );
    }
    // A directory entry decodes; the vault check is the reader's (rule 7).
    let dir = ItemRecordV1 {
        body: ItemBody::DirectoryEntry {
            entry: DirectoryEntry {
                kind: DirectoryEntryKind::Group,
                id: id(3),
                name: text("Ops"),
                email: text(""),
            },
        },
        ..note.clone()
    };
    assert_eq!(ItemRecordV1::from_bytes(&dir.to_bytes()).unwrap(), dir);
    // Metadata.
    let m = VaultMetadataV1 {
        name: text("Home"),
        description: text(""),
    };
    let me = m.to_bytes();
    assert_eq!(me, hex("0001 00000004 486f6d65 00000000"));
    assert_eq!(VaultMetadataV1::from_bytes(&me).unwrap(), m);
    assert_eq!(
        VaultMetadataV1::from_bytes(&patch(&me, 0, &hex("0002"))),
        Err(Malformed)
    );
    let ctx = VaultMetadataContext {
        owner: owner(),
        vault_id: id(2),
        metadata_version: 1,
        vk_version: 1,
    };
    assert_eq!(ctx.to_bytes().len(), 18 + 16 + 4 + 4);
}

#[test]
fn item_code_fields_reject() {
    let u = UrlRule {
        url: text("x"),
        match_mode: MatchMode::NeverFill,
    }
    .to_bytes();
    assert_eq!(
        UrlRule::from_bytes(&patch(&u, 5, &hex("0004"))),
        Err(Malformed)
    );
    let f = CustomField {
        name: text("n"),
        kind: CustomFieldKind::Url,
        value: text("v"),
    }
    .to_bytes();
    assert_eq!(
        CustomField::from_bytes(&patch(&f, 5, &hex("0004"))),
        Err(Malformed)
    );
    let t = totp(10, 6, 30).to_bytes();
    assert_eq!(t[14..16], hex("0001")[..]);
    assert_eq!(
        TotpParams::from_bytes(&patch(&t, 14, &hex("0004"))),
        Err(Malformed)
    );
}

/// 05 section 2.2, rule 2, and 05 section 6.3, item 1: a 10-byte secret is accepted, a 9-byte
/// one rejected; 6 to 8 digits; a period of 1 to 300 seconds.
#[test]
fn totp_ranges() {
    for (len, digits, period) in [(10, 6, 30), (64, 8, 1), (20, 7, 300)] {
        let t = totp(len, digits, period);
        assert_eq!(TotpParams::from_bytes(&t.to_bytes()).unwrap(), t);
    }
    for (len, digits, period) in [
        (9, 6, 30),
        (0, 6, 30),
        (10, 5, 30),
        (10, 9, 30),
        (10, 6, 0),
        (10, 6, 301),
    ] {
        let t = totp(len, digits, period);
        assert_eq!(t.check(), Err(Malformed));
        assert_eq!(TotpParams::from_bytes(&t.to_bytes()), Err(Malformed));
    }
    // Inside a login item too.
    let mut r = login();
    if let ItemBody::Login { totp: t, .. } = &mut r.body {
        *t = Some(totp(9, 6, 30));
    }
    assert_eq!(ItemRecordV1::from_bytes(&r.to_bytes()), Err(Malformed));
}

// Strategies.

fn keys() -> &'static [PublicKey] {
    static KEYS: OnceLock<Vec<PublicKey>> = OnceLock::new();
    KEYS.get_or_init(|| {
        (0..4)
            .map(|_| PublicKey::new(SoftwareKeyPair::generate().unwrap().public()).unwrap())
            .collect()
    })
}

fn any_id() -> impl Strategy<Value = Id> {
    any::<[u8; 16]>().prop_filter_map("zero id", |b| Id::new(b).ok())
}

fn any_hash() -> impl Strategy<Value = Hash> {
    any::<[u8; 32]>().prop_map(Hash)
}

fn any_nz() -> impl Strategy<Value = NonZeroU32> {
    (1..=u32::MAX).prop_map(|n| NonZeroU32::new(n).unwrap())
}

fn any_pk() -> impl Strategy<Value = PublicKey> {
    (0..4usize).prop_map(|i| keys()[i])
}

fn any_sig() -> impl Strategy<Value = Signature> {
    (any::<[u8; 32]>(), any::<[u8; 32]>())
        .prop_map(|(r, s)| Signature([r, s].concat().try_into().unwrap()))
}

fn any_bytes<const M: u32>(max: usize) -> impl Strategy<Value = Bytes<M>> {
    prop::collection::vec(any::<u8>(), 0..=max).prop_map(|v| Bytes::new(v).unwrap())
}

fn any_string(max_chars: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(any::<char>(), 0..=max_chars)
        .prop_map(|v| v.into_iter().filter(|&c| c != '\0').collect())
}

/// At most 8 characters, 32 bytes: within every `text<M>` used here.
fn any_text<const M: u32>() -> impl Strategy<Value = Text<M>> {
    any_string(8).prop_map(|s| Text::new(s).unwrap())
}

fn any_code<T: Clone + Debug + 'static>(all: &'static [T]) -> impl Strategy<Value = T> {
    prop::sample::select(all)
}

fn any_aead<const M: u32>(max: usize) -> impl Strategy<Value = AeadBox<M>> {
    (any::<[u8; 24]>(), any_bytes(max))
        .prop_map(|(nonce, ciphertext)| AeadBox { nonce, ciphertext })
}

fn any_hpke<const M: u32>(max: usize) -> impl Strategy<Value = HpkeBox<M>> {
    (any_pk(), any_bytes(max)).prop_map(|(enc, ciphertext)| HpkeBox { enc, ciphertext })
}

fn any_owner() -> impl Strategy<Value = VaultOwner> {
    (any_code(OwnerKind::ALL), any_id()).prop_map(|(owner_kind, owner_id)| VaultOwner {
        owner_kind,
        owner_id,
    })
}

fn any_key_ref() -> impl Strategy<Value = KeyRef> {
    prop_oneof![
        (any_id(), any_nz()).prop_map(|(user_id, generation)| KeyRef::AccountKey(AccountKeyRef {
            user_id,
            generation
        })),
        any_id().prop_map(|user_id| KeyRef::User(UserRef { user_id })),
        (any_id(), any_id(), any_hash()).prop_map(|(user_id, device_id, key_hash)| {
            KeyRef::DeviceKey(DeviceKeyRef {
                user_id,
                device_id,
                key_hash,
            })
        }),
        (any_id(), any_id(), any_hash()).prop_map(|(user_id, device_id, key_hash)| {
            KeyRef::RecoveryKey(RecoveryKeyRef {
                user_id,
                device_id,
                key_hash,
            })
        }),
        (any_id(), any_nz(), any_hash()).prop_map(|(user_id, generation, key_hash)| {
            KeyRef::UserKey(UserKeyRef {
                user_id,
                generation,
                key_hash,
            })
        }),
        (any_id(), any_nz())
            .prop_map(|(vault_id, version)| KeyRef::VaultKey(VaultKeyRef { vault_id, version })),
        (any_id(), any_id(), any::<u32>(), any_hash()).prop_map(
            |(org_id, group_id, key_version, key_hash)| KeyRef::GroupKey(GroupKeyRef {
                org_id,
                group_id,
                key_version,
                key_hash,
            })
        ),
        (any_owner(), any_id(), any_id(), any_nz()).prop_map(
            |(owner, vault_id, item_id, ik_serial)| KeyRef::ItemKey(ItemKeyRef {
                owner,
                vault_id,
                item_id,
                ik_serial,
            })
        ),
        (any_id(), any_id())
            .prop_map(|(user_id, device_id)| KeyRef::CacheKey(CacheKeyRef { user_id, device_id })),
    ]
}

fn any_wrap_context() -> impl Strategy<Value = WrapContext> {
    (any_code(WrapKind::ALL), any_key_ref(), any_key_ref()).prop_map(
        |(wrap_kind, wrapped, wrapping)| WrapContext {
            wrap_kind,
            wrapped,
            wrapping,
        },
    )
}

fn any_key_wrap_body() -> impl Strategy<Value = KeyWrapBody> {
    let wrap_box = prop_oneof![
        any_aead(92).prop_map(WrapBox::Aead),
        any_hpke(92).prop_map(WrapBox::Hpke),
    ];
    (any_wrap_context(), wrap_box).prop_map(|(context, b)| KeyWrapBody { context, r#box: b })
}

fn any_record() -> impl Strategy<Value = AccountKeyGeneration> {
    (
        any_nz(),
        any_pk(),
        any_code(RotationReason::ALL),
        proptest::option::of(any_hash()),
        any_hash(),
        any_hash(),
    )
        .prop_map(
            |(
                generation,
                uek_public_key,
                reason,
                previous_wrap_hash,
                recovery_key_hash,
                recovery_wrap_hash,
            )| {
                AccountKeyGeneration {
                    generation,
                    uek_public_key,
                    reason,
                    previous_wrap_hash,
                    recovery_key_hash,
                    recovery_wrap_hash,
                }
            },
        )
}

fn any_detached() -> impl Strategy<Value = Detached> {
    let wraps = (any_nz(), proptest::option::of(any_aead(48)), any_hpke(48)).prop_map(
        |(generation, previous_wrap, recovery_wrap)| AccountKeyWraps {
            generation,
            previous_wrap,
            recovery_wrap,
        },
    );
    (
        proptest::option::of(wraps),
        proptest::option::of(any_bytes(40)),
    )
        .prop_map(|(wraps, evidence)| Detached { wraps, evidence })
}

fn any_device_record() -> impl Strategy<Value = DeviceRecord> {
    (
        any_id(),
        any_pk(),
        any_pk(),
        any_code(KeyStorage::ALL),
        proptest::option::of(any_hash()),
        any_sig(),
    )
        .prop_map(
            |(device_id, sig_pk, enc_pk, key_storage, attestation_hash, possession)| DeviceRecord {
                device_id,
                sig_pk,
                enc_pk,
                key_storage,
                attestation_hash,
                possession,
            },
        )
}

fn any_kit_record() -> impl Strategy<Value = RecoveryKitRecord> {
    (any_id(), any_pk(), any_pk(), any_sig()).prop_map(|(slot_id, sig_pk, enc_pk, possession)| {
        RecoveryKitRecord {
            slot_id,
            sig_pk,
            enc_pk,
            possession,
        }
    })
}

fn any_possession() -> impl Strategy<Value = KeyPossessionTBS> {
    (
        any::<u16>(),
        any_code(PossessionPurpose::ALL),
        any_id(),
        any_id(),
        any_pk(),
        any_pk(),
        any_hash(),
        any_hash(),
    )
        .prop_map(
            |(suite, purpose, user_id, slot_id, sig_pk, enc_pk, introducer, prev)| {
                KeyPossessionTBS {
                    suite,
                    purpose,
                    user_id,
                    slot_id,
                    sig_pk,
                    enc_pk,
                    introducer,
                    prev,
                }
            },
        )
}

fn any_device_list_payload() -> impl Strategy<Value = DeviceListPayload> {
    prop_oneof![
        (any_device_record(), any_kit_record(), any_record()).prop_map(
            |(first_device, recovery_kit, record)| DeviceListPayload::Genesis {
                first_device,
                recovery_kit,
                record,
            }
        ),
        any_device_record().prop_map(|device| DeviceListPayload::AddDevice { device }),
        (any_id(), any_code(RemoveDeviceReason::ALL))
            .prop_map(|(device_id, reason)| DeviceListPayload::RemoveDevice { device_id, reason }),
        any_record().prop_map(|record| DeviceListPayload::AccountKeyGeneration { record }),
        (
            any_code(DesignationAction::ALL),
            any_id(),
            any_hash(),
            any_id(),
            any_hash()
        )
            .prop_map(
                |(action, org_id, roster_anchor, designee_user_id, designee_anchor)| {
                    DeviceListPayload::RecoveryDesignation {
                        action,
                        org_id,
                        roster_anchor,
                        designee_user_id,
                        designee_anchor,
                    }
                }
            ),
        (any_kit_record(), any_record()).prop_map(|(recovery_kit, record)| {
            DeviceListPayload::ReplaceRecoveryKit {
                recovery_kit,
                record,
            }
        }),
        (
            any_device_record(),
            any_record(),
            any_kit_record(),
            any_hash()
        )
            .prop_map(|(device, record, recovery_kit, recovery_request)| {
                DeviceListPayload::RecoveryReset {
                    device,
                    record,
                    recovery_kit,
                    recovery_request,
                }
            }),
        (any_id(), any_bytes(256)).prop_map(|(device_id, activation)| {
            DeviceListPayload::DeviceActivation {
                device_id,
                activation,
            }
        }),
    ]
}

fn any_head() -> impl Strategy<Value = HeadRef> {
    let kinds = any_code(&[LogKind::DeviceList, LogKind::Roster, LogKind::VaultLog]);
    (kinds, any_id(), any::<u64>(), any_hash()).prop_map(|(log_kind, log_id, seq, entry_hash)| {
        HeadRef {
            log_kind,
            log_id,
            seq,
            entry_hash,
        }
    })
}

fn any_fingerprint_input() -> impl Strategy<Value = FingerprintInput> {
    use FingerprintKind::{LogState, Organization, User};
    (any_code(&[User, Organization, LogState]), any_head())
        .prop_map(|(kind, head)| FingerprintInput { kind, head })
}

fn any_fork_evidence() -> impl Strategy<Value = ForkEvidence> {
    use ForkKind::{ConflictingEntries, Equivocation, ObservedHead};
    (
        any_code(&[ConflictingEntries, Equivocation, ObservedHead]),
        any_bytes(200),
        any_bytes(200),
    )
        .prop_map(|(kind, first, second)| ForkEvidence {
            kind,
            first,
            second,
        })
}

fn any_activation() -> impl Strategy<Value = ActivationRecord> {
    (
        any::<[u8; 32]>(),
        any::<([u8; 32], [u8; 2])>(),
        any::<[u8; 32]>(),
        any_hash(),
        any_hash(),
        any::<u64>(),
    )
        .prop_map(
            |(ek_commit, (name, algorithm), root_id, sig_key_hash, enc_key_hash, activated_at)| {
                let mut ak_name = [0; 34];
                ak_name[..2].copy_from_slice(&algorithm);
                ak_name[2..].copy_from_slice(&name);
                ActivationRecord {
                    ek_commit,
                    ak_name,
                    root_id,
                    sig_key_hash,
                    enc_key_hash,
                    activated_at,
                }
            },
        )
}

fn any_totp() -> impl Strategy<Value = TotpParams> {
    (
        prop::collection::vec(any::<u8>(), 10..=64),
        any_code(TotpAlgorithm::ALL),
        6u8..=8,
        1u32..=300,
        any_text(),
        any_text(),
    )
        .prop_map(
            |(secret, algorithm, digits, period, issuer, account)| TotpParams {
                secret: Bytes::new(secret).unwrap(),
                algorithm,
                digits,
                period,
                issuer,
                account,
            },
        )
}

fn any_item_body() -> impl Strategy<Value = ItemBody> {
    let url = (any_text(), any_code(MatchMode::ALL))
        .prop_map(|(url, match_mode)| UrlRule { url, match_mode });
    let entry = (
        any_code(DirectoryEntryKind::ALL),
        any_id(),
        any_text(),
        any_text(),
    )
        .prop_map(|(kind, id, name, email)| DirectoryEntry {
            kind,
            id,
            name,
            email,
        });
    prop_oneof![
        (
            any_text(),
            any_text(),
            prop::collection::vec(url, 0..3),
            proptest::option::of(any_totp())
        )
            .prop_map(|(username, password, urls, totp)| ItemBody::Login {
                username,
                password,
                urls: List::new(urls).unwrap(),
                totp,
            }),
        any_totp().prop_map(|totp| ItemBody::Totp { totp }),
        Just(ItemBody::Note),
        entry.prop_map(|entry| ItemBody::DirectoryEntry { entry }),
    ]
}

fn any_item_record() -> impl Strategy<Value = ItemRecordV1> {
    let field = (any_text(), any_code(CustomFieldKind::ALL), any_text())
        .prop_map(|(name, kind, value)| CustomField { name, kind, value });
    let origin =
        (any_id(), any_id()).prop_map(|(vault_id, item_id)| ItemOrigin { vault_id, item_id });
    (
        any_text(),
        any_item_body(),
        any_text(),
        prop::collection::btree_set(any_string(6), 0..4),
        prop::collection::vec(field, 0..3),
        proptest::option::of(origin),
    )
        .prop_map(
            |(title, body, notes, tags, fields, moved_from)| ItemRecordV1 {
                title,
                body,
                notes,
                tags: Set::new(tags.into_iter().map(|t| Text::new(t).unwrap()).collect()).unwrap(),
                fields: List::new(fields).unwrap(),
                moved_from,
            },
        )
}

fn any_item_version() -> impl Strategy<Value = ItemVersion> {
    let intro =
        (any::<u32>(), any_aead(48), any_hash()).prop_map(|(vk_version, ik_wrap, ik_commit)| {
            ItemKeyIntro {
                vk_version,
                ik_wrap,
                ik_commit,
            }
        });
    (
        any_id(),
        any::<u64>(),
        any::<u64>(),
        any::<u32>(),
        proptest::option::of(intro),
        any_hash(),
        any::<u32>(),
    )
        .prop_map(
            |(item_id, item_version, base_version, ik_serial, new_key, blob_hash, blob_size)| {
                ItemVersion {
                    item_id,
                    item_version,
                    base_version,
                    ik_serial,
                    new_key,
                    blob_hash,
                    blob_size,
                }
            },
        )
}

fn any_id_set<const M: u32>() -> impl Strategy<Value = Set<Id, M>> {
    prop::collection::btree_set(any_id(), 0..5)
        .prop_map(|s| Set::new(s.into_iter().collect()).unwrap())
}

fn any_vault_payload() -> impl Strategy<Value = VaultPayload> {
    prop_oneof![
        (
            any_owner(),
            any_hash(),
            proptest::option::of(any_key_wrap_body()),
            proptest::option::of(any_id()),
            any_aead(64)
        )
            .prop_map(|(owner, vk_commit, owner_wrap, root_grant_id, metadata)| {
                VaultPayload::Genesis {
                    owner,
                    vk_commit,
                    owner_wrap,
                    root_grant_id,
                    metadata,
                }
            }),
        any_item_version().prop_map(VaultPayload::CreateItem),
        any_item_version().prop_map(VaultPayload::UpdateItem),
        (any_id(), any::<u64>(), any::<u64>()).prop_map(|(item_id, item_version, base_version)| {
            VaultPayload::DeleteItem {
                item_id,
                item_version,
                base_version,
            }
        }),
        any_item_version().prop_map(VaultPayload::RestoreItem),
        (
            any::<u32>(),
            any_hash(),
            any_aead(48),
            proptest::option::of(any_key_wrap_body())
        )
            .prop_map(|(vk_version, vk_commit, chain_wrap, owner_wrap)| {
                VaultPayload::RotateVaultKey {
                    vk_version,
                    vk_commit,
                    chain_wrap,
                    owner_wrap,
                }
            }),
        any_key_wrap_body().prop_map(|owner_wrap| VaultPayload::RewrapVaultKey { owner_wrap }),
        (any::<u32>(), any_aead(64)).prop_map(|(metadata_version, metadata)| {
            VaultPayload::RenameVault {
                metadata_version,
                metadata,
            }
        }),
        any_bytes(64).prop_map(|statement| VaultPayload::AccessChange { statement }),
        (any_code(NoticeReason::ALL), any_id_set(), any_id_set()).prop_map(
            |(reason, subjects, ended_grants)| VaultPayload::Notice {
                reason,
                subjects,
                ended_grants,
            }
        ),
    ]
}

fn any_cache_key_file() -> impl Strategy<Value = CacheKeyFile> {
    (
        any_code(CacheKeyFormat::ALL),
        any_id(),
        any_id(),
        any::<u32>(),
        any_hpke(92),
    )
        .prop_map(
            |(format, user_id, device_id, generation, outer)| CacheKeyFile {
                format,
                r#ref: CacheKeyRef { user_id, device_id },
                generation,
                outer,
            },
        )
}

fn any_item_aead_context() -> impl Strategy<Value = ItemAeadContext> {
    (
        any_owner(),
        any_id(),
        any_id(),
        any::<u64>(),
        any::<u32>(),
        any::<u32>(),
    )
        .prop_map(
            |(owner, vault_id, item_id, item_version, ik_serial, vk_version)| ItemAeadContext {
                owner,
                vault_id,
                item_id,
                item_version,
                ik_serial,
                vk_version,
            },
        )
}

/// `from_bytes(to_bytes(v)) == v`.
fn round_trip<T: Encode + Decode + PartialEq + Debug>(v: &T) -> Result<(), TestCaseError> {
    let b = v.to_bytes();
    prop_assert_eq!(&T::from_bytes(&b)?, v);
    Ok(())
}

/// Rule 6 on any input: whatever decodes re-encodes to the same bytes.
fn canonical<T: Decode + Encode>(b: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(v) = T::from_bytes(b) {
        prop_assert_eq!(v.to_bytes(), b);
    }
    Ok(())
}

/// A valid encoding with a byte changed, bytes cut, or a byte inserted.
fn mutate(mut b: Vec<u8>, at: prop::sample::Index, v: u8, op: u8) -> Vec<u8> {
    let i = at.index(b.len());
    match op {
        0 => b[i] = v,
        1 => b.truncate(i),
        _ => b.insert(i, v),
    }
    b
}

/// `b` with the selector at `at` set to `code`.
fn with_code(b: &[u8], at: usize, code: u16) -> Vec<u8> {
    patch(b, at, &code.to_be_bytes())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn keys_round_trip(
        k in any_key_ref(),
        c in any_wrap_context(),
        b in any_key_wrap_body(),
        r in any_record(),
    ) {
        round_trip(&k)?;
        round_trip(&c)?;
        round_trip(&b)?;
        round_trip(&r)?;
    }

    #[test]
    fn logs_round_trip(
        p in any_device_list_payload(),
        d in any_detached(),
        t in any_possession(),
    ) {
        round_trip(&p)?;
        round_trip(&d)?;
        round_trip(&t)?;
    }

    /// 03 section 2.7 and 07 section 2.5.
    #[test]
    fn evidence_round_trip(
        f in any_fingerprint_input(),
        e in any_fork_evidence(),
        a in any_activation(),
    ) {
        round_trip(&f)?;
        prop_assert_eq!(f.to_bytes().len(), 60);
        round_trip(&e)?;
        round_trip(&a)?;
        prop_assert_eq!(a.to_bytes().len(), 170);
        // Only an anchor of the right log identifies a user or an organization.
        let fits = match f.kind {
            FingerprintKind::User => f.head.seq == 0 && f.head.log_kind == LogKind::DeviceList,
            FingerprintKind::Organization => f.head.seq == 0 && f.head.log_kind == LogKind::Roster,
            FingerprintKind::LogState => true,
        };
        prop_assert_eq!(f.fingerprint().is_ok(), fits);
        let shown = fingerprint_text(&a.sig_key_hash);
        let groups: Vec<&str> = shown.split(' ').collect();
        prop_assert!(groups.len() == 16 && groups.iter().all(|g| g.len() == 4));
        prop_assert_eq!(hex(&shown), a.sig_key_hash.0.to_vec());
    }

    #[test]
    fn vault_round_trip(
        p in any_vault_payload(),
        r in any_item_record(),
        m in (any_text(), any_text()).prop_map(|(name, description)| VaultMetadataV1 { name, description }),
        f in any_cache_key_file(),
        c in any_item_aead_context(),
    ) {
        round_trip(&p)?;
        round_trip(&r)?;
        round_trip(&m)?;
        round_trip(&f)?;
        round_trip(&c)?;
        prop_assert_eq!(c.to_bytes().len(), 66);
        // Through the padding, as a reader sees it.
        let padded = pad(&r.to_bytes(), &ITEM_BUCKETS).unwrap();
        prop_assert_eq!(ItemRecordV1::from_bytes(unpad(&padded, &ITEM_BUCKETS).unwrap())?, r);
    }

    #[test]
    fn padding_round_trips(len in 0usize..9000, x in any::<u8>()) {
        let r = vec![x; len];
        let p = pad(&r, &ITEM_BUCKETS).unwrap();
        prop_assert!(ITEM_BUCKETS.contains(&p.len()));
        prop_assert!(p.len() < 2 * (len + 4) || p.len() == 512);
        prop_assert_eq!(unpad(&p, &ITEM_BUCKETS), Ok(&r[..]));
    }

    /// Unlisted selector values. Each case is valid for its listed codes.
    #[test]
    fn unlisted_selectors_reject(
        code in any::<u16>(),
        k in any_key_ref(),
        b in any_key_wrap_body(),
        d in any_device_list_payload(),
        v in any_vault_payload(),
        r in any_item_record(),
    ) {
        if KeyClass::from_code(code).is_err() {
            prop_assert_eq!(KeyRef::from_bytes(&with_code(&k.to_bytes(), 0, code)), Err(Malformed));
        }
        let wb = b.to_bytes();
        if WrapKind::from_code(code).is_err() {
            prop_assert_eq!(KeyWrapBody::from_bytes(&with_code(&wb, 0, code)), Err(UnknownType));
        }
        let at = b.context.to_bytes().len();
        if BoxType::from_code(code).is_err() {
            prop_assert_eq!(KeyWrapBody::from_bytes(&with_code(&wb, at, code)), Err(Malformed));
        }
        if DeviceListEntryType::from_code(code).is_err() {
            prop_assert_eq!(DeviceListPayload::from_bytes(&with_code(&d.to_bytes(), 0, code)), Err(Malformed));
        }
        if VaultEntryType::from_code(code).is_err() {
            prop_assert_eq!(VaultPayload::from_bytes(&with_code(&v.to_bytes(), 0, code)), Err(Malformed));
        }
        if ItemType::from_code(code).is_err() {
            prop_assert_eq!(ItemRecordV1::from_bytes(&with_code(&r.to_bytes(), 2, code)), Err(Malformed));
        }
        if code != ItemRecordV1::SCHEMA {
            prop_assert_eq!(ItemRecordV1::from_bytes(&with_code(&r.to_bytes(), 0, code)), Err(Malformed));
        }
    }

    #[test]
    fn mutated_encodings_decode_canonically(
        d in any_device_list_payload(),
        v in any_vault_payload(),
        r in any_item_record(),
        at in any::<prop::sample::Index>(),
        x in any::<u8>(),
        op in 0u8..3,
    ) {
        canonical::<DeviceListPayload>(&mutate(d.to_bytes(), at, x, op))?;
        canonical::<VaultPayload>(&mutate(v.to_bytes(), at, x, op))?;
        canonical::<ItemRecordV1>(&mutate(r.to_bytes(), at, x, op))?;
    }

    #[test]
    fn arbitrary_bytes_decode_canonically(b in prop::collection::vec(any::<u8>(), 0..300)) {
        canonical::<KeyRef>(&b)?;
        canonical::<WrapContext>(&b)?;
        canonical::<KeyWrapBody>(&b)?;
        canonical::<AccountKeyGeneration>(&b)?;
        canonical::<DeviceListPayload>(&b)?;
        canonical::<KeyPossessionTBS>(&b)?;
        canonical::<FingerprintInput>(&b)?;
        canonical::<ForkEvidence>(&b)?;
        canonical::<ActivationRecord>(&b)?;
        canonical::<VaultPayload>(&b)?;
        canonical::<ItemRecordV1>(&b)?;
        canonical::<VaultMetadataV1>(&b)?;
        canonical::<TotpParams>(&b)?;
        canonical::<CacheKeyFile>(&b)?;
    }
}
