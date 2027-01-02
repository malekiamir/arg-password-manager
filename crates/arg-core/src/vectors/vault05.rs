//! 05 vectors (docs/spec/05-vault.md section 6.3) in the M1 scope of docs/m1/DESIGN.md
//! section 8.2: items 1 to 5, 7 and 8, without moves between vaults or anything shared. M2 WP10
//! adds item 5's fence notices and the owner's removed device (M2-17 (f)), and item 10 for the
//! owner's own items. Item 9 (adoption) is in `adoption05`.
//!
//! Not here yet, each named in the M1 report or in M2-21 (g): item 4's crafted box that opens
//! under two keys (the commitment check is covered by a box under another key); item 5's cases
//! about grants, rosters and organization vaults (M4); item 6 (`vault-exposure.json`), whose
//! cases are grants and fences apart from X-3, which item 5 covers; item 7's held operations,
//! which live in the client's queue (tests/vault.rs covers them); item 10's view and fill-only
//! access (M4).

use std::num::NonZeroU32;

use arg_crypto::{Secret, reg};
use arg_proto::Encode;
use arg_proto::envelope::{
    ChainLink, Expectation, HeadRef, MemoryState, SignedStatement, Verdict, verify,
};
use arg_proto::keys::VaultKeyRef;
use arg_proto::logs::{DirectoryEntry, DirectoryEntryKind};
use arg_proto::registry::{KeyUsage, LogKind, SUITE_S1, StatementType};
use arg_proto::types::{Bytes, Hash, Id, List, Set, Text};
use arg_proto::vault::{
    CacheKeyRef, CustomField, CustomFieldKind, ITEM_BUCKETS, ItemAeadContext, ItemBody, ItemBox,
    ItemKeyIntro, ItemRecordV1, ItemVersion, METADATA_BUCKETS, MatchMode, NoticeReason, OwnerKind,
    TotpAlgorithm, TotpParams, UrlRule, VaultMetadataContext, VaultMetadataV1, VaultOwner,
    VaultPayload, pad, unpad,
};
use arg_proto::vaultlog::{OwnerLog, VaultState};
use serde_json::Value;

use super::{
    CREATED_AT, File, Fx, V, decode, det, det32, file, flip, hex, id, kp, ok, pk, scripted, u64s,
};
use crate::keys::{AccountKey, VaultKey};
use crate::names::{self, Names};
use crate::vault::{
    check_blob, ctx_chain, ctx_item_key, decode_record, ik_commit, item_key_ref, open_chain,
    open_ik, open_item, open_metadata, own_signature_alert, seal_item, seal_metadata, vk_commit,
    wrap_chain, wrap_ik,
};

const SPEC: &str = "05-vault.md";

pub fn files() -> Vec<File> {
    vec![
        item_record(),
        padding(),
        item_aead(),
        item_key_wrap(),
        vault_key_chain(),
        vault_metadata(),
        key_commitments(),
        vault_log_replay(),
        conflict_rebase(),
        sync_cas(),
        blob_commitment(),
        cache_key_wrap(),
        own_signature(),
        export_file(),
    ]
}

// Shared fixtures.

fn t<const M: u32>(s: &str) -> Text<M> {
    Text::new(s.into()).expect("text")
}

pub(super) fn vault_id() -> Id {
    id("vault")
}

pub(super) fn owner() -> VaultOwner {
    VaultOwner {
        owner_kind: OwnerKind::Personal,
        owner_id: Fx::new().user,
    }
}

fn nz(v: u32) -> NonZeroU32 {
    NonZeroU32::new(v).expect("non-zero")
}

fn vk_ref(v: u32) -> VaultKeyRef {
    VaultKeyRef {
        vault_id: vault_id(),
        version: nz(v),
    }
}

/// `VK_v = det("vk-v")`.
pub(super) fn vk(v: u32) -> VaultKey {
    VaultKey {
        reference: vk_ref(v),
        key: Secret::new(det32(&format!("vk-{v}"))),
    }
}

/// `AK_1 = det("ak")` (the 01 vectors' key); later generations `det("ak-g")`.
fn ak(g: u32) -> AccountKey {
    let fx = Fx::new();
    if g == 1 {
        return fx.ak();
    }
    AccountKey::from_parts(fx.user, nz(g), Secret::new(det32(&format!("ak-{g}"))))
}

fn totp(secret_len: usize) -> TotpParams {
    TotpParams {
        secret: Bytes::new(det("totp-secret", secret_len)).expect("secret"),
        algorithm: TotpAlgorithm::HmacSha1,
        digits: 6,
        period: 30,
        issuer: t("Example"),
        account: t("alice@example.com"),
    }
}

fn login() -> ItemRecordV1 {
    ItemRecordV1 {
        title: t("Example"),
        body: ItemBody::Login {
            username: t("alice@example.com"),
            password: t("correct horse battery staple"),
            urls: List::new(vec![UrlRule {
                url: t("https://example.com"),
                match_mode: MatchMode::ExactOrigin,
            }])
            .expect("urls"),
            totp: Some(totp(20)),
        },
        notes: t(""),
        tags: Set::new(vec![t("work")]).expect("tags"),
        fields: List::new(vec![CustomField {
            name: t("PIN"),
            kind: CustomFieldKind::Hidden,
            value: t("1234"),
        }])
        .expect("fields"),
        moved_from: None,
    }
}

fn record(title: &str, body: ItemBody, notes: &str) -> ItemRecordV1 {
    ItemRecordV1 {
        title: t(title),
        body,
        notes: t(notes),
        tags: Set::default(),
        fields: List::new(Vec::new()).expect("fields"),
        moved_from: None,
    }
}

/// `bytes` with the `u16` at `at` bytes into the first occurrence of `part` set to `code`.
fn patch(bytes: &[u8], part: &[u8], at: usize, code: u16) -> Vec<u8> {
    let i = bytes
        .windows(part.len())
        .position(|w| w == part)
        .expect("part present");
    let mut b = bytes.to_vec();
    b[i + at..i + at + 2].copy_from_slice(&code.to_be_bytes());
    b
}

fn malformed() -> crate::Error {
    crate::Error::Protocol(arg_proto::Error::Malformed)
}

// 1. item-record.json

fn item_record() -> File {
    let fx = Fx::new();
    let accept = |vid: &str, d: &str, r: &ItemRecordV1| {
        let bytes = r.to_bytes();
        let got = ok(vid, decode_record(&bytes));
        assert_eq!(&got, r);
        V::new(vid, d)
            .ih("record", &bytes)
            .o("item_type", r.body.item_type().code())
            .o("title", r.title.as_str())
    };
    let login_rec = login();
    let totp10 = record("Example 2FA", ItemBody::Totp { totp: totp(10) }, "");
    let note = record(
        "Wi-Fi",
        ItemBody::Note,
        "The guest network is \"arg-guest\".",
    );
    let mut v = vec![
        accept(
            "item-record-001",
            "A login with a URL rule, a TOTP, a tag and a hidden custom field",
            &login_rec,
        ),
        accept(
            "item-record-002",
            "A TOTP item with a 10-byte secret, the smallest allowed (rule 2)",
            &totp10,
        )
        .oh("totp_secret", &det("totp-secret", 10)),
        accept("item-record-003", "A note item: the text is `notes`", &note),
    ];
    let reject = |vid: &str, d: &str, bytes: Vec<u8>, code: &str| {
        V::new(vid, d)
            .ih("record", &bytes)
            .reject(code, decode_record(&bytes))
    };
    // A 9-byte secret: encoded by hand, since the record's decoder is the check.
    let totp9 = record("Example 2FA", ItemBody::Totp { totp: totp(9) }, "").to_bytes();
    v.push(reject(
        "item-record-004",
        "A TOTP secret of 9 bytes, under the 10-byte minimum",
        totp9,
        "Malformed",
    ));
    let mut other_schema = login_rec.to_bytes();
    other_schema[..2].copy_from_slice(&0x0002u16.to_be_bytes());
    v.push(reject(
        "item-record-005",
        "schema 0x0002, which this client does not know (2.2: UnsupportedSchema, not Malformed)",
        other_schema,
        "UnsupportedSchema",
    ));
    let rec = login_rec.to_bytes();
    let mut ty = rec.clone();
    ty[2..4].copy_from_slice(&0x0005u16.to_be_bytes());
    v.push(reject(
        "item-record-006",
        "An unlisted item_type 0x0005",
        ty,
        "Malformed",
    ));
    let url = UrlRule {
        url: t("https://example.com"),
        match_mode: MatchMode::ExactOrigin,
    }
    .to_bytes();
    v.push(reject(
        "item-record-007",
        "An unlisted match_mode 0x0004",
        patch(&rec, &url, url.len() - 2, 0x0004),
        "Malformed",
    ));
    let secret = Bytes::<64>::new(det("totp-secret", 20))
        .expect("secret")
        .to_bytes();
    v.push(reject(
        "item-record-008",
        "An unlisted TOTP algorithm 0x0004",
        patch(&rec, &secret, secret.len(), 0x0004),
        "Malformed",
    ));
    let name = t::<256>("PIN").to_bytes();
    let field = CustomField {
        name: t("PIN"),
        kind: CustomFieldKind::Hidden,
        value: t("1234"),
    }
    .to_bytes();
    v.push(reject(
        "item-record-009",
        "An unlisted CustomField.kind 0x0004",
        patch(&rec, &field, name.len(), 0x0004),
        "Malformed",
    ));
    let directory = record(
        "Alice",
        ItemBody::DirectoryEntry {
            entry: DirectoryEntry {
                kind: DirectoryEntryKind::Member,
                id: fx.user,
                name: t("Alice"),
                email: t("alice@example.com"),
            },
        },
        "",
    );
    v.push(reject(
        "item-record-010",
        "A directory entry (item_type 0x0004) in a personal vault (rule 7)",
        directory.to_bytes(),
        "Malformed",
    ));
    let notice = VaultPayload::Notice {
        reason: NoticeReason::Fence,
        subjects: Set::new(vec![fx.user]).expect("subjects"),
        ended_grants: Set::default(),
    }
    .to_bytes();
    let mut reason = notice.clone();
    reason[2..4].copy_from_slice(&0x0003u16.to_be_bytes());
    v.push(
        V::new(
            "item-record-011",
            "A notice payload (2.7) with an unlisted reason 0x0003",
        )
        .ih("payload", &reason)
        .reject("Malformed", decode::<VaultPayload>(&reason)),
    );
    let given = Names::from([
        (id("device"), "Work laptop".to_owned()),
        (id("other-device"), String::new()),
    ]);
    let holder = ok("names", names::record(&given));
    assert_eq!(names::read(&holder), Some(given.clone()));
    let given: serde_json::Map<_, _> = given
        .into_iter()
        .map(|(device, name)| (device.to_string(), name.into()))
        .collect();
    v.push(
        accept(
            "item-record-012",
            "The item with the names of the user's devices (rule 8). The second one was taken back",
            &holder,
        )
        .o("tag", names::TAG)
        .o("names", given),
    );
    file("item-record", SPEC, "2.2", v)
}

// 2. padding.json

fn padding() -> File {
    let bad = |p: &[u8]| {
        unpad(p, &ITEM_BUCKETS)
            .map(|r| r.to_vec())
            .map_err(|_| crate::Error::Protocol(arg_proto::Error::BadPadding))
    };
    let accept_full = |vid: &str, d: &str, len: usize, bucket: usize| {
        let r = det(&format!("record-{len}"), len);
        let p = ok(vid, pad(&r, &ITEM_BUCKETS));
        assert_eq!(p.len(), bucket);
        assert_eq!(ok(vid, bad(&p)), r);
        V::new(vid, d)
            .ih("record", &r)
            .o("bucket", bucket)
            .oh("padded", &p)
    };
    let mut v = vec![
        accept_full(
            "padding-001",
            "A 508-byte record fills the 512-byte bucket exactly",
            508,
            512,
        ),
        accept_full(
            "padding-002",
            "A 509-byte record moves to the 1,024-byte bucket",
            509,
            1024,
        ),
    ];
    let big = vec![0x61u8; 65_532];
    let p = ok("padding-003", pad(&big, &ITEM_BUCKETS));
    assert_eq!(p.len(), 65_536);
    assert_eq!(ok("padding-003", bad(&p)), big);
    v.push(
        V::new(
            "padding-003",
            "A 65,532-byte record, the largest (record: 65,532 bytes of 0x61); h_padded = H(padded)",
        )
        .i("record_len", 65_532)
        .i("record_byte", "61")
        .o("bucket", 65_536)
        .oh("h_padded", &arg_crypto::hash::h(&p)),
    );
    let ik = Secret::new(det32("ik"));
    let ctx = aead_ctx();
    let too_big = vec![0x61u8; 65_533];
    v.push(
        V::new(
            "padding-004",
            "A 65,533-byte record has no bucket: the writer refuses it (2.2, rule 3)",
        )
        .i("record_len", 65_533)
        .i("record_byte", "61")
        .reject("ItemTooLarge", seal_item(&ik, &ctx, &too_big)),
    );
    let r508 = det("record-508", 508);
    let p508 = pad(&r508, &ITEM_BUCKETS).expect("pad");
    let r509 = det("record-509", 509);
    let p509 = pad(&r509, &ITEM_BUCKETS).expect("pad");
    let mut nonzero = p509.clone();
    *nonzero.last_mut().expect("bytes") = 1;
    let mut non_minimal = p508.clone();
    non_minimal.resize(1024, 0);
    let mut oversized = p508.clone();
    oversized[..4].copy_from_slice(&509u32.to_be_bytes());
    let mut not_bucket = p508.clone();
    not_bucket.push(0);
    for (vid, d, p) in [
        (
            "padding-005",
            "The 509-byte record's plaintext with its last padding byte 0x01 (check 3)",
            nonzero,
        ),
        (
            "padding-006",
            "The 508-byte record in the 1,024-byte bucket, not the smallest that fits (check 4)",
            non_minimal,
        ),
        (
            "padding-007",
            "A length prefix of 509 in a 512-byte plaintext (check 2)",
            oversized,
        ),
        (
            "padding-008",
            "A 513-byte plaintext, not a bucket (check 1)",
            not_bucket,
        ),
    ] {
        v.push(
            V::new(vid, d)
                .ih("padded", &p)
                .reject("BadPadding", bad(&p)),
        );
    }
    file("padding", SPEC, "2.3", v)
}

// 3. item-aead.json, item-key-wrap.json, vault-key-chain.json, vault-metadata.json

fn aead_ctx() -> ItemAeadContext {
    ItemAeadContext {
        owner: owner(),
        vault_id: vault_id(),
        item_id: id("item"),
        item_version: 1,
        ik_serial: 1,
        vk_version: 1,
    }
}

/// The login record of item-record-001 sealed under `IK = det("ik")`.
fn item_box() -> (ItemBox, Vec<Vec<u8>>) {
    let ik = Secret::new(det32("ik"));
    let (b, draws) = scripted(&[&det("item-nonce", 24)], || {
        seal_item(&ik, &aead_ctx(), &login().to_bytes())
    });
    (ok("item-aead-001", b), draws)
}

/// Each `ItemAeadContext` field changed in turn.
fn aead_variants() -> Vec<(&'static str, ItemAeadContext)> {
    let base = aead_ctx();
    let with = |f: fn(&mut ItemAeadContext)| {
        let mut c = base.clone();
        f(&mut c);
        c
    };
    vec![
        (
            "owner_kind = organization",
            with(|c| c.owner.owner_kind = OwnerKind::Organization),
        ),
        (
            "owner_id = id(\"other\")",
            with(|c| c.owner.owner_id = id("other")),
        ),
        (
            "vault_id = id(\"other\")",
            with(|c| c.vault_id = id("other")),
        ),
        ("item_id = id(\"other\")", with(|c| c.item_id = id("other"))),
        ("item_version = 2", with(|c| c.item_version = 2)),
        ("ik_serial = 2", with(|c| c.ik_serial = 2)),
        ("vk_version = 2", with(|c| c.vk_version = 2)),
    ]
}

fn item_aead() -> File {
    let ik = Secret::new(det32("ik"));
    let ctx = aead_ctx();
    let rec = login().to_bytes();
    let (b, draws) = item_box();
    let opened = ok("item-aead-001", open_item(&ik, &ctx, &b));
    assert_eq!(&opened[..], &rec[..]);
    let base = |vid: &str, d: &str| {
        V::new(vid, d)
            .ih("ik", ik.expose())
            .ih("record", &rec)
            .ih("owner_id", owner().owner_id.as_bytes())
            .ih("vault_id", vault_id().as_bytes())
            .ih("item_id", id("item").as_bytes())
            .i("item_version", 1)
            .i("ik_serial", 1)
            .i("vk_version", 1)
    };
    let mut v = vec![
        base(
            "item-aead-001",
            "The login record, padded to 1,024 and sealed",
        )
        .r(&draws)
        .mh("aad", &ctx.to_bytes())
        .mh("padded", &pad(&rec, &ITEM_BUCKETS).expect("pad"))
        .oh("nonce", &b.nonce)
        .oh("ciphertext", &b.ciphertext)
        .oh("blob_hash", &b.ciphertext_hash().0),
    ];
    for (n, (change, c)) in aead_variants().into_iter().enumerate() {
        v.push(
            base(
                &format!("item-aead-{:03}", n + 2),
                &format!("Opened with {change}"),
            )
            .i("change", change)
            .ih("nonce", &b.nonce)
            .ih("ciphertext", &b.ciphertext)
            .reject("DecryptFailed", open_item(&ik, &c, &b)),
        );
    }
    v.push(
        base("item-aead-009", "Opened under the item-key label")
            .ih("nonce", &b.nonce)
            .ih("ciphertext", &b.ciphertext)
            .reject(
                "DecryptFailed",
                arg_crypto::aead::open(reg::AEAD_ITEM_KEY, &ik, &ctx.to_bytes(), &b.to_crypto()),
            ),
    );
    let flipped = ItemBox::from_crypto(arg_crypto::aead::AeadBox {
        nonce: b.nonce,
        ciphertext: flip(&b.ciphertext, 0),
    })
    .expect("box");
    v.push(
        base("item-aead-010", "One ciphertext bit flipped")
            .ih("nonce", &flipped.nonce)
            .ih("ciphertext", &flipped.ciphertext)
            .reject("DecryptFailed", open_item(&ik, &ctx, &flipped)),
    );
    file("item-aead", SPEC, "2.4", v)
}

fn item_key_wrap() -> File {
    let owner = owner();
    let ik = Secret::new(det32("ik"));
    let vk1 = vk(1);
    let ik_ref = item_key_ref(&owner, vault_id(), id("item"), 1).expect("ref");
    let (w, draws) = scripted(&[&det("ik-wrap-nonce", 24)], || {
        wrap_ik(&ik, &ik_ref, &vk1.reference, &vk1.key)
    });
    let w = ok("item-key-wrap-001", w);
    let commit = ik_commit(&ik_ref, &ik);
    let got = ok(
        "item-key-wrap-001",
        open_ik(&w, &ik_ref, &vk1.reference, &vk1.key, &commit),
    );
    assert_eq!(got.expose(), ik.expose());
    let base = |vid: &str, d: &str| {
        V::new(vid, d)
            .ih("ik", ik.expose())
            .ih("vk", vk1.key.expose())
            .ih("owner_id", owner.owner_id.as_bytes())
            .ih("vault_id", vault_id().as_bytes())
            .ih("item_id", id("item").as_bytes())
            .i("ik_serial", 1)
            .i("vk_version", 1)
    };
    let mut v = vec![
        base(
            "item-key-wrap-001",
            "IK under VK_1 (kind 0x0008), with ik_commit",
        )
        .r(&draws)
        .mh("context", &ctx_item_key(&ik_ref, &vk1.reference).to_bytes())
        .oh("nonce", &w.nonce)
        .oh("ciphertext", &w.ciphertext)
        .oh("ik_commit", &commit.0),
    ];
    let mut push = |vid: &str, change: &str, r: Result<Secret<32>, crate::Error>| {
        v.push(
            base(vid, &format!("Opened with {change}"))
                .i("change", change)
                .ih("nonce", &w.nonce)
                .ih("ciphertext", &w.ciphertext)
                .reject("DecryptFailed", r),
        );
    };
    let refs = [
        ("owner_id = id(\"other\")", {
            let mut o = owner.clone();
            o.owner_id = id("other");
            item_key_ref(&o, vault_id(), id("item"), 1)
        }),
        (
            "vault_id = id(\"other\") in the item-key ref",
            item_key_ref(&owner, id("other"), id("item"), 1),
        ),
        (
            "item_id = id(\"other\")",
            item_key_ref(&owner, vault_id(), id("other"), 1),
        ),
        (
            "ik_serial = 2",
            item_key_ref(&owner, vault_id(), id("item"), 2),
        ),
    ];
    for (n, (change, r)) in refs.into_iter().enumerate() {
        let r = r.expect("ref");
        push(
            &format!("item-key-wrap-{:03}", n + 2),
            change,
            open_ik(&w, &r, &vk1.reference, &vk1.key, &commit),
        );
    }
    push(
        "item-key-wrap-006",
        "the wrapping VK version = 2",
        open_ik(&w, &ik_ref, &vk_ref(2), &vk1.key, &commit),
    );
    push(
        "item-key-wrap-007",
        "the vault-key-chain label",
        arg_crypto::aead::open(
            reg::AEAD_VAULT_KEY_CHAIN,
            &vk1.key,
            &ctx_item_key(&ik_ref, &vk1.reference).to_bytes(),
            &w.to_crypto(),
        )
        .map_err(Into::into)
        .and_then(|p| Secret::from_slice(&p).map_err(|_| malformed())),
    );
    file("item-key-wrap", SPEC, "2.5", v)
}

fn vault_key_chain() -> File {
    let (k1, k2, k3) = (vk(1), vk(2), vk(3));
    let (w2, d2) = scripted(&[&det("chain-nonce-2", 24)], || {
        wrap_chain(&k1.key, &k1.reference, &k2.key, &k2.reference)
    });
    let (w3, d3) = scripted(&[&det("chain-nonce-3", 24)], || {
        wrap_chain(&k2.key, &k2.reference, &k3.key, &k3.reference)
    });
    let (w2, w3) = (ok("vault-key-chain-001", w2), ok("vault-key-chain-001", w3));
    let (c1, c2, c3) = (k1.commit(), k2.commit(), k3.commit());
    let got2 = ok(
        "vault-key-chain-001",
        open_chain(&w3, &k2.reference, &k3.key, &k3.reference, &c2),
    );
    let got1 = ok(
        "vault-key-chain-001",
        open_chain(&w2, &k1.reference, &got2, &k2.reference, &c1),
    );
    assert_eq!(got1.expose(), k1.key.expose());
    let base = |vid: &str, d: &str| {
        V::new(vid, d)
            .ih("vault_id", vault_id().as_bytes())
            .ih("vk_3", k3.key.expose())
            .ih("vk_commit_1", &c1.0)
            .ih("vk_commit_2", &c2.0)
            .ih("vk_commit_3", &c3.0)
    };
    let mut draws = d2;
    draws.extend(d3);
    let mut v = vec![
        base(
            "vault-key-chain-001",
            "A walk from VK_3 to VK_1: chain_wrap_3 opens VK_2, chain_wrap_2 opens VK_1, each checked against its vk_commit",
        )
        .ih("vk_1", k1.key.expose())
        .ih("vk_2", k2.key.expose())
        .r(&draws)
        .mh("context_2", &ctx_chain(&k1.reference, &k2.reference).to_bytes())
        .mh("context_3", &ctx_chain(&k2.reference, &k3.reference).to_bytes())
        .oh("chain_wrap_2", &[&w2.nonce[..], &w2.ciphertext[..]].concat())
        .oh("chain_wrap_3", &[&w3.nonce[..], &w3.ciphertext[..]].concat())
        .oh("vk_2", got2.expose())
        .oh("vk_1", got1.expose()),
    ];
    let other = VaultKeyRef {
        vault_id: id("other"),
        version: nz(2),
    };
    let cases: Vec<(&str, Result<Secret<32>, crate::Error>, &str)> = vec![
        (
            "the older version = 1",
            open_chain(&w3, &k1.reference, &k3.key, &k3.reference, &c2),
            "DecryptFailed",
        ),
        (
            "the newer version = 4",
            open_chain(&w3, &k2.reference, &k3.key, &vk_ref(4), &c2),
            "DecryptFailed",
        ),
        (
            "vault_id = id(\"other\") in the older ref",
            open_chain(&w3, &other, &k3.key, &k3.reference, &c2),
            "DecryptFailed",
        ),
        (
            "the item-key label",
            arg_crypto::aead::open(
                reg::AEAD_ITEM_KEY,
                &k3.key,
                &ctx_chain(&k2.reference, &k3.reference).to_bytes(),
                &w3.to_crypto(),
            )
            .map_err(Into::into)
            .and_then(|p| Secret::from_slice(&p).map_err(|_| malformed())),
            "DecryptFailed",
        ),
        (
            "vk_commit_1 in place of vk_commit_2",
            open_chain(&w3, &k2.reference, &k3.key, &k3.reference, &c1),
            "VaultKeyMismatch",
        ),
    ];
    for (n, (change, r, code)) in cases.into_iter().enumerate() {
        v.push(
            base(
                &format!("vault-key-chain-{:03}", n + 2),
                &format!("chain_wrap_3 opened with {change}"),
            )
            .i("change", change)
            .ih(
                "chain_wrap_3",
                &[&w3.nonce[..], &w3.ciphertext[..]].concat(),
            )
            .reject(code, r),
        );
    }
    file("vault-key-chain", SPEC, "2.6", v)
}

fn metadata_ctx() -> VaultMetadataContext {
    VaultMetadataContext {
        owner: owner(),
        vault_id: vault_id(),
        metadata_version: 1,
        vk_version: 1,
    }
}

fn vault_metadata() -> File {
    let k = vk(1);
    let ctx = metadata_ctx();
    let meta = VaultMetadataV1 {
        name: t("Personal"),
        description: t(""),
    };
    let (b, draws) = scripted(&[&det("metadata-nonce", 24)], || {
        seal_metadata(&k.key, &ctx, &meta)
    });
    let b = ok("vault-metadata-001", b);
    assert_eq!(
        ok("vault-metadata-001", open_metadata(&k.key, &ctx, &b)),
        meta
    );
    let base = |vid: &str, d: &str| {
        V::new(vid, d)
            .ih("vk", k.key.expose())
            .ih("owner_id", owner().owner_id.as_bytes())
            .ih("vault_id", vault_id().as_bytes())
            .i("metadata_version", 1)
            .i("vk_version", 1)
    };
    let mut v = vec![
        base(
            "vault-metadata-001",
            "Metadata \"Personal\", padded to 512 and sealed under VK_1",
        )
        .ih("metadata", &meta.to_bytes())
        .r(&draws)
        .mh("aad", &ctx.to_bytes())
        .oh("nonce", &b.nonce)
        .oh("ciphertext", &b.ciphertext),
    ];
    let with = |f: fn(&mut VaultMetadataContext)| {
        let mut c = ctx.clone();
        f(&mut c);
        c
    };
    let changes = [
        (
            "owner_id = id(\"other\")",
            with(|c| c.owner.owner_id = id("other")),
        ),
        (
            "vault_id = id(\"other\")",
            with(|c| c.vault_id = id("other")),
        ),
        ("metadata_version = 2", with(|c| c.metadata_version = 2)),
        ("vk_version = 2", with(|c| c.vk_version = 2)),
    ];
    for (n, (change, c)) in changes.into_iter().enumerate() {
        v.push(
            base(
                &format!("vault-metadata-{:03}", n + 2),
                &format!("Opened with {change}"),
            )
            .i("change", change)
            .ih("nonce", &b.nonce)
            .ih("ciphertext", &b.ciphertext)
            .reject("DecryptFailed", open_metadata(&k.key, &c, &b)),
        );
    }
    v.push(
        base("vault-metadata-006", "Opened under the item label")
            .ih("nonce", &b.nonce)
            .ih("ciphertext", &b.ciphertext)
            .reject(
                "DecryptFailed",
                arg_crypto::aead::open(reg::AEAD_ITEM, &k.key, &ctx.to_bytes(), &b.to_crypto()),
            ),
    );
    // A schema this client does not know, sealed correctly.
    let mut body = meta.to_bytes();
    body[..2].copy_from_slice(&0x0002u16.to_be_bytes());
    let padded = pad(&body, &METADATA_BUCKETS).expect("pad");
    let (other, d6) = scripted(&[&det("metadata-nonce-2", 24)], || {
        arg_crypto::aead::seal_with_nonce(
            reg::AEAD_VAULT_METADATA,
            &k.key,
            &ctx.to_bytes(),
            &padded,
            crate::rng::array().expect("nonce"),
        )
    });
    let other = arg_proto::vault::MetadataBox::from_crypto(other.expect("seal")).expect("box");
    v.push(
        base(
            "vault-metadata-007",
            "Metadata with schema 0x0002, sealed correctly",
        )
        .r(&d6)
        .ih("nonce", &other.nonce)
        .ih("ciphertext", &other.ciphertext)
        .reject("UnsupportedSchema", open_metadata(&k.key, &ctx, &other)),
    );
    file("vault-metadata", SPEC, "2.6", v)
}

// 4. key-commitments.json

fn key_commitments() -> File {
    let owner = owner();
    let ik = Secret::new(det32("ik"));
    let ik_ref = item_key_ref(&owner, vault_id(), id("item"), 1).expect("ref");
    let k = vk(1);
    let ik_input = arg_proto::vault::ItemKeyCommitInput {
        r#ref: ik_ref.clone(),
        ik: *ik.expose(),
    };
    let vk_input = arg_proto::vault::VaultKeyCommitInput {
        r#ref: k.reference.clone(),
        vk: *k.key.expose(),
    };
    let mut v = vec![
        V::new("key-commitments-001", "ik_commit and vk_commit (2.5)")
            .ih("ik", ik.expose())
            .ih("vk", k.key.expose())
            .ih("owner_id", owner.owner_id.as_bytes())
            .ih("vault_id", vault_id().as_bytes())
            .ih("item_id", id("item").as_bytes())
            .i("ik_serial", 1)
            .i("vk_version", 1)
            .mh("ik_commit_input", &ik_input.to_bytes())
            .mh("vk_commit_input", &vk_input.to_bytes())
            .oh("ik_commit", &ik_commit(&ik_ref, &ik).0)
            .oh("vk_commit", &vk_commit(&k.reference, &k.key).0),
    ];
    // A wrap that opens, but of another key: the commitment is what catches it.
    let other = Secret::new(det32("ik-other"));
    let (w, draws) = scripted(&[&det("ik-wrap-other-nonce", 24)], || {
        wrap_ik(&other, &ik_ref, &k.reference, &k.key)
    });
    let w = w.expect("wrap");
    v.push(
        V::new(
            "key-commitments-002",
            "An ik_wrap that opens under VK_1 with the right context, to a key other than the one ik_commit names",
        )
        .ih("vk", k.key.expose())
        .ih("owner_id", owner.owner_id.as_bytes())
        .ih("vault_id", vault_id().as_bytes())
        .ih("item_id", id("item").as_bytes())
        .i("ik_serial", 1)
        .i("vk_version", 1)
        .r(&draws)
        .ih("nonce", &w.nonce)
        .ih("ciphertext", &w.ciphertext)
        .ih("ik_commit", &ik_commit(&ik_ref, &ik).0)
        .reject(
            "ItemKeyMismatch",
            open_ik(&w, &ik_ref, &k.reference, &k.key, &ik_commit(&ik_ref, &ik)),
        ),
    );
    file("key-commitments", SPEC, "2.5", v)
}

// 5. vault-log-replay.json, and the logs behind 7 and 8.

/// The owner's device list as this file states it: seq 0, generation 1 (sign-up); seq 1,
/// generation 2 (a password change, no exposure); seq 2, generation 3 (a device removed: X-3).
struct StatedOwnerLog;

impl OwnerLog for StatedOwnerLog {
    fn generation_at(&self, seq: u64) -> Result<u32, arg_proto::Error> {
        match seq {
            0 => Ok(1),
            1 => Ok(2),
            2 => Ok(3),
            _ => Err(arg_proto::Error::Pending),
        }
    }

    fn exposure_between(&self, after: u64, upto: u64) -> Result<bool, arg_proto::Error> {
        if upto > 2 {
            return Err(arg_proto::Error::Pending);
        }
        Ok(after < 2 && upto >= 2)
    }

    /// The removed device, [`removed_device`], is active at heads 0 and 1 only.
    fn device_active_at(&self, device: &Id, seq: u64) -> Result<bool, arg_proto::Error> {
        if seq > 2 {
            return Err(arg_proto::Error::Pending);
        }
        Ok(*device != removed_device() || seq < 2)
    }
}

fn owner_log_json() -> Value {
    serde_json::json!([
        {"seq": "0", "generation": 1, "exposure": false, "note": "sign-up; entry hash is the 03 genesis"},
        {"seq": "1", "generation": 2, "exposure": false, "note": "password change; entry hash det(\"device-list-1\")"},
        {"seq": "2", "generation": 3, "exposure": true, "note": "device id(\"device-3\") removed (X-3), active at heads 0 and 1 only; entry hash det(\"device-list-2\")"},
    ])
}

/// The owner's device-list head at `seq`.
fn list_head(fx: &Fx, seq: u64) -> HeadRef {
    let entry_hash = if seq == 0 {
        fx.genesis(
            fx.device_record(fx.device_hash()),
            fx.kit_record(fx.kit_enc_pk(), fx.device_hash()),
            fx.record().0,
            Vec::new(),
        )
        .statement_hash()
    } else {
        Hash(det32(&format!("device-list-{seq}")))
    };
    HeadRef {
        log_kind: LogKind::DeviceList,
        log_id: fx.user,
        seq,
        entry_hash,
    }
}

fn digest(s: &VaultState) -> (Vec<u8>, [u8; 32]) {
    let bytes = s.digest_state().expect("state").to_bytes();
    let d = arg_crypto::hash::lh_test(reg::TEST_STATE_DIGEST, &bytes);
    (bytes, d)
}

/// The personal vault's log: entries, the state after each, and what the client had pinned.
pub(super) struct Log {
    fx: Fx,
    heads: [HeadRef; 3],
    entries: Vec<SignedStatement>,
    draws: Vec<Vec<u8>>,
    /// After entry `i`: the verifier's state and the vault state.
    after: Vec<(MemoryState, VaultState)>,
}

/// 00 section 7.4 on the bytes, then 3.4 on the vault state, without changing either.
fn check(
    mem: &MemoryState,
    state: Option<&VaultState>,
    st: &SignedStatement,
) -> Result<(MemoryState, VaultState), crate::Error> {
    let expect = Expectation {
        suite: SUITE_S1,
        types: &[StatementType::VaultWrite],
        log: Some((LogKind::VaultLog, vault_id())),
        genesis_key: None,
    };
    let Verdict::New(c) = verify(&st.to_bytes(), &expect, mem)? else {
        return Err(crate::Error::Protocol(arg_proto::Error::Duplicate));
    };
    let s = match state {
        None => VaultState::genesis(&c, &StatedOwnerLog)?,
        Some(s) => {
            let mut s = s.clone();
            s.apply(&c, &StatedOwnerLog)?;
            s
        }
    };
    let mut mem = mem.clone();
    mem.accept(&c);
    Ok((mem, s))
}

impl Log {
    fn new() -> Self {
        let fx = Fx::new();
        let heads = [list_head(&fx, 0), list_head(&fx, 1), list_head(&fx, 2)];
        Self {
            fx,
            heads,
            entries: Vec::new(),
            draws: Vec::new(),
            after: Vec::new(),
        }
    }

    /// The next entry: `seq = len`, counter `3 + seq` (sign-up used 1 and 2), naming the
    /// owner's list head `list_seq`.
    fn entry(&self, list_seq: Option<u64>, payload: &VaultPayload) -> SignedStatement {
        let seq = self.entries.len() as u64;
        let prev = self
            .entries
            .last()
            .map_or(Hash::ZERO, |e| e.tbs.statement_hash());
        self.entry_at(seq, prev, list_seq, payload)
    }

    fn entry_at(
        &self,
        seq: u64,
        prev: Hash,
        list_seq: Option<u64>,
        payload: &VaultPayload,
    ) -> SignedStatement {
        self.entry_with(3 + seq, seq, prev, list_seq, payload)
    }

    fn entry_with(
        &self,
        counter: u64,
        seq: u64,
        prev: Hash,
        list_seq: Option<u64>,
        payload: &VaultPayload,
    ) -> SignedStatement {
        let heads = list_seq
            .map(|s| vec![self.heads[s as usize].clone()])
            .unwrap_or_default();
        self.fx.sign(self.fx.statement(
            counter,
            StatementType::VaultWrite,
            Some(ChainLink {
                log_kind: LogKind::VaultLog,
                log_id: vault_id(),
                seq,
                prev,
            }),
            heads,
            payload.to_bytes(),
        ))
    }

    fn mem(&self) -> MemoryState {
        self.after.last().map_or_else(
            || {
                let mut m = MemoryState::default();
                m.add_device(&self.fx.user, &self.fx.device_id, &self.fx.sig_pk());
                m
            },
            |(m, _)| m.clone(),
        )
    }

    fn try_next(&self, st: &SignedStatement) -> Result<(MemoryState, VaultState), crate::Error> {
        check(&self.mem(), self.after.last().map(|(_, s)| s), st)
    }

    fn push(&mut self, list_seq: u64, payload: VaultPayload, draws: Vec<Vec<u8>>) {
        let st = self.entry(Some(list_seq), &payload);
        let next = ok("vault-log-replay-001", self.try_next(&st));
        self.after.push(next);
        self.entries.push(st);
        self.draws.extend(draws);
    }

    /// A new `IK` for `item` at `serial`, wrapped under `VK_vkv`: `IK = det("ik-item-serial")`.
    fn intro(item: &str, serial: u32, vkv: u32) -> (ItemKeyIntro, Vec<Vec<u8>>) {
        let ik = Secret::new(det32(&format!("ik-{item}-{serial}")));
        let r = item_key_ref(&owner(), vault_id(), id(item), serial).expect("ref");
        let k = vk(vkv);
        let (w, draws) = scripted(&[&det(&format!("ik-wrap-{item}-{serial}"), 24)], || {
            wrap_ik(&ik, &r, &k.reference, &k.key)
        });
        (
            ItemKeyIntro {
                vk_version: vkv,
                ik_wrap: w.expect("wrap"),
                ik_commit: ik_commit(&r, &ik),
            },
            draws,
        )
    }

    /// An `ItemVersion` with `blob_hash = det("blob-item-version")` and a 528-byte blob.
    pub(super) fn version(
        item: &str,
        item_version: u64,
        base_version: u64,
        ik_serial: u32,
        new_key: Option<u32>,
    ) -> (ItemVersion, Vec<Vec<u8>>) {
        let (new_key, draws) = match new_key {
            Some(vkv) => {
                let (k, d) = Self::intro(item, ik_serial, vkv);
                (Some(k), d)
            }
            None => (None, Vec::new()),
        };
        (
            ItemVersion {
                item_id: id(item),
                item_version,
                base_version,
                ik_serial,
                new_key,
                blob_hash: Hash(det32(&format!("blob-{item}-{item_version}"))),
                blob_size: 528,
            },
            draws,
        )
    }
}

/// The accepted log of vault-log-replay-001.
fn build_log() -> Log {
    let mut log = Log::new();
    let a = ak(1);
    let k1 = vk(1);
    let owner = owner();
    // 0: genesis, as sign-up writes it.
    let (wrap, d1) = scripted(&[&det("owner-wrap-1-1", 24)], || k1.owner_wrap(&a));
    let (meta, d2) = scripted(&[&det("metadata-nonce", 24)], || {
        crate::vault::first_metadata(&k1, &owner, crate::signup::FIRST_VAULT)
    });
    let mut draws = d1;
    draws.extend(d2);
    log.push(
        0,
        VaultPayload::Genesis {
            owner: owner.clone(),
            vk_commit: k1.commit(),
            owner_wrap: Some(wrap.expect("wrap")),
            root_grant_id: None,
            metadata: meta.expect("metadata"),
        },
        draws,
    );
    // 1 to 6: items.
    let (v, d) = Log::version("item-a", 1, 0, 1, Some(1));
    log.push(0, VaultPayload::CreateItem(v), d);
    let (v, d) = Log::version("item-a", 2, 1, 1, None);
    log.push(0, VaultPayload::UpdateItem(v), d);
    let (v, d) = Log::version("item-b", 1, 0, 1, Some(1));
    log.push(0, VaultPayload::CreateItem(v), d);
    log.push(
        0,
        VaultPayload::DeleteItem {
            item_id: id("item-b"),
            item_version: 2,
            base_version: 1,
        },
        Vec::new(),
    );
    let (v, d) = Log::version("item-b", 3, 2, 2, Some(1));
    log.push(0, VaultPayload::RestoreItem(v), d);
    let (v, d) = Log::version("item-a", 3, 1, 2, Some(1));
    log.push(0, VaultPayload::UpdateItem(v), d);
    // 7: rename.
    let ctx = VaultMetadataContext {
        metadata_version: 2,
        ..metadata_ctx()
    };
    let meta = VaultMetadataV1 {
        name: t("Home"),
        description: t(""),
    };
    let (m, d) = scripted(&[&det("metadata-nonce-v2", 24)], || {
        seal_metadata(&k1.key, &ctx, &meta)
    });
    log.push(
        0,
        VaultPayload::RenameVault {
            metadata_version: 2,
            metadata: m.expect("metadata"),
        },
        d,
    );
    // 8: rewrap under AK_2, naming list head 1.
    let (w, d) = scripted(&[&det("owner-wrap-1-2", 24)], || k1.owner_wrap(&ak(2)));
    log.push(
        1,
        VaultPayload::RewrapVaultKey {
            owner_wrap: w.expect("wrap"),
        },
        d,
    );
    // 9: rotation to VK_2 under AK_3, naming list head 2 (X-3).
    let k2 = vk(2);
    let (chain, mut d) = scripted(&[&det("chain-nonce-2", 24)], || {
        wrap_chain(&k1.key, &k1.reference, &k2.key, &k2.reference)
    });
    let (w, d9) = scripted(&[&det("owner-wrap-2-3", 24)], || k2.owner_wrap(&ak(3)));
    d.extend(d9);
    log.push(
        2,
        VaultPayload::RotateVaultKey {
            vk_version: 2,
            vk_commit: k2.commit(),
            chain_wrap: chain.expect("chain"),
            owner_wrap: Some(w.expect("wrap")),
        },
        d,
    );
    // 10, 11: an item re-keyed under VK_2, then deleted.
    let (v, d) = Log::version("item-a", 4, 3, 3, Some(2));
    log.push(2, VaultPayload::UpdateItem(v), d);
    log.push(
        2,
        VaultPayload::DeleteItem {
            item_id: id("item-a"),
            item_version: 5,
            base_version: 4,
        },
        Vec::new(),
    );
    log
}

const ENTRY_NOTES: [&str; 12] = [
    "genesis: VK_1 under AK_1, metadata \"Personal\"",
    "create_item A, version 1, IK serial 1",
    "update_item A, version 2, keeping IK serial 1",
    "create_item B",
    "delete_item B, version 2",
    "restore_item B, version 3, IK serial 2",
    "update_item A, version 3, from base 1: a conflict (conflicted = true)",
    "rename_vault, metadata version 2 \"Home\"",
    "rewrap_vault_key: VK_1 under AK_2, naming list head 1",
    "rotate_vault_key to VK_2 under AK_3, naming list head 2 (X-3 sets and the rotation clears needs_rotation)",
    "update_item A, version 4, IK serial 3 under VK_2",
    "delete_item A, version 5",
];

fn vault_log_replay() -> File {
    let log = build_log();
    let fx = &log.fx;
    let mut states = Vec::new();
    let mut digests = Vec::new();
    for (_, s) in &log.after {
        let (b, d) = digest(s);
        states.push(hex(&b));
        digests.push(hex(&d));
    }
    let base = |vid: &str, d: &str| {
        V::new(vid, d)
            .ih("user_id", fx.user.as_bytes())
            .ih("device_id", fx.device_id.as_bytes())
            .ih("device_sig_pk", fx.sig_pk().as_bytes())
            .ih("vault_id", vault_id().as_bytes())
            .i("owner_device_list", owner_log_json())
    };
    let mut v = vec![
        base(
            "vault-log-replay-001",
            "A personal vault's log with every M1 entry type; the VaultAccessState and its digest after each entry",
        )
        .i(
            "entries",
            Value::Array(log.entries.iter().map(|e| hex(&e.to_bytes())).collect()),
        )
        .i(
            "entry_notes",
            Value::Array(ENTRY_NOTES.iter().map(|&s| s.into()).collect()),
        )
        .r(&log.draws)
        .o("states", Value::Array(states))
        .o("state_digests", Value::Array(digests)),
    ];
    // Each negative is the next entry after `prefix` entries of vault-log-replay-001.
    let at = |k: usize| -> Log {
        let mut l = Log::new();
        l.entries = log.entries[..k].to_vec();
        l.after = log.after[..k].to_vec();
        l
    };
    let mut reject = |vid: &str,
                      d: &str,
                      k: usize,
                      st: SignedStatement,
                      mem: Option<MemoryState>,
                      code: &str| {
        let l = at(k);
        let state = l.after.last().map(|(_, s)| s);
        let r = check(&mem.unwrap_or_else(|| l.mem()), state, &st);
        let before = state.map(|s| digest(s).1);
        v.push(
            base(vid, d)
                .i("prefix", k)
                .ih("entry", &st.to_bytes())
                .reject(code, r),
        );
        // Atomic: a refused entry leaves the state as it was.
        assert_eq!(before, l.after.last().map(|(_, s)| digest(s).1));
    };
    let p = |l: &Log, list: Option<u64>, payload: VaultPayload| l.entry(list, &payload);
    let (upd_b, _) = Log::version("item-b", 3, 2, 1, None);
    reject(
        "vault-log-replay-002",
        "update_item of the deleted item B",
        5,
        p(&at(5), Some(0), VaultPayload::UpdateItem(upd_b)),
        None,
        "ItemStateInvalid",
    );
    let (rest_a, _) = Log::version("item-a", 3, 2, 1, None);
    reject(
        "vault-log-replay-003",
        "restore_item of the live item A",
        3,
        p(&at(3), Some(0), VaultPayload::RestoreItem(rest_a)),
        None,
        "ItemStateInvalid",
    );
    let (gap, _) = Log::version("item-a", 4, 2, 1, None);
    reject(
        "vault-log-replay-004",
        "update_item A to version 4 when it is at 2: a version gap",
        3,
        p(&at(3), Some(0), VaultPayload::UpdateItem(gap)),
        None,
        "VersionMismatch",
    );
    let (base0, _) = Log::version("item-a", 3, 0, 1, None);
    reject(
        "vault-log-replay-005",
        "update_item A with base_version 0",
        3,
        p(&at(3), Some(0), VaultPayload::UpdateItem(base0)),
        None,
        "VersionMismatch",
    );
    let (dup, _) = Log::version("item-a", 1, 0, 1, Some(1));
    reject(
        "vault-log-replay-006",
        "create_item of an item id already in the vault",
        2,
        p(&at(2), Some(0), VaultPayload::CreateItem(dup)),
        None,
        "Duplicate",
    );
    let (serial2, _) = Log::version("item-c", 1, 0, 2, Some(1));
    reject(
        "vault-log-replay-007",
        "create_item with IK serial 2",
        2,
        p(&at(2), Some(0), VaultPayload::CreateItem(serial2)),
        None,
        "VersionMismatch",
    );
    let (wrong_vk, _) = Log::version("item-a", 3, 2, 2, Some(2));
    reject(
        "vault-log-replay-008",
        "update_item A introducing a key under VK version 2 while the vault is at 1",
        3,
        p(&at(3), Some(0), VaultPayload::UpdateItem(wrong_vk)),
        None,
        "VersionMismatch",
    );
    let (mut odd, _) = Log::version("item-a", 3, 2, 1, None);
    odd.blob_size = 600;
    reject(
        "vault-log-replay-009",
        "update_item A with blob_size 600, not a bucket plus 16",
        3,
        p(&at(3), Some(0), VaultPayload::UpdateItem(odd)),
        None,
        "Malformed",
    );
    let (exposed, _) = Log::version("item-a", 4, 3, 2, None);
    reject(
        "vault-log-replay-010",
        "update_item A naming list head 2 (X-3) before the rotation: a write while needs_rotation",
        9,
        p(&at(9), Some(2), VaultPayload::UpdateItem(exposed)),
        None,
        "RotationPending",
    );
    let (kept, _) = Log::version("item-a", 4, 3, 2, None);
    reject(
        "vault-log-replay-011",
        "update_item A keeping IK serial 2, wrapped under VK_1, after the rotation to VK_2",
        10,
        p(&at(10), Some(2), VaultPayload::UpdateItem(kept)),
        None,
        "RekeyRequired",
    );
    let (w, _) = scripted(&[&det("owner-wrap-1-2b", 24)], || vk(1).owner_wrap(&ak(2)));
    reject(
        "vault-log-replay-012",
        "A second rewrap_vault_key at generation 2",
        9,
        p(
            &at(9),
            Some(1),
            VaultPayload::RewrapVaultKey {
                owner_wrap: w.expect("wrap"),
            },
        ),
        None,
        "VersionMismatch",
    );
    let (m, _) = scripted(&[&det("metadata-nonce-v4", 24)], || {
        seal_metadata(
            &vk(1).key,
            &VaultMetadataContext {
                metadata_version: 4,
                ..metadata_ctx()
            },
            &VaultMetadataV1 {
                name: t("Home"),
                description: t(""),
            },
        )
    });
    reject(
        "vault-log-replay-013",
        "rename_vault to metadata version 4 when the vault is at 2",
        8,
        p(
            &at(8),
            Some(0),
            VaultPayload::RenameVault {
                metadata_version: 4,
                metadata: m.expect("metadata"),
            },
        ),
        None,
        "VersionMismatch",
    );
    let (fine, _) = Log::version("item-a", 3, 2, 1, None);
    reject(
        "vault-log-replay-014",
        "update_item A naming no head of the signer's device list (2.11)",
        3,
        p(&at(3), None, VaultPayload::UpdateItem(fine.clone())),
        None,
        "Malformed",
    );
    // Another user's device, known to the verifier, writing to this personal vault.
    let other_user = id("user-2");
    let other_device = id("device-2");
    let other_kp = kp("device-2-sig");
    let other_pk = pk(&other_kp);
    let l3 = at(3);
    let mut tbs = l3.entry(Some(0), &VaultPayload::UpdateItem(fine)).tbs;
    tbs.signer_user_id = other_user;
    tbs.signer_device_id = other_device;
    tbs.signer_key_hash = other_pk.key_hash(KeyUsage::DeviceSigning);
    tbs.observed_heads = Set::new(vec![HeadRef {
        log_kind: LogKind::DeviceList,
        log_id: other_user,
        seq: 0,
        entry_hash: Hash(det32("device-list-user-2")),
    }])
    .expect("heads");
    let st = SignedStatement::sign(tbs, |label, m| arg_crypto::ecdsa::sign(&other_kp, label, m))
        .expect("sign");
    let mut mem = l3.mem();
    mem.add_device(&other_user, &other_device, &other_pk);
    reject(
        "vault-log-replay-015",
        "update_item A signed by another user's device (user id(\"user-2\"), DK_sig det(\"device-2-sig\")): personal vaults are written by their owner only",
        3,
        st,
        Some(mem),
        "Unauthorized",
    );
    v.extend(fences(&log));
    file("vault-log-replay", SPEC, "3.4", v)
}

// 7. conflict-rebase.json

fn conflict_rebase() -> File {
    let base_rec = login();
    let with_password = |r: &ItemRecordV1, pw: &str| {
        let mut r = r.clone();
        if let ItemBody::Login { password, .. } = &mut r.body {
            *password = t(pw);
        }
        r
    };
    let titled = |r: &ItemRecordV1, title: &str| {
        let mut r = r.clone();
        r.title = t(title);
        r
    };
    let with_totp = |r: &ItemRecordV1| {
        let mut r = r.clone();
        if let ItemBody::Login { totp: tp, .. } = &mut r.body {
            let mut p = totp(20);
            p.secret = Bytes::new(det("totp-secret-2", 20)).expect("secret");
            *tp = Some(p);
        }
        r
    };
    let with_pin = |r: &ItemRecordV1, pin: &str| {
        let mut r = r.clone();
        r.fields = List::new(vec![CustomField {
            name: t("PIN"),
            kind: CustomFieldKind::Hidden,
            value: t(pin),
        }])
        .expect("fields");
        r
    };
    let cases = [
        (
            "conflict-rebase-001",
            "Another device changed the password; this one edited the title: the password is carried",
            with_password(&base_rec, "rotated-elsewhere"),
            titled(&base_rec, "Example (edited)"),
            titled(
                &with_password(&base_rec, "rotated-elsewhere"),
                "Example (edited)",
            ),
        ),
        (
            "conflict-rebase-002",
            "Both devices changed the password: the local edit wins and the other stays in history",
            with_password(&base_rec, "rotated-elsewhere"),
            with_password(&base_rec, "rotated-here"),
            with_password(&base_rec, "rotated-here"),
        ),
        (
            "conflict-rebase-003",
            "Another device changed the TOTP secret; this one edited the title: the TOTP is carried",
            with_totp(&base_rec),
            titled(&base_rec, "Example (edited)"),
            titled(&with_totp(&base_rec), "Example (edited)"),
        ),
        (
            "conflict-rebase-004",
            "Another device changed the hidden field \"PIN\"; this one edited the title: the field is carried by name",
            with_pin(&base_rec, "9876"),
            titled(&base_rec, "Example (edited)"),
            titled(&with_pin(&base_rec, "9876"), "Example (edited)"),
        ),
    ];
    let mut v = Vec::new();
    for (vid, d, current, local, expected) in cases {
        let mut merged = local.clone();
        crate::items::carry_secrets(&base_rec, &current, &mut merged);
        assert_eq!(merged, expected, "{vid}");
        v.push(
            V::new(vid, d)
                .ih("base", &base_rec.to_bytes())
                .ih("current", &current.to_bytes())
                .ih("local", &local.to_bytes())
                .oh("rebased", &merged.to_bytes()),
        );
    }
    file("conflict-rebase", SPEC, "3.7", v)
}

// 8. sync-cas.json, blob-commitment.json, cache-key-wrap.json, own-signature.json

fn sync_cas() -> File {
    let log = build_log();
    let fx = &log.fx;
    let at = |k: usize| -> Log {
        let mut l = Log::new();
        l.entries = log.entries[..k].to_vec();
        l.after = log.after[..k].to_vec();
        l
    };
    let base = |vid: &str, d: &str, k: usize| {
        V::new(vid, d)
            .ih("user_id", fx.user.as_bytes())
            .ih("device_id", fx.device_id.as_bytes())
            .ih("device_sig_pk", fx.sig_pk().as_bytes())
            .ih("vault_id", vault_id().as_bytes())
            .i("owner_device_list", owner_log_json())
            .i(
                "prefix",
                Value::Array(
                    log.entries[..k]
                        .iter()
                        .map(|e| hex(&e.to_bytes()))
                        .collect(),
                ),
            )
    };
    let l3 = at(3);
    let next = &log.entries[3];
    let (_, s) = ok("sync-cas-001", l3.try_next(next));
    let mut v = vec![
        base(
            "sync-cas-001",
            "An entry that extends the head: accepted",
            3,
        )
        .ih("entry", &next.to_bytes())
        .o("head_seq", u64s(3))
        .oh("head_entry_hash", &s.head.entry_hash.0),
    ];
    // Written after only 2 entries were seen: it names seq 2 again, under a fresh counter.
    let (stale, _) = Log::version("item-c", 1, 0, 1, Some(1));
    let st = l3.entry_with(
        6,
        2,
        log.entries[1].tbs.statement_hash(),
        Some(0),
        &VaultPayload::CreateItem(stale),
    );
    v.push(
        base(
            "sync-cas-002",
            "A different entry for seq 2, which the verifier already holds: Fork. The server refuses such an append with 409 Conflict (4.2); the writer pulls and rebases (3.6)",
            3,
        )
        .ih("entry", &st.to_bytes())
        .reject("Fork", l3.try_next(&st)),
    );
    let (skip, _) = Log::version("item-c", 1, 0, 1, Some(1));
    let st = l3.entry_at(
        4,
        log.entries[2].tbs.statement_hash(),
        Some(0),
        &VaultPayload::CreateItem(skip),
    );
    v.push(
        base(
            "sync-cas-003",
            "An entry for seq 4 when the head is at seq 2",
            3,
        )
        .ih("entry", &st.to_bytes())
        .reject("ChainMismatch", l3.try_next(&st)),
    );
    file("sync-cas", SPEC, "4.2", v)
}

fn blob_commitment() -> File {
    let (b, draws) = item_box();
    let hash = b.ciphertext_hash();
    let size = b.ciphertext.len() as u32;
    ok("blob-commitment-001", check_blob(&hash, size, &b));
    let base = |vid: &str, d: &str, bx: &ItemBox| {
        V::new(vid, d)
            .ih("nonce", &bx.nonce)
            .ih("ciphertext", &bx.ciphertext)
            .ih("blob_hash", &hash.0)
            .i("blob_size", size)
    };
    let flipped = ItemBox::from_crypto(arg_crypto::aead::AeadBox {
        nonce: b.nonce,
        ciphertext: flip(&b.ciphertext, 100),
    })
    .expect("box");
    let short = ItemBox::from_crypto(arg_crypto::aead::AeadBox {
        nonce: b.nonce,
        ciphertext: b.ciphertext[..b.ciphertext.len() - 16].to_vec(),
    })
    .expect("box");
    let other_nonce = ItemBox::from_crypto(arg_crypto::aead::AeadBox {
        nonce: det("other-nonce", 24).try_into().expect("24"),
        ciphertext: b.ciphertext.to_vec(),
    })
    .expect("box");
    let v = vec![
        base(
            "blob-commitment-001",
            "The blob of item-aead-001 against its entry's commitment",
            &b,
        )
        .r(&draws),
        base(
            "blob-commitment-002",
            "One ciphertext bit flipped",
            &flipped,
        )
        .reject("HashMismatch", check_blob(&hash, size, &flipped)),
        base("blob-commitment-003", "The last 16 bytes cut", &short)
            .reject("HashMismatch", check_blob(&hash, size, &short)),
        base(
            "blob-commitment-004",
            "The same ciphertext under another nonce",
            &other_nonce,
        )
        .reject("HashMismatch", check_blob(&hash, size, &other_nonce)),
    ];
    file("blob-commitment", SPEC, "3.3", v)
}

fn cache_key_wrap() -> File {
    let fx = Fx::new();
    let a = ak(1);
    let reference = CacheKeyRef {
        user_id: fx.user,
        device_id: fx.device_id,
    };
    let ck = Secret::new(det32("ck"));
    let (f, draws) = scripted(
        &[&det("cache-key-nonce", 24), &det("cache-key-ikme", 32)],
        || crate::cache::seal_key_file(&reference, &ck, &a, &fx.enc_pk(), fx.enc_ref()),
    );
    let bytes = ok("cache-key-wrap-001", f).to_bytes();
    let open = |b: &[u8], r: &CacheKeyRef, a: &AccountKey| {
        crate::cache::open_key_file(b, r, a, fx.enc_ref(), |label, ctx, outer| {
            Ok(arg_crypto::hpke::open_software(
                label,
                &fx.dk_enc,
                &ctx.to_bytes(),
                &outer.to_crypto(),
            )?)
        })
    };
    let got = ok("cache-key-wrap-001", open(&bytes, &reference, &a));
    assert_eq!(got.expose(), ck.expose());
    let base = |vid: &str, d: &str| {
        V::new(vid, d)
            .ih("user_id", fx.user.as_bytes())
            .ih("device_id", fx.device_id.as_bytes())
            .ih("dk_enc_private", &det("device-enc", 32))
            .ih("ak", &det32("ak"))
            .i("generation", 1)
    };
    let other = CacheKeyRef {
        user_id: fx.user,
        device_id: id("device-2"),
    };
    let mut flipped = bytes.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    let v = vec![
        base("cache-key-wrap-001", "CK sealed under AWK_1, then to DK_enc (2.10)")
            .ih("ck", ck.expose())
            .r(&draws)
            .oh("cache_key_file", &bytes),
        base(
            "cache-key-wrap-002",
            "This device's file read by device id(\"device-2\") of the same user, as if copied there",
        )
        .ih("reader_device_id", id("device-2").as_bytes())
        .ih("cache_key_file", &bytes)
        .reject("WrongRecipient", open(&bytes, &other, &a)),
        base(
            "cache-key-wrap-003",
            "A file of generation 1 read with AK_2 = det(\"ak-2\") current",
        )
        .ih("ak_2", &det32("ak-2"))
        .ih("cache_key_file", &bytes)
        .reject("WrongRecipient", open(&bytes, &reference, &ak(2))),
        base("cache-key-wrap-004", "The file's last byte (the HPKE tag) flipped")
            .ih("cache_key_file", &flipped)
            .reject("DecryptFailed", open(&flipped, &reference, &a)),
    ];
    file("cache-key-wrap", SPEC, "3.13", v)
}

fn own_signature() -> File {
    let h = Hash(det32("own-statement"));
    let other = det32("other-statement");
    // (id, description, the record's hash for the counter, rebuilt, alert)
    type Case<'a> = (&'a str, &'a str, Option<&'a [u8]>, bool, bool);
    let cases: [Case<'_>; 4] = [
        (
            "own-signature-001",
            "A committed statement under this device's key, found in its own-signature record",
            Some(&h.0[..]),
            false,
            false,
        ),
        (
            "own-signature-002",
            "One the record lacks: another copy of this device signed it (alert)",
            None,
            false,
            true,
        ),
        (
            "own-signature-003",
            "One whose counter the record holds for a different statement (alert)",
            Some(&other[..]),
            false,
            true,
        ),
        (
            "own-signature-004",
            "One the record lacks, fetched by a rebuild of the cache: no alert",
            None,
            true,
            false,
        ),
    ];
    let v = cases
        .into_iter()
        .map(|(vid, d, recorded, rebuilt, alert)| {
            assert_eq!(own_signature_alert(recorded, &h, rebuilt), alert, "{vid}");
            V::new(vid, d)
                .ih("statement_hash", &h.0)
                .i("recorded", recorded.map_or(Value::Null, hex))
                .i("rebuilt", rebuilt)
                .o("alert", alert)
        })
        .collect();
    file("own-signature", SPEC, "3.13", v)
}

/// The owner's second device, active at list heads 0 and 1 and removed at 2.
fn removed_device() -> Id {
    id("device-3")
}

/// Item 5's M2 cases (M2-17 (f)): fence notices (3.15) and writes by the owner's removed device
/// `id("device-3")`, `DK_sig = det("device-3-sig")`, before and after its fence. Each is the
/// next entry after `prefix` entries of vault-log-replay-001 and the `added` entries.
fn fences(log: &Log) -> Vec<V> {
    let fx = &log.fx;
    let kp3 = kp("device-3-sig");
    let pk3 = pk(&kp3);
    let base = |vid: &str, d: &str| {
        V::new(vid, d)
            .ih("user_id", fx.user.as_bytes())
            .ih("device_id", fx.device_id.as_bytes())
            .ih("device_sig_pk", fx.sig_pk().as_bytes())
            .ih("removed_device_id", removed_device().as_bytes())
            .ih("removed_device_sig_pk", pk3.as_bytes())
            .ih("vault_id", vault_id().as_bytes())
            .i("owner_device_list", owner_log_json())
    };
    let at = |k: usize| {
        let mut l = Log::new();
        l.entries = log.entries[..k].to_vec();
        l.after = log.after[..k].to_vec();
        l
    };
    // The removed device's first statement (counter 1) on `l`, naming list head `list_seq`.
    let by3 = |l: &Log, list_seq: u64, payload: &VaultPayload| {
        let mut tbs = l.entry(Some(list_seq), payload).tbs;
        tbs.signer_device_id = removed_device();
        tbs.signer_key_hash = pk3.key_hash(KeyUsage::DeviceSigning);
        tbs.signer_counter = 1;
        tbs.created_at = CREATED_AT + 1;
        SignedStatement::sign(tbs, |label, m| arg_crypto::ecdsa::sign(&kp3, label, m))
            .expect("sign")
    };
    let run = |l: &Log, st: &SignedStatement| {
        let mut m = l.mem();
        m.add_device(&fx.user, &removed_device(), &pk3);
        check(&m, l.after.last().map(|(_, s)| s), st)
    };
    let shown = |vid: &str, d: &str, k: usize, l: &Log, st: &SignedStatement| {
        let added = l.entries[k..].iter().map(|e| hex(&e.to_bytes())).collect();
        base(vid, d)
            .i("prefix", k)
            .i("added", Value::Array(added))
            .ih("entry", &st.to_bytes())
    };
    let accept = |vid: &str, d: &str, k: usize, l: &Log, st: &SignedStatement| {
        let (_, s) = ok(vid, run(l, st));
        let (b, dg) = digest(&s);
        shown(vid, d, k, l, st)
            .o("state", hex(&b))
            .o("state_digest", hex(&dg))
    };
    let reject = |vid: &str, d: &str, k: usize, l: &Log, st: &SignedStatement, code: &str| {
        shown(vid, d, k, l, st).reject(code, run(l, st))
    };
    let fence = |subjects: Vec<Id>, grants: Vec<Id>| VaultPayload::Notice {
        reason: NoticeReason::Fence,
        subjects: Set::new(subjects).expect("subjects"),
        ended_grants: Set::new(grants).expect("grants"),
    };
    let (upd, _) = Log::version("item-a", 4, 3, 2, None);
    let write = VaultPayload::UpdateItem(upd);
    let l9 = at(9);
    let mut fenced = at(9);
    fenced.push(2, fence(vec![fx.user], Vec::new()), Vec::new());
    let l10 = at(10);
    vec![
        accept(
            "vault-log-replay-016",
            "update_item A, version 4, by the removed device naming list head 1, the newest this log has named: before its fence it may write",
            9,
            &l9,
            &by3(&l9, 1, &write),
        ),
        accept(
            "vault-log-replay-017",
            "A fence notice (3.15) by the first device naming list head 2, the removal: accepted, and X-3 sets needs_rotation",
            9,
            &l9,
            &l9.entry(Some(2), &fence(vec![fx.user], Vec::new())),
        ),
        reject(
            "vault-log-replay-018",
            "After that fence: the removed device's write naming list head 1",
            9,
            &fenced,
            &by3(&fenced, 1, &write),
            "Unauthorized",
        ),
        reject(
            "vault-log-replay-019",
            "The removed device's write naming list head 2, its own removal",
            9,
            &l9,
            &by3(&l9, 2, &write),
            "Unauthorized",
        ),
        reject(
            "vault-log-replay-020",
            "After rotate_vault_key named list head 2 (a fence reached through another entry): the removed device's write naming list head 1",
            10,
            &l10,
            &by3(&l10, 1, &write),
            "Unauthorized",
        ),
        reject(
            "vault-log-replay-021",
            "A fence notice with no subject",
            9,
            &l9,
            &l9.entry(Some(2), &fence(Vec::new(), Vec::new())),
            "Malformed",
        ),
        reject(
            "vault-log-replay-022",
            "A fence notice naming another user (id(\"user-2\")): a personal vault tracks only its owner's list",
            9,
            &l9,
            &l9.entry(Some(2), &fence(vec![id("user-2")], Vec::new())),
            "Unauthorized",
        ),
        reject(
            "vault-log-replay-023",
            "A fence notice that also ends a grant (id(\"grant\"))",
            9,
            &l9,
            &l9.entry(Some(2), &fence(vec![fx.user], vec![id("grant")])),
            "Malformed",
        ),
    ]
}

// 10. export.json

/// Item 10 for personal items, the only access M2 has (edit): the file `export` writes for
/// three live items (3.17; docs/EXPORT_FORMAT.md). View and fill-only access, and the
/// fill-only item without its secret fields, come with M4's grants.
fn export_file() -> File {
    let items = vec![
        (id("item-a"), login()),
        (
            id("item-b"),
            record("Example 2FA", ItemBody::Totp { totp: totp(20) }, ""),
        ),
        (
            id("item-c"),
            record(
                "Wi-Fi",
                ItemBody::Note,
                "The guest network is \"arg-guest\".",
            ),
        ),
    ];
    let mut sorted = items.clone();
    let text = crate::export::render(&mut sorted, CREATED_AT);
    let shown: Vec<Value> = items
        .iter()
        .map(|(i, r)| serde_json::json!({"id": hex(i.as_bytes()), "record": hex(&r.to_bytes())}))
        .collect();
    let v = vec![
        V::new(
            "export-001",
            "A login (URL rule, TOTP, tag, hidden field), a TOTP item and a note, owned by the exporter: every field is present, items sorted by title",
        )
        .i("exported_at", u64s(CREATED_AT))
        .i("items", Value::Array(shown))
        .o("text", text.as_str()),
    ];
    file("export", SPEC, "3.17", v)
}
