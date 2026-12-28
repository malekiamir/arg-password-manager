//! 06 section 6.3, items 2 to 5 (docs/m2/DESIGN.md section 8.1): the enrollment request and QR,
//! the approval offer, the SAS, and the handover, each checked by the product's own functions
//! in `arg_proto::lifecycle`. The activation challenge itself is M6's; here a re-offer only
//! carries one. Item 9's traces are in `traces06`.

use arg_proto::envelope::{Expectation, HeadRef, Verdict, verify};
use arg_proto::lifecycle::{
    ApprovalOffer, ENROLLMENT_VERSION, EnrollmentHandover, EnrollmentMode, EnrollmentPurpose,
    EnrollmentQr, EnrollmentRequest, RosterPin, Sas, SasContext, check_reveal, sas_commit,
};
use arg_proto::registry::{KeyStorage, LogKind, SUITE_S1, StatementType};
use arg_proto::types::{Bytes, Hash, Set};
use arg_proto::{Decode, Encode};

use super::generations01::ListFx;
use super::{File, V, det32, file, id, kp, ok, pk, u64s};

pub(super) fn files() -> Vec<File> {
    vec![request(), qr(), offer(), sas(), handover()]
}

/// N's request in `lf`'s account; the keys of device `tag` as [`ListFx::add`] makes them.
pub(super) fn request_for(
    lf: &ListFx,
    tag: &str,
    purpose: EnrollmentPurpose,
    mode: EnrollmentMode,
) -> EnrollmentRequest {
    EnrollmentRequest {
        version: ENROLLMENT_VERSION,
        purpose,
        mode,
        user_id: lf.user(),
        request_id: id(&format!("{tag}-request")),
        device_id: id(tag),
        sig_pk: pk(&kp(&format!("{tag}-sig"))),
        enc_pk: pk(&kp(&format!("{tag}-enc"))),
        key_storage: KeyStorage::SecureEnclave,
        attestation: Bytes::new(Vec::new()).expect("empty"),
    }
}

fn with_u16(bytes: &[u8], at: usize, v: u16) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
    b
}

fn request() -> File {
    let lf = ListFx::new();
    let r = request_for(
        &lf,
        "new",
        EnrollmentPurpose::Enrollment,
        EnrollmentMode::Sas,
    );
    let bytes = r.to_bytes();
    let mut v = vec![
        V::new(
            "enrollment-request-001",
            "SAS-mode request: encoding and request_hash",
        )
        .ih("user_id", r.user_id.as_bytes())
        .ih("request_id", r.request_id.as_bytes())
        .ih("device_id", r.device_id.as_bytes())
        .ih("sig_pk", r.sig_pk.as_bytes())
        .ih("enc_pk", r.enc_pk.as_bytes())
        .i("key_storage", u64s(u64::from(r.key_storage.code())))
        .oh("encoding", &bytes)
        .oh("request_hash", &r.request_hash().0),
    ];
    let q = request_for(
        &lf,
        "new",
        EnrollmentPurpose::Enrollment,
        EnrollmentMode::Qr,
    );
    v.push(
        V::new(
            "enrollment-request-002",
            "QR-mode request: only mode differs, and the hash",
        )
        .ih("encoding", &q.to_bytes())
        .oh("request_hash", &q.request_hash().0),
    );
    ok(
        "enrollment-request-001",
        r.check(EnrollmentPurpose::Enrollment, &lf.list),
    );
    // Offsets: version 0..2, purpose 2..4, mode 4..6.
    for (n, (at, val, d)) in [
        (2, 3u16, "Unlisted purpose 0x0003"),
        (2, 0, "Unlisted purpose 0x0000"),
        (4, 4, "Unlisted mode 0x0004"),
        (4, 0, "Unlisted mode 0x0000"),
    ]
    .into_iter()
    .enumerate()
    {
        let b = with_u16(&bytes, at, val);
        v.push(
            V::new(format!("enrollment-request-{:03}", n + 3), d)
                .ih("encoding", &b)
                .reject("Malformed", EnrollmentRequest::from_bytes(&b)),
        );
    }
    let mut v2 = r.clone();
    v2.version = 2;
    v.push(
        V::new("enrollment-request-007", "Version 2")
            .ih("encoding", &v2.to_bytes())
            .reject(
                "Malformed",
                v2.check(EnrollmentPurpose::Enrollment, &lf.list),
            ),
    );
    let mut known = r.clone();
    known.device_id = lf.devs[0].id;
    v.push(
        V::new(
            "enrollment-request-008",
            "device_id already in the list (the approver's check, 3.4.2 step 4)",
        )
        .ih("encoding", &known.to_bytes())
        .reject(
            "Duplicate",
            known.check(EnrollmentPurpose::Enrollment, &lf.list),
        ),
    );
    let mut other = r.clone();
    other.user_id = id("another-user");
    v.push(
        V::new("enrollment-request-009", "user_id of another account")
            .ih("encoding", &other.to_bytes())
            .reject(
                "EnrollmentMismatch",
                other.check(EnrollmentPurpose::Enrollment, &lf.list),
            ),
    );
    file("enrollment-request", "06-lifecycle.md", "2.2", v)
}

fn qr() -> File {
    let lf = ListFx::new();
    let r = request_for(
        &lf,
        "new",
        EnrollmentPurpose::Enrollment,
        EnrollmentMode::Qr,
    );
    let q = EnrollmentQr {
        version: ENROLLMENT_VERSION,
        user_id: r.user_id,
        request_id: r.request_id,
        request_hash: r.request_hash(),
        qr_secret: det32("qr-secret"),
    };
    let text = q.text();
    assert_eq!(q.to_bytes().len(), 98);
    ok("enrollment-qr-001", EnrollmentQr::parse(&text));
    let mut v = vec![
        V::new("enrollment-qr-001", "QR payload (98 bytes) and text")
            .ih("request_hash", &q.request_hash.0)
            .ih("qr_secret", &q.qr_secret)
            .oh("encoding", &q.to_bytes())
            .o("text", text.as_str()),
    ];
    let rejects = [
        (
            "Upper-case hex",
            text.to_uppercase()
                .replacen("ARG://ENROLL#", "arg://enroll#", 1),
        ),
        ("Another scheme", text.replacen("arg://", "https://", 1)),
        ("One byte short", text[..text.len() - 2].to_string()),
        (
            "Odd number of hex digits",
            text[..text.len() - 1].to_string(),
        ),
        ("Version 2", {
            let mut b = q.to_bytes();
            b[1] = 2;
            format!(
                "arg://enroll#{}",
                b.iter().map(|x| format!("{x:02x}")).collect::<String>()
            )
        }),
    ];
    for (n, (d, t)) in rejects.into_iter().enumerate() {
        v.push(
            V::new(format!("enrollment-qr-{:03}", n + 2), d)
                .i("text", t.as_str())
                .reject("Malformed", EnrollmentQr::parse(&t)),
        );
    }
    file("enrollment-qr", "06-lifecycle.md", "2.2", v)
}

/// The enrollment offer device 0 of `lf` makes for `r` at the list's head.
pub(super) fn offer_for(lf: &ListFx, r: &EnrollmentRequest) -> ApprovalOffer {
    let anchor = lf.anchor();
    ApprovalOffer {
        purpose: EnrollmentPurpose::Enrollment,
        request_hash: r.request_hash(),
        subject_user_id: lf.user(),
        subject_anchor: anchor,
        subject_head: lf.list.head.clone(),
        approver_user_id: lf.user(),
        approver_anchor: anchor,
        approver_device_id: lf.devs[0].id,
        approver_key_hash: lf.devs[0].hash(),
        designation_org: None,
    }
}

fn offer() -> File {
    let mut lf = ListFx::new();
    let secret = det32("qr-secret");
    let r = request_for(
        &lf,
        "new",
        EnrollmentPurpose::Enrollment,
        EnrollmentMode::Qr,
    );
    let o = offer_for(&lf, &r);
    let tag = ok("approval-offer-001", o.tag(&secret));
    ok("approval-offer-001", o.check_tag(&secret, &tag));
    ok("approval-offer-001", o.check_for(&r));
    let mut v = vec![
        V::new(
            "approval-offer-001",
            "Enrollment offer and its offer_tag (QR mode)",
        )
        .ih("qr_secret", &secret)
        .ih("request_hash", &r.request_hash().0)
        .oh("encoding", &o.to_bytes())
        .oh("offer_tag", &tag),
    ];

    // A recovery offer names the designation's organization (2.3).
    let rr = request_for(
        &lf,
        "recovered",
        EnrollmentPurpose::Recovery,
        EnrollmentMode::Qr,
    );
    let org = id("org");
    let ro = ApprovalOffer {
        purpose: EnrollmentPurpose::Recovery,
        request_hash: rr.request_hash(),
        approver_user_id: id("designee"),
        approver_anchor: Hash(det32("designee-anchor")),
        approver_device_id: id("designee-device"),
        approver_key_hash: Hash(det32("designee-key-hash")),
        designation_org: Some(RosterPin {
            org_id: org,
            roster_anchor: Hash(det32("roster-anchor")),
            roster_head: HeadRef {
                log_kind: LogKind::Roster,
                log_id: org,
                seq: 3,
                entry_hash: Hash(det32("roster-head")),
            },
        }),
        ..o.clone()
    };
    assert_eq!(
        ro.designation_org.as_ref().map(|p| p.to_bytes().len()),
        Some(106)
    );
    ok("approval-offer-002", ro.check_for(&rr));
    let rtag = ok("approval-offer-002", ro.tag(&secret));
    v.push(
        V::new(
            "approval-offer-002",
            "Recovery offer with designation_org, and its offer_tag",
        )
        .ih("qr_secret", &secret)
        .ih("request_hash", &rr.request_hash().0)
        .oh("encoding", &ro.to_bytes())
        .oh("offer_tag", &rtag),
    );

    let mut swapped = o.clone();
    swapped.subject_anchor = Hash(det32("another-anchor"));
    v.push(
        V::new(
            "approval-offer-003",
            "subject_anchor swapped after tagging: the tag no longer verifies",
        )
        .ih("qr_secret", &secret)
        .ih("encoding", &swapped.to_bytes())
        .ih("offer_tag", &tag)
        .reject("EnrollmentMismatch", swapped.check_tag(&secret, &tag)),
    );
    let mut other = r.clone();
    other.request_id = id("another-request");
    v.push(
        V::new("approval-offer-004", "Offer for another request")
            .ih("request_encoding", &other.to_bytes())
            .ih("offer_encoding", &o.to_bytes())
            .reject("EnrollmentMismatch", o.check_for(&other)),
    );
    let mut bare = ro.clone();
    bare.designation_org = None;
    v.push(
        V::new(
            "approval-offer-005",
            "Recovery offer without designation_org",
        )
        .ih("offer_encoding", &bare.to_bytes())
        .reject("Malformed", bare.check_for(&rr)),
    );

    // Re-offers after `conflict` (3.4.4, step 2): only subject_head changes, to a later head.
    lf.add("between", 0);
    let mut re = o.clone();
    re.subject_head = lf.list.head.clone();
    ok("approval-offer-006", re.check_reoffer(&o, false));
    v.push(
        V::new("approval-offer-006", "Re-offer at a later head")
            .ih("first", &o.to_bytes())
            .ih("reoffer", &re.to_bytes())
            .i("activation_challenge", false),
    );
    v.push(
        V::new(
            "approval-offer-007",
            "Re-offer carrying an ActivationChallenge",
        )
        .ih("first", &o.to_bytes())
        .ih("reoffer", &re.to_bytes())
        .i("activation_challenge", true)
        .reject("EnrollmentMismatch", re.check_reoffer(&o, true)),
    );
    let mut moved = re.clone();
    moved.approver_key_hash = Hash(det32("another-key"));
    v.push(
        V::new(
            "approval-offer-008",
            "Re-offer that also changes approver_key_hash",
        )
        .ih("first", &o.to_bytes())
        .ih("reoffer", &moved.to_bytes())
        .i("activation_challenge", false)
        .reject("EnrollmentMismatch", moved.check_reoffer(&o, false)),
    );
    v.push(
        V::new("approval-offer-009", "Re-offer at the same head")
            .ih("first", &o.to_bytes())
            .ih("reoffer", &o.to_bytes())
            .i("activation_challenge", false)
            .reject("EnrollmentMismatch", o.check_reoffer(&o, false)),
    );
    file("approval-offer", "06-lifecycle.md", "2.3", v)
}

/// What N types: `Ok` when the shown code matches its own.
fn typed(mine: &Sas, shown: &Sas) -> Result<(), arg_proto::Error> {
    if mine.matches(&shown.text()) {
        Ok(())
    } else {
        Err(arg_proto::Error::SasMismatch)
    }
}

fn sas() -> File {
    let lf = ListFx::new();
    let r = request_for(
        &lf,
        "new",
        EnrollmentPurpose::Enrollment,
        EnrollmentMode::Sas,
    );
    let o = offer_for(&lf, &r);
    let rh = r.request_hash();
    let nonce_n = det32("nonce-n");
    let commit = sas_commit(&rh, &nonce_n);
    let ctx = SasContext {
        request_hash: rh,
        commit,
        offer: o.clone(),
    };
    let run = |nonce_e: &[u8; 32]| ok("sas", Sas::derive(&nonce_n, nonce_e, &ctx));
    let base = |id_: &str, d: &str, nonce_e: &[u8; 32]| {
        V::new(id_, d)
            .ih("request_hash", &rh.0)
            .ih("nonce_n", &nonce_n)
            .ih("nonce_e", nonce_e)
            .ih("offer", &o.to_bytes())
            .mh("commit", &commit.0)
            .mh("sas_context", &ctx.to_bytes())
    };
    let nonce_e = det32("nonce-e");
    let s = run(&nonce_e);
    ok("sas-001", check_reveal(&commit, &rh, &nonce_n));
    let mut v = vec![
        base("sas-001", "Commitment, okm and digits", &nonce_e)
            .oh("okm", &s.okm)
            .o("value", u64s(u64::from(s.value)))
            .o("digits", s.text().as_str()),
    ];
    // The first nonce_e, in a stated order, whose okm has its top bit set.
    let (k, top) = (0..)
        .map(|k| (k, det32(&format!("nonce-e-top-{k}"))))
        .find(|(_, e)| run(e).okm[0] & 0x80 != 0)
        .expect("found");
    let t = run(&top);
    v.push(
        base(
            "sas-002",
            "An okm with its top bit set (read unsigned)",
            &top,
        )
        .i("search_index", u64s(k))
        .oh("okm", &t.okm)
        .o("value", u64s(u64::from(t.value)))
        .o("digits", t.text().as_str()),
    );
    let wrong = det32("nonce-n-wrong");
    v.push(
        base(
            "sas-003",
            "A reveal that does not open the commitment",
            &nonce_e,
        )
        .ih("revealed", &wrong)
        .reject("SasMismatch", check_reveal(&commit, &rh, &wrong)),
    );
    let mut r2 = r.clone();
    r2.request_id = id("another-run-request");
    let other_n = det32("nonce-n-another-run");
    let other_commit = sas_commit(&r2.request_hash(), &other_n);
    v.push(
        base(
            "sas-004",
            "Commitment and reveal of another run, replayed into this one",
            &nonce_e,
        )
        .ih("replayed_commit", &other_commit.0)
        .ih("replayed_nonce_n", &other_n)
        .reject("SasMismatch", check_reveal(&other_commit, &rh, &other_n)),
    );
    let swapped = ok("sas-005", Sas::derive(&nonce_e, &nonce_n, &ctx));
    assert_ne!(swapped.value, s.value);
    v.push(
        base(
            "sas-005",
            "Roles swapped (ikm nonce_e, salt nonce_n): the code shown does not match N's",
            &nonce_e,
        )
        .o("swapped_digits", swapped.text().as_str())
        .reject("SasMismatch", typed(&s, &swapped)),
    );
    file("sas", "06-lifecycle.md", "2.4", v)
}

fn handover() -> File {
    let mut lf = ListFx::new();
    let genesis = lf.list.head.clone();
    let r = request_for(
        &lf,
        "new",
        EnrollmentPurpose::Enrollment,
        EnrollmentMode::Sas,
    );
    lf.add("new", 0);
    let head = lf.list.head.clone();
    let vault = HeadRef {
        log_kind: LogKind::VaultLog,
        log_id: id("personal-vault"),
        seq: 4,
        entry_hash: Hash(det32("vault-head")),
    };
    let payload = |new_device_id| EnrollmentHandover {
        new_device_id,
        request_hash: r.request_hash(),
        rosters: Set::default(),
        vault_heads: Set::new(vec![vault.clone()]).expect("heads"),
        ak_wrap_deferred: false,
    };
    let expect = Expectation {
        suite: SUITE_S1,
        types: &[StatementType::EnrollmentHandover],
        log: None,
        genesis_key: None,
    };
    let approver = lf.devs[0].id;
    let check = |lf: &mut ListFx, p: EnrollmentHandover, observed: HeadRef| {
        let bytes = lf.sign_statement(
            0,
            StatementType::EnrollmentHandover,
            vec![observed],
            p.to_bytes(),
        );
        let Verdict::New(c) = verify(&bytes, &expect, &lf.state).expect("7.4") else {
            unreachable!()
        };
        let res = EnrollmentHandover::check(&c.statement.tbs, &r, &approver, &lf.list, &lf.state)
            .map(|(h, _)| h);
        (bytes, res)
    };
    let (bytes, res) = check(&mut lf, payload(r.device_id), head.clone());
    ok("enrollment-handover-001", res);
    let mut v = vec![
        V::new(
            "enrollment-handover-001",
            "Handover observing the head with add_device",
        )
        .ih("request", &r.to_bytes())
        .ih("device_list", &lf.entries.concat())
        .oh("payload", &payload(r.device_id).to_bytes())
        .oh("statement", &bytes),
    ];
    let (bytes, res) = check(&mut lf, payload(id("another-device")), head.clone());
    v.push(
        V::new("enrollment-handover-002", "Wrong new_device_id")
            .ih("request", &r.to_bytes())
            .ih("statement", &bytes)
            .reject("EnrollmentMismatch", res),
    );
    let (bytes, res) = check(&mut lf, payload(r.device_id), genesis);
    v.push(
        V::new(
            "enrollment-handover-003",
            "Observed head before add_device (the genesis)",
        )
        .ih("request", &r.to_bytes())
        .ih("statement", &bytes)
        .reject("EnrollmentMismatch", res),
    );
    file("enrollment-handover", "06-lifecycle.md", "2.5", v)
}
