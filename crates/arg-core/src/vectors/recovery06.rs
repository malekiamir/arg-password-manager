//! The recovery vectors of M2 WP7 (docs/m2/DESIGN.md section 8.1), each checked by the product's
//! own functions in `arg_proto::lifecycle`: 06 section 6.3 item 6 (`RecoveryHello`), item 7 for
//! the kit path (opens, cancels by device and kit, the kit counter, and the `Malformed` cases;
//! designee, handover and release cases need rosters and wait for M4), and 02 section 6.2 item 8
//! (the server's recovery-session decisions).

use arg_crypto::keys::SoftwareKeyPair;
use arg_crypto::reg;
use arg_proto::auth::{SignedRequestTbs, StepUpOperation};
use arg_proto::envelope::{
    Checked, Expectation, HeadRef, SignedStatement, StatementTbs, Verdict, verify,
};
use arg_proto::lifecycle::{
    ENROLLMENT_VERSION, EnrollmentMode, EnrollmentPurpose, EnrollmentRequest, RecoveryCallSession,
    RecoveryCancel, RecoveryCancelReason, RecoveryHello, RecoveryHelloPath, RecoveryHelloTbs,
    RecoveryOpen, RecoveryPath, RecoveryPayload, RecoverySigner, RosterPin, check_hello_nonce,
    check_recovery_call, check_recovery_statement, kit_counter, recovery_session_id,
};
use arg_proto::logs::RemoveDeviceReason;
use arg_proto::registry::{KeyStorage, KeyUsage, LogKind, SUITE_S1, StatementType};
use arg_proto::transport::{StepUp, request_digest};
use arg_proto::types::{Bytes, Hash, Set, Signature, Text};
use arg_proto::{Decode, Encode};
use serde_json::Value;

use super::generations01::ListFx;
use super::{CREATED_AT, DEPLOYMENT, File, V, det, det32, file, id, kp, pk, u64s};

pub(super) fn files() -> Vec<File> {
    vec![hello(), statements(), session()]
}

/// N's chip key in every vector here.
pub(super) fn candidate() -> SoftwareKeyPair {
    kp("recovering-sig")
}

fn with_u16(bytes: &[u8], at: usize, v: u16) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
    b
}

pub(super) fn hello_tbs(lf: &ListFx, path: RecoveryHelloPath, nonce: &str) -> RecoveryHelloTbs {
    RecoveryHelloTbs {
        suite: SUITE_S1,
        path,
        server_identity: Text::new(DEPLOYMENT.into()).expect("deployment"),
        user_id: lf.user(),
        device_id: id("recovering"),
        candidate_key: pk(&candidate()),
        kit_key_hash: (path == RecoveryHelloPath::Kit)
            .then(|| lf.fx().kit_sig_pk().key_hash(KeyUsage::KitSigning)),
        login_nonce: det32(nonce),
        created_at: CREATED_AT,
    }
}

/// Signs `tbs` with `device`, and with `kit` when given.
pub(super) fn sign_hello(
    tbs: RecoveryHelloTbs,
    device: &SoftwareKeyPair,
    kit: Option<&SoftwareKeyPair>,
) -> RecoveryHello {
    RecoveryHello::sign(tbs, |l, m| arg_crypto::ecdsa::sign(device, l, m), kit).expect("sign")
}

/// Item 6: both paths, a kit signature over another nonce, unlisted paths.
fn hello() -> File {
    let lf = ListFx::new();
    let kit_pk = lf.fx().kit_sig_pk();
    let kit = sign_hello(
        hello_tbs(&lf, RecoveryHelloPath::Kit, "login-nonce"),
        &candidate(),
        Some(&lf.fx().kit_sig),
    );
    kit.check(DEPLOYMENT, false, Some(&kit_pk))
        .expect("recovery-hello-001");
    let t = &kit.tbs;
    let bytes = kit.to_bytes();
    let mut v = vec![
        V::new(
            "recovery-hello-001",
            "Kit path, signed by DK_sig and RK_sig",
        )
        .i("server_identity", DEPLOYMENT)
        .ih("user_id", t.user_id.as_bytes())
        .ih("device_id", t.device_id.as_bytes())
        .ih("candidate_key", t.candidate_key.as_bytes())
        .ih("rk_sig_pk", kit_pk.as_bytes())
        .ih("login_nonce", &t.login_nonce)
        .i("created_at", u64s(t.created_at))
        .mh("tbs", &t.to_bytes())
        .oh("kit_key_hash", &kit_pk.key_hash(KeyUsage::KitSigning).0)
        .oh("device_signature", &kit.device_signature.0)
        .oh(
            "kit_signature",
            &kit.kit_signature.as_ref().expect("kit path").0,
        )
        .oh("encoding", &bytes),
    ];
    let designee = sign_hello(
        hello_tbs(&lf, RecoveryHelloPath::Designee, "login-nonce"),
        &candidate(),
        None,
    );
    designee
        .check(DEPLOYMENT, false, None)
        .expect("recovery-hello-002");
    v.push(
        V::new(
            "recovery-hello-002",
            "Designee path: no kit_key_hash, no kit_signature",
        )
        .mh("tbs", &designee.tbs.to_bytes())
        .oh("device_signature", &designee.device_signature.0)
        .oh("encoding", &designee.to_bytes()),
    );
    let other = sign_hello(
        hello_tbs(&lf, RecoveryHelloPath::Kit, "another-login-nonce"),
        &candidate(),
        Some(&lf.fx().kit_sig),
    );
    let mut swapped = kit.clone();
    swapped.kit_signature = other.kit_signature;
    v.push(
        V::new(
            "recovery-hello-003",
            "kit_signature made over another login_nonce (H2)",
        )
        .ih("rk_sig_pk", kit_pk.as_bytes())
        .ih("encoding", &swapped.to_bytes())
        .reject_code("Integrity", swapped.check(DEPLOYMENT, false, Some(&kit_pk))),
    );
    // Offsets: suite 0..2, path 2..4.
    for (n, (val, d)) in [(3u16, "Unlisted path 0x0003"), (0, "Unlisted path 0x0000")]
        .into_iter()
        .enumerate()
    {
        let b = with_u16(&bytes, 2, val);
        v.push(
            V::new(format!("recovery-hello-{:03}", n + 4), d)
                .ih("encoding", &b)
                .reject("Malformed", RecoveryHello::from_bytes(&b)),
        );
    }
    let mut both = hello_tbs(&lf, RecoveryHelloPath::Designee, "login-nonce");
    both.kit_key_hash = Some(kit_pk.key_hash(KeyUsage::KitSigning));
    let both = sign_hello(both, &candidate(), Some(&lf.fx().kit_sig));
    v.push(
        V::new(
            "recovery-hello-006",
            "Designee path carrying the kit fields (H1)",
        )
        .ih("encoding", &both.to_bytes())
        .reject_code("Integrity", both.check(DEPLOYMENT, false, Some(&kit_pk))),
    );
    file("recovery-hello", "06-lifecycle.md", "2.6", v)
}

/// N's recovery `EnrollmentRequest` in `lf`'s account (06 section 2.2, purpose 2, mode none).
pub(super) fn recovery_request(lf: &ListFx) -> EnrollmentRequest {
    EnrollmentRequest {
        version: ENROLLMENT_VERSION,
        purpose: EnrollmentPurpose::Recovery,
        mode: EnrollmentMode::None,
        user_id: lf.user(),
        request_id: id("recovering-request"),
        device_id: id("recovering"),
        sig_pk: pk(&candidate()),
        enc_pk: pk(&kp("recovering-enc")),
        key_storage: KeyStorage::SecureEnclave,
        attestation: Bytes::new(Vec::new()).expect("empty"),
    }
}

/// A recovery statement signed by the genesis kit with `counter`, created at `counter`.
pub(super) fn kit_statement(
    lf: &ListFx,
    counter: u64,
    observed: HeadRef,
    payload: &RecoveryPayload,
) -> Vec<u8> {
    let fx = lf.fx();
    let tbs = StatementTbs {
        suite: SUITE_S1,
        statement_type: StatementType::RecoveryStatement.code(),
        signer_user_id: lf.user(),
        signer_device_id: fx.slot_id,
        signer_key_hash: fx.kit_sig_pk().key_hash(KeyUsage::KitSigning),
        signer_counter: counter,
        created_at: counter,
        chain: None,
        observed_heads: Set::new(vec![observed]).expect("observed"),
        payload: Bytes::new(payload.to_bytes()).expect("payload"),
    };
    SignedStatement::sign(tbs, |l, m| arg_crypto::ecdsa::sign(&fx.kit_sig, l, m))
        .expect("sign")
        .to_bytes()
}

const EXPECT: Expectation<'static> = Expectation {
    suite: SUITE_S1,
    types: &[StatementType::RecoveryStatement],
    log: None,
    genesis_key: None,
};

/// 00 section 7.4 steps 1 to 8, then 06 section 2.9's rows for type `0x000A`.
pub(super) fn check(
    lf: &ListFx,
    bytes: &[u8],
    anchor: &Hash,
) -> Result<(Box<Checked>, RecoverySigner, RecoveryPayload), arg_proto::Error> {
    let Verdict::New(c) = verify(bytes, &EXPECT, &lf.state)? else {
        return Err(arg_proto::Error::Malformed);
    };
    let (s, p) = check_recovery_statement(&c, &lf.list, anchor)?;
    Ok((c, s, p))
}

fn opt(c: Option<u64>) -> Value {
    c.map_or(Value::Null, u64s)
}

/// Item 7, kit path.
fn statements() -> File {
    let mut lf = ListFx::new();
    lf.list.register_signers(&mut lf.state);
    let anchor = lf.list.head.entry_hash;
    let old = lf.add("second", 0);
    let old_head = lf.list.head.clone();
    lf.remove(old, 0, RemoveDeviceReason::Lost);
    let head = lf.list.head.clone();
    let r = recovery_request(&lf);
    let open = |subject_user_id, subject_anchor, org: Option<RosterPin>| {
        RecoveryPayload::Open(RecoveryOpen {
            request_id: id("recovery-request"),
            subject_user_id,
            subject_anchor,
            path: RecoveryPath::Kit,
            device_request_hash: Some(r.request_hash()),
            org,
        })
    };
    let open_payload = open(lf.user(), anchor, None);
    let c1 = kit_counter(None, None, CREATED_AT + 100);
    let open_bytes = kit_statement(&lf, c1, head.clone(), &open_payload);
    let (c, signer, _) = check(&lf, &open_bytes, &anchor).expect("recovery-statements-001");
    assert_eq!(signer, RecoverySigner::Kit);
    let open_hash = c.statement_hash;
    lf.state.accept(&c);
    let mut v = vec![
        V::new(
            "recovery-statements-001",
            "Kit open naming N's request, after a device removal",
        )
        .ih("device_list", &lf.entries.concat())
        .ih("request", &r.to_bytes())
        .ih("subject_anchor", &anchor.0)
        .oh("payload", &open_payload.to_bytes())
        .oh("statement", &open_bytes)
        .oh("open_hash", &open_hash.0),
    ];
    let cancel = |reason| {
        RecoveryPayload::Cancel(RecoveryCancel {
            open: open_hash,
            reason,
        })
    };
    let p = cancel(RecoveryCancelReason::NotTheSubject);
    let bytes = lf.sign_statement(
        0,
        StatementType::RecoveryStatement,
        vec![head.clone()],
        p.to_bytes(),
    );
    let (_, signer, _) = check(&lf, &bytes, &anchor).expect("recovery-statements-002");
    assert_eq!(signer, RecoverySigner::Device(lf.devs[0].id));
    v.push(
        V::new(
            "recovery-statements-002",
            "Cancel by an active device of U (accepted in that device's full session)",
        )
        .oh("payload", &p.to_bytes())
        .oh("statement", &bytes),
    );
    let p = cancel(RecoveryCancelReason::Resolved);
    let c2 = kit_counter(None, Some(c1), CREATED_AT + 100);
    let bytes = kit_statement(&lf, c2, head.clone(), &p);
    let (_, signer, _) = check(&lf, &bytes, &anchor).expect("recovery-statements-003");
    assert_eq!(signer, RecoverySigner::Kit);
    v.push(
        V::new("recovery-statements-003", "Cancel by the kit")
            .i("signer_counter", u64s(c2))
            .oh("payload", &p.to_bytes())
            .oh("statement", &bytes),
    );
    let t = CREATED_AT;
    for (n, (c_list, c_seen, created_at, d)) in [
        (None, None, t, "No kit statement yet: created_at"),
        (
            Some(t + 50),
            Some(t + 7),
            t,
            "The list's highest counter dominates",
        ),
        (
            Some(5),
            Some(t + 200),
            t,
            "The highest listed recovery statement dominates",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        v.push(
            V::new(format!("recovery-statements-{:03}", n + 4), d)
                .i("c_list", opt(c_list))
                .i("c_seen", opt(c_seen))
                .i("created_at", u64s(created_at))
                .o(
                    "signer_counter",
                    u64s(kit_counter(c_list, c_seen, created_at)),
                ),
        );
    }
    let bytes = lf.sign_statement(
        0,
        StatementType::RecoveryStatement,
        vec![head.clone()],
        open_payload.to_bytes(),
    );
    v.push(
        V::new(
            "recovery-statements-007",
            "Kit-path open signed by a device",
        )
        .ih("statement", &bytes)
        .reject("Unauthorized", check(&lf, &bytes, &anchor)),
    );
    let p = cancel(RecoveryCancelReason::NotTheSubject);
    let bytes = lf.sign_statement(
        old,
        StatementType::RecoveryStatement,
        vec![old_head],
        p.to_bytes(),
    );
    v.push(
        V::new(
            "recovery-statements-008",
            "Cancel by a removed device naming the head before its removal",
        )
        .ih("statement", &bytes)
        .reject("Unauthorized", check(&lf, &bytes, &anchor)),
    );
    for (n, (p, d)) in [
        (
            open(lf.user(), Hash(det32("another-anchor")), None),
            "Open naming another subject_anchor",
        ),
        (
            open(id("another-user"), anchor, None),
            "Open naming another subject_user_id",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let bytes = kit_statement(&lf, c2 + 1 + n as u64, head.clone(), &p);
        v.push(
            V::new(format!("recovery-statements-{:03}", n + 9), d)
                .ih("statement", &bytes)
                .reject("EnrollmentMismatch", check(&lf, &bytes, &anchor)),
        );
    }
    let pin = RosterPin {
        org_id: id("org"),
        roster_anchor: Hash(det32("roster-anchor")),
        roster_head: HeadRef {
            log_kind: LogKind::Roster,
            log_id: id("org"),
            seq: 3,
            entry_hash: Hash(det32("roster-head")),
        },
    };
    let p = open(lf.user(), anchor, Some(pin));
    let bytes = kit_statement(&lf, c2 + 3, head.clone(), &p);
    v.push(
        V::new("recovery-statements-011", "Kit-path open carrying an org")
            .ih("statement", &bytes)
            .reject("Malformed", check(&lf, &bytes, &anchor)),
    );
    // RecoveryOpen ends with path (2), device_request_hash (1 + 32) and org (1).
    let b = open_payload.to_bytes();
    let path_at = b.len() - 36;
    // RecoveryCancel: action (2), open (32), reason (2).
    let cb = cancel(RecoveryCancelReason::Other).to_bytes();
    for (n, (b, d)) in [
        (
            with_u16(&b, path_at, 4),
            "Unlisted RecoveryOpen.path 0x0004",
        ),
        (
            with_u16(&cb, 34, 4),
            "Unlisted RecoveryCancel.reason 0x0004",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        v.push(
            V::new(format!("recovery-statements-{:03}", n + 12), d)
                .ih("payload", &b)
                .reject("Malformed", RecoveryPayload::from_bytes(&b)),
        );
    }
    file("recovery-statements", "06-lifecycle.md", "2.7", v)
}

/// Item 8: H1's nonce rule, H2's key checks, and the rules for requests.
fn session() -> File {
    let lf = ListFx::new();
    let user = lf.user();
    let kit_pk = lf.fx().kit_sig_pk();
    let tbs = hello_tbs(&lf, RecoveryHelloPath::Kit, "login-nonce");
    let mut v = Vec::new();
    for (n, (issued, d)) in [
        (Some(user), "login_nonce issued for user_id, unused"),
        (None, "login_nonce unknown, used or expired"),
        (
            Some(id("another-user")),
            "login_nonce issued for another account",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let res = check_hello_nonce(issued.as_ref(), &tbs);
        let x = V::new(format!("recovery-session-{:03}", n + 1), d)
            .i(
                "issued_for",
                issued.map_or(Value::Null, |i| super::hex(i.as_bytes())),
            )
            .ih("user_id", user.as_bytes())
            .ih("login_nonce", &tbs.login_nonce);
        v.push(if n == 0 {
            res.expect("recovery-session-001");
            x.o(
                "session_id",
                super::hex(&recovery_session_id(&tbs.login_nonce)),
            )
        } else {
            x.reject_code("Integrity", res)
        });
    }
    let listed = &lf.devs[0].sig;
    let mut t = hello_tbs(&lf, RecoveryHelloPath::Kit, "login-nonce");
    t.candidate_key = pk(listed);
    let h = sign_hello(t, listed, Some(&lf.fx().kit_sig));
    v.push(
        V::new(
            "recovery-session-004",
            "candidate_key is in a device list (H2)",
        )
        .ih("encoding", &h.to_bytes())
        .i("candidate_listed", true)
        .ih("rk_sig_pk", kit_pk.as_bytes())
        .reject_code("Integrity", h.check(DEPLOYMENT, true, Some(&kit_pk))),
    );
    let stale = kp("replaced-kit-sig");
    let mut t = hello_tbs(&lf, RecoveryHelloPath::Kit, "login-nonce");
    t.kit_key_hash = Some(pk(&stale).key_hash(KeyUsage::KitSigning));
    let h = sign_hello(t, &candidate(), Some(&stale));
    v.push(
        V::new(
            "recovery-session-005",
            "kit_key_hash of a kit that is not the active one (H2)",
        )
        .ih("encoding", &h.to_bytes())
        .ih("rk_sig_pk", kit_pk.as_bytes())
        .reject_code("Integrity", h.check(DEPLOYMENT, false, Some(&kit_pk))),
    );
    let h = sign_hello(tbs.clone(), &candidate(), Some(&lf.fx().kit_sig));
    v.push(
        V::new(
            "recovery-session-006",
            "Kit path for an account with no device list (H2)",
        )
        .ih("encoding", &h.to_bytes())
        .reject_code("Integrity", h.check(DEPLOYMENT, false, None)),
    );
    // Requests.
    let s = RecoveryCallSession {
        session_id: recovery_session_id(&tbs.login_nonce),
        user_id: user,
        device_id: tbs.device_id,
        candidate_key: tbs.candidate_key,
    };
    let body = det("open-body", 48);
    let digest = request_digest("POST", "/v1/recovery/open", &body).expect("digest");
    let call = |op, session_id, signer: &SoftwareKeyPair| {
        let t = SignedRequestTbs {
            suite: SUITE_S1,
            server_identity: Text::new(DEPLOYMENT.into()).expect("deployment"),
            user_id: user,
            device_id: s.device_id,
            device_key_hash: s.candidate_key.key_hash(KeyUsage::DeviceSigning),
            session_id,
            request_nonce: det32("request-nonce"),
            operation: op,
            request_digest: digest,
            created_at: CREATED_AT,
        };
        let sig = arg_crypto::ecdsa::sign(signer, reg::SIG_REQUEST, &t.to_bytes()).expect("sign");
        StepUp {
            tbs: t,
            signature: Signature(sig),
        }
    };
    let good = call(StepUpOperation::RecoveryCall, s.session_id, &candidate());
    check_recovery_call(&good, DEPLOYMENT, &s, &digest, true).expect("recovery-session-007");
    v.push(
        V::new(
            "recovery-session-007",
            "Recovery call (0x0007) over a fresh nonce, signed by candidate_key",
        )
        .ih("session_id", &s.session_id)
        .ih("candidate_key", s.candidate_key.as_bytes())
        .i("method", "POST")
        .i("target", "/v1/recovery/open")
        .ih("body", &body)
        .i("nonce_fresh", true)
        .mh("request_digest", &digest)
        .oh("step_up", &good.to_bytes()),
    );
    let base = |n: u32, d: &str, up: &StepUp, fresh: bool| {
        V::new(format!("recovery-session-{n:03}"), d)
            .ih("session_id", &s.session_id)
            .ih("candidate_key", s.candidate_key.as_bytes())
            .ih("request_digest", &digest)
            .i("nonce_fresh", fresh)
            .ih("step_up", &up.to_bytes())
            .reject_code(
                "Integrity",
                check_recovery_call(up, DEPLOYMENT, &s, &digest, fresh),
            )
    };
    v.push(base(8, "The same nonce again (already used)", &good, false));
    let other_op = call(StepUpOperation::CommitRecovery, s.session_id, &candidate());
    v.push(base(
        9,
        "Operation 0x0008 in a recovery session",
        &other_op,
        true,
    ));
    let other_session = call(
        StepUpOperation::RecoveryCall,
        recovery_session_id(&det32("another-login-nonce")),
        &candidate(),
    );
    v.push(base(
        10,
        "session_id of another session",
        &other_session,
        true,
    ));
    let other_key = call(
        StepUpOperation::RecoveryCall,
        s.session_id,
        &kp("another-sig"),
    );
    v.push(base(
        11,
        "Signed by a key other than candidate_key",
        &other_key,
        true,
    ));
    let mut moved = good.clone();
    moved.tbs.request_digest =
        request_digest("POST", "/v1/recovery/cancel", &body).expect("digest");
    v.push(base(12, "request_digest of another target", &moved, true));
    file("recovery-session", "02-auth-unlock.md", "3.13", v)
}
