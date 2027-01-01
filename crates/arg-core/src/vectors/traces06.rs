//! 06 section 6.3, item 9, deferred from M2 (M2-21 (g)): the lifecycle traces after sign-up,
//! which `lifecycle06` has: enrollment, revocation, kit recovery and account deletion. Admin
//! approval and designee recovery need rosters (M4).
//!
//! A trace follows one acting device. Every statement is checked by the product's own code; the
//! state after a step holds what the device has pinned by then, the server's view of the
//! recovery request, and the class of the device's session.

use arg_crypto::hash::{h, lh};
use arg_crypto::keys::SoftwareKeyPair;
use arg_crypto::reg;
use arg_proto::auth::SessionClass;
use arg_proto::envelope::{Expectation, HeadRef, MemoryState, Verdict, verify};
use arg_proto::keys::{KeyWrapPayload, RotationReason};
use arg_proto::lifecycle::{
    EnrollmentHandover, EnrollmentMode, EnrollmentPurpose, EnrollmentRequest, LifecycleTraceState,
    RecoveryCancel, RecoveryCancelReason, RecoveryHelloPath, RecoveryOpen, RecoveryPath,
    RecoveryPayload, RecoveryRequestState, RecoverySigner, kit_counter,
};
use arg_proto::logs::{
    ATTESTATION_MAX, DeviceListPayload, DeviceRecord, RemoveDeviceReason, evidence_hash,
};
use arg_proto::platform::ActivationRecord;
use arg_proto::registry::{KeyStorage, KeyUsage, SUITE_S1, StatementType};
use arg_proto::types::{Bytes, Id, Set};
use arg_proto::vaultlog::{Adoption, VaultSource};
use arg_proto::{Decode, Encode};
use serde_json::Value;

use super::adoption05::{VaultFx, replay};
use super::enroll06::{offer_for, request_for};
use super::generations01::{Dev, ListFx};
use super::lifecycle06::digest;
use super::recovery06::{candidate, check, hello_tbs, kit_statement, recovery_request, sign_hello};
use super::{CREATED_AT, DEPLOYMENT, File, V, det, det32, file, hex, id, ok, pk, tampered};
use crate::keys::kek_mp;

pub(super) fn files() -> Vec<File> {
    vec![
        enrollment(),
        revocation(),
        kit_recovery(),
        account_deletion(),
    ]
}

/// 24 hours, the wait of a kit recovery with password proof (06 section 3.8, step 7).
const WAIT_MS: u64 = 24 * 60 * 60 * 1000;
/// A step that adds no statement.
const NONE: &[Vec<u8>] = &[];

fn hexes(l: &[Vec<u8>]) -> Value {
    Value::Array(l.iter().map(|b| hex(b)).collect())
}

/// The state of one trace and what each step recorded.
struct Trace {
    state: LifecycleTraceState,
    steps: Vec<Value>,
    statements: Vec<Value>,
    states: Vec<Value>,
    digests: Vec<Value>,
}

/// No list, no vault, no request and no session.
fn nothing() -> LifecycleTraceState {
    LifecycleTraceState {
        subject_list: None,
        rosters: Set::default(),
        vault_heads: Set::default(),
        recovery_requests: Set::default(),
        session_class: 0,
    }
}

impl Trace {
    fn new() -> Self {
        Self {
            state: nothing(),
            steps: Vec::new(),
            statements: Vec::new(),
            states: Vec::new(),
            digests: Vec::new(),
        }
    }

    fn list(&mut self, lf: &ListFx) {
        self.state.subject_list = Some(lf.list.state().expect("state"));
    }

    fn vault(&mut self, log: &VaultFx) {
        self.state.vault_heads = Set::new(vec![log.head()]).expect("one head");
    }

    fn request(&mut self, r: &RecoveryRequestState) {
        self.state.recovery_requests = Set::new(vec![r.clone()]).expect("one request");
    }

    fn class(&mut self, class: SessionClass) {
        self.state.session_class = class.code();
    }

    /// Ends step `name`: what happened, the statements it added, and the state it leaves.
    fn step(&mut self, name: &str, what: &str, statements: &[Vec<u8>]) {
        let (state, d) = digest(&self.state);
        self.steps.push(Value::String(format!("{name}: {what}")));
        self.statements.push(hexes(statements));
        self.states.push(hex(&state));
        self.digests.push(hex(&d));
    }

    fn vector(self, id_: &str, d: &str, lf: &ListFx) -> V {
        V::new(id_, d)
            .ih("user_id", lf.user().as_bytes())
            .ih("anchor", &lf.anchor().0)
            .i("steps", Value::Array(self.steps))
            .i("statements", Value::Array(self.statements))
            .m("states", Value::Array(self.states))
            .o("state_digests", Value::Array(self.digests))
    }
}

/// An account with two devices, the second added by the first, and a personal vault that the
/// first created and the second wrote an item to.
fn account() -> (ListFx, VaultFx) {
    let mut lf = ListFx::new();
    let second = lf.add("device-b", 0);
    let mut log = VaultFx::new(&mut lf, 0, 1);
    log.item(&mut lf, second, 1, "item-a");
    (lf, log)
}

/// The statements of [`account`], in the order they were made.
fn account_statements(lf: &ListFx, log: &VaultFx) -> Vec<Vec<u8>> {
    [&lf.entries[..], &log.entries[..]].concat()
}

/// The vault's log, replayed from its bytes against the list, is what `source` lets the acting
/// device take (05 section 3.16).
fn check_vault(id_: &str, lf: &ListFx, log: &VaultFx, source: &VaultSource) {
    let (list, state, vault) = ok(
        id_,
        replay(&lf.anchor(), &lf.user(), &lf.entries, &log.entries),
    );
    let adoption = ok(id_, vault.adoption(source, &list, &state));
    assert_eq!(adoption, Adoption::Adopted, "{id_}");
}

/// Rule 6's changes of `bytes`, a statement of trace `id_`, each through `judge`.
fn negatives<T>(
    id_: &str,
    what: &str,
    bytes: &[u8],
    key: &SoftwareKeyPair,
    codes: &[(&str, &'static str)],
    judge: impl Fn(&[u8]) -> Result<T, crate::Error>,
) -> Vec<V> {
    tampered(bytes, key, codes)
        .into_iter()
        .map(|t| {
            let r = judge(&t.bytes);
            V::new(
                format!("{id_}-{}", t.name),
                format!("{what}, changed: {}", t.what),
            )
            .ih("statement", &t.bytes)
            .reject(t.code, r)
        })
        .collect()
}

/// The entry at the list's end, replaced by `bytes` and replayed.
fn last_entry(lf: &ListFx, before: usize, bytes: &[u8]) -> Result<(), crate::Error> {
    let mut entries = lf.entries[..before].to_vec();
    entries.push(bytes.to_vec());
    let mut state = MemoryState::default();
    crate::devlist::replay_from(&lf.anchor(), &lf.user(), &entries, &mut state).map(|_| ())
}

/// `u32` length, then `b` (00 section 4).
fn var(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u32).to_be_bytes()[..], b].concat()
}

/// A TPM device's evidence in its encoding (07 section 2.3). What a TPM or its vendor makes
/// (certificate, public areas, attests and their signatures) is a placeholder of stated bytes:
/// nothing before M6 reads it.
struct Evidence {
    certificate: Vec<u8>,
    ek_blind: [u8; 32],
    ek_commit: [u8; 32],
    /// `TPM2B_PUBLIC`: its size, then the public area.
    ak_public: Vec<u8>,
}

impl Evidence {
    fn of(user: &Id, device: &Id) -> Self {
        let certificate = det("ek-certificate", 96);
        let ek_blind = det32("ek-blind");
        // EkCommitInput (07 section 2.4).
        let input = [
            &user.as_bytes()[..],
            device.as_bytes(),
            &h(&certificate),
            &ek_blind,
        ]
        .concat();
        Self {
            ek_commit: lh(reg::HASH_EK_COMMITMENT, &input),
            certificate,
            ek_blind,
            ak_public: [&88u16.to_be_bytes()[..], &det("ak-public", 88)].concat(),
        }
    }

    /// `Encode(AttestationEvidence)`: a request's carries the endorsement key (`with_ek`), a
    /// device record's the activation.
    fn encode(
        &self,
        with_ek: bool,
        activation: Option<&ActivationRecord>,
    ) -> Bytes<ATTESTATION_MAX> {
        let mut out = Vec::new();
        out.extend(1u16.to_be_bytes()); // version
        out.extend(1u16.to_be_bytes()); // EvidenceKind tpm
        out.push(1); // properties_readable
        // Manufacturer "INTC"; 32 failures, one forgiven every 10 minutes, a day after a failed
        // lockout authorization; lockoutAuthSet.
        for p in [0x494e_5443u32, 32, 600, 86_400, 4] {
            out.extend(p.to_be_bytes());
        }
        out.push(1); // keys
        out.extend(1u16.to_be_bytes()); // ek_kind: P-256
        out.extend(self.ek_commit);
        if with_ek {
            out.push(1);
            out.extend(var(&det("ek-public", 90)));
            out.extend(var(&var(&self.certificate)));
            out.extend(self.ek_blind);
        } else {
            out.push(0);
        }
        out.extend(var(&self.ak_public));
        for key in ["sig", "enc"] {
            for (part, n) in [("public", 90), ("attest", 129), ("signature", 72)] {
                out.extend(var(&det(&format!("certify-{key}-{part}"), n)));
            }
        }
        match activation {
            Some(a) => {
                out.push(1);
                out.extend(a.to_bytes());
            }
            None => out.push(0),
        }
        Bytes::new(out).expect("under the maximum")
    }

    /// What E records once `n` has answered its challenge.
    fn activated(&self, n: &Dev, at: u64) -> ActivationRecord {
        // The TPM's name of the attestation key: SHA-256's algorithm id, then the digest.
        let mut ak_name = [0u8; 34];
        ak_name[1] = 0x0b;
        ak_name[2..].copy_from_slice(&h(&self.ak_public[2..]));
        ActivationRecord {
            ek_commit: self.ek_commit,
            ak_name,
            root_id: det32("tpm-root"),
            sig_key_hash: n.hash(),
            enc_key_hash: pk(&n.enc).key_hash(KeyUsage::DeviceEncryption),
            activated_at: at,
        }
    }
}

/// 3.4 in QR mode. N is the acting device, E the account's first one.
fn enrollment() -> File {
    const ID: &str = "trace-enrollment-001";
    let (mut lf, log) = account();
    let mut t = Trace::new();
    let e_hash = lf.devs[0].hash();

    let (n, _) = lf.device("new", e_hash);
    let evidence = Evidence::of(&lf.user(), &n.id);
    let r = EnrollmentRequest {
        key_storage: KeyStorage::Pcp,
        attestation: evidence.encode(true, None),
        ..request_for(
            &lf,
            "new",
            EnrollmentPurpose::Enrollment,
            EnrollmentMode::Qr,
        )
    };
    ok(ID, r.check(EnrollmentPurpose::Enrollment, &lf.list));
    t.class(SessionClass::PendingDevice);
    t.step(
        "request",
        "N has logged in as a new device, sent its request with its TPM evidence and shows the QR code",
        NONE,
    );

    let secret = det32("qr-secret");
    let first = offer_for(&lf, &r);
    let first_tag = ok(ID, first.tag(&secret));
    ok(ID, first.check_tag(&secret, &first_tag));
    ok(ID, first.check_for(&r));
    // N's record with its first possession, over the offer's head.
    let (_, stale) = lf.device("new", e_hash);
    let activation = evidence.activated(&n, CREATED_AT + 60_000);
    // What travels beside the entry (03 section 2.2): the entry names it by hash.
    let recorded = evidence.encode(false, Some(&activation));
    t.list(&lf);
    t.step(
        "offer",
        "E sends its offer with an ActivationChallenge; N checks the tag, replays the list from subject_anchor to subject_head, answers the challenge and signs its possession; E keeps the ActivationRecord",
        &lf.entries,
    );

    lf.add("between", 1);
    let again = offer_for(&lf, &r);
    let again_tag = ok(ID, again.tag(&secret));
    ok(ID, again.check_tag(&secret, &again_tag));
    ok(ID, again.check_for(&r));
    ok(ID, again.check_reoffer(&first, false));
    t.list(&lf);
    t.step(
        "re-offer",
        "The second device's add_device was stored first, so E's gets conflict. E offers again without a challenge; only subject_head changed. N replays to it and signs its possession again",
        &lf.entries[2..],
    );

    let old = DeviceListPayload::AddDevice {
        device: DeviceRecord {
            key_storage: KeyStorage::Pcp,
            attestation_hash: evidence_hash(&recorded),
            ..stale
        },
    };
    let stale_entry = lf.sign_entry(0, &old);
    let stale_result = lf.apply(&stale_entry);

    let (n, record) = lf.device("new", e_hash);
    lf.devs.push(n);
    let n = lf.devs.len() - 1;
    let added = DeviceListPayload::AddDevice {
        device: DeviceRecord {
            key_storage: KeyStorage::Pcp,
            attestation_hash: evidence_hash(&recorded),
            ..record
        },
    };
    let entry = lf.sign_entry(0, &added);
    ok(ID, lf.apply(&entry));
    let kek = lf.fx().kek();
    let wrap = lf.wrap(0, n, &kek, "enrollment-wrap");
    t.list(&lf);
    t.class(SessionClass::Full);
    t.step(
        "add-device",
        "E appends add_device with the new possession and the first ActivationRecord, then seals AK_1 for N; the server upgrades N's session to full",
        &[entry, wrap],
    );

    let handover = EnrollmentHandover {
        new_device_id: r.device_id,
        request_hash: r.request_hash(),
        rosters: Set::default(),
        vault_heads: Set::new(vec![log.head()]).expect("one head"),
        ak_wrap_deferred: false,
    };
    let head = lf.list.head.clone();
    let bytes = lf.sign_statement(
        0,
        StatementType::EnrollmentHandover,
        vec![head.clone()],
        handover.to_bytes(),
    );
    let expect = Expectation {
        suite: SUITE_S1,
        types: &[StatementType::EnrollmentHandover],
        log: None,
        genesis_key: None,
    };
    let approver = lf.devs[0].id;
    // 3.4.5, step 2.
    let judge = |b: &[u8]| -> Result<HeadRef, crate::Error> {
        let Verdict::New(c) = verify(b, &expect, &lf.state)? else {
            return Err(crate::Error::Internal);
        };
        let (_, head) =
            EnrollmentHandover::check(&c.statement.tbs, &r, &approver, &lf.list, &lf.state)?;
        Ok(head)
    };
    assert_eq!(ok(ID, judge(&bytes)), head);
    check_vault(ID, &lf, &log, &VaultSource::Pinned(log.head()));
    t.vault(&log);
    t.step(
        "handover",
        "N verifies E's handover, which observes the head with add_device, and pins the vault's head",
        std::slice::from_ref(&bytes),
    );

    let mut v = vec![
        t.vector(
            ID,
            "Enrollment by QR code with a re-offer after conflict that keeps the first activation. The TPM's own values in the evidence are placeholders: the trace shows where the ActivationRecord goes, not how evidence is checked (07)",
            &lf,
        )
        .ih("request", &r.to_bytes())
        .ih("qr_secret", &secret)
        .ih("offer", &first.to_bytes())
        .ih("offer_tag", &first_tag)
        .ih("activation_record", &activation.to_bytes())
        .ih("recorded_evidence", &recorded)
        .ih("reoffer", &again.to_bytes())
        .ih("reoffer_tag", &again_tag)
        .i("vault_log", hexes(&log.entries)),
        V::new(
            "trace-enrollment-first-possession",
            "Step add-device with the possession that N signed for the first offer: its prev is not the head it extends",
        )
        .ih("statement", &stale_entry)
        .reject("BadPossession", stale_result),
    ];
    v.extend(negatives(
        "trace-enrollment-handover",
        "The handover of step handover",
        &bytes,
        &lf.devs[0].sig,
        &[("statement_type", "Malformed")],
        judge,
    ));
    file("trace-enrollment", "06-lifecycle.md", "3.4", v)
}

/// 3.5 for a lost device, with 3.6 for the rotation. The acting device is R, the first one.
fn revocation() -> File {
    const ID: &str = "trace-revocation-001";
    let (mut lf, mut log) = account();
    let mut t = Trace::new();
    t.list(&lf);
    t.vault(&log);
    t.class(SessionClass::Full);
    t.step(
        "start",
        "R in a full session; T, which R added, has written an item",
        &account_statements(&lf, &log),
    );

    lf.remove(1, 0, RemoveDeviceReason::Lost);
    t.list(&lf);
    t.step(
        "removal",
        "R appends remove_device, reason lost; the server ends T's sessions and deletes the wraps to T",
        &lf.entries[2..],
    );

    log.fence(&mut lf, 0, 2);
    t.vault(&log);
    t.step(
        "fence",
        "R fences the vault: the notice names the list head with the removal",
        &log.entries[2..],
    );

    t.class(SessionClass::StagedConfirmation);
    t.step(
        "staged-login",
        "R registers the password again as a staged record and confirms it",
        NONE,
    );

    lf.generation(0, "revocation-ak-2", RotationReason::DeviceRemoved);
    let kek = kek_mp(&det("export-key-2", 64), &lf.user()).expect("KD-1");
    let wrap = lf.wrap(0, 0, &kek, "revocation-wrap");
    t.list(&lf);
    t.state.session_class = nothing().session_class;
    t.step(
        "commit",
        "In one transaction the server activates the staged record, deletes the old one and stores generation 2 with R's wrap; every session of the user ends",
        &[lf.entries[3].clone(), wrap.clone()],
    );

    t.class(SessionClass::Full);
    t.step("full-login", "R logs in with the new record", NONE);

    log.rotate(&mut lf, 0, 3);
    t.vault(&log);
    t.step(
        "rotation",
        "R rotates the vault key, sealed under AK_2 and naming the generation's head",
        &log.entries[3..],
    );
    check_vault(ID, &lf, &log, &VaultSource::Server { adopted: true });

    let mut v = vec![t.vector(
        ID,
        "Removal of a lost device by the device that stays: removal, fence, new generation with the re-registration, vault rotation",
        &lf,
    )];
    let expect = Expectation {
        suite: SUITE_S1,
        types: &[StatementType::KeyWrap],
        log: None,
        genesis_key: None,
    };
    // 01 section 2.7, before the wrap itself is known.
    let mut state = MemoryState::default();
    let (list, _) = ok(
        ID,
        crate::devlist::replay_from(&lf.anchor(), &lf.user(), &lf.entries, &mut state),
    );
    let judge = |b: &[u8]| -> Result<u32, crate::Error> {
        let Verdict::New(c) = verify(b, &expect, &state)? else {
            return Err(crate::Error::Internal);
        };
        let tbs = &c.statement.tbs;
        let body = KeyWrapPayload::from_bytes(&tbs.payload)?.body;
        Ok(list.check_ak_wrap(tbs, &body)?)
    };
    ok(ID, judge(&wrap));
    v.extend(negatives(
        "trace-revocation-wrap",
        "R's wrap of step commit",
        &wrap,
        &lf.devs[0].sig,
        &[("statement_type", "Malformed")],
        judge,
    ));
    file("trace-revocation", "06-lifecycle.md", "3.5", v)
}

/// What 3.8, steps 4 to 7, leave.
struct Opened {
    /// The request as the server sees it.
    request: RecoveryRequestState,
    /// `Encode(RecoveryHello)`.
    hello: Vec<u8>,
    /// `Encode(EnrollmentRequest)` of N.
    enrollment: Vec<u8>,
}

impl Opened {
    fn vector(&self, t: Trace, id_: &str, d: &str, lf: &ListFx) -> V {
        t.vector(id_, d, lf)
            .ih("recovery_hello", &self.hello)
            .ih("request", &self.enrollment)
    }
}

/// N's recovery session and the open, 3.8, steps 4 to 7.
fn open(id_: &str, lf: &mut ListFx, t: &mut Trace) -> Opened {
    let kit = lf.kit_signer().0;
    let hello = sign_hello(
        hello_tbs(lf, RecoveryHelloPath::Kit, "login-nonce"),
        &candidate(),
        Some(&kit),
    );
    if let Err(e) = hello.check(DEPLOYMENT, false, Some(&pk(&kit))) {
        panic!("{id_}: {e:?}");
    }
    t.class(SessionClass::Recovery);
    t.list(lf);
    t.step(
        "hello",
        "N opens a recovery session with the kit and replays the list from its genesis",
        &lf.entries,
    );
    let r = recovery_request(lf);
    let anchor = lf.anchor();
    let payload = RecoveryPayload::Open(RecoveryOpen {
        request_id: id("recovery-request"),
        subject_user_id: lf.user(),
        subject_anchor: anchor,
        path: RecoveryPath::Kit,
        device_request_hash: Some(r.request_hash()),
        org: None,
    });
    let at = kit_counter(None, None, CREATED_AT + 1_000_000);
    let bytes = kit_statement(lf, at, lf.list.head.clone(), &payload);
    let (c, signer, _) = ok(id_, check(lf, &bytes, &anchor));
    assert_eq!(signer, RecoverySigner::Kit);
    lf.state.accept(&c);
    let request = RecoveryRequestState {
        request_id: id("recovery-request"),
        open: c.statement_hash,
        subject_user_id: lf.user(),
        path: RecoveryPath::Kit.code(),
        end_time: at + WAIT_MS,
        status: 1,
    };
    t.request(&request);
    t.step(
        "open",
        "The kit signs the open for N's request; the server notifies the user's devices and sets the end time, 24 hours after the open because N has proved the password",
        std::slice::from_ref(&bytes),
    );
    Opened {
        request,
        hello: hello.to_bytes(),
        enrollment: r.to_bytes(),
    }
}

/// 3.8 and 3.10; and a recovery that a device cancels. The acting device is N.
fn kit_recovery() -> File {
    const ID: &str = "trace-kit-recovery-001";
    let (mut lf, mut log) = account();
    let mut t = Trace::new();
    let mut o = open(ID, &mut lf, &mut t);

    t.class(SessionClass::StagedConfirmation);
    t.step(
        "staged-login",
        "After the end time N stages a registration in a recovery session and confirms it",
        NONE,
    );

    let kit = lf.kit_signer();
    let before = lf.entries.len();
    let (reset, keys) = lf.reset("recovering", o.request.open);
    let entry = lf.sign_entry_by_kit_at(&kit, o.request.end_time + 60_000, &reset);
    ok(ID, lf.apply(&entry));
    let n = lf.adopt(keys).expect("N");
    let kek = kek_mp(&det("export-key-2", 64), &lf.user()).expect("KD-1");
    let wrap = lf.wrap(n, n, &kek, "recovery-wrap");
    o.request.status = 4;
    t.request(&o.request);
    t.list(&lf);
    t.class(SessionClass::Full);
    t.step(
        "commit",
        "In one transaction the server stores the reset and N's wrap of AK_2, activates the staged record, marks the request committed and upgrades the session to full; the reset removes every older device",
        &[entry.clone(), wrap],
    );

    let head = lf.list.head.seq;
    log.fence(&mut lf, n, head);
    t.vault(&log);
    t.step(
        "fence",
        "N takes the vault that the server lists (05 section 3.16, case 4) and fences it",
        &log.entries,
    );
    log.rotate(&mut lf, n, head);
    t.vault(&log);
    t.step(
        "rotation",
        "N rotates the vault key, sealed under AK_2",
        &log.entries[3..],
    );
    check_vault(ID, &lf, &log, &VaultSource::Reset);
    let mut v = vec![o.vector(
        t,
        ID,
        "Recovery with the kit on a new device, with password proof",
        &lf,
    )];
    v.extend(negatives(
        "trace-kit-recovery-reset",
        "The reset of step commit",
        &entry,
        &kit.0,
        &[],
        |b| last_entry(&lf, before, b),
    ));

    const CANCELLED: &str = "trace-kit-recovery-002";
    let (mut lf, _) = account();
    let mut t = Trace::new();
    let mut o = open(CANCELLED, &mut lf, &mut t);
    let cancel = RecoveryPayload::Cancel(RecoveryCancel {
        open: o.request.open,
        reason: RecoveryCancelReason::NotTheSubject,
    });
    let head = lf.list.head.clone();
    let bytes = lf.sign_statement(
        0,
        StatementType::RecoveryStatement,
        vec![head],
        cancel.to_bytes(),
    );
    let anchor = lf.anchor();
    let (_, signer, _) = ok(CANCELLED, check(&lf, &bytes, &anchor));
    assert_eq!(signer, RecoverySigner::Device(lf.devs[0].id));
    o.request.status = 2;
    t.request(&o.request);
    t.step(
        "cancel",
        "The user's first device cancels in its full session; the request is closed for good, and N's session can no longer commit",
        std::slice::from_ref(&bytes),
    );
    v.push(o.vector(
        t,
        CANCELLED,
        "Recovery with the kit, cancelled by a device of the user before the end time",
        &lf,
    ));
    v.extend(negatives(
        "trace-kit-recovery-cancel",
        "The cancel of step cancel",
        &bytes,
        &lf.devs[0].sig,
        &[("statement_type", "Malformed")],
        |b| Ok(check(&lf, b, &anchor)?),
    ));
    file("trace-kit-recovery", "06-lifecycle.md", "3.8", v)
}

/// 3.17 for an account with no organization, designation or request. The acting device is R.
fn account_deletion() -> File {
    const ID: &str = "trace-account-deletion-001";
    let (mut lf, log) = account();
    let mut t = Trace::new();
    t.list(&lf);
    t.vault(&log);
    t.class(SessionClass::Full);
    t.step(
        "start",
        "R in a full session, after offering an export",
        &account_statements(&lf, &log),
    );
    lf.remove(1, 0, RemoveDeviceReason::Retired);
    t.list(&lf);
    t.step(
        "removal",
        "R removes its other device; no generation or rotation follows",
        &lf.entries[2..],
    );
    t.state = nothing();
    t.step(
        "deletion",
        "R commits the deletion (step-up 0x0006); the server deletes the account and ends every session, and R wipes itself",
        NONE,
    );
    let mut v = vec![t.vector(ID, "Deletion of an account with two devices", &lf)];
    v.extend(negatives(
        "trace-account-deletion-removal",
        "The removal of step removal",
        &lf.entries[2],
        &lf.devs[0].sig,
        &[],
        |b| last_entry(&lf, 2, b),
    ));
    file("trace-account-deletion", "06-lifecycle.md", "3.17", v)
}
