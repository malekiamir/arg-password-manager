//! 03 section 6.3, items 3 (`device-list-replay`) and 10 (`fork-evidence`, `fingerprint`,
//! `rollback`), deferred from M2 (M2-21 (g)). A reset signed by a designee needs rosters
//! (item 4, M4).

use arg_crypto::{hash, reg};
use arg_proto::Encode;
use arg_proto::envelope::{
    ChainLink, HeadRef, MemoryState, SignedStatement, StatementTbs, check_pinned_head,
};
use arg_proto::keys::RotationReason;
use arg_proto::logs::{
    DesignationAction, DeviceListPayload, FingerprintInput, FingerprintKind, ForkEvidence,
    ForkKind, RemoveDeviceReason, fingerprint_text,
};
use arg_proto::registry::{KeyUsage, LogKind, SUITE_S1, StatementType};
use arg_proto::types::{Bytes, Hash, Id, Signature};
use serde_json::Value;

use super::generations01::ListFx;
use super::{File, Tampered, V, decode, det32, file, hex, id, ok, pk, tampered};

const SPEC: &str = "03-logs.md";

pub(super) fn files() -> Vec<File> {
    vec![
        device_list_replay(),
        fork_evidence(),
        fingerprint(),
        rollback(),
    ]
}

fn hexes(list: &[Vec<u8>]) -> Value {
    Value::Array(list.iter().map(|b| hex(b)).collect())
}

/// The `reject` vectors of device-list-replay.json. Each is the entry after the first `after`
/// entries of device-list-replay-001.
struct Refused(Vec<V>);

impl Refused {
    fn entry(&mut self, lf: &mut ListFx, name: &str, d: &str, code: &str, entry: Vec<u8>) {
        let after = lf.entries.len();
        let r = lf.apply(&entry);
        self.0.push(
            V::new(format!("device-list-replay-{name}"), d)
                .i("after", after)
                .ih("entry", &entry)
                .reject(code, r),
        );
    }

    fn by(
        &mut self,
        lf: &mut ListFx,
        (name, d, code): (&str, &str, &str),
        signer: usize,
        payload: &DeviceListPayload,
    ) {
        let entry = lf.sign_entry(signer, payload);
        self.entry(lf, name, d, code, entry);
    }
}

fn activate(lf: &ListFx, of: usize, tag: &str) -> DeviceListPayload {
    DeviceListPayload::DeviceActivation {
        device_id: lf.devs[of].id,
        activation: Bytes::new(lf.activation(of, tag).to_bytes()).expect("170 bytes"),
    }
}

/// Item 3. A is the genesis device, B `id("device-b")`, C `id("device-c")`; the designee is
/// `id("user-2")` in organization `id("org")`; D `id("device-d")` recovers with the second kit.
fn device_list_replay() -> File {
    use DesignationAction::{Add, Remove};
    use RotationReason as R;
    const A: usize = 0;
    let mut lf = ListFx::new();
    let mut no = Refused(Vec::new());
    let remove = |lf: &ListFx, of: usize, reason| DeviceListPayload::RemoveDevice {
        device_id: lf.devs[of].id,
        reason,
    };
    let last = remove(&lf, A, RemoveDeviceReason::Retired);
    no.by(
        &mut lf,
        (
            "last-device",
            "A removes itself while it is the only active device",
            "LastDevice",
        ),
        A,
        &last,
    );

    // 1: add_device B by A, and what else could stand there.
    let a_hash = lf.devs[A].hash();
    let (_, b_record) = lf.device("device-b", a_hash);
    let add_b = DeviceListPayload::AddDevice {
        device: b_record.clone(),
    };
    let entry = lf.sign_entry(A, &add_b);
    let (kit, slot) = lf.kit_signer();
    for Tampered {
        name,
        what,
        bytes,
        code,
    } in tampered(&entry, &lf.devs[A].sig, &[])
    {
        let d = format!("The add_device entry of device B: {what}");
        no.entry(&mut lf, name, &d, code, bytes);
    }
    let kit_hash = pk(&kit).key_hash(KeyUsage::KitSigning);
    let by_kit = DeviceListPayload::AddDevice {
        device: lf.device("device-b", kit_hash).1,
    };
    let e = lf.sign_entry_by_kit(&(kit, slot), &by_kit);
    no.entry(
        &mut lf,
        "kit-adds-device",
        "add_device signed by the active Recovery Kit, which signs only recovery_reset",
        "Unauthorized",
        e,
    );
    let with = |change: &dyn Fn(&mut arg_proto::logs::DeviceRecord)| {
        let mut device = b_record.clone();
        change(&mut device);
        DeviceListPayload::AddDevice { device }
    };
    let first = lf.devs[A].id;
    let first_enc = pk(&lf.devs[A].enc);
    let lifted = lf.device("device-b", Hash(det32("other-hash"))).1;
    for (name, d, code, p) in [
        (
            "reused-id",
            "add_device with the first device's id",
            "Duplicate",
            with(&|r| r.device_id = first),
        ),
        (
            "reused-key",
            "add_device whose enc_pk is the first device's",
            "Duplicate",
            with(&|r| r.enc_pk = first_enc),
        ),
        (
            "possession-introducer",
            "add_device whose possession names another introducer",
            "BadPossession",
            with(&|r| r.possession = lifted.possession),
        ),
        (
            "possession-high-s",
            "add_device whose possession is its high-S variant",
            "BadSignature",
            with(&|r| r.possession = Signature(arg_crypto::ecdsa::high_s_variant(&r.possession.0))),
        ),
    ] {
        no.by(&mut lf, (name, d, code), A, &p);
    }
    // The payload is signed as bytes: the entry type (2), the id (16), then sig_pk.
    let mut tbs = lf.entry_tbs(A, &add_b);
    let mut payload = add_b.to_bytes();
    payload[18] = 0x02;
    tbs.payload = Bytes::new(payload).expect("payload");
    let e = lf.sign(A, tbs);
    no.entry(
        &mut lf,
        "compressed-key",
        "add_device whose sig_pk has first byte 0x02, signed",
        "Malformed",
        e,
    );
    type Case<'a> = (&'a str, &'a str, fn(&mut ChainLink));
    let links: [Case<'_>; 3] = [
        ("other-list", "An entry of another user's list", |l| {
            l.log_id = id("user-2")
        }),
        ("gap", "seq one too high", |l| l.seq += 1),
        ("prev", "prev is not the head's entry hash", |l| {
            l.prev = Hash(det32("other-head"))
        }),
    ];
    for (name, d, change) in links {
        let mut tbs = lf.entry_tbs(A, &add_b);
        change(tbs.chain.as_mut().expect("chain"));
        let e = lf.sign(A, tbs);
        no.entry(&mut lf, name, d, "ChainMismatch", e);
    }
    let b = lf.add("device-b", A);

    // 2: add_device C by B.
    let mut tbs = lf.entry_tbs(A, &add_b);
    tbs.signer_counter = 1;
    let e = lf.sign(A, tbs);
    no.entry(
        &mut lf,
        "equivocation",
        "An entry under the counter that A used for the genesis",
        "Equivocation",
        e,
    );
    let c = lf.add("device-c", b);
    let p = remove(&lf, b, RemoveDeviceReason::Other);
    let mut tbs = lf.entry_tbs(A, &p);
    let link = tbs.chain.as_mut().expect("chain");
    (link.seq, link.prev) = (2, lf.head_at(1).entry_hash);
    let e = lf.sign(A, tbs);
    no.entry(
        &mut lf,
        "fork",
        "Another entry at seq 2, which this verifier already holds",
        "Fork",
        e,
    );

    // 3 and 4: device_activation of B, by A and then by C.
    let of_b = |lf: &ListFx, bytes: Vec<u8>| DeviceListPayload::DeviceActivation {
        device_id: lf.devs[b].id,
        activation: Bytes::new(bytes).expect("activation"),
    };
    let good = lf.activation(b, "activation-1");
    let p = of_b(&lf, good.to_bytes());
    no.by(
        &mut lf,
        (
            "activation-by-itself",
            "device_activation signed by the device it names",
            "Unauthorized",
        ),
        b,
        &p,
    );
    let mut sig = good.clone();
    sig.sig_key_hash = lf.devs[c].hash();
    let mut enc = good.clone();
    enc.enc_key_hash = pk(&lf.devs[c].enc).key_hash(KeyUsage::DeviceEncryption);
    let long = [good.to_bytes(), vec![0]].concat();
    for (name, d, code, bytes) in [
        (
            "activation-sig-key",
            "device_activation whose record names device C's signing key",
            "InvalidTransition",
            sig.to_bytes(),
        ),
        (
            "activation-enc-key",
            "device_activation whose record names device C's encryption key",
            "InvalidTransition",
            enc.to_bytes(),
        ),
        (
            "activation-169",
            "device_activation whose activation is 169 bytes",
            "Malformed",
            good.to_bytes()[..169].to_vec(),
        ),
        (
            "activation-171",
            "device_activation whose activation is 171 bytes",
            "Malformed",
            long,
        ),
    ] {
        let p = of_b(&lf, bytes);
        no.by(&mut lf, (name, d, code), A, &p);
    }
    ok("device-list-replay-001", lf.append(A, p));
    let p = activate(&lf, b, "activation-2");
    ok("device-list-replay-001", lf.append(c, p));

    // 5: recovery_designation, add.
    let designee = id("user-2");
    let user = lf.user();
    let p = lf.designation(Remove, designee);
    no.by(
        &mut lf,
        (
            "designation-remove-unknown",
            "Removal of a designation that was never made",
            "InvalidTransition",
        ),
        A,
        &p,
    );
    let p = lf.designation(Add, user);
    no.by(
        &mut lf,
        (
            "designation-self",
            "A designation naming the list's own user",
            "InvalidTransition",
        ),
        A,
        &p,
    );
    let p = lf.designation(Add, designee);
    ok("device-list-replay-001", lf.append(A, p.clone()));
    no.by(
        &mut lf,
        (
            "designation-twice",
            "A second designation of the same user in the same organization",
            "InvalidTransition",
        ),
        A,
        &p,
    );
    let mut p = lf.designation(Remove, designee);
    if let DeviceListPayload::RecoveryDesignation {
        designee_anchor, ..
    } = &mut p
    {
        *designee_anchor = Hash(det32("other-anchor"));
    }
    no.by(
        &mut lf,
        (
            "designation-remove-other",
            "Removal naming another anchor than the active designation's",
            "InvalidTransition",
        ),
        A,
        &p,
    );

    // 6: account_key_generation.
    let kit = lf.kit();
    let (record, _, _) = lf.record("replay-ak-2", R::RegistrationChanged, &kit);
    let generation = |change: &dyn Fn(&mut arg_proto::keys::AccountKeyGeneration)| {
        let mut record = record.clone();
        change(&mut record);
        DeviceListPayload::AccountKeyGeneration { record }
    };
    let three = std::num::NonZeroU32::new(3).expect("3");
    for (name, d, code, p) in [
        (
            "generation-gap",
            "Generation 3 after generation 1",
            "GenerationOutOfOrder",
            generation(&|r| r.generation = three),
        ),
        (
            "generation-reason",
            "account_key_generation with reason recovered, which only recovery_reset accepts",
            "InvalidTransition",
            generation(&|r| r.reason = R::Recovered),
        ),
        (
            "generation-reason-kit",
            "account_key_generation with reason recovery_kit_replaced",
            "InvalidTransition",
            generation(&|r| r.reason = R::RecoveryKitReplaced),
        ),
    ] {
        no.by(&mut lf, (name, d, code), b, &p);
    }
    lf.generation(b, "replay-ak-2", R::RegistrationChanged);

    // 7: remove_device C.
    lf.remove(c, A, RemoveDeviceReason::Retired);
    let p = remove(&lf, b, RemoveDeviceReason::Lost);
    no.by(
        &mut lf,
        (
            "removed-signer",
            "remove_device signed by C, which the list has removed",
            "Unauthorized",
        ),
        c,
        &p,
    );
    let p = remove(&lf, c, RemoveDeviceReason::Lost);
    no.by(
        &mut lf,
        (
            "remove-twice",
            "remove_device naming C again",
            "InvalidTransition",
        ),
        A,
        &p,
    );
    let p = activate(&lf, c, "activation-3");
    no.by(
        &mut lf,
        (
            "activation-removed",
            "device_activation of C, which the list has removed",
            "InvalidTransition",
        ),
        A,
        &p,
    );
    let p = DeviceListPayload::AddDevice {
        device: lf.device("device-c", a_hash).1,
    };
    no.by(
        &mut lf,
        (
            "re-added",
            "add_device with the id and keys of C, which the list has removed",
            "Duplicate",
        ),
        A,
        &p,
    );

    // 8 to 10: the covering generation, the designation's removal, and its generation.
    lf.generation(A, "replay-ak-3", R::DeviceRemoved);
    let p = lf.designation(Remove, designee);
    ok("device-list-replay-001", lf.append(b, p));
    lf.generation(A, "replay-ak-4", R::DesigneeRemoved);

    // 11: replace_recovery_kit.
    let old_kit = lf.kit_signer();
    let (recovery_kit, new) = lf.new_kit("kit-2", a_hash);
    for (name, d, code, to, reason) in [
        (
            "kit-record-old-kit",
            "replace_recovery_kit whose record is sealed to the old kit",
            "WrongRecipient",
            kit,
            R::RecoveryKitReplaced,
        ),
        (
            "kit-reason",
            "replace_recovery_kit with reason registration_changed",
            "InvalidTransition",
            new,
            R::RegistrationChanged,
        ),
    ] {
        let p = DeviceListPayload::ReplaceRecoveryKit {
            recovery_kit: recovery_kit.clone(),
            record: lf.record("kit-2-ak", reason, &to).0,
        };
        no.by(&mut lf, (name, d, code), A, &p);
    }
    lf.replace_kit(A, "kit-2", R::RecoveryKitReplaced);

    // 12: recovery_reset by the new kit.
    let (reset, keys) = lf.reset("device-d", Hash(det32("recovery-open")));
    let signer = lf.kit_signer();
    let e = lf.sign_entry_by_kit(&old_kit, &reset);
    no.entry(
        &mut lf,
        "reset-by-retired-kit",
        "recovery_reset signed by the kit that entry 11 retired",
        "Unauthorized",
        e,
    );
    no.by(
        &mut lf,
        (
            "reset-by-device",
            "recovery_reset signed by a device of the list",
            "Unauthorized",
        ),
        A,
        &reset,
    );
    let (mut no_kit, mut manual) = (Vec::new(), reset.clone());
    if let DeviceListPayload::RecoveryReset {
        device,
        record,
        recovery_request,
        ..
    } = &mut manual
    {
        reset.entry_type().encode(&mut no_kit);
        device.encode(&mut no_kit);
        record.encode(&mut no_kit);
        recovery_request.encode(&mut no_kit);
        record.reason = R::Manual;
    }
    let e = lf.sign_entry_by_kit(&signer, &reset);
    let mut s: SignedStatement = decode(&e).expect("entry");
    s.tbs.payload = Bytes::new(no_kit).expect("payload");
    let e = SignedStatement::sign(s.tbs, |l, m| arg_crypto::ecdsa::sign(&signer.0, l, m))
        .expect("sign")
        .to_bytes();
    no.entry(
        &mut lf,
        "reset-without-kit",
        "recovery_reset without a new kit: the field is missing from the payload",
        "Malformed",
        e,
    );
    let e = lf.sign_entry_by_kit(&signer, &manual);
    no.entry(
        &mut lf,
        "reset-reason",
        "recovery_reset whose record has reason manual",
        "InvalidTransition",
        e,
    );
    let e = lf.sign_entry_by_kit(&signer, &reset);
    ok("device-list-replay-001", lf.apply(&e));
    let d = lf.adopt(keys).expect("device D");
    let p = DeviceListPayload::AddDevice {
        device: lf.device("device-e", a_hash).1,
    };
    no.by(
        &mut lf,
        (
            "after-reset",
            "add_device signed by A, which the reset removed",
            "Unauthorized",
        ),
        A,
        &p,
    );
    assert_eq!(lf.list.active_devices().count(), 1);
    assert!(lf.list.added_by_reset(&lf.devs[d].id) && lf.list.uncovered().is_empty());

    let mut v = vec![
        V::new(
            "device-list-replay-001",
            "Every entry type: genesis (A); add_device B by A, C by B; device_activation of B by A, then by C, which replaces it; recovery_designation add; account_key_generation (registration_changed) by B; remove_device C (retired); account_key_generation (device_removed); recovery_designation remove; account_key_generation (designee_removed); replace_recovery_kit; recovery_reset by the new kit, adding D",
        )
        .ih("user_id", user.as_bytes())
        .ih("anchor", &lf.anchor().0)
        .i("entries", hexes(&lf.entries))
        .m("states", hexes(&lf.states))
        .o("state_digests", Value::Array(lf.digests())),
    ];
    v.extend(no.0);
    v.push(seventeen_designations());
    file("device-list-replay", SPEC, "3.2", v)
}

/// 03 section 3.2: fewer than 16 active designations before an add.
fn seventeen_designations() -> V {
    let mut lf = ListFx::new();
    let nth = |lf: &ListFx, i: usize| {
        lf.designation(DesignationAction::Add, id(&format!("designee-{i}")))
    };
    for i in 1..=16 {
        let p = nth(&lf, i);
        ok("device-list-replay-designations", lf.append(0, p));
    }
    let p = nth(&lf, 17);
    let e = lf.sign_entry(0, &p);
    V::new(
        "device-list-replay-designations",
        "A 17th designation while 16 are active, after its own entries",
    )
    .i("entries", hexes(&lf.entries))
    .ih("entry", &e)
    .reject("InvalidTransition", lf.apply(&e))
}

fn evidence(kind: ForkKind, first: &[u8], second: &[u8]) -> ForkEvidence {
    ForkEvidence {
        kind,
        first: Bytes::new(first.to_vec()).expect("statement"),
        second: Bytes::new(second.to_vec()).expect("statement"),
    }
}

/// Item 10, fork evidence (2.7; 3.8, step 5). The receiver holds a list of three entries:
/// genesis (A), B added by A, C added by A.
fn fork_evidence() -> File {
    let mut lf = ListFx::new();
    let b = lf.add("device-b", 0);
    // Two entries for seq 2: the server gave A and B different lists.
    let a_hash = lf.devs[0].hash();
    let b_hash = lf.devs[b].hash();
    let add = |lf: &ListFx, tag: &str, by| DeviceListPayload::AddDevice {
        device: lf.device(tag, by).1,
    };
    let p = add(&lf, "device-d", b_hash);
    let by_b = lf.sign_entry(b, &p);
    let p = add(&lf, "device-c", a_hash);
    let by_a = lf.sign_entry(0, &p);
    ok("fork-evidence", lf.apply(&by_a));
    let user = lf.user();
    // The same counter for two statements of A, one of them an entry for seq 3.
    let p = DeviceListPayload::RemoveDevice {
        device_id: lf.devs[b].id,
        reason: RemoveDeviceReason::Other,
    };
    let entry3 = lf.entry_tbs(0, &p);
    let head = lf.list.head.clone();
    let mut other = lf.tbs(
        0,
        StatementType::EnrollmentHandover,
        None,
        vec![head.clone()],
        b"a handover".to_vec(),
    );
    other.signer_counter = entry3.signer_counter;
    let counter_1 = lf.sign(0, entry3);
    let counter_2 = lf.sign(0, other);
    // B's statement names B's own entry at seq 2 as the list's head.
    let named = HeadRef {
        entry_hash: decode::<SignedStatement>(&by_b)
            .expect("entry")
            .tbs
            .statement_hash(),
        ..lf.head_at(2)
    };
    let sees = lf.tbs(
        b,
        StatementType::KeyWrap,
        None,
        vec![named],
        b"a key wrap".to_vec(),
    );
    let b_sees = lf.sign(b, sees);
    let agrees = lf.tbs(
        b,
        StatementType::KeyWrap,
        None,
        vec![head.clone()],
        b"a key wrap".to_vec(),
    );
    let b_agrees = lf.sign(b, agrees);

    let entries = hexes(&lf.entries);
    let base = |name: &str, d: &str, bytes: &[u8]| {
        V::new(format!("fork-evidence-{name}"), d)
            .i("device_list", entries.clone())
            .ih("evidence", bytes)
    };
    let check =
        |bytes: &[u8]| decode::<ForkEvidence>(bytes).and_then(|e| e.check(SUITE_S1, &lf.state));
    let mut v = Vec::new();
    for (name, d, e) in [
        (
            "conflicting-entries",
            "Kind 1: A's and B's entries for seq 2 of the same list",
            evidence(ForkKind::ConflictingEntries, &by_a, &by_b),
        ),
        (
            "equivocation",
            "Kind 2: an entry and a handover that A signed under one counter",
            evidence(ForkKind::Equivocation, &counter_1, &counter_2),
        ),
        (
            "observed-head",
            "Kind 3: B's statement names another entry at seq 2 than the one there",
            evidence(ForkKind::ObservedHead, &b_sees, &by_a),
        ),
    ] {
        let bytes = e.to_bytes();
        let logs = ok(name, check(&bytes));
        assert_eq!(logs, [(LogKind::DeviceList, user)], "{name}");
        v.push(
            base(name, d, &bytes)
                .o("log_kind", LogKind::DeviceList.code())
                .oh("log_id", user.as_bytes()),
        );
    }
    let unknown = unknown_genesis(&user);
    let mut refuse = |name: &str, d: &str, code: &str, bytes: Vec<u8>| {
        v.push(base(name, d, &bytes).reject(code, check(&bytes)));
    };
    let entry_1 = lf.entries[1].clone();
    for (name, d, kind, first, second) in [
        (
            "same-entry",
            "Kind 1: one entry twice",
            ForkKind::ConflictingEntries,
            &by_a,
            &by_a,
        ),
        (
            "other-position",
            "Kind 1: entries for seq 1 and seq 2",
            ForkKind::ConflictingEntries,
            &entry_1,
            &by_a,
        ),
        (
            "not-an-entry",
            "Kind 1: the second statement extends no log",
            ForkKind::ConflictingEntries,
            &by_a,
            &b_agrees,
        ),
        (
            "other-counter",
            "Kind 2: two statements of A under different counters",
            ForkKind::Equivocation,
            &by_a,
            &counter_1,
        ),
        (
            "other-key",
            "Kind 2: statements of A and of B",
            ForkKind::Equivocation,
            &by_a,
            &by_b,
        ),
        (
            "head-agrees",
            "Kind 3: the named head is the entry at seq 2",
            ForkKind::ObservedHead,
            &b_agrees,
            &by_a,
        ),
        (
            "head-other-position",
            "Kind 3: the entry stands at seq 1, the named head at seq 2",
            ForkKind::ObservedHead,
            &b_sees,
            &entry_1,
        ),
        (
            "head-swapped",
            "Kind 3: the entry first, the statement that names the head second",
            ForkKind::ObservedHead,
            &by_a,
            &b_sees,
        ),
    ] {
        refuse(
            name,
            d,
            "Malformed",
            evidence(kind, first, second).to_bytes(),
        );
    }
    refuse(
        "unknown-genesis",
        "Kind 1: a genesis for the same user by a key the receiver does not know; anyone can sign one",
        "UnknownSigner",
        evidence(ForkKind::ConflictingEntries, &lf.entries[0], &unknown).to_bytes(),
    );
    let good = evidence(ForkKind::ConflictingEntries, &by_a, &by_b).to_bytes();
    refuse(
        "evidence-trailing",
        "One byte after the evidence",
        "Malformed",
        [good.clone(), vec![0]].concat(),
    );
    // `first`'s length prefix, after the kind, one over the maximum; the length alone decides.
    let mut long = good.clone();
    long[2..6].copy_from_slice(&65_537u32.to_be_bytes());
    refuse(
        "evidence-too-long",
        "first's length prefix is 65,537, one over the maximum",
        "Malformed",
        long,
    );
    for t in tampered(&by_b, &lf.devs[b].sig, &[]) {
        refuse(
            &format!("second-{}", t.name),
            &format!("Kind 1, B's entry changed: {}", t.what),
            t.code,
            evidence(ForkKind::ConflictingEntries, &by_a, &t.bytes).to_bytes(),
        );
    }
    file("fork-evidence", SPEC, "2.7", v)
}

/// A genesis entry for `user` signed by a key made up for it.
fn unknown_genesis(user: &Id) -> Vec<u8> {
    let key = super::kp("stranger-sig");
    let tbs = StatementTbs {
        suite: SUITE_S1,
        statement_type: StatementType::DeviceListEntry.code(),
        signer_user_id: *user,
        signer_device_id: id("stranger"),
        signer_key_hash: pk(&key).key_hash(KeyUsage::DeviceSigning),
        signer_counter: 1,
        created_at: super::CREATED_AT,
        chain: Some(ChainLink {
            log_kind: LogKind::DeviceList,
            log_id: *user,
            seq: 0,
            prev: Hash::ZERO,
        }),
        observed_heads: arg_proto::types::Set::default(),
        payload: Bytes::new(b"a genesis".to_vec()).expect("payload"),
    };
    SignedStatement::sign(tbs, |l, m| arg_crypto::ecdsa::sign(&key, l, m))
        .expect("sign")
        .to_bytes()
}

/// Item 10, fingerprints (2.7), and how one is shown.
fn fingerprint() -> File {
    let head = |log_kind, log: &str, seq| HeadRef {
        log_kind,
        log_id: id(log),
        seq,
        entry_hash: Hash(det32(&format!("{log}-{seq}"))),
    };
    let show = |name: &str, d: &str, i: &FingerprintInput| {
        V::new(format!("fingerprint-{name}"), d)
            .i("kind", i.kind.code())
            .i("log_kind", i.head.log_kind.code())
            .ih("log_id", i.head.log_id.as_bytes())
            .i("seq", super::u64s(i.head.seq))
            .ih("entry_hash", &i.head.entry_hash.0)
    };
    let input = |kind, head| FingerprintInput { kind, head };
    let mut v = Vec::new();
    for (name, d, i) in [
        (
            "user",
            "A user's identity: the anchor of the device list",
            input(FingerprintKind::User, head(LogKind::DeviceList, "user", 0)),
        ),
        (
            "organization",
            "An organization's identity: the anchor of the roster",
            input(
                FingerprintKind::Organization,
                head(LogKind::Roster, "org", 0),
            ),
        ),
        (
            "device-list-state",
            "The state of a device list at seq 7",
            input(
                FingerprintKind::LogState,
                head(LogKind::DeviceList, "user", 7),
            ),
        ),
        (
            "vault-state",
            "The state of a vault log at seq 0: kind 3 takes any head",
            input(
                FingerprintKind::LogState,
                head(LogKind::VaultLog, "vault", 0),
            ),
        ),
    ] {
        let f = ok(name, i.fingerprint());
        assert_eq!(
            f.0,
            hash::lh(reg::HASH_FINGERPRINT, &i.to_bytes()),
            "{name}"
        );
        v.push(
            show(name, d, &i)
                .mh("encoding", &i.to_bytes())
                .oh("fingerprint", &f.0)
                .o("shown", fingerprint_text(&f)),
        );
    }
    for (name, d, i) in [
        (
            "user-later-head",
            "Kind 1 over a head that is not an anchor",
            input(FingerprintKind::User, head(LogKind::DeviceList, "user", 1)),
        ),
        (
            "user-roster",
            "Kind 1 over a roster's anchor",
            input(FingerprintKind::User, head(LogKind::Roster, "org", 0)),
        ),
        (
            "organization-device-list",
            "Kind 2 over a device list's anchor",
            input(
                FingerprintKind::Organization,
                head(LogKind::DeviceList, "user", 0),
            ),
        ),
    ] {
        v.push(show(name, d, &i).reject("Malformed", i.fingerprint()));
    }
    let good = input(FingerprintKind::User, head(LogKind::DeviceList, "user", 0)).to_bytes();
    let mut kind = good.clone();
    kind[..2].copy_from_slice(&4u16.to_be_bytes());
    let mut log = good.clone();
    log[2..4].copy_from_slice(&4u16.to_be_bytes());
    for (name, d, code, bytes) in [
        (
            "unlisted-kind",
            "kind 0x0004 is unlisted",
            "Malformed",
            kind,
        ),
        (
            "unlisted-log-kind",
            "log_kind 0x0004 is unregistered",
            "UnknownType",
            log,
        ),
        (
            "trailing",
            "One byte after the input",
            "Malformed",
            [good, vec![0]].concat(),
        ),
    ] {
        v.push(
            V::new(format!("fingerprint-{name}"), d)
                .ih("encoding", &bytes)
                .reject(code, decode::<FingerprintInput>(&bytes)),
        );
    }
    file("fingerprint", SPEC, "2.7", v)
}

/// Item 10, rollback (00 section 8.3, rules 2 and 4): a served list against the head pinned
/// earlier. Every served list is valid by itself.
fn rollback() -> File {
    let served = |tags: &[&str]| {
        let mut lf = ListFx::new();
        for t in tags {
            lf.add(t, 0);
        }
        lf
    };
    let full = served(&["device-b", "device-c"]);
    let longer = served(&["device-b", "device-c", "device-d"]);
    let older = served(&["device-b"]);
    let forked = served(&["device-b", "device-x", "device-d"]);
    let forked_short = served(&["device-x"]);
    let pinned = full.head_at(2);
    let replay = |lf: &ListFx| {
        let mut m = MemoryState::default();
        crate::devlist::replay_from(&lf.anchor(), &lf.user(), &lf.entries, &mut m)
            .expect("a valid list");
        m
    };
    let base = |name: &str, d: &str, lf: &ListFx| {
        V::new(format!("rollback-{name}"), d)
            .ih("pinned_head", &pinned.to_bytes())
            .i("served", hexes(&lf.entries))
    };
    let mut v = Vec::new();
    for (name, d, lf) in [
        ("same", "The served list ends at the pinned head", &full),
        (
            "newer",
            "The served list goes on from the pinned head",
            &longer,
        ),
    ] {
        ok(name, check_pinned_head(&pinned, &replay(lf)));
        v.push(base(name, d, lf).oh("head", &lf.list.head.to_bytes()));
    }
    for (name, d, code, lf) in [
        (
            "older",
            "The served list ends one entry before the pinned head",
            "RolledBack",
            &older,
        ),
        (
            "older-other",
            "The served list ends before the pinned head and also differs before it: the length decides first",
            "RolledBack",
            &forked_short,
        ),
        (
            "fork",
            "The served list is longer, with another entry at the pinned position",
            "Fork",
            &forked,
        ),
    ] {
        v.push(base(name, d, lf).reject(code, check_pinned_head(&pinned, &replay(lf))));
    }
    let empty = MemoryState::default();
    v.push(
        V::new("rollback-nothing", "The server serves no entry at all")
            .ih("pinned_head", &pinned.to_bytes())
            .i("served", Value::Array(Vec::new()))
            .reject("RolledBack", check_pinned_head(&pinned, &empty)),
    );
    file("rollback", SPEC, "3.1", v)
}
