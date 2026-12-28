//! Signed statements: verification steps 1 to 8 of spec 00 section 7.4, each failing with its
//! named error, against an in-memory verified state.

use std::collections::HashMap;

use arg_crypto::keys::SoftwareKeyPair;
use arg_proto::envelope::{
    ChainLink, Checked, Expectation, HeadRef, STATEMENT_MAX, SignedStatement, StatementTbs,
    Verdict, VerifiedState, verify,
};
use arg_proto::registry::{KeyUsage, LogKind, SUITE_S1, StatementType};
use arg_proto::{Bytes, Encode, Error, Hash, Id, PublicKey, Set};

#[derive(Default)]
struct Mem {
    keys: HashMap<(Id, Id), (KeyUsage, PublicKey)>,
    logs: HashMap<(LogKind, Id), Vec<Hash>>,
    accepted: HashMap<Hash, ()>,
    counters: HashMap<(Hash, u64), Hash>,
    last: HashMap<(LogKind, Id, Hash), u64>,
}

impl VerifiedState for Mem {
    fn signing_key(&self, u: &Id, d: &Id) -> Option<(KeyUsage, PublicKey)> {
        self.keys.get(&(*u, *d)).copied()
    }
    fn pinned_head(&self, kind: LogKind, id: &Id) -> Option<HeadRef> {
        let log = self.logs.get(&(kind, *id))?;
        Some(HeadRef {
            log_kind: kind,
            log_id: *id,
            seq: log.len() as u64 - 1,
            entry_hash: *log.last()?,
        })
    }
    fn entry_hash(&self, kind: LogKind, id: &Id, seq: u64) -> Option<Hash> {
        self.logs.get(&(kind, *id))?.get(seq as usize).copied()
    }
    fn is_accepted(&self, h: &Hash) -> bool {
        self.accepted.contains_key(h)
    }
    fn statement_by_counter(&self, k: &Hash, c: u64) -> Option<Hash> {
        self.counters.get(&(*k, c)).copied()
    }
    fn last_counter_in_log(&self, kind: LogKind, id: &Id, k: &Hash) -> Option<u64> {
        self.last.get(&(kind, *id, *k)).copied()
    }
}

impl Mem {
    /// Step 11, simplified.
    fn commit(&mut self, c: &Checked) {
        let t = &c.statement.tbs;
        self.accepted.insert(c.statement_hash, ());
        self.counters
            .insert((t.signer_key_hash, t.signer_counter), c.statement_hash);
        if let Some(l) = &t.chain {
            self.logs
                .entry((l.log_kind, l.log_id))
                .or_default()
                .push(c.statement_hash);
            self.last
                .insert((l.log_kind, l.log_id, t.signer_key_hash), t.signer_counter);
        }
    }
}

struct Device {
    user: Id,
    id: Id,
    kp: SoftwareKeyPair,
}

impl Device {
    fn new(user: Id) -> Self {
        Self {
            user,
            id: Id::random().unwrap(),
            kp: SoftwareKeyPair::generate().unwrap(),
        }
    }
    fn pk(&self) -> PublicKey {
        PublicKey::new(self.kp.public()).unwrap()
    }
    fn tbs(
        &self,
        ty: StatementType,
        counter: u64,
        chain: Option<ChainLink>,
        heads: Vec<HeadRef>,
    ) -> StatementTbs {
        StatementTbs {
            suite: SUITE_S1,
            statement_type: ty.code(),
            signer_user_id: self.user,
            signer_device_id: self.id,
            signer_key_hash: self.pk().key_hash(KeyUsage::DeviceSigning),
            signer_counter: counter,
            created_at: 1_795_651_200_000,
            chain,
            observed_heads: Set::new(heads).unwrap(),
            payload: Bytes::new(counter.to_be_bytes().to_vec()).unwrap(),
        }
    }
    fn sign(&self, tbs: StatementTbs) -> Vec<u8> {
        SignedStatement::sign(tbs, |l, m| arg_crypto::ecdsa::sign(&self.kp, l, m))
            .unwrap()
            .to_bytes()
    }
}

fn link(kind: LogKind, id: Id, seq: u64, prev: Hash) -> Option<ChainLink> {
    Some(ChainLink {
        log_kind: kind,
        log_id: id,
        seq,
        prev,
    })
}

const DL: &[StatementType] = &[StatementType::DeviceListEntry];

fn new_entry(v: Result<Verdict, Error>) -> Checked {
    match v {
        Ok(Verdict::New(c)) => *c,
        other => panic!("{other:?}"),
    }
}

#[test]
fn device_list_steps() {
    let user = Id::random().unwrap();
    let a = Device::new(user);
    let mut st = Mem::default();
    let dl = Some((LogKind::DeviceList, user));
    let expect = Expectation {
        suite: SUITE_S1,
        types: DL,
        log: dl,
        genesis_key: None,
    };

    // Genesis: self-signed, verified with the key from its payload.
    let g = a.sign(a.tbs(
        StatementType::DeviceListEntry,
        1,
        link(LogKind::DeviceList, user, 0, Hash::ZERO),
        vec![],
    ));
    assert_eq!(verify(&g, &expect, &st), Err(Error::UnknownSigner));
    let genesis_expect = Expectation {
        genesis_key: Some(a.pk()),
        ..expect
    };
    let wrong_key = Expectation {
        genesis_key: Some(Device::new(user).pk()),
        ..expect
    };
    assert_eq!(verify(&g, &wrong_key, &st), Err(Error::UnknownSigner));
    let c0 = new_entry(verify(&g, &genesis_expect, &st));
    st.commit(&c0);
    st.keys
        .insert((user, a.id), (KeyUsage::DeviceSigning, a.pk()));

    // Step 6: re-delivery.
    assert_eq!(
        verify(&g, &genesis_expect, &st),
        Ok(Verdict::Redelivery(c0.statement_hash))
    );

    // Entry 1 extends the head.
    let e1 = a.sign(a.tbs(
        StatementType::DeviceListEntry,
        2,
        link(LogKind::DeviceList, user, 1, c0.statement_hash),
        vec![],
    ));
    let c1 = new_entry(verify(&e1, &expect, &st));

    // Step 1: size limit, trailing byte, truncation.
    assert_eq!(
        verify(&vec![0; STATEMENT_MAX + 1], &expect, &st),
        Err(Error::Malformed)
    );
    assert_eq!(
        verify(&[e1.clone(), vec![0]].concat(), &expect, &st),
        Err(Error::Malformed)
    );
    assert_eq!(
        verify(&e1[..e1.len() - 1], &expect, &st),
        Err(Error::Malformed)
    );

    // Step 2: suite.
    let mut t = c1.statement.tbs.clone();
    t.suite = 2;
    assert_eq!(verify(&a.sign(t), &expect, &st), Err(Error::UnknownSuite));
    let pinned_other = Expectation { suite: 2, ..expect };
    assert_eq!(verify(&e1, &pinned_other, &st), Err(Error::SuiteMismatch));

    // Step 3: unregistered type, unexpected type, chain presence and kind.
    let mut b = e1.clone();
    b[2..4].copy_from_slice(&0x000Du16.to_be_bytes());
    assert_eq!(verify(&b, &expect, &st), Err(Error::UnknownType));
    let grant = a.sign(a.tbs(StatementType::Grant, 3, None, vec![]));
    assert_eq!(verify(&grant, &expect, &st), Err(Error::Malformed));
    let any = Expectation {
        types: StatementType::ALL,
        ..expect
    };
    let no_chain = a.sign(a.tbs(StatementType::DeviceListEntry, 3, None, vec![]));
    assert_eq!(verify(&no_chain, &any, &st), Err(Error::Malformed));
    let chained_grant = a.sign(a.tbs(
        StatementType::Grant,
        3,
        link(LogKind::DeviceList, user, 1, c0.statement_hash),
        vec![],
    ));
    assert_eq!(verify(&chained_grant, &any, &st), Err(Error::Malformed));
    let wrong_kind = a.sign(a.tbs(
        StatementType::DeviceListEntry,
        3,
        link(LogKind::Roster, user, 1, c0.statement_hash),
        vec![],
    ));
    assert_eq!(verify(&wrong_kind, &expect, &st), Err(Error::Malformed));

    // Step 4: unknown device; a key hash for the wrong usage.
    let stranger = Device::new(user);
    let s = stranger.sign(stranger.tbs(
        StatementType::DeviceListEntry,
        1,
        link(LogKind::DeviceList, user, 1, c0.statement_hash),
        vec![],
    ));
    assert_eq!(verify(&s, &expect, &st), Err(Error::UnknownSigner));
    let mut t = c1.statement.tbs.clone();
    t.signer_key_hash = a.pk().key_hash(KeyUsage::DeviceEncryption);
    assert_eq!(verify(&a.sign(t), &expect, &st), Err(Error::UnknownSigner));
    // ... but Pending when the statement names a device-list head the verifier lacks.
    let s = stranger.sign(stranger.tbs(
        StatementType::DeviceListEntry,
        1,
        link(LogKind::DeviceList, user, 2, Hash([7; 32])),
        vec![],
    ));
    assert_eq!(verify(&s, &expect, &st), Err(Error::Pending));

    // Step 5: changed content, changed signature, high-S.
    let mut b = e1.clone();
    let payload_byte = b.len() - 65;
    b[payload_byte] ^= 1;
    assert_eq!(verify(&b, &expect, &st), Err(Error::BadSignature));
    let mut b = e1.clone();
    let last = b.len() - 1;
    b[last] ^= 1;
    assert_eq!(verify(&b, &expect, &st), Err(Error::BadSignature));
    let sig: [u8; 64] = e1[e1.len() - 64..].try_into().unwrap();
    let high = [
        &e1[..e1.len() - 64],
        &arg_crypto::ecdsa::high_s_variant(&sig)[..],
    ]
    .concat();
    assert_eq!(verify(&high, &expect, &st), Err(Error::BadSignature));

    // Commit entry 1.
    st.commit(&c1);

    // Step 6: same counter, different statement.
    let mut t = c1.statement.tbs.clone();
    t.chain = link(LogKind::DeviceList, user, 2, c1.statement_hash);
    assert_eq!(verify(&a.sign(t), &expect, &st), Err(Error::Equivocation));

    // Step 7: wrong log, wrong prev, gap, existing seq, counter not increasing in the log.
    let other_log = Expectation {
        log: Some((LogKind::DeviceList, Id::random().unwrap())),
        ..expect
    };
    let e2 = a.sign(a.tbs(
        StatementType::DeviceListEntry,
        5,
        link(LogKind::DeviceList, user, 2, c1.statement_hash),
        vec![],
    ));
    assert_eq!(verify(&e2, &other_log, &st), Err(Error::ChainMismatch));
    let bad_prev = a.sign(a.tbs(
        StatementType::DeviceListEntry,
        5,
        link(LogKind::DeviceList, user, 2, c0.statement_hash),
        vec![],
    ));
    assert_eq!(verify(&bad_prev, &expect, &st), Err(Error::ChainMismatch));
    let gap = a.sign(a.tbs(
        StatementType::DeviceListEntry,
        5,
        link(LogKind::DeviceList, user, 3, c1.statement_hash),
        vec![],
    ));
    assert_eq!(verify(&gap, &expect, &st), Err(Error::ChainMismatch));
    let zero_prev = a.sign(a.tbs(
        StatementType::DeviceListEntry,
        5,
        link(LogKind::DeviceList, user, 2, Hash::ZERO),
        vec![],
    ));
    assert_eq!(verify(&zero_prev, &expect, &st), Err(Error::ChainMismatch));
    let fork = a.sign(a.tbs(
        StatementType::DeviceListEntry,
        5,
        link(LogKind::DeviceList, user, 1, c0.statement_hash),
        vec![],
    ));
    assert_eq!(verify(&fork, &expect, &st), Err(Error::Fork));
    st.last.insert(
        (LogKind::DeviceList, user, c1.statement.tbs.signer_key_hash),
        9,
    );
    assert_eq!(verify(&e2, &expect, &st), Err(Error::ChainMismatch));
    st.last.insert(
        (LogKind::DeviceList, user, c1.statement.tbs.signer_key_hash),
        2,
    );
    new_entry(verify(&e2, &expect, &st));
}

#[test]
fn observed_heads_step_8() {
    let user = Id::random().unwrap();
    let a = Device::new(user);
    let mut st = Mem::default();
    st.keys
        .insert((user, a.id), (KeyUsage::DeviceSigning, a.pk()));
    let h0 = Hash([1; 32]);
    let h1 = Hash([2; 32]);
    st.logs.insert((LogKind::DeviceList, user), vec![h0, h1]);
    let types = [StatementType::Grant, StatementType::VaultWrite];
    let expect = Expectation {
        suite: SUITE_S1,
        types: &types,
        log: None,
        genesis_key: None,
    };
    let head = |seq, entry_hash| HeadRef {
        log_kind: LogKind::DeviceList,
        log_id: user,
        seq,
        entry_hash,
    };

    let mut counter = 0;
    let mut grant = |heads: Vec<HeadRef>| {
        counter += 1;
        verify(
            &a.sign(a.tbs(StatementType::Grant, counter, None, heads)),
            &expect,
            &st,
        )
    };
    assert!(matches!(grant(vec![head(1, h1)]), Ok(Verdict::New(_))));
    assert!(matches!(grant(vec![head(0, h0)]), Ok(Verdict::New(_))));
    assert_eq!(grant(vec![head(1, h0)]), Err(Error::Fork));
    assert_eq!(grant(vec![head(2, h0)]), Err(Error::Pending));
    // Fork outranks Pending.
    let roster = Id::random().unwrap();
    st.logs.insert((LogKind::Roster, roster), vec![h0]);
    let mut counter = 10;
    let mut grant = |heads: Vec<HeadRef>| {
        counter += 1;
        verify(
            &a.sign(a.tbs(StatementType::Grant, counter, None, heads)),
            &expect,
            &st,
        )
    };
    let rh = HeadRef {
        log_kind: LogKind::Roster,
        log_id: roster,
        seq: 0,
        entry_hash: h1,
    };
    assert_eq!(grant(vec![head(5, h0), rh]), Err(Error::Fork));
    // Two heads of one log.
    assert_eq!(grant(vec![head(0, h0), head(1, h1)]), Err(Error::Malformed));
    // Unfollowed logs may be ignored.
    let unknown = HeadRef {
        log_kind: LogKind::VaultLog,
        log_id: Id::random().unwrap(),
        seq: 3,
        entry_hash: h0,
    };
    assert!(matches!(grant(vec![unknown]), Ok(Verdict::New(_))));
    // A log entry must not name its own log.
    let vault = Id::random().unwrap();
    let own = HeadRef {
        log_kind: LogKind::VaultLog,
        log_id: vault,
        seq: 0,
        entry_hash: h0,
    };
    let w = a.sign(a.tbs(
        StatementType::VaultWrite,
        50,
        link(LogKind::VaultLog, vault, 0, Hash::ZERO),
        vec![own],
    ));
    assert_eq!(verify(&w, &expect, &st), Err(Error::Malformed));
}
