//! 01 section 6.3 for M2 (docs/m2/DESIGN.md section 8.1): item 6 (`ak-chain`), item 8's
//! generation 2, item 5's removed-device `Unauthorized`, and item 9's rotation-cover traces for
//! personal accounts. Designee cases wait for M4.
//!
//! Every list here is built entry by entry with software keys and replayed by the product's
//! own [`DeviceList`], so each vector is what a client and the server compute.

use std::num::NonZeroU32;

use arg_crypto::keys::SoftwareKeyPair;
use arg_crypto::{Secret, reg};
use arg_proto::Encode;
use arg_proto::envelope::{
    ChainLink, Checked, Expectation, HeadRef, MemoryState, SignedStatement, StatementTbs, Verdict,
    VerifiedState, verify,
};
use arg_proto::keys::{
    AccountKeyGeneration, AccountKeyWraps, DeviceKeyRef, KeyWrapPayload, RotationReason,
};
use arg_proto::logs::{
    DesignationAction, DeviceList, DeviceListPayload, DeviceRecord, KeyPossessionTBS,
    PossessionPurpose, RecoveryKitRecord, RemoveDeviceReason,
};
use arg_proto::platform::ActivationRecord;
use arg_proto::registry::{KeyStorage, KeyUsage, LogKind, SUITE_S1, StatementType};
use arg_proto::types::{AeadBox, Bytes, Hash, Id, PublicKey, Set, Signature};
use serde_json::Value;

use super::{
    CREATED_AT, File, Fx, V, det, det32, file, hex, id, kit_keys_of, kp, ok, pk, scripted, u64s,
};
use crate::chain::KeyChain;
use crate::keys::{AccountKey, same_account_key, seal_device_wrap, seal_recovery_wrap};

fn nz(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).expect("nonzero")
}

/// A device with stated software keys.
pub(super) struct Dev {
    pub id: Id,
    pub sig: SoftwareKeyPair,
    pub enc: SoftwareKeyPair,
}

impl Dev {
    pub fn hash(&self) -> Hash {
        pk(&self.sig).key_hash(KeyUsage::DeviceSigning)
    }
}

/// A device list from [`Fx`]'s genesis, extended one signed entry at a time. Each entry passes
/// 00 section 7.4 and [`DeviceList::apply`]; after each, the state digest and the uncovered
/// exposure events are recorded.
pub(super) struct ListFx {
    fx: Fx,
    pub devs: Vec<Dev>,
    pub list: DeviceList,
    pub state: MemoryState,
    pub entries: Vec<Vec<u8>>,
    /// `AK_1` up to the current generation.
    pub aks: Vec<AccountKey>,
    /// What each generation's record names by hash.
    pub wraps: Vec<AccountKeyWraps>,
    /// The kit slot and `RK_enc` public key currently active.
    kit: (Id, PublicKey),
    /// Its tag: the kit's secret is `det(tag)`.
    kit_tag: String,
    /// After each entry: the state digest and the uncovered events.
    trace: Vec<([u8; 32], Vec<u64>)>,
    /// After each entry: `Encode(DeviceListState)`.
    pub states: Vec<Vec<u8>>,
    counter: u64,
}

/// What a `recovery_reset` or a `replace_recovery_kit` puts in place.
pub(super) struct NewKeys {
    device: Option<Dev>,
    kit: (Id, PublicKey),
    kit_tag: String,
    ak: AccountKey,
    wraps: AccountKeyWraps,
}

fn expect(genesis_key: Option<PublicKey>, user: Id) -> Expectation<'static> {
    Expectation {
        suite: SUITE_S1,
        types: &[StatementType::DeviceListEntry],
        log: Some((LogKind::DeviceList, user)),
        genesis_key,
    }
}

impl ListFx {
    pub fn new() -> Self {
        let fx = Fx::new();
        let (record, wraps, _) = fx.record();
        let tbs = fx.genesis(
            fx.device_record(fx.device_hash()),
            fx.kit_record(fx.kit_enc_pk(), fx.device_hash()),
            record,
            Vec::new(),
        );
        let bytes = fx.sign(tbs).to_bytes();
        let g = fx.verify_genesis(&bytes).expect("genesis");
        let Verdict::New(c) = verify(
            &bytes,
            &expect(Some(fx.sig_pk()), fx.user),
            &MemoryState::default(),
        )
        .expect("genesis") else {
            unreachable!()
        };
        let mut state = MemoryState::default();
        state.accept(&c);
        let head = HeadRef {
            log_kind: LogKind::DeviceList,
            log_id: fx.user,
            seq: 0,
            entry_hash: c.statement_hash,
        };
        let list = DeviceList::from_genesis(fx.user, head, &g);
        list.register_signers(&mut state);
        let mut lf = Self {
            devs: vec![Dev {
                id: fx.device_id,
                sig: kp("device-sig"),
                enc: kp("device-enc"),
            }],
            aks: vec![fx.ak()],
            wraps: vec![wraps],
            kit: (fx.slot_id, fx.kit_enc_pk()),
            kit_tag: "rks".into(),
            fx,
            list,
            state,
            entries: vec![bytes],
            trace: Vec::new(),
            states: Vec::new(),
            counter: 1,
        };
        lf.note();
        lf
    }

    pub fn user(&self) -> Id {
        self.fx.user
    }

    /// The stated keys of the genesis, including the kit active until a replacement.
    pub fn fx(&self) -> &Fx {
        &self.fx
    }

    /// Entry hash of seq 0.
    pub fn anchor(&self) -> Hash {
        self.head_at(0).entry_hash
    }

    /// The list's head after entry `seq`.
    pub fn head_at(&self, seq: u64) -> HeadRef {
        let user = self.user();
        HeadRef {
            log_kind: LogKind::DeviceList,
            log_id: user,
            seq,
            entry_hash: self
                .state
                .entry_hash(LogKind::DeviceList, &user, seq)
                .expect("an entry"),
        }
    }

    /// The next statement of type `ty` by device `signer`, not signed yet.
    pub fn tbs(
        &mut self,
        signer: usize,
        ty: StatementType,
        chain: Option<ChainLink>,
        observed: Vec<HeadRef>,
        payload: Vec<u8>,
    ) -> StatementTbs {
        self.counter += 1;
        let d = &self.devs[signer];
        StatementTbs {
            suite: SUITE_S1,
            statement_type: ty.code(),
            signer_user_id: self.fx.user,
            signer_device_id: d.id,
            signer_key_hash: d.hash(),
            signer_counter: self.counter,
            created_at: CREATED_AT + self.counter,
            chain,
            observed_heads: Set::new(observed).expect("observed"),
            payload: Bytes::new(payload).expect("payload"),
        }
    }

    /// `tbs` signed by device `signer`, whatever `tbs` says about its signer.
    pub fn sign(&self, signer: usize, tbs: StatementTbs) -> Vec<u8> {
        let d = &self.devs[signer];
        SignedStatement::sign(tbs, |l, m| arg_crypto::ecdsa::sign(&d.sig, l, m))
            .expect("sign")
            .to_bytes()
    }

    /// A statement of type `ty` outside any log, signed by device `signer`.
    pub fn sign_statement(
        &mut self,
        signer: usize,
        ty: StatementType,
        observed: Vec<HeadRef>,
        payload: Vec<u8>,
    ) -> Vec<u8> {
        let tbs = self.tbs(signer, ty, None, observed, payload);
        self.sign(signer, tbs)
    }

    fn note(&mut self) {
        let s = self.state_bytes();
        let d = arg_crypto::hash::lh_test(reg::TEST_STATE_DIGEST, &s);
        self.trace.push((d, self.list.uncovered()));
        self.states.push(s);
    }

    /// The state digest after each entry.
    pub fn digests(&self) -> Vec<Value> {
        self.trace.iter().map(|(d, _)| hex(d)).collect()
    }

    fn state_bytes(&self) -> Vec<u8> {
        self.list.state().expect("state").to_bytes()
    }

    /// The link of an entry at the head.
    pub fn next_link(&self) -> ChainLink {
        ChainLink {
            log_kind: LogKind::DeviceList,
            log_id: self.user(),
            seq: self.list.head.seq + 1,
            prev: self.list.head.entry_hash,
        }
    }

    /// An entry carrying `payload` at the head, not signed yet. A designation names the head of
    /// its organization's roster (03 section 2.8).
    pub fn entry_tbs(&mut self, signer: usize, payload: &DeviceListPayload) -> StatementTbs {
        let observed = match payload {
            DeviceListPayload::RecoveryDesignation { org_id, .. } => vec![HeadRef {
                log_kind: LogKind::Roster,
                log_id: *org_id,
                seq: 3,
                entry_hash: Hash(det32("roster-head")),
            }],
            _ => Vec::new(),
        };
        let link = self.next_link();
        self.tbs(
            signer,
            StatementType::DeviceListEntry,
            Some(link),
            observed,
            payload.to_bytes(),
        )
    }

    /// An entry carrying `payload`, signed by device `signer` at the head.
    pub fn sign_entry(&mut self, signer: usize, payload: &DeviceListPayload) -> Vec<u8> {
        let tbs = self.entry_tbs(signer, payload);
        self.sign(signer, tbs)
    }

    /// The signing key and slot of the active kit.
    pub fn kit_signer(&self) -> (SoftwareKeyPair, Id) {
        (kit_keys_of(&self.kit_tag, &self.user()).0, self.kit.0)
    }

    /// An entry carrying `payload`, signed at the head by a kit.
    pub fn sign_entry_by_kit(
        &self,
        kit: &(SoftwareKeyPair, Id),
        payload: &DeviceListPayload,
    ) -> Vec<u8> {
        let created_at = CREATED_AT + 1_000_000 + self.list.head.seq;
        self.sign_entry_by_kit_at(kit, created_at, payload)
    }

    /// The same, signed at time `created_at`, which is also its counter (06 section 2.7: later
    /// than every use known).
    pub fn sign_entry_by_kit_at(
        &self,
        (kit, slot): &(SoftwareKeyPair, Id),
        created_at: u64,
        payload: &DeviceListPayload,
    ) -> Vec<u8> {
        let tbs = StatementTbs {
            suite: SUITE_S1,
            statement_type: StatementType::DeviceListEntry.code(),
            signer_user_id: self.user(),
            signer_device_id: *slot,
            signer_key_hash: pk(kit).key_hash(KeyUsage::KitSigning),
            signer_counter: created_at,
            created_at,
            chain: Some(self.next_link()),
            observed_heads: Set::default(),
            payload: Bytes::new(payload.to_bytes()).expect("payload"),
        };
        SignedStatement::sign(tbs, |l, m| arg_crypto::ecdsa::sign(kit, l, m))
            .expect("sign")
            .to_bytes()
    }

    /// 00 section 7.4, then 03 section 3.2; on success the entry is kept, else nothing changes.
    pub fn apply(&mut self, bytes: &[u8]) -> Result<(), crate::Error> {
        let Verdict::New(c) = verify(bytes, &expect(None, self.user()), &self.state)? else {
            return Err(crate::Error::Internal);
        };
        self.list.apply(&c)?;
        self.list.register_signers(&mut self.state);
        self.state.accept(&c);
        self.entries.push(bytes.to_vec());
        self.note();
        Ok(())
    }

    pub fn append(
        &mut self,
        signer: usize,
        payload: DeviceListPayload,
    ) -> Result<(), crate::Error> {
        let bytes = self.sign_entry(signer, &payload);
        self.apply(&bytes)
    }

    /// Device `tag` and its record, the possession bound to `introducer` and the current head
    /// (03 section 2.1).
    pub fn device(&self, tag: &str, introducer: Hash) -> (Dev, DeviceRecord) {
        let d = Dev {
            id: id(tag),
            sig: kp(&format!("{tag}-sig")),
            enc: kp(&format!("{tag}-enc")),
        };
        let tbs = KeyPossessionTBS {
            suite: SUITE_S1,
            purpose: PossessionPurpose::Device,
            user_id: self.user(),
            slot_id: d.id,
            sig_pk: pk(&d.sig),
            enc_pk: pk(&d.enc),
            introducer,
            prev: self.list.head.entry_hash,
        };
        let device = DeviceRecord {
            device_id: d.id,
            sig_pk: pk(&d.sig),
            enc_pk: pk(&d.enc),
            key_storage: KeyStorage::SecureEnclave,
            attestation_hash: None,
            possession: Signature(
                arg_crypto::ecdsa::sign(&d.sig, reg::SIG_KEY_POSSESSION, &tbs.to_bytes())
                    .expect("sign"),
            ),
        };
        (d, device)
    }

    pub fn add(&mut self, tag: &str, by: usize) -> usize {
        let (d, device) = self.device(tag, self.devs[by].hash());
        self.devs.push(d);
        self.append(by, DeviceListPayload::AddDevice { device })
            .expect("add_device");
        self.devs.len() - 1
    }

    /// Designee `designee`'s designation in organization `id("org")`.
    pub fn designation(&self, action: DesignationAction, designee: Id) -> DeviceListPayload {
        DeviceListPayload::RecoveryDesignation {
            action,
            org_id: id("org"),
            roster_anchor: Hash(det32("roster-anchor")),
            designee_user_id: designee,
            designee_anchor: Hash(det32("designee-anchor")),
        }
    }

    /// The record of a confirmed chip for device `of`, with stated TPM values.
    pub fn activation(&self, of: usize, tag: &str) -> ActivationRecord {
        let d = &self.devs[of];
        // A TPM name: the hash algorithm (SHA-256, 0x000B), then the digest.
        let mut ak_name = [0u8; 34];
        ak_name[1] = 0x0b;
        ak_name[2..].copy_from_slice(&det32(&format!("{tag}-ak-name")));
        ActivationRecord {
            ek_commit: det32(&format!("{tag}-ek-commit")),
            ak_name,
            root_id: det32("tpm-root"),
            sig_key_hash: d.hash(),
            enc_key_hash: pk(&d.enc).key_hash(KeyUsage::DeviceEncryption),
            activated_at: CREATED_AT + self.counter,
        }
    }

    pub fn remove(&mut self, target: usize, by: usize, reason: RemoveDeviceReason) {
        let device_id = self.devs[target].id;
        self.append(by, DeviceListPayload::RemoveDevice { device_id, reason })
            .expect("remove_device");
    }

    /// The kit currently active.
    pub fn kit(&self) -> (Id, PublicKey) {
        self.kit
    }

    /// Generation `n+1` with `AK = det32(tag)` and stated randomness, sealed to `kit`.
    pub fn record(
        &self,
        tag: &str,
        reason: RotationReason,
        kit: &(Id, PublicKey),
    ) -> (AccountKeyGeneration, AccountKeyWraps, AccountKey) {
        let prev = self.aks.last().expect("AK_1");
        let next = AccountKey::from_parts(
            self.user(),
            nz(prev.generation.get() + 1),
            Secret::new(det32(tag)),
        );
        let (previous_wrap, _) = scripted(&[&det(&format!("{tag}-chain-nonce"), 24)], || {
            next.chain_wrap(prev)
        });
        let (recovery_wrap, _) = scripted(&[&det(&format!("{tag}-recovery-ikme"), 32)], || {
            seal_recovery_wrap(&next, &kit.0, &kit.1)
        });
        let wraps = AccountKeyWraps {
            generation: next.generation,
            previous_wrap: Some(previous_wrap.expect("chain wrap")),
            recovery_wrap: recovery_wrap.expect("recovery wrap"),
        };
        let (previous_wrap_hash, recovery_wrap_hash) = wraps.hashes();
        let record = AccountKeyGeneration {
            generation: next.generation,
            uek_public_key: next.uek_public().expect("KD-3"),
            reason,
            previous_wrap_hash,
            recovery_key_hash: kit.1.key_hash(KeyUsage::KitEncryption),
            recovery_wrap_hash,
        };
        (record, wraps, next)
    }

    pub fn generation(&mut self, by: usize, tag: &str, reason: RotationReason) {
        let kit = self.kit;
        let (record, wraps, ak) = self.record(tag, reason, &kit);
        self.append(by, DeviceListPayload::AccountKeyGeneration { record })
            .expect("account_key_generation");
        self.aks.push(ak);
        self.wraps.push(wraps);
    }

    /// Kit `tag` and its record, introduced by `introducer` at the current head.
    pub fn new_kit(&self, tag: &str, introducer: Hash) -> (RecoveryKitRecord, (Id, PublicKey)) {
        let slot = id(&format!("{tag}-slot"));
        let (ks, ke) = kit_keys_of(tag, &self.user());
        let tbs = KeyPossessionTBS {
            suite: SUITE_S1,
            purpose: PossessionPurpose::RecoveryKit,
            user_id: self.user(),
            slot_id: slot,
            sig_pk: pk(&ks),
            enc_pk: pk(&ke),
            introducer,
            prev: self.list.head.entry_hash,
        };
        let record = RecoveryKitRecord {
            slot_id: slot,
            sig_pk: pk(&ks),
            enc_pk: pk(&ke),
            possession: Signature(
                arg_crypto::ecdsa::sign(&ks, reg::SIG_KEY_POSSESSION, &tbs.to_bytes())
                    .expect("sign"),
            ),
        };
        (record, (slot, pk(&ke)))
    }

    /// `replace_recovery_kit` with kit `tag`, introduced by `by`, and its generation.
    pub fn replace_kit(&mut self, by: usize, tag: &str, reason: RotationReason) {
        let (recovery_kit, kit) = self.new_kit(tag, self.devs[by].hash());
        let (record, wraps, ak) = self.record(&format!("{tag}-ak"), reason, &kit);
        self.append(
            by,
            DeviceListPayload::ReplaceRecoveryKit {
                recovery_kit,
                record,
            },
        )
        .expect("replace_recovery_kit");
        self.adopt(NewKeys {
            device: None,
            kit,
            kit_tag: tag.into(),
            ak,
            wraps,
        });
    }

    /// The payload of a `recovery_reset` by the active kit: device `tag`, kit `{tag}-kit` and
    /// the next generation, for the open with hash `request` (06 section 3.10, steps 2 to 5).
    pub fn reset(&self, tag: &str, request: Hash) -> (DeviceListPayload, NewKeys) {
        let introducer = pk(&self.kit_signer().0).key_hash(KeyUsage::KitSigning);
        let (dev, device) = self.device(tag, introducer);
        let kit_tag = format!("{tag}-kit");
        let (recovery_kit, kit) = self.new_kit(&kit_tag, introducer);
        let (record, wraps, ak) =
            self.record(&format!("{tag}-ak"), RotationReason::Recovered, &kit);
        (
            DeviceListPayload::RecoveryReset {
                device,
                record,
                recovery_kit,
                recovery_request: request,
            },
            NewKeys {
                device: Some(dev),
                kit,
                kit_tag,
                ak,
                wraps,
            },
        )
    }

    /// Takes over the keys of an entry that was accepted. Returns the new device, if any.
    pub fn adopt(&mut self, new: NewKeys) -> Option<usize> {
        self.kit = new.kit;
        self.kit_tag = new.kit_tag;
        self.aks.push(new.ak);
        self.wraps.push(new.wraps);
        self.devs.push(new.device?);
        Some(self.devs.len() - 1)
    }

    /// A kind `0x0001` wrap of the current generation to device `to`, under `kek`, signed by
    /// device `by` at the head; checked (01 section 2.7) and accepted.
    pub fn wrap(&mut self, by: usize, to: usize, kek: &Secret<32>, tag: &str) -> Vec<u8> {
        let enc = pk(&self.devs[to].enc);
        let recipient = DeviceKeyRef {
            user_id: self.user(),
            device_id: self.devs[to].id,
            key_hash: enc.key_hash(KeyUsage::DeviceEncryption),
        };
        let script = [
            det(&format!("{tag}-nonce"), 24),
            det(&format!("{tag}-ikme"), 32),
        ];
        let (body, _) = scripted(&[&script[0], &script[1]], || {
            seal_device_wrap(self.aks.last().expect("AK"), kek, recipient, &enc)
        });
        let body = body.expect("wrap");
        let payload = KeyWrapPayload {
            body: body.clone(),
            grant_id: None,
        };
        let head = self.list.head.clone();
        let bytes = self.sign_statement(by, StatementType::KeyWrap, vec![head], payload.to_bytes());
        let c = self.accept(StatementType::KeyWrap, &bytes);
        self.list
            .check_ak_wrap(&c.statement.tbs, &body)
            .expect("01 section 2.7");
        bytes
    }

    /// 00 section 7.4 for a statement outside any log, which the verifier then keeps.
    pub fn accept(&mut self, ty: StatementType, bytes: &[u8]) -> Checked {
        let types = [ty];
        let expect = Expectation {
            suite: SUITE_S1,
            types: &types,
            log: None,
            genesis_key: None,
        };
        let Verdict::New(c) = verify(bytes, &expect, &self.state).expect("7.4") else {
            unreachable!()
        };
        self.state.accept(&c);
        *c
    }

    /// The trace as a vector: entries, then per entry the state digest and the uncovered
    /// events, and the final `Encode(DeviceListState)`.
    fn trace_vector(&self, id_: &str, d: &str) -> V {
        let entries = self.entries.iter().map(|e| hex(e)).collect();
        let digests = self.trace.iter().map(|(h, _)| hex(h)).collect();
        let uncovered = self
            .trace
            .iter()
            .map(|(_, u)| Value::Array(u.iter().map(|s| u64s(*s)).collect()))
            .collect();
        V::new(id_, d)
            .i("entries", Value::Array(entries))
            .mh("final_state", &self.state_bytes())
            .o("state_digests", Value::Array(digests))
            .o("uncovered_after_each_entry", Value::Array(uncovered))
    }
}

/// Item 6: a walk from generation 3 to 1 (01 section 3.3); a link that the record does not
/// name; one that it names, made in another generation's context; and a `KeyMismatch` link.
pub(super) fn ak_chain() -> File {
    let mut lf = ListFx::new();
    lf.generation(0, "ak-2", RotationReason::RegistrationChanged);
    lf.generation(0, "ak-3", RotationReason::RegistrationChanged);
    let records = lf.list.generations.clone();
    let ak3 = &lf.aks[2];
    let chain = |ws: &[AccountKeyWraps]| KeyChain::unchecked(ws.iter().cloned());
    let held = chain(&lf.wraps);
    let ak2 = ok("ak-chain-001", ak3.walk(2, &records, &held));
    let ak1 = ok("ak-chain-001", ak3.walk(1, &records, &held));
    assert!(same_account_key(&ak2, &lf.aks[1]) && same_account_key(&ak1, &lf.aks[0]));
    let rec_hex =
        |rs: &[AccountKeyGeneration]| Value::Array(rs.iter().map(|r| hex(&r.to_bytes())).collect());
    let wraps_hex =
        |ws: &[AccountKeyWraps]| Value::Array(ws.iter().map(|w| hex(&w.to_bytes())).collect());
    let base = |id_: &str, d: &str| {
        V::new(id_, d)
            .ih("user_id", lf.user().as_bytes())
            .ih("ak_3", &det32("ak-3"))
            .i("k", 1)
    };
    let mut v = vec![
        base(
            "ak-chain-001",
            "Walk from AK_3 down to AK_1, each link key-confirmed",
        )
        .i("records", rec_hex(&records))
        .i("wraps", wraps_hex(&lf.wraps))
        .mh("awk_3", ak3.awk().unwrap().expose())
        .mh("awk_2", lf.aks[1].awk().unwrap().expose())
        .oh("ak_2", &det32("ak-2"))
        .oh("ak_1", &det32("ak")),
    ];
    let mut other = lf.wraps.clone();
    other[2].previous_wrap = lf.wraps[1].previous_wrap.clone();
    v.push(
        base(
            "ak-chain-other-wrap",
            "Generation 3's chain wrap replaced by generation 2's, which record 3 does not name",
        )
        .i("records", rec_hex(&records))
        .i("wraps", wraps_hex(&other))
        .reject("HashMismatch", ak3.walk(1, &records, &chain(&other))),
    );
    let mut named = records.clone();
    named[2].previous_wrap_hash = records[1].previous_wrap_hash;
    v.push(
        base(
            "ak-chain-other-context",
            "The same wraps, and record 3 names that wrap too: it was made under generation 2's context",
        )
        .i("records", rec_hex(&named))
        .i("wraps", wraps_hex(&other))
        .reject("DecryptFailed", ak3.walk(1, &named, &chain(&other))),
    );
    let mut wrong = records.clone();
    wrong[1].uek_public_key = pk(&kp("other-uek"));
    v.push(
        base(
            "ak-chain-key-mismatch",
            "Generation 2's published uek_public_key is not UEK_2 of the AK_2 that link 3 yields",
        )
        .i("records", rec_hex(&wrong))
        .i("wraps", wraps_hex(&lf.wraps))
        .reject("KeyMismatch", ak3.walk(1, &wrong, &held)),
    );
    file("ak-chain", "01-keys.md", "3.3", v)
}

/// Item 8's generation 2 (168 bytes), in an `account_key_generation` entry after the genesis.
pub(super) fn generation_2() -> Vec<V> {
    let lf = ListFx::new();
    let kit = lf.kit;
    let (record, wraps, _) = lf.record("ak-2", RotationReason::RegistrationChanged, &kit);
    let bytes = record.to_bytes();
    assert_eq!(bytes.len(), 168, "generation 2 record");
    let check = |r: AccountKeyGeneration| {
        let mut l = ListFx::new();
        let e = l.sign_entry(0, &DeviceListPayload::AccountKeyGeneration { record: r });
        (l.apply(&e), e)
    };
    let (res, entry) = check(record.clone());
    ok("account-key-generation-002", res);
    let genesis = hex(&lf.entries[0]);
    let base = |id_: &str, d: &str| {
        V::new(id_, d)
            .i("genesis", genesis.clone())
            .ih("ak_1", &det32("ak"))
            .ih("ak_2", &det32("ak-2"))
    };
    let mut v = vec![
        base(
            "account-key-generation-002",
            "Generation 2's record (168 bytes), accepted in an account_key_generation entry",
        )
        .ih("entry", &entry)
        .oh("record", &bytes)
        .oh("wraps", &wraps.to_bytes()),
    ];
    let mut push = |name: &str, d: &str, code: &str, r: AccountKeyGeneration| {
        let (res, entry) = check(r);
        v.push(
            base(&format!("account-key-generation-2-{name}"), d)
                .ih("entry", &entry)
                .reject(code, res),
        );
    };
    let mut r = record.clone();
    r.generation = nz(3);
    push(
        "gap",
        "Generation 3 after generation 1",
        "GenerationOutOfOrder",
        r,
    );
    let mut r = record.clone();
    r.generation = nz(1);
    push("repeat", "Generation 1 again", "GenerationOutOfOrder", r);
    let mut r = record.clone();
    r.previous_wrap_hash = None;
    push(
        "previous-wrap-absent",
        "Generation 2 without previous_wrap_hash",
        "Malformed",
        r,
    );
    let mut r = record.clone();
    r.uek_public_key = lf.list.generations[0].uek_public_key;
    push(
        "duplicate-key",
        "uek_public_key equal to UEK_1",
        "Duplicate",
        r,
    );
    let mut r = record.clone();
    let (_, other) = kit_keys_of("rks-2", &lf.user());
    r.recovery_key_hash = pk(&other).key_hash(KeyUsage::KitEncryption);
    push(
        "recovery-key-hash",
        "recovery_key_hash of a kit that is not active",
        "WrongRecipient",
        r,
    );
    let mut r = record.clone();
    r.reason = RotationReason::SignUp;
    push(
        "sign-up",
        "Generation 2 with reason sign_up (01 V-4)",
        "Malformed",
        r,
    );
    let mut r = record.clone();
    r.reason = RotationReason::Recovered;
    push(
        "reason-recovered",
        "Reason recovered, which 03 section 2.2 accepts only in recovery_reset",
        "InvalidTransition",
        r,
    );
    v.extend(wraps_cases("2", &record, &wraps));
    v
}

/// What the server hands out for a record (01 section 2.6): accepted only if it is exactly what
/// the record names.
pub(super) fn wraps_cases(
    generation: &str,
    record: &AccountKeyGeneration,
    wraps: &AccountKeyWraps,
) -> Vec<V> {
    let case = |name: &str, d: &str, w: &AccountKeyWraps| {
        let v = V::new(format!("account-key-wraps-{generation}-{name}"), d)
            .ih("record", &record.to_bytes())
            .ih("wraps", &w.to_bytes());
        (v, w.check(record))
    };
    let (v, accepted) = case("001", "The wraps that the record names", wraps);
    ok("account-key-wraps", accepted);
    let mut out = vec![v];
    let mut push = |name: &str, d: &str, code: &str, w: AccountKeyWraps| {
        let (v, res) = case(name, d, &w);
        out.push(v.reject(code, res));
    };
    let mut w = wraps.clone();
    w.recovery_wrap.ciphertext = flipped(&w.recovery_wrap.ciphertext);
    push(
        "other-recovery-wrap",
        "One bit of the recovery wrap changed",
        "HashMismatch",
        w,
    );
    let mut w = wraps.clone();
    w.recovery_wrap.ciphertext =
        Bytes::new(w.recovery_wrap.ciphertext[..47].to_vec()).expect("shorter");
    push(
        "recovery-wrap-47",
        "47-byte recovery_wrap ciphertext",
        "Malformed",
        w,
    );
    let mut w = wraps.clone();
    w.generation = nz(w.generation.get() + 1);
    push(
        "other-generation",
        "The right wraps under another generation number",
        "Malformed",
        w,
    );
    let mut w = wraps.clone();
    match &mut w.previous_wrap {
        Some(b) => {
            b.ciphertext = flipped(&b.ciphertext);
            push(
                "other-previous-wrap",
                "One bit of the chain wrap changed",
                "HashMismatch",
                w,
            );
            let mut w = wraps.clone();
            w.previous_wrap = None;
            push(
                "previous-wrap-absent",
                "The chain wrap that the record names is missing",
                "Malformed",
                w,
            );
        }
        none => {
            *none = Some(AeadBox {
                nonce: [0; 24],
                ciphertext: Bytes::new(det("previous", 48)).expect("48 bytes"),
            });
            push(
                "previous-wrap-present",
                "A chain wrap beside generation 1, whose record names none",
                "Malformed",
                w,
            );
        }
    }
    out
}

fn flipped(b: &Bytes<48>) -> Bytes<48> {
    let mut b = b.to_vec();
    b[0] ^= 1;
    Bytes::new(b).expect("the same length")
}

/// Item 5's last negative: a wrap whose recipient the verifier's pinned list has removed
/// (01 section 2.7, Recipient row), and the same wrap accepted before the removal.
pub(super) fn removed_recipient() -> Vec<V> {
    let mut lf = ListFx::new();
    let b = lf.add("device-b", 0);
    let kek = lf.fx.kek();
    let user = lf.user();
    let enc_b = pk(&lf.devs[b].enc);
    let dref = DeviceKeyRef {
        user_id: user,
        device_id: lf.devs[b].id,
        key_hash: enc_b.key_hash(KeyUsage::DeviceEncryption),
    };
    let (body, _) = scripted(
        &[
            &det("removed-wrap-nonce", 24),
            &det("removed-wrap-ikme", 32),
        ],
        || seal_device_wrap(&lf.aks[0], &kek, dref, &enc_b),
    );
    let body = body.expect("wrap");
    lf.counter += 1;
    let tbs = StatementTbs {
        suite: SUITE_S1,
        statement_type: StatementType::KeyWrap.code(),
        signer_user_id: user,
        signer_device_id: lf.devs[0].id,
        signer_key_hash: lf.devs[0].hash(),
        signer_counter: lf.counter,
        created_at: CREATED_AT + lf.counter,
        chain: None,
        observed_heads: Set::new(vec![lf.list.head.clone()]).expect("heads"),
        payload: Bytes::new(
            KeyWrapPayload {
                body: body.clone(),
                grant_id: None,
            }
            .to_bytes(),
        )
        .expect("payload"),
    };
    let wrap = SignedStatement::sign(tbs.clone(), |l, m| {
        arg_crypto::ecdsa::sign(&lf.devs[0].sig, l, m)
    })
    .expect("sign")
    .to_bytes();
    let at_1 = ok(
        "ak-to-device-recipient-active",
        lf.list.check_ak_wrap(&tbs, &body),
    );
    assert_eq!(at_1, 1);
    let entries_1: Vec<Value> = lf.entries.iter().map(|e| hex(e)).collect();
    lf.remove(b, 0, RemoveDeviceReason::Retired);
    let entries_2: Vec<Value> = lf.entries.iter().map(|e| hex(e)).collect();
    vec![
        V::new(
            "ak-to-device-recipient-active",
            "A wrap to device B, verified at a pinned list where B is active",
        )
        .i("entries", Value::Array(entries_1))
        .ih("key_wrap_statement", &wrap)
        .o("generation", 1),
        V::new(
            "ak-to-device-removed-recipient",
            "The same wrap, verified at a pinned list where B has been removed",
        )
        .i("entries", Value::Array(entries_2))
        .ih("key_wrap_statement", &wrap)
        .reject("Unauthorized", lf.list.check_ak_wrap(&tbs, &body)),
    ]
}

/// Item 9 for personal accounts: 01 section 3.5, rules 3 and 5.
pub(super) fn rotation_cover() -> File {
    use RemoveDeviceReason as Why;
    use RotationReason as R;
    let mut v = Vec::new();

    // A removal, then a generation that covers it.
    let mut t = ListFx::new();
    let b = t.add("device-b", 0);
    t.remove(b, 0, Why::Lost);
    assert_eq!(t.list.uncovered(), [2]);
    t.generation(0, "cover-ak", R::DeviceRemoved);
    assert!(t.list.uncovered().is_empty());
    v.push(t.trace_vector(
        "rotation-cover-removal-covered",
        "A removes B (lost); generation 2 covers the removal",
    ));

    // The active kit was introduced by the removed device.
    let mut t = ListFx::new();
    let b = t.add("device-b", 0);
    t.replace_kit(b, "kit-b", R::RecoveryKitReplaced);
    t.remove(b, 0, Why::Compromised);
    t.generation(0, "cover-ak", R::DeviceRemoved);
    assert_eq!(t.list.uncovered(), [3]);
    v.push(t.trace_vector(
        "rotation-cover-kit-by-removed-device",
        "B replaces the kit, A removes B (compromised): generation 3 does not cover the removal \
         while B's kit is active (rule 5)",
    ));

    // The same with reason retired: rule 5 does not apply.
    let mut t = ListFx::new();
    let b = t.add("device-b", 0);
    t.replace_kit(b, "kit-b", R::RecoveryKitReplaced);
    t.remove(b, 0, Why::Retired);
    t.generation(0, "cover-ak", R::DeviceRemoved);
    assert!(t.list.uncovered().is_empty());
    v.push(t.trace_vector(
        "rotation-cover-retired",
        "As the previous trace with reason retired: covered",
    ));

    // The kit was introduced by a since-removed device that the removed device added.
    let mut t = ListFx::new();
    let b = t.add("device-b", 0);
    let c = t.add("device-c", b);
    t.replace_kit(c, "kit-c", R::RecoveryKitReplaced);
    t.remove(c, 0, Why::Retired);
    t.remove(b, 0, Why::Lost);
    t.generation(0, "cover-ak", R::DeviceRemoved);
    assert_eq!(t.list.uncovered(), [5]);
    v.push(t.trace_vector(
        "rotation-cover-kit-by-removed-descendant",
        "B adds C, C replaces the kit, A removes C, then B (lost): the generation does not cover \
         B's removal (rule 5)",
    ));

    // A remover that the removed device added replaces the kit in the same operation.
    let mut t = ListFx::new();
    let b = t.add("device-b", 0);
    let c = t.add("device-c", b);
    t.replace_kit(b, "kit-b", R::RecoveryKitReplaced);
    t.remove(b, c, Why::Lost);
    t.replace_kit(c, "kit-c", R::DeviceRemoved);
    assert!(t.list.uncovered().is_empty());
    v.push(t.trace_vector(
        "rotation-cover-remover-replaces-kit",
        "B adds C and replaces the kit; C removes B (lost) and replaces the kit with generation \
         4: covered, since C stays active",
    ));
    file("rotation-cover", "01-keys.md", "3.5", v)
}
