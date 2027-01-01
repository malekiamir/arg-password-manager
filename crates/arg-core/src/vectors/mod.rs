//! The spec vectors (00 section 11) of everything built so far: 01, 02, 03 for device lists, 05
//! and 06 for personal accounts, and 08's channel and addresses. Rosters, sharing, designees and
//! emergency access come with M4; each module says what it leaves out. `xtask` writes them to
//! `docs/spec/vectors/`; this module's test regenerates them and requires the checked-in files to
//! match byte for byte, apart from `generator.commit`.
//!
//! Each vector is produced by the product's own code: randomness is scripted through
//! `crate::rng`, keys are software keys with stated private scalars (rule 5), and every
//! `reject` vector is run through the same verifier, which must fail with the stated code before
//! the file is written.

mod addresses08;
mod adoption05;
mod auth02;
mod enroll06;
mod extension08;
mod generations01;
mod keys01;
mod lifecycle06;
mod local02;
mod logs03;
mod recovery06;
mod replay03;
mod traces06;
mod vault05;

use arg_crypto::keys::SoftwareKeyPair;
use arg_proto::types::{Id, PublicKey};
use serde_json::{Map, Value};

/// One vector file: its path under `docs/spec/vectors/` and its JSON.
pub struct File {
    /// For example `01-keys/kek-mp.json`.
    pub path: String,
    /// The file's content, with `generator.commit` empty.
    pub json: Value,
}

/// Every vector file, in a fixed order.
pub fn all() -> Vec<File> {
    let mut out = keys01::files();
    out.extend(auth02::files());
    out.extend(logs03::files());
    out.extend(vault05::files());
    out.extend(lifecycle06::files());
    out.extend(enroll06::files());
    out.extend(recovery06::files());
    out.extend(local02::files());
    out.extend(replay03::files());
    out.push(adoption05::vault_adoption());
    out.extend(traces06::files());
    out.extend(extension08::files());
    out.push(addresses08::addresses());
    out
}

/// The file's text: 2-space indent, LF line endings, a final newline (00 section 11, rule 2).
pub fn render(json: &Value) -> String {
    let mut s = serde_json::to_string_pretty(json).expect("vector JSON");
    s.push('\n');
    s
}

/// Lowercase hex (rule 3).
pub(crate) fn hex(b: &[u8]) -> Value {
    Value::String(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// A `u64` as a decimal string (rule 3).
pub(crate) fn u64s(x: u64) -> Value {
    Value::String(x.to_string())
}

/// One vector (rule 2).
pub(crate) struct V {
    id: String,
    description: String,
    inputs: Map<String, Value>,
    randomness: Vec<Value>,
    intermediates: Map<String, Value>,
    outputs: Map<String, Value>,
    error: Option<String>,
}

impl V {
    pub fn new(id: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            description: description.into(),
            inputs: Map::new(),
            randomness: Vec::new(),
            intermediates: Map::new(),
            outputs: Map::new(),
            error: None,
        }
    }

    pub fn i(mut self, k: &str, v: impl Into<Value>) -> Self {
        self.inputs.insert(k.into(), v.into());
        self
    }

    pub fn ih(self, k: &str, b: &[u8]) -> Self {
        self.i(k, hex(b))
    }

    /// The draws of `Random`, in the order consumed (rule 4).
    pub fn r(mut self, draws: &[Vec<u8>]) -> Self {
        self.randomness.extend(draws.iter().map(|d| hex(d)));
        self
    }

    pub fn m(mut self, k: &str, v: impl Into<Value>) -> Self {
        self.intermediates.insert(k.into(), v.into());
        self
    }

    pub fn mh(self, k: &str, b: &[u8]) -> Self {
        self.m(k, hex(b))
    }

    pub fn o(mut self, k: &str, v: impl Into<Value>) -> Self {
        self.outputs.insert(k.into(), v.into());
        self
    }

    pub fn oh(self, k: &str, b: &[u8]) -> Self {
        self.o(k, hex(b))
    }

    /// Marks the vector `reject` with `code`, after checking that `result` fails with it.
    pub fn reject<T>(mut self, code: &str, result: Result<T, impl Into<crate::Error>>) -> Self {
        let got = match result {
            Ok(_) => panic!("vector {}: accepted, expected {code}", self.id),
            Err(e) => name(&e.into()),
        };
        assert_eq!(got, code, "vector {}", self.id);
        self.error = Some(code.into());
        self
    }

    /// As [`V::reject`] for checks that report a transport code.
    pub fn reject_code<T>(
        mut self,
        code: &str,
        result: Result<T, arg_proto::transport::ErrorCode>,
    ) -> Self {
        let got = match result {
            Ok(_) => panic!("vector {}: accepted, expected {code}", self.id),
            Err(e) => format!("{e:?}"),
        };
        assert_eq!(got, code, "vector {}", self.id);
        self.error = Some(code.into());
        self
    }

    fn json(self) -> Value {
        let mut m = Map::new();
        m.insert("id".into(), self.id.into());
        m.insert("description".into(), self.description.into());
        m.insert("inputs".into(), Value::Object(self.inputs));
        m.insert("randomness".into(), Value::Array(self.randomness));
        m.insert("intermediates".into(), Value::Object(self.intermediates));
        m.insert("outputs".into(), Value::Object(self.outputs));
        match self.error {
            None => {
                m.insert("expect".into(), "accept".into());
            }
            Some(e) => {
                m.insert("expect".into(), "reject".into());
                m.insert("error".into(), e.into());
            }
        }
        Value::Object(m)
    }
}

/// Checks that `result` succeeded, naming the vector on failure.
pub(crate) fn ok<T, E: Into<crate::Error>>(id: &str, result: Result<T, E>) -> T {
    match result {
        Ok(t) => t,
        Err(e) => panic!("vector {id}: rejected with {}", name(&e.into())),
    }
}

/// The spec's name for an error: the code of 00 section 10.2 or of the owning section.
pub(crate) fn name(e: &crate::Error) -> String {
    match e {
        crate::Error::Protocol(p) => format!("{p:?}"),
        other => format!("{other:?}"),
    }
}

/// A vector file of `spec` (for example `01-keys.md`) at `section`.
pub(crate) fn file(name: &str, spec: &str, section: &str, vectors: Vec<V>) -> File {
    let dir = spec.trim_end_matches(".md");
    let mut m = Map::new();
    m.insert("format".into(), "arg-vectors/1".into());
    m.insert("spec".into(), spec.into());
    m.insert("section".into(), section.into());
    m.insert("suite".into(), "ARG-S1".into());
    let mut g = Map::new();
    g.insert("name".into(), "arg-vectorgen".into());
    g.insert("version".into(), env!("CARGO_PKG_VERSION").into());
    g.insert("commit".into(), "".into());
    m.insert("generator".into(), Value::Object(g));
    m.insert(
        "vectors".into(),
        Value::Array(vectors.into_iter().map(V::json).collect()),
    );
    File {
        path: format!("{dir}/{name}.json"),
        json: Value::Object(m),
    }
}

/// Deterministic bytes named by `tag`: `H("arg-vectors/" || tag || u32 i)` blocks.
pub(crate) fn det(tag: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 32);
    let mut i = 0u32;
    while out.len() < n {
        let mut m = format!("arg-vectors/{tag}").into_bytes();
        m.extend_from_slice(&i.to_be_bytes());
        out.extend_from_slice(&arg_crypto::hash::h(&m));
        i += 1;
    }
    out.truncate(n);
    out
}

/// `det` as an array.
pub(crate) fn det32(tag: &str) -> [u8; 32] {
    det(tag, 32).try_into().expect("32 bytes")
}

/// A software key pair with the stated private scalar `det(tag)` (rule 5).
pub(crate) fn kp(tag: &str) -> SoftwareKeyPair {
    SoftwareKeyPair::from_private(&det(tag, 32)).expect("scalar in range")
}

/// Its public key.
pub(crate) fn pk(kp: &SoftwareKeyPair) -> PublicKey {
    PublicKey::new(kp.public()).expect("valid key")
}

/// A non-zero id named by `tag`.
pub(crate) fn id(tag: &str) -> Id {
    Id::new(det(tag, 16).try_into().expect("16 bytes")).expect("non-zero")
}

/// KD-4 and KD-5 for the kit secret `det(tag)`.
pub(crate) fn kit_keys_of(tag: &str, user: &Id) -> (SoftwareKeyPair, SoftwareKeyPair) {
    crate::keys::kit_keys(&arg_crypto::Secret::new(det32(tag)), user).expect("kit keys")
}

/// A change applied to a structure for a negative vector.
pub(crate) type Tweak<T> = fn(&mut T);

/// Runs `f` with `Random` scripted to `script` and returns what it drew, in order.
pub(crate) fn scripted<T>(script: &[&[u8]], f: impl FnOnce() -> T) -> (T, Vec<Vec<u8>>) {
    crate::rng::script::install(script.concat());
    let out = f();
    (out, crate::rng::script::finish())
}

/// The P-256 group order `n`.
pub(crate) const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// Rule 6's malformed variants of a valid signature: high-S, `r` or `s` equal to 0 or `n`. All
/// are `BadSignature`.
pub(crate) fn bad_signatures(sig: &[u8; 64]) -> Vec<(&'static str, [u8; 64])> {
    let with = |at: usize, v: [u8; 32]| {
        let mut s = *sig;
        s[at..at + 32].copy_from_slice(&v);
        s
    };
    vec![
        ("high-s", arg_crypto::ecdsa::high_s_variant(sig)),
        ("r-zero", with(0, [0; 32])),
        ("s-zero", with(32, [0; 32])),
        ("r-n", with(0, N)),
        ("s-n", with(32, N)),
    ]
}

/// One change of rule 6 to a signed statement, and the code it must fail with.
pub(crate) struct Tampered {
    pub name: &'static str,
    pub what: String,
    pub bytes: Vec<u8>,
    pub code: &'static str,
}

/// Rule 6 for the statement `bytes`, signed by `key`: a flipped bit in each field, the
/// malformed signatures, a trailing byte, and, signed again after the change, another label,
/// another suite, two observed heads out of order and one more than allowed. `codes` gives the
/// code of a field where the usual one does not apply: a registered type or log kind that is
/// not expected there is `Malformed`, not `UnknownType`.
pub(crate) fn tampered(
    bytes: &[u8],
    key: &SoftwareKeyPair,
    codes: &[(&str, &'static str)],
) -> Vec<Tampered> {
    use arg_proto::Encode;
    use arg_proto::envelope::{HeadRef, OBSERVED_HEADS_MAX, SignedStatement};
    use arg_proto::registry::{LogKind, StatementType};
    let s: SignedStatement = decode(bytes).expect("statement");
    let label = StatementType::from_code(s.tbs.statement_type)
        .expect("type")
        .label();
    let (tbs, sig) = bytes.split_at(bytes.len() - 64);
    // StatementTbs (00 section 7.1): 84 bytes, then the optional chain (1 + 58) and the set.
    let heads_at = 85 + if s.tbs.chain.is_some() { 58 } else { 0 };
    let heads_end = heads_at + 4 + 58 * s.tbs.observed_heads.len();
    // The last byte of each field.
    let mut fields = vec![
        ("suite", 1, "UnknownSuite"),
        ("statement_type", 3, "UnknownType"),
        ("signer_user_id", 19, "UnknownSigner"),
        ("signer_device_id", 35, "UnknownSigner"),
        ("signer_key_hash", 67, "UnknownSigner"),
        ("signer_counter", 75, "BadSignature"),
        ("created_at", 83, "BadSignature"),
    ];
    if s.tbs.chain.is_some() {
        fields.extend([
            ("chain.log_kind", 86, "UnknownType"),
            ("chain.log_id", 102, "BadSignature"),
            ("chain.seq", 110, "BadSignature"),
            ("chain.prev", 142, "BadSignature"),
        ]);
    }
    if !s.tbs.observed_heads.is_empty() {
        fields.push(("observed_heads", heads_end - 1, "BadSignature"));
    }
    fields.push(("payload", tbs.len() - 1, "BadSignature"));
    fields.push(("signature", bytes.len() - 1, "BadSignature"));
    let code = |name: &str, usual| {
        codes
            .iter()
            .find(|(n, _)| *n == name)
            .map_or(usual, |(_, c)| *c)
    };
    let mut out: Vec<Tampered> = fields
        .into_iter()
        .map(|(name, at, usual)| {
            // The last bit of a sequence number can make it 0, a genesis: another case.
            let (bit, mask) = match name {
                "chain.seq" => ("Bit 4", 0x10),
                _ => ("The last bit", 1),
            };
            let mut changed = bytes.to_vec();
            changed[at] ^= mask;
            Tampered {
                name,
                what: format!("{bit} of {name} flipped"),
                bytes: changed,
                code: code(name, usual),
            }
        })
        .collect();
    for (name, bad) in bad_signatures(sig.try_into().expect("64 bytes")) {
        out.push(Tampered {
            name,
            what: "Signature variant (00 section 11, rule 6)".into(),
            bytes: [tbs, &bad[..]].concat(),
            code: "BadSignature",
        });
    }
    out.push(Tampered {
        name: "trailing",
        what: "One byte after the statement".into(),
        bytes: [bytes, &[0][..]].concat(),
        code: "Malformed",
    });
    let mut signed = |name, what: &str, tbs: Vec<u8>, label, code| {
        let sig = arg_crypto::ecdsa::sign(key, label, &tbs).expect("sign");
        out.push(Tampered {
            name,
            what: what.into(),
            bytes: [&tbs[..], &sig[..]].concat(),
            code,
        });
    };
    signed(
        "wrong-label",
        "Signed under arg/S1/sig/session-auth",
        tbs.to_vec(),
        arg_crypto::reg::SIG_SESSION_AUTH,
        "BadSignature",
    );
    let mut suite2 = tbs.to_vec();
    suite2[1] = 2;
    signed(
        "wrong-suite",
        "Suite 0x0002, signed",
        suite2,
        label,
        "UnknownSuite",
    );
    let mut heads: Vec<Vec<u8>> = (0..=OBSERVED_HEADS_MAX)
        .map(|i| {
            HeadRef {
                log_kind: LogKind::Roster,
                log_id: id(&format!("unfollowed-{i}")),
                seq: 1,
                entry_hash: arg_proto::types::Hash(det32(&format!("unfollowed-head-{i}"))),
            }
            .to_bytes()
        })
        .collect();
    heads.sort();
    let with_heads = |set: &[Vec<u8>]| {
        let content = set.concat();
        let len = (content.len() as u32).to_be_bytes();
        [&tbs[..heads_at], &len[..], &content[..], &tbs[heads_end..]].concat()
    };
    signed(
        "unsorted-heads",
        "Two observed heads in descending order, signed",
        with_heads(&[heads[1].clone(), heads[0].clone()]),
        label,
        "Malformed",
    );
    signed(
        "too-many-heads",
        "17 observed heads, one over the maximum, signed",
        with_heads(&heads),
        label,
        "Malformed",
    );
    out
}

/// `bytes` with bit 0 of byte `at` flipped.
pub(crate) fn flip(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[at] ^= 1;
    b
}

/// Decodes `bytes` strictly, for negative vectors on encodings.
pub(crate) fn decode<T: arg_proto::Decode>(bytes: &[u8]) -> Result<T, arg_proto::Error> {
    T::from_bytes(bytes)
}

/// `DEPLOYMENT_ID` of every vector.
pub(crate) const DEPLOYMENT: &str = "arg-vectors.example";
/// `created_at` of the first statement; later ones add their counter.
pub(crate) const CREATED_AT: u64 = 1_798_761_600_000;

/// The stated keys and ids shared by the 01, 03 and 06 vectors: one user, one device, one kit.
pub(crate) struct Fx {
    pub user: Id,
    pub device_id: Id,
    pub slot_id: Id,
    pub dk_sig: SoftwareKeyPair,
    pub dk_enc: SoftwareKeyPair,
    pub rks: arg_crypto::Secret<32>,
    pub kit_sig: SoftwareKeyPair,
    pub kit_enc: SoftwareKeyPair,
    pub export_key: Vec<u8>,
}

impl Fx {
    pub fn new() -> Self {
        let user = id("user");
        let rks = arg_crypto::Secret::new(det32("rks"));
        let (kit_sig, kit_enc) = crate::keys::kit_keys(&rks, &user).expect("kit keys");
        Self {
            user,
            device_id: id("device"),
            slot_id: id("slot"),
            dk_sig: kp("device-sig"),
            dk_enc: kp("device-enc"),
            rks,
            kit_sig,
            kit_enc,
            export_key: det("export-key", 64),
        }
    }

    pub fn sig_pk(&self) -> PublicKey {
        pk(&self.dk_sig)
    }

    pub fn enc_pk(&self) -> PublicKey {
        pk(&self.dk_enc)
    }

    pub fn kit_sig_pk(&self) -> PublicKey {
        pk(&self.kit_sig)
    }

    pub fn kit_enc_pk(&self) -> PublicKey {
        pk(&self.kit_enc)
    }

    /// `KeyHash(0x0001, DK_sig)`: the genesis introducer.
    pub fn device_hash(&self) -> arg_proto::types::Hash {
        self.sig_pk()
            .key_hash(arg_proto::registry::KeyUsage::DeviceSigning)
    }

    pub fn kek(&self) -> arg_crypto::Secret<32> {
        crate::keys::kek_mp(&self.export_key, &self.user).expect("KD-1")
    }

    /// `AK_1` with the stated key `det("ak")`.
    pub fn ak(&self) -> crate::keys::AccountKey {
        crate::keys::AccountKey::from_parts(
            self.user,
            crate::keys::GENERATION_1,
            arg_crypto::Secret::new(det32("ak")),
        )
    }

    /// `DeviceKeyRef` of `DK_enc`.
    pub fn enc_ref(&self) -> arg_proto::keys::DeviceKeyRef {
        arg_proto::keys::DeviceKeyRef {
            user_id: self.user,
            device_id: self.device_id,
            key_hash: self
                .enc_pk()
                .key_hash(arg_proto::registry::KeyUsage::DeviceEncryption),
        }
    }

    /// Generation 1's record and the wraps it names by hash, the recovery wrap sealed with
    /// `ikmE = det("recovery-ikme")`.
    pub fn record(
        &self,
    ) -> (
        arg_proto::keys::AccountKeyGeneration,
        arg_proto::keys::AccountKeyWraps,
        Vec<Vec<u8>>,
    ) {
        let ak = self.ak();
        let (wrap, draws) = scripted(&[&det("recovery-ikme", 32)], || {
            crate::keys::seal_recovery_wrap(&ak, &self.slot_id, &self.kit_enc_pk())
        });
        let wraps = arg_proto::keys::AccountKeyWraps {
            generation: crate::keys::GENERATION_1,
            previous_wrap: None,
            recovery_wrap: wrap.expect("recovery wrap"),
        };
        let record = arg_proto::keys::AccountKeyGeneration {
            generation: crate::keys::GENERATION_1,
            uek_public_key: ak.uek_public().expect("KD-3"),
            reason: arg_proto::keys::RotationReason::SignUp,
            previous_wrap_hash: None,
            recovery_key_hash: self
                .kit_enc_pk()
                .key_hash(arg_proto::registry::KeyUsage::KitEncryption),
            recovery_wrap_hash: wraps.hashes().1,
        };
        (record, wraps, draws)
    }

    /// The genesis `KeyPossessionTBS` of a record (03 section 2.1).
    pub fn possession_tbs(
        &self,
        purpose: arg_proto::logs::PossessionPurpose,
        user: Id,
        slot: Id,
        sig_pk: PublicKey,
        enc_pk: PublicKey,
        introducer: arg_proto::types::Hash,
    ) -> arg_proto::logs::KeyPossessionTBS {
        arg_proto::logs::KeyPossessionTBS::genesis(purpose, user, slot, sig_pk, enc_pk, introducer)
    }

    /// The first device's record, its possession signed over `introducer`.
    pub fn device_record(
        &self,
        introducer: arg_proto::types::Hash,
    ) -> arg_proto::logs::DeviceRecord {
        use arg_proto::Encode;
        let tbs = self.possession_tbs(
            arg_proto::logs::PossessionPurpose::Device,
            self.user,
            self.device_id,
            self.sig_pk(),
            self.enc_pk(),
            introducer,
        );
        arg_proto::logs::DeviceRecord {
            device_id: self.device_id,
            sig_pk: self.sig_pk(),
            enc_pk: self.enc_pk(),
            key_storage: arg_proto::registry::KeyStorage::SecureEnclave,
            attestation_hash: None,
            possession: arg_proto::types::Signature(
                arg_crypto::ecdsa::sign(
                    &self.dk_sig,
                    arg_crypto::reg::SIG_KEY_POSSESSION,
                    &tbs.to_bytes(),
                )
                .expect("sign"),
            ),
        }
    }

    /// The kit's record with `enc_pk`, its possession signed by `RK_sig` over `introducer`.
    pub fn kit_record(
        &self,
        enc_pk: PublicKey,
        introducer: arg_proto::types::Hash,
    ) -> arg_proto::logs::RecoveryKitRecord {
        use arg_proto::Encode;
        let tbs = self.possession_tbs(
            arg_proto::logs::PossessionPurpose::RecoveryKit,
            self.user,
            self.slot_id,
            self.kit_sig_pk(),
            enc_pk,
            introducer,
        );
        arg_proto::logs::RecoveryKitRecord {
            slot_id: self.slot_id,
            sig_pk: self.kit_sig_pk(),
            enc_pk,
            possession: arg_proto::types::Signature(
                arg_crypto::ecdsa::sign(
                    &self.kit_sig,
                    arg_crypto::reg::SIG_KEY_POSSESSION,
                    &tbs.to_bytes(),
                )
                .expect("sign"),
            ),
        }
    }

    /// A statement signed by `DK_sig` with counter `counter`.
    pub fn statement(
        &self,
        counter: u64,
        ty: arg_proto::registry::StatementType,
        chain: Option<arg_proto::envelope::ChainLink>,
        observed: Vec<arg_proto::envelope::HeadRef>,
        payload: Vec<u8>,
    ) -> arg_proto::envelope::StatementTbs {
        arg_proto::envelope::StatementTbs {
            suite: arg_proto::registry::SUITE_S1,
            statement_type: ty.code(),
            signer_user_id: self.user,
            signer_device_id: self.device_id,
            signer_key_hash: self.device_hash(),
            signer_counter: counter,
            created_at: CREATED_AT + counter,
            chain,
            observed_heads: arg_proto::types::Set::new(observed).expect("heads"),
            payload: arg_proto::types::Bytes::new(payload).expect("payload"),
        }
    }

    /// Signs `tbs` with `DK_sig`.
    pub fn sign(
        &self,
        tbs: arg_proto::envelope::StatementTbs,
    ) -> arg_proto::envelope::SignedStatement {
        arg_proto::envelope::SignedStatement::sign(tbs, |label, m| {
            arg_crypto::ecdsa::sign(&self.dk_sig, label, m)
        })
        .expect("sign")
    }

    /// A device-list genesis carrying `first_device`, `kit` and `record`.
    pub fn genesis(
        &self,
        first_device: arg_proto::logs::DeviceRecord,
        kit: arg_proto::logs::RecoveryKitRecord,
        record: arg_proto::keys::AccountKeyGeneration,
        observed: Vec<arg_proto::envelope::HeadRef>,
    ) -> arg_proto::envelope::StatementTbs {
        use arg_proto::Encode;
        self.statement(
            1,
            arg_proto::registry::StatementType::DeviceListEntry,
            Some(arg_proto::envelope::ChainLink {
                log_kind: arg_proto::registry::LogKind::DeviceList,
                log_id: self.user,
                seq: 0,
                prev: arg_proto::types::Hash::ZERO,
            }),
            observed,
            arg_proto::logs::DeviceListPayload::Genesis {
                first_device,
                recovery_kit: kit,
                record,
            }
            .to_bytes(),
        )
    }

    /// 00 section 7.4, steps 1 to 8, then the genesis row (03 section 3.2), on statement bytes.
    pub fn verify_genesis(&self, bytes: &[u8]) -> Result<arg_proto::logs::Genesis, crate::Error> {
        use arg_proto::envelope::{Expectation, MemoryState, Verdict, verify};
        let expect = Expectation {
            suite: arg_proto::registry::SUITE_S1,
            types: &[arg_proto::registry::StatementType::DeviceListEntry],
            log: Some((arg_proto::registry::LogKind::DeviceList, self.user)),
            genesis_key: Some(self.sig_pk()),
        };
        let Verdict::New(c) = verify(bytes, &expect, &MemoryState::default())? else {
            return Err(crate::Error::Internal);
        };
        Ok(arg_proto::logs::check_genesis(
            &c.statement.tbs,
            &self.user,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::Value;

    /// docs/m1/DESIGN.md section 8.2: the checked-in vectors are what the code produces now.
    #[test]
    fn checked_in_vectors_match_the_code() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/vectors");
        for f in super::all() {
            let path = root.join(&f.path);
            let text = std::fs::read_to_string(&path).unwrap_or_else(|_| {
                panic!("{} is missing: run `cargo run -p xtask -- vectors`", f.path)
            });
            let mut on_disk: Value = serde_json::from_str(&text).expect("JSON");
            assert_eq!(
                super::render(&on_disk),
                text,
                "{}: not in canonical form",
                f.path
            );
            on_disk["generator"]["commit"] = Value::String(String::new());
            assert!(
                super::render(&on_disk) == super::render(&f.json),
                "{} differs from what the code produces: run `cargo run -p xtask -- vectors`",
                f.path
            );
        }
    }
}
