//! Structures of docs/spec/03-logs.md section 2: shared structures (2.1), device-list entries
//! (2.2), fingerprints and fork evidence (2.7), and the `DirectoryEntry` of 2.9 that 05's item
//! schema embeds; and the replay of a device list (3.1, 3.2). Roster entries, roles,
//! checkpoints and invites (2.3 to 2.6) come with M4.

use crate::Error;
use crate::codec::{Decode, Encode, Reader};
use crate::envelope::{
    Checked, Expectation, HeadRef, SignedStatement, VerifiedState, authenticate,
};
use crate::keys::{AccountKeyGeneration, AccountKeyWraps};
use crate::platform::ActivationRecord;
use crate::registry::{KeyStorage, KeyUsage, LogKind, StatementType};
use crate::types::{Bytes, Hash, Id, PublicKey, Signature, Text};

/// Largest encoded `AttestationEvidence` (07).
pub const ATTESTATION_MAX: u32 = 32_768;
/// Largest `device_activation.activation`, an encoded `ActivationRecord` of 170 bytes (07
/// sections 2.5, 3.17).
pub const ACTIVATION_MAX: u32 = 256;
/// Most active recovery designations (03 section 3.2).
pub const DESIGNATIONS_MAX: usize = 16;

// 2.1 Shared structures.

arg_struct! {
    /// `DeviceRecord` (03 section 2.1): a device's public keys and possession signature.
    pub struct DeviceRecord {
        /// The device.
        pub device_id: Id,
        /// `DK_sig`, usage `0x0001`.
        pub sig_pk: PublicKey,
        /// `DK_enc`, usage `0x0002`.
        pub enc_pk: PublicKey,
        /// Code field: `KeyStorage` (07 section 2.1).
        pub key_storage: KeyStorage,
        /// [`evidence_hash`] of the device's `AttestationEvidence` (07); absent if none.
        pub attestation_hash: Option<Hash>,
        /// Over [`KeyPossessionTBS`], purpose `0x0001`.
        pub possession: Signature,
    }
}

/// `EvidenceHash(e) = LH("arg/S1/hash/attestation-evidence", e)` over an encoded
/// `AttestationEvidence` (07 section 2.3), or `None` for zero bytes, which mean "no evidence".
pub fn evidence_hash(evidence: &[u8]) -> Option<Hash> {
    (!evidence.is_empty()).then(|| {
        Hash(arg_crypto::hash::lh(
            arg_crypto::reg::HASH_ATTESTATION_EVIDENCE,
            evidence,
        ))
    })
}

arg_struct! {
    /// `RecoveryKitRecord` (03 section 2.1): the Recovery Kit slot's public keys and possession
    /// signature.
    pub struct RecoveryKitRecord {
        /// The kit's `signer_device_id`.
        pub slot_id: Id,
        /// `RK_sig`, usage `0x0004`.
        pub sig_pk: PublicKey,
        /// `RK_enc`, usage `0x0005`.
        pub enc_pk: PublicKey,
        /// Over [`KeyPossessionTBS`], purpose `0x0002`.
        pub possession: Signature,
    }
}

code_enum! {
    /// `KeyPossessionTBS.purpose` (03 section 2.1). 06 MAY register more. An unlisted value is
    /// `Malformed`.
    pub enum PossessionPurpose, unlisted = Malformed {
        /// A device's keys ([`DeviceRecord`]).
        Device = 0x0001,
        /// The Recovery Kit's keys ([`RecoveryKitRecord`]).
        RecoveryKit = 0x0002,
    }
}

arg_struct! {
    /// `KeyPossessionTBS` (03 section 2.1): the only structure signed under
    /// `arg/S1/sig/key-possession`, with the private key of `sig_pk`.
    pub struct KeyPossessionTBS {
        /// The suite, `0x0001`. Kept as a raw `u16`, as in `StatementTbs`, so that an
        /// unsupported suite can be reported as `UnknownSuite`.
        pub suite: u16,
        /// Device or Recovery Kit.
        pub purpose: PossessionPurpose,
        /// The device list's `log_id`.
        pub user_id: Id,
        /// `device_id` or kit `slot_id`.
        pub slot_id: Id,
        /// The signing public key of the record.
        pub sig_pk: PublicKey,
        /// The encryption public key of the record.
        pub enc_pk: PublicKey,
        /// `signer_key_hash` of the entry that introduces these keys.
        pub introducer: Hash,
        /// `chain.prev` of that entry.
        pub prev: Hash,
    }
}

// 2.2 Device-list entries.

code_enum! {
    /// `DeviceListEntryType` (03 section 2.2). An unlisted value is `Malformed` (03 section 3.4,
    /// item 5).
    pub enum DeviceListEntryType, unlisted = Malformed {
        /// genesis.
        Genesis = 0x0001,
        /// add_device.
        AddDevice = 0x0002,
        /// remove_device.
        RemoveDevice = 0x0003,
        /// account_key_generation.
        AccountKeyGeneration = 0x0004,
        /// recovery_designation.
        RecoveryDesignation = 0x0005,
        /// replace_recovery_kit.
        ReplaceRecoveryKit = 0x0006,
        /// recovery_reset.
        RecoveryReset = 0x0007,
        /// device_activation.
        DeviceActivation = 0x0008,
    }
}

code_enum! {
    /// `remove_device.reason` (03 section 2.2). Advisory, but an unlisted value is `Malformed`.
    pub enum RemoveDeviceReason, unlisted = Malformed {
        /// retired.
        Retired = 0x0001,
        /// lost.
        Lost = 0x0002,
        /// compromised.
        Compromised = 0x0003,
        /// other.
        Other = 0x0004,
    }
}

code_enum! {
    /// `recovery_designation.action` (03 section 2.2). An unlisted value is `Malformed`.
    pub enum DesignationAction, unlisted = Malformed {
        /// add.
        Add = 0x0001,
        /// remove.
        Remove = 0x0002,
    }
}

/// `DeviceListPayload` (03 section 2.2): `select (DeviceListEntryType)`, the payload of a
/// device-list entry (statement type `0x0001`, log kind `0x0001`, `log_id = user_id`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "a payload is decoded one entry at a time; the cases mirror the spec"
)]
pub enum DeviceListPayload {
    /// `0x0001` genesis.
    Genesis {
        /// The first device, which signs the genesis.
        first_device: DeviceRecord,
        /// The first Recovery Kit.
        recovery_kit: RecoveryKitRecord,
        /// Generation 1 (01 section 2.6).
        record: AccountKeyGeneration,
    },
    /// `0x0002` add_device.
    AddDevice {
        /// The new device.
        device: DeviceRecord,
    },
    /// `0x0003` remove_device.
    RemoveDevice {
        /// The device removed.
        device_id: Id,
        /// Advisory.
        reason: RemoveDeviceReason,
    },
    /// `0x0004` account_key_generation.
    AccountKeyGeneration {
        /// The new generation (01 section 2.6).
        record: AccountKeyGeneration,
    },
    /// `0x0005` recovery_designation.
    RecoveryDesignation {
        /// Add or remove.
        action: DesignationAction,
        /// The designation's organization.
        org_id: Id,
        /// Entry hash of seq 0 of that organization's roster.
        roster_anchor: Hash,
        /// The designee.
        designee_user_id: Id,
        /// Entry hash of seq 0 of the designee's device list.
        designee_anchor: Hash,
    },
    /// `0x0006` replace_recovery_kit.
    ReplaceRecoveryKit {
        /// The new kit.
        recovery_kit: RecoveryKitRecord,
        /// The new generation, sealed to the new kit.
        record: AccountKeyGeneration,
    },
    /// `0x0007` recovery_reset.
    RecoveryReset {
        /// The recovering device.
        device: DeviceRecord,
        /// The new generation.
        record: AccountKeyGeneration,
        /// The new kit.
        recovery_kit: RecoveryKitRecord,
        /// `StatementHash` of a `0x000A` open (06).
        recovery_request: Hash,
    },
    /// `0x0008` device_activation.
    DeviceActivation {
        /// The device the record concerns.
        device_id: Id,
        /// `Encode(ActivationRecord)`, 170 bytes (07 sections 2.5, 3.17). The exact length is
        /// checked by the device-list rules (03 section 6.3, item 3), not at decode.
        activation: Bytes<ACTIVATION_MAX>,
    },
}

arg_struct! {
    /// `Detached` (03 section 2.2): what a device-list entry names by hash, sent beside it. An
    /// entry brings at most one generation and one device. The server keeps these apart from
    /// the entries and erases them with the account (03 section 4.1).
    pub struct Detached {
        /// Present iff the entry carries an [`AccountKeyGeneration`].
        pub wraps: Option<AccountKeyWraps>,
        /// `Encode(AttestationEvidence)` (07). Present iff the entry's [`DeviceRecord`] has an
        /// `attestation_hash`.
        pub evidence: Option<Bytes<ATTESTATION_MAX>>,
    }
}

impl Detached {
    /// The wraps of a generation, without evidence.
    pub fn wraps(w: AccountKeyWraps) -> Self {
        Self {
            wraps: Some(w),
            evidence: None,
        }
    }

    /// Nothing beside the entry.
    pub fn none() -> Self {
        Self {
            wraps: None,
            evidence: None,
        }
    }
}

impl DeviceListPayload {
    /// The generation this entry brings.
    pub const fn record(&self) -> Option<&AccountKeyGeneration> {
        match self {
            Self::Genesis { record, .. }
            | Self::AccountKeyGeneration { record }
            | Self::ReplaceRecoveryKit { record, .. }
            | Self::RecoveryReset { record, .. } => Some(record),
            _ => None,
        }
    }

    /// The device this entry brings.
    pub const fn device(&self) -> Option<&DeviceRecord> {
        match self {
            Self::Genesis { first_device, .. } => Some(first_device),
            Self::AddDevice { device } | Self::RecoveryReset { device, .. } => Some(device),
            _ => None,
        }
    }

    /// Whether `d` is exactly what this entry names: each part present iff it is named
    /// (`Malformed`), the wraps by [`AccountKeyWraps::check`], the evidence by its hash
    /// (`HashMismatch`).
    pub fn check_detached(&self, d: &Detached) -> Result<(), Error> {
        match (self.record(), &d.wraps) {
            (Some(r), Some(w)) => w.check(r)?,
            (None, None) => {}
            _ => return Err(Error::Malformed),
        }
        let named = self.device().and_then(|d| d.attestation_hash);
        match (named, &d.evidence) {
            (Some(h), Some(e)) if evidence_hash(e) == Some(h) => Ok(()),
            (Some(_), Some(_)) => Err(Error::HashMismatch),
            (None, None) => Ok(()),
            _ => Err(Error::Malformed),
        }
    }

    /// The entry type of this case.
    pub const fn entry_type(&self) -> DeviceListEntryType {
        match self {
            Self::Genesis { .. } => DeviceListEntryType::Genesis,
            Self::AddDevice { .. } => DeviceListEntryType::AddDevice,
            Self::RemoveDevice { .. } => DeviceListEntryType::RemoveDevice,
            Self::AccountKeyGeneration { .. } => DeviceListEntryType::AccountKeyGeneration,
            Self::RecoveryDesignation { .. } => DeviceListEntryType::RecoveryDesignation,
            Self::ReplaceRecoveryKit { .. } => DeviceListEntryType::ReplaceRecoveryKit,
            Self::RecoveryReset { .. } => DeviceListEntryType::RecoveryReset,
            Self::DeviceActivation { .. } => DeviceListEntryType::DeviceActivation,
        }
    }
}

impl Encode for DeviceListPayload {
    fn encode(&self, out: &mut Vec<u8>) {
        self.entry_type().encode(out);
        match self {
            Self::Genesis {
                first_device,
                recovery_kit,
                record,
            } => {
                first_device.encode(out);
                recovery_kit.encode(out);
                record.encode(out);
            }
            Self::AddDevice { device } => device.encode(out),
            Self::RemoveDevice { device_id, reason } => {
                device_id.encode(out);
                reason.encode(out);
            }
            Self::AccountKeyGeneration { record } => record.encode(out),
            Self::RecoveryDesignation {
                action,
                org_id,
                roster_anchor,
                designee_user_id,
                designee_anchor,
            } => {
                action.encode(out);
                org_id.encode(out);
                roster_anchor.encode(out);
                designee_user_id.encode(out);
                designee_anchor.encode(out);
            }
            Self::ReplaceRecoveryKit {
                recovery_kit,
                record,
            } => {
                recovery_kit.encode(out);
                record.encode(out);
            }
            Self::RecoveryReset {
                device,
                record,
                recovery_kit,
                recovery_request,
            } => {
                device.encode(out);
                record.encode(out);
                recovery_kit.encode(out);
                recovery_request.encode(out);
            }
            Self::DeviceActivation {
                device_id,
                activation,
            } => {
                device_id.encode(out);
                activation.encode(out);
            }
        }
    }
}

impl Decode for DeviceListPayload {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        use DeviceListEntryType as T;
        // Struct expressions evaluate their fields in the order written.
        Ok(match T::decode(r)? {
            T::Genesis => Self::Genesis {
                first_device: Decode::decode(r)?,
                recovery_kit: Decode::decode(r)?,
                record: Decode::decode(r)?,
            },
            T::AddDevice => Self::AddDevice {
                device: Decode::decode(r)?,
            },
            T::RemoveDevice => Self::RemoveDevice {
                device_id: Decode::decode(r)?,
                reason: Decode::decode(r)?,
            },
            T::AccountKeyGeneration => Self::AccountKeyGeneration {
                record: Decode::decode(r)?,
            },
            T::RecoveryDesignation => Self::RecoveryDesignation {
                action: Decode::decode(r)?,
                org_id: Decode::decode(r)?,
                roster_anchor: Decode::decode(r)?,
                designee_user_id: Decode::decode(r)?,
                designee_anchor: Decode::decode(r)?,
            },
            T::ReplaceRecoveryKit => Self::ReplaceRecoveryKit {
                recovery_kit: Decode::decode(r)?,
                record: Decode::decode(r)?,
            },
            T::RecoveryReset => Self::RecoveryReset {
                device: Decode::decode(r)?,
                record: Decode::decode(r)?,
                recovery_kit: Decode::decode(r)?,
                recovery_request: Decode::decode(r)?,
            },
            T::DeviceActivation => Self::DeviceActivation {
                device_id: Decode::decode(r)?,
                activation: Decode::decode(r)?,
            },
        })
    }
}

// 2.7 Fingerprints and fork evidence.

code_enum! {
    /// `FingerprintInput.kind` (03 section 2.7). An unlisted value is `Malformed`.
    pub enum FingerprintKind, unlisted = Malformed {
        /// A user's identity: the anchor of their device list.
        User = 0x0001,
        /// An organization's identity: the anchor of its roster.
        Organization = 0x0002,
        /// The state of a log: any head of it.
        LogState = 0x0003,
    }
}

arg_struct! {
    /// `FingerprintInput` (03 section 2.7).
    pub struct FingerprintInput {
        /// What the fingerprint identifies.
        pub kind: FingerprintKind,
        /// The anchor or head it is made from.
        pub head: HeadRef,
    }
}

impl FingerprintInput {
    /// `LH("arg/S1/hash/fingerprint", Encode(FingerprintInput))`. A head that is not of the
    /// kind named is `Malformed`.
    pub fn fingerprint(&self) -> Result<Hash, Error> {
        let anchor_of = match self.kind {
            FingerprintKind::User => Some(LogKind::DeviceList),
            FingerprintKind::Organization => Some(LogKind::Roster),
            FingerprintKind::LogState => None,
        };
        if anchor_of.is_some_and(|k| self.head.log_kind != k || self.head.seq != 0) {
            return Err(Error::Malformed);
        }
        Ok(Hash(arg_crypto::hash::lh(
            arg_crypto::reg::HASH_FINGERPRINT,
            &self.to_bytes(),
        )))
    }
}

/// How a fingerprint, or the key hash that stands for a device, is shown: 64 hex characters in
/// 16 groups of 4, never shortened (03 section 2.7).
pub fn fingerprint_text(h: &Hash) -> String {
    h.0.chunks(2)
        .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

code_enum! {
    /// `ForkEvidence.kind` (03 section 2.7). An unlisted value is `Malformed`.
    pub enum ForkKind, unlisted = Malformed {
        /// Two entries at one position of one log.
        ConflictingEntries = 0x0001,
        /// Two statements of one signer key with one counter.
        Equivocation = 0x0002,
        /// `first` names a head that `second`, the log's entry there, contradicts.
        ObservedHead = 0x0003,
    }
}

arg_struct! {
    /// `ForkEvidence` (03 section 2.7): two `SignedStatement`s that cannot both belong to one
    /// history. Not signed itself.
    pub struct ForkEvidence {
        /// How they contradict each other.
        pub kind: ForkKind,
        /// A `SignedStatement`.
        pub first: Bytes<{ crate::transport::STATEMENT_MAX }>,
        /// A `SignedStatement`.
        pub second: Bytes<{ crate::transport::STATEMENT_MAX }>,
    }
}

impl ForkEvidence {
    /// 03 section 3.8, step 5: both statements pass 00 section 7.4, steps 1 to 5, with every
    /// signer taken from the receiver's own state (a genesis entry's too), and contradict each
    /// other as the kind says; if they do not, the evidence is `Malformed`. Returns the logs it
    /// concerns. The receiver acts on those it follows and drops evidence that fails.
    pub fn check(
        &self,
        suite: u16,
        state: &impl VerifiedState,
    ) -> Result<Vec<(LogKind, Id)>, Error> {
        let open = |bytes: &[u8]| {
            let t = SignedStatement::from_bytes(bytes)?.tbs;
            let expect = Expectation {
                suite,
                types: StatementType::ALL,
                log: None,
                genesis_key: state
                    .signing_key(&t.signer_user_id, &t.signer_device_id)
                    .map(|(_, key)| key),
            };
            authenticate(bytes, &expect, state)
        };
        let (a, b) = (open(&self.first)?, open(&self.second)?);
        let position = |c: &Checked| {
            let link = c.statement.tbs.chain.as_ref()?;
            Some((link.log_kind, link.log_id, link.seq))
        };
        if a.statement_hash == b.statement_hash {
            return Err(Error::Malformed);
        }
        let logs = match self.kind {
            ForkKind::ConflictingEntries => match (position(&a), position(&b)) {
                (Some(p), Some(q)) if p == q => vec![(p.0, p.1)],
                _ => return Err(Error::Malformed),
            },
            ForkKind::Equivocation => {
                let (s, t) = (&a.statement.tbs, &b.statement.tbs);
                if s.signer_key_hash != t.signer_key_hash || s.signer_counter != t.signer_counter {
                    return Err(Error::Malformed);
                }
                let mut logs: Vec<_> = [position(&a), position(&b)]
                    .into_iter()
                    .flatten()
                    .map(|p| (p.0, p.1))
                    .collect();
                logs.dedup();
                logs
            }
            ForkKind::ObservedHead => {
                let (kind, id, seq) = position(&b).ok_or(Error::Malformed)?;
                let contradicted = a.statement.tbs.observed_heads.iter().any(|h| {
                    (h.log_kind, h.log_id, h.seq) == (kind, id, seq)
                        && h.entry_hash != b.statement_hash
                });
                if !contradicted {
                    return Err(Error::Malformed);
                }
                vec![(kind, id)]
            }
        };
        Ok(logs)
    }
}

// 2.9 Organization directory entries: only `DirectoryEntry`, which 05's `ItemRecordV1`
// embeds (05 section 2.2, item type `0x0004`).

code_enum! {
    /// `DirectoryEntry.kind` (03 section 2.9). An unlisted value is `Malformed`.
    pub enum DirectoryEntryKind, unlisted = Malformed {
        /// A member; `id` is a `user_id`.
        Member = 0x0001,
        /// A group; `id` is a `group_id`.
        Group = 0x0002,
        /// The organization; `id` is the `org_id`.
        Organization = 0x0003,
    }
}

arg_struct! {
    /// `DirectoryEntry` (03 section 2.9): the content of one item in an organization's
    /// directory vault. Defined here, ahead of the rest of 2.3 to 2.9, because 05's
    /// `ItemRecordV1` embeds it.
    pub struct DirectoryEntry {
        /// What `id` names.
        pub kind: DirectoryEntryKind,
        /// A `user_id`, `group_id` or `org_id`.
        pub id: Id,
        /// Display name.
        pub name: Text<256>,
        /// Members only; empty otherwise.
        pub email: Text<256>,
    }
}

// 3.2 Device-list transitions: the genesis row, shared by the server's sign-up commit and the
// client's replay so both ends run the same checks (plan section 5). The other rows are in
// [`DeviceList::apply`].

impl KeyPossessionTBS {
    /// The possession statement for a record introduced by a genesis entry (2.1, rule 1:
    /// `prev = zeros(32)`).
    pub fn genesis(
        purpose: PossessionPurpose,
        user_id: Id,
        slot_id: Id,
        sig_pk: PublicKey,
        enc_pk: PublicKey,
        introducer: Hash,
    ) -> Self {
        Self {
            suite: crate::registry::SUITE_S1,
            purpose,
            user_id,
            slot_id,
            sig_pk,
            enc_pk,
            introducer,
            prev: Hash::ZERO,
        }
    }

    /// Checks `possession` with the record's own `sig_pk` (2.1, rule 3). Errors: `BadSignature`
    /// for a malformed signature (high-S, `r` or `s` out of range; 00 section 11, rule 6), else
    /// `BadPossession`.
    pub fn verify(&self, possession: &Signature) -> Result<(), Error> {
        if !arg_crypto::ecdsa::is_canonical(&possession.0) {
            return Err(Error::BadSignature);
        }
        arg_crypto::ecdsa::verify(
            self.sig_pk.as_bytes(),
            arg_crypto::reg::SIG_KEY_POSSESSION,
            &self.to_bytes(),
            &possession.0,
        )
        .map_err(|_| Error::BadPossession)
    }
}

/// The content of a verified genesis entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Genesis {
    /// The first device, the genesis signer.
    pub first_device: DeviceRecord,
    /// The first Recovery Kit.
    pub recovery_kit: RecoveryKitRecord,
    /// Generation 1.
    pub record: AccountKeyGeneration,
}

/// The genesis row of 03 section 3.2, with the common checks and 01 section 2.6's V-1 to V-5,
/// for a statement that has passed 00 section 7.4, steps 1 to 8, as a device-list entry of
/// `user_id` (the signer's key is the genesis key, step 4's exception).
///
/// Errors, in check order: `Malformed` (payload or chain), `InvalidTransition` (not a genesis,
/// wrong position, signer or observed heads), `BadPossession`, `Duplicate` (the five keys),
/// `GenerationOutOfOrder` (V-1), `Malformed` (V-3, V-4), `WrongRecipient` (V-5).
pub fn check_genesis(tbs: &crate::envelope::StatementTbs, user_id: &Id) -> Result<Genesis, Error> {
    let payload = DeviceListPayload::from_bytes(&tbs.payload)?;
    let DeviceListPayload::Genesis {
        first_device: d,
        recovery_kit: kit,
        record,
    } = payload
    else {
        return Err(Error::InvalidTransition);
    };
    let chain = tbs.chain.as_ref().ok_or(Error::Malformed)?;
    let device_hash = d.sig_pk.key_hash(KeyUsage::DeviceSigning);
    let position_ok = chain.log_kind == LogKind::DeviceList
        && chain.seq == 0
        && chain.prev == Hash::ZERO
        && chain.log_id == *user_id
        && tbs.signer_user_id == *user_id
        && tbs.signer_device_id == d.device_id
        && tbs.signer_key_hash == device_hash
        && tbs.observed_heads.is_empty()
        && d.device_id != kit.slot_id;
    if !position_ok {
        return Err(Error::InvalidTransition);
    }
    KeyPossessionTBS::genesis(
        PossessionPurpose::Device,
        *user_id,
        d.device_id,
        d.sig_pk,
        d.enc_pk,
        device_hash,
    )
    .verify(&d.possession)?;
    KeyPossessionTBS::genesis(
        PossessionPurpose::RecoveryKit,
        *user_id,
        kit.slot_id,
        kit.sig_pk,
        kit.enc_pk,
        device_hash,
    )
    .verify(&kit.possession)?;
    let five = [
        &d.sig_pk,
        &d.enc_pk,
        &kit.sig_pk,
        &kit.enc_pk,
        &record.uek_public_key,
    ];
    if (0..5).any(|i| (i + 1..5).any(|j| five[i] == five[j])) {
        return Err(Error::Duplicate);
    }
    // V-1 to V-5 (V-2's 00 section 3.4 check ran at decode; V-6 is the signer check above).
    if record.generation.get() != 1 {
        return Err(Error::GenerationOutOfOrder);
    }
    if record.previous_wrap_hash.is_some() {
        return Err(Error::Malformed);
    }
    // V-4 runs before 03's reason table, so a registered reason other than sign_up is V-4's
    // `Malformed`, not the table's `InvalidTransition` (03 section 2.2).
    if record.reason != crate::keys::RotationReason::SignUp {
        return Err(Error::Malformed);
    }
    if record.recovery_key_hash != kit.enc_pk.key_hash(KeyUsage::KitEncryption) {
        return Err(Error::WrongRecipient);
    }
    Ok(Genesis {
        first_device: d,
        recovery_kit: kit,
        record,
    })
}

// 3.1 Replay state, as structures for the state digests of replay vectors (00 section 11,
// rule 8).

arg_struct! {
    /// `DeviceState` (03 section 3.1).
    pub struct DeviceState {
        /// The device's record.
        pub record: DeviceRecord,
        /// `signer_key_hash` of the introducing entry.
        pub introducer: Hash,
        /// `seq` of the entry that added it.
        pub added_seq: u64,
        /// `seq` of the entry that removed it, if any.
        pub removed_seq: Option<u64>,
        /// The latest `device_activation`, if any.
        pub activation: Option<Bytes<ACTIVATION_MAX>>,
    }
}

arg_struct! {
    /// `KitState` (03 section 3.1). `retired_seq` absent: the kit is active.
    pub struct KitState {
        /// The kit's record.
        pub record: RecoveryKitRecord,
        /// `signer_key_hash` of the introducing entry.
        pub introducer: Hash,
        /// `seq` of the entry that added it.
        pub added_seq: u64,
        /// `seq` of the entry that retired it, if any.
        pub retired_seq: Option<u64>,
    }
}

arg_struct! {
    /// `DesignationState` (03 section 3.1).
    pub struct DesignationState {
        /// The organization.
        pub org_id: Id,
        /// Its roster anchor.
        pub roster_anchor: Hash,
        /// The designee.
        pub designee_user_id: Id,
        /// The designee's device-list anchor.
        pub designee_anchor: Hash,
        /// `seq` of the entry that added it.
        pub added_seq: u64,
        /// `seq` of the entry that removed it, if any.
        pub removed_seq: Option<u64>,
    }
}

arg_struct! {
    /// `DeviceListState` (03 section 3.1).
    pub struct DeviceListState {
        /// The list's user.
        pub user_id: Id,
        /// The account's suite.
        pub suite: u16,
        /// The newest entry.
        pub head: crate::envelope::HeadRef,
        /// Every device, active or removed.
        pub devices: crate::types::Set<DeviceState, 65_536>,
        /// Every kit, active or retired.
        pub kits: crate::types::Set<KitState, 65_536>,
        /// In generation order.
        pub generations: crate::types::List<AccountKeyGeneration, 1_048_576>,
        /// Recovery designations.
        pub designations: crate::types::Set<DesignationState, 65_536>,
    }
}

impl DeviceListState {
    /// The state after a genesis that passed [`check_genesis`]: `head` names the genesis.
    pub fn after_genesis(
        user_id: Id,
        head: crate::envelope::HeadRef,
        genesis: &Genesis,
    ) -> Result<Self, Error> {
        let introducer = genesis
            .first_device
            .sig_pk
            .key_hash(crate::registry::KeyUsage::DeviceSigning);
        Ok(Self {
            user_id,
            suite: crate::registry::SUITE_S1,
            head,
            devices: crate::types::Set::new(vec![DeviceState {
                record: genesis.first_device.clone(),
                introducer,
                added_seq: 0,
                removed_seq: None,
                activation: None,
            }])?,
            kits: crate::types::Set::new(vec![KitState {
                record: genesis.recovery_kit.clone(),
                introducer,
                added_seq: 0,
                retired_seq: None,
            }])?,
            generations: crate::types::List::new(vec![genesis.record.clone()])?,
            designations: crate::types::Set::default(),
        })
    }
}

// 3.1 and 3.2 beyond the genesis: replay of every entry type, with 01 section 2.6's checks V-1
// to V-6, 01 section 3.5's cover rules and 01 section 2.7's checks of kind `0x0001` wraps. A
// `recovery_reset` is accepted from the kit only; one signed by a designee needs the roster
// (3.2.1, M4) and is `Unauthorized`. Nothing in this version appends a designation (M4) or an
// activation (M6), and the server takes neither.

/// An entry after the genesis that changes more than the device set: what 01 section 3.5 and
/// 05 section 2.9 (X-3) read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListEvent {
    /// The entry's position.
    pub seq: u64,
    /// The entry's type.
    pub entry_type: DeviceListEntryType,
    /// For `remove_device`: the device and the advisory reason.
    pub removed: Option<(Id, RemoveDeviceReason)>,
    /// For `recovery_designation`: added or removed.
    pub designation: Option<DesignationAction>,
    /// For entries that carry a record: its reason.
    pub reason: Option<crate::keys::RotationReason>,
}

impl ListEvent {
    /// An exposure event of 01 section 3.5, rule 3.
    pub fn is_exposure(&self) -> bool {
        use crate::keys::RotationReason as R;
        match self.entry_type {
            DeviceListEntryType::RemoveDevice
            | DeviceListEntryType::RecoveryReset
            | DeviceListEntryType::ReplaceRecoveryKit => true,
            DeviceListEntryType::RecoveryDesignation => {
                self.designation == Some(DesignationAction::Remove)
            }
            DeviceListEntryType::AccountKeyGeneration => self.reason == Some(R::Manual),
            _ => false,
        }
    }

    /// An X-3 event of 05 section 2.9.
    fn is_x3(&self) -> bool {
        use crate::keys::RotationReason as R;
        match self.entry_type {
            DeviceListEntryType::RemoveDevice
            | DeviceListEntryType::RecoveryReset
            | DeviceListEntryType::ReplaceRecoveryKit => true,
            DeviceListEntryType::AccountKeyGeneration => {
                !matches!(self.reason, Some(R::RegistrationChanged) | None)
            }
            _ => false,
        }
    }
}

/// A device list replayed from its anchor (03 section 3.1). [`DeviceList::state`] gives the
/// digested `DeviceListState`; the rest is what the cover rules need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceList {
    /// The list's user.
    pub user_id: Id,
    /// The newest entry.
    pub head: crate::envelope::HeadRef,
    /// Every device, active or removed, in the order added.
    pub devices: Vec<DeviceState>,
    /// Every kit, active or retired, in the order added.
    pub kits: Vec<KitState>,
    /// Generation `i + 1` at index `i`.
    pub generations: Vec<AccountKeyGeneration>,
    /// The `seq` of the entry that carries each generation.
    pub generation_seqs: Vec<u64>,
    /// Recovery designations, active or removed, in the order added.
    pub designations: Vec<DesignationState>,
    /// Removals, kit replacements, resets, designations and generations, in `seq` order.
    pub events: Vec<ListEvent>,
}

fn active_at(added: u64, removed: Option<u64>, seq: u64) -> bool {
    added <= seq && removed.is_none_or(|r| r > seq)
}

impl DeviceList {
    /// The list after a genesis that passed [`check_genesis`]; `head` names the genesis.
    pub fn from_genesis(user_id: Id, head: crate::envelope::HeadRef, genesis: &Genesis) -> Self {
        let s = DeviceListState::after_genesis(user_id, head.clone(), genesis)
            .expect("one device, one kit, one generation");
        Self {
            user_id,
            head,
            devices: s.devices.into_vec(),
            kits: s.kits.into_vec(),
            generations: s.generations.into_vec(),
            generation_seqs: vec![0],
            designations: Vec::new(),
            events: Vec::new(),
        }
    }

    /// The `DeviceListState` of 03 section 3.1, for state digests.
    pub fn state(&self) -> Result<DeviceListState, Error> {
        Ok(DeviceListState {
            user_id: self.user_id,
            suite: crate::registry::SUITE_S1,
            head: self.head.clone(),
            devices: crate::types::Set::new(self.devices.clone())?,
            kits: crate::types::Set::new(self.kits.clone())?,
            generations: crate::types::List::new(self.generations.clone())?,
            designations: crate::types::Set::new(self.designations.clone())?,
        })
    }

    /// The current generation's record.
    pub fn current(&self) -> &AccountKeyGeneration {
        self.generations
            .last()
            .expect("a genesis carries generation 1")
    }

    /// Generation `n`'s record.
    pub fn generation(&self, n: u32) -> Option<&AccountKeyGeneration> {
        (n as usize)
            .checked_sub(1)
            .and_then(|i| self.generations.get(i))
    }

    /// A device that is active at the head.
    pub fn active_device(&self, device_id: &Id) -> Option<&DeviceState> {
        self.devices
            .iter()
            .find(|d| d.record.device_id == *device_id && d.removed_seq.is_none())
    }

    /// The devices active at the head.
    pub fn active_devices(&self) -> impl Iterator<Item = &DeviceState> {
        self.devices.iter().filter(|d| d.removed_seq.is_none())
    }

    /// Whether a `recovery_reset` added this device (05 section 3.16, case 4).
    pub fn added_by_reset(&self, device_id: &Id) -> bool {
        self.active_device(device_id).is_some_and(|d| {
            self.events
                .iter()
                .any(|e| e.seq == d.added_seq && e.entry_type == DeviceListEntryType::RecoveryReset)
        })
    }

    /// The kit active at the head.
    pub fn active_kit(&self) -> &KitState {
        self.kits
            .iter()
            .find(|k| k.retired_seq.is_none())
            .expect("one kit is always active")
    }

    fn kit_at(&self, seq: u64) -> Option<&KitState> {
        self.kits
            .iter()
            .find(|k| active_at(k.added_seq, k.retired_seq, seq))
    }

    fn device_by_hash(&self, h: &Hash) -> Option<&DeviceState> {
        self.devices
            .iter()
            .find(|d| d.record.sig_pk.key_hash(KeyUsage::DeviceSigning) == *h)
    }

    /// Whether `pk` occupies any key slot seen in the list (03 section 3.1).
    pub fn key_seen(&self, pk: &PublicKey) -> bool {
        self.devices
            .iter()
            .any(|d| d.record.sig_pk == *pk || d.record.enc_pk == *pk)
            || self
                .kits
                .iter()
                .any(|k| k.record.sig_pk == *pk || k.record.enc_pk == *pk)
            || self.generations.iter().any(|g| g.uek_public_key == *pk)
    }

    /// Whether a `device_id` or `slot_id` was ever listed (never reused).
    pub fn id_seen(&self, id: &Id) -> bool {
        self.devices.iter().any(|d| d.record.device_id == *id)
            || self.kits.iter().any(|k| k.record.slot_id == *id)
    }

    /// 01 section 2.6, V-1 to V-5, for a record after the genesis; `kit` is the kit active once
    /// the entry is applied. V-6 is the common signer check.
    fn check_record(&self, r: &AccountKeyGeneration, kit: &RecoveryKitRecord) -> Result<(), Error> {
        if r.generation.get() as usize != self.generations.len() + 1 {
            return Err(Error::GenerationOutOfOrder);
        }
        if self.key_seen(&r.uek_public_key)
            || r.uek_public_key == kit.sig_pk
            || r.uek_public_key == kit.enc_pk
        {
            return Err(Error::Duplicate);
        }
        if r.previous_wrap_hash.is_none() {
            return Err(Error::Malformed);
        }
        if r.reason == crate::keys::RotationReason::SignUp {
            return Err(Error::Malformed);
        }
        if r.recovery_key_hash != kit.enc_pk.key_hash(KeyUsage::KitEncryption) {
            return Err(Error::WrongRecipient);
        }
        Ok(())
    }

    /// Applies one entry that passed 00 section 7.4, steps 1 to 8 (03 section 3.1: the common
    /// checks, the entry's row of 3.2, and the state change). On error the list is unchanged.
    pub fn apply(&mut self, c: &crate::envelope::Checked) -> Result<(), Error> {
        use crate::keys::RotationReason as R;
        let t = &c.statement.tbs;
        let ch = t.chain.as_ref().ok_or(Error::Malformed)?;
        if ch.log_kind != LogKind::DeviceList || ch.log_id != self.user_id {
            return Err(Error::ChainMismatch);
        }
        if ch.seq != self.head.seq + 1 || ch.prev != self.head.entry_hash {
            return Err(Error::ChainMismatch);
        }
        let seq = ch.seq;
        let payload = DeviceListPayload::from_bytes(&t.payload)?;
        // Common checks 1 and 2 (and V-6): an active device of this list with its own key; the
        // active kit signs only `recovery_reset`, which nothing else signs yet (designees: M4).
        let reset = matches!(payload, DeviceListPayload::RecoveryReset { .. });
        let signer_ok = t.signer_user_id == self.user_id
            && if reset {
                let k = &self.active_kit().record;
                k.slot_id == t.signer_device_id
                    && k.sig_pk.key_hash(KeyUsage::KitSigning) == t.signer_key_hash
            } else {
                self.active_device(&t.signer_device_id).is_some_and(|d| {
                    d.record.sig_pk.key_hash(KeyUsage::DeviceSigning) == t.signer_key_hash
                })
            };
        if !signer_ok {
            return Err(Error::Unauthorized);
        }
        let introducer = t.signer_key_hash;
        let possession = |purpose, slot: Id, sig_pk, enc_pk, sig: &Signature| {
            KeyPossessionTBS {
                suite: crate::registry::SUITE_S1,
                purpose,
                user_id: self.user_id,
                slot_id: slot,
                sig_pk,
                enc_pk,
                introducer,
                prev: ch.prev,
            }
            .verify(sig)
        };
        let mut next = self.clone();
        let mut event = ListEvent {
            seq,
            entry_type: payload.entry_type(),
            removed: None,
            designation: None,
            reason: None,
        };
        match payload {
            DeviceListPayload::Genesis { .. } => return Err(Error::InvalidTransition),
            DeviceListPayload::AddDevice { device } => {
                if self.id_seen(&device.device_id) {
                    return Err(Error::Duplicate);
                }
                if self.key_seen(&device.sig_pk)
                    || self.key_seen(&device.enc_pk)
                    || device.sig_pk == device.enc_pk
                {
                    return Err(Error::Duplicate);
                }
                possession(
                    PossessionPurpose::Device,
                    device.device_id,
                    device.sig_pk,
                    device.enc_pk,
                    &device.possession,
                )?;
                if self.active_devices().count() >= 64 {
                    return Err(Error::InvalidTransition);
                }
                next.devices.push(DeviceState {
                    record: device,
                    introducer,
                    added_seq: seq,
                    removed_seq: None,
                    activation: None,
                });
            }
            DeviceListPayload::RemoveDevice { device_id, reason } => {
                if self.active_device(&device_id).is_none() {
                    return Err(Error::InvalidTransition);
                }
                if self.active_devices().count() < 2 {
                    return Err(Error::LastDevice);
                }
                let d = next
                    .devices
                    .iter_mut()
                    .find(|d| d.record.device_id == device_id)
                    .expect("active");
                d.removed_seq = Some(seq);
                event.removed = Some((device_id, reason));
            }
            DeviceListPayload::AccountKeyGeneration { record } => {
                self.check_record(&record, &self.active_kit().record)?;
                if !matches!(
                    record.reason,
                    R::DeviceRemoved
                        | R::RegistrationChanged
                        | R::DesigneeRemoved
                        | R::Manual
                        | R::DesigneeExposed
                ) {
                    return Err(Error::InvalidTransition);
                }
                event.reason = Some(record.reason);
                next.generations.push(record);
                next.generation_seqs.push(seq);
            }
            DeviceListPayload::ReplaceRecoveryKit {
                recovery_kit,
                record,
            } => {
                let k = &recovery_kit;
                if self.id_seen(&k.slot_id) {
                    return Err(Error::Duplicate);
                }
                if self.key_seen(&k.sig_pk) || self.key_seen(&k.enc_pk) || k.sig_pk == k.enc_pk {
                    return Err(Error::Duplicate);
                }
                possession(
                    PossessionPurpose::RecoveryKit,
                    k.slot_id,
                    k.sig_pk,
                    k.enc_pk,
                    &k.possession,
                )?;
                self.check_record(&record, k)?;
                if !matches!(
                    record.reason,
                    R::RecoveryKitReplaced | R::DeviceRemoved | R::Manual
                ) {
                    return Err(Error::InvalidTransition);
                }
                event.reason = Some(record.reason);
                for old in next.kits.iter_mut().filter(|k| k.retired_seq.is_none()) {
                    old.retired_seq = Some(seq);
                }
                next.kits.push(KitState {
                    record: recovery_kit,
                    introducer,
                    added_seq: seq,
                    retired_seq: None,
                });
                next.generations.push(record);
                next.generation_seqs.push(seq);
            }
            // 3.2: every device removed; the new device active; the new generation; the kit
            // replaced. `recovery_request` is checked only for designee resets (OQ 16).
            DeviceListPayload::RecoveryReset {
                device,
                record,
                recovery_kit,
                recovery_request: _,
            } => {
                let k = &recovery_kit;
                if self.id_seen(&device.device_id)
                    || self.id_seen(&k.slot_id)
                    || device.device_id == k.slot_id
                {
                    return Err(Error::Duplicate);
                }
                let keys = [device.sig_pk, device.enc_pk, k.sig_pk, k.enc_pk];
                let distinct = (0..4).all(|i| (i + 1..4).all(|j| keys[i] != keys[j]));
                if keys.iter().any(|pk| self.key_seen(pk)) || !distinct {
                    return Err(Error::Duplicate);
                }
                possession(
                    PossessionPurpose::Device,
                    device.device_id,
                    device.sig_pk,
                    device.enc_pk,
                    &device.possession,
                )?;
                possession(
                    PossessionPurpose::RecoveryKit,
                    k.slot_id,
                    k.sig_pk,
                    k.enc_pk,
                    &k.possession,
                )?;
                self.check_record(&record, k)?;
                if record.reason != R::Recovered {
                    return Err(Error::InvalidTransition);
                }
                event.reason = Some(record.reason);
                for d in next.devices.iter_mut().filter(|d| d.removed_seq.is_none()) {
                    d.removed_seq = Some(seq);
                }
                next.devices.push(DeviceState {
                    record: device,
                    introducer,
                    added_seq: seq,
                    removed_seq: None,
                    activation: None,
                });
                for old in next.kits.iter_mut().filter(|k| k.retired_seq.is_none()) {
                    old.retired_seq = Some(seq);
                }
                next.kits.push(KitState {
                    record: recovery_kit,
                    introducer,
                    added_seq: seq,
                    retired_seq: None,
                });
                next.generations.push(record);
                next.generation_seqs.push(seq);
            }
            // 3.2: a designation is named by all four fields. The signer checked them against the
            // roster; a verifier of this list alone does not (2.8, 3.2).
            DeviceListPayload::RecoveryDesignation {
                action,
                org_id,
                roster_anchor,
                designee_user_id,
                designee_anchor,
            } => {
                let active = || self.designations.iter().filter(|d| d.removed_seq.is_none());
                match action {
                    DesignationAction::Add => {
                        let named = active()
                            .any(|d| (d.org_id, d.designee_user_id) == (org_id, designee_user_id));
                        if named
                            || active().count() >= DESIGNATIONS_MAX
                            || designee_user_id == self.user_id
                        {
                            return Err(Error::InvalidTransition);
                        }
                        next.designations.push(DesignationState {
                            org_id,
                            roster_anchor,
                            designee_user_id,
                            designee_anchor,
                            added_seq: seq,
                            removed_seq: None,
                        });
                    }
                    DesignationAction::Remove => {
                        let d = next
                            .designations
                            .iter_mut()
                            .find(|d| {
                                d.removed_seq.is_none()
                                    && d.org_id == org_id
                                    && d.roster_anchor == roster_anchor
                                    && d.designee_user_id == designee_user_id
                                    && d.designee_anchor == designee_anchor
                            })
                            .ok_or(Error::InvalidTransition)?;
                        d.removed_seq = Some(seq);
                    }
                }
                event.designation = Some(action);
            }
            // 3.2 and 07 section 3.17: another active device vouches for this one's chip.
            DeviceListPayload::DeviceActivation {
                device_id,
                activation,
            } => {
                if t.signer_device_id == device_id {
                    return Err(Error::Unauthorized);
                }
                let r = ActivationRecord::from_bytes(&activation)?;
                let d = next
                    .devices
                    .iter_mut()
                    .find(|d| d.record.device_id == device_id && d.removed_seq.is_none())
                    .ok_or(Error::InvalidTransition)?;
                if r.sig_key_hash != d.record.sig_pk.key_hash(KeyUsage::DeviceSigning)
                    || r.enc_key_hash != d.record.enc_pk.key_hash(KeyUsage::DeviceEncryption)
                {
                    return Err(Error::InvalidTransition);
                }
                d.activation = Some(activation);
            }
        }
        if !matches!(
            event.entry_type,
            DeviceListEntryType::AddDevice | DeviceListEntryType::DeviceActivation
        ) {
            next.events.push(event);
        }
        next.head = crate::envelope::HeadRef {
            log_kind: LogKind::DeviceList,
            log_id: self.user_id,
            seq,
            entry_hash: c.statement_hash,
        };
        *self = next;
        Ok(())
    }

    /// Adds every device's `DK_sig` and every kit's `RK_sig` to `state`, so that statements
    /// they signed verify (00 section 7.4, step 4). Removed devices and retired kits stay: the
    /// list's rules, not the key lookup, decide what they may still sign.
    pub fn register_signers(&self, state: &mut crate::envelope::MemoryState) {
        for d in &self.devices {
            state.add_device(&self.user_id, &d.record.device_id, &d.record.sig_pk);
        }
        for k in &self.kits {
            state.add_kit(&self.user_id, &k.record.slot_id, &k.record.sig_pk);
        }
    }

    /// I(T) of 01 section 3.5, rule 5: the devices `t` added, directly or through devices it
    /// added, as signing-key hashes.
    pub fn introduced_by(&self, t: &Id) -> Vec<Hash> {
        let Some(root) = self.devices.iter().find(|d| d.record.device_id == *t) else {
            return Vec::new();
        };
        let mut frontier = vec![root.record.sig_pk.key_hash(KeyUsage::DeviceSigning)];
        let mut out: Vec<Hash> = Vec::new();
        while let Some(h) = frontier.pop() {
            for d in self.devices.iter().filter(|d| d.introducer == h) {
                let dh = d.record.sig_pk.key_hash(KeyUsage::DeviceSigning);
                if dh != h && !out.contains(&dh) {
                    out.push(dh);
                    frontier.push(dh);
                }
            }
        }
        out
    }

    /// Whether the generation carried at `gen_seq` covers `event` (01 section 3.5, rules 3
    /// and 5).
    fn covers(&self, gen_seq: u64, event: &ListEvent) -> bool {
        if gen_seq < event.seq {
            return false;
        }
        let Some((t, reason)) = &event.removed else {
            return true;
        };
        if !matches!(
            reason,
            RemoveDeviceReason::Lost | RemoveDeviceReason::Compromised
        ) {
            return true;
        }
        let Some(kit) = self.kit_at(gen_seq) else {
            return false;
        };
        let Some(td) = self.devices.iter().find(|d| d.record.device_id == *t) else {
            return false;
        };
        if kit.introducer == td.record.sig_pk.key_hash(KeyUsage::DeviceSigning) {
            return false;
        }
        let gone = self.introduced_by(t).into_iter().any(|h| {
            h == kit.introducer
                && self
                    .device_by_hash(&h)
                    .is_some_and(|d| !active_at(d.added_seq, d.removed_seq, gen_seq))
        });
        !gone
    }

    /// The exposure events that no generation covers (01 section 3.5, rule 3), as `seq`s. While
    /// one remains, nothing new is wrapped under the current `AWK_n` (rule 4).
    pub fn uncovered(&self) -> Vec<u64> {
        self.events
            .iter()
            .filter(|e| e.is_exposure())
            .filter(|e| !self.generation_seqs.iter().any(|&g| self.covers(g, e)))
            .map(|e| e.seq)
            .collect()
    }

    /// Whether an account-key generation appended now would cover every exposure event that
    /// none covers yet: a generation changes no device or kit, so it is judged at the head.
    pub fn next_generation_covers(&self) -> bool {
        self.uncovered().iter().all(|seq| {
            self.events
                .iter()
                .find(|e| e.seq == *seq)
                .is_some_and(|e| self.covers(self.head.seq, e))
        })
    }

    /// 01 section 2.7 for a key-wrap statement carrying kind `0x0001`, against this verified
    /// list: the signer authorized at the list head the statement names (the override), the
    /// recipient an active device of the user at this head, and a generation no newer than the
    /// current one. Returns the wrapped generation. Errors: `Unauthorized`, `WrongRecipient`,
    /// `Pending`.
    pub fn check_ak_wrap(
        &self,
        tbs: &crate::envelope::StatementTbs,
        body: &crate::keys::KeyWrapBody,
    ) -> Result<u32, Error> {
        use crate::keys::{KeyRef, WrapKind};
        if tbs.signer_user_id != self.user_id || body.context.wrap_kind != WrapKind::AkToDevice {
            return Err(Error::Unauthorized);
        }
        let named = tbs
            .observed_heads
            .iter()
            .find(|h| h.log_kind == LogKind::DeviceList && h.log_id == self.user_id)
            .ok_or(Error::Unauthorized)?;
        if named.seq > self.head.seq {
            return Err(Error::Pending);
        }
        let signer_ok = self.devices.iter().any(|d| {
            d.record.device_id == tbs.signer_device_id
                && d.record.sig_pk.key_hash(KeyUsage::DeviceSigning) == tbs.signer_key_hash
                && active_at(d.added_seq, d.removed_seq, named.seq)
        });
        if !signer_ok {
            return Err(Error::Unauthorized);
        }
        let (KeyRef::AccountKey(ak), KeyRef::DeviceKey(dk)) =
            (&body.context.wrapped, &body.context.wrapping)
        else {
            return Err(Error::WrongRecipient);
        };
        if ak.user_id != self.user_id
            || dk.user_id != self.user_id
            || ak.generation.get() as usize > self.generations.len()
        {
            return Err(Error::WrongRecipient);
        }
        let recipient_ok = self
            .active_device(&dk.device_id)
            .is_some_and(|d| d.record.enc_pk.key_hash(KeyUsage::DeviceEncryption) == dk.key_hash);
        if !recipient_ok {
            return Err(Error::Unauthorized);
        }
        Ok(ak.generation.get())
    }
}

impl crate::vaultlog::OwnerLog for DeviceList {
    fn generation_at(&self, seq: u64) -> Result<u32, Error> {
        if seq > self.head.seq {
            return Err(Error::Pending);
        }
        Ok(self.generation_seqs.iter().filter(|&&s| s <= seq).count() as u32)
    }

    fn exposure_between(&self, after: u64, upto: u64) -> Result<bool, Error> {
        if upto > self.head.seq {
            return Err(Error::Pending);
        }
        Ok(self
            .events
            .iter()
            .any(|e| e.seq > after && e.seq <= upto && e.is_x3()))
    }

    fn device_active_at(&self, device: &Id, seq: u64) -> Result<bool, Error> {
        if seq > self.head.seq {
            return Err(Error::Pending);
        }
        Ok(self
            .devices
            .iter()
            .any(|d| d.record.device_id == *device && active_at(d.added_seq, d.removed_seq, seq)))
    }
}
