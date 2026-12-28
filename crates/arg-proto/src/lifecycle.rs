//! Structures of spec 06 (account and device lifecycle) that M1 uses: the Recovery Kit
//! (section 2.1).

use arg_crypto::{Secret, reg};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::Error;
use crate::base32;
use crate::codec::{Decode, Encode};
use crate::types::Id;

/// `RecoveryKitPayload.version` of an ARG-S1 kit.
pub const KIT_VERSION: u16 = 0x0001;
/// `Encode(RecoveryKitPayload)`: `u16`, `Id`, `bytes[32]`.
pub const KIT_PAYLOAD_LEN: usize = 50;
/// `kit_bytes`: the payload and a 5-byte checksum, 440 bits.
pub const KIT_BYTES_LEN: usize = 55;
/// Crockford Base32 symbols in the text form: 440 / 5.
pub const KIT_SYMBOLS: usize = 88;
/// Groups of four symbols in the text form.
pub const KIT_GROUPS: usize = 22;
/// The text form's prefix.
pub const KIT_PREFIX: &str = "ARGK1-";

/// `RecoveryKitPayload` (06 section 2.1). Written by hand, not with `arg_struct!`, so that `rks`
/// is zeroized on drop and never printed (01 section 3.10, Z-1).
pub struct RecoveryKit {
    /// The user the kit belongs to.
    pub user_id: Id,
    /// `RKS` (01 K-14).
    pub rks: Secret<32>,
}

impl core::fmt::Debug for RecoveryKit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecoveryKit")
            .field("user_id", &self.user_id)
            .finish_non_exhaustive()
    }
}

impl RecoveryKit {
    /// `Encode(RecoveryKitPayload)`.
    pub fn payload(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(KIT_PAYLOAD_LEN));
        KIT_VERSION.encode(&mut out);
        self.user_id.encode(&mut out);
        out.extend_from_slice(self.rks.expose());
        out
    }

    /// `kit_bytes = Encode(RecoveryKitPayload) || kit_check`.
    pub fn kit_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = self.payload();
        let check = checksum(&out);
        out.extend_from_slice(&check);
        out
    }

    /// The text form: `ARGK1-` and 22 groups of four upper-case Crockford Base32 symbols.
    pub fn text(&self) -> Zeroizing<String> {
        kit_text(&self.payload())
    }

    /// The text form's groups, numbered from 0.
    pub fn groups(&self) -> Zeroizing<Vec<[u8; 4]>> {
        let symbols = base32::encode(&self.kit_bytes());
        Zeroizing::new(
            symbols
                .chunks(4)
                .map(|g| [g[0], g[1], g[2], g[3]])
                .collect(),
        )
    }

    /// Parses the text form with the decode checks of 06 section 2.1, in order: 88 valid symbols
    /// (`Malformed`), the checksum in constant time (`KitChecksumFailed`), the version
    /// (`UnknownSuite`), a non-zero `user_id` (`Malformed`). The prefix is optional.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let symbols = base32::normalize(strip_prefix(text))?;
        if symbols.len() != KIT_SYMBOLS {
            return Err(Error::Malformed);
        }
        let bytes = base32::decode(&symbols)?;
        let (payload, check) = bytes.split_at(KIT_PAYLOAD_LEN);
        if !bool::from(checksum(payload).ct_eq(check)) {
            return Err(Error::KitChecksumFailed);
        }
        if u16::from_be_bytes([payload[0], payload[1]]) != KIT_VERSION {
            return Err(Error::UnknownSuite);
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&payload[2..18]);
        let user_id = Id::new(id)?;
        let rks = Secret::from_slice(&payload[18..50]).map_err(|_| Error::Malformed)?;
        Ok(Self { user_id, rks })
    }

    /// Whether `typed` equals group `index` (from 0), after the decoder's normalization, in
    /// constant time (06 section 3.1, step 5).
    pub fn group_matches(&self, index: usize, typed: &str) -> bool {
        let groups = self.groups();
        let Some(expected) = groups.get(index) else {
            return false;
        };
        let Ok(typed) = base32::normalize(typed) else {
            return false;
        };
        typed.len() == 4 && bool::from(typed[..].ct_eq(&expected[..]))
    }
}

/// The text form of any 50-byte payload with its checksum appended, as [`RecoveryKit::text`]
/// prints it. Vectors use it to build kits that decode to another version or a zero id.
pub fn kit_text(payload: &[u8]) -> Zeroizing<String> {
    let mut bytes = Zeroizing::new(payload.to_vec());
    bytes.extend_from_slice(&checksum(payload));
    base32::grouped(KIT_PREFIX, &base32::encode(&bytes))
}

/// `kit_check`: the first 5 bytes of `LH("arg/S1/hash/recovery-kit-checksum", payload)`.
fn checksum(payload: &[u8]) -> [u8; 5] {
    let h = arg_crypto::hash::lh(reg::HASH_RECOVERY_KIT_CHECKSUM, payload);
    [h[0], h[1], h[2], h[3], h[4]]
}

fn strip_prefix(text: &str) -> &str {
    let t = text.trim_start();
    match t.get(..KIT_PREFIX.len()) {
        Some(p) if p.eq_ignore_ascii_case(KIT_PREFIX) => &t[KIT_PREFIX.len()..],
        _ => t,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kit() -> RecoveryKit {
        RecoveryKit {
            user_id: Id::new([7; 16]).unwrap(),
            rks: Secret::new([0xA5; 32]),
        }
    }

    #[test]
    fn text_round_trip() {
        let k = kit();
        let t = k.text();
        assert_eq!(t.len(), KIT_PREFIX.len() + KIT_SYMBOLS + 21);
        let p = RecoveryKit::parse(&t).unwrap();
        assert_eq!(p.user_id, k.user_id);
        assert!(p.rks.ct_eq(&k.rks));
        // Lower case, no prefix, spaces, and O/I/L read as 0/1.
        let loose = t[KIT_PREFIX.len()..]
            .to_ascii_lowercase()
            .replace('-', " ")
            .replace('0', "o")
            .replace('1', "l");
        assert!(RecoveryKit::parse(&loose).is_ok());
    }

    #[test]
    fn decode_checks_in_order() {
        let t = kit().text();
        let body = &t[KIT_PREFIX.len()..];
        assert_eq!(
            RecoveryKit::parse(&body[1..]).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            RecoveryKit::parse(&format!("{body}0")).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            RecoveryKit::parse(&format!("U{}", &body[1..])).unwrap_err(),
            Error::Malformed
        );
        let flipped = if body.starts_with('1') { "2" } else { "1" };
        assert_eq!(
            RecoveryKit::parse(&format!("{flipped}{}", &body[1..])).unwrap_err(),
            Error::KitChecksumFailed
        );
    }

    #[test]
    fn groups_match_typed_input() {
        let k = kit();
        let g = k.groups();
        let typed = core::str::from_utf8(&g[5]).unwrap().to_ascii_lowercase();
        assert!(k.group_matches(5, &typed));
        assert!(!k.group_matches(6, &typed) || g[5] == g[6]);
        assert!(!k.group_matches(22, &typed));
    }
}

// 6.3, item 9: the state of the lifecycle traces (00 section 11, rule 8).

arg_struct! {
    /// `RecoveryRequestState` (06 section 6.3): the server's view of one recovery request.
    pub struct RecoveryRequestState {
        /// The request.
        pub request_id: Id,
        /// `StatementHash` of the `RecoveryOpen`.
        pub open: crate::types::Hash,
        /// The user being recovered.
        pub subject_user_id: Id,
        /// `RecoveryPath`.
        pub path: u16,
        /// The server's end time.
        pub end_time: u64,
        /// `0x0001` open, `0x0002` closed, `0x0003` released, `0x0004` committed.
        pub status: u16,
    }
}

/// `RosterState` (03 section 3.1) in a lifecycle trace. M1 has no organizations, so its traces
/// hold none; the type has no values until rosters arrive (M4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoRoster {}

impl Encode for NoRoster {
    fn encode(&self, _out: &mut Vec<u8>) {
        match *self {}
    }
}

impl crate::codec::Decode for NoRoster {
    fn decode(_r: &mut crate::codec::Reader<'_>) -> Result<Self, Error> {
        Err(Error::Malformed)
    }
}

arg_struct! {
    /// `LifecycleTraceState` (06 section 6.3).
    pub struct LifecycleTraceState {
        /// The subject's device list; absent before sign-up commits and once deleted.
        pub subject_list: Option<crate::logs::DeviceListState>,
        /// Every roster where the subject is active.
        pub rosters: crate::types::Set<NoRoster, 64>,
        /// Pinned vault-log heads.
        pub vault_heads: crate::types::Set<crate::envelope::HeadRef, 512>,
        /// The server's view of recovery requests.
        pub recovery_requests: crate::types::Set<RecoveryRequestState, 64>,
        /// The acting device's session class; `0x0000` none.
        pub session_class: u16,
    }
}

// 2.2 to 2.5: device enrollment.

/// `EnrollmentRequest.version` and `EnrollmentQr.version`.
pub const ENROLLMENT_VERSION: u16 = 0x0001;
/// The QR text's prefix (2.2).
pub const QR_PREFIX: &str = "arg://enroll#";
/// The protocol maximum of active devices in one list (03 section 3.2).
pub const MAX_DEVICES: usize = 64;

code_enum! {
    /// `EnrollmentRequest.purpose` (2.2). An unlisted value is `Malformed`.
    pub enum EnrollmentPurpose, unlisted = Malformed {
        /// A new device joins (3.4).
        Enrollment = 0x0001,
        /// A recovered device (3.8, 3.9).
        Recovery = 0x0002,
    }
}

code_enum! {
    /// `EnrollmentRequest.mode` (2.2). An unlisted value is `Malformed`.
    pub enum EnrollmentMode, unlisted = Malformed {
        /// The approver scans N's QR code.
        Qr = 0x0001,
        /// Short authentication string (2.4).
        Sas = 0x0002,
        /// No approver: kit recovery.
        None = 0x0003,
    }
}

arg_struct! {
    /// `EnrollmentRequest` (2.2). It carries no signature: the server binds it to the
    /// `pending_device` session that submits it (02 section 3.3, item 3).
    pub struct EnrollmentRequest {
        /// `0x0001`.
        pub version: u16,
        /// Enrollment or recovery.
        pub purpose: EnrollmentPurpose,
        /// QR, SAS or none.
        pub mode: EnrollmentMode,
        /// The account N asks to join: a claim.
        pub user_id: Id,
        /// `Random(16)`.
        pub request_id: Id,
        /// `Random(16)`.
        pub device_id: Id,
        /// `DK_sig`, usage `0x0001`.
        pub sig_pk: crate::types::PublicKey,
        /// `DK_enc`, usage `0x0002`.
        pub enc_pk: crate::types::PublicKey,
        /// 07's key storage.
        pub key_storage: crate::registry::KeyStorage,
        /// `AttestationEvidence` (07); empty if none.
        pub attestation: crate::types::Bytes<{ crate::logs::ATTESTATION_MAX }>,
    }
}

impl EnrollmentRequest {
    /// `request_hash = LH("arg/S1/hash/enrollment-qr", Encode(EnrollmentRequest))`, never
    /// truncated.
    pub fn request_hash(&self) -> crate::types::Hash {
        crate::types::Hash(arg_crypto::hash::lh(
            reg::HASH_ENROLLMENT_QR,
            &self.to_bytes(),
        ))
    }

    /// 3.4.2, step 4, against the approver's replayed list of its own account: version,
    /// purpose, `user_id` (`EnrollmentMismatch`), two distinct keys and a `device_id` unseen in
    /// the list (`Duplicate`), and room for one more device (`InvalidTransition`). Keys decode
    /// only when valid (00 section 3.4). Attestation is not verified before M6 (07 section
    /// 3.8): the tier is derived from `key_storage` alone.
    pub fn check(
        &self,
        purpose: EnrollmentPurpose,
        list: &crate::logs::DeviceList,
    ) -> Result<(), Error> {
        if self.version != ENROLLMENT_VERSION {
            return Err(Error::Malformed);
        }
        if self.purpose != purpose || self.user_id != list.user_id {
            return Err(Error::EnrollmentMismatch);
        }
        if self.sig_pk == self.enc_pk
            || list.id_seen(&self.device_id)
            || list.key_seen(&self.sig_pk)
            || list.key_seen(&self.enc_pk)
        {
            return Err(Error::Duplicate);
        }
        if list.active_devices().count() >= MAX_DEVICES {
            return Err(Error::InvalidTransition);
        }
        Ok(())
    }
}

arg_struct! {
    /// `EnrollmentQr` (2.2), 98 bytes. Shown only on N's screen.
    pub struct EnrollmentQr {
        /// `0x0001`.
        pub version: u16,
        /// The account.
        pub user_id: Id,
        /// The request.
        pub request_id: Id,
        /// The request's hash.
        pub request_hash: crate::types::Hash,
        /// `Random(32)`: only the `offer_tag` key.
        pub qr_secret: [u8; 32],
    }
}

impl EnrollmentQr {
    /// `arg://enroll#` and lowercase hex of the encoding.
    pub fn text(&self) -> String {
        let mut s = String::from(QR_PREFIX);
        for b in self.to_bytes() {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    /// Reads the QR text (3.4.2, step 2: `Malformed`).
    pub fn parse(text: &str) -> Result<Self, Error> {
        let hex = text.strip_prefix(QR_PREFIX).ok_or(Error::Malformed)?;
        if hex.len() % 2 != 0 || hex.bytes().any(|c| !matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(Error::Malformed);
        }
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| Error::Malformed))
            .collect::<Result<_, _>>()?;
        let qr = Self::from_bytes(&bytes)?;
        if qr.version != ENROLLMENT_VERSION {
            return Err(Error::Malformed);
        }
        Ok(qr)
    }
}

arg_struct! {
    /// `RosterPin` (2.1), 106 bytes.
    pub struct RosterPin {
        /// The organization.
        pub org_id: Id,
        /// Entry hash of the roster's seq 0.
        pub roster_anchor: crate::types::Hash,
        /// The pinned head.
        pub roster_head: crate::envelope::HeadRef,
    }
}

arg_struct! {
    /// `ApprovalOffer` (2.3). An authenticated offer supplies the anchors N pins.
    pub struct ApprovalOffer {
        /// The request's purpose.
        pub purpose: EnrollmentPurpose,
        /// Of the request as the approver received it.
        pub request_hash: crate::types::Hash,
        /// U.
        pub subject_user_id: Id,
        /// Entry hash of seq 0 of U's list.
        pub subject_anchor: crate::types::Hash,
        /// The approver's pinned head of U's list.
        pub subject_head: crate::envelope::HeadRef,
        /// `subject_user_id` for enrollment.
        pub approver_user_id: Id,
        /// Entry hash of seq 0 of the approver's list.
        pub approver_anchor: crate::types::Hash,
        /// The approving device.
        pub approver_device_id: Id,
        /// `KeyHash(0x0001, approver DK_sig)`.
        pub approver_key_hash: crate::types::Hash,
        /// Present iff `purpose` is recovery.
        pub designation_org: Option<RosterPin>,
    }
}

impl ApprovalOffer {
    /// `offer_tag = Mac("arg/S1/mac/enrollment-offer", qr_secret, Encode(ApprovalOffer))`.
    pub fn tag(&self, qr_secret: &[u8; 32]) -> Result<[u8; 32], Error> {
        arg_crypto::mac::mac(reg::MAC_ENROLLMENT_OFFER, qr_secret, &self.to_bytes())
            .map_err(|_| Error::Malformed)
    }

    /// QR mode, 3.4.4 step 1: the tag verifies, in constant time (`EnrollmentMismatch`).
    pub fn check_tag(&self, qr_secret: &[u8; 32], tag: &[u8; 32]) -> Result<(), Error> {
        if bool::from(self.tag(qr_secret)?[..].ct_eq(&tag[..])) {
            Ok(())
        } else {
            Err(Error::EnrollmentMismatch)
        }
    }

    /// 3.4.3, step 2 (and the QR equivalent): the offer is for N's own request. Structure:
    /// `designation_org` present iff recovery, and an enrollment's approver is its subject
    /// (`Malformed`). Content: hash, purpose, subject (`EnrollmentMismatch`).
    pub fn check_for(&self, request: &EnrollmentRequest) -> Result<(), Error> {
        let recovery = self.purpose == EnrollmentPurpose::Recovery;
        if recovery != self.designation_org.is_some()
            || (!recovery && self.approver_user_id != self.subject_user_id)
            || self.subject_head.log_kind != crate::registry::LogKind::DeviceList
            || self.subject_head.log_id != self.subject_user_id
        {
            return Err(Error::Malformed);
        }
        if self.request_hash != request.request_hash()
            || self.purpose != request.purpose
            || self.subject_user_id != request.user_id
        {
            return Err(Error::EnrollmentMismatch);
        }
        Ok(())
    }

    /// 3.4.4, step 2: N accepts a re-offer only if `subject_head` alone changed, to a later
    /// head, and no `ActivationChallenge` came with it (`EnrollmentMismatch`). That the new
    /// head extends the authenticated chain is checked by replaying the list.
    pub fn check_reoffer(&self, first: &ApprovalOffer, with_challenge: bool) -> Result<(), Error> {
        let mut same = self.clone();
        same.subject_head = first.subject_head.clone();
        if with_challenge || same != *first || self.subject_head.seq <= first.subject_head.seq {
            return Err(Error::EnrollmentMismatch);
        }
        Ok(())
    }
}

arg_struct! {
    /// `SasCommitInput` (2.4).
    pub struct SasCommitInput {
        /// The request's hash.
        pub request_hash: crate::types::Hash,
        /// N's nonce.
        pub nonce_n: [u8; 32],
    }
}

arg_struct! {
    /// `SasContext` (2.4).
    pub struct SasContext {
        /// The request's hash.
        pub request_hash: crate::types::Hash,
        /// N's commitment.
        pub commit: crate::types::Hash,
        /// The offer as N authenticated it.
        pub offer: ApprovalOffer,
    }
}

/// `commit = LH("arg/S1/hash/sas-commit", Encode(SasCommitInput))` (S1).
pub fn sas_commit(request_hash: &crate::types::Hash, nonce_n: &[u8; 32]) -> crate::types::Hash {
    crate::types::Hash(arg_crypto::hash::lh(
        reg::HASH_SAS_COMMIT,
        &SasCommitInput {
            request_hash: *request_hash,
            nonce_n: *nonce_n,
        }
        .to_bytes(),
    ))
}

/// 3.4.3, step 3: the approver recomputes the commitment from N's reveal (S3) and compares in
/// constant time (`SasMismatch`).
pub fn check_reveal(
    commit: &crate::types::Hash,
    request_hash: &crate::types::Hash,
    nonce_n: &[u8; 32],
) -> Result<(), Error> {
    if bool::from(sas_commit(request_hash, nonce_n).0[..].ct_eq(&commit.0[..])) {
        Ok(())
    } else {
        Err(Error::SasMismatch)
    }
}

/// The short authentication string of one run (2.4).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Sas {
    /// `okm`, 8 bytes.
    pub okm: [u8; 8],
    /// `okm` read big-endian, mod 1,000,000.
    pub value: u32,
}

impl core::fmt::Debug for Sas {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Sas(..)")
    }
}

impl Sas {
    /// `okm = Derive("arg/S1/kdf/sas", nonce_n, nonce_e, Encode(SasContext), 8)`, with `ikm`
    /// `nonce_n` and salt `nonce_e`.
    pub fn derive(nonce_n: &[u8; 32], nonce_e: &[u8; 32], ctx: &SasContext) -> Result<Self, Error> {
        let okm = arg_crypto::kdf::derive(reg::KDF_SAS, nonce_n, nonce_e, &ctx.to_bytes(), 8)
            .map_err(|_| Error::Malformed)?;
        let mut b = [0u8; 8];
        b.copy_from_slice(&okm);
        Ok(Self {
            okm: b,
            value: (u64::from_be_bytes(b) % 1_000_000) as u32,
        })
    }

    /// Six digits in two groups, as shown: `042 917`.
    pub fn text(&self) -> String {
        format!("{:03} {:03}", self.value / 1000, self.value % 1000)
    }

    /// 3.4.3, step 4: what the user typed on N, digits only (spaces ignored), compared in
    /// constant time. Anything but six digits does not match.
    pub fn matches(&self, typed: &str) -> bool {
        let digits: Vec<u8> = typed.bytes().filter(|c| *c != b' ').collect();
        if digits.len() != 6 || !digits.iter().all(u8::is_ascii_digit) {
            return false;
        }
        let want = format!("{:06}", self.value);
        bool::from(digits.as_slice().ct_eq(want.as_bytes()))
    }
}

arg_struct! {
    /// `EnrollmentHandover` (2.5), the payload of a statement of type `0x0009`. Its observed
    /// head of U's list is the head N pins.
    pub struct EnrollmentHandover {
        /// N.
        pub new_device_id: Id,
        /// N's request.
        pub request_hash: crate::types::Hash,
        /// Every roster where U is active, as E pinned it.
        pub rosters: crate::types::Set<RosterPin, 64>,
        /// E's pinned vault-log heads (05).
        pub vault_heads: crate::types::Set<crate::envelope::HeadRef, 512>,
        /// Admin approval pending (3.4.6).
        pub ak_wrap_deferred: bool,
    }
}

impl EnrollmentHandover {
    /// 3.4.5, step 2, after 00 section 7.4 accepted the statement: signed by the approving
    /// device; `new_device_id` and `request_hash` are N's; its observed head of U's list is in
    /// `list` (replayed at least that far, `Fork` otherwise), and at that head `add_device`
    /// with N's exact keys is present. Every failure but the chain is `EnrollmentMismatch`.
    /// Returns the observed head.
    pub fn check(
        tbs: &crate::envelope::StatementTbs,
        request: &EnrollmentRequest,
        approver_device_id: &Id,
        list: &crate::logs::DeviceList,
        state: &crate::envelope::MemoryState,
    ) -> Result<(Self, crate::envelope::HeadRef), Error> {
        use crate::envelope::VerifiedState;
        use crate::registry::{LogKind, StatementType};
        if tbs.statement_type != StatementType::EnrollmentHandover.code()
            || tbs.signer_user_id != request.user_id
            || tbs.signer_device_id != *approver_device_id
        {
            return Err(Error::EnrollmentMismatch);
        }
        let h = Self::from_bytes(&tbs.payload)?;
        if h.new_device_id != request.device_id || h.request_hash != request.request_hash() {
            return Err(Error::EnrollmentMismatch);
        }
        let head = tbs
            .observed_heads
            .iter()
            .find(|o| o.log_kind == LogKind::DeviceList && o.log_id == request.user_id)
            .cloned()
            .ok_or(Error::EnrollmentMismatch)?;
        if head.seq > list.head.seq
            || state.entry_hash(LogKind::DeviceList, &request.user_id, head.seq)
                != Some(head.entry_hash)
        {
            return Err(Error::Fork);
        }
        list.devices
            .iter()
            .find(|d| {
                d.record.device_id == request.device_id
                    && d.added_seq <= head.seq
                    && d.record.sig_pk == request.sig_pk
                    && d.record.enc_pk == request.enc_pk
            })
            .ok_or(Error::EnrollmentMismatch)?;
        Ok((h, head))
    }
}

// 2.6 and 2.7: recovery sessions and recovery statements (kit path, M2 WP7; designees: M4).

code_enum! {
    /// `RecoveryHelloTBS.path` (2.6). An unlisted value is `Malformed`.
    pub enum RecoveryHelloPath, unlisted = Malformed {
        /// The Recovery Kit.
        Kit = 0x0001,
        /// A recovery designee (M4).
        Designee = 0x0002,
    }
}

arg_struct! {
    /// `RecoveryHelloTBS` (2.6).
    pub struct RecoveryHelloTbs {
        /// The suite.
        pub suite: u16,
        /// Kit or designee.
        pub path: RecoveryHelloPath,
        /// `DEPLOYMENT_ID` (02 section 2.1).
        pub server_identity: crate::types::Text<64>,
        /// The account being recovered.
        pub user_id: Id,
        /// The recovering device.
        pub device_id: Id,
        /// Its `DK_sig`.
        pub candidate_key: crate::types::PublicKey,
        /// `KeyHash(0x0004, RK_sig)`; present iff `path` is kit.
        pub kit_key_hash: Option<crate::types::Hash>,
        /// From the `LoginChallenge` (02 section 2.5.2).
        pub login_nonce: [u8; 32],
        /// Advisory.
        pub created_at: u64,
    }
}

arg_struct! {
    /// `RecoveryHello` (2.6): opens a session of class `recovery` (02 section 3.13).
    pub struct RecoveryHello {
        /// The signed part.
        pub tbs: RecoveryHelloTbs,
        /// `Sign(DK_sig, "arg/S1/sig/recovery-session", Encode(tbs))`.
        pub device_signature: crate::types::Signature,
        /// `Sign(RK_sig, same label and bytes)`; present iff `path` is kit.
        pub kit_signature: Option<crate::types::Signature>,
    }
}

impl RecoveryHello {
    /// Signs a hello. `kit` is `RK_sig` on the kit path. `sign_device` signs with `DK_sig` under
    /// the given label (a chip key or software).
    pub fn sign(
        tbs: RecoveryHelloTbs,
        sign_device: impl FnOnce(
            arg_crypto::label::SigLabel,
            &[u8],
        ) -> Result<[u8; 64], arg_crypto::Error>,
        kit: Option<&arg_crypto::keys::SoftwareKeyPair>,
    ) -> Result<Self, Error> {
        let m = tbs.to_bytes();
        let device_signature = crate::types::Signature(
            sign_device(reg::SIG_RECOVERY_SESSION, &m).map_err(|_| Error::BadSignature)?,
        );
        let kit_signature = kit
            .map(|k| arg_crypto::ecdsa::sign(k, reg::SIG_RECOVERY_SESSION, &m))
            .transpose()
            .map_err(|_| Error::BadSignature)?
            .map(crate::types::Signature);
        Ok(Self {
            tbs,
            device_signature,
            kit_signature,
        })
    }

    /// 02 section 3.13, H1 and H2, after the nonce check: suite, deployment, the kit fields
    /// present iff the kit path, `candidate_key` in no device list, the device signature, and on
    /// the kit path the hash and signature of `kit`, the active kit's `RK_sig` in the server's
    /// verified copy of the list (`None` for an unknown account). Every failure is `Integrity`.
    pub fn check(
        &self,
        server_identity: &str,
        candidate_listed: bool,
        kit: Option<&crate::types::PublicKey>,
    ) -> Result<(), crate::transport::ErrorCode> {
        use crate::registry::KeyUsage;
        use crate::transport::ErrorCode;
        let t = &self.tbs;
        let kit_path = t.path == RecoveryHelloPath::Kit;
        if t.suite != crate::registry::SUITE_S1
            || t.server_identity.as_str() != server_identity
            || t.kit_key_hash.is_some() != kit_path
            || self.kit_signature.is_some() != kit_path
            || candidate_listed
        {
            return Err(ErrorCode::Integrity);
        }
        let m = t.to_bytes();
        let verify = |pk: &crate::types::PublicKey, sig: &crate::types::Signature| {
            arg_crypto::ecdsa::verify(pk.as_bytes(), reg::SIG_RECOVERY_SESSION, &m, &sig.0)
                .map_err(|_| ErrorCode::Integrity)
        };
        verify(&t.candidate_key, &self.device_signature)?;
        if let (Some(h), Some(sig)) = (&t.kit_key_hash, &self.kit_signature) {
            let pk = kit.ok_or(ErrorCode::Integrity)?;
            if pk.key_hash(KeyUsage::KitSigning) != *h {
                return Err(ErrorCode::Integrity);
            }
            verify(pk, sig)?;
        }
        Ok(())
    }
}

/// `session_id = login_nonce[0..16]` of a recovery session (02 section 3.13, client step 2).
pub fn recovery_session_id(login_nonce: &[u8; 32]) -> [u8; 16] {
    login_nonce[..16].try_into().expect("16 bytes")
}

/// H1's `login_nonce` rule (02 section 3.13, as in S2): `issued_for` is the account the server
/// issued the nonce for, if it is unused and unexpired. An unknown, used, expired or another
/// account's nonce: `Integrity`.
pub fn check_hello_nonce(
    issued_for: Option<&Id>,
    tbs: &RecoveryHelloTbs,
) -> Result<(), crate::transport::ErrorCode> {
    if issued_for == Some(&tbs.user_id) {
        Ok(())
    } else {
        Err(crate::transport::ErrorCode::Integrity)
    }
}

/// A live `recovery` session as the server stored it at H4 (02 section 3.13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryCallSession {
    /// `login_nonce[0..16]`.
    pub session_id: [u8; 16],
    /// The account being recovered.
    pub user_id: Id,
    /// N.
    pub device_id: Id,
    /// N's `DK_sig`.
    pub candidate_key: crate::types::PublicKey,
}

/// 02 section 3.13, Requests: 3.5 step 2 without the MAC. `nonce_fresh` is whether
/// `request_nonce` was issued for this session, unused and unexpired (the server then marks it
/// used); `request_digest` is the server's own digest of the request. Every failure is
/// `Integrity`.
pub fn check_recovery_call(
    up: &crate::transport::StepUp,
    server_identity: &str,
    s: &RecoveryCallSession,
    request_digest: &[u8; 32],
    nonce_fresh: bool,
) -> Result<(), crate::transport::ErrorCode> {
    use crate::auth::StepUpOperation;
    use crate::registry::KeyUsage;
    use crate::transport::ErrorCode;
    let t = &up.tbs;
    let matches = nonce_fresh
        && t.suite == crate::registry::SUITE_S1
        && t.server_identity.as_str() == server_identity
        && t.user_id == s.user_id
        && t.device_id == s.device_id
        && t.device_key_hash == s.candidate_key.key_hash(KeyUsage::DeviceSigning)
        && t.session_id == s.session_id
        && t.operation == StepUpOperation::RecoveryCall
        && t.request_digest == *request_digest;
    if !matches {
        return Err(ErrorCode::Integrity);
    }
    arg_crypto::ecdsa::verify(
        s.candidate_key.as_bytes(),
        reg::SIG_REQUEST,
        &t.to_bytes(),
        &up.signature.0,
    )
    .map_err(|_| ErrorCode::Integrity)
}

code_enum! {
    /// `RecoveryPath` (2.7). An unlisted value is `Malformed`.
    pub enum RecoveryPath, unlisted = Malformed {
        /// Opened by the Recovery Kit.
        Kit = 0x0001,
        /// Opened by a designee (M4).
        Designee = 0x0002,
        /// A successor handover (M6).
        SuccessorHandover = 0x0003,
    }
}

code_enum! {
    /// `RecoveryCancel.reason` (2.7), advisory in meaning. An unlisted value is `Malformed`.
    pub enum RecoveryCancelReason, unlisted = Malformed {
        /// The request is not the subject's.
        NotTheSubject = 0x0001,
        /// Resolved otherwise.
        Resolved = 0x0002,
        /// Other.
        Other = 0x0003,
    }
}

arg_struct! {
    /// `RecoveryOpen` (2.7).
    pub struct RecoveryOpen {
        /// `Random(16)`.
        pub request_id: Id,
        /// U.
        pub subject_user_id: Id,
        /// Entry hash of seq 0 of U's list.
        pub subject_anchor: crate::types::Hash,
        /// Kit, designee or successor handover.
        pub path: RecoveryPath,
        /// `request_hash` of N's `EnrollmentRequest`; absent iff successor handover.
        pub device_request_hash: Option<crate::types::Hash>,
        /// The designation's organization; absent iff kit.
        pub org: Option<RosterPin>,
    }
}

arg_struct! {
    /// `RecoveryCancel` (2.7).
    pub struct RecoveryCancel {
        /// `StatementHash` of the `RecoveryOpen`.
        pub open: crate::types::Hash,
        /// Advisory.
        pub reason: RecoveryCancelReason,
    }
}

arg_struct! {
    /// `RecoveryRelease` (2.7). Designee path only (M4).
    pub struct RecoveryRelease {
        /// `StatementHash` of the `RecoveryOpen`.
        pub open: crate::types::Hash,
        /// Kind ak-to-recovered-device (`0x0010`).
        pub ak_release: crate::keys::KeyWrapBody,
        /// D's pins of rosters where U is active.
        pub rosters: crate::types::Set<RosterPin, 64>,
    }
}

code_enum! {
    /// `RecoveryPayload.action` (2.7). An unlisted value is `Malformed`.
    pub enum RecoveryAction, unlisted = Malformed {
        /// `RecoveryOpen`.
        Open = 0x0001,
        /// `RecoveryCancel`.
        Cancel = 0x0002,
        /// `RecoveryRelease`.
        Release = 0x0003,
    }
}

/// `RecoveryPayload` (2.7): the payload of a statement of type `0x000A`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryPayload {
    /// Opens a request.
    Open(RecoveryOpen),
    /// Closes one.
    Cancel(RecoveryCancel),
    /// Releases `AK_n` to the recovering device (M4).
    Release(RecoveryRelease),
}

impl Encode for RecoveryPayload {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Open(o) => {
                RecoveryAction::Open.encode(out);
                o.encode(out);
            }
            Self::Cancel(c) => {
                RecoveryAction::Cancel.encode(out);
                c.encode(out);
            }
            Self::Release(r) => {
                RecoveryAction::Release.encode(out);
                r.encode(out);
            }
        }
    }
}

impl Decode for RecoveryPayload {
    fn decode(r: &mut crate::codec::Reader<'_>) -> Result<Self, Error> {
        Ok(match RecoveryAction::decode(r)? {
            RecoveryAction::Open => Self::Open(Decode::decode(r)?),
            RecoveryAction::Cancel => Self::Cancel(Decode::decode(r)?),
            RecoveryAction::Release => Self::Release(Decode::decode(r)?),
        })
    }
}

/// Who signed a recovery statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoverySigner {
    /// U's active kit.
    Kit,
    /// An active device of U.
    Device(Id),
}

/// 2.9's rows for type `0x000A` on the kit path, after 00 section 7.4 steps 1 to 8, against
/// U's verified `list` with anchor `anchor`: an open is signed by the active kit, names U with
/// its anchor and N's request, and has no organization; a cancel is signed by the active kit or
/// an active device of U (the server checks that it names an open of U). Designee and
/// handover opens and every release need rosters (M4): `Unauthorized`.
pub fn check_recovery_statement(
    c: &crate::envelope::Checked,
    list: &crate::logs::DeviceList,
    anchor: &crate::types::Hash,
) -> Result<(RecoverySigner, RecoveryPayload), Error> {
    use crate::registry::{KeyUsage, StatementType};
    let t = &c.statement.tbs;
    if c.statement_type != StatementType::RecoveryStatement || t.chain.is_some() {
        return Err(Error::Malformed);
    }
    let payload = RecoveryPayload::from_bytes(&t.payload)?;
    if t.signer_user_id != list.user_id {
        return Err(Error::Unauthorized);
    }
    let kit = &list.active_kit().record;
    let signer = if kit.slot_id == t.signer_device_id
        && kit.sig_pk.key_hash(KeyUsage::KitSigning) == t.signer_key_hash
    {
        RecoverySigner::Kit
    } else if list
        .active_device(&t.signer_device_id)
        .is_some_and(|d| d.record.sig_pk.key_hash(KeyUsage::DeviceSigning) == t.signer_key_hash)
    {
        RecoverySigner::Device(t.signer_device_id)
    } else {
        return Err(Error::Unauthorized);
    };
    match &payload {
        RecoveryPayload::Open(o) => {
            let shape_ok = match o.path {
                RecoveryPath::Kit => o.device_request_hash.is_some() && o.org.is_none(),
                RecoveryPath::Designee => o.device_request_hash.is_some() && o.org.is_some(),
                RecoveryPath::SuccessorHandover => {
                    o.device_request_hash.is_none() && o.org.is_some()
                }
            };
            if !shape_ok {
                return Err(Error::Malformed);
            }
            if o.path != RecoveryPath::Kit || signer != RecoverySigner::Kit {
                return Err(Error::Unauthorized);
            }
            if o.subject_user_id != list.user_id || o.subject_anchor != *anchor {
                return Err(Error::EnrollmentMismatch);
            }
        }
        RecoveryPayload::Cancel(_) => {}
        RecoveryPayload::Release(_) => return Err(Error::Unauthorized),
    }
    Ok((signer, payload))
}

/// The kit counter (2.7): `max(c_list + 1, c_seen + 1, created_at)`, where `c_list` is the
/// kit's highest counter in the verified list and `c_seen` its highest among the recovery
/// statements the server lists for U.
pub fn kit_counter(c_list: Option<u64>, c_seen: Option<u64>, created_at: u64) -> u64 {
    let next = |c: Option<u64>| c.map_or(0, |c| c.saturating_add(1));
    next(c_list).max(next(c_seen)).max(created_at)
}
