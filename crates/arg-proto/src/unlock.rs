//! Local and quick unlock (spec 02 sections 2.7 to 2.9, 3.8 to 3.10; spec 07 sections 2.6 and
//! 3.10): the record, its protector, the quick-unlock context, and the decisions that need no
//! secret, so that clients and the vectors run the same rules.

use crate::Error;
use crate::codec::{Decode, Encode, Reader};
use crate::registry::KeyStorage;
use crate::types::{AeadBox, Bytes, HpkeBox, Id, PublicKey};

/// `T_skew` (00 section 9): 5 minutes.
pub const T_SKEW_MS: u64 = 300_000;
/// `W`'s default (02 section 2.9): 14 days.
pub const W_DEFAULT_MS: u64 = 1_209_600_000;
/// `W_max` (02 section 2.9, proposed): 30 days.
pub const W_MAX_MS: u64 = 2_592_000_000;
/// `N`'s default (02 section 2.9, proposed): 7 days.
pub const N_DEFAULT_MS: u64 = 604_800_000;
/// Consecutive local failures that destroy the record (02 section 3.9, step 3).
pub const MAX_LOCAL_FAILURES: u32 = 5;

code_enum! {
    /// `LocalUnlockHeader.protector_kind` (02 section 2.7). An unlisted value is `Malformed`.
    pub enum ProtectorKind, unlisted = Malformed {
        /// A TPM 2.0 sealed object.
        Tpm = 0x0001,
        /// Key agreement with a chip key `LK`: Secure Enclave or Windows PCP.
        ChipAgreement = 0x0002,
        /// An OS keystore (tier C).
        Keystore = 0x0003,
    }
}

code_enum! {
    /// `Protector.form` (07 section 2.6). An unlisted value is `Malformed`.
    pub enum ProtectorForm, unlisted = Malformed {
        /// `tpm_sealed`.
        TpmSealed = 0x0001,
        /// `chip_hpke`.
        ChipHpke = 0x0002,
    }
}

arg_struct! {
    /// `LocalUnlockHeader` (02 section 2.7): the AEAD context of the record.
    pub struct LocalUnlockHeader {
        /// The suite.
        pub suite: u16,
        /// `Random(16)`, new per record.
        pub record_id: Id,
        /// The account.
        pub user_id: Id,
        /// This device.
        pub device_id: Id,
        /// Which protector holds `LUK`.
        pub protector_kind: ProtectorKind,
        /// `Random(16)`, the salt of `S_pw`.
        pub lu_salt: [u8; 16],
        /// `Encode(Protector)` (07 section 2.6).
        pub protector: Bytes<8192>,
        /// The generation of the sealed account key.
        pub ak_generation: u32,
        /// Local clock at the online unlock that created the record.
        pub issued_at: u64,
        /// `issued_at + W`.
        pub not_after: u64,
        /// The highest local clock reading seen at creation or use.
        pub clock_hwm: u64,
    }
}

arg_struct! {
    /// `LocalUnlockRecord` (02 section 2.7).
    pub struct LocalUnlockRecord {
        /// The header, which is the AEAD context.
        pub header: LocalUnlockHeader,
        /// `AeadSeal("arg/S1/aead/local-unlock", LUK, Encode(header), Encode(AkPayload))`, where
        /// `Encode(AkPayload)` is the 32 bytes of `AK_k`. No type holds it here, so that no
        /// `Debug` can print it.
        pub sealed: AeadBox<64>,
    }
}

arg_struct! {
    /// `LocalUnlockAuthContext` (02 section 2.7): the context of `auth_value`.
    pub struct LocalUnlockAuthContext {
        /// The account.
        pub user_id: Id,
        /// This device.
        pub device_id: Id,
        /// The record.
        pub record_id: Id,
    }
}

arg_struct! {
    /// `ProtectorContext` (07 section 2.6): the header fields that exist before the protector.
    pub struct ProtectorContext {
        /// The suite.
        pub suite: u16,
        /// The record.
        pub record_id: Id,
        /// The account.
        pub user_id: Id,
        /// This device.
        pub device_id: Id,
        /// The protector's kind.
        pub protector_kind: ProtectorKind,
        /// The salt of `S_pw`.
        pub lu_salt: [u8; 16],
    }
}

impl LocalUnlockHeader {
    /// The protector's context (07 section 2.6).
    pub fn protector_context(&self) -> ProtectorContext {
        ProtectorContext {
            suite: self.suite,
            record_id: self.record_id,
            user_id: self.user_id,
            device_id: self.device_id,
            protector_kind: self.protector_kind,
            lu_salt: self.lu_salt,
        }
    }

    /// `auth_value`'s context (02 section 2.7).
    pub fn auth_context(&self) -> LocalUnlockAuthContext {
        LocalUnlockAuthContext {
            user_id: self.user_id,
            device_id: self.device_id,
            record_id: self.record_id,
        }
    }
}

/// `tpm_sealed` (07 section 2.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TpmSealed {
    /// The pinned SRK name.
    pub parent_name: [u8; 34],
    /// `TPM2B_PUBLIC`.
    pub sealed_public: Bytes<1024>,
    /// `TPM2B_PRIVATE`.
    pub sealed_private: Bytes<2048>,
}

/// `chip_hpke` (07 section 2.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChipHpke {
    /// Where `LK` lives.
    pub key_storage: KeyStorage,
    /// The backend's reference to `LK`.
    pub key_ref: Bytes<2048>,
    /// `LK`'s public key, pinned at creation.
    pub lk_pub: PublicKey,
    /// `HpkeSeal("arg/S1/hpke/local-unlock", lk_pub, ctx, Encode(inner))`.
    pub sealed: HpkeBox<128>,
}

/// `Protector` (07 section 2.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Protector {
    /// A TPM sealed object (Linux).
    TpmSealed(TpmSealed),
    /// Key agreement with `LK`.
    ChipHpke(ChipHpke),
}

impl Encode for Protector {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::TpmSealed(t) => {
                ProtectorForm::TpmSealed.encode(out);
                t.parent_name.encode(out);
                t.sealed_public.encode(out);
                t.sealed_private.encode(out);
            }
            Self::ChipHpke(c) => {
                ProtectorForm::ChipHpke.encode(out);
                c.key_storage.encode(out);
                c.key_ref.encode(out);
                c.lk_pub.encode(out);
                c.sealed.encode(out);
            }
        }
    }
}

impl Decode for Protector {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match ProtectorForm::decode(r)? {
            ProtectorForm::TpmSealed => Self::TpmSealed(TpmSealed {
                parent_name: Decode::decode(r)?,
                sealed_public: Decode::decode(r)?,
                sealed_private: Decode::decode(r)?,
            }),
            ProtectorForm::ChipHpke => Self::ChipHpke(ChipHpke {
                key_storage: Decode::decode(r)?,
                key_ref: Decode::decode(r)?,
                lk_pub: Decode::decode(r)?,
                sealed: Decode::decode(r)?,
            }),
        })
    }
}

impl Protector {
    /// 07 section 2.6: `form` and `key_storage` agree with `protector_kind`.
    pub fn agrees_with(&self, kind: ProtectorKind) -> bool {
        match (self, kind) {
            (Self::TpmSealed(_), ProtectorKind::Tpm) => true,
            (Self::ChipHpke(c), ProtectorKind::ChipAgreement) => {
                matches!(c.key_storage, KeyStorage::Pcp | KeyStorage::SecureEnclave)
            }
            (Self::ChipHpke(c), ProtectorKind::Keystore) => matches!(
                c.key_storage,
                KeyStorage::Dpapi | KeyStorage::Keychain | KeyStorage::SecretService
            ),
            _ => false,
        }
    }
}

/// 02 section 3.9, step 1, after a strict decode: the suite, this account and device, and the
/// protector kind this device creates; then 07 section 3.5, Open, step 1's agreement of the
/// protector with its kind. Every failure is `LocalRecordInvalid`.
pub fn check_binding(
    h: &LocalUnlockHeader,
    user_id: &Id,
    device_id: &Id,
    kind: ProtectorKind,
) -> Result<Protector, Error> {
    if h.suite != crate::registry::SUITE_S1
        || h.user_id != *user_id
        || h.device_id != *device_id
        || h.protector_kind != kind
    {
        return Err(Error::LocalRecordInvalid);
    }
    let p = Protector::from_bytes(&h.protector).map_err(|_| Error::LocalRecordInvalid)?;
    if p.agrees_with(kind) {
        Ok(p)
    } else {
        Err(Error::LocalRecordInvalid)
    }
}

/// 02 section 3.9, step 2, before any KSF or chip operation: `now < min(not_after, issued_at +
/// W_current)`, else `WindowExpired`; then `now + T_skew ≥ clock_hwm` and `now + T_skew ≥
/// issued_at`, else `ClockRollback`.
pub fn check_window(h: &LocalUnlockHeader, now: u64, w_current: u64) -> Result<(), Error> {
    if now >= h.not_after.min(h.issued_at.saturating_add(w_current)) {
        return Err(Error::WindowExpired);
    }
    let skewed = now.saturating_add(T_SKEW_MS);
    if skewed < h.clock_hwm || skewed < h.issued_at {
        return Err(Error::ClockRollback);
    }
    Ok(())
}

arg_struct! {
    /// `QuickUnlockContext` (02 section 2.8).
    pub struct QuickUnlockContext {
        /// The account.
        pub user_id: Id,
        /// This device.
        pub device_id: Id,
        /// The generation of the sealed account key.
        pub ak_generation: u32,
        /// When the box was sealed.
        pub created_at: u64,
        /// `min(last_password_unlock + N, last_online_unlock + W)`.
        pub expires_at: u64,
    }
}

/// 02 section 3.10, step 2, after the box opened: this account and device, the current
/// generation, `now < expires_at` and `now + T_skew ≥ created_at`. Every failure is
/// `QuickUnlockUnavailable`.
pub fn check_quick(
    ctx: &QuickUnlockContext,
    user_id: &Id,
    device_id: &Id,
    current_generation: u32,
    now: u64,
) -> Result<(), Error> {
    if ctx.user_id == *user_id
        && ctx.device_id == *device_id
        && ctx.ak_generation == current_generation
        && now < ctx.expires_at
        && now.saturating_add(T_SKEW_MS) >= ctx.created_at
    {
        Ok(())
    } else {
        Err(Error::QuickUnlockUnavailable)
    }
}

/// `TPMA_PERMANENT.lockoutAuthSet`.
pub const PERMANENT_LOCKOUT_AUTH_SET: u32 = 0x0000_0004;
/// `TPMA_PERMANENT.inLockout`.
pub const PERMANENT_IN_LOCKOUT: u32 = 0x0000_0200;

/// A TPM's dictionary-attack properties, read uncached with TPM2_GetCapability (07 section
/// 3.5, Open, `tpm_sealed` step 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DaSettings {
    /// `TPM_PT_PERMANENT`.
    pub permanent: u32,
    /// `TPM_PT_LOCKOUT_COUNTER`.
    pub lockout_counter: u32,
    /// `TPM_PT_MAX_AUTH_FAIL`.
    pub max_auth_fail: u32,
    /// `TPM_PT_LOCKOUT_INTERVAL`, seconds.
    pub lockout_interval: u32,
}

impl DaSettings {
    /// 07 section 3.10, item 1, for a TPM Arg reaches directly (Linux): `lockout_interval = 0`,
    /// `max_auth_fail = 0`, lockoutAuthSet clear, or more than 1,000 guesses in the first 24
    /// hours. Unreadable settings are weak too; the caller passes `None` for them.
    pub fn weak(s: Option<&Self>) -> bool {
        let Some(s) = s else { return true };
        s.lockout_interval == 0
            || s.max_auth_fail == 0
            || s.permanent & PERMANENT_LOCKOUT_AUTH_SET == 0
            || u64::from(s.max_auth_fail) + 86_400 / u64::from(s.lockout_interval) > 1000
    }

    /// 07 section 3.5's DA guard: in lockout, or the next failure would reach it while the
    /// counter counts (interval not 0). `true` means send no TPM2_Unseal: `ChipLockedOut`.
    pub fn guard(&self) -> bool {
        self.permanent & PERMANENT_IN_LOCKOUT != 0
            || (self.lockout_interval != 0
                && self.lockout_counter.saturating_add(1) >= self.max_auth_fail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn da(permanent: u32, counter: u32, max: u32, interval: u32) -> DaSettings {
        DaSettings {
            permanent,
            lockout_counter: counter,
            max_auth_fail: max,
            lockout_interval: interval,
        }
    }

    #[test]
    fn weak_da_settings() {
        let set = PERMANENT_LOCKOUT_AUTH_SET;
        // Windows' values with lockoutAuth set: 32 + 144 guesses in the first day.
        assert!(!DaSettings::weak(Some(&da(set, 0, 32, 600))));
        // libtpms' defaults with an empty lockoutAuth (07 section 3.10's table).
        assert!(DaSettings::weak(Some(&da(0, 0, 3, 1000))));
        assert!(DaSettings::weak(Some(&da(set, 0, 32, 0))));
        assert!(DaSettings::weak(Some(&da(set, 0, 0, 600))));
        // 900 + 86400 / 600 = 1044 > 1000.
        assert!(DaSettings::weak(Some(&da(set, 0, 900, 600))));
        assert!(DaSettings::weak(None));
    }

    #[test]
    fn guard_stops_one_short() {
        let set = PERMANENT_LOCKOUT_AUTH_SET;
        assert!(!da(set, 30, 32, 600).guard());
        assert!(da(set, 31, 32, 600).guard());
        assert!(da(set | PERMANENT_IN_LOCKOUT, 0, 32, 600).guard());
        // Interval 0: the counter does not count, so nothing is guarded.
        assert!(!da(set, 31, 32, 0).guard());
    }

    fn key() -> PublicKey {
        let kp = arg_crypto::keys::SoftwareKeyPair::generate().unwrap();
        PublicKey::new(kp.public()).unwrap()
    }

    #[test]
    fn protector_kind_agreement() {
        let chip = |key_storage| {
            Protector::ChipHpke(ChipHpke {
                key_storage,
                key_ref: Bytes::default(),
                lk_pub: key(),
                sealed: HpkeBox {
                    enc: key(),
                    ciphertext: Bytes::default(),
                },
            })
        };
        assert!(chip(KeyStorage::SecureEnclave).agrees_with(ProtectorKind::ChipAgreement));
        assert!(chip(KeyStorage::Pcp).agrees_with(ProtectorKind::ChipAgreement));
        assert!(!chip(KeyStorage::Dpapi).agrees_with(ProtectorKind::ChipAgreement));
        assert!(chip(KeyStorage::SecretService).agrees_with(ProtectorKind::Keystore));
        assert!(!chip(KeyStorage::Esapi).agrees_with(ProtectorKind::Tpm));
        let p = chip(KeyStorage::Keychain);
        assert_eq!(Protector::from_bytes(&p.to_bytes()).unwrap(), p);
    }
}
