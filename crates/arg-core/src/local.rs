//! Local and quick unlock (spec 02 sections 2.7 to 2.9 and 3.8 to 3.10; spec 07 sections 2.6,
//! 3.5 and 3.6; DESIGN section 4.6).
//!
//! The record lives in `local-unlock.arg`, its failure counter in `local-unlock.failures`, and
//! the user's settings in `local-unlock.settings`. The quick-unlock box never touches the disk.

use std::path::{Path, PathBuf};

use arg_crypto::Secret;
use arg_crypto::label::reg;
use arg_platform::{DeviceKey, KeyRole, KeyStorage, Platform};
use arg_proto::registry::SUITE_S1;
use arg_proto::types::{AeadBox, Bytes, HpkeBox};
use arg_proto::unlock::{
    ChipHpke, LocalUnlockAuthContext, LocalUnlockHeader, LocalUnlockRecord, MAX_LOCAL_FAILURES,
    N_DEFAULT_MS, Protector, ProtectorContext, ProtectorKind, QuickUnlockContext, W_DEFAULT_MS,
    W_MAX_MS, check_binding, check_quick, check_window,
};
use arg_proto::{Decode, Encode};
use zeroize::Zeroizing;

use crate::Error;
use crate::keys::AccountKey;
use crate::profile::{Profile, write_atomic};

const DAY_MS: u64 = 86_400_000;

fn record_path(dir: &Path) -> PathBuf {
    dir.join("local-unlock.arg")
}

fn failures_path(dir: &Path) -> PathBuf {
    dir.join("local-unlock.failures")
}

fn settings_path(dir: &Path) -> PathBuf {
    dir.join("local-unlock.settings")
}

fn proto(e: arg_proto::Error) -> Error {
    Error::Protocol(e)
}

/// The user's local-unlock settings (02 section 2.9): `W` and quick unlock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LocalSettings {
    pub window_ms: u64,
    pub quick: bool,
}

impl Default for LocalSettings {
    fn default() -> Self {
        Self {
            window_ms: W_DEFAULT_MS,
            quick: false,
        }
    }
}

impl LocalSettings {
    pub fn load(dir: &Path) -> Self {
        let Ok(b) = std::fs::read(settings_path(dir)) else {
            return Self::default();
        };
        if b.len() != 9 || b[8] > 1 {
            return Self::default();
        }
        let window_ms = u64::from_be_bytes(b[..8].try_into().expect("8 bytes"));
        if window_ms > W_MAX_MS {
            return Self::default();
        }
        Self {
            window_ms,
            quick: b[8] == 1,
        }
    }

    pub fn save(&self, dir: &Path) -> Result<(), Error> {
        if self.window_ms > W_MAX_MS {
            return Err(Error::InvalidInput);
        }
        let mut b = self.window_ms.to_be_bytes().to_vec();
        b.push(u8::from(self.quick));
        write_atomic(&settings_path(dir), &b)
    }

    pub fn window_days(&self) -> u32 {
        (self.window_ms / DAY_MS) as u32
    }
}

/// The protector this device creates (07 section 3.5; DESIGN section 4.6): a TPM sealed object
/// where the platform seals (Linux), `chip_hpke` with a chip `LK` on a Secure Enclave or PCP,
/// and with a keystore `LK` on tier C. `None`: no local unlock on this device.
pub(crate) fn kind_for(platform: &Platform) -> Option<ProtectorKind> {
    if platform.seals() {
        return Some(ProtectorKind::Tpm);
    }
    match platform.storage() {
        KeyStorage::SecureEnclave | KeyStorage::Pcp => Some(ProtectorKind::ChipAgreement),
        KeyStorage::Dpapi | KeyStorage::Keychain | KeyStorage::SecretService => {
            Some(ProtectorKind::Keystore)
        }
        _ => None,
    }
}

/// `S_pw = Argon2id(pw, lu_salt)` (02 section 2.7), over the NFKD form of the password, as
/// OPAQUE's input uses (02 section 2.3).
pub(crate) fn s_pw(pw: &str, salt: &[u8; 16]) -> Result<Secret<32>, Error> {
    let normalized = crate::password::normalize(pw);
    Ok(arg_crypto::argon::argon2id_s1(normalized.as_bytes(), salt)?)
}

/// `auth_value` (02 section 2.7): the TPM sealed object's authValue.
pub(crate) fn auth_value(
    s_pw: &Secret<32>,
    ctx: &LocalUnlockAuthContext,
) -> Result<Secret<32>, Error> {
    Ok(arg_crypto::kdf::derive32(
        reg::KDF_LOCAL_UNLOCK_AUTH,
        s_pw.expose(),
        b"",
        &ctx.to_bytes(),
    )?)
}

/// `K_pw` (07 section 3.5, Create, `chip_hpke` step 2).
pub(crate) fn k_pw(s_pw: &Secret<32>, ctx: &ProtectorContext) -> Result<Secret<32>, Error> {
    Ok(arg_crypto::kdf::derive32(
        reg::KDF_LOCAL_UNLOCK_KEY,
        s_pw.expose(),
        b"",
        &ctx.to_bytes(),
    )?)
}

/// 07 section 3.5, Create, `chip_hpke` steps 2 to 4, with `LK` already created: `inner` under
/// `K_pw`, then the HPKE box to `lk_pub`. The chip layer is outside, so the file alone gives no
/// password oracle.
pub(crate) fn seal_chip(
    lk: &DeviceKey,
    s_pw: &Secret<32>,
    ctx: &ProtectorContext,
    luk: &Secret<32>,
) -> Result<ChipHpke, Error> {
    let c = ctx.to_bytes();
    let k = k_pw(s_pw, ctx)?;
    let inner: AeadBox<48> = AeadBox::from_crypto(arg_crypto::aead::seal_with_nonce(
        reg::AEAD_LOCAL_UNLOCK_LUK,
        &k,
        &c,
        luk.expose(),
        crate::rng::array()?,
    )?)?;
    let ikm_e = Zeroizing::new(crate::rng::array::<32>()?);
    let sealed = HpkeBox::from_crypto(arg_crypto::hpke::seal_with_ikm_e(
        reg::HPKE_LOCAL_UNLOCK,
        lk.public_key().as_bytes(),
        &c,
        &inner.to_bytes(),
        &ikm_e,
    )?)?;
    Ok(ChipHpke {
        key_storage: lk.storage(),
        key_ref: Bytes::new(lk.reference().to_vec())?,
        lk_pub: *lk.public_key(),
        sealed,
    })
}

/// The record's outer AEAD (02 section 2.7) with the header as context.
pub(crate) fn seal_record(
    header: LocalUnlockHeader,
    luk: &Secret<32>,
    ak: &AccountKey,
) -> Result<LocalUnlockRecord, Error> {
    let sealed = AeadBox::from_crypto(arg_crypto::aead::seal_with_nonce(
        reg::AEAD_LOCAL_UNLOCK,
        luk,
        &header.to_bytes(),
        &ak.payload(),
        crate::rng::array()?,
    )?)?;
    Ok(LocalUnlockRecord { header, sealed })
}

/// 02 section 3.9, step 5: the outer AEAD. Failure: `LocalRecordInvalid`.
pub(crate) fn open_record(
    record: &LocalUnlockRecord,
    luk: &Secret<32>,
) -> Result<Secret<32>, Error> {
    let pt = arg_crypto::aead::open(
        reg::AEAD_LOCAL_UNLOCK,
        luk,
        &record.header.to_bytes(),
        &record.sealed.to_crypto(),
    )
    .map_err(|_| proto(arg_proto::Error::LocalRecordInvalid))?;
    let ak: [u8; 32] = pt[..]
        .try_into()
        .map_err(|_| proto(arg_proto::Error::LocalRecordInvalid))?;
    Ok(Secret::new(ak))
}

fn read_record(dir: &Path) -> Option<Vec<u8>> {
    std::fs::read(record_path(dir)).ok()
}

/// Whether a record exists.
pub(crate) fn has_record(dir: &Path) -> bool {
    record_path(dir).exists()
}

/// Destroys the record and its protector where the platform allows (02 section 2.7; 07
/// section 3.5, Destroy): `LK` is deleted; a sealed object exists only in the file.
pub(crate) fn destroy(dir: &Path, platform: &Platform) {
    if let Some(b) = read_record(dir) {
        destroy_protector(platform, &b);
    }
    let _ = std::fs::remove_file(record_path(dir));
    let _ = std::fs::remove_file(failures_path(dir));
}

/// Deletes the settings file, at a wipe or the account's deletion: the next account on this
/// device starts from the defaults.
pub(crate) fn forget_settings(dir: &Path) {
    let _ = std::fs::remove_file(settings_path(dir));
}

fn destroy_protector(platform: &Platform, record: &[u8]) {
    let Ok(r) = LocalUnlockRecord::from_bytes(record) else {
        return;
    };
    if let Ok(Protector::ChipHpke(c)) = Protector::from_bytes(&r.header.protector)
        && c.key_storage == platform.storage()
    {
        let lk = DeviceKey::from_parts(
            c.key_storage,
            KeyRole::LocalUnlock,
            c.key_ref.to_vec(),
            c.lk_pub,
        );
        let _ = platform.delete(&lk);
    }
}

fn failures(dir: &Path) -> u32 {
    std::fs::read(failures_path(dir))
        .ok()
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes)
        .unwrap_or(0)
}

fn set_failures(dir: &Path, n: u32) -> Result<(), Error> {
    write_atomic(&failures_path(dir), &n.to_be_bytes())
}

/// 02 section 3.8: a new record for `ak`, after an online unlock or a password change that
/// verified `pw`. With `W = 0` or no protector on this device, any old record is destroyed and
/// none is made.
pub(crate) fn create(
    dir: &Path,
    platform: &Platform,
    profile: &Profile,
    ak: &AccountKey,
    pw: &str,
    now: u64,
) -> Result<(), Error> {
    let settings = LocalSettings::load(dir);
    let Some(kind) = kind_for(platform).filter(|_| settings.window_ms > 0) else {
        destroy(dir, platform);
        return Ok(());
    };
    // Step 2.
    let record_id = crate::rng::id()?;
    let lu_salt: [u8; 16] = crate::rng::array()?;
    let luk = crate::rng::secret()?;
    let mut header = LocalUnlockHeader {
        suite: SUITE_S1,
        record_id,
        user_id: profile.user_id,
        device_id: profile.device_id,
        protector_kind: kind,
        lu_salt,
        protector: Bytes::default(),
        ak_generation: ak.generation.get(),
        issued_at: now,
        not_after: now.saturating_add(settings.window_ms),
        clock_hwm: now,
    };
    // Step 3. Step 4's DA report is read when the record is shown (`info`).
    let s = s_pw(pw, &lu_salt)?;
    let protector = match kind {
        ProtectorKind::Tpm => {
            let auth = auth_value(&s, &header.auth_context())?;
            Protector::TpmSealed(platform.seal(&auth, &luk)?)
        }
        ProtectorKind::ChipAgreement | ProtectorKind::Keystore => {
            let lk = platform.create_local_key(&profile.device_id, &record_id)?;
            match seal_chip(&lk, &s, &header.protector_context(), &luk) {
                Ok(c) => Protector::ChipHpke(c),
                Err(e) => {
                    let _ = platform.delete(&lk);
                    return Err(e);
                }
            }
        }
    };
    drop(s);
    header.protector = Bytes::new(protector.to_bytes())?;
    // Step 5, then step 6: write, then destroy the previous record's protector.
    let record = seal_record(header, &luk, ak)?;
    let old = read_record(dir);
    write_atomic(&record_path(dir), &record.to_bytes())?;
    set_failures(dir, 0)?;
    if let Some(old) = old {
        destroy_protector(platform, &old);
    }
    Ok(())
}

/// 02 section 3.9, steps 1 to 7, after an online attempt got no answer: `AK_k` and `k`. Every
/// failure says whether the record was destroyed by destroying it here.
pub(crate) fn open(
    dir: &Path,
    platform: &Platform,
    profile: &Profile,
    pw: &str,
    now: u64,
) -> Result<(u32, Secret<32>), Error> {
    let Some(bytes) = read_record(dir) else {
        return Err(Error::Unreachable);
    };
    let invalid = || {
        destroy(dir, platform);
        proto(arg_proto::Error::LocalRecordInvalid)
    };
    // Step 1.
    let Ok(mut record) = LocalUnlockRecord::from_bytes(&bytes) else {
        return Err(invalid());
    };
    let Some(kind) = kind_for(platform) else {
        return Err(invalid());
    };
    let Ok(protector) = check_binding(&record.header, &profile.user_id, &profile.device_id, kind)
    else {
        return Err(invalid());
    };
    // Step 2.
    let w_current = LocalSettings::load(dir).window_ms;
    match check_window(&record.header, now, w_current) {
        Ok(()) => {}
        Err(arg_proto::Error::WindowExpired) => {
            destroy(dir, platform);
            return Err(proto(arg_proto::Error::WindowExpired));
        }
        Err(e) => return Err(proto(e)),
    }
    // Step 3.
    let count = failures(dir);
    if count >= MAX_LOCAL_FAILURES {
        destroy(dir, platform);
        return Err(proto(arg_proto::Error::LocalUnlockFailed));
    }
    let failed = || {
        if count + 1 >= MAX_LOCAL_FAILURES {
            destroy(dir, platform);
        } else {
            let _ = set_failures(dir, count + 1);
        }
        proto(arg_proto::Error::LocalUnlockFailed)
    };
    // Step 4.
    let s = s_pw(pw, &record.header.lu_salt)?;
    let luk = match protector {
        Protector::TpmSealed(t) => {
            let auth = auth_value(&s, &record.header.auth_context())?;
            match platform.unseal(&t, &auth) {
                Ok(luk) => luk,
                Err(arg_platform::Error::AuthFailed) => return Err(failed()),
                Err(arg_platform::Error::LockedOut) => {
                    return Err(proto(arg_proto::Error::ChipLockedOut));
                }
                Err(arg_platform::Error::KeyUnavailable | arg_platform::Error::Malformed) => {
                    return Err(invalid());
                }
                Err(e) => return Err(Error::Platform(e)),
            }
        }
        Protector::ChipHpke(c) => {
            if c.key_storage != platform.storage() {
                return Err(invalid());
            }
            let ctx = record.header.protector_context();
            let lk = DeviceKey::from_parts(
                c.key_storage,
                KeyRole::LocalUnlock,
                c.key_ref.to_vec(),
                c.lk_pub,
            );
            let inner = match platform.hpke_open(
                &lk,
                reg::HPKE_LOCAL_UNLOCK,
                &ctx.to_bytes(),
                &c.sealed.to_crypto(),
            ) {
                Ok(b) => b,
                Err(arg_platform::Error::AuthFailed) => return Err(failed()),
                Err(arg_platform::Error::ChipUnavailable) => {
                    return Err(Error::Platform(arg_platform::Error::ChipUnavailable));
                }
                Err(_) => return Err(invalid()),
            };
            let Ok(inner) = AeadBox::<48>::from_bytes(&inner) else {
                return Err(invalid());
            };
            let k = k_pw(&s, &ctx)?;
            let Ok(luk) = arg_crypto::aead::open(
                reg::AEAD_LOCAL_UNLOCK_LUK,
                &k,
                &ctx.to_bytes(),
                &inner.to_crypto(),
            ) else {
                return Err(failed());
            };
            let luk: [u8; 32] = luk[..].try_into().map_err(|_| invalid())?;
            Secret::new(luk)
        }
    };
    drop(s);
    // Step 5.
    let ak = open_record(&record, &luk).map_err(|_| invalid())?;
    // Step 7 (the caller runs step 6): reset the counter, raise the high-water mark, reseal.
    set_failures(dir, 0)?;
    let generation = record.header.ak_generation;
    record.header.clock_hwm = record.header.clock_hwm.max(now);
    if let Some(g) = std::num::NonZeroU32::new(generation) {
        let k = AccountKey::from_local(profile.user_id, g, ak.clone());
        let resealed = seal_record(record.header.clone(), &luk, &k)?;
        write_atomic(&record_path(dir), &resealed.to_bytes())?;
    }
    Ok((generation, ak))
}

/// The issue time of the current record, for quick unlock's `last_online_unlock + W`.
pub(crate) fn issued_at(dir: &Path) -> Option<u64> {
    let r = LocalUnlockRecord::from_bytes(&read_record(dir)?).ok()?;
    Some(r.header.issued_at)
}

/// The generation the current record holds.
pub(crate) fn record_generation(dir: &Path) -> Option<u32> {
    let r = LocalUnlockRecord::from_bytes(&read_record(dir)?).ok()?;
    Some(r.header.ak_generation)
}

/// The quick-unlock box (02 section 2.8), held while Arg is locked: `BK`, created at the lock
/// and deleted with the box, the context and the box.
pub(crate) struct QuickBox {
    bk: DeviceKey,
    ctx: QuickUnlockContext,
    sealed: HpkeBox<64>,
}

/// Quick unlock is available where 07 provides `BK` (a Secure Enclave, tier B) (02 section
/// 3.10; DESIGN section 4.6).
pub(crate) fn quick_available(platform: &Platform) -> bool {
    platform.storage() == KeyStorage::SecureEnclave
}

/// 02 section 3.10, step 1: seal the box at the lock.
pub(crate) fn seal_quick(
    platform: &Platform,
    profile: &Profile,
    ak: &AccountKey,
    now: u64,
    expires_at: u64,
) -> Result<QuickBox, Error> {
    let bk = platform.create(&profile.device_id, KeyRole::QuickUnlock)?;
    let ctx = QuickUnlockContext {
        user_id: profile.user_id,
        device_id: profile.device_id,
        ak_generation: ak.generation.get(),
        created_at: now,
        expires_at,
    };
    let ikm_e = Zeroizing::new(crate::rng::array::<32>()?);
    let sealed = arg_crypto::hpke::seal_with_ikm_e(
        reg::HPKE_QUICK_UNLOCK,
        bk.public_key().as_bytes(),
        &ctx.to_bytes(),
        &ak.payload(),
        &ikm_e,
    )
    .map_err(Error::from)
    .and_then(|b| Ok(HpkeBox::from_crypto(b)?));
    match sealed {
        Ok(sealed) => Ok(QuickBox { bk, ctx, sealed }),
        Err(e) => {
            let _ = platform.delete(&bk);
            Err(e)
        }
    }
}

impl QuickBox {
    /// 02 section 3.10, step 2: user presence gates `BK`; the box opens; the context is
    /// checked against the cached generation. Any failure is `QuickUnlockUnavailable`. The box
    /// is used up either way.
    pub fn open(
        self,
        platform: &Platform,
        profile: &Profile,
        now: u64,
    ) -> Result<(u32, Secret<32>), Error> {
        let unavailable = proto(arg_proto::Error::QuickUnlockUnavailable);
        let opened = platform.hpke_open(
            &self.bk,
            reg::HPKE_QUICK_UNLOCK,
            &self.ctx.to_bytes(),
            &self.sealed.to_crypto(),
        );
        let _ = platform.delete(&self.bk);
        let pt = opened.map_err(|_| unavailable)?;
        check_quick(
            &self.ctx,
            &profile.user_id,
            &profile.device_id,
            self.ctx.ak_generation,
            now,
        )
        .map_err(proto)?;
        let ak: [u8; 32] = pt[..].try_into().map_err(|_| unavailable)?;
        Ok((self.ctx.ak_generation, Secret::new(ak)))
    }

    /// Discards the box and deletes `BK` (02 section 3.10, step 3).
    pub fn discard(self, platform: &Platform) {
        let _ = platform.delete(&self.bk);
    }

    pub fn expires_at(&self) -> u64 {
        self.ctx.expires_at
    }
}

/// The default `N` (02 section 2.9).
pub(crate) const N_MS: u64 = N_DEFAULT_MS;
