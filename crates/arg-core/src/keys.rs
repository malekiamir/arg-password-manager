//! The key hierarchy of spec 01 that M1 uses: KD-1 to KD-5, the wraps of generation 1, opening
//! the device wrap (section 3.2), the personal vault key (05 section 2.6) and the cache key
//! (05 section 2.10). Contexts are built here from the caller's own state, never taken from
//! received data (01 section 2.3, rule 2).

use std::num::NonZeroU32;
use std::sync::Arc;

use arg_crypto::keys::SoftwareKeyPair;
use arg_crypto::label::SigLabel;
use arg_crypto::{Secret, reg};
use arg_platform::{DeviceKey, Platform};
use arg_proto::keys::{
    AccountKeyGeneration, AccountKeyRef, AccountKeyWraps, DeviceKeyRef, KeyRef, KeyWrapBody,
    RecoveryKeyRef, UserRef, VaultKeyRef, WRAP_BOX_MAX, WrapBox, WrapContext, WrapKind,
};
use arg_proto::registry::KeyUsage;
use arg_proto::types::{AeadBox, Hash, HpkeBox, Id, PublicKey};
use arg_proto::vault::{CacheKeyRef, VaultKeyCommitInput};
use arg_proto::{Decode, Encode};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::Error;
use crate::chain::KeyChain;

/// Generation 1, the only one M1 creates.
pub(crate) const GENERATION_1: NonZeroU32 = NonZeroU32::MIN;

/// This device's identity and chip keys (01 K-04, K-05).
pub(crate) struct Device {
    pub platform: Arc<Platform>,
    pub device_id: Id,
    pub sig: DeviceKey,
    pub enc: DeviceKey,
}

impl Device {
    /// Signs `EncLabel(label) || m` with `DK_sig` in the chip.
    pub fn sign(&self, label: SigLabel, m: &[u8]) -> Result<[u8; 64], Error> {
        Ok(self.platform.sign(&self.sig, label, m)?)
    }

    /// `HpkeOpen` whose key agreement with `DK_enc` runs in the chip.
    pub fn hpke_open<const M: u32>(
        &self,
        label: arg_crypto::label::HpkeLabel,
        ctx: &WrapContext,
        sealed: &HpkeBox<M>,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.platform
            .hpke_open(&self.enc, label, &ctx.to_bytes(), &sealed.to_crypto())
            .map_err(|e| match e {
                arg_platform::Error::DecryptFailed => {
                    Error::Protocol(arg_proto::Error::DecryptFailed)
                }
                e => Error::Platform(e),
            })
    }

    /// `KeyHash(0x0001, DK_sig)`.
    pub fn sig_hash(&self) -> Hash {
        self.sig.public_key().key_hash(KeyUsage::DeviceSigning)
    }

    /// `DeviceKeyRef` of this device's `DK_enc`.
    pub fn enc_ref(&self, user: &Id) -> DeviceKeyRef {
        DeviceKeyRef {
            user_id: *user,
            device_id: self.device_id,
            key_hash: self.enc.public_key().key_hash(KeyUsage::DeviceEncryption),
        }
    }

    /// Deletes both chip keys, after a sign-up that failed before commit.
    pub fn delete(&self) {
        let _ = self.platform.delete(&self.sig);
        let _ = self.platform.delete(&self.enc);
    }
}

/// KD-1: `KEK_mp = Derive("arg/S1/kdf/kek-mp", export_key, "", Encode(UserRef{user_id}), 32)`.
pub(crate) fn kek_mp(export_key: &[u8], user: &Id) -> Result<Secret<32>, Error> {
    Ok(arg_crypto::kdf::derive32(
        reg::KDF_KEK_MP,
        export_key,
        &[],
        &UserRef { user_id: *user }.to_bytes(),
    )?)
}

/// `AK_n` (01 K-07), zeroized on drop.
pub(crate) struct AccountKey {
    pub user: Id,
    pub generation: NonZeroU32,
    key: Secret<32>,
}

impl AccountKey {
    /// A stated key, for vectors.
    #[cfg(any(test, feature = "vectors"))]
    pub fn from_parts(user: Id, generation: NonZeroU32, key: Secret<32>) -> Self {
        Self {
            user,
            generation,
            key,
        }
    }

    /// `AK_1 = Random(32)`.
    pub fn generate(user: Id) -> Result<Self, Error> {
        Ok(Self {
            user,
            generation: GENERATION_1,
            key: crate::rng::secret()?,
        })
    }

    /// The key itself, for the lock scan's hook only.
    #[cfg(feature = "lock-scan")]
    pub fn scan_key(&self) -> &[u8; 32] {
        self.key.expose()
    }

    /// The reference `AccountKeyRef{user_id, n}`.
    pub fn reference(&self) -> AccountKeyRef {
        AccountKeyRef {
            user_id: self.user,
            generation: self.generation,
        }
    }

    /// KD-2: `AWK_n`.
    pub fn awk(&self) -> Result<Secret<32>, Error> {
        Ok(arg_crypto::kdf::derive32(
            reg::KDF_AK_WRAP,
            self.key.expose(),
            &[],
            &self.reference().to_bytes(),
        )?)
    }

    /// KD-3: `UEK_n`.
    pub fn uek(&self) -> Result<SoftwareKeyPair, Error> {
        Ok(arg_crypto::kdf::derive_p256(
            reg::KDF_UEK,
            self.key.expose(),
            &self.reference().to_bytes(),
        )?)
    }

    /// The public key of `UEK_n`.
    pub fn uek_public(&self) -> Result<PublicKey, Error> {
        Ok(PublicKey::new(self.uek()?.public())?)
    }

    /// Key confirmation (01 section 3.2, step 10): `KeyHash(0x0003)` of `UEK_n` derived by KD-3
    /// equals that of the record's `uek_public_key`. Error: `KeyMismatch`.
    pub fn confirm(&self, record: &AccountKeyGeneration) -> Result<(), Error> {
        let derived = self.uek_public()?.key_hash(KeyUsage::UserEncryption);
        let published = record.uek_public_key.key_hash(KeyUsage::UserEncryption);
        if record.generation == self.generation && bool::from(derived.0.ct_eq(&published.0)) {
            Ok(())
        } else {
            Err(Error::Protocol(arg_proto::Error::KeyMismatch))
        }
    }

    fn expose(&self) -> &[u8; 32] {
        self.key.expose()
    }

    /// `AK_k` as a local-unlock record or the quick-unlock box held it (02 sections 3.9 and
    /// 3.10). The caller runs key confirmation against the generation record before use.
    pub fn from_local(user: Id, generation: NonZeroU32, key: Secret<32>) -> Self {
        Self {
            user,
            generation,
            key,
        }
    }

    /// `Encode(AkPayload)` (02 sections 2.7 and 2.8): the 32 bytes of `AK_n`, for the
    /// local-unlock record and the quick-unlock box.
    pub fn payload(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.expose().to_vec())
    }

    /// `AK_(n+1) = Random(32)` (01 section 3.4, step 1).
    pub fn generate_next(&self) -> Result<Self, Error> {
        Ok(Self {
            user: self.user,
            generation: self.generation.checked_add(1).ok_or(Error::Internal)?,
            key: crate::rng::secret()?,
        })
    }

    /// 01 section 3.4, step 2: `previous_wrap` of `self` (generation `n+1`) holds `prev`
    /// (`AK_n`) under `AWK_(n+1)`, kind `0x0003`.
    pub fn chain_wrap(&self, prev: &AccountKey) -> Result<AeadBox<48>, Error> {
        if prev.generation.checked_add(1) != Some(self.generation) || prev.user != self.user {
            return Err(Error::Internal);
        }
        aead_seal(
            reg::AEAD_AK_CHAIN,
            &self.awk()?,
            &ctx_ak_chain(&prev.reference(), &self.reference()),
            prev.expose(),
        )
    }

    /// One link of 01 section 3.3: `self` is `AK_j`; opens the chain wrap in `wraps`, which
    /// must be the one that record `j` names, and confirms the result against generation
    /// `j − 1`'s published `UEK`. Errors: `HashMismatch`, `DecryptFailed`, `Malformed`,
    /// `KeyMismatch`.
    pub fn open_link(
        &self,
        record: &AccountKeyGeneration,
        wraps: &AccountKeyWraps,
        below: &AccountKeyGeneration,
    ) -> Result<AccountKey, Error> {
        let j = self.generation;
        let lower =
            NonZeroU32::new(j.get() - 1).ok_or(Error::Protocol(arg_proto::Error::Malformed))?;
        if record.generation != j || below.generation != lower {
            return Err(Error::Protocol(arg_proto::Error::WrongRecipient));
        }
        wraps.check(record)?;
        let sealed = wraps
            .previous_wrap
            .as_ref()
            .ok_or(Error::Protocol(arg_proto::Error::Malformed))?;
        let lower_ref = AccountKeyRef {
            user_id: self.user,
            generation: lower,
        };
        let key = aead_open_32(
            reg::AEAD_AK_CHAIN,
            &self.awk()?,
            &ctx_ak_chain(&lower_ref, &self.reference()),
            sealed,
        )?;
        let ak = AccountKey {
            user: self.user,
            generation: lower,
            key,
        };
        ak.confirm(below)?;
        Ok(ak)
    }

    /// 01 section 3.3: `AK_k` from `self` (`AK_n`) down the chain of `records` (generation
    /// `i + 1` at index `i`) and their wraps. Every intermediate key is zeroized on drop.
    pub fn walk(
        &self,
        k: u32,
        records: &[AccountKeyGeneration],
        chain: &KeyChain,
    ) -> Result<AccountKey, Error> {
        let n = self.generation.get();
        if k == 0 || k > n || records.len() < n as usize {
            return Err(Error::Protocol(arg_proto::Error::WrongRecipient));
        }
        let mut a = AccountKey {
            user: self.user,
            generation: self.generation,
            key: Secret::from_slice(self.expose()).map_err(|_| Error::Internal)?,
        };
        for j in ((k + 1)..=n).rev() {
            a = a.open_link(
                &records[j as usize - 1],
                chain.get(j)?,
                &records[j as usize - 2],
            )?;
        }
        Ok(a)
    }
}

/// KD-4 and KD-5: `RK_sig` and `RK_enc` from `RKS`.
pub(crate) fn kit_keys(
    rks: &Secret<32>,
    user: &Id,
) -> Result<(SoftwareKeyPair, SoftwareKeyPair), Error> {
    let ctx = UserRef { user_id: *user }.to_bytes();
    Ok((
        arg_crypto::kdf::derive_p256(reg::KDF_RECOVERY_SIG, rks.expose(), &ctx)?,
        arg_crypto::kdf::derive_p256(reg::KDF_RECOVERY_ENC, rks.expose(), &ctx)?,
    ))
}

// Contexts (01 sections 2.3 and 2.4; 05 section 2.10).

/// Kind `0x0001`: `AccountKeyRef{u, n}` to `DeviceKeyRef{u, d, KeyHash(0x0002, DK_enc)}`.
pub(crate) fn ctx_ak_to_device(ak: &AccountKeyRef, device: DeviceKeyRef) -> WrapContext {
    WrapContext {
        wrap_kind: WrapKind::AkToDevice,
        wrapped: KeyRef::AccountKey(ak.clone()),
        wrapping: KeyRef::DeviceKey(device),
    }
}

/// Kind `0x0002`: `AccountKeyRef{u, n}` under `UserRef{u}`.
pub(crate) fn ctx_ak_under_kek(ak: &AccountKeyRef) -> WrapContext {
    WrapContext {
        wrap_kind: WrapKind::AkUnderKek,
        wrapped: KeyRef::AccountKey(ak.clone()),
        wrapping: KeyRef::User(UserRef {
            user_id: ak.user_id,
        }),
    }
}

/// Kind `0x0003`: `AccountKeyRef{u, n−1}` under `AccountKeyRef{u, n}`.
pub(crate) fn ctx_ak_chain(lower: &AccountKeyRef, upper: &AccountKeyRef) -> WrapContext {
    WrapContext {
        wrap_kind: WrapKind::AkChain,
        wrapped: KeyRef::AccountKey(lower.clone()),
        wrapping: KeyRef::AccountKey(upper.clone()),
    }
}

/// Kind `0x0004`: `AccountKeyRef{u, n}` to `RecoveryKeyRef{u, slot, KeyHash(0x0005, RK_enc)}`.
pub(crate) fn ctx_ak_to_kit(ak: &AccountKeyRef, slot: &Id, kit_enc: &PublicKey) -> WrapContext {
    WrapContext {
        wrap_kind: WrapKind::AkToRecoveryKit,
        wrapped: KeyRef::AccountKey(ak.clone()),
        wrapping: KeyRef::RecoveryKey(RecoveryKeyRef {
            user_id: ak.user_id,
            device_id: *slot,
            key_hash: kit_enc.key_hash(KeyUsage::KitEncryption),
        }),
    }
}

/// Kind `0x0006`: `VaultKeyRef{vault, v}` under `AccountKeyRef{u, n}`.
pub(crate) fn ctx_vault_key_under_ak(vk: &VaultKeyRef, ak: &AccountKeyRef) -> WrapContext {
    WrapContext {
        wrap_kind: WrapKind::VaultKeyUnderAk,
        wrapped: KeyRef::VaultKey(vk.clone()),
        wrapping: KeyRef::AccountKey(ak.clone()),
    }
}

/// Kind `0x000E`: `CacheKeyRef{u, d}` under `AccountKeyRef{u, n}`.
pub(crate) fn ctx_cache_key(ck: &CacheKeyRef, ak: &AccountKeyRef) -> WrapContext {
    WrapContext {
        wrap_kind: WrapKind::CacheKey,
        wrapped: KeyRef::CacheKey(ck.clone()),
        wrapping: KeyRef::AccountKey(ak.clone()),
    }
}

/// Kind `0x000F`: `CacheKeyRef{u, d}` to `DeviceKeyRef{u, d, KeyHash(0x0002, DK_enc)}`.
pub(crate) fn ctx_cache_key_to_device(ck: &CacheKeyRef, device: DeviceKeyRef) -> WrapContext {
    WrapContext {
        wrap_kind: WrapKind::CacheKeyToDevice,
        wrapped: KeyRef::CacheKey(ck.clone()),
        wrapping: KeyRef::DeviceKey(device),
    }
}

// Sealing.

pub(crate) fn aead_seal<const M: u32>(
    label: arg_crypto::label::AeadLabel,
    key: &Secret<32>,
    ctx: &WrapContext,
    pt: &[u8],
) -> Result<AeadBox<M>, Error> {
    Ok(AeadBox::from_crypto(arg_crypto::aead::seal_with_nonce(
        label,
        key,
        &ctx.to_bytes(),
        pt,
        crate::rng::array()?,
    )?)?)
}

pub(crate) fn hpke_seal<const M: u32>(
    label: arg_crypto::label::HpkeLabel,
    pk: &PublicKey,
    ctx: &WrapContext,
    pt: &[u8],
) -> Result<HpkeBox<M>, Error> {
    // The ephemeral key is DeriveKeyPair(Random(32)), RFC 9180 section 7.1.3's GenerateKeyPair.
    let ikm_e = Zeroizing::new(crate::rng::array::<32>()?);
    Ok(HpkeBox::from_crypto(arg_crypto::hpke::seal_with_ikm_e(
        label,
        pk.as_bytes(),
        &ctx.to_bytes(),
        pt,
        &ikm_e,
    )?)?)
}

/// Opens an AEAD box of exactly `ct` bytes to exactly 32 bytes (01 section 3.2, steps 7 and 8).
pub(crate) fn aead_open_32<const M: u32>(
    label: arg_crypto::label::AeadLabel,
    key: &Secret<32>,
    ctx: &WrapContext,
    sealed: &AeadBox<M>,
) -> Result<Secret<32>, Error> {
    let pt = arg_crypto::aead::open(label, key, &ctx.to_bytes(), &sealed.to_crypto())?;
    Secret::from_slice(&pt).map_err(|_| Error::Protocol(arg_proto::Error::Malformed))
}

/// 01 section 3.1, steps 5 and 6: the inner box under `KEK_mp`, sealed to `DK_enc`.
pub(crate) fn seal_device_wrap(
    ak: &AccountKey,
    kek: &Secret<32>,
    device: DeviceKeyRef,
    enc_pk: &PublicKey,
) -> Result<KeyWrapBody, Error> {
    seal_to_device(&ak.reference(), &seal_inner(ak, kek)?, device, enc_pk)
}

/// The inner box of `AK_n` under `KEK_mp` (kind `0x0002`): one per (registration, generation),
/// the same for every device (01 section 2.4, note).
pub(crate) fn seal_inner(ak: &AccountKey, kek: &Secret<32>) -> Result<AeadBox<48>, Error> {
    aead_seal(
        reg::AEAD_AK_UNDER_KEK,
        kek,
        &ctx_ak_under_kek(&ak.reference()),
        ak.expose(),
    )
}

/// An inner box sealed to one device's `DK_enc` (kind `0x0001`); each recipient gets its own
/// seal (00 section 2.2, rule 3).
pub(crate) fn seal_to_device(
    ak: &AccountKeyRef,
    inner: &AeadBox<48>,
    device: DeviceKeyRef,
    enc_pk: &PublicKey,
) -> Result<KeyWrapBody, Error> {
    let context = ctx_ak_to_device(ak, device);
    let outer = hpke_seal(reg::HPKE_AK_TO_DEVICE, enc_pk, &context, &inner.to_bytes())?;
    Ok(KeyWrapBody {
        context,
        r#box: WrapBox::Hpke(outer),
    })
}

/// The inner box of this device's own wrap, from the outer layer opened in the chip (01
/// section 3.2, steps 4 to 6), for sealing to another device (06 section 3.4.7).
pub(crate) fn own_inner(
    device: &Device,
    ak: &AccountKeyRef,
    body: &KeyWrapBody,
) -> Result<AeadBox<48>, Error> {
    let context = ctx_ak_to_device(ak, device.enc_ref(&ak.user_id));
    body.check(&context)?;
    let WrapBox::Hpke(outer) = &body.r#box else {
        return Err(Error::Protocol(arg_proto::Error::Malformed));
    };
    let inner =
        AeadBox::<48>::from_bytes(&device.hpke_open(reg::HPKE_AK_TO_DEVICE, &context, outer)?)?;
    if inner.ciphertext.len() != 48 {
        return Err(Error::Protocol(arg_proto::Error::Malformed));
    }
    Ok(inner)
}

/// 01 section 3.1, step 7: `AK_n` sealed to the kit's `RK_enc`.
pub(crate) fn seal_recovery_wrap(
    ak: &AccountKey,
    slot: &Id,
    kit_enc: &PublicKey,
) -> Result<HpkeBox<48>, Error> {
    hpke_seal(
        reg::HPKE_AK_TO_RECOVERY_KIT,
        kit_enc,
        &ctx_ak_to_kit(&ak.reference(), slot, kit_enc),
        ak.expose(),
    )
}

/// Opens the recovery wrap with the kit's private key (sign-up's self-check, 01 section 3.1,
/// step 9; and the kit path of 01 section 3.7). The caller checked it against its record
/// ([`AccountKeyWraps::check`]) or has just made it.
pub(crate) fn open_recovery_wrap(
    r: &AccountKeyRef,
    slot: &Id,
    kit_enc: &SoftwareKeyPair,
    sealed: &HpkeBox<48>,
) -> Result<AccountKey, Error> {
    let pk = PublicKey::new(kit_enc.public())?;
    let pt = arg_crypto::hpke::open_software(
        reg::HPKE_AK_TO_RECOVERY_KIT,
        kit_enc,
        &ctx_ak_to_kit(r, slot, &pk).to_bytes(),
        &sealed.to_crypto(),
    )?;
    Ok(AccountKey {
        user: r.user_id,
        generation: r.generation,
        key: Secret::from_slice(&pt).map_err(|_| Error::Protocol(arg_proto::Error::Malformed))?,
    })
}

/// 01 section 3.2, steps 4 to 10, for a wrap statement's body that passed 00 section 7.4 and
/// 01 section 2.5's checks against `ctx_ak_to_device` (step 4 is that check).
pub(crate) fn open_device_wrap(
    device: &Device,
    user: &Id,
    record: &AccountKeyGeneration,
    body: &KeyWrapBody,
    kek: &Secret<32>,
) -> Result<AccountKey, Error> {
    open_device_wrap_with(
        device.enc_ref(user),
        user,
        record,
        body,
        kek,
        |ctx, outer| device.hpke_open(reg::HPKE_AK_TO_DEVICE, ctx, outer),
    )
}

/// [`open_device_wrap`] with the HPKE open passed in: the chip's, or a software key's in the
/// spec vectors.
pub(crate) fn open_device_wrap_with(
    enc_ref: DeviceKeyRef,
    user: &Id,
    record: &AccountKeyGeneration,
    body: &KeyWrapBody,
    kek: &Secret<32>,
    hpke_open: impl FnOnce(&WrapContext, &HpkeBox<WRAP_BOX_MAX>) -> Result<Zeroizing<Vec<u8>>, Error>,
) -> Result<AccountKey, Error> {
    let r = AccountKeyRef {
        user_id: *user,
        generation: record.generation,
    };
    // Step 4.
    let context = ctx_ak_to_device(&r, enc_ref);
    body.check(&context)?;
    let WrapBox::Hpke(outer) = &body.r#box else {
        return Err(Error::Protocol(arg_proto::Error::Malformed));
    };
    // Steps 5 to 8.
    let inner_bytes = hpke_open(&context, outer)?;
    let inner = AeadBox::<48>::from_bytes(&inner_bytes)?;
    if inner.ciphertext.len() != 48 {
        return Err(Error::Protocol(arg_proto::Error::Malformed));
    }
    let key = aead_open_32(reg::AEAD_AK_UNDER_KEK, kek, &ctx_ak_under_kek(&r), &inner)?;
    let ak = AccountKey {
        user: *user,
        generation: record.generation,
        key,
    };
    // Step 10.
    ak.confirm(record)?;
    Ok(ak)
}

/// Constant-time equality of two account keys (sign-up's self-check).
pub(crate) fn same_account_key(a: &AccountKey, b: &AccountKey) -> bool {
    a.generation == b.generation && a.key.ct_eq(&b.key)
}

/// A personal vault key `VK_v` (01 K-10).
pub(crate) struct VaultKey {
    pub reference: VaultKeyRef,
    pub key: Secret<32>,
}

impl VaultKey {
    /// `VK_1 = Random(32)` for a new vault.
    pub fn generate(vault_id: Id) -> Result<Self, Error> {
        Ok(Self {
            reference: VaultKeyRef {
                vault_id,
                version: GENERATION_1,
            },
            key: crate::rng::secret()?,
        })
    }

    /// `vk_commit` (05 section 2.5).
    pub fn commit(&self) -> Hash {
        let input = Zeroizing::new(
            VaultKeyCommitInput {
                r#ref: self.reference.clone(),
                vk: *self.key.expose(),
            }
            .to_bytes(),
        );
        Hash(arg_crypto::hash::lh(reg::HASH_VAULT_KEY_COMMIT, &input))
    }

    /// `owner_wrap`: kind `0x0006` under `AWK_n`.
    pub fn owner_wrap(&self, ak: &AccountKey) -> Result<KeyWrapBody, Error> {
        let context = ctx_vault_key_under_ak(&self.reference, &ak.reference());
        let sealed = aead_seal(
            reg::AEAD_VAULT_KEY_UNDER_AK,
            &ak.awk()?,
            &context,
            self.key.expose(),
        )?;
        Ok(KeyWrapBody {
            context,
            r#box: WrapBox::Aead(sealed),
        })
    }
}
