//! Structures of docs/spec/01-keys.md section 2: key references and wrap contexts (2.3, also the
//! derivation contexts of 2.2), wrap kinds (2.4), the key-wrap body (2.5) and the account-key
//! generation record (2.6).

use core::num::NonZeroU32;

use crate::Error;
use crate::codec::{Decode, Encode, Reader};
use crate::types::{AeadBox, Hash, HpkeBox, Id, PublicKey};
use crate::vault::{CacheKeyRef, ItemKeyRef};

// 2.3 Contexts and key references. `UserRef` and `AccountKeyRef` are also the `ctx` of the
// derivations KD-1 to KD-5 (2.2), which define no other structure.

arg_struct! {
    /// `UserRef` (01 section 2.3): key class `0x0002`, `KEK_mp` of the user's registration;
    /// also the context of KD-1, KD-4 and KD-5 (2.2).
    pub struct UserRef {
        /// The user.
        pub user_id: Id,
    }
}

arg_struct! {
    /// `AccountKeyRef` (01 section 2.3): key class `0x0001`, `AK_n` and the `AWK_n` it derives;
    /// also the context of KD-2 and KD-3 (2.2).
    pub struct AccountKeyRef {
        /// The user.
        pub user_id: Id,
        /// `n ≥ 1`.
        pub generation: NonZeroU32,
    }
}

arg_struct! {
    /// `DeviceKeyRef` (01 section 2.3): key class `0x0003`, a device's `DK_enc`.
    pub struct DeviceKeyRef {
        /// The user.
        pub user_id: Id,
        /// The device.
        pub device_id: Id,
        /// `KeyHash(0x0002, DK_enc public key)`.
        pub key_hash: Hash,
    }
}

arg_struct! {
    /// `RecoveryKeyRef` (01 section 2.3): key class `0x0004`, the Recovery Kit's `RK_enc`.
    pub struct RecoveryKeyRef {
        /// The user.
        pub user_id: Id,
        /// `device_id` of the Recovery Kit slot.
        pub device_id: Id,
        /// `KeyHash(0x0005, RK_enc public key)`.
        pub key_hash: Hash,
    }
}

arg_struct! {
    /// `UserKeyRef` (01 section 2.3): key class `0x0005`, `UEK_n`.
    pub struct UserKeyRef {
        /// The user.
        pub user_id: Id,
        /// `n ≥ 1`.
        pub generation: NonZeroU32,
        /// `KeyHash(0x0003, UEK_n public key)`.
        pub key_hash: Hash,
    }
}

arg_struct! {
    /// `VaultKeyRef` (01 section 2.3): key class `0x0006`, `VK_v`.
    pub struct VaultKeyRef {
        /// The vault.
        pub vault_id: Id,
        /// `v ≥ 1`.
        pub version: NonZeroU32,
    }
}

arg_struct! {
    /// `GroupKeyRef` (spec 04 section 2.4): key class `0x0011`, a group key.
    ///
    /// Defined here because [`KeyRef`] needs it and 04 has no module yet; only this structure of
    /// 04 is defined (not `GroupKeyId`, `WrapAad` or the key-wrap statement).
    pub struct GroupKeyRef {
        /// The organization.
        pub org_id: Id,
        /// The group.
        pub group_id: Id,
        /// The group key's version (03 section 2.3).
        pub key_version: u32,
        /// `KeyHash(0x0006, group_pk)`.
        pub key_hash: Hash,
    }
}

code_enum! {
    /// `key_class` codes of [`KeyRef`] (01 section 2.3, rule 4). These are not key-usage codes.
    /// An unlisted value is `Malformed`.
    pub enum KeyClass, unlisted = Malformed {
        /// `AK_n` (and `AWK_n`): [`AccountKeyRef`].
        AccountKey = 0x0001,
        /// `KEK_mp` of the user's registration: [`UserRef`].
        User = 0x0002,
        /// `DK_enc`: [`DeviceKeyRef`].
        DeviceKey = 0x0003,
        /// `RK_enc`: [`RecoveryKeyRef`].
        RecoveryKey = 0x0004,
        /// `UEK_n`: [`UserKeyRef`].
        UserKey = 0x0005,
        /// `VK_v`: [`VaultKeyRef`].
        VaultKey = 0x0006,
        /// A group key (04 section 2.4): [`GroupKeyRef`].
        GroupKey = 0x0011,
        /// `IK` (05 section 2.1): [`ItemKeyRef`].
        ItemKey = 0x0020,
        /// `CK` (05 sections 2.1, 2.10): [`CacheKeyRef`].
        CacheKey = 0x0021,
    }
}

/// `KeyRef` (01 section 2.3): `u16 key_class`, then `select (key_class)`. The class is encoded
/// once and follows from the variant (00 section 4.2, rule 3); an unlisted class is `Malformed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyRef {
    /// `0x0001`: `AK_n`, and `AWK_n`, which it derives.
    AccountKey(AccountKeyRef),
    /// `0x0002`: `KEK_mp` of the user's registration.
    User(UserRef),
    /// `0x0003`: `DK_enc`.
    DeviceKey(DeviceKeyRef),
    /// `0x0004`: `RK_enc`.
    RecoveryKey(RecoveryKeyRef),
    /// `0x0005`: `UEK_n`.
    UserKey(UserKeyRef),
    /// `0x0006`: `VK_v`.
    VaultKey(VaultKeyRef),
    /// `0x0011`: a group key (04 section 2.4).
    GroupKey(GroupKeyRef),
    /// `0x0020`: `IK` (05 section 2.1).
    ItemKey(ItemKeyRef),
    /// `0x0021`: `CK` (05 sections 2.1, 2.10).
    CacheKey(CacheKeyRef),
}

impl KeyRef {
    /// The `key_class` code of this case.
    pub const fn key_class(&self) -> KeyClass {
        match self {
            Self::AccountKey(_) => KeyClass::AccountKey,
            Self::User(_) => KeyClass::User,
            Self::DeviceKey(_) => KeyClass::DeviceKey,
            Self::RecoveryKey(_) => KeyClass::RecoveryKey,
            Self::UserKey(_) => KeyClass::UserKey,
            Self::VaultKey(_) => KeyClass::VaultKey,
            Self::GroupKey(_) => KeyClass::GroupKey,
            Self::ItemKey(_) => KeyClass::ItemKey,
            Self::CacheKey(_) => KeyClass::CacheKey,
        }
    }
}

impl Encode for KeyRef {
    fn encode(&self, out: &mut Vec<u8>) {
        self.key_class().encode(out);
        match self {
            Self::AccountKey(k) => k.encode(out),
            Self::User(k) => k.encode(out),
            Self::DeviceKey(k) => k.encode(out),
            Self::RecoveryKey(k) => k.encode(out),
            Self::UserKey(k) => k.encode(out),
            Self::VaultKey(k) => k.encode(out),
            Self::GroupKey(k) => k.encode(out),
            Self::ItemKey(k) => k.encode(out),
            Self::CacheKey(k) => k.encode(out),
        }
    }
}

impl Decode for KeyRef {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match KeyClass::decode(r)? {
            KeyClass::AccountKey => Self::AccountKey(Decode::decode(r)?),
            KeyClass::User => Self::User(Decode::decode(r)?),
            KeyClass::DeviceKey => Self::DeviceKey(Decode::decode(r)?),
            KeyClass::RecoveryKey => Self::RecoveryKey(Decode::decode(r)?),
            KeyClass::UserKey => Self::UserKey(Decode::decode(r)?),
            KeyClass::VaultKey => Self::VaultKey(Decode::decode(r)?),
            KeyClass::GroupKey => Self::GroupKey(Decode::decode(r)?),
            KeyClass::ItemKey => Self::ItemKey(Decode::decode(r)?),
            KeyClass::CacheKey => Self::CacheKey(Decode::decode(r)?),
        })
    }
}

// 2.4 Wrap kinds.

code_enum! {
    /// Wrap kinds (01 section 2.4), including the codes it assigns to 04, 05 and 06. An
    /// unregistered kind is `UnknownType` (00 section 10.2).
    // The test codes 0xFF00-0xFFFE are not registered, so they decode as `UnknownType`.
    pub enum WrapKind, unlisted = UnknownType {
        /// ak-to-device: `HpkeSeal` of the inner box to `DK_enc`.
        AkToDevice = 0x0001,
        /// ak-under-kek: `AeadSeal` of `AK_n` under `KEK_mp`; only as the plaintext of
        /// `0x0001`.
        AkUnderKek = 0x0002,
        /// ak-chain: `AK_(n−1)` under `AWK_n`, in record `n` (2.6).
        AkChain = 0x0003,
        /// ak-to-recovery-kit: `AK_n` to `RK_enc`, in record `n` (2.6).
        AkToRecoveryKit = 0x0004,
        /// ak-to-recovery-designee: `AK_n` to a designee's `UEK`.
        AkToRecoveryDesignee = 0x0005,
        /// vault-key-under-ak: personal `VK_v` under `AWK_n`, in the vault log only.
        VaultKeyUnderAk = 0x0006,
        /// vault-key-chain (05 section 2.6).
        VaultKeyChain = 0x0007,
        /// item-key (05 section 2.5).
        ItemKey = 0x0008,
        /// vault-key-to-user (04 section 2.4).
        VaultKeyToUser = 0x0009,
        /// vault-key-to-group (04 section 2.4).
        VaultKeyToGroup = 0x000A,
        /// group-key-to-user (04 section 2.4).
        GroupKeyToUser = 0x000B,
        /// item-key-to-user (04 section 2.4).
        ItemKeyToUser = 0x000C,
        /// item-key-to-device (04 section 2.4).
        ItemKeyToDevice = 0x000D,
        /// cache-key (05 section 2.10).
        CacheKey = 0x000E,
        /// cache-key-to-device (05 section 2.10).
        CacheKeyToDevice = 0x000F,
        /// ak-to-recovered-device (06 section 2.7).
        AkToRecoveredDevice = 0x0010,
        /// emergency-access (06 section 2.8).
        EmergencyAccess = 0x0011,
    }
}

arg_struct! {
    /// `WrapContext` (01 section 2.3): the `ctx` of every wrap of 01. An opener builds the
    /// expected context from its own state and compares it byte for byte (rule 2).
    pub struct WrapContext {
        /// Section 2.4.
        pub wrap_kind: WrapKind,
        /// The key inside the box.
        pub wrapped: KeyRef,
        /// The key that opens the box.
        pub wrapping: KeyRef,
    }
}

// 2.5 Key-wrap body.

/// Ciphertext maximum `M` of both [`WrapBox`] cases (01 section 2.5).
pub const WRAP_BOX_MAX: u32 = 92;

code_enum! {
    /// `box_type` of [`WrapBox`] (01 section 2.5). An unlisted value is `Malformed`.
    pub enum BoxType, unlisted = Malformed {
        /// An `AeadBox`.
        Aead = 0x0001,
        /// An `HpkeBox`.
        Hpke = 0x0002,
    }
}

/// `WrapBox` (01 section 2.5): `u16 box_type`, then `select (box_type)`, encoded once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WrapBox {
    /// `0x0001`, ciphertext `M = 92`.
    Aead(AeadBox<WRAP_BOX_MAX>),
    /// `0x0002`, ciphertext `M = 92`.
    Hpke(HpkeBox<WRAP_BOX_MAX>),
}

impl WrapBox {
    /// The `box_type` code of this case.
    pub const fn box_type(&self) -> BoxType {
        match self {
            Self::Aead(_) => BoxType::Aead,
            Self::Hpke(_) => BoxType::Hpke,
        }
    }
}

impl Encode for WrapBox {
    fn encode(&self, out: &mut Vec<u8>) {
        self.box_type().encode(out);
        match self {
            Self::Aead(b) => b.encode(out),
            Self::Hpke(b) => b.encode(out),
        }
    }
}

impl Decode for WrapBox {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match BoxType::decode(r)? {
            BoxType::Aead => Self::Aead(AeadBox::decode(r)?),
            BoxType::Hpke => Self::Hpke(HpkeBox::decode(r)?),
        })
    }
}

arg_struct! {
    /// `KeyWrapBody` (01 section 2.5), covered by the carrying statement's signature. The
    /// checks of 2.5 (kind expected, box type and exact "Ct", expected context) run after the
    /// statement passes 00 section 7.4.
    pub struct KeyWrapBody {
        /// The wrap's context.
        pub context: WrapContext,
        /// The box (spec field name `box`).
        pub r#box: WrapBox,
    }
}

// 2.6 Account-key generation record.

code_enum! {
    /// `RotationReason` (01 section 2.6). Other codes are `Malformed`. Normative, not advisory
    /// (03 section 2.2).
    pub enum RotationReason, unlisted = Malformed {
        /// sign_up.
        SignUp = 0x0001,
        /// device_removed.
        DeviceRemoved = 0x0002,
        /// registration_changed.
        RegistrationChanged = 0x0003,
        /// recovered.
        Recovered = 0x0004,
        /// recovery_kit_replaced.
        RecoveryKitReplaced = 0x0005,
        /// designee_removed.
        DesigneeRemoved = 0x0006,
        /// manual.
        Manual = 0x0007,
        /// designee_exposed.
        DesigneeExposed = 0x0008,
    }
}

arg_struct! {
    /// `AccountKeyGeneration` (01 section 2.6), carried in a device-list entry (03 section 2.2).
    /// 168 bytes, or 136 for generation 1, which has no chain wrap. It names the two wraps of
    /// the generation by hash only; [`AccountKeyWraps`] holds them. Checks V-1 to V-6 run at 00
    /// section 7.4, step 10.
    pub struct AccountKeyGeneration {
        /// `n ≥ 1`: 0 is `Malformed` at decode (01 section 2.3, rule 3), before V-1
        /// (`GenerationOutOfOrder`) runs.
        pub generation: NonZeroU32,
        /// `UEK_n` public key.
        pub uek_public_key: PublicKey,
        /// Why this generation was created.
        pub reason: RotationReason,
        /// `CiphertextHash` of the chain wrap, kind `0x0003`; absent iff `n = 1`.
        pub previous_wrap_hash: Option<Hash>,
        /// `KeyHash(0x0005, RK_enc public key)`.
        pub recovery_key_hash: Hash,
        /// `CiphertextHash` of the recovery wrap, kind `0x0004`.
        pub recovery_wrap_hash: Hash,
    }
}

arg_struct! {
    /// `AccountKeyWraps` (01 section 2.6): the two wraps that generation `n`'s record names by
    /// hash. They travel beside the device-list entry, to the user's own devices and to a
    /// session of the user's Recovery Kit, so that an account deletion can erase them where the
    /// list itself is kept (03 section 4.1).
    pub struct AccountKeyWraps {
        /// The record's generation.
        pub generation: NonZeroU32,
        /// Kind `0x0003`; absent iff `n = 1`; ciphertext `M = 48`.
        pub previous_wrap: Option<AeadBox<48>>,
        /// Kind `0x0004`; ciphertext `M = 48`.
        pub recovery_wrap: HpkeBox<48>,
    }
}

impl AccountKeyWraps {
    /// The record's two hashes for these wraps.
    pub fn hashes(&self) -> (Option<Hash>, Hash) {
        (
            self.previous_wrap.as_ref().map(AeadBox::ciphertext_hash),
            self.recovery_wrap.ciphertext_hash(),
        )
    }

    /// The checks of 01 section 2.6 before either wrap is opened or stored: the same
    /// generation, a chain wrap exactly if the record names one, both ciphertexts 48 bytes
    /// (`Malformed`), and both hashes (`HashMismatch`).
    pub fn check(&self, record: &AccountKeyGeneration) -> Result<(), Error> {
        if self.generation != record.generation
            || self.previous_wrap.is_some() != record.previous_wrap_hash.is_some()
            || self
                .previous_wrap
                .as_ref()
                .is_some_and(|w| w.ciphertext.len() != 48)
            || self.recovery_wrap.ciphertext.len() != 48
        {
            return Err(Error::Malformed);
        }
        if self.hashes() != (record.previous_wrap_hash, record.recovery_wrap_hash) {
            return Err(Error::HashMismatch);
        }
        Ok(())
    }
}

arg_struct! {
    /// `KeyWrapPayload` (04 section 2.5): the payload of a key-wrap statement (type `0x0004`).
    /// It lives here because there is no 04 module yet.
    pub struct KeyWrapPayload {
        /// 01 section 2.5, unchanged.
        pub body: KeyWrapBody,
        /// The grant this wrap serves; present if and only if the kind is `0x0009`, `0x000A`,
        /// `0x000C` or `0x000D` (grant-link rule, `GrantMismatch`).
        pub grant_id: Option<Id>,
    }
}

impl WrapKind {
    /// The function and exact ciphertext length ("Ct", tag included) of the kinds 01 section 2.4
    /// defines and that a `KeyWrapBody` can carry, or `None` for kinds this file does not define.
    pub const fn body_shape(self) -> Option<(BoxType, usize)> {
        match self {
            Self::AkToDevice => Some((BoxType::Hpke, 92)),
            Self::AkToRecoveryDesignee => Some((BoxType::Hpke, 48)),
            Self::VaultKeyUnderAk => Some((BoxType::Aead, 48)),
            _ => None,
        }
    }
}

impl KeyWrapBody {
    /// The checks of 01 section 2.5 for a body whose kind the receiver expects: `context` is of
    /// `expected.wrap_kind` and carries a known shape (`UnknownType`), the box type and exact
    /// ciphertext length match (`Malformed`), and `context` equals `expected` byte for byte
    /// (`WrongRecipient`). `expected` comes from the opener's own state (2.3, rule 2).
    pub fn check(&self, expected: &WrapContext) -> Result<(), Error> {
        let kind = self.context.wrap_kind;
        let Some((box_type, ct)) = kind.body_shape() else {
            return Err(Error::UnknownType);
        };
        if kind != expected.wrap_kind {
            return Err(Error::UnknownType);
        }
        let len = match &self.r#box {
            WrapBox::Aead(b) => b.ciphertext.len(),
            WrapBox::Hpke(b) => b.ciphertext.len(),
        };
        if self.r#box.box_type() != box_type || len != ct {
            return Err(Error::Malformed);
        }
        if self.context.to_bytes() != expected.to_bytes() {
            return Err(Error::WrongRecipient);
        }
        Ok(())
    }
}
