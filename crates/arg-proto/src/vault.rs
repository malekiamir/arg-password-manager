//! Structures of docs/spec/05-vault.md section 2: shared structures (2.1), item plaintext
//! schema v1 (2.2), padding buckets (2.3), the item AEAD context (2.4), the item-key wrap and key
//! commitments (2.5), the vault-key chain and vault metadata (2.6), vault-log entries (2.7) and
//! the local cache key file (2.10). Sections 2.8, 2.9 and 2.11 are rules; the state-digest
//! structures of 2.9 (`VaultAccessState`) are not defined yet.

use core::num::NonZeroU32;

use crate::Error;
use crate::codec::{Decode, Encode, Reader};
use crate::keys::{KeyWrapBody, VaultKeyRef};
use crate::logs::DirectoryEntry;
use crate::types::{AeadBox, Bytes, Hash, HpkeBox, Id, List, Set, Text};

// 2.1 Shared structures.

code_enum! {
    /// `VaultOwner.owner_kind` (05 section 2.1). Other values are `Malformed`.
    pub enum OwnerKind, unlisted = Malformed {
        /// Personal vault: `owner_id` is a `user_id`.
        Personal = 0x0001,
        /// Organization vault: `owner_id` is an `org_id`.
        Organization = 0x0002,
    }
}

arg_struct! {
    /// `VaultOwner` (05 section 2.1).
    pub struct VaultOwner {
        /// Personal or organization.
        pub owner_kind: OwnerKind,
        /// A `user_id` or `org_id`, by `owner_kind`.
        pub owner_id: Id,
    }
}

arg_struct! {
    /// `ItemKeyRef` (05 section 2.1): `KeyRef` key class `0x0020`, an item key `IK`.
    pub struct ItemKeyRef {
        /// The vault's owner.
        pub owner: VaultOwner,
        /// The vault.
        pub vault_id: Id,
        /// The item.
        pub item_id: Id,
        /// `≥ 1`; zero is `Malformed` at decode, as for 01's `generation` and `version`.
        pub ik_serial: NonZeroU32,
    }
}

arg_struct! {
    /// `CacheKeyRef` (05 section 2.1): `KeyRef` key class `0x0021`, the local cache key `CK`.
    pub struct CacheKeyRef {
        /// The user.
        pub user_id: Id,
        /// The device that holds the cache.
        pub device_id: Id,
    }
}

// 2.2 Item plaintext schema v1.

/// Reads the `u16 schema` that starts every plaintext record (`ItemRecordV1`,
/// `VaultMetadataV1`), so that a reader can report an unknown schema as 05's
/// `UnsupportedSchema` (section 2.2, rule 4) before decoding. Fails with `Malformed` if `r` is
/// shorter than two bytes.
// The record decoders below report another schema as `Malformed`: a reader calls this first
// and reports `Error::UnsupportedSchema` itself, as arg-core's `vault::decode_record` does.
pub fn plaintext_schema(r: &[u8]) -> Result<u16, Error> {
    u16::decode(&mut Reader::new(r))
}

code_enum! {
    /// `UrlRule.match_mode` (05 section 2.2). Under schema `0x0001` an unlisted value is
    /// `Malformed`.
    pub enum MatchMode, unlisted = Malformed {
        /// Exact origin (the default).
        ExactOrigin = 0x0001,
        /// Registrable domain.
        RegistrableDomain = 0x0002,
        /// Never fill.
        NeverFill = 0x0003,
    }
}

arg_struct! {
    redacted;
    /// `UrlRule` (05 section 2.2).
    pub struct UrlRule {
        /// The URL.
        pub url: Text<2048>,
        /// How the URL matches a page.
        pub match_mode: MatchMode,
    }
}

code_enum! {
    /// `TotpParams.algorithm` (05 section 2.2). An unlisted value is `Malformed`.
    pub enum TotpAlgorithm, unlisted = Malformed {
        /// HMAC-SHA-1.
        HmacSha1 = 0x0001,
        /// HMAC-SHA-256.
        HmacSha256 = 0x0002,
        /// HMAC-SHA-512.
        HmacSha512 = 0x0003,
    }
}

/// `TotpParams` (05 section 2.2). The decoder rejects out-of-range values with `Malformed`
/// (rule 2): a secret of 10 to 64 bytes, 6 to 8 digits, a period of 1 to 300 seconds. The
/// secret is wiped when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpParams {
    /// Raw key decoded from base32, 10 to 64 bytes. A secret field (rule 6).
    pub secret: Bytes<64>,
    /// The HMAC.
    pub algorithm: TotpAlgorithm,
    /// 6 to 8.
    pub digits: u8,
    /// Seconds, 1 to 300.
    pub period: u32,
    /// Issuer label.
    pub issuer: Text<256>,
    /// Account label.
    pub account: Text<256>,
}

impl TotpParams {
    /// The range checks of rule 2. Fails with `Malformed`.
    pub fn check(&self) -> Result<(), Error> {
        if (10..=64).contains(&self.secret.len())
            && (6..=8).contains(&self.digits)
            && (1..=300).contains(&self.period)
        {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

impl Drop for TotpParams {
    fn drop(&mut self) {
        self.secret.wipe();
    }
}

impl Encode for TotpParams {
    fn encode(&self, out: &mut Vec<u8>) {
        self.secret.encode(out);
        self.algorithm.encode(out);
        self.digits.encode(out);
        self.period.encode(out);
        self.issuer.encode(out);
        self.account.encode(out);
    }
}

impl Decode for TotpParams {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let t = Self {
            secret: Decode::decode(r)?,
            algorithm: Decode::decode(r)?,
            digits: Decode::decode(r)?,
            period: Decode::decode(r)?,
            issuer: Decode::decode(r)?,
            account: Decode::decode(r)?,
        };
        t.check()?;
        Ok(t)
    }
}

code_enum! {
    /// `CustomField.kind` (05 section 2.2). An unlisted value is `Malformed`.
    pub enum CustomFieldKind, unlisted = Malformed {
        /// Text.
        Text = 0x0001,
        /// Hidden: the `value` is a secret field (rule 6).
        Hidden = 0x0002,
        /// URL.
        Url = 0x0003,
    }
}

arg_struct! {
    redacted;
    /// `CustomField` (05 section 2.2).
    pub struct CustomField {
        /// Field name.
        pub name: Text<256>,
        /// Text, hidden or URL.
        pub kind: CustomFieldKind,
        /// Field value.
        pub value: Text<4096>,
    }
}

arg_struct! {
    /// `ItemOrigin` (05 section 2.2): where a moved item came from (3.12).
    pub struct ItemOrigin {
        /// The source vault.
        pub vault_id: Id,
        /// The item in the source vault.
        pub item_id: Id,
    }
}

code_enum! {
    /// `ItemRecordV1.item_type` (05 section 2.2). An unlisted value is `Malformed`.
    pub enum ItemType, unlisted = Malformed {
        /// Login.
        Login = 0x0001,
        /// TOTP.
        Totp = 0x0002,
        /// Note.
        Note = 0x0003,
        /// Organization directory entry; directory vault only.
        DirectoryEntry = 0x0004,
    }
}

/// The `body` of [`ItemRecordV1`]: `select (item_type)`, with `item_type` encoded once, where
/// it is declared (00 section 4.2, rule 3).
#[derive(Clone, PartialEq, Eq)]
pub enum ItemBody {
    /// `0x0001` login.
    Login {
        /// User name.
        username: Text<1024>,
        /// Password. A secret field (rule 6).
        password: Text<1024>,
        /// URL rules.
        urls: List<UrlRule, 32>,
        /// Optional TOTP.
        totp: Option<TotpParams>,
    },
    /// `0x0002` TOTP.
    Totp {
        /// The TOTP parameters.
        totp: TotpParams,
    },
    /// `0x0003` note: `struct { }`, zero bytes; the note text is `notes`.
    Note,
    /// `0x0004` organization directory entry (03 section 2.9); directory vault only, which
    /// the decoder cannot see (rule 7).
    DirectoryEntry {
        /// The entry.
        entry: DirectoryEntry,
    },
}

impl ItemBody {
    /// The `item_type` code of this case.
    pub const fn item_type(&self) -> ItemType {
        match self {
            Self::Login { .. } => ItemType::Login,
            Self::Totp { .. } => ItemType::Totp,
            Self::Note => ItemType::Note,
            Self::DirectoryEntry { .. } => ItemType::DirectoryEntry,
        }
    }

    fn encode_case(&self, out: &mut Vec<u8>) {
        match self {
            Self::Login {
                username,
                password,
                urls,
                totp,
            } => {
                username.encode(out);
                password.encode(out);
                urls.encode(out);
                totp.encode(out);
            }
            Self::Totp { totp } => totp.encode(out),
            Self::Note => {}
            Self::DirectoryEntry { entry } => entry.encode(out),
        }
    }

    fn decode_case(item_type: ItemType, r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match item_type {
            ItemType::Login => Self::Login {
                username: Decode::decode(r)?,
                password: Decode::decode(r)?,
                urls: Decode::decode(r)?,
                totp: Decode::decode(r)?,
            },
            ItemType::Totp => Self::Totp {
                totp: Decode::decode(r)?,
            },
            ItemType::Note => Self::Note,
            ItemType::DirectoryEntry => Self::DirectoryEntry {
                entry: Decode::decode(r)?,
            },
        })
    }
}

/// `ItemRecordV1` (05 section 2.2): the item plaintext, schema `0x0001`. The `schema` field is
/// encoded as [`ItemRecordV1::SCHEMA`] and `item_type` follows from [`ItemBody`].
///
/// `Encode(ItemRecordV1)` is at most [`RECORD_MAX`] bytes (rule 3); [`pad`] refuses a larger
/// one, which the writer reports as `ItemTooLarge`.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemRecordV1 {
    /// Title.
    pub title: Text<1024>,
    /// The type-specific body; it decides `item_type`.
    pub body: ItemBody,
    /// Notes; the text of a note item.
    pub notes: Text<32768>,
    /// Tags.
    pub tags: Set<Text<64>, 32>,
    /// Custom fields.
    pub fields: List<CustomField, 64>,
    /// Set when the item was moved from another vault (3.12).
    pub moved_from: Option<ItemOrigin>,
}

impl ItemRecordV1 {
    /// The `schema` code of this structure.
    pub const SCHEMA: u16 = 0x0001;
}

impl Encode for ItemRecordV1 {
    fn encode(&self, out: &mut Vec<u8>) {
        Self::SCHEMA.encode(out);
        self.body.item_type().encode(out);
        self.title.encode(out);
        self.body.encode_case(out);
        self.notes.encode(out);
        self.tags.encode(out);
        self.fields.encode(out);
        self.moved_from.encode(out);
    }
}

impl Decode for ItemRecordV1 {
    /// Another `schema` is `Malformed` here; see [`plaintext_schema`].
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        if u16::decode(r)? != Self::SCHEMA {
            return Err(Error::Malformed);
        }
        let item_type = ItemType::decode(r)?;
        let title = Text::decode(r)?;
        let body = ItemBody::decode_case(item_type, r)?;
        Ok(Self {
            title,
            body,
            notes: Decode::decode(r)?,
            tags: Decode::decode(r)?,
            fields: Decode::decode(r)?,
            moved_from: Decode::decode(r)?,
        })
    }
}

// 2.3 Padding buckets.

/// Largest record `r` that [`pad`] accepts: `Pad` encodes it as `bytes<65532>`.
pub const RECORD_MAX: u32 = 65_532;
/// Personal vaults of one user (05 section 3.16).
pub const VAULTS_MAX: u32 = 256;
/// `ITEM_BUCKETS` (05 section 2.3).
pub const ITEM_BUCKETS: [usize; 8] = [512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];
/// `METADATA_BUCKETS` (05 section 2.3).
pub const METADATA_BUCKETS: [usize; 4] = [512, 1024, 2048, 4096];

/// 05 section 6.2's `BadPadding`: bad bucket, length prefix or padding (section 2.3, checks 1
/// to 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadPadding;

/// The bucket `B` of `Pad`: the smallest `b` in `buckets` (ascending) with `b ≥ 4 + record_len`,
/// or `None` if none fits or `record_len` exceeds [`RECORD_MAX`].
pub fn bucket(record_len: usize, buckets: &[usize]) -> Option<usize> {
    if record_len > RECORD_MAX as usize {
        return None;
    }
    buckets.iter().copied().find(|&b| b >= 4 + record_len)
}

/// `Pad(r, buckets)` (05 section 2.3): `Encode(bytes<65532> r) || zeros(B − 4 − len(r))`.
/// Fails with `Malformed` if no bucket fits; for an item record the writer reports that as
/// `ItemTooLarge` (section 2.2, rule 3).
pub fn pad(r: &[u8], buckets: &[usize]) -> Result<Vec<u8>, Error> {
    let b = bucket(r.len(), buckets).ok_or(Error::Malformed)?;
    let mut out = Vec::with_capacity(b);
    // `bucket` bounds the length by `RECORD_MAX`.
    (r.len() as u32).encode(&mut out);
    out.extend_from_slice(r);
    out.resize(b, 0);
    Ok(out)
}

/// The reader's checks 1 to 4 of 05 section 2.3 on an opened plaintext; returns `r`. Check 5,
/// "`r` decodes strictly", is the caller's `from_bytes` (`Malformed`).
pub fn unpad<'a>(p: &'a [u8], buckets: &[usize]) -> Result<&'a [u8], BadPadding> {
    // 1. The plaintext length is a bucket.
    if !buckets.contains(&p.len()) {
        return Err(BadPadding);
    }
    // 2. `4 + L` is at most that length.
    let mut rd = Reader::new(p);
    let l = u32::decode(&mut rd).map_err(|_| BadPadding)? as usize;
    let r = rd.take(l).map_err(|_| BadPadding)?;
    // 3. The padding bytes, all that follows `r`, are zero.
    if rd.rest().iter().any(|&x| x != 0) {
        return Err(BadPadding);
    }
    // 4. `B` is the smallest bucket that fits.
    if bucket(l, buckets) != Some(p.len()) {
        return Err(BadPadding);
    }
    Ok(r)
}

// 2.4 Item AEAD.

/// Ciphertext maximum `M` of `item_box` (05 section 2.4): the largest bucket plus the tag.
pub const ITEM_BOX_MAX: u32 = 65_552;

/// `item_box` (05 section 2.4): `AeadSeal("arg/S1/aead/item", IK, Encode(ItemAeadContext),
/// Pad(Encode(ItemRecordV1), ITEM_BUCKETS))`. Stored as a blob; entries commit to it by
/// `blob_hash` and `blob_size` (2.7).
pub type ItemBox = AeadBox<ITEM_BOX_MAX>;

arg_struct! {
    /// `ItemAeadContext` (05 section 2.4), 66 bytes. Readers build it from their verified
    /// vault access state, never from received data.
    pub struct ItemAeadContext {
        /// The vault's owner.
        pub owner: VaultOwner,
        /// The vault.
        pub vault_id: Id,
        /// The item.
        pub item_id: Id,
        /// The item version.
        pub item_version: u64,
        /// The `IK` serial.
        pub ik_serial: u32,
        /// The `VK` version under which this `IK` is wrapped.
        pub vk_version: u32,
    }
}

// 2.5 Item-key wrap (kind 0x0008) and key commitments. `ik_wrap` uses `WrapContext` (01) with
// `KeyRef::ItemKey` and `KeyRef::VaultKey`.

arg_struct! {
    redacted;
    /// `ItemKeyCommitInput` (05 section 2.5): `ik_commit = LH("arg/S1/hash/item-key-commit",
    /// Encode(ItemKeyCommitInput))`. Holds the secret `IK`.
    pub struct ItemKeyCommitInput {
        /// The item key's reference (spec field name `ref`).
        pub r#ref: ItemKeyRef,
        /// `IK`.
        pub ik: [u8; 32],
    }
}

arg_struct! {
    redacted;
    /// `VaultKeyCommitInput` (05 section 2.5): `vk_commit = LH("arg/S1/hash/vault-key-commit",
    /// Encode(VaultKeyCommitInput))`. Holds the secret `VK_v`.
    pub struct VaultKeyCommitInput {
        /// The vault key's reference (spec field name `ref`).
        pub r#ref: VaultKeyRef,
        /// `VK_v`.
        pub vk: [u8; 32],
    }
}

// 2.6 Vault-key chain (kind 0x0007, `WrapContext` with two `KeyRef::VaultKey`) and vault
// metadata.

/// Ciphertext maximum `M` of `metadata_box` (05 section 2.6): the largest metadata bucket plus
/// the tag.
pub const METADATA_BOX_MAX: u32 = 4_112;

/// `metadata_box` (05 section 2.6): `AeadSeal("arg/S1/aead/vault-metadata", VK_v,
/// Encode(VaultMetadataContext), Pad(Encode(VaultMetadataV1), METADATA_BUCKETS))`.
pub type MetadataBox = AeadBox<METADATA_BOX_MAX>;

/// `VaultMetadataV1` (05 section 2.6): vault metadata, schema `0x0001`, encoded as
/// [`VaultMetadataV1::SCHEMA`]. Another schema is `Malformed` here; see [`plaintext_schema`].
#[derive(Clone, PartialEq, Eq)]
pub struct VaultMetadataV1 {
    /// Vault name.
    pub name: Text<256>,
    /// Vault description.
    pub description: Text<2048>,
}

// Decrypted content: `Debug` prints only the type name (M2 WP2).
redacted_debug!(TotpParams, ItemBody, ItemRecordV1, VaultMetadataV1);

impl VaultMetadataV1 {
    /// The `schema` code of this structure.
    pub const SCHEMA: u16 = 0x0001;
}

impl Encode for VaultMetadataV1 {
    fn encode(&self, out: &mut Vec<u8>) {
        Self::SCHEMA.encode(out);
        self.name.encode(out);
        self.description.encode(out);
    }
}

impl Decode for VaultMetadataV1 {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        if u16::decode(r)? != Self::SCHEMA {
            return Err(Error::Malformed);
        }
        Ok(Self {
            name: Decode::decode(r)?,
            description: Decode::decode(r)?,
        })
    }
}

arg_struct! {
    /// `VaultMetadataContext` (05 section 2.6): the context of `metadata_box`.
    pub struct VaultMetadataContext {
        /// The vault's owner.
        pub owner: VaultOwner,
        /// The vault.
        pub vault_id: Id,
        /// The metadata version.
        pub metadata_version: u32,
        /// The `VK` version that seals it.
        pub vk_version: u32,
    }
}

// 2.7 Vault-log entries.

/// Largest `access_change.statement`, an encoded `SignedStatement` of type `0x0005` or
/// `0x0006` (05 section 2.7).
pub const EMBEDDED_STATEMENT_MAX: u32 = 32_768;

code_enum! {
    /// `VaultEntryType` (05 section 2.7). An unlisted value is `Malformed`.
    pub enum VaultEntryType, unlisted = Malformed {
        /// genesis.
        Genesis = 0x0001,
        /// create_item.
        CreateItem = 0x0002,
        /// update_item.
        UpdateItem = 0x0003,
        /// delete_item.
        DeleteItem = 0x0004,
        /// restore_item.
        RestoreItem = 0x0005,
        /// rotate_vault_key.
        RotateVaultKey = 0x0006,
        /// rewrap_vault_key.
        RewrapVaultKey = 0x0007,
        /// rename_vault.
        RenameVault = 0x0008,
        /// access_change.
        AccessChange = 0x0009,
        /// notice.
        Notice = 0x000A,
    }
}

code_enum! {
    /// `notice.reason` (05 section 2.7, rule 6). Other values are `Malformed`.
    pub enum NoticeReason, unlisted = Malformed {
        /// Fence.
        Fence = 0x0001,
        /// Grant expiry.
        GrantExpiry = 0x0002,
    }
}

arg_struct! {
    /// `ItemKeyIntro` (05 section 2.7): a new `IK`, wrapped under the current `VK` (kind
    /// `0x0008`, 2.5) and committed.
    pub struct ItemKeyIntro {
        /// The current `VK` version.
        pub vk_version: u32,
        /// `ik_wrap`; ciphertext `M = 48`.
        pub ik_wrap: AeadBox<48>,
        /// `ik_commit`.
        pub ik_commit: Hash,
    }
}

arg_struct! {
    /// `ItemVersion` (05 section 2.7): the case of `create_item`, `update_item` and
    /// `restore_item`.
    pub struct ItemVersion {
        /// The item.
        pub item_id: Id,
        /// Current + 1; 1 for create.
        pub item_version: u64,
        /// The version the writer edited; 0 for create.
        pub base_version: u64,
        /// The `IK` serial.
        pub ik_serial: u32,
        /// Present iff `ik_serial` is new.
        pub new_key: Option<ItemKeyIntro>,
        /// `CiphertextHash(item_box)`.
        pub blob_hash: Hash,
        /// `len(item_box.ciphertext)` = bucket + 16.
        pub blob_size: u32,
    }
}

/// `VaultPayload` (05 section 2.7): `select (VaultEntryType)`, the payload of a vault-log entry
/// (statement type `0x0008`, log kind `0x0003`, `log_id = vault_id`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "a payload is decoded one entry at a time; the cases mirror the spec"
)]
pub enum VaultPayload {
    /// `0x0001` genesis.
    Genesis {
        /// The vault's owner.
        owner: VaultOwner,
        /// `vk_commit` of `VK_1`.
        vk_commit: Hash,
        /// Kind `0x0006`; personal vaults only (rule 3).
        owner_wrap: Option<KeyWrapBody>,
        /// Organization vaults only (rule 5).
        root_grant_id: Option<Id>,
        /// `metadata_box`, `metadata_version` 1; ciphertext `M = 4,112`.
        metadata: MetadataBox,
    },
    /// `0x0002` create_item.
    CreateItem(ItemVersion),
    /// `0x0003` update_item.
    UpdateItem(ItemVersion),
    /// `0x0004` delete_item: a tombstone (rule 2).
    DeleteItem {
        /// The item.
        item_id: Id,
        /// Current + 1.
        item_version: u64,
        /// The version the writer deleted.
        base_version: u64,
    },
    /// `0x0005` restore_item.
    RestoreItem(ItemVersion),
    /// `0x0006` rotate_vault_key.
    RotateVaultKey {
        /// The new `VK` version.
        vk_version: u32,
        /// Its `vk_commit`.
        vk_commit: Hash,
        /// `chain_wrap` (kind `0x0007`, 2.6); ciphertext `M = 48`.
        chain_wrap: AeadBox<48>,
        /// Kind `0x0006`; personal vaults only.
        owner_wrap: Option<KeyWrapBody>,
    },
    /// `0x0007` rewrap_vault_key; personal vaults only.
    RewrapVaultKey {
        /// Kind `0x0006`.
        owner_wrap: KeyWrapBody,
    },
    /// `0x0008` rename_vault.
    RenameVault {
        /// The new metadata version.
        metadata_version: u32,
        /// `metadata_box`; ciphertext `M = 4,112`.
        metadata: MetadataBox,
    },
    /// `0x0009` access_change.
    AccessChange {
        /// An encoded `SignedStatement` of type `0x0005` or `0x0006` (04).
        statement: Bytes<EMBEDDED_STATEMENT_MAX>,
    },
    /// `0x000A` notice.
    Notice {
        /// Fence or grant expiry.
        reason: NoticeReason,
        /// Users whose list heads are named.
        subjects: Set<Id, 14>,
        /// `grant_id`s.
        ended_grants: Set<Id, 64>,
    },
}

impl VaultPayload {
    /// The entry type of this case.
    pub const fn entry_type(&self) -> VaultEntryType {
        match self {
            Self::Genesis { .. } => VaultEntryType::Genesis,
            Self::CreateItem(_) => VaultEntryType::CreateItem,
            Self::UpdateItem(_) => VaultEntryType::UpdateItem,
            Self::DeleteItem { .. } => VaultEntryType::DeleteItem,
            Self::RestoreItem(_) => VaultEntryType::RestoreItem,
            Self::RotateVaultKey { .. } => VaultEntryType::RotateVaultKey,
            Self::RewrapVaultKey { .. } => VaultEntryType::RewrapVaultKey,
            Self::RenameVault { .. } => VaultEntryType::RenameVault,
            Self::AccessChange { .. } => VaultEntryType::AccessChange,
            Self::Notice { .. } => VaultEntryType::Notice,
        }
    }
}

impl Encode for VaultPayload {
    fn encode(&self, out: &mut Vec<u8>) {
        self.entry_type().encode(out);
        match self {
            Self::Genesis {
                owner,
                vk_commit,
                owner_wrap,
                root_grant_id,
                metadata,
            } => {
                owner.encode(out);
                vk_commit.encode(out);
                owner_wrap.encode(out);
                root_grant_id.encode(out);
                metadata.encode(out);
            }
            Self::CreateItem(v) | Self::UpdateItem(v) | Self::RestoreItem(v) => v.encode(out),
            Self::DeleteItem {
                item_id,
                item_version,
                base_version,
            } => {
                item_id.encode(out);
                item_version.encode(out);
                base_version.encode(out);
            }
            Self::RotateVaultKey {
                vk_version,
                vk_commit,
                chain_wrap,
                owner_wrap,
            } => {
                vk_version.encode(out);
                vk_commit.encode(out);
                chain_wrap.encode(out);
                owner_wrap.encode(out);
            }
            Self::RewrapVaultKey { owner_wrap } => owner_wrap.encode(out),
            Self::RenameVault {
                metadata_version,
                metadata,
            } => {
                metadata_version.encode(out);
                metadata.encode(out);
            }
            Self::AccessChange { statement } => statement.encode(out),
            Self::Notice {
                reason,
                subjects,
                ended_grants,
            } => {
                reason.encode(out);
                subjects.encode(out);
                ended_grants.encode(out);
            }
        }
    }
}

impl Decode for VaultPayload {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        use VaultEntryType as T;
        // Struct expressions evaluate their fields in the order written.
        Ok(match T::decode(r)? {
            T::Genesis => Self::Genesis {
                owner: Decode::decode(r)?,
                vk_commit: Decode::decode(r)?,
                owner_wrap: Decode::decode(r)?,
                root_grant_id: Decode::decode(r)?,
                metadata: Decode::decode(r)?,
            },
            T::CreateItem => Self::CreateItem(Decode::decode(r)?),
            T::UpdateItem => Self::UpdateItem(Decode::decode(r)?),
            T::DeleteItem => Self::DeleteItem {
                item_id: Decode::decode(r)?,
                item_version: Decode::decode(r)?,
                base_version: Decode::decode(r)?,
            },
            T::RestoreItem => Self::RestoreItem(Decode::decode(r)?),
            T::RotateVaultKey => Self::RotateVaultKey {
                vk_version: Decode::decode(r)?,
                vk_commit: Decode::decode(r)?,
                chain_wrap: Decode::decode(r)?,
                owner_wrap: Decode::decode(r)?,
            },
            T::RewrapVaultKey => Self::RewrapVaultKey {
                owner_wrap: Decode::decode(r)?,
            },
            T::RenameVault => Self::RenameVault {
                metadata_version: Decode::decode(r)?,
                metadata: Decode::decode(r)?,
            },
            T::AccessChange => Self::AccessChange {
                statement: Decode::decode(r)?,
            },
            T::Notice => Self::Notice {
                reason: Decode::decode(r)?,
                subjects: Decode::decode(r)?,
                ended_grants: Decode::decode(r)?,
            },
        })
    }
}

// 2.10 Local cache key. `inner` (kind 0x000E) and `outer` (kind 0x000F) use `WrapContext` (01)
// with `KeyRef::CacheKey`.

code_enum! {
    /// `CacheKeyFile.format` (05 section 2.10). An unlisted value is `Malformed`.
    pub enum CacheKeyFormat, unlisted = Malformed {
        /// The only format.
        V1 = 0x0001,
    }
}

arg_struct! {
    /// `CacheKeyFile` (05 section 2.10): stored beside the cache database; never sent anywhere.
    pub struct CacheKeyFile {
        /// `0x0001`.
        pub format: CacheKeyFormat,
        /// The cache key's reference (spec field name `ref`).
        pub r#ref: CacheKeyRef,
        /// The account-key generation `n` whose `AWK_n` seals `inner`. 0 decodes here and is
        /// left to the opener's context check.
        pub generation: u32,
        /// `HpkeSeal` of `Encode(inner)` to `DK_enc`; ciphertext `M = 92`.
        pub outer: HpkeBox<92>,
    }
}
