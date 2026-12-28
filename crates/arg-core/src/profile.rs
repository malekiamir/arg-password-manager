//! The device profile: what the core needs before unlock, stored in plain form beside the
//! cache. None of it is secret. The server knows all of it except the chip key references, and
//! those are encrypted by the chip (Secure Enclave blobs, TPM private parts) or are names.
//!
//! It pins the device list's anchor (03 section 3.10: a sign-up device takes it from its own
//! genesis), so the list served at unlock is checked before any key is opened. It also pins the
//! head at which this device adopted its personal vault (05 section 3.16), so a rebuilt cache
//! takes back that vault and no other.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use arg_platform::{DeviceKey, KeyRole};
use arg_proto::codec::{Decode, Encode, Reader};
use arg_proto::envelope::HeadRef;
use arg_proto::registry::KeyStorage;
use arg_proto::types::{Bytes, Hash, Id, PublicKey, Text};

use crate::Error;

const FORMAT: u16 = 0x0002;
/// Without `vault_pin`: profiles from before M3.
const FORMAT_1: u16 = 0x0001;
/// Largest chip key reference stored.
const REFERENCE_MAX: u32 = 8192;

/// The device profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Profile {
    pub deployment_id: Text<64>,
    pub email: Text<320>,
    pub user_id: Id,
    pub device_id: Id,
    pub key_storage: KeyStorage,
    pub sig_ref: Bytes<REFERENCE_MAX>,
    pub sig_pk: PublicKey,
    pub enc_ref: Bytes<REFERENCE_MAX>,
    pub enc_pk: PublicKey,
    /// Entry hash of seq 0 of this user's device list.
    pub anchor: Hash,
    /// The personal vault created at sign-up.
    pub personal_vault: Id,
    /// The head at which this device adopted that vault: its own genesis, the head a verified
    /// handover listed, or the head first accepted after a recovery. It never moves. `None`
    /// until the vault is adopted.
    pub vault_pin: Option<HeadRef>,
}

impl Encode for Profile {
    fn encode(&self, out: &mut Vec<u8>) {
        FORMAT.encode(out);
        self.deployment_id.encode(out);
        self.email.encode(out);
        self.user_id.encode(out);
        self.device_id.encode(out);
        self.key_storage.encode(out);
        self.sig_ref.encode(out);
        self.sig_pk.encode(out);
        self.enc_ref.encode(out);
        self.enc_pk.encode(out);
        self.anchor.encode(out);
        self.personal_vault.encode(out);
        self.vault_pin.encode(out);
    }
}

impl Decode for Profile {
    fn decode(r: &mut Reader<'_>) -> Result<Self, arg_proto::Error> {
        let format = u16::decode(r)?;
        if format != FORMAT && format != FORMAT_1 {
            return Err(arg_proto::Error::Malformed);
        }
        Ok(Self {
            deployment_id: Decode::decode(r)?,
            email: Decode::decode(r)?,
            user_id: Decode::decode(r)?,
            device_id: Decode::decode(r)?,
            key_storage: Decode::decode(r)?,
            sig_ref: Decode::decode(r)?,
            sig_pk: Decode::decode(r)?,
            enc_ref: Decode::decode(r)?,
            enc_pk: Decode::decode(r)?,
            anchor: Decode::decode(r)?,
            personal_vault: Decode::decode(r)?,
            vault_pin: match format {
                FORMAT_1 => None,
                _ => Decode::decode(r)?,
            },
        })
    }
}

impl Profile {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join("profile.arg")
    }

    /// The stored profile, or `None` if this data directory has no account.
    pub fn load(dir: &Path) -> Result<Option<Self>, Error> {
        match fs::read(Self::path(dir)) {
            Ok(b) => Ok(Some(Self::from_bytes(&b).map_err(|_| Error::Storage)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(Error::Storage),
        }
    }

    pub fn save(&self, dir: &Path) -> Result<(), Error> {
        write_atomic(&Self::path(dir), &self.to_bytes())
    }

    pub fn sig_key(&self) -> DeviceKey {
        DeviceKey::from_parts(
            self.key_storage,
            KeyRole::Signing,
            self.sig_ref.to_vec(),
            self.sig_pk,
        )
    }

    pub fn enc_key(&self) -> DeviceKey {
        DeviceKey::from_parts(
            self.key_storage,
            KeyRole::Encryption,
            self.enc_ref.to_vec(),
            self.enc_pk,
        )
    }
}

/// Writes a temporary file, syncs it, and renames it over `path` (05 section 3.13, step 4).
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        // Persist the rename; not supported on every system, so best effort.
        if let Ok(d) = fs::File::open(parent) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}
