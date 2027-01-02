//! The device profile: what the core needs before unlock, stored in plain form beside the
//! cache. None of it is secret. The server knows all of it except the chip key references, and
//! those are encrypted by the chip (Secure Enclave blobs, TPM private parts) or are names.
//!
//! It pins the device list's anchor (03 section 3.10: a sign-up device takes it from its own
//! genesis), so the list served at unlock is checked before any key is opened. It also pins the
//! head at which this device adopted each of its vaults (05 section 3.16), so a rebuilt cache
//! takes back those vaults and no others.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use arg_platform::{DeviceKey, KeyRole};
use arg_proto::codec::{Decode, Encode, Reader};
use arg_proto::envelope::HeadRef;
use arg_proto::registry::{KeyStorage, LogKind};
use arg_proto::types::{Bytes, Hash, Id, List, PublicKey, Set, Text};
use arg_proto::vault::VAULTS_MAX;

use crate::Error;

const FORMAT: u16 = 0x0003;
/// With the pin of the first vault only: profiles from before M4.
const FORMAT_2: u16 = 0x0002;
/// With no pin of a vault: profiles from before M3.
const FORMAT_1: u16 = 0x0001;
/// Largest chip key reference stored.
const REFERENCE_MAX: u32 = 8192;

/// A vault of this device (05 section 3.16, "The pin").
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VaultPin {
    /// The head at which this device came by the vault: its own genesis, the head a verified
    /// handover listed, or the head first accepted. It never moves.
    pub head: HeadRef,
    /// Set if only the server named the vault (case 2): the `seq` of the user's device list at
    /// that time. Such a vault has to be confirmed once its creator is removed.
    pub from_server: Option<u64>,
}

impl VaultPin {
    pub fn vault_id(&self) -> &Id {
        &self.head.log_id
    }

    /// The pin of a vault that needs no confirmation.
    pub fn confirmed(head: HeadRef) -> Self {
        Self {
            head,
            from_server: None,
        }
    }

    /// The pins of the vaults that a handover lists (05 section 3.16, case 1): at least one, and
    /// each once. They come in the order of their ids.
    pub fn handed_over<const M: u32>(heads: &Set<HeadRef, M>) -> Result<Vec<Self>, Error> {
        let vaults = heads.iter().filter(|h| h.log_kind == LogKind::VaultLog);
        let vaults: Vec<Self> = vaults.cloned().map(Self::confirmed).collect();
        let twice = |w: &[Self]| w[0].vault_id() == w[1].vault_id();
        if vaults.is_empty() || vaults.windows(2).any(twice) {
            return Err(Error::Protocol(arg_proto::Error::Malformed));
        }
        Ok(vaults)
    }
}

impl Encode for VaultPin {
    fn encode(&self, out: &mut Vec<u8>) {
        self.head.encode(out);
        self.from_server.encode(out);
    }
}

impl Decode for VaultPin {
    fn decode(r: &mut Reader<'_>) -> Result<Self, arg_proto::Error> {
        Ok(Self {
            head: Decode::decode(r)?,
            from_server: Decode::decode(r)?,
        })
    }
}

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
    /// The user's first vault (05 section 3.16), as far as this device knew it last
    /// ([`crate::Unlocked::first_vault`]).
    pub first_vault: Id,
    /// The vaults that this device adopted, by id. Empty until the first one is.
    pub vaults: List<VaultPin, VAULTS_MAX>,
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
        self.first_vault.encode(out);
        self.vaults.encode(out);
    }
}

impl Decode for Profile {
    fn decode(r: &mut Reader<'_>) -> Result<Self, arg_proto::Error> {
        let format = u16::decode(r)?;
        if ![FORMAT, FORMAT_2, FORMAT_1].contains(&format) {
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
            first_vault: Decode::decode(r)?,
            vaults: match format {
                FORMAT_1 => List::default(),
                FORMAT_2 => {
                    let pin: Option<HeadRef> = Decode::decode(r)?;
                    List::new(pin.into_iter().map(VaultPin::confirmed).collect())?
                }
                _ => Decode::decode(r)?,
            },
        })
    }
}

impl Profile {
    /// How this device came by a vault, if it is one of its own.
    pub fn pin(&self, vault: &Id) -> Option<&VaultPin> {
        self.vaults.iter().find(|p| p.vault_id() == vault)
    }

    /// Adds or replaces the pin of a vault. `InvalidInput` if there are too many.
    pub fn set_pin(&mut self, pin: VaultPin) -> Result<(), Error> {
        let mut all = std::mem::take(&mut self.vaults).into_vec();
        let id = *pin.vault_id();
        let fits = match all.binary_search_by_key(&id, |p| *p.vault_id()) {
            Ok(at) => {
                all[at] = pin;
                true
            }
            Err(at) if all.len() < VAULTS_MAX as usize => {
                all.insert(at, pin);
                true
            }
            Err(_) => false,
        };
        self.vaults = List::new(all)?;
        if fits {
            Ok(())
        } else {
            Err(Error::InvalidInput)
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use arg_platform::Platform;
    use arg_proto::registry::LogKind;

    fn head(vault: u8, seq: u64) -> HeadRef {
        HeadRef {
            log_kind: LogKind::VaultLog,
            log_id: Id::new([vault; 16]).unwrap(),
            seq,
            entry_hash: Hash([9; 32]),
        }
    }

    fn profile() -> Profile {
        let platform = Platform::software(KeyStorage::SecureEnclave);
        let device_id = Id::random().unwrap();
        let sig = platform.create(&device_id, KeyRole::Signing).unwrap();
        let enc = platform.create(&device_id, KeyRole::Encryption).unwrap();
        Profile {
            deployment_id: Text::new("test".into()).unwrap(),
            email: Text::new("user@example.org".into()).unwrap(),
            user_id: Id::random().unwrap(),
            device_id,
            key_storage: sig.storage(),
            sig_ref: Bytes::new(sig.reference().to_vec()).unwrap(),
            sig_pk: *sig.public_key(),
            enc_ref: Bytes::new(enc.reference().to_vec()).unwrap(),
            enc_pk: *enc.public_key(),
            anchor: Hash([7; 32]),
            first_vault: Id::new([5; 16]).unwrap(),
            vaults: List::default(),
        }
    }

    /// The profiles that earlier versions wrote are read: what follows the anchor differs.
    #[test]
    fn earlier_formats_are_read() {
        let empty = profile();
        let now = empty.to_bytes();
        let common = &now[2..now.len() - empty.vaults.to_bytes().len()];
        let file = |format: u16, rest: &[u8]| [&format.to_be_bytes(), common, rest].concat();

        let one = Profile::from_bytes(&file(FORMAT_1, &[])).unwrap();
        assert_eq!(one, empty);
        let pin = head(5, 3);
        let two = Profile::from_bytes(&file(FORMAT_2, &Some(pin.clone()).to_bytes())).unwrap();
        assert_eq!(
            two.pin(&pin.log_id),
            Some(&VaultPin::confirmed(pin.clone()))
        );
        assert_eq!(two.vaults.len(), 1);
        let none = Profile::from_bytes(&file(FORMAT_2, &None::<HeadRef>.to_bytes())).unwrap();
        assert_eq!(none, empty);
        // Written again, it has today's format and the same content.
        assert_eq!(Profile::from_bytes(&two.to_bytes()).unwrap(), two);
        for bad in [file(FORMAT + 1, &[0; 4]), file(FORMAT_1, &[0])] {
            assert!(Profile::from_bytes(&bad).is_err());
        }
    }

    #[test]
    fn a_handover_lists_each_vault_once() {
        let pins = |heads: Vec<HeadRef>| {
            let pins = VaultPin::handed_over(&Set::<_, 8>::new(heads).unwrap());
            pins.map(|p| p.iter().map(|p| p.head.clone()).collect::<Vec<_>>())
        };
        let list = HeadRef {
            log_kind: LogKind::DeviceList,
            ..head(1, 5)
        };
        let two = vec![head(1, 3), head(2, 0)];
        assert_eq!(
            pins([&two[..], std::slice::from_ref(&list)].concat()),
            Ok(two)
        );
        let malformed = Err(Error::Protocol(arg_proto::Error::Malformed));
        assert_eq!(pins(vec![]), malformed);
        assert_eq!(pins(vec![list]), malformed);
        assert_eq!(pins(vec![head(2, 0), head(1, 3), head(2, 1)]), malformed);
    }

    #[test]
    fn a_vault_has_one_pin() {
        let mut p = profile();
        for v in [3, 1, 2] {
            p.set_pin(VaultPin::confirmed(head(v, 0))).unwrap();
        }
        let marked = VaultPin {
            head: head(2, 4),
            from_server: Some(6),
        };
        p.set_pin(marked.clone()).unwrap();
        let ids: Vec<_> = p
            .vaults
            .iter()
            .map(|p| p.vault_id().as_bytes()[0])
            .collect();
        assert_eq!(ids, [1, 2, 3]);
        assert_eq!(p.pin(&marked.head.log_id), Some(&marked));
        assert_eq!(p.pin(&Id::new([4; 16]).unwrap()), None);
        assert_eq!(Profile::from_bytes(&p.to_bytes()).unwrap(), p);

        while p.vaults.len() < VAULTS_MAX as usize {
            let mut h = head(0xff, 0);
            h.log_id = Id::random().unwrap();
            p.set_pin(VaultPin::confirmed(h)).unwrap();
        }
        let full = p.clone();
        let more = VaultPin::confirmed(head(0xee, 0));
        assert_eq!(p.set_pin(more), Err(Error::InvalidInput));
        assert_eq!(p, full);
        p.set_pin(VaultPin::confirmed(head(2, 4))).unwrap();
    }
}
