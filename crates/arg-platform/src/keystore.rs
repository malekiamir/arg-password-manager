//! Tier C: device keys as P-256 scalars in an OS keystore (spec 07 section 3.11). A scalar is
//! in core memory for one operation only (01 section 3.10); signing and ECDH run in software.

use arg_crypto::Secret;
use arg_crypto::keys::SoftwareKeyPair;
use arg_crypto::label::SigLabel;
use zeroize::Zeroizing;

use crate::{Backend, DaSettings, Error, KeyRole, KeyStorage, RawSignature, TpmSealed};

/// An OS secret store holding one 32-byte scalar per item.
pub(crate) trait SecretStore: Send + Sync {
    /// The storage code.
    fn storage(&self) -> KeyStorage;
    /// Stores a new item. An existing item with the same name is an error.
    fn put(&self, name: &str, secret: &Secret<32>) -> Result<(), Error>;
    /// Reads an item. A missing item is [`Error::KeyUnavailable`]; a locked store is
    /// [`Error::ChipUnavailable`].
    fn get(&self, name: &str) -> Result<Secret<32>, Error>;
    /// Deletes an item. A missing item is not an error.
    fn delete(&self, name: &str) -> Result<(), Error>;
    /// A simulated TPM's sealing (the software store only).
    fn seals(&self) -> bool {
        false
    }
    fn da_settings(&self) -> Result<DaSettings, Error> {
        Err(Error::Malformed)
    }
    fn seal(&self, _auth_value: &Secret<32>, _data: &Secret<32>) -> Result<TpmSealed, Error> {
        Err(Error::Malformed)
    }
    fn unseal(&self, _sealed: &TpmSealed, _auth_value: &Secret<32>) -> Result<Secret<32>, Error> {
        Err(Error::Malformed)
    }
    #[cfg(any(test, feature = "software"))]
    fn set_da(&self, _da: DaSettings) {}
}

/// A [`Backend`] over any [`SecretStore`]. The reference is the item name.
pub(crate) struct Keystore<S>(pub S);

impl<S: SecretStore> Keystore<S> {
    fn load(&self, reference: &[u8]) -> Result<SoftwareKeyPair, Error> {
        let name = core::str::from_utf8(reference).map_err(|_| Error::Malformed)?;
        let secret = self.0.get(name)?;
        // An item that holds no valid scalar was altered: the key it held is gone.
        SoftwareKeyPair::from_private(secret.expose()).map_err(|_| Error::KeyUnavailable)
    }
}

impl<S: SecretStore> Backend for Keystore<S> {
    fn storage(&self) -> KeyStorage {
        self.0.storage()
    }

    fn create(&self, name: &str, _role: KeyRole) -> Result<(Vec<u8>, [u8; 65]), Error> {
        let kp = SoftwareKeyPair::generate().map_err(|_| Error::ChipUnavailable)?;
        self.0.put(name, kp.private())?;
        Ok((name.as_bytes().to_vec(), *kp.public()))
    }

    fn sign(&self, reference: &[u8], label: SigLabel, m: &[u8]) -> Result<RawSignature, Error> {
        let kp = self.load(reference)?;
        let sig = arg_crypto::ecdsa::sign(&kp, label, m).map_err(|_| Error::ChipUnavailable)?;
        Ok(RawSignature {
            r: sig[..32].to_vec(),
            s: sig[32..].to_vec(),
        })
    }

    fn ecdh_z(&self, reference: &[u8], peer: &[u8; 65]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let kp = self.load(reference)?;
        let z = kp.ecdh_z(peer).map_err(|_| Error::Malformed)?;
        Ok(Zeroizing::new(z.to_vec()))
    }

    fn delete(&self, reference: &[u8]) -> Result<(), Error> {
        let name = core::str::from_utf8(reference).map_err(|_| Error::Malformed)?;
        self.0.delete(name)
    }

    fn seals(&self) -> bool {
        self.0.seals()
    }

    fn da_settings(&self) -> Result<DaSettings, Error> {
        self.0.da_settings()
    }

    fn seal(&self, auth_value: &Secret<32>, data: &Secret<32>) -> Result<TpmSealed, Error> {
        self.0.seal(auth_value, data)
    }

    fn unseal(&self, sealed: &TpmSealed, auth_value: &Secret<32>) -> Result<Secret<32>, Error> {
        self.0.unseal(sealed, auth_value)
    }

    #[cfg(any(test, feature = "software"))]
    fn set_da(&self, da: DaSettings) {
        self.0.set_da(da);
    }
}

/// An in-memory store, for tests only.
#[cfg(any(test, feature = "software"))]
pub(crate) struct MemoryStore {
    storage: KeyStorage,
    items: std::sync::Mutex<std::collections::HashMap<String, Secret<32>>>,
    /// With storage `Esapi`: sealed objects by id, `(auth_value, data)`, and the DA state,
    /// counted as a TPM counts it (07 section 3.5).
    sealed: std::sync::Mutex<std::collections::HashMap<Vec<u8>, (Secret<32>, Secret<32>)>>,
    da: std::sync::Mutex<DaSettings>,
}

/// The simulated SRK name.
#[cfg(any(test, feature = "software"))]
const SOFTWARE_SRK: [u8; 34] = {
    let mut n = [0x5a; 34];
    n[0] = 0x00;
    n[1] = 0x0b;
    n
};

#[cfg(any(test, feature = "software"))]
impl MemoryStore {
    pub(crate) fn new(storage: KeyStorage) -> Self {
        Self {
            storage,
            items: Default::default(),
            sealed: Default::default(),
            // Strong settings: 32 tries, one forgiven per 10 minutes, lockoutAuth set.
            da: std::sync::Mutex::new(DaSettings {
                permanent: arg_proto::unlock::PERMANENT_LOCKOUT_AUTH_SET,
                lockout_counter: 0,
                max_auth_fail: 32,
                lockout_interval: 600,
            }),
        }
    }

    fn items(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, Secret<32>>> {
        self.items.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(any(test, feature = "software"))]
impl SecretStore for MemoryStore {
    fn storage(&self) -> KeyStorage {
        self.storage
    }

    fn put(&self, name: &str, secret: &Secret<32>) -> Result<(), Error> {
        match self.items().entry(name.to_string()) {
            std::collections::hash_map::Entry::Occupied(_) => Err(Error::ChipUnavailable),
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(secret.clone());
                Ok(())
            }
        }
    }

    fn get(&self, name: &str) -> Result<Secret<32>, Error> {
        self.items().get(name).cloned().ok_or(Error::KeyUnavailable)
    }

    fn delete(&self, name: &str) -> Result<(), Error> {
        self.items().remove(name);
        Ok(())
    }

    fn seals(&self) -> bool {
        self.storage == KeyStorage::Esapi
    }

    fn da_settings(&self) -> Result<DaSettings, Error> {
        if !self.seals() {
            return Err(Error::Malformed);
        }
        Ok(*self.da.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn seal(&self, auth_value: &Secret<32>, data: &Secret<32>) -> Result<TpmSealed, Error> {
        if !self.seals() {
            return Err(Error::Malformed);
        }
        let id: [u8; 16] = arg_crypto::random::array().map_err(|_| Error::ChipUnavailable)?;
        self.sealed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_vec(), (auth_value.clone(), data.clone()));
        Ok(TpmSealed {
            parent_name: SOFTWARE_SRK,
            sealed_public: arg_proto::Bytes::new(id.to_vec()).map_err(|_| Error::Malformed)?,
            sealed_private: arg_proto::Bytes::new(id.to_vec()).map_err(|_| Error::Malformed)?,
        })
    }

    fn unseal(&self, sealed: &TpmSealed, auth_value: &Secret<32>) -> Result<Secret<32>, Error> {
        if !self.seals() {
            return Err(Error::Malformed);
        }
        if sealed.parent_name != SOFTWARE_SRK {
            return Err(Error::KeyUnavailable);
        }
        let (auth, data) = self
            .sealed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&sealed.sealed_private[..])
            .cloned()
            .ok_or(Error::KeyUnavailable)?;
        let mut da = self.da.lock().unwrap_or_else(|e| e.into_inner());
        if da.guard() {
            return Err(Error::LockedOut);
        }
        if bool::from(subtle::ConstantTimeEq::ct_eq(
            &auth.expose()[..],
            &auth_value.expose()[..],
        )) {
            Ok(data)
        } else {
            da.lockout_counter += 1;
            if da.lockout_counter >= da.max_auth_fail {
                da.permanent |= arg_proto::unlock::PERMANENT_IN_LOCKOUT;
            }
            Err(Error::AuthFailed)
        }
    }

    fn set_da(&self, da: DaSettings) {
        *self.da.lock().unwrap_or_else(|e| e.into_inner()) = da;
    }
}
