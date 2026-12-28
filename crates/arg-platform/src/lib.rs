//! Device keys in the security chip or the OS keystore, behind one interface (spec 07).
//!
//! [`Platform`] runs the steps that are the same everywhere: naming keys (07 section 3.1),
//! pinning the public key at creation (rule 3), low-S normalization and self-verification of
//! signatures (3.2.1), padding Z (3.2.2), the external-Z HPKE open (3.2.3) and the key health
//! check (3.3). Each backend does only what its chip or keystore must:
//!
//! | Backend | Storage code | Module |
//! |---|---|---|
//! | Secure Enclave (macOS) | `0x0004` | `macos` |
//! | Keychain, Macs without a Secure Enclave | `0x0102` | `macos` |
//! | Platform Crypto Provider (Windows) | `0x0001` | `windows` |
//! | DPAPI (Windows) | `0x0101` | `windows` |
//! | ESAPI over `/dev/tpmrm0` (Linux) | `0x0003` | `linux` |
//! | Secret Service (Linux) | `0x0103` | `linux` |
//! | In memory, feature `software`, tests only | any | `keystore` |
//!
//! Errors follow the failure classes of 07 section 3.18: proof that a key is gone is
//! [`Error::KeyUnavailable`]; anything else is [`Error::ChipUnavailable`] and destroys nothing.

mod keystore;
#[cfg(target_os = "linux")]
mod linux;
pub mod local;
#[cfg(target_os = "macos")]
mod macos;
pub mod process;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod registry;
pub mod system;
#[cfg(windows)]
mod windows;

use arg_crypto::Secret;
use arg_crypto::hpke::{HpkeBox, KeyAgreement, OpenError};
use arg_crypto::keys::SoftwareKeyPair;
use arg_crypto::label::{HpkeLabel, SigLabel, reg};
use arg_proto::platform::KeySelfTest;
use arg_proto::registry::{KeyUsage, SUITE_S1};
use arg_proto::{Encode, Id, PublicKey};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub use arg_proto::registry::KeyStorage;
pub use arg_proto::unlock::{DaSettings, TpmSealed};

/// Errors of this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A key reference, peer point or box failed its checks, or a key was used for the wrong
    /// role (spec 00 section 10.2).
    Malformed,
    /// Proof that the key is gone (07 section 3.18, class "lost"). The core acts on it only as
    /// 3.18, rule 1, allows.
    KeyUnavailable,
    /// A chip, keystore or user-presence operation failed for a reason that does not prove loss
    /// (07 section 3.18, class "temporary"). Nothing is destroyed; retry later.
    ChipUnavailable,
    /// No usable chip and no OS keystore; the device cannot enroll (07 section 2.8).
    NoKeystore,
    /// HPKE opening failed (spec 00 section 10.2).
    DecryptFailed,
    /// The sealed object refused its authorization, or the user refused the presence check:
    /// a wrong password or a failed Touch ID in local unlock (07 section 3.5, Open).
    AuthFailed,
    /// The TPM is in dictionary-attack lockout, or the next failure would put it there (07
    /// section 3.5's guard): nothing is sent (07 section 3.18, class "lockout").
    LockedOut,
    /// The system clipboard could not be opened or written (DESIGN section 4.7).
    ClipboardUnavailable,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for Error {}

/// What a device key is for. Each key has exactly one usage (spec 00 section 3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyRole {
    /// `DK_sig`.
    Signing,
    /// `DK_enc`, the HPKE recipient key.
    Encryption,
    /// `LK`, the local-unlock key-agreement key, behind user presence where the chip offers it
    /// (07 sections 3.1 and 3.5).
    LocalUnlock,
    /// `BK`, the quick-unlock key-agreement key, behind user presence (07 section 3.6).
    QuickUnlock,
}

impl KeyRole {
    /// The key-usage code that `KeyHash` uses.
    pub const fn usage(self) -> KeyUsage {
        match self {
            Self::Signing => KeyUsage::DeviceSigning,
            Self::Encryption => KeyUsage::DeviceEncryption,
            Self::LocalUnlock => KeyUsage::LocalUnlock,
            Self::QuickUnlock => KeyUsage::QuickUnlock,
        }
    }

    /// Every role but `Signing` agrees keys.
    pub const fn agrees(self) -> bool {
        !matches!(self, Self::Signing)
    }

    const fn suffix(self) -> &'static str {
        match self {
            Self::Signing => "sig",
            Self::Encryption => "enc",
            Self::LocalUnlock => "lk",
            Self::QuickUnlock => "bk",
        }
    }
}

/// A device key: where it lives, what its backend needs to find it, and the public key pinned
/// when it was created (07 section 3.1, rule 3). The pinned key, never one read back from the
/// chip or a blob, is the one every check uses.
///
/// The reference is not secret: an SE blob is encrypted by the Secure Enclave, a TPM private
/// part by the TPM, and the others are names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceKey {
    storage: KeyStorage,
    role: KeyRole,
    reference: Vec<u8>,
    public: PublicKey,
}

impl DeviceKey {
    /// Rebuilds a key from what the core stored.
    pub fn from_parts(
        storage: KeyStorage,
        role: KeyRole,
        reference: Vec<u8>,
        public: PublicKey,
    ) -> Self {
        Self {
            storage,
            role,
            reference,
            public,
        }
    }

    /// Where the key lives.
    pub fn storage(&self) -> KeyStorage {
        self.storage
    }

    /// What the key is for.
    pub fn role(&self) -> KeyRole {
        self.role
    }

    /// What the backend needs to find the key.
    pub fn reference(&self) -> &[u8] {
        &self.reference
    }

    /// The public key pinned at creation.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }
}

/// A signature as a chip returns it: `r` and `s` big-endian, each possibly shorter than 32
/// bytes (TPM), not yet normalized.
pub(crate) struct RawSignature {
    pub r: Vec<u8>,
    pub s: Vec<u8>,
}

/// What probing the chip found when choosing where new device keys go (07 sections 3.1 and
/// 3.11).
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub(crate) enum Probe {
    /// The chip can hold device keys.
    Usable,
    /// No usable chip: absent, not accessible to this user, lacking a required command or
    /// algorithm, or refused by a check of 07 section 3.1. The keystore (tier C) applies.
    NoChip,
    /// The chip failed in a way that proves nothing (07 section 3.18, "temporary"). Falling back
    /// would put the device at tier C for good, so the caller retries later instead.
    Temporary,
}

/// What each backend implements. Inputs have passed the common checks in [`Platform`].
pub(crate) trait Backend: Send + Sync {
    /// The storage code of keys this backend creates.
    fn storage(&self) -> KeyStorage;
    /// Creates a non-exportable P-256 key named `name` (07 section 3.1). Returns the reference
    /// and the 65-byte public key as the chip reports it.
    fn create(&self, name: &str, role: KeyRole) -> Result<(Vec<u8>, [u8; 65]), Error>;
    /// Signs `EncLabel(label) || m` with ECDSA P-256/SHA-256 (07 section 3.2.1, step 2): a chip
    /// that signs digests receives `arg_crypto::ecdsa::chip_digest(label, m)`.
    fn sign(&self, reference: &[u8], label: SigLabel, m: &[u8]) -> Result<RawSignature, Error>;
    /// `Z`, big-endian, possibly shorter than 32 bytes (07 section 3.2.2, step 2). `peer` is
    /// already validated.
    fn ecdh_z(&self, reference: &[u8], peer: &[u8; 65]) -> Result<Zeroizing<Vec<u8>>, Error>;
    /// Deletes the key (07 section 3.13). A key that is already gone is not an error.
    fn delete(&self, reference: &[u8]) -> Result<(), Error>;
    /// Whether this backend creates `tpm_sealed` protectors (07 section 3.5): Linux's TPM.
    fn seals(&self) -> bool {
        false
    }
    /// The TPM's dictionary-attack settings, read uncached (07 section 3.10).
    fn da_settings(&self) -> Result<DaSettings, Error> {
        Err(Error::Malformed)
    }
    /// TPM2_Create of the sealed data object holding `data` under `auth_value` (07 section
    /// 3.5, Create).
    fn seal(&self, _auth_value: &Secret<32>, _data: &Secret<32>) -> Result<TpmSealed, Error> {
        Err(Error::Malformed)
    }
    /// 07 section 3.5, Open, `tpm_sealed` steps 2 to 5: load under the pinned SRK, the DA
    /// guard, then TPM2_Unseal authorized by `auth_value` in the salted session.
    fn unseal(&self, _sealed: &TpmSealed, _auth_value: &Secret<32>) -> Result<Secret<32>, Error> {
        Err(Error::Malformed)
    }
    /// Sets a software TPM's dictionary-attack state, for tests.
    #[cfg(any(test, feature = "software"))]
    fn set_da(&self, _da: DaSettings) {}
}

/// The device's key store: a chip where one works, else the OS keystore.
pub struct Platform {
    backend: Box<dyn Backend>,
}

impl core::fmt::Debug for Platform {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Platform")
            .field("storage", &self.storage())
            .finish()
    }
}

impl Platform {
    /// The best store on this machine (07 sections 3.1 and 3.11): the chip if it is usable,
    /// else the OS keystore, else [`Error::NoKeystore`]. A chip that is present but fails
    /// temporarily gives [`Error::ChipUnavailable`] rather than a silent fall back to tier C.
    pub fn detect() -> Result<Self, Error> {
        #[cfg(target_os = "macos")]
        let backend = macos::detect();
        #[cfg(windows)]
        let backend = windows::detect();
        #[cfg(target_os = "linux")]
        let backend = linux::detect();
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        let backend: Result<Box<dyn Backend>, Error> = Err(Error::NoKeystore);
        backend.map(|backend| Self { backend })
    }

    /// The backend for keys stored as `storage`, to use keys the core created earlier. Fails
    /// with [`Error::ChipUnavailable`] if it cannot be reached now, and [`Error::Malformed`] if
    /// this system has no such backend.
    pub fn for_storage(storage: KeyStorage) -> Result<Self, Error> {
        #[cfg(target_os = "macos")]
        let backend = macos::for_storage(storage);
        #[cfg(windows)]
        let backend = windows::for_storage(storage);
        #[cfg(target_os = "linux")]
        let backend = linux::for_storage(storage);
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        let backend: Result<Box<dyn Backend>, Error> = {
            let _ = storage;
            Err(Error::Malformed)
        };
        backend.map(|backend| Self { backend })
    }

    /// An in-memory store that reports `storage`, for tests of the crates above this one.
    #[cfg(any(test, feature = "software"))]
    pub fn software(storage: KeyStorage) -> Self {
        Self {
            backend: Box::new(keystore::Keystore(keystore::MemoryStore::new(storage))),
        }
    }

    /// The storage code of keys this platform creates.
    pub fn storage(&self) -> KeyStorage {
        self.backend.storage()
    }

    /// Creates `DK_sig` or `DK_enc` for `device_id`, named `arg-<device_id hex>-<sig|enc>`
    /// (07 section 3.1), and pins its public key after checking it (00 section 3.4).
    pub fn create(&self, device_id: &Id, role: KeyRole) -> Result<DeviceKey, Error> {
        self.create_named(&format!("arg-{device_id}-{}", role.suffix()), role)
    }

    /// Creates `LK` for local-unlock record `record_id`, named `arg-<device_id hex>-lk-<record_id
    /// hex>` (07 section 3.1): a new key per record. On a Mac it sits behind Touch ID or the
    /// login password.
    pub fn create_local_key(&self, device_id: &Id, record_id: &Id) -> Result<DeviceKey, Error> {
        self.create_named(
            &format!("arg-{device_id}-lk-{record_id}"),
            KeyRole::LocalUnlock,
        )
    }

    fn create_named(&self, name: &str, role: KeyRole) -> Result<DeviceKey, Error> {
        let (reference, public) = self.backend.create(name, role)?;
        let public = match PublicKey::new(&public) {
            Ok(pk) => pk,
            Err(_) => {
                let _ = self.backend.delete(&reference);
                return Err(Error::ChipUnavailable);
            }
        };
        Ok(DeviceKey {
            storage: self.storage(),
            role,
            reference,
            public,
        })
    }

    fn check(&self, key: &DeviceKey, role: KeyRole) -> Result<(), Error> {
        if key.role != role || key.storage != self.storage() {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    fn check_agreement(&self, key: &DeviceKey) -> Result<(), Error> {
        if !key.role.agrees() || key.storage != self.storage() {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    /// Signs `EncLabel(label) || m` with `DK_sig` (07 section 3.2.1): the chip signs, then the
    /// signature is normalized to low-S and verified under the pinned key. A signature that
    /// fails under the pinned key proves the key is not the one pinned (3.18, class "lost").
    pub fn sign(&self, key: &DeviceKey, label: SigLabel, m: &[u8]) -> Result<[u8; 64], Error> {
        self.check(key, KeyRole::Signing)?;
        let raw = self.backend.sign(&key.reference, label, m)?;
        if raw.r.len() > 32 || raw.s.len() > 32 {
            return Err(Error::ChipUnavailable);
        }
        arg_crypto::ecdsa::finish_chip_signature(key.public.as_bytes(), label, m, &raw.r, &raw.s)
            .map_err(|_| Error::KeyUnavailable)
    }

    /// `Z` with `DK_enc`, `LK` or `BK` (07 section 3.2.2): the peer point was checked when it
    /// was decoded, and a short x-coordinate is left-padded to 32 bytes.
    pub fn ecdh_z(&self, key: &DeviceKey, peer: &PublicKey) -> Result<Zeroizing<[u8; 32]>, Error> {
        self.check_agreement(key)?;
        let z = self.backend.ecdh_z(&key.reference, peer.as_bytes())?;
        if z.len() > 32 {
            return Err(Error::ChipUnavailable);
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out[32 - z.len()..].copy_from_slice(&z);
        Ok(out)
    }

    /// HPKE open with `DK_enc`, `LK` or `BK` by the external-Z path (07 section 3.2.3): the
    /// chip returns only Z, and `arg-crypto` runs the rest of RFC 9180 with the pinned key as
    /// `pkRm`.
    pub fn hpke_open(
        &self,
        key: &DeviceKey,
        label: HpkeLabel,
        ctx: &[u8],
        sealed: &HpkeBox,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.check_agreement(key)?;
        let recipient = ChipRecipient {
            platform: self,
            key,
        };
        arg_crypto::hpke::open_with(label, &recipient, ctx, sealed).map_err(|e| match e {
            OpenError::KeyAgreement(e) => e,
            OpenError::Hpke(arg_crypto::Error::Malformed) => Error::Malformed,
            OpenError::Hpke(_) => Error::DecryptFailed,
        })
    }

    /// Deletes a key (07 section 3.13). This defeats copies on other machines, not a backup
    /// restored on the same chip.
    pub fn delete(&self, key: &DeviceKey) -> Result<(), Error> {
        if key.storage != self.storage() {
            return Err(Error::Malformed);
        }
        self.backend.delete(&key.reference)
    }

    /// Whether this platform protects local-unlock records with a TPM sealed object (07
    /// section 3.5): Linux's TPM. Other platforms use `chip_hpke` with an `LK`.
    pub fn seals(&self) -> bool {
        self.backend.seals()
    }

    /// The TPM's dictionary-attack settings, read uncached (07 section 3.10).
    pub fn da_settings(&self) -> Result<DaSettings, Error> {
        self.backend.da_settings()
    }

    /// Seals `data` (`LUK`) under `auth_value` in a TPM sealed object (07 section 3.5, Create).
    pub fn seal(&self, auth_value: &Secret<32>, data: &Secret<32>) -> Result<TpmSealed, Error> {
        self.backend.seal(auth_value, data)
    }

    /// Unseals a `tpm_sealed` protector (07 section 3.5, Open, steps 2 to 5). A wrong
    /// `auth_value` is [`Error::AuthFailed`]; lockout or the DA guard [`Error::LockedOut`].
    pub fn unseal(&self, sealed: &TpmSealed, auth_value: &Secret<32>) -> Result<Secret<32>, Error> {
        self.backend.unseal(sealed, auth_value)
    }

    /// Sets the software TPM's dictionary-attack state, for tests of the crates above.
    #[cfg(any(test, feature = "software"))]
    pub fn set_software_da(&self, da: DaSettings) {
        self.backend.set_da(da);
    }

    /// The key health check (07 section 3.3, steps 1, 3 and 4): load both keys, sign a
    /// `KeySelfTest` and verify it under the pinned key, and compare Z with a software key pair
    /// in constant time. The TPM backend runs step 2 (the SRK name) whenever it loads a key.
    pub fn health_check(
        &self,
        device_id: &Id,
        sig: &DeviceKey,
        enc: &DeviceKey,
    ) -> Result<(), Error> {
        let challenge = arg_crypto::random::array().map_err(|_| Error::ChipUnavailable)?;
        let test = KeySelfTest {
            suite: SUITE_S1,
            device_id: *device_id,
            challenge,
        };
        self.sign(sig, reg::SIG_KEY_SELF_TEST, &test.to_bytes())?;

        let e = SoftwareKeyPair::generate().map_err(|_| Error::ChipUnavailable)?;
        let e_pub = PublicKey::new(e.public()).map_err(|_| Error::ChipUnavailable)?;
        let z = self.ecdh_z(enc, &e_pub)?;
        let expected = e
            .ecdh_z(enc.public.as_bytes())
            .map_err(|_| Error::Malformed)?;
        if bool::from(z[..].ct_eq(&expected[..])) {
            Ok(())
        } else {
            Err(Error::KeyUnavailable)
        }
    }
}

/// The calling thread's last failure reason from the macOS shim, for diagnostics. It never holds
/// key material.
#[cfg(target_os = "macos")]
pub fn diagnostics() -> String {
    macos::last_error()
}

/// `DK_enc` as an HPKE recipient whose ECDH runs in the backend.
struct ChipRecipient<'a> {
    platform: &'a Platform,
    key: &'a DeviceKey,
}

impl KeyAgreement for ChipRecipient<'_> {
    type Error = Error;

    fn public_key(&self) -> [u8; 65] {
        *self.key.public.as_bytes()
    }

    fn ecdh_z(&self, peer: &[u8; 65]) -> Result<Zeroizing<[u8; 32]>, Error> {
        let peer = PublicKey::new(peer).map_err(|_| Error::Malformed)?;
        self.platform.ecdh_z(self.key, &peer)
    }
}

#[cfg(test)]
mod tests;
