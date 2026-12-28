//! Device keys in the TPM through CNG's Microsoft Platform Crypto Provider (`0x0001`): creation
//! (07 section 3.1), signing (3.2.1), Z (3.2.2) and deletion (3.13).
//!
//! The safe wrappers are ported from spikes/windows-pcp/src/win/sys.rs (`Provider`, `Key`,
//! `Secret`, `derive_raw_secret`) and their use from src/win/steps.rs (steps 2, 3, 5 and 8).
//! The spike was built but never run on Windows, so every call sequence and error code here is
//! [unverified] until manual test W1. API signatures are those of the `windows` crate 0.62.2.

use ::windows::Win32::Foundation::{NTE_BAD_ALGID, NTE_BAD_KEYSET, NTE_NOT_SUPPORTED};
use ::windows::Win32::Security::Cryptography::{
    BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDH_PUBLIC_P256_MAGIC, BCRYPT_KDF_RAW_SECRET,
    BCRYPT_OPAQUE_KEY_BLOB, CERT_KEY_SPEC, MS_PLATFORM_CRYPTO_PROVIDER,
    NCRYPT_ALLOW_KEY_AGREEMENT_FLAG, NCRYPT_ALLOW_SIGNING_FLAG, NCRYPT_ECC_CURVE_NAME_PROPERTY,
    NCRYPT_ECDH_ALGORITHM, NCRYPT_ECDH_P256_ALGORITHM, NCRYPT_ECDSA_P256_ALGORITHM,
    NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE,
    NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_PROV_HANDLE, NCRYPT_SECRET_HANDLE, NCRYPT_SILENT_FLAG,
    NCryptCreatePersistedKey, NCryptDeleteKey, NCryptDeriveKey, NCryptExportKey, NCryptFinalizeKey,
    NCryptFreeObject, NCryptImportKey, NCryptOpenKey, NCryptOpenStorageProvider,
    NCryptSecretAgreement, NCryptSetProperty, NCryptSignHash,
};
use ::windows::core::PCWSTR;
use arg_crypto::label::SigLabel;
use arg_proto::Id;
use zeroize::Zeroizing;

use super::blobs;
use crate::{Backend, Error, KeyRole, KeyStorage, Probe, RawSignature};

/// `NTE_NOT_SUPPORTED` and `NTE_BAD_ALGID` from key creation: the provider lacks the algorithm,
/// a lasting property of the machine, reported as [`Error::Malformed`] so that [`probe`] can
/// tell it from a temporary failure. The codes are [unverified] until manual test W1.
fn refused_or_temporary(e: ::windows::core::Error) -> Error {
    if e.code() == NTE_NOT_SUPPORTED || e.code() == NTE_BAD_ALGID {
        Error::Malformed
    } else {
        Error::ChipUnavailable
    }
}

/// Any failure that 07 section 3.18 does not list as proof of loss: "temporary".
fn temporary(_: ::windows::core::Error) -> Error {
    Error::ChipUnavailable
}

/// A key name as a NUL-terminated UTF-16 string. A name that is empty or holds a NUL would name
/// another key, so it is [`Error::Malformed`].
fn wide_name(name: &str) -> Result<Vec<u16>, Error> {
    if name.is_empty() || name.contains('\0') {
        return Err(Error::Malformed);
    }
    Ok(name.encode_utf16().chain([0]).collect())
}

/// The key name a reference holds (its UTF-8 bytes, as [`Pcp::create`] returns it).
fn reference_name(reference: &[u8]) -> Result<Vec<u16>, Error> {
    wide_name(core::str::from_utf8(reference).map_err(|_| Error::Malformed)?)
}

/// An open handle to the PCP. Each operation opens its own: CNG does not say whether NCrypt
/// handles may be used from several threads at once, and a handle per call needs no lock.
pub(super) struct Provider(NCRYPT_PROV_HANDLE);

impl Provider {
    /// `NCryptOpenStorageProvider(MS_PLATFORM_CRYPTO_PROVIDER)`. Failure (no TPM, TBS stopped)
    /// is temporary for existing keys (07 section 3.18); [`probe`] treats it as no chip.
    pub(super) fn open() -> Result<Self, Error> {
        let mut h = NCRYPT_PROV_HANDLE::default();
        // SAFETY: `h` is a valid out pointer; the provider name is a NUL-terminated constant.
        unsafe { NCryptOpenStorageProvider(&mut h, MS_PLATFORM_CRYPTO_PROVIDER, 0) }
            .map_err(temporary)?;
        Ok(Self(h))
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        // SAFETY: the handle came from NCryptOpenStorageProvider and is freed once, here.
        let _ = unsafe { NCryptFreeObject(self.0.into()) };
    }
}

/// An NCrypt key handle. Dropping it frees the handle; it never deletes a persisted key.
struct Key(NCRYPT_KEY_HANDLE);

impl Key {
    /// `NCryptCreatePersistedKey`, per user (no `NCRYPT_MACHINE_KEY_FLAG`) and without
    /// `NCRYPT_OVERWRITE_KEY_FLAG`, so an existing key of that name is never replaced. The key
    /// exists only after [`Key::finalize`].
    fn create(prov: &Provider, algorithm: PCWSTR, name: &[u16]) -> Result<Self, Error> {
        let mut h = NCRYPT_KEY_HANDLE::default();
        // SAFETY: `name` is NUL-terminated and outlives the call; `h` is a valid out pointer.
        unsafe {
            NCryptCreatePersistedKey(
                prov.0,
                &mut h,
                algorithm,
                PCWSTR(name.as_ptr()),
                CERT_KEY_SPEC(0),
                NCRYPT_FLAGS(0),
            )
        }
        .map_err(refused_or_temporary)?;
        Ok(Self(h))
    }

    /// `NCryptOpenKey` of a per-user key. 07 section 3.18: `NTE_BAD_KEYSET`, the PCP reporting
    /// the key absent, is the one proof of loss [unverified code]; any other failure is temporary.
    /// The spike's deletion check also counted `NTE_NOT_FOUND` as absent; 3.18 does not list it.
    fn open(prov: &Provider, name: &[u16]) -> Result<Self, Error> {
        let mut h = NCRYPT_KEY_HANDLE::default();
        // SAFETY: as in `create`.
        unsafe {
            NCryptOpenKey(
                prov.0,
                &mut h,
                PCWSTR(name.as_ptr()),
                CERT_KEY_SPEC(0),
                NCRYPT_SILENT_FLAG,
            )
        }
        .map_err(|e| {
            if e.code() == NTE_BAD_KEYSET {
                Error::KeyUnavailable
            } else {
                Error::ChipUnavailable
            }
        })?;
        Ok(Self(h))
    }

    /// `NCryptImportKey` of a peer's `BCRYPT_ECCPUBLIC_BLOB` into the PCP as an ephemeral key.
    /// The peer must be in the same provider as the private key (platforms.md [W7]).
    fn import_public(prov: &Provider, blob: &[u8]) -> Result<Self, Error> {
        let mut h = NCRYPT_KEY_HANDLE::default();
        // SAFETY: `blob` outlives the call; `h` is a valid out pointer.
        unsafe {
            NCryptImportKey(
                prov.0,
                None,
                BCRYPT_ECCPUBLIC_BLOB,
                None,
                &mut h,
                blob,
                NCRYPT_SILENT_FLAG,
            )
        }
        .map_err(temporary)?;
        Ok(Self(h))
    }

    /// `NCryptSetProperty` before finalization.
    fn set_property(&self, property: PCWSTR, value: &[u8]) -> Result<(), Error> {
        // SAFETY: valid key handle; the property name is a constant and `value` outlives the call.
        unsafe { NCryptSetProperty(self.0.into(), property, value, NCRYPT_SILENT_FLAG) }
            .map_err(temporary)
    }

    /// `NCryptFinalizeKey` with `NCRYPT_SILENT_FLAG`: the TPM generates the key here.
    fn finalize(&self) -> Result<(), Error> {
        // SAFETY: valid key handle.
        unsafe { NCryptFinalizeKey(self.0, NCRYPT_SILENT_FLAG) }.map_err(refused_or_temporary)
    }

    /// `NCryptExportKey`, size query first. Wiped on drop in case a blob ever holds private
    /// material (an `OpaqueKeyBlob` holds the private area wrapped by this TPM's storage key).
    fn export(&self, blob_type: PCWSTR) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut size = 0u32;
        // SAFETY: valid key handle; a size query with no output buffer.
        unsafe {
            NCryptExportKey(
                self.0,
                None,
                blob_type,
                None,
                None,
                &mut size,
                NCRYPT_SILENT_FLAG,
            )
        }
        .map_err(temporary)?;
        let mut buf = Zeroizing::new(vec![0u8; size as usize]);
        // SAFETY: `buf` is valid for writes of its length, which the API receives with it.
        unsafe {
            NCryptExportKey(
                self.0,
                None,
                blob_type,
                None,
                Some(&mut buf[..]),
                &mut size,
                NCRYPT_SILENT_FLAG,
            )
        }
        .map_err(temporary)?;
        buf.truncate(size as usize);
        Ok(buf)
    }

    /// The key's public point from `BCRYPT_ECCPUBLIC_BLOB`, and the blob's magic.
    fn public(&self) -> Result<(u32, [u8; 65]), Error> {
        let blob = self.export(BCRYPT_ECCPUBLIC_BLOB)?;
        blobs::parse_ecc_public_blob(&blob).ok_or(Error::ChipUnavailable)
    }

    /// `NCryptSignHash` of a digest without padding information (ECDSA), size query first.
    fn sign_hash(&self, digest: &[u8; 32]) -> Result<Vec<u8>, Error> {
        let mut size = 0u32;
        // SAFETY: valid key handle; `digest` outlives the call; a size query with no output.
        unsafe { NCryptSignHash(self.0, None, digest, None, &mut size, NCRYPT_SILENT_FLAG) }
            .map_err(temporary)?;
        let mut sig = vec![0u8; size as usize];
        // SAFETY: as above; `sig` is valid for writes of its length.
        unsafe {
            NCryptSignHash(
                self.0,
                None,
                digest,
                Some(&mut sig),
                &mut size,
                NCRYPT_SILENT_FLAG,
            )
        }
        .map_err(temporary)?;
        sig.truncate(size as usize);
        Ok(sig)
    }

    /// `NCryptDeleteKey`, which "deletes the key and frees the handle"; if it fails the handle
    /// stays open and `Drop` frees it (Microsoft Learn, NCryptDeleteKey).
    fn delete(mut self) -> Result<(), ::windows::core::Error> {
        // SAFETY: valid key handle; on success the call frees it and it is cleared below, so
        // `Drop` does not free it again.
        let r = unsafe { NCryptDeleteKey(self.0, NCRYPT_SILENT_FLAG.0) };
        if r.is_ok() {
            self.0 = NCRYPT_KEY_HANDLE(0);
        }
        r
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        if self.0.0 != 0 {
            // SAFETY: the handle is valid and not yet freed.
            let _ = unsafe { NCryptFreeObject(self.0.into()) };
        }
    }
}

/// An agreed-secret handle from `NCryptSecretAgreement`.
struct Agreed(NCRYPT_SECRET_HANDLE);

impl Agreed {
    /// `NCryptSecretAgreement`. Both keys must come from the same provider (Microsoft Learn).
    fn new(private: &Key, peer: &Key) -> Result<Self, Error> {
        let mut h = NCRYPT_SECRET_HANDLE::default();
        // SAFETY: valid key handles; `h` is a valid out pointer.
        unsafe { NCryptSecretAgreement(private.0, peer.0, &mut h, NCRYPT_SILENT_FLAG) }
            .map_err(temporary)?;
        Ok(Self(h))
    }

    /// `NCryptDeriveKey(BCRYPT_KDF_RAW_SECRET)` ("TRUNCATE"), size query first: the raw shared
    /// secret, which Microsoft documents as little-endian (platforms.md [W1]) [unverified].
    fn raw_secret(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut size = 0u32;
        // SAFETY: valid secret handle; a size query with no output buffer.
        unsafe { NCryptDeriveKey(self.0, BCRYPT_KDF_RAW_SECRET, None, None, &mut size, 0) }
            .map_err(temporary)?;
        let mut out = Zeroizing::new(vec![0u8; size as usize]);
        // SAFETY: `out` is valid for writes of its length, which the API receives with it.
        unsafe {
            NCryptDeriveKey(
                self.0,
                BCRYPT_KDF_RAW_SECRET,
                None,
                Some(&mut out[..]),
                &mut size,
                0,
            )
        }
        .map_err(temporary)?;
        out.truncate(size as usize);
        Ok(out)
    }
}

impl Drop for Agreed {
    fn drop(&mut self) {
        // SAFETY: the handle came from NCryptSecretAgreement, which says to free it with
        // NCryptFreeObject; it is freed once, here.
        let _ = unsafe { NCryptFreeObject(NCRYPT_HANDLE(self.0.0)) };
    }
}

/// A DWORD property value, little-endian as CNG reads it.
fn dword(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

/// Creates and finalizes one persisted key (07 section 3.1, Windows table): Export Policy 0,
/// the role's key usage, no PIN and no UI policy (neither property is set). `curve`, for the
/// generic `ECDH` algorithm, is set first and must be accepted.
///
/// As in the spike, a refused Export Policy or Key Usage does not abandon the key: the PCP's
/// defaults are non-exportable and the algorithm's usage [unverified], and what makes the key
/// non-exportable is the TPM's fixedTPM, which [`Pcp::create`] checks after finalizing.
fn new_key(
    prov: &Provider,
    name: &[u16],
    algorithm: PCWSTR,
    curve: Option<&str>,
    usage: u32,
) -> Result<Key, Error> {
    let key = Key::create(prov, algorithm, name)?;
    if let Some(curve) = curve {
        // A string property is UTF-16LE with its terminating NUL.
        let value: Vec<u8> = curve
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        key.set_property(NCRYPT_ECC_CURVE_NAME_PROPERTY, &value)?;
    }
    let _ = key.set_property(NCRYPT_EXPORT_POLICY_PROPERTY, &dword(0));
    let _ = key.set_property(NCRYPT_KEY_USAGE_PROPERTY, &dword(usage));
    key.finalize()?;
    Ok(key)
}

/// `DK_sig` is `ECDSA_P256`; `DK_enc` is `ECDH_P256`, or, if that fails, `ECDH` with
/// `ECCCurveName` = `nistP256` (the value of `BCRYPT_ECC_CURVE_NISTP256`), as spike step 2 does.
/// A failed attempt was never finalized, so no key of that name was made.
fn create_key(prov: &Provider, name: &[u16], role: KeyRole) -> Result<Key, Error> {
    match role {
        KeyRole::Signing => new_key(
            prov,
            name,
            NCRYPT_ECDSA_P256_ALGORITHM,
            None,
            NCRYPT_ALLOW_SIGNING_FLAG,
        ),
        KeyRole::Encryption | KeyRole::LocalUnlock | KeyRole::QuickUnlock => new_key(
            prov,
            name,
            NCRYPT_ECDH_P256_ALGORITHM,
            None,
            NCRYPT_ALLOW_KEY_AGREEMENT_FLAG,
        )
        .or_else(|_| {
            new_key(
                prov,
                name,
                NCRYPT_ECDH_ALGORITHM,
                Some("nistP256"),
                NCRYPT_ALLOW_KEY_AGREEMENT_FLAG,
            )
        }),
    }
}

/// The check of 07 section 3.1 after finalizing: the `TPMT_PUBLIC` in the key's
/// `OpaqueKeyBlob` matches the exported public key and has fixedTPM and sensitiveDataOrigin.
/// Returns the exported public key.
fn checked_public(key: &Key) -> Result<[u8; 65], Error> {
    let (_, public) = key.public()?;
    let opaque = key.export(BCRYPT_OPAQUE_KEY_BLOB)?;
    // A key that fails the check is not what 07 section 3.1 requires: [`Error::Malformed`],
    // which [`probe`] reads as "no usable chip".
    let attributes = blobs::check_opaque_blob(&opaque, &public).ok_or(Error::Malformed)?;
    // TODO(07 section 3.1): the client records whether noDA is set (02 section 3.12) and, if
    // manual tests W1 and W6 show keys without noDA refused during lockout, sets
    // NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY before NCryptFinalizeKey [unverified that the PCP
    // accepts it]. `Backend::create` has no way to report the bit yet.
    let _no_da = attributes & blobs::ATTR_NO_DA != 0;
    Ok(public)
}

/// Probes the PCP (07 section 3.1): one `DK_sig` and one `DK_enc` probe key, named
/// `arg-probe-<random hex>-<sig|enc>`, are created exactly as device keys are, checked, and
/// deleted. A provider that cannot be opened, an algorithm the provider refuses, or a key that
/// fails the `OpaqueKeyBlob` check means no usable chip; any other failure is temporary. Which
/// codes Windows returns for each case is [unverified] until manual test W1. A probe key whose
/// deletion fails is left behind under its probe name.
pub(super) fn probe() -> Probe {
    let Ok(id) = Id::random() else {
        return Probe::Temporary;
    };
    if Provider::open().is_err() {
        return Probe::NoChip;
    }
    for (role, suffix) in [(KeyRole::Signing, "sig"), (KeyRole::Encryption, "enc")] {
        match Pcp.create(&format!("arg-probe-{id}-{suffix}"), role) {
            Ok((reference, _)) => {
                let _ = Pcp.delete(&reference);
            }
            Err(Error::Malformed) => return Probe::NoChip,
            Err(_) => return Probe::Temporary,
        }
    }
    Probe::Usable
}

/// Device keys in the PCP. The reference is the key name's UTF-8 bytes.
pub(super) struct Pcp;

impl Backend for Pcp {
    fn storage(&self) -> KeyStorage {
        KeyStorage::Pcp
    }

    fn create(&self, name: &str, role: KeyRole) -> Result<(Vec<u8>, [u8; 65]), Error> {
        let wide = wide_name(name)?;
        let prov = Provider::open()?;
        let key = create_key(&prov, &wide, role)?;
        match checked_public(&key) {
            Ok(public) => Ok((name.as_bytes().to_vec(), public)),
            Err(e) => {
                // 07 section 3.1: a key that fails the check is deleted. Only a key this call
                // finalized is deleted, never one that already had the name.
                let _ = key.delete();
                Err(e)
            }
        }
    }

    fn sign(&self, reference: &[u8], label: SigLabel, m: &[u8]) -> Result<RawSignature, Error> {
        let name = reference_name(reference)?;
        let prov = Provider::open()?;
        let key = Key::open(&prov, &name)?;
        let sig = key.sign_hash(&arg_crypto::ecdsa::chip_digest(label, m))?;
        // CNG documents r || s for ECDSA: 64 bytes for P-256 [unverified on the PCP].
        if sig.len() != 64 {
            return Err(Error::ChipUnavailable);
        }
        Ok(RawSignature {
            r: sig[..32].to_vec(),
            s: sig[32..].to_vec(),
        })
    }

    fn ecdh_z(&self, reference: &[u8], peer: &[u8; 65]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let name = reference_name(reference)?;
        let prov = Provider::open()?;
        let key = Key::open(&prov, &name)?;
        // The peer is imported with the key's own export magic, as spike step 2 does: a key made
        // as generic `ECDH` may export `BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC`. If the PCP refuses that
        // form, the P-256 magic is tried.
        let (magic, _) = key.public()?;
        let peer_key = match Key::import_public(&prov, &blobs::ecc_public_blob(magic, peer)) {
            Err(_) if magic != BCRYPT_ECDH_PUBLIC_P256_MAGIC => Key::import_public(
                &prov,
                &blobs::ecc_public_blob(BCRYPT_ECDH_PUBLIC_P256_MAGIC, peer),
            )?,
            r => r?,
        };
        let mut z = Agreed::new(&key, &peer_key)?.raw_secret()?;
        // Little-endian, and possibly shorter than 32 bytes when x has leading zero bytes
        // [unverified]: reversed here, left-padded by `Platform::ecdh_z`.
        if z.len() > 32 {
            return Err(Error::ChipUnavailable);
        }
        z.reverse();
        Ok(z)
    }

    fn delete(&self, reference: &[u8]) -> Result<(), Error> {
        let name = reference_name(reference)?;
        let prov = Provider::open()?;
        let key = match Key::open(&prov, &name) {
            Ok(key) => key,
            // Already gone (07 section 3.13).
            Err(Error::KeyUnavailable) => return Ok(()),
            Err(e) => return Err(e),
        };
        key.delete().or_else(|e| {
            if e.code() == NTE_BAD_KEYSET {
                Ok(())
            } else {
                Err(Error::ChipUnavailable)
            }
        })
    }
}
