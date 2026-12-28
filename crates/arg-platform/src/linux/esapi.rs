//! TPM 2.0 keys through ESAPI (`tss-esapi =7.7.0`) over `/dev/tpmrm0` (`0x0003`, 07 sections
//! 3.1 to 3.4, 3.13 and 3.18). Ported from the M0 spike: templates, SRK, salted sessions, create,
//! load, sign and ECDH from spikes/linux-tpm/src/linux/tpm.rs, their use from
//! src/linux/steps.rs, and the response-code tests from src/rc.rs. Unlike the spike, `DK_sig`
//! and `DK_enc` have an empty authValue (07 section 3.1): with `noDA` set it protected nothing
//! (spike finding 4).
//!
//! Every operation opens its own connection, re-creates the SRK, checks its name against the
//! pinned one, starts one HMAC session salted to it, loads the key under it, uses it, and flushes
//! the key, the session and the SRK on every path ([`Tpm`]'s `Drop`; tss-esapi's `Context` also
//! flushes what it still tracks when it is dropped). Nothing stays loaded between operations.
//! Through `/dev/tpmrm0` the kernel's resource manager would flush it anyway when the connection
//! closes; swtpm in CI has no resource manager, keeps whatever a client leaves loaded, and holds
//! only three objects and three sessions (libtpms v0.10.3 `MAX_LOADED_OBJECTS`,
//! `MAX_LOADED_SESSIONS`; spike README). An operation needs two objects and one session.
//!
//! The reference is not secret: the private part is encrypted by the TPM under the SRK, and only
//! this TPM, with its storage seed unchanged, loads it (fixedTPM, fixedParent).

use std::str::FromStr;

use arg_crypto::label::SigLabel;
use arg_proto::{Bytes, Decode, Encode, Reader};
use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::{CapabilityType, PropertyTag, SessionType, Tss2ResponseCode};
use tss_esapi::handles::{KeyHandle, SessionHandle};
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{
    Auth, CapabilityData, Digest, EccParameter, EccPoint, EccScheme, HashScheme, HashcheckTicket,
    KeyDerivationFunctionScheme, KeyedHashScheme, Private, Public, PublicBuilder,
    PublicEccParametersBuilder, PublicKeyedHashParameters, SensitiveData, Signature,
    SignatureScheme, SymmetricDefinition, SymmetricDefinitionObject,
};
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::{Context, TctiNameConf};
use zeroize::Zeroizing;

use arg_crypto::Secret;

use crate::{Backend, DaSettings, Error, KeyRole, KeyStorage, Probe, RawSignature, TpmSealed};

/// The TCTI, named in full: tss-esapi's default device TCTI is the raw `/dev/tpm0`, without the
/// kernel's resource manager (07 section 3.1; spike finding 8).
const TCTI: &str = "device:/dev/tpmrm0";

/// A TPM name with nameAlg SHA-256: `0x000B || SHA-256(TPMT_PUBLIC)` (07 section 2).
const NAME_LEN: usize = 34;
/// TPM_ALG_SHA256, the first two bytes of such a name.
const NAME_ALG_SHA256: [u8; 2] = [0x00, 0x0B];

/// TPM_CC_ECDH_ZGen (tss2_tpm2_types.h; spikes/linux-tpm/src/linux/steps.rs).
const CC_ECDH_ZGEN: u16 = 0x0154;

// TPM_RC format-one fields and the one code that proves loss (TPM 2.0 Part 2, "TPM_RC"; the bit
// layout as spikes/linux-tpm/src/rc.rs decodes it, from tss2_common.h and tss2_tpm2_types.h).
/// Bit 7: format-one response code.
const RC_FMT1: u32 = 0x080;
/// Bit 6 of a format-one code: the error refers to a command parameter.
const RC_P: u32 = 0x040;
/// TPM_RC_INTEGRITY (format one, error number 0x1F), without its parameter number.
const TPM_RC_INTEGRITY: u32 = 0x09F;
/// TPM_RC_AUTH_FAIL (format one, 0x0E): the authorization HMAC failed, which counts.
const TPM_RC_AUTH_FAIL: u32 = 0x08E;
/// TPM_RC_BAD_AUTH (format one, 0x22).
const TPM_RC_BAD_AUTH: u32 = 0x0A2;
/// TPM_RC_LOCKOUT (a warning, format zero).
const TPM_RC_LOCKOUT: u32 = 0x921;

/// The TCTI to open. The production value is fixed. With the `swtpm-tests` feature (CI only,
/// see Cargo.toml) the environment variable `TCTI`, which scripts/ci/with-swtpm.sh sets, may name
/// another one; a release build has no such override, so nothing in the environment can send
/// device keys to a software TPM.
fn tcti() -> Result<TctiNameConf, Error> {
    #[cfg(feature = "swtpm-tests")]
    {
        if let Ok(conf) = std::env::var("TCTI") {
            return TctiNameConf::from_str(&conf).map_err(|_| Error::ChipUnavailable);
        }
    }
    TctiNameConf::from_str(TCTI).map_err(|_| Error::ChipUnavailable)
}

/// Opens the TCTI and initializes ESAPI. A missing `/dev/tpmrm0` or a permission error (user not
/// in group `tss`) is [`Error::ChipUnavailable`] (07 section 3.18).
pub(super) fn connect() -> Result<Context, Error> {
    Context::new(tcti()?).map_err(|_| Error::ChipUnavailable)
}

/// Probes the TPM (07 sections 3.1 and 3.11). No usable chip: `/dev/tpmrm0` is missing or this
/// user may not open it (not in group `tss`, or a Flatpak or Snap sandbox; platforms.md section
/// 5.2), or the TPM does not implement TPM2_ECDH_ZGen (spike step 1). Sign is a mandatory command.
/// Any other failure is temporary.
pub(super) fn probe() -> Probe {
    #[cfg(feature = "swtpm-tests")]
    let overridden = std::env::var_os("TCTI").is_some();
    #[cfg(not(feature = "swtpm-tests"))]
    let overridden = false;
    if !overridden
        && let Err(e) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tpmrm0")
    {
        return match e.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied => Probe::NoChip,
            _ => Probe::Temporary,
        };
    }
    let Ok(mut tpm) = Tpm::open(None) else {
        return Probe::Temporary;
    };
    let caps = tpm.ctx.execute_without_session(|c| {
        c.get_capability(CapabilityType::Command, u32::from(CC_ECDH_ZGEN), 1)
    });
    match caps {
        Ok((CapabilityData::Commands(list), _)) if list.find(CC_ECDH_ZGEN).is_some() => {
            Probe::Usable
        }
        Ok(_) => Probe::NoChip,
        Err(_) => Probe::Temporary,
    }
}

// ---------------------------------------------------------------------------------------------
// Templates (07 section 3.1, table "Linux (0x0003)"; spikes/linux-tpm/src/linux/tpm.rs)
// ---------------------------------------------------------------------------------------------

fn built<T>(r: tss_esapi::Result<T>) -> Result<T, Error> {
    r.map_err(|_| Error::ChipUnavailable)
}

/// The SRK: TPM2_CreatePrimary in the owner hierarchy; ECC NIST P-256, nameAlg SHA-256,
/// AES-128-CFB, empty `unique`; fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA,
/// restricted, decrypt, all other attributes clear. The same template gives the same SRK until
/// the TPM is cleared, so its name identifies the storage seed. Whether it equals the TCG
/// provisioning SRK byte for byte is [unverified] (07 section 3.1).
fn srk_template() -> Result<Public, Error> {
    let attributes = built(
        ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_no_da(true)
            .with_restricted(true)
            .with_decrypt(true)
            .build(),
    )?;
    let parameters = built(
        PublicEccParametersBuilder::new_restricted_decryption_key(
            SymmetricDefinitionObject::AES_128_CFB,
            EccCurve::NistP256,
        )
        .build(),
    )?;
    built(
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_ecc_parameters(parameters)
            .with_ecc_unique_identifier(EccPoint::default())
            .build(),
    )
}

/// `DK_sig` or `DK_enc`: TPM2_Create under the SRK; ECC P-256, nameAlg SHA-256; fixedTPM,
/// fixedParent, sensitiveDataOrigin, userWithAuth, noDA, and `sign` (scheme ECDSA/SHA-256) or
/// `decrypt` (scheme ECDH/SHA-256, symmetric NULL, KDF NULL), all other attributes clear.
/// `noDA` keeps them usable while the TPM is in dictionary-attack lockout (spike finding 4).
fn key_template(role: KeyRole) -> Result<Public, Error> {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_no_da(true);
    let (attributes, parameters) = match role {
        KeyRole::Signing => (
            attributes.with_sign_encrypt(true),
            PublicEccParametersBuilder::new_unrestricted_signing_key(
                EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
                EccCurve::NistP256,
            ),
        ),
        KeyRole::Encryption | KeyRole::LocalUnlock | KeyRole::QuickUnlock => (
            attributes.with_decrypt(true),
            PublicEccParametersBuilder::new()
                .with_ecc_scheme(EccScheme::EcDh(HashScheme::new(HashingAlgorithm::Sha256)))
                .with_curve(EccCurve::NistP256)
                .with_is_signing_key(false)
                .with_is_decryption_key(true)
                .with_restricted(false)
                .with_symmetric(SymmetricDefinitionObject::Null)
                .with_key_derivation_function_scheme(KeyDerivationFunctionScheme::Null),
        ),
    };
    built(
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(built(attributes.build())?)
            .with_ecc_parameters(built(parameters.build())?)
            .with_ecc_unique_identifier(EccPoint::default())
            .build(),
    )
}

/// True if `public` is an unrestricted ECC P-256 key for `role` alone: `sign` without `decrypt`
/// for `DK_sig`, the reverse for `DK_enc`.
fn has_role(public: &Public, role: KeyRole) -> bool {
    let Public::Ecc { parameters, .. } = public else {
        return false;
    };
    let a = public.object_attributes();
    let (sign, decrypt) = match role {
        KeyRole::Signing => (true, false),
        KeyRole::Encryption | KeyRole::LocalUnlock | KeyRole::QuickUnlock => (false, true),
    };
    parameters.ecc_curve() == EccCurve::NistP256
        && !a.restricted()
        && a.sign_encrypt() == sign
        && a.decrypt() == decrypt
}

/// The 65-byte SEC1 point of an ECC public area, coordinates left-padded to 32 bytes (07 section
/// 3.1, rule 2). The caller validates it (`Platform::create`).
fn ecc_point(public: &Public) -> Result<[u8; 65], Error> {
    let Public::Ecc { unique, .. } = public else {
        return Err(Error::ChipUnavailable);
    };
    let x = arg_crypto::keys::be_to_32(unique.x().value()).map_err(|_| Error::ChipUnavailable)?;
    let y = arg_crypto::keys::be_to_32(unique.y().value()).map_err(|_| Error::ChipUnavailable)?;
    let mut point = [0u8; 65];
    point[0] = 0x04;
    point[1..33].copy_from_slice(&x);
    point[33..].copy_from_slice(&y);
    Ok(point)
}

// ---------------------------------------------------------------------------------------------
// The key reference
// ---------------------------------------------------------------------------------------------

/// What the core stores for a TPM key: the SRK name pinned at creation, and the key's
/// `TPM2B_PUBLIC` and `TPM2B_PRIVATE` (07 section 3.1), never a TPM2_ContextSave blob, which
/// libtpms refuses after a TPM Reset (spike finding 7). Encoded per spec 00 section 4:
///
/// ```text
/// struct {
///     u16       format;      // 0x0001
///     bytes[34] srk_name;    // 0x000B || SHA-256(TPMT_PUBLIC of the SRK)
///     bytes<1024> public;    // content of TPM2B_PUBLIC: a marshalled TPMT_PUBLIC
///     bytes<1024> private;   // content of TPM2B_PRIVATE
/// } TpmKeyReference;
/// ```
///
/// Decoding is strict: another format, a name without the SHA-256 algorithm, an empty or
/// oversized part, or trailing bytes is [`Error::Malformed`]. A P-256 key's parts are about 90
/// and 110 bytes, so 1024 leaves room without accepting anything large.
#[derive(Clone, Debug, PartialEq, Eq)]
struct KeyReference {
    srk_name: [u8; NAME_LEN],
    public: Bytes<MAX_PART>,
    private: Bytes<MAX_PART>,
}

/// The reference format this code writes and reads.
const FORMAT: u16 = 0x0001;
/// Upper bound of each TPM part in the reference.
const MAX_PART: u32 = 1024;

impl Encode for KeyReference {
    fn encode(&self, out: &mut Vec<u8>) {
        FORMAT.encode(out);
        self.srk_name.encode(out);
        self.public.encode(out);
        self.private.encode(out);
    }
}

impl Decode for KeyReference {
    fn decode(r: &mut Reader<'_>) -> Result<Self, arg_proto::Error> {
        if u16::decode(r)? != FORMAT {
            return Err(arg_proto::Error::Malformed);
        }
        let srk_name = <[u8; NAME_LEN]>::decode(r)?;
        let public = Bytes::decode(r)?;
        let private = Bytes::decode(r)?;
        if srk_name[..2] != NAME_ALG_SHA256 || public.is_empty() || private.is_empty() {
            return Err(arg_proto::Error::Malformed);
        }
        Ok(Self {
            srk_name,
            public,
            private,
        })
    }
}

impl KeyReference {
    fn parse(reference: &[u8]) -> Result<Self, Error> {
        Self::from_bytes(reference).map_err(|_| Error::Malformed)
    }

    /// The public and private parts as tss-esapi takes them, after checking that the public
    /// part is exactly one TPMT_PUBLIC (tss-esapi's parser ignores bytes after it) of a key for
    /// `role`. A reference used for the wrong role is `Malformed`, as in spec 00 section 10.2;
    /// so are parts tss-esapi cannot parse.
    fn parts(&self, role: KeyRole) -> Result<(Public, Private), Error> {
        let public = Public::unmarshall(&self.public).map_err(|_| Error::Malformed)?;
        if public.marshall().map_err(|_| Error::Malformed)?[..] != self.public[..]
            || !has_role(&public, role)
        {
            return Err(Error::Malformed);
        }
        let private = Private::try_from(&self.private[..]).map_err(|_| Error::Malformed)?;
        Ok((public, private))
    }
}

// ---------------------------------------------------------------------------------------------
// Response codes (07 section 3.18)
// ---------------------------------------------------------------------------------------------

/// The TSS2_RC of a tss-esapi error, `None` for tss-esapi's own (wrapper) errors.
fn response_code(e: &tss_esapi::Error) -> Option<u32> {
    match e {
        tss_esapi::Error::Tss2Error(Tss2ResponseCode::FormatZero(f)) => Some(f.0),
        tss_esapi::Error::Tss2Error(Tss2ResponseCode::FormatOne(f)) => Some(f.0),
        _ => None,
    }
}

/// True if the TPM itself refused a command parameter with TPM_RC_INTEGRITY. "The TPM itself" is
/// TSS layer 0, or layer 12, a TPM code relayed by a user-space resource manager; codes from
/// ESAPI, the SAPI, the marshalling layer or the TCTI are not the TPM's (bits 23..16 of a
/// TSS2_RC; spikes/linux-tpm/src/rc.rs, `from_tpm`, `tpm_base`, `is_tpm_parameter_error`).
fn is_integrity_failure(rc: u32) -> bool {
    let layer = (rc >> 16) & 0xff;
    let code = rc & 0xffff;
    rc >> 24 == 0
        && matches!(layer, 0 | 12)
        && code & RC_FMT1 != 0
        && code & RC_P != 0
        && RC_FMT1 | (code & 0x3f) == TPM_RC_INTEGRITY
}

/// The class of a failed TPM2_Load under the SRK whose name matched the pinned one (07 section
/// 3.18). Only TPM_RC_INTEGRITY on a parameter proves loss: the TPM checked `inPrivate`'s
/// integrity HMAC, keyed from its storage seed and bound to `inPublic`'s name, and it failed, so
/// these parts will never load here. TPM_RC_INTEGRITY is what a blob from another TPM or a
/// damaged private part gets (spike, reload `--expect other`). Every other code (warnings such as
/// TPM_RC_OBJECT_MEMORY or TPM_RC_RETRY, lockout, TCTI and ESAPI errors) is temporary (3.18,
/// rule 2), including other parameter errors, which 3.18 does not list.
/// The class of a failed TPM2_Unseal (07 section 3.5, Open, `tpm_sealed` step 4): a failed
/// authorization is [`Error::AuthFailed`], lockout [`Error::LockedOut`], an integrity failure a
/// lost result, anything else temporary.
fn unseal_failure(e: &tss_esapi::Error) -> Error {
    let Some(rc) = response_code(e) else {
        return Error::ChipUnavailable;
    };
    let layer = (rc >> 16) & 0xff;
    let code = rc & 0xffff;
    if rc >> 24 != 0 || !matches!(layer, 0 | 12) {
        return Error::ChipUnavailable;
    }
    if code & RC_FMT1 != 0 {
        match RC_FMT1 | (code & 0x3f) {
            TPM_RC_AUTH_FAIL | TPM_RC_BAD_AUTH => Error::AuthFailed,
            TPM_RC_INTEGRITY => Error::KeyUnavailable,
            _ => Error::ChipUnavailable,
        }
    } else if code == TPM_RC_LOCKOUT {
        Error::LockedOut
    } else {
        Error::ChipUnavailable
    }
}

/// One TPM property, read without caching (tss-esapi's `get_tpm_property` caches values, which
/// would hide the lockout counter's change; spikes/linux-tpm).
fn property(ctx: &mut Context, tag: PropertyTag) -> Result<u32, Error> {
    let (data, _) = ctx
        .execute_without_session(|c| c.get_capability(CapabilityType::TpmProperties, tag.into(), 1))
        .map_err(|_| Error::ChipUnavailable)?;
    match data {
        CapabilityData::TpmProperties(list) => list
            .find(tag)
            .map(|p| p.value())
            .ok_or(Error::ChipUnavailable),
        _ => Err(Error::ChipUnavailable),
    }
}

/// The dictionary-attack properties (07 section 3.5, Open, `tpm_sealed` step 3).
fn read_da(ctx: &mut Context) -> Result<DaSettings, Error> {
    Ok(DaSettings {
        permanent: property(ctx, PropertyTag::Permanent)?,
        lockout_counter: property(ctx, PropertyTag::LockoutCounter)?,
        max_auth_fail: property(ctx, PropertyTag::MaxAuthFail)?,
        lockout_interval: property(ctx, PropertyTag::LockoutInterval)?,
    })
}

/// The local-unlock sealed data object (07 section 3.5, Create): KeyedHash, scheme NULL,
/// nameAlg SHA-256; fixedTPM, fixedParent and userWithAuth set; noDA, sensitiveDataOrigin and
/// adminWithPolicy clear, so dictionary-attack protection is on and the caller supplies `LUK`.
fn sealed_template() -> Result<Public, Error> {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_user_with_auth(true)
        .with_no_da(false);
    built(
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::KeyedHash)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(built(attributes.build())?)
            .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
            .with_keyed_hash_unique_identifier(Digest::default())
            .build(),
    )
}

fn load_failure(e: &tss_esapi::Error) -> Error {
    if response_code(e).is_some_and(is_integrity_failure) {
        Error::KeyUnavailable
    } else {
        Error::ChipUnavailable
    }
}

// ---------------------------------------------------------------------------------------------
// One connection: SRK, salted session, at most one loaded key
// ---------------------------------------------------------------------------------------------

/// An open TPM connection with the SRK, its name, the salted session and the loaded key. Dropping
/// it flushes the key, the session and the SRK, on every path.
struct Tpm {
    ctx: Context,
    srk: KeyHandle,
    srk_name: [u8; NAME_LEN],
    session: Option<AuthSession>,
    key: Option<KeyHandle>,
}

impl Drop for Tpm {
    fn drop(&mut self) {
        // Errors are ignored: tss-esapi's Context retries what it still tracks when it is
        // dropped right after this, and /dev/tpmrm0 flushes everything when it closes.
        if let Some(key) = self.key.take() {
            let _ = self.ctx.flush_context(key.into());
        }
        if let Some(session) = self.session.take() {
            let _ = self.ctx.flush_context(SessionHandle::from(session).into());
        }
        let _ = self.ctx.flush_context(self.srk.into());
    }
}

impl Tpm {
    /// Connects and re-creates the SRK (07 section 3.3, step 2). With `pinned`, the SRK's name
    /// must equal it, or the TPM was cleared (or is another TPM) and the key is gone:
    /// [`Error::KeyUnavailable`] (3.12, 3.18). The check comes before the session is salted to
    /// the SRK, so an interposer cannot substitute the salt key (3.4, step 2).
    ///
    /// TPM2_CreatePrimary assumes an empty owner authorization; it runs in tss-esapi's null-auth
    /// HMAC session, as in the spike. A machine whose owner hierarchy has a password cannot
    /// create the SRK: `ChipUnavailable`, so `detect` falls back to tier C.
    fn open(pinned: Option<&[u8; NAME_LEN]>) -> Result<Self, Error> {
        let template = srk_template()?;
        let mut ctx = connect()?;
        let created = ctx
            .execute_with_nullauth_session(|c| {
                c.create_primary(Hierarchy::Owner, template, None, None, None, None)
            })
            .map_err(|_: tss_esapi::Error| Error::ChipUnavailable)?;
        let srk = created.key_handle;
        let mut tpm = Tpm {
            ctx,
            srk,
            srk_name: [0; NAME_LEN],
            session: None,
            key: None,
        };
        tpm.srk_name = srk_name(&mut tpm.ctx, srk, &created.out_public)?;
        if pinned.is_some_and(|p| *p != tpm.srk_name) {
            return Err(Error::KeyUnavailable);
        }
        tpm.session = Some(salted_session(&mut tpm.ctx, srk)?);
        Ok(tpm)
    }

    /// TPM2_Create of a device key under the SRK, in the salted session.
    fn create(&mut self, template: Public) -> Result<(Public, Private), Error> {
        let (srk, session) = (self.srk, self.session);
        let created = self
            .ctx
            .execute_with_session(session, |c| c.create(srk, template, None, None, None, None))
            .map_err(|_| Error::ChipUnavailable)?;
        Ok((created.out_public, created.out_private))
    }

    /// TPM2_Load under the SRK, in the salted session. The key's authValue is empty, which is
    /// ESAPI's default for a new handle, so nothing is set afterwards.
    fn load(&mut self, public: Public, private: Private) -> Result<KeyHandle, Error> {
        let (srk, session) = (self.srk, self.session);
        let key = self
            .ctx
            .execute_with_session(session, |c| c.load(srk, private, public))
            .map_err(|e| load_failure(&e))?;
        self.key = Some(key);
        Ok(key)
    }
}

/// The SRK's name, `0x000B || SHA-256(TPMT_PUBLIC)` (07 section 2), computed here from the
/// public area TPM2_CreatePrimary returned, which is the area ESAPI keeps for the handle and
/// encrypts session salts to; then checked against the name ESAPI holds for the handle (the TPM's
/// `name` output). Computing it, rather than taking the TPM's word for it, ties the pinned name
/// to the salt key itself: a responder that sent the real SRK's name with a public key of its
/// own fails the pin check (07 section 3.4, step 2; spike finding 6). A mismatch between the two
/// names is an inconsistent response: [`Error::ChipUnavailable`].
fn srk_name(ctx: &mut Context, srk: KeyHandle, public: &Public) -> Result<[u8; NAME_LEN], Error> {
    let tpmt_public = public.marshall().map_err(|_| Error::ChipUnavailable)?;
    let mut name = [0u8; NAME_LEN];
    name[..2].copy_from_slice(&NAME_ALG_SHA256);
    name[2..].copy_from_slice(&arg_crypto::hash::h(&tpmt_public));
    let reported = ctx
        .tr_get_name(srk.into())
        .map_err(|_| Error::ChipUnavailable)?;
    if reported.value() != name {
        return Err(Error::ChipUnavailable);
    }
    Ok(name)
}

/// TPM2_StartAuthSession: an HMAC session salted to `srk` (ESAPI encrypts a random salt to the
/// SRK's public key, ECDH for an ECC SRK, so a bus observer does not learn the session key),
/// AES-128-CFB parameter encryption, SHA-256 (07 section 3.4, step 1). `decrypt` and `encrypt`
/// are set, with `continueSession`; ESAPI clears either flag for a command whose first parameter
/// is not a sized buffer and restores it afterwards (spike finding 9). TPM2_ECDH_ZGen's response
/// (Z) is the secret here, so `encrypt` is the flag that matters.
fn salted_session(ctx: &mut Context, srk: KeyHandle) -> Result<AuthSession, Error> {
    let session = ctx
        .execute_without_session(|c| {
            c.start_auth_session(
                Some(srk),
                None,
                None,
                SessionType::Hmac,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
        })
        .map_err(|_| Error::ChipUnavailable)?
        .ok_or(Error::ChipUnavailable)?;
    let (attributes, mask) = SessionAttributesBuilder::new()
        .with_decrypt(true)
        .with_encrypt(true)
        .with_continue_session(true)
        .build();
    if ctx
        .tr_sess_set_attributes(session, attributes, mask)
        .is_err()
    {
        let _ = ctx.flush_context(SessionHandle::from(session).into());
        return Err(Error::ChipUnavailable);
    }
    Ok(session)
}

/// The NULL hash-check ticket TPM2_Sign takes for an unrestricted key.
fn null_ticket() -> Result<HashcheckTicket, Error> {
    use tss_esapi::constants::tss::{TPM2_RH_NULL, TPM2_ST_HASHCHECK};
    use tss_esapi::tss2_esys::TPMT_TK_HASHCHECK;
    HashcheckTicket::try_from(TPMT_TK_HASHCHECK {
        tag: TPM2_ST_HASHCHECK,
        hierarchy: TPM2_RH_NULL,
        digest: Default::default(),
    })
    .map_err(|_| Error::ChipUnavailable)
}

// ---------------------------------------------------------------------------------------------
// The backend
// ---------------------------------------------------------------------------------------------

/// Device keys in the TPM. Holds nothing: each call connects anew (see the module comment).
pub(crate) struct Esapi;

impl Esapi {
    /// Opens the TPM with the reference's pinned SRK name checked, and loads the key.
    fn load(reference: &[u8], role: KeyRole) -> Result<(Tpm, KeyHandle), Error> {
        let reference = KeyReference::parse(reference)?;
        let (public, private) = reference.parts(role)?;
        let mut tpm = Tpm::open(Some(&reference.srk_name))?;
        let key = tpm.load(public, private)?;
        Ok((tpm, key))
    }
}

impl Backend for Esapi {
    fn storage(&self) -> KeyStorage {
        KeyStorage::Esapi
    }

    fn create(&self, _name: &str, role: KeyRole) -> Result<(Vec<u8>, [u8; 65]), Error> {
        // TPM keys have no name in the TPM; the core names the files that hold the reference.
        let template = key_template(role)?;
        let mut tpm = Tpm::open(None)?;
        let (public, private) = tpm.create(template)?;
        if !has_role(&public, role) {
            return Err(Error::ChipUnavailable);
        }
        let point = ecc_point(&public)?;
        let reference = KeyReference {
            srk_name: tpm.srk_name,
            public: Bytes::new(public.marshall().map_err(|_| Error::ChipUnavailable)?)
                .map_err(|_| Error::ChipUnavailable)?,
            private: Bytes::new(private.value().to_vec()).map_err(|_| Error::ChipUnavailable)?,
        };
        Ok((reference.to_bytes(), point))
    }

    fn sign(&self, reference: &[u8], label: SigLabel, m: &[u8]) -> Result<RawSignature, Error> {
        let digest = Digest::try_from(arg_crypto::ecdsa::chip_digest(label, m).to_vec())
            .map_err(|_| Error::ChipUnavailable)?;
        let ticket = null_ticket()?;
        let (mut tpm, key) = Self::load(reference, KeyRole::Signing)?;
        let session = tpm.session;
        // inScheme NULL: the key's own scheme, ECDSA with SHA-256, applies (07 section 3.2.1).
        let signature = tpm
            .ctx
            .execute_with_session(session, |c| {
                c.sign(key, digest, SignatureScheme::Null, ticket)
            })
            .map_err(|_| Error::ChipUnavailable)?;
        match signature {
            // r and s as the TPM sent them; Platform pads them and rejects more than 32 bytes.
            Signature::EcDsa(s) => Ok(RawSignature {
                r: s.signature_r().value().to_vec(),
                s: s.signature_s().value().to_vec(),
            }),
            _ => Err(Error::ChipUnavailable),
        }
    }

    fn ecdh_z(&self, reference: &[u8], peer: &[u8; 65]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let x = EccParameter::try_from(&peer[1..33]).map_err(|_| Error::Malformed)?;
        let y = EccParameter::try_from(&peer[33..]).map_err(|_| Error::Malformed)?;
        let (mut tpm, key) = Self::load(reference, KeyRole::Encryption)?;
        let session = tpm.session;
        // TPM2_ECDH_ZGen in the salted session with `encrypt` set: Z crosses the bus encrypted
        // (07 section 3.4). Z is outPoint.x, big-endian; Platform left-pads it.
        let out = tpm
            .ctx
            .execute_with_session(session, |c| c.ecdh_z_gen(key, EccPoint::new(x, y)))
            .map_err(|_| Error::ChipUnavailable)?;
        Ok(Zeroizing::new(out.x().value().to_vec()))
    }

    fn seals(&self) -> bool {
        true
    }

    fn da_settings(&self) -> Result<DaSettings, Error> {
        read_da(&mut connect()?)
    }

    fn seal(&self, auth_value: &Secret<32>, data: &Secret<32>) -> Result<TpmSealed, Error> {
        let auth = Auth::try_from(auth_value.expose().to_vec()).map_err(|_| Error::Malformed)?;
        let sensitive =
            SensitiveData::try_from(data.expose().to_vec()).map_err(|_| Error::Malformed)?;
        let template = sealed_template()?;
        let mut tpm = Tpm::open(None)?;
        let (srk, session) = (tpm.srk, tpm.session);
        // TPM2_Create in the salted session: the authValue and LUK cross the bus encrypted (07
        // section 3.4).
        let created = tpm
            .ctx
            .execute_with_session(session, |c| {
                c.create(srk, template, Some(auth), Some(sensitive), None, None)
            })
            .map_err(|_| Error::ChipUnavailable)?;
        Ok(TpmSealed {
            parent_name: tpm.srk_name,
            sealed_public: Bytes::new(
                created
                    .out_public
                    .marshall()
                    .map_err(|_| Error::ChipUnavailable)?,
            )
            .map_err(|_| Error::ChipUnavailable)?,
            sealed_private: Bytes::new(created.out_private.value().to_vec())
                .map_err(|_| Error::ChipUnavailable)?,
        })
    }

    fn unseal(&self, sealed: &TpmSealed, auth_value: &Secret<32>) -> Result<Secret<32>, Error> {
        let public = Public::unmarshall(&sealed.sealed_public).map_err(|_| Error::Malformed)?;
        let private =
            Private::try_from(&sealed.sealed_private[..]).map_err(|_| Error::Malformed)?;
        let auth = Auth::try_from(auth_value.expose().to_vec()).map_err(|_| Error::Malformed)?;
        // Step 1's SRK name, then step 2.
        let mut tpm = Tpm::open(Some(&sealed.parent_name))?;
        let object = tpm.load(public, private)?;
        // Step 3: uncached, right before the guess.
        if read_da(&mut tpm.ctx)?.guard() {
            return Err(Error::LockedOut);
        }
        // Step 4: authorized by auth_value through the salted HMAC session, never a password
        // session; the response's LUK is encrypted.
        tpm.ctx
            .tr_set_auth(object.into(), auth)
            .map_err(|_| Error::ChipUnavailable)?;
        let session = tpm.session;
        let out = tpm
            .ctx
            .execute_with_session(session, |c| c.unseal(object.into()))
            .map_err(|e| unseal_failure(&e))?;
        let bytes: [u8; 32] = out.value().try_into().map_err(|_| Error::KeyUnavailable)?;
        Ok(Secret::new(bytes))
    }

    fn delete(&self, _reference: &[u8]) -> Result<(), Error> {
        // Nothing of the key is in the TPM: it exists only as the parts in its reference, and
        // deleting it is deleting the core's files (07 section 3.13). A copy of those files
        // still loads on this TPM until the TPM is cleared.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference() -> KeyReference {
        let mut srk_name = [7u8; NAME_LEN];
        srk_name[..2].copy_from_slice(&NAME_ALG_SHA256);
        KeyReference {
            srk_name,
            public: Bytes::new(vec![1; 88]).unwrap(),
            private: Bytes::new(vec![2; 110]).unwrap(),
        }
    }

    #[test]
    fn reference_round_trip_and_layout() {
        let r = reference();
        let bytes = r.to_bytes();
        assert_eq!(bytes.len(), 2 + 34 + 4 + 88 + 4 + 110);
        assert_eq!(&bytes[..4], &[0x00, 0x01, 0x00, 0x0B]);
        assert_eq!(KeyReference::parse(&bytes), Ok(r));
    }

    #[test]
    fn reference_decoding_is_strict() {
        let bytes = reference().to_bytes();
        let mut longer = bytes.clone();
        longer.push(0);
        let mut format = bytes.clone();
        format[1] = 2;
        let mut alg = bytes.clone();
        alg[3] = 0x0C;
        let mut oversized = bytes[..36].to_vec();
        oversized.extend_from_slice(&(MAX_PART + 1).to_be_bytes());
        oversized.extend_from_slice(&vec![1; MAX_PART as usize + 1]);
        oversized.extend_from_slice(&bytes[36 + 4 + 88..]);
        let empty_private = KeyReference {
            private: Bytes::new(Vec::new()).unwrap(),
            ..reference()
        }
        .to_bytes();
        for (what, b) in [
            ("trailing byte", longer),
            ("format", format),
            ("name algorithm", alg),
            ("oversized public", oversized),
            ("empty private", empty_private),
            ("truncated", bytes[..bytes.len() - 1].to_vec()),
            ("empty", Vec::new()),
        ] {
            assert_eq!(KeyReference::parse(&b), Err(Error::Malformed), "{what}");
        }
    }

    #[test]
    fn only_tpm_integrity_on_a_parameter_proves_loss() {
        // TPM_RC_INTEGRITY + TPM_RC_P + TPM_RC_1: TPM2_Load's inPrivate (spike src/rc.rs tests).
        assert!(is_integrity_failure(0x1DF));
        // The same code relayed by a user-space resource manager (layer 12).
        assert!(is_integrity_failure(0x000C_01DF));
        for rc in [
            0x09F,       // TPM_RC_INTEGRITY with no parameter, handle or session number
            0x99F,       // TPM_RC_INTEGRITY + TPM_RC_S + TPM_RC_1: session 1, not a parameter
            0x18B,       // TPM_RC_HANDLE (handle 1)
            0x1D5,       // TPM_RC_SIZE (parameter 1): not listed in 3.18
            0x902,       // TPM_RC_OBJECT_MEMORY, a warning
            0x921,       // TPM_RC_LOCKOUT
            0x922,       // TPM_RC_RETRY
            0x000A_000A, // TCTI layer, TSS2_BASE_RC_IO_ERROR
            0x0007_01DF, // ESAPI layer with TPM-looking low bits
            0x0100_01DF, // bits above the layer set
        ] {
            assert!(!is_integrity_failure(rc), "{rc:#x}");
        }
    }

    #[test]
    fn templates_have_the_spec_attributes() {
        // Bits from tss2_tpm2_types.h: fixedTPM 0x2, fixedParent 0x10, sensitiveDataOrigin 0x20,
        // userWithAuth 0x40, noDA 0x400, restricted 0x10000, decrypt 0x20000, sign 0x40000.
        let bits = |p: Public| p.object_attributes().0;
        assert_eq!(bits(srk_template().unwrap()), 0x0003_0472);
        assert_eq!(bits(key_template(KeyRole::Signing).unwrap()), 0x0004_0472);
        assert_eq!(
            bits(key_template(KeyRole::Encryption).unwrap()),
            0x0002_0472
        );
        assert!(has_role(
            &key_template(KeyRole::Signing).unwrap(),
            KeyRole::Signing
        ));
        assert!(!has_role(
            &key_template(KeyRole::Signing).unwrap(),
            KeyRole::Encryption
        ));
        assert!(has_role(
            &key_template(KeyRole::Encryption).unwrap(),
            KeyRole::Encryption
        ));
        assert!(!has_role(&srk_template().unwrap(), KeyRole::Encryption));
    }
}
