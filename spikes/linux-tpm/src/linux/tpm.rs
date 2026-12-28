//! Thin wrappers around tss-esapi 7.7.0: connection, templates, sessions, property reads, key
//! loading, and the attestation calls. Each turns a tss-esapi error into a [`TpmErr`] that
//! names the TPM command.

use std::str::FromStr;

use tss_esapi::abstraction::{AsymmetricAlgorithmSelection, ak, ek};
use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::{CapabilityType, PropertyTag, SessionType, StartupType};
use tss_esapi::handles::{AuthHandle, KeyHandle, PersistentTpmHandle, SessionHandle, TpmHandle};
use tss_esapi::interface_types::algorithm::{
    HashingAlgorithm, PublicAlgorithm, SignatureSchemeAlgorithm,
};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Attest, Auth, CapabilityData, Data, Digest, EccParameter, EccPoint, EccScheme, HashScheme,
    HashcheckTicket, KeyDerivationFunctionScheme, KeyedHashScheme, Name, Private, Public,
    PublicBuilder, PublicEccParametersBuilder, PublicKeyedHashParameters, SensitiveData, Signature,
    SignatureScheme, SymmetricDefinition, SymmetricDefinitionObject,
};
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::utils::TpmsContext;
use tss_esapi::{Context, TctiNameConf};
use zeroize::Zeroizing;

use super::TpmErr;
use crate::da::DaParams;

pub(crate) type R<T> = Result<T, TpmErr>;

fn map<T>(api: &str, r: tss_esapi::Result<T>) -> R<T> {
    r.map_err(|e| TpmErr::new(api, &e))
}

/// Opens the TCTI and initializes ESAPI.
pub(crate) fn connect(tcti: &str) -> R<Context> {
    let conf = map("TctiNameConf::from_str", TctiNameConf::from_str(tcti))?;
    map("Esys_Initialize (Context::new)", Context::new(conf))
}

/// TPM2_Startup(CLEAR). Only for simulators.
pub(crate) fn startup_clear(ctx: &mut Context) -> R<()> {
    map("TPM2_Startup(CLEAR)", ctx.startup(StartupType::Clear))
}

/// TPM2_Shutdown(CLEAR). Only for simulators.
pub(crate) fn shutdown_clear(ctx: &mut Context) -> R<()> {
    map(
        "TPM2_Shutdown(CLEAR)",
        ctx.execute_without_session(|c| c.shutdown(StartupType::Clear)),
    )
}

/// One TPM property, read without caching (tss-esapi's `get_tpm_property` caches values,
/// which would hide the lockout counter's change).
pub(crate) fn read_property(ctx: &mut Context, tag: PropertyTag) -> R<Option<u32>> {
    let (data, _) = map(
        "TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)",
        ctx.execute_without_session(|c| {
            c.get_capability(CapabilityType::TpmProperties, tag.into(), 1)
        }),
    )?;
    match data {
        CapabilityData::TpmProperties(list) => Ok(list.find(tag).map(|p| p.value())),
        _ => Err(TpmErr::local(
            "TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)",
            "unexpected capability data",
        )),
    }
}

/// A property that must be present.
pub(crate) fn require_property(ctx: &mut Context, tag: PropertyTag) -> R<u32> {
    read_property(ctx, tag)?.ok_or_else(|| {
        TpmErr::local(
            "TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)",
            format!("{tag:?} not reported"),
        )
    })
}

/// The dictionary-attack values (one GetCapability per property).
pub(crate) fn read_da(ctx: &mut Context) -> R<DaParams> {
    Ok(DaParams {
        max_tries: require_property(ctx, PropertyTag::MaxAuthFail)?,
        recovery_time_s: require_property(ctx, PropertyTag::LockoutInterval)?,
        lockout_recovery_s: require_property(ctx, PropertyTag::LockoutRecovery)?,
        permanent: require_property(ctx, PropertyTag::Permanent)?,
        failed_tries: require_property(ctx, PropertyTag::LockoutCounter)?,
    })
}

/// True if the TPM lists the command code in TPM_CAP_COMMANDS.
pub(crate) fn implements_command(ctx: &mut Context, code: u16) -> R<bool> {
    let (data, _) = map(
        "TPM2_GetCapability(TPM_CAP_COMMANDS)",
        ctx.execute_without_session(|c| {
            c.get_capability(CapabilityType::Command, u32::from(code), 1)
        }),
    )?;
    match data {
        CapabilityData::Commands(list) => Ok(list.find(code).is_some()),
        _ => Err(TpmErr::local(
            "TPM2_GetCapability(TPM_CAP_COMMANDS)",
            "unexpected capability data",
        )),
    }
}

/// Handles in a range (TPM_CAP_HANDLES), e.g. NV indices from 0x01C00000.
pub(crate) fn handles(ctx: &mut Context, start: u32, count: u32) -> R<Vec<u32>> {
    let (data, _) = map(
        "TPM2_GetCapability(TPM_CAP_HANDLES)",
        ctx.execute_without_session(|c| c.get_capability(CapabilityType::Handles, start, count)),
    )?;
    match data {
        CapabilityData::Handles(list) => Ok(list.into_inner().into_iter().map(u32::from).collect()),
        _ => Err(TpmErr::local(
            "TPM2_GetCapability(TPM_CAP_HANDLES)",
            "unexpected capability data",
        )),
    }
}

/// Object attributes builder error to TpmErr.
fn attrs(what: &str, b: ObjectAttributesBuilder) -> R<tss_esapi::attributes::ObjectAttributes> {
    map(what, b.build())
}

/// The storage root key template: ECC NIST P-256 restricted decryption key, AES-128-CFB,
/// fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, empty unique. Meant to
/// match the TCG "TPM 2.0 Provisioning Guidance" ECC SRK template [unverified; step 2 compares
/// the result with a persistent SRK at 0x81000001 if the machine has one].
pub(crate) fn srk_template() -> R<Public> {
    let a = attrs(
        "ObjectAttributesBuilder (SRK)",
        ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_no_da(true)
            .with_restricted(true)
            .with_decrypt(true),
    )?;
    let params = map(
        "PublicEccParametersBuilder (SRK)",
        PublicEccParametersBuilder::new_restricted_decryption_key(
            SymmetricDefinitionObject::AES_128_CFB,
            EccCurve::NistP256,
        )
        .build(),
    )?;
    map(
        "PublicBuilder (SRK)",
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(a)
            .with_ecc_parameters(params)
            .with_ecc_unique_identifier(EccPoint::default())
            .build(),
    )
}

/// DK_enc: ECC P-256 unrestricted decryption key with scheme ECDH, fixedTPM, fixedParent,
/// sensitiveDataOrigin, userWithAuth, noDA (spec 02 section 3.12: usable during lockout).
pub(crate) fn ecdh_template() -> R<Public> {
    let a = attrs(
        "ObjectAttributesBuilder (DK_enc)",
        ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_no_da(true)
            .with_decrypt(true),
    )?;
    let params = map(
        "PublicEccParametersBuilder (DK_enc)",
        PublicEccParametersBuilder::new()
            .with_ecc_scheme(EccScheme::EcDh(HashScheme::new(HashingAlgorithm::Sha256)))
            .with_curve(EccCurve::NistP256)
            .with_is_signing_key(false)
            .with_is_decryption_key(true)
            .with_restricted(false)
            .with_symmetric(SymmetricDefinitionObject::Null)
            .with_key_derivation_function_scheme(KeyDerivationFunctionScheme::Null)
            .build(),
    )?;
    map(
        "PublicBuilder (DK_enc)",
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(a)
            .with_ecc_parameters(params)
            .with_ecc_unique_identifier(EccPoint::default())
            .build(),
    )
}

/// DK_sig: ECC P-256 unrestricted signing key, scheme ECDSA-SHA256, same attributes as
/// DK_enc but `sign` instead of `decrypt`.
pub(crate) fn ecdsa_template() -> R<Public> {
    let a = attrs(
        "ObjectAttributesBuilder (DK_sig)",
        ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_no_da(true)
            .with_sign_encrypt(true),
    )?;
    let params = map(
        "PublicEccParametersBuilder (DK_sig)",
        PublicEccParametersBuilder::new_unrestricted_signing_key(
            EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
            EccCurve::NistP256,
        )
        .build(),
    )?;
    map(
        "PublicBuilder (DK_sig)",
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(a)
            .with_ecc_parameters(params)
            .with_ecc_unique_identifier(EccPoint::default())
            .build(),
    )
}

/// The local-unlock sealed data object: KeyedHash, scheme NULL, fixedTPM, fixedParent,
/// userWithAuth; noDA clear (dictionary-attack protection on); sensitiveDataOrigin clear (the
/// caller supplies LUK); no policy.
pub(crate) fn sealed_template() -> R<Public> {
    let a = attrs(
        "ObjectAttributesBuilder (sealed LUK)",
        ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_user_with_auth(true)
            .with_no_da(false),
    )?;
    map(
        "PublicBuilder (sealed LUK)",
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::KeyedHash)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(a)
            .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
            .with_keyed_hash_unique_identifier(Digest::default())
            .build(),
    )
}

/// TPM2_CreatePrimary of the SRK in the owner hierarchy (empty owner authorization assumed).
/// Returns the handle, the public area and the name.
pub(crate) fn create_srk(ctx: &mut Context) -> R<(KeyHandle, Public, Vec<u8>)> {
    let tpl = srk_template()?;
    let r = map(
        "TPM2_CreatePrimary(owner hierarchy, ECC P-256 SRK)",
        ctx.execute_with_nullauth_session(|c| {
            c.create_primary(Hierarchy::Owner, tpl, None, None, None, None)
        }),
    )?;
    let (public, name, _) = map(
        "TPM2_ReadPublic(SRK)",
        ctx.execute_without_session(|c| c.read_public(r.key_handle)),
    )?;
    Ok((r.key_handle, public, name.value().to_vec()))
}

/// Name of a persistent object, e.g. an SRK at 0x81000001 left by systemd or tpm2-tools.
pub(crate) fn persistent_name(ctx: &mut Context, handle: u32) -> R<Vec<u8>> {
    let tpm_handle = map("PersistentTpmHandle::new", PersistentTpmHandle::new(handle))?;
    let mut obj = map(
        "Esys_TR_FromTPMPublic (persistent handle)",
        ctx.execute_without_session(|c| c.tr_from_tpm_public(TpmHandle::Persistent(tpm_handle))),
    )?;
    let r = ctx.execute_without_session(|c| c.read_public(KeyHandle::from(obj)));
    let _ = ctx.tr_close(&mut obj);
    let (_, name, _) = map("TPM2_ReadPublic(persistent handle)", r)?;
    Ok(name.value().to_vec())
}

/// Starts an HMAC session salted to `tpm_key` (the SRK): ESAPI encrypts a random salt to the
/// SRK's public key (ECDH, for an ECC SRK), so the session key is unknown to anyone who only
/// watches the bus. Parameter encryption: AES-128-CFB; `decrypt` (first command parameter) and
/// `encrypt` (first response parameter) set, `continueSession` set.
pub(crate) fn salted_session(ctx: &mut Context, tpm_key: KeyHandle) -> R<AuthSession> {
    let s = map(
        "TPM2_StartAuthSession(HMAC, salted with SRK, AES-128-CFB, SHA-256)",
        ctx.execute_without_session(|c| {
            c.start_auth_session(
                Some(tpm_key),
                None,
                None,
                SessionType::Hmac,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
        }),
    )?
    .ok_or_else(|| TpmErr::local("TPM2_StartAuthSession", "no session returned"))?;
    let (a, mask) = SessionAttributesBuilder::new()
        .with_decrypt(true)
        .with_encrypt(true)
        .with_continue_session(true)
        .build();
    map(
        "Esys_TRSess_SetAttributes",
        ctx.tr_sess_set_attributes(s, a, mask),
    )?;
    Ok(s)
}

/// (decrypt, encrypt) attributes as ESAPI holds them for the session.
pub(crate) fn session_flags(ctx: &mut Context, s: AuthSession) -> (bool, bool) {
    ctx.tr_sess_get_attributes(s)
        .map(|a| (a.decrypt(), a.encrypt()))
        .unwrap_or((false, false))
}

/// TPM2_FlushContext of a session.
pub(crate) fn flush_session(ctx: &mut Context, s: AuthSession) -> R<()> {
    map(
        "TPM2_FlushContext(session)",
        ctx.flush_context(SessionHandle::from(s).into()),
    )
}

/// TPM2_FlushContext of a loaded object.
pub(crate) fn flush(ctx: &mut Context, h: KeyHandle) -> R<()> {
    map("TPM2_FlushContext(object)", ctx.flush_context(h.into()))
}

/// TPM2_Create under `parent`, authorized and parameter-encrypted by `session`.
pub(crate) fn create(
    ctx: &mut Context,
    parent: KeyHandle,
    session: AuthSession,
    template: Public,
    auth: Option<&[u8]>,
    data: Option<&[u8]>,
    api: &str,
) -> R<(Public, Private)> {
    let auth = map(
        "Auth::try_from",
        auth.map(|a| Auth::try_from(a.to_vec())).transpose(),
    )?;
    let data = map(
        "SensitiveData::try_from",
        data.map(|d| SensitiveData::try_from(d.to_vec()))
            .transpose(),
    )?;
    let r = map(
        api,
        ctx.execute_with_session(Some(session), |c| {
            c.create(parent, template, auth, data, None, None)
        }),
    )?;
    Ok((r.out_public, r.out_private))
}

/// TPM2_Load under `parent`, then sets the object's authValue in ESAPI (never sent; used for
/// HMACs).
pub(crate) fn load(
    ctx: &mut Context,
    parent: KeyHandle,
    session: AuthSession,
    public: &Public,
    private: &Private,
    auth: Option<&[u8]>,
) -> R<KeyHandle> {
    let h = map(
        "TPM2_Load",
        ctx.execute_with_session(Some(session), |c| {
            c.load(parent, private.clone(), public.clone())
        }),
    )?;
    if let Some(a) = auth {
        set_auth(ctx, h, a)?;
    }
    Ok(h)
}

/// Esys_TR_SetAuth.
pub(crate) fn set_auth(ctx: &mut Context, h: KeyHandle, auth: &[u8]) -> R<()> {
    let a = map("Auth::try_from", Auth::try_from(auth.to_vec()))?;
    map("Esys_TR_SetAuth", ctx.tr_set_auth(h.into(), a))
}

/// A TPM2B_NAME from bytes the verifier computed (`0x000B ‖ SHA-256(TPMT_PUBLIC)`).
pub(crate) fn name_from(bytes: &[u8]) -> R<Name> {
    map("Name::try_from", Name::try_from(bytes.to_vec()))
}

/// TPM2_ReadPublic: (public, name).
pub(crate) fn read_public(ctx: &mut Context, h: KeyHandle) -> R<(Public, Name)> {
    let (p, n, _) = map(
        "TPM2_ReadPublic",
        ctx.execute_without_session(|c| c.read_public(h)),
    )?;
    Ok((p, n))
}

/// TPM2_ECDH_ZGen with `peer` (65-byte uncompressed point, not validated here). Returns Z
/// left-padded to 32 bytes and the length of the x-coordinate the TPM sent.
pub(crate) fn ecdh_zgen(
    ctx: &mut Context,
    key: KeyHandle,
    session: AuthSession,
    peer: &[u8; 65],
) -> R<(Zeroizing<[u8; 32]>, usize)> {
    let x = map(
        "EccParameter::try_from",
        EccParameter::try_from(peer[1..33].to_vec()),
    )?;
    let y = map(
        "EccParameter::try_from",
        EccParameter::try_from(peer[33..].to_vec()),
    )?;
    let out = map(
        "TPM2_ECDH_ZGen",
        ctx.execute_with_session(Some(session), |c| c.ecdh_z_gen(key, EccPoint::new(x, y))),
    )?;
    let raw = out.x().value();
    let z = arg_spike_hpke_core::be_bytes_to_32(raw)
        .map_err(|_| TpmErr::local("TPM2_ECDH_ZGen", "x-coordinate longer than 32 bytes"))?;
    Ok((Zeroizing::new(z), raw.len()))
}

/// The NULL hash-check ticket TPM2_Sign takes for an unrestricted key.
fn null_ticket() -> R<HashcheckTicket> {
    use tss_esapi::constants::tss::{TPM2_RH_NULL, TPM2_ST_HASHCHECK};
    use tss_esapi::tss2_esys::TPMT_TK_HASHCHECK;
    map(
        "HashcheckTicket::try_from",
        HashcheckTicket::try_from(TPMT_TK_HASHCHECK {
            tag: TPM2_ST_HASHCHECK,
            hierarchy: TPM2_RH_NULL,
            digest: Default::default(),
        }),
    )
}

/// TPM2_Sign of a SHA-256 digest with the key's own scheme. Returns r and s as the TPM sent
/// them (possibly shorter than 32 bytes).
pub(crate) fn sign(
    ctx: &mut Context,
    key: KeyHandle,
    session: AuthSession,
    digest: &[u8; 32],
) -> R<(Vec<u8>, Vec<u8>)> {
    let ticket = null_ticket()?;
    let d = map("Digest::try_from", Digest::try_from(digest.to_vec()))?;
    let sig = map(
        "TPM2_Sign",
        ctx.execute_with_session(Some(session), |c| {
            c.sign(key, d, SignatureScheme::Null, ticket)
        }),
    )?;
    ecdsa_components("TPM2_Sign", sig)
}

fn ecdsa_components(api: &str, sig: Signature) -> R<(Vec<u8>, Vec<u8>)> {
    match sig {
        Signature::EcDsa(e) => Ok((
            e.signature_r().value().to_vec(),
            e.signature_s().value().to_vec(),
        )),
        _ => Err(TpmErr::local(api, "signature is not ECDSA")),
    }
}

/// TPM2_Unseal of a loaded sealed data object.
pub(crate) fn unseal(
    ctx: &mut Context,
    h: KeyHandle,
    session: AuthSession,
) -> R<Zeroizing<Vec<u8>>> {
    let d = map(
        "TPM2_Unseal",
        ctx.execute_with_session(Some(session), |c| c.unseal(h.into())),
    )?;
    Ok(Zeroizing::new(d.value().to_vec()))
}

/// Marshalled TPMT_PUBLIC.
pub(crate) fn marshal_public(p: &Public) -> R<Vec<u8>> {
    map("Public::marshall", p.marshall())
}

/// TPMT_PUBLIC bytes to `Public`.
pub(crate) fn unmarshal_public(b: &[u8]) -> R<Public> {
    map("Public::unmarshall", Public::unmarshall(b))
}

/// TPM2B_PRIVATE content to `Private`.
pub(crate) fn private_from(b: &[u8]) -> R<Private> {
    map("Private::try_from", Private::try_from(b.to_vec()))
}

/// The ECC public point as tss-esapi parsed it (cross-checked against our own parser).
pub(crate) fn ecc_point(p: &Public) -> R<[u8; 65]> {
    match p {
        Public::Ecc { unique, .. } => {
            let x = arg_spike_hpke_core::be_bytes_to_32(unique.x().value())
                .map_err(|_| TpmErr::local("Public::Ecc", "x too long"))?;
            let y = arg_spike_hpke_core::be_bytes_to_32(unique.y().value())
                .map_err(|_| TpmErr::local("Public::Ecc", "y too long"))?;
            let mut out = [0u8; 65];
            out[0] = 0x04;
            out[1..33].copy_from_slice(&x);
            out[33..].copy_from_slice(&y);
            Ok(out)
        }
        _ => Err(TpmErr::local("Public", "not an ECC key")),
    }
}

/// The raw public key bytes to look for inside an EK certificate: x‖y for ECC, the modulus
/// for RSA.
pub(crate) fn public_key_bytes(p: &Public) -> Vec<u8> {
    match p {
        Public::Ecc { unique, .. } => {
            let mut v = unique.x().value().to_vec();
            v.extend_from_slice(unique.y().value());
            v
        }
        Public::Rsa { unique, .. } => unique.value().to_vec(),
        _ => Vec::new(),
    }
}

/// Raw object attributes.
pub(crate) fn attributes_of(p: &Public) -> u32 {
    p.object_attributes().0
}

/// TPM2_ContextSave of a loaded object.
pub(crate) fn context_save(ctx: &mut Context, h: KeyHandle) -> R<TpmsContext> {
    map(
        "TPM2_ContextSave",
        ctx.execute_without_session(|c| c.context_save(h.into())),
    )
}

/// TPM2_ContextLoad.
pub(crate) fn context_load(ctx: &mut Context, c: TpmsContext) -> R<KeyHandle> {
    let h = map(
        "TPM2_ContextLoad",
        ctx.execute_without_session(|x| x.context_load(c)),
    )?;
    Ok(KeyHandle::from(h))
}

/// The EK certificate at the TCG NV index for `alg`.
pub(crate) fn ek_certificate(ctx: &mut Context, alg: AsymmetricAlgorithmSelection) -> R<Vec<u8>> {
    map(
        "TPM2_NV_Read (EK certificate)",
        ek::retrieve_ek_pubcert(ctx, alg),
    )
}

/// The EK from the TCG default template for `alg`.
pub(crate) fn create_ek(ctx: &mut Context, alg: AsymmetricAlgorithmSelection) -> R<KeyHandle> {
    map(
        "TPM2_CreatePrimary(endorsement hierarchy, EK default template)",
        ek::create_ek_object_2(ctx, alg, None),
    )
}

/// Sets noDA on tss-esapi's AK template. Its default leaves noDA clear, which makes the AK
/// unusable while the TPM is in lockout: authValue use on a DA-protected object is refused in
/// lockout even when the authValue is empty (libtpms v0.10.3 src/tpm2/SessionProcess.c,
/// CheckAuthSession). Attestation should keep working during lockout, like DK_enc and DK_sig.
struct AkNoDa;

impl tss_esapi::abstraction::KeyCustomization for AkNoDa {
    fn attributes(&self, b: ObjectAttributesBuilder) -> ObjectAttributesBuilder {
        b.with_no_da(true)
    }
}

/// An ECC P-256 ECDSA-SHA256 attestation key under the EK: tss-esapi's AK template
/// (restricted signing key, fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, empty
/// authValue) with noDA set. Returns (public, private).
pub(crate) fn create_ak(ctx: &mut Context, ek: KeyHandle) -> R<(Public, Private)> {
    let r = map(
        "TPM2_Create (AK under EK, PolicySecret(endorsement))",
        ak::create_ak_2(
            ctx,
            ek,
            HashingAlgorithm::Sha256,
            AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP256),
            SignatureSchemeAlgorithm::EcDsa,
            None,
            AkNoDa,
        ),
    )?;
    Ok((r.out_public, r.out_private))
}

/// Loads the AK under the EK.
pub(crate) fn load_ak(
    ctx: &mut Context,
    ek: KeyHandle,
    public: &Public,
    private: &Private,
) -> R<KeyHandle> {
    map(
        "TPM2_Load (AK under EK, PolicySecret(endorsement))",
        ak::load_ak(ctx, ek, None, private.clone(), public.clone()),
    )
}

/// TPM2_MakeCredential (run on this TPM with the EK's public part, as a server would in
/// software) then TPM2_ActivateCredential with the AK and EK. Returns the recovered credential.
/// Works only for an EK whose policy is PolicySecret(TPM_RH_ENDORSEMENT) alone (the low-range
/// RSA 2048 and ECC P-256 templates).
pub(crate) fn credential_round_trip(
    ctx: &mut Context,
    ek: KeyHandle,
    ak: KeyHandle,
    ak_name: Name,
    credential: &[u8],
) -> R<Vec<u8>> {
    let cred = map("Digest::try_from", Digest::try_from(credential.to_vec()))?;
    let (id_object, secret) = map(
        "TPM2_MakeCredential",
        ctx.execute_without_session(|c| c.make_credential(ek, cred, ak_name)),
    )?;
    let policy = map(
        "TPM2_StartAuthSession(policy)",
        ctx.execute_without_session(|c| {
            c.start_auth_session(
                None,
                None,
                None,
                SessionType::Policy,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
        }),
    )?
    .ok_or_else(|| TpmErr::local("TPM2_StartAuthSession(policy)", "no session"))?;
    let result = (|| {
        let ps = map("PolicySession::try_from", PolicySession::try_from(policy))?;
        map(
            "TPM2_PolicySecret(TPM_RH_ENDORSEMENT)",
            ctx.execute_with_nullauth_session(|c| {
                c.policy_secret(
                    ps,
                    AuthHandle::Endorsement,
                    Default::default(),
                    Default::default(),
                    Default::default(),
                    None,
                )
            }),
        )?;
        let out = map(
            "TPM2_ActivateCredential",
            ctx.execute_with_sessions((Some(AuthSession::Password), Some(policy), None), |c| {
                c.activate_credential(ak, ek, id_object, secret)
            }),
        )?;
        Ok(out.value().to_vec())
    })();
    // The policy session may already be gone (continueSession clear); ignore that error.
    let _ = flush_session(ctx, policy);
    result
}

/// TPM2_Certify output: marshalled TPMS_ATTEST, r, s, and tss-esapi's parsed `Attest`.
pub(crate) type CertifyOut = (Vec<u8>, Vec<u8>, Vec<u8>, Attest);

/// TPM2_Certify of `object` (authorized by `object_session`, ADMIN role) with the AK
/// (password session, empty authValue). Returns the marshalled TPMS_ATTEST, r, s, and
/// tss-esapi's parsed `Attest` for cross-checking.
pub(crate) fn certify(
    ctx: &mut Context,
    object: KeyHandle,
    object_session: AuthSession,
    ak: KeyHandle,
    nonce: &[u8],
) -> R<CertifyOut> {
    let data = map("Data::try_from", Data::try_from(nonce.to_vec()))?;
    let (attest, sig) = map(
        "TPM2_Certify",
        ctx.execute_with_sessions(
            (Some(object_session), Some(AuthSession::Password), None),
            |c| c.certify(object.into(), ak, data, SignatureScheme::Null),
        ),
    )?;
    let bytes = map("Attest::marshall", attest.marshall())?;
    let (r, s) = ecdsa_components("TPM2_Certify", sig)?;
    Ok((bytes, r, s, attest))
}
