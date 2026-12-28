//! The probe steps. Each returns the step's JSON record and stores answers in `State::summary`.

use std::time::{Duration, Instant};

use arg_spike_hpke_core::ecdsa_p256::{
    der_to_rs, is_low_s, normalize_low_s, rs_from_components, verify, verify_prehash,
};
use arg_spike_hpke_core::external_z::{
    KeyAgreement, OpenWithError, SoftwareKeyAgreement, open_with,
};
use arg_spike_hpke_core::{Error as HpkeError, hpke_suite, validate_public_key, xos};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use windows::Win32::Foundation::{NTE_BAD_KEYSET, NTE_NOT_FOUND};
use windows::Win32::Security::Cryptography::{
    BCRYPT_ECC_CURVE_NISTP256, BCRYPT_ECCPRIVATE_BLOB, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_KDF_HASH,
    BCRYPT_KDF_HMAC, BCRYPT_OPAQUE_KEY_BLOB, BCRYPT_RSAPRIVATE_BLOB, BCRYPT_RSAPUBLIC_BLOB,
    BCRYPT_SHA1_ALGORITHM, BCRYPT_SHA256_ALGORITHM, HCERTSTORE, KDF_HASH_ALGORITHM, KDF_HMAC_KEY,
    KDF_SECRET_PREPEND, MS_KEY_STORAGE_PROVIDER, NCRYPT_ALGORITHM_PROPERTY,
    NCRYPT_ALLOW_DECRYPT_FLAG, NCRYPT_ALLOW_EXPORT_FLAG, NCRYPT_ALLOW_KEY_AGREEMENT_FLAG,
    NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG, NCRYPT_ALLOW_SIGNING_FLAG,
    NCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION, NCRYPT_CIPHER_OPERATION,
    NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT, NCRYPT_CLAIM_PLATFORM, NCRYPT_CLAIM_WEB_AUTH_SUBJECT_ONLY,
    NCRYPT_ECC_CURVE_NAME_PROPERTY, NCRYPT_ECDH_ALGORITHM, NCRYPT_ECDH_P256_ALGORITHM,
    NCRYPT_ECDSA_ALGORITHM, NCRYPT_ECDSA_P256_ALGORITHM, NCRYPT_EXPORT_POLICY_PROPERTY,
    NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_HASH_OPERATION, NCRYPT_IMPL_TYPE_PROPERTY,
    NCRYPT_KEY_DERIVATION_OPERATION, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_LENGTH_PROPERTY,
    NCRYPT_PCP_ALTERNATE_KEY_STORAGE_LOCATION_PROPERTY, NCRYPT_PCP_ECC_EKCERT_PROPERTY,
    NCRYPT_PCP_ECC_EKNVCERT_PROPERTY, NCRYPT_PCP_ECC_EKPUB_PROPERTY, NCRYPT_PCP_EKCERT_PROPERTY,
    NCRYPT_PCP_EKNVCERT_PROPERTY, NCRYPT_PCP_EKPUB_PROPERTY, NCRYPT_PCP_EXPORT_ALLOWED_PROPERTY,
    NCRYPT_PCP_IDENTITY_KEY, NCRYPT_PCP_INTERMEDIATE_CA_EKCERT_PROPERTY,
    NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY, NCRYPT_PCP_KEYATTESTATION_PROPERTY,
    NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY, NCRYPT_PCP_PASSWORD_REQUIRED_PROPERTY,
    NCRYPT_PCP_PLATFORM_TYPE_PROPERTY, NCRYPT_PCP_PLATFORMHANDLE_PROPERTY,
    NCRYPT_PCP_PROVIDER_VERSION_PROPERTY, NCRYPT_PCP_RSA_EKCERT_PROPERTY,
    NCRYPT_PCP_RSA_EKNVCERT_PROPERTY, NCRYPT_PCP_RSA_EKPUB_PROPERTY,
    NCRYPT_PCP_RSA_SCHEME_HASH_ALG_PROPERTY, NCRYPT_PCP_RSA_SCHEME_PROPERTY,
    NCRYPT_PCP_SRKPUB_PROPERTY, NCRYPT_PCP_TPM_FW_VERSION_PROPERTY,
    NCRYPT_PCP_TPM_IFX_RSA_KEYGEN_PROHIBITED_PROPERTY,
    NCRYPT_PCP_TPM_IFX_RSA_KEYGEN_VULNERABILITY_PROPERTY, NCRYPT_PCP_TPM_MANUFACTURER_ID_PROPERTY,
    NCRYPT_PCP_TPM_VERSION_PROPERTY, NCRYPT_PCP_TPM2BNAME_PROPERTY,
    NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY, NCRYPT_PCP_TPM12_IDBINDING_PROPERTY,
    NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NCRYPT_RSA_ALGORITHM, NCRYPT_SECRET_AGREEMENT_OPERATION,
    NCRYPT_SIGNATURE_OPERATION, NCRYPT_UI_POLICY_PROPERTY, NCRYPT_UNIQUE_NAME_PROPERTY,
    NCRYPT_VERSION_PROPERTY, NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE,
    NCRYPTBUFFER_TPM_PLATFORM_CLAIM_NONCE, NCRYPTBUFFER_TPM_PLATFORM_CLAIM_PCR_MASK,
};
use windows::Win32::System::TpmBaseServices::{
    TPM_IFTYPE_1, TPM_IFTYPE_EMULATOR, TPM_IFTYPE_HW, TPM_IFTYPE_SPB, TPM_IFTYPE_TRUSTZONE,
    TPM_IFTYPE_UNKNOWN,
};
use windows::core::PCWSTR;
use zeroize::{Zeroize, Zeroizing};

use super::sys::{
    self, CertInfo, Key, Provider, Tbs, WinErr, create_claim, derive_kdf, derive_raw_secret,
    get_property, pcwstr_text, secret_agreement, set_property, set_property_flags, wide_bytes,
};
use super::{CreatedKey, State, Step, key_dirs};
use crate::KEY_NAME_PREFIX;
use crate::blob_file::{self, BlobFile};
use crate::blobs::{
    self, BCRYPT_ECDH_PUBLIC_P256_MAGIC, ecc_public_blob, parse_ecc_public_blob,
    parse_pcp_key_blob, parse_rsa_public_blob, parse_webauthn_statement,
};
use crate::report::{Options, Status, code_hex, describe_property, hex, unix_to_iso8601};
use crate::tpm::{self, CapabilityData, PublicDetail, TpmtPublic, alg, cap, cc, pt};
use crate::zorder::{self, ZByteOrder, ZMatch, ZTally};

/// A key to certify in step 6: role, and the key with its public key if step 2 or 3 made it.
type Subject<'a> = (&'static str, Option<(&'a Key, [u8; 65])>);

/// The attestation identity key created in step 6.
pub(crate) struct Aik {
    key: Key,
    kind: &'static str,
    /// BCRYPT_ECCPUBLIC_BLOB converted to SEC1 (ECDSA AIK) or BCRYPT_RSAPUBLIC_BLOB (RSA AIK).
    ecc_public: Option<[u8; 65]>,
    rsa_public_blob: Option<Vec<u8>>,
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("OS random number generator");
    b
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1000.0 * 100.0).round() / 100.0
}

fn median_ms(v: &mut [Duration]) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort();
    Some(ms(v[v.len() / 2]))
}

/// Reads one property and returns (json, bytes).
fn prop(obj: NCRYPT_HANDLE, name: PCWSTR, show_bytes: bool) -> (Value, Option<Vec<u8>>) {
    match get_property(obj, name) {
        Ok(b) => (describe_property(&b, show_bytes), Some(b)),
        Err(e) => (e.to_json(), None),
    }
}

/// Reads a string property that may be a path under the user profile, and reports it redacted.
/// No raw bytes are reported, so a user name cannot leak through them.
fn path_property(st: &State, obj: NCRYPT_HANDLE, name: PCWSTR) -> Value {
    match get_property(obj, name) {
        Ok(b) => match crate::report::utf16le_to_string(&b) {
            Some(text) => {
                json!({ "len": b.len(), "string": st.redact(std::path::Path::new(&text)) })
            }
            None => json!({ "len": b.len(), "string": null }),
        },
        Err(e) => e.to_json(),
    }
}

fn u32_le(v: u32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

/// Creates and finalizes a persisted user key. `setup` is (property, value, required): a
/// failed required property abandons the key before finalization.
fn create_key(
    prov: &Provider,
    st: &mut State,
    s: &mut Step,
    role: &'static str,
    alg_id: PCWSTR,
    setup: &[(PCWSTR, Vec<u8>, bool)],
) -> Option<Key> {
    let name = format!("{KEY_NAME_PREFIX}{}-{role}", st.run_id);
    let alg_text = pcwstr_text(alg_id);
    let key = s.track(
        &format!("NCryptCreatePersistedKey({alg_text}, {name})"),
        Key::create_persisted(prov, alg_id, &name),
    )?;
    for (p, v, required) in setup {
        let label = format!("NCryptSetProperty({})", pcwstr_text(*p));
        if s.track(&label, set_property(key.object(), *p, v)).is_none() && *required {
            s.note(format!(
                "{role}: required property {} refused; key abandoned",
                pcwstr_text(*p)
            ));
            return None;
        }
    }
    st.created.push(CreatedKey {
        name: name.clone(),
        role,
        algorithm: alg_text,
        finalized: false,
    });
    let t = Instant::now();
    let fin = key.finalize();
    let elapsed = ms(t.elapsed());
    s.set(&format!("{role}_finalize_ms"), json!(elapsed));
    s.track("NCryptFinalizeKey", fin)?;
    if let Some(c) = st.created.iter_mut().find(|c| c.name == name) {
        c.finalized = true;
    }
    Some(key)
}

fn export_ecc_public(s: &mut Step, key: &Key, role: &str) -> Option<[u8; 65]> {
    export_ecc_public_with_magic(s, key, role).map(|(p, _)| p)
}

/// Exports the public key and also returns the blob's magic. Peers are imported with the same
/// magic, so a key made as generic `ECDH` (whose blobs may carry
/// `BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC`) gets peers in its own form.
fn export_ecc_public_with_magic(s: &mut Step, key: &Key, role: &str) -> Option<([u8; 65], u32)> {
    let blob = s.track(
        &format!("NCryptExportKey(ECCPUBLICBLOB, {role})"),
        key.export(BCRYPT_ECCPUBLIC_BLOB),
    )?;
    match parse_ecc_public_blob(&blob) {
        Ok((magic, sec1)) => {
            s.set(&format!("{role}_public_blob_magic"), json!(code_hex(magic)));
            match validate_public_key(&sec1) {
                Ok(_) => {
                    s.set(&format!("{role}_public_key_sec1"), json!(hex(&sec1)));
                    Some((sec1, magic))
                }
                Err(e) => {
                    s.note(format!(
                        "{role}: exported point is not on P-256 when read big-endian: {e}"
                    ));
                    None
                }
            }
        }
        Err(e) => {
            s.note(format!("{role}: cannot parse BCRYPT_ECCPUBLIC_BLOB: {e}"));
            None
        }
    }
}

/// Step 0.
pub(crate) fn environment(st: &mut State, _opts: &Options) -> Value {
    let mut s = Step::new(
        "0",
        "environment",
        "Which Windows build, CPU architecture and privilege level, and which TPM interface?",
    );
    let mut os = Map::new();
    for v in [
        "ProductName",
        "DisplayVersion",
        "CurrentBuild",
        "EditionID",
        "InstallationType",
    ] {
        match sys::os_version_string(v) {
            Ok(x) => {
                os.insert(v.to_string(), json!(x));
            }
            Err(e) => {
                os.insert(v.to_string(), e.to_json());
            }
        }
    }
    match sys::os_version_dword("UBR") {
        Ok(x) => {
            os.insert("UBR".into(), json!(x));
        }
        Err(e) => {
            os.insert("UBR".into(), e.to_json());
        }
    }
    let build: Option<u32> = os
        .get("CurrentBuild")
        .and_then(|v| v.as_str())
        .and_then(|b| b.parse().ok());
    if let Some(b) = build {
        // ProductName still says "Windows 10" on Windows 11; the build number is reliable.
        os.insert("windows_11_by_build".into(), json!(b >= 22000));
    }
    s.set("os", Value::Object(os));
    s.set("arch", json!(std::env::consts::ARCH));
    match sys::is_elevated() {
        Ok(e) => {
            s.set("elevated", json!(e));
            st.answer("elevated", json!(e));
            if e {
                s.note("Running elevated. Run again from a normal (non-administrator) prompt: the questions are about what a standard user can do.");
            }
        }
        Err(e) => s.err(&e),
    }
    match sys::tbs_device_info() {
        Ok(i) => {
            let iftype = match i.tpmInterfaceType {
                TPM_IFTYPE_UNKNOWN => "TPM_IFTYPE_UNKNOWN",
                TPM_IFTYPE_1 => "TPM_IFTYPE_1",
                TPM_IFTYPE_TRUSTZONE => "TPM_IFTYPE_TRUSTZONE",
                TPM_IFTYPE_HW => "TPM_IFTYPE_HW",
                TPM_IFTYPE_EMULATOR => "TPM_IFTYPE_EMULATOR",
                TPM_IFTYPE_SPB => "TPM_IFTYPE_SPB",
                _ => "other",
            };
            s.ok("Tbsi_GetDeviceInfo");
            s.set(
                "tbs_device_info",
                json!({
                    "structVersion": i.structVersion,
                    "tpmVersion": i.tpmVersion,
                    "tpm_2_0": i.tpmVersion == 2,
                    "tpmInterfaceType": i.tpmInterfaceType,
                    "tpmInterfaceType_name": iftype,
                    "tpmImpRevision": i.tpmImpRevision,
                }),
            );
            s.note("tpmInterfaceType and tpmImpRevision are documented as Reserved; the names come from tbs.h via the windows crate.");
            st.answer("tpm_version_from_tbs", json!(i.tpmVersion));
        }
        Err(e) => {
            s.err(&e);
            st.answer("tpm_version_from_tbs", e.to_json());
        }
    }
    s.set("probe_version", json!(env!("CARGO_PKG_VERSION")));
    s.finish(Status::Pass)
}

/// Step 1.
pub(crate) fn enumerate(prov: Option<&Provider>, st: &mut State) -> Value {
    let mut s = Step::new(
        "1",
        "enumerate_algorithms",
        "Does MS_PLATFORM_CRYPTO_PROVIDER open, and which algorithms does it list for each operation class?",
    );
    let Some(prov) = prov else {
        s.note("MS_PLATFORM_CRYPTO_PROVIDER did not open (see summary.pcp_opened); every PCP step is skipped.");
        st.answer("pcp_lists_ecdh_p256", Value::Null);
        return s.finish(Status::Fail);
    };
    s.ok("NCryptOpenStorageProvider(Microsoft Platform Crypto Provider)");
    st.answer("pcp_opened", json!(true));
    let classes: [(&str, u32); 7] = [
        ("all (0)", 0),
        ("NCRYPT_CIPHER_OPERATION", NCRYPT_CIPHER_OPERATION.0),
        ("NCRYPT_HASH_OPERATION", NCRYPT_HASH_OPERATION.0),
        (
            "NCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION",
            NCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION.0,
        ),
        (
            "NCRYPT_SECRET_AGREEMENT_OPERATION",
            NCRYPT_SECRET_AGREEMENT_OPERATION.0,
        ),
        ("NCRYPT_SIGNATURE_OPERATION", NCRYPT_SIGNATURE_OPERATION.0),
        (
            "NCRYPT_KEY_DERIVATION_OPERATION",
            NCRYPT_KEY_DERIVATION_OPERATION,
        ),
    ];
    let mut lists = Map::new();
    let mut ok = 0;
    let mut all_names: Vec<String> = Vec::new();
    for (label, ops) in classes {
        match prov.enum_algorithms(ops) {
            Ok(algs) => {
                ok += 1;
                let entries: Vec<Value> = algs
                    .iter()
                    .map(|a| {
                        json!({
                            "name": a.name,
                            "class": a.class,
                            "operations": format!("0x{:X}", a.operations),
                            "flags": format!("0x{:X}", a.flags),
                        })
                    })
                    .collect();
                if ops == 0 {
                    all_names = algs.iter().map(|a| a.name.clone()).collect();
                }
                lists.insert(label.to_string(), Value::Array(entries));
            }
            Err(e) => {
                lists.insert(label.to_string(), e.to_json());
            }
        }
    }
    s.set("algorithms_by_operation", Value::Object(lists));
    let mut supported = Map::new();
    for a in [
        NCRYPT_ECDH_P256_ALGORITHM,
        NCRYPT_ECDH_ALGORITHM,
        NCRYPT_ECDSA_P256_ALGORITHM,
        NCRYPT_ECDSA_ALGORITHM,
        NCRYPT_RSA_ALGORITHM,
    ] {
        let v = match prov.is_alg_supported(a) {
            Ok(()) => json!(true),
            Err(e) => e.to_json(),
        };
        supported.insert(pcwstr_text(a), v);
    }
    s.set("NCryptIsAlgSupported", Value::Object(supported));
    let listed = |n: &str| all_names.iter().any(|x| x.eq_ignore_ascii_case(n));
    st.answer("pcp_lists_ecdh_p256", json!(listed("ECDH_P256")));
    st.answer("pcp_lists_ecdh_generic", json!(listed("ECDH")));
    st.answer("pcp_lists_ecdsa_p256", json!(listed("ECDSA_P256")));
    s.finish(Status::from_counts(ok, classes.len()))
}

/// Z = x(sk_tpm · peer) through the PCP: import the peer into the PCP (as a blob with `magic`),
/// NCryptSecretAgreement, NCryptDeriveKey(TRUNCATE). Returns the raw provider output.
fn pcp_raw_z(
    prov: &Provider,
    key: &Key,
    magic: u32,
    peer: &[u8; 65],
) -> Result<Zeroizing<Vec<u8>>, WinErr> {
    pcp_kdf(prov, key, magic, peer, None)
}

/// A KDF for NCryptDeriveKey and its parameter list (NCryptBuffer type, bytes).
type KdfSpec<'a> = (PCWSTR, &'a [(u32, &'a [u8])]);

/// One fresh agreement with `peer`, then NCryptDeriveKey with `kdf` (TRUNCATE when `None`).
fn pcp_kdf(
    prov: &Provider,
    key: &Key,
    magic: u32,
    peer: &[u8; 65],
    kdf: Option<KdfSpec<'_>>,
) -> Result<Zeroizing<Vec<u8>>, WinErr> {
    let blob = ecc_public_blob(magic, peer);
    let peer_key = Key::import(prov, BCRYPT_ECCPUBLIC_BLOB, &blob)?;
    let secret = secret_agreement(key, &peer_key)?;
    match kdf {
        None => derive_raw_secret(&secret),
        Some((name, params)) => derive_kdf(&secret, name, params),
    }
}

/// The magic to import peers with: the key's own export magic, unless the PCP refuses a peer
/// blob with it, in which case `BCRYPT_ECDH_PUBLIC_P256_MAGIC` (the form used before
/// finding R2-052). One test import decides; the choice is recorded in the step data.
fn choose_peer_magic(prov: &Provider, s: &mut Step, own_magic: u32) -> u32 {
    if own_magic == BCRYPT_ECDH_PUBLIC_P256_MAGIC {
        s.set("peer_import_magic", json!(code_hex(own_magic)));
        return own_magic;
    }
    let probe_peer = hpke_suite::generate_key_pair().public_key;
    match Key::import(
        prov,
        BCRYPT_ECCPUBLIC_BLOB,
        &ecc_public_blob(own_magic, &probe_peer),
    ) {
        Ok(_) => {
            s.set("peer_import_magic", json!(code_hex(own_magic)));
            own_magic
        }
        Err(e) => {
            s.set(
                "peer_import_magic",
                json!({ "used": code_hex(BCRYPT_ECDH_PUBLIC_P256_MAGIC), "own_magic_refused": code_hex(own_magic), "error": e.to_json() }),
            );
            BCRYPT_ECDH_PUBLIC_P256_MAGIC
        }
    }
}

fn zmatch_str(m: ZMatch) -> String {
    match m {
        ZMatch::BigEndian => "big_endian".into(),
        ZMatch::LittleEndian => "little_endian".into(),
        ZMatch::Both => "both".into(),
        ZMatch::Neither => "neither".into(),
        ZMatch::BadLength(n) => format!("bad_length({n})"),
    }
}

/// The in-PCP KDF routes for one peer, each with its own fresh agreement (finding R2-052):
/// `BCRYPT_KDF_HASH` (SHA-256) against SHA-256(software Z), and `BCRYPT_KDF_HMAC` (SHA-256,
/// 32-byte zero key, prepend "HPKE-v1" || "KEM" 0x0010 || "eae_prk") against RFC 9180's
/// `eae_prk` from software Z (src/kdf.rs). Returns (hash result, hmac result): `true` or
/// `false` for a 32-byte output, else an object with the length or the error.
fn kdf_checks(
    prov: &Provider,
    key: &Key,
    magic: u32,
    peer: &[u8; 65],
    software_z: &[u8; 32],
) -> (Value, Value) {
    let sha256_name = wide_bytes(&pcwstr_text(BCRYPT_SHA256_ALGORITHM));
    let compare = |r: Result<Zeroizing<Vec<u8>>, WinErr>, expected: [u8; 32]| match r {
        Ok(out) if out.len() == 32 => json!(out[..] == expected[..]),
        Ok(out) => json!({ "matches": false, "output_len": out.len() }),
        Err(e) => e.to_json(),
    };
    let hash_params: [(u32, &[u8]); 1] = [(KDF_HASH_ALGORITHM, &sha256_name)];
    let hash = compare(
        pcp_kdf(
            prov,
            key,
            magic,
            peer,
            Some((BCRYPT_KDF_HASH, &hash_params)),
        ),
        crate::kdf::sha256_of_z(software_z),
    );
    let hmac_params: [(u32, &[u8]); 3] = [
        (KDF_HASH_ALGORITHM, &sha256_name),
        (KDF_HMAC_KEY, &crate::kdf::ZERO_HMAC_KEY),
        (KDF_SECRET_PREPEND, &crate::kdf::EAE_PRK_PREPEND),
    ];
    let hmac = compare(
        pcp_kdf(
            prov,
            key,
            magic,
            peer,
            Some((BCRYPT_KDF_HMAC, &hmac_params)),
        ),
        crate::kdf::eae_prk(software_z),
    );
    (hash, hmac)
}

/// hpke-core's [`KeyAgreement`] for a PCP key: the TPM computes Z, this converts the byte order.
struct PcpKeyAgreement<'a> {
    prov: &'a Provider,
    key: &'a Key,
    magic: u32,
    public: [u8; 65],
    order: ZByteOrder,
}

impl KeyAgreement for PcpKeyAgreement<'_> {
    type Error = WinErr;

    fn public_key(&self) -> [u8; 65] {
        self.public
    }

    fn ecdh_z(&self, peer: &[u8; 65]) -> Result<Zeroizing<[u8; 32]>, WinErr> {
        let raw = pcp_raw_z(self.prov, self.key, self.magic, peer)?;
        // Shorter than 32 bytes (a dropped leading zero byte) is padded on the significant
        // side; longer is an error (src/zorder.rs).
        let mut be = zorder::to_big_endian(&raw, self.order).ok_or_else(|| {
            WinErr::probe(
                "NCryptDeriveKey(TRUNCATE)",
                format!("unexpected length {}", raw.len()),
            )
        })?;
        let z = Zeroizing::new(be);
        be.zeroize();
        Ok(z)
    }
}

/// Software ECDH of a fresh ephemeral key with `recipient`: (ephemeral public key, Z).
fn software_peer(recipient: &[u8; 65]) -> ([u8; 65], Zeroizing<[u8; 32]>) {
    let eph = hpke_suite::generate_key_pair();
    let z = SoftwareKeyAgreement::from_private_key(&eph.private_key[..])
        .and_then(|k| k.ecdh_z(recipient))
        .expect("software ECDH on a validated point");
    (eph.public_key, z)
}

/// Maximum software keys tried when looking for a leading-zero x (finding R2-027).
const LEADING_ZERO_SEARCH: usize = 4096;

/// Step 2.
pub(crate) fn ecdh(prov: &Provider, st: &mut State, opts: &Options) -> Value {
    let mut s = Step::new(
        "2",
        "ecdh_p256",
        "Can the PCP create a persisted, non-exportable ECDH P-256 key? Does NCryptSecretAgreement + NCryptDeriveKey(TRUNCATE) give Z, in which byte order and at what length when x has a leading zero byte, and does a full ARG-S1 HPKE open work with it? Do the in-PCP KDF_HASH and KDF_HMAC routes give SHA-256(Z) and RFC 9180's eae_prk?",
    );
    let common = vec![
        (NCRYPT_EXPORT_POLICY_PROPERTY, u32_le(0), false),
        (
            NCRYPT_KEY_USAGE_PROPERTY,
            u32_le(NCRYPT_ALLOW_KEY_AGREEMENT_FLAG),
            false,
        ),
    ];
    let mut created_with = "ECDH_P256";
    let mut key = create_key(
        prov,
        st,
        &mut s,
        "ecdh",
        NCRYPT_ECDH_P256_ALGORITHM,
        &common,
    );
    if key.is_none() {
        s.note("ECDH_P256 failed; trying ECDH with ECCCurveName = nistP256.");
        created_with = "ECDH + ECCCurveName nistP256";
        let mut setup = vec![(
            NCRYPT_ECC_CURVE_NAME_PROPERTY,
            wide_bytes(&pcwstr_text(BCRYPT_ECC_CURVE_NISTP256)),
            true,
        )];
        setup.extend(common.iter().cloned());
        key = create_key(
            prov,
            st,
            &mut s,
            "ecdh-generic",
            NCRYPT_ECDH_ALGORITHM,
            &setup,
        );
    }
    let Some(key) = key else {
        st.answer(
            "pcp_ecdh_p256_key",
            json!("create_failed (see step 2 calls)"),
        );
        st.answer("z_byte_order", Value::Null);
        st.answer("hpke_open_with_tpm_z", json!("skipped"));
        return s.finish(Status::Fail);
    };
    s.set("created_with", json!(created_with));
    st.answer(
        "pcp_ecdh_p256_key",
        json!(format!("created with {created_with}")),
    );

    let Some((tpm_pub, own_magic)) = export_ecc_public_with_magic(&mut s, &key, "ecdh") else {
        st.ecdh = None;
        return s.finish(Status::Partial);
    };
    // The DK_enc public key, for `reopen` and for sealing cross-OS messages to a kept key.
    st.answer("ecdh_public_key", json!(hex(&tpm_pub)));
    let magic = choose_peer_magic(prov, &mut s, own_magic);

    // 2c: Z against software, both byte orders.
    let mut tally = ZTally::default();
    let mut lengths = std::collections::BTreeSet::new();
    let mut times = Vec::new();
    let mut long_outputs = Vec::new();
    let mut first_error: Option<WinErr> = None;
    for _ in 0..opts.ecdh_rounds {
        let (peer, sw) = software_peer(&tpm_pub);
        let t = Instant::now();
        match pcp_raw_z(prov, &key, magic, &peer) {
            Ok(raw) => {
                times.push(t.elapsed());
                lengths.insert(raw.len());
                tally.add(zorder::classify(&raw, &sw));
                if let Some((first, last)) = zorder::classify_long(&raw, &sw)
                    && long_outputs.len() < 4
                {
                    long_outputs.push(json!({
                        "len": raw.len(),
                        "first_32_bytes": zmatch_str(first),
                        "last_32_bytes": zmatch_str(last),
                    }));
                }
            }
            Err(e) => {
                first_error.get_or_insert(e);
                break;
            }
        }
    }
    if let Some(e) = &first_error {
        s.err(e);
        // [W7] in docs/research/platforms.md: the peer key must be imported into the PCP itself.
        // Try the software KSP once to record what that path returns.
        if let Ok(ksp) = Provider::open(MS_KEY_STORAGE_PROVIDER) {
            let eph = hpke_suite::generate_key_pair();
            let blob = ecc_public_blob(BCRYPT_ECDH_PUBLIC_P256_MAGIC, &eph.public_key);
            let r = Key::import(&ksp, BCRYPT_ECCPUBLIC_BLOB, &blob)
                .and_then(|peer| secret_agreement(&key, &peer).map(|_| ()));
            s.set(
                "peer_in_software_ksp",
                match r {
                    Ok(()) => json!({ "ok": true }),
                    Err(e) => e.to_json(),
                },
            );
        }
    } else {
        s.ok("NCryptImportKey + NCryptSecretAgreement + NCryptDeriveKey(TRUNCATE), every round");
    }
    let verdict = tally.verdict();
    s.set(
        "z_comparison",
        json!({
            "rounds": tally.total(),
            "matched_big_endian": tally.big_endian,
            "matched_little_endian": tally.little_endian,
            "matched_both": tally.both,
            "matched_neither": tally.neither,
            "bad_length": tally.bad_length,
            "output_lengths": lengths.iter().collect::<Vec<_>>(),
            "over_long_outputs": long_outputs,
            "verdict": verdict.map(|o| o.as_str()),
            "median_ms_per_agreement": median_ms(&mut times),
        }),
    );
    st.answer(
        "z_byte_order",
        match verdict {
            Some(o) => json!(o.as_str()),
            None => Value::Null,
        },
    );

    // 2c': the in-PCP KDF routes, once in every run (finding R2-052). Each uses a fresh peer
    // and a fresh agreement, so a TRUNCATE refusal above does not stop them.
    let (peer, sw) = software_peer(&tpm_pub);
    let (kdf_hash, kdf_hmac) = kdf_checks(prov, &key, magic, &peer, &sw);
    s.set(
        "kdf_routes",
        json!({
            "kdf_hash_sha256_equals_sha256_of_software_z": kdf_hash,
            "kdf_hmac_equals_rfc9180_eae_prk": kdf_hmac,
            "kdf_hmac_parameters": {
                "KDF_HASH_ALGORITHM": "SHA256",
                "KDF_HMAC_KEY": "32 zero bytes",
                "KDF_SECRET_PREPEND": hex(&crate::kdf::EAE_PRK_PREPEND),
            },
            "why": "If TRUNCATE is refused but KDF_HMAC gives eae_prk, DK_enc can still stay in the PCP: software would do only RFC 9180's LabeledExpand (README, \"How to read the report\").",
        }),
    );
    st.answer("pcp_ecdh_kdf_hash_matches", kdf_hash);
    st.answer("pcp_ecdh_eae_prk_via_kdf_hmac", kdf_hmac);

    // 2c'': an x with a leading zero byte (finding R2-027). Found in software, then one PCP
    // call: does the PCP return 31 or 32 bytes, and does the converted output equal Z?
    let leading_zero_ok;
    match zorder::find_leading_zero_peer(&tpm_pub, LEADING_ZERO_SEARCH) {
        Ok(Some(lz)) => match pcp_raw_z(prov, &key, magic, &lz.public_key) {
            Ok(raw) => {
                let class = zorder::classify(&raw, &lz.z);
                let converted = verdict
                    .and_then(|o| zorder::to_big_endian(&raw, o))
                    .map(|be| be[..] == lz.z[..]);
                let (kh, km) = kdf_checks(prov, &key, magic, &lz.public_key, &lz.z);
                leading_zero_ok = converted == Some(true);
                let text = match class {
                    ZMatch::BigEndian | ZMatch::LittleEndian | ZMatch::Both => format!(
                        "{} bytes returned; matches software Z as {}{}",
                        raw.len(),
                        zmatch_str(class),
                        if raw.len() < 32 {
                            " after left-padding"
                        } else {
                            ""
                        }
                    ),
                    ZMatch::Neither => format!(
                        "{} bytes returned; matches software Z in neither byte order",
                        raw.len()
                    ),
                    ZMatch::BadLength(n) => format!("{n} bytes returned; unusable length"),
                };
                s.set(
                    "leading_zero_x",
                    json!({
                        "software_keys_tried": lz.tries,
                        "pcp_output_len": raw.len(),
                        "classification": zmatch_str(class),
                        "equals_software_z_after_conversion_with_verdict": converted,
                        "kdf_hash_matches": kh,
                        "kdf_hmac_eae_prk_matches": km,
                    }),
                );
                st.answer("pcp_ecdh_leading_zero_x", json!(text));
            }
            Err(e) => {
                leading_zero_ok = false;
                s.set(
                    "leading_zero_x",
                    json!({ "software_keys_tried": lz.tries, "error": e.to_json() }),
                );
                st.answer(
                    "pcp_ecdh_leading_zero_x",
                    json!(format!(
                        "PCP call failed: {}",
                        e.name().unwrap_or("see step 2")
                    )),
                );
            }
        },
        Ok(None) => {
            leading_zero_ok = true;
            st.answer(
                "pcp_ecdh_leading_zero_x",
                json!(format!(
                    "not found in {LEADING_ZERO_SEARCH} software keys (probability about 1e-7)"
                )),
            );
        }
        Err(e) => {
            leading_zero_ok = false;
            st.answer(
                "pcp_ecdh_leading_zero_x",
                json!(format!("search failed: {e}")),
            );
        }
    }

    // 2d: HPKE round trip through hpke-core's external-Z open.
    let mut hpke_ok = 0;
    let mut hpke_total = 0;
    if let Some(order) = verdict {
        let agent = PcpKeyAgreement {
            prov,
            key: &key,
            magic,
            public: tpm_pub,
            order,
        };
        let info = b"arg/spike/windows-pcp/hpke-roundtrip";
        let mut cases = Vec::new();
        for (i, len) in [0usize, 1, 32, 1000, 16384].iter().enumerate() {
            hpke_total += 1;
            let pt = random_bytes(*len);
            let aad = format!("message {i}");
            let (enc, ct) = hpke_suite::seal(&tpm_pub, info, aad.as_bytes(), &pt)
                .expect("software seal to a validated key");
            let r = open_with(&agent, &enc, info, aad.as_bytes(), &ct);
            let outcome = match r {
                Ok(p) if p[..] == pt[..] => {
                    hpke_ok += 1;
                    json!({ "plaintext_len": len, "result": "opened, plaintext equal" })
                }
                Ok(_) => json!({ "plaintext_len": len, "result": "opened, PLAINTEXT DIFFERENT" }),
                Err(OpenWithError::Hpke(e)) => {
                    json!({ "plaintext_len": len, "result": format!("hpke error: {e}") })
                }
                Err(OpenWithError::KeyAgreement(e)) => {
                    json!({ "plaintext_len": len, "result": "chip error", "error": e.to_json() })
                }
            };
            cases.push(outcome);
        }
        // Tampering must fail: ciphertext byte flipped, and an off-curve enc (refused in
        // software before the chip sees it).
        let pt = random_bytes(32);
        let (enc, mut ct) = hpke_suite::seal(&tpm_pub, info, b"tamper", &pt).expect("seal");
        ct[0] ^= 1;
        hpke_total += 1;
        let tamper_ct = matches!(
            open_with(&agent, &enc, info, b"tamper", &ct),
            Err(OpenWithError::Hpke(HpkeError::OpenFailed))
        );
        hpke_ok += usize::from(tamper_ct);
        let mut bad_enc = enc;
        bad_enc[64] ^= 1;
        hpke_total += 1;
        let tamper_enc = matches!(
            open_with(&agent, &bad_enc, info, b"tamper", &ct),
            Err(OpenWithError::Hpke(HpkeError::InvalidPublicKey))
        );
        hpke_ok += usize::from(tamper_enc);
        s.set(
            "hpke_round_trip",
            json!({
                "suite": "ARG-S1: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, base mode",
                "seal": "software (hpke crate via arg-spike-hpke-core)",
                "open": "TPM Z through NCryptSecretAgreement + TRUNCATE, then arg-spike-hpke-core external_z::open_with",
                "byte_order_used": order.as_str(),
                "cases": cases,
                "tampered_ciphertext_rejected": tamper_ct,
                "off_curve_enc_rejected_before_chip": tamper_enc,
            }),
        );
        st.answer(
            "hpke_open_with_tpm_z",
            json!(if hpke_ok == hpke_total {
                "pass"
            } else {
                "fail"
            }),
        );
    } else {
        s.note("HPKE round trip skipped: the TPM's Z did not match software consistently in one byte order.");
        st.answer("hpke_open_with_tpm_z", json!("skipped"));
    }

    // 2e: does the PCP itself refuse a peer point that is not on the curve? Only meaningful if
    // valid points worked at least once; otherwise the off-curve point fails for the same
    // reason they did (finding R2-053).
    let valid_points_worked = tally.total() > 0;
    let mut off = tpm_pub;
    off[64] ^= 1;
    let off_error: Option<WinErr>;
    let skipped = validate_public_key(&off).is_ok();
    let mut chip_validation = if skipped {
        off_error = None;
        json!({ "skipped": "modified point happened to be valid" })
    } else {
        let blob = ecc_public_blob(magic, &off);
        match Key::import(prov, BCRYPT_ECCPUBLIC_BLOB, &blob) {
            Err(e) => {
                let v = json!({ "refused_at": "NCryptImportKey", "error": e.to_json() });
                off_error = Some(e);
                v
            }
            Ok(peer) => match secret_agreement(&key, &peer).and_then(|sec| derive_raw_secret(&sec))
            {
                Err(e) => {
                    let v = json!({ "refused_at": "NCryptSecretAgreement/NCryptDeriveKey", "error": e.to_json() });
                    off_error = Some(e);
                    v
                }
                Ok(_) => {
                    off_error = None;
                    json!({ "refused_at": null, "finding": "the PCP computed a secret with an off-curve point" })
                }
            },
        }
    };
    if let (Some(off_e), Some(valid_e)) = (&off_error, &first_error) {
        chip_validation["same_error_code_as_valid_points"] =
            json!(off_e.kind == valid_e.kind && off_e.code == valid_e.code);
    }
    chip_validation["valid_points_worked_at_least_once"] = json!(valid_points_worked);
    let answer = if !valid_points_worked {
        match &first_error {
            Some(e) => json!(format!(
                "not_tested: valid points also failed at {} {}",
                e.api,
                e.name().map_or_else(|| code_hex(e.code), str::to_string)
            )),
            None => json!("not_tested: no valid-point round ran"),
        }
    } else if skipped {
        json!("skipped: modified point happened to be valid")
    } else {
        json!(
            chip_validation
                .get("refused_at")
                .is_some_and(|v| !v.is_null())
        )
    };
    st.answer("pcp_rejects_off_curve_point", answer);
    s.set("off_curve_peer", chip_validation);

    let pass = verdict.is_some() && hpke_total > 0 && hpke_ok == hpke_total && leading_zero_ok;
    st.ecdh = Some((key, tpm_pub));
    s.finish(if pass { Status::Pass } else { Status::Partial })
}

/// Step 3.
pub(crate) fn ecdsa(prov: &Provider, st: &mut State, opts: &Options) -> Value {
    let mut s = Step::new(
        "3",
        "ecdsa_p256",
        "Does a persisted PCP ECDSA P-256 key sign SHA-256 digests in a form that verifies in software after low-S normalization?",
    );
    let setup = vec![
        (NCRYPT_EXPORT_POLICY_PROPERTY, u32_le(0), false),
        (
            NCRYPT_KEY_USAGE_PROPERTY,
            u32_le(NCRYPT_ALLOW_SIGNING_FLAG),
            false,
        ),
    ];
    let Some(key) = create_key(
        prov,
        st,
        &mut s,
        "ecdsa",
        NCRYPT_ECDSA_P256_ALGORITHM,
        &setup,
    ) else {
        st.answer("ecdsa_p256", json!("create_failed"));
        return s.finish(Status::Fail);
    };
    let Some(public) = export_ecc_public(&mut s, &key, "ecdsa") else {
        st.answer("ecdsa_p256", json!("public key export failed"));
        st.ecdsa = None;
        return s.finish(Status::Partial);
    };
    let mut lens = std::collections::BTreeSet::new();
    let (mut high, mut verified, mut tamper_rejected, mut high_rejected) = (0, 0, 0, 0);
    let mut done = 0;
    let mut times = Vec::new();
    let mut first_error = None;
    for _ in 0..opts.sign_rounds {
        let msg = random_bytes(64);
        let digest: [u8; 32] = Sha256::digest(&msg).into();
        let t = Instant::now();
        let sig = match key.sign_hash(&digest) {
            Ok(v) => v,
            Err(e) => {
                first_error = Some(e);
                break;
            }
        };
        times.push(t.elapsed());
        done += 1;
        lens.insert(sig.len());
        // CNG documents r||s for ECDSA; accept DER too, so a surprise is measured, not lost.
        let sig = if sig.len() == 64 {
            sig
        } else {
            match der_to_rs(&sig) {
                Ok(rs) => rs.to_vec(),
                Err(_) => continue,
            }
        };
        if !is_low_s(&sig).unwrap_or(true) {
            high += 1;
            if verify(&public, &msg, &sig) == Err(HpkeError::HighS) {
                high_rejected += 1;
            }
        }
        let Ok(norm) = normalize_low_s(&sig) else {
            continue;
        };
        if verify(&public, &msg, &norm).is_ok() && verify_prehash(&public, &digest, &norm).is_ok() {
            verified += 1;
        }
        let mut other = msg.clone();
        other[0] ^= 1;
        if verify(&public, &other, &norm).is_err() {
            tamper_rejected += 1;
        }
    }
    if let Some(e) = &first_error {
        s.err(e);
    } else {
        s.ok("NCryptSignHash, every round");
    }
    s.set(
        "signatures",
        json!({
            "requested": opts.sign_rounds,
            "produced": done,
            "lengths": lens.iter().collect::<Vec<_>>(),
            "format": "expected r||s, 64 bytes (CNG ECDSA output)",
            "high_s": high,
            "high_s_refused_by_verifier_before_normalization": high_rejected,
            "verified_after_low_s_normalization": verified,
            "tampered_message_rejected": tamper_rejected,
            "median_ms_per_signature": median_ms(&mut times),
        }),
    );
    let pass = done == opts.sign_rounds
        && verified == done
        && tamper_rejected == done
        && high_rejected == high;
    st.answer("ecdsa_p256", json!(if pass { "pass" } else { "fail" }));
    st.answer("ecdsa_high_s", json!(format!("{high}/{done}")));
    st.ecdsa = Some((key, public));
    s.finish(if pass { Status::Pass } else { Status::Partial })
}

/// Step 4.
pub(crate) fn rsa_oaep(prov: &Provider, st: &mut State) -> Value {
    let mut s = Step::new(
        "4",
        "rsa_oaep_fallback",
        "Fallback check: does a persisted PCP RSA-2048 key decrypt RSA-OAEP-SHA256 ciphertext made in software? (Not part of ARG-S1; see README.)",
    );
    for (label, p) in [
        (
            "PCP_TPM_IFX_RSA_KEYGEN_VULNERABILITY",
            NCRYPT_PCP_TPM_IFX_RSA_KEYGEN_VULNERABILITY_PROPERTY,
        ),
        (
            "PCP_TPM_IFX_RSA_KEYGEN_PROHIBITED",
            NCRYPT_PCP_TPM_IFX_RSA_KEYGEN_PROHIBITED_PROPERTY,
        ),
    ] {
        let (v, _) = prop(prov.object(), p, true);
        s.set(label, v);
    }
    let setup = vec![
        (NCRYPT_LENGTH_PROPERTY, u32_le(2048), true),
        (NCRYPT_EXPORT_POLICY_PROPERTY, u32_le(0), false),
        (
            NCRYPT_KEY_USAGE_PROPERTY,
            u32_le(NCRYPT_ALLOW_DECRYPT_FLAG),
            false,
        ),
    ];
    let Some(key) = create_key(prov, st, &mut s, "rsa-oaep", NCRYPT_RSA_ALGORITHM, &setup) else {
        st.answer("rsa_oaep_sha256", json!("create_failed"));
        return s.finish(Status::Fail);
    };
    let Some(blob) = s.track(
        "NCryptExportKey(RSAPUBLICBLOB)",
        key.export(BCRYPT_RSAPUBLIC_BLOB),
    ) else {
        st.answer("rsa_oaep_sha256", json!("public key export failed"));
        return s.finish(Status::Partial);
    };
    let blob = blob.to_vec();
    match parse_rsa_public_blob(&blob) {
        Ok(k) => s.set(
            "public_key",
            json!({ "bit_length": k.bit_length, "exponent": hex(&k.exponent), "modulus_len": k.modulus.len() }),
        ),
        Err(e) => s.note(format!("cannot parse BCRYPT_RSAPUBLIC_BLOB: {e}")),
    }
    // TPM 2.0 TPM2_RSA_Decrypt returns TPM_RC_VALUE for a non-empty label that does not end in
    // 0x00 (reference implementation RSA_Decrypt.c), so a label passed through by the PCP must
    // carry its NUL. Counted: the empty label and a NUL-terminated label (NUL included on both
    // sides). Diagnostics, not counted: the unterminated label, and a cross case (encrypt with
    // the NUL, decrypt without) that shows whether the PCP appends the NUL itself.
    let mut cases = Vec::new();
    let mut ok = 0;
    let defs: [(&str, &[u8], &[u8], bool); 4] = [
        ("empty label", b"", b"", true),
        (
            "NUL-terminated label",
            b"arg spike label\0",
            b"arg spike label\0",
            true,
        ),
        (
            "diagnostic: unterminated label (TPM 2.0 requires a NUL-terminated label)",
            b"arg spike label",
            b"arg spike label",
            false,
        ),
        (
            "diagnostic: encrypted with the NUL, decrypted without (does the PCP append it?)",
            b"arg spike label\0",
            b"arg spike label",
            false,
        ),
    ];
    for (case, enc_label, dec_label, counted) in defs {
        let pt = random_bytes(32);
        let mut entry = match sys::software_rsa_oaep_encrypt(&blob, &pt, enc_label) {
            Err(e) => json!({ "encrypt": e.to_json() }),
            Ok(ct) => {
                let dec = key.decrypt_oaep_sha256(&ct, dec_label);
                let mut bad = ct.clone();
                bad[10] ^= 1;
                let tampered_refused = key.decrypt_oaep_sha256(&bad, dec_label).is_err();
                match dec {
                    Ok(p) if p[..] == pt[..] => {
                        ok += usize::from(counted);
                        json!({ "result": "decrypted, plaintext equal", "tampered_ciphertext_refused": tampered_refused })
                    }
                    Ok(_) => json!({ "result": "decrypted, PLAINTEXT DIFFERENT" }),
                    Err(e) => json!({ "result": "decrypt failed", "error": e.to_json() }),
                }
            }
        };
        entry["case"] = json!(case);
        entry["counted"] = json!(counted);
        entry["encrypt_label_len"] = json!(enc_label.len());
        entry["decrypt_label_len"] = json!(dec_label.len());
        cases.push(entry);
    }
    s.set(
        "software_encrypt",
        json!("BCryptEncrypt, Microsoft Primitive Provider, BCRYPT_PAD_OAEP with SHA-256"),
    );
    s.set("cases", json!(cases));
    st.answer(
        "rsa_oaep_sha256",
        json!(match ok {
            2 => "pass (empty and NUL-terminated label)",
            0 => "fail",
            _ => "partial (see step 4)",
        }),
    );
    st.rsa = Some((key, blob));
    s.finish(Status::from_counts(ok, 2))
}

fn fw_version(b: &[u8]) -> Value {
    if b.len() == 8 {
        let w: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        json!(format!("{}.{}.{}.{}", w[0], w[1], w[2], w[3]))
    } else {
        Value::Null
    }
}

/// Parses the opaque PCP key blob and compares it with the exported public key.
fn opaque_blob_report(
    st: &mut State,
    role: &'static str,
    blob: &[u8],
    expected_sec1: Option<&[u8; 65]>,
    tpm2b_name: Option<&[u8]>,
) -> Value {
    let k = match parse_pcp_key_blob(blob) {
        Ok(k) => k,
        Err(e) => {
            return json!({ "len": blob.len(), "parse": format!("not a PCP key blob: {e}"), "first_dwords": blobs::claim_summary(blob) });
        }
    };
    st.opaque_privates.push((role, k.private.to_vec()));
    let tpmt = tpm::strip_tpm2b_public(k.public);
    let mut v = json!({
        "len": blob.len(),
        "magic": "PCPM",
        "tpm_type": k.tpm_type,
        "flags": format!("0x{:X}", k.flags),
        "public_area_len": k.public.len(),
        "private_area_len": k.private.len(),
        "other_section_lengths": k.other_lengths,
        "private_area_is_encrypted_by_the_tpm": "TPM2B_PRIVATE: encrypted and integrity-protected under the parent storage key (TPM 2.0 Part 1); not usable without this TPM",
    });
    match tpm::parse_tpmt_public(tpmt) {
        Ok(p) => {
            v["tpmt_public"] = tpmt_json(&p);
            if let (Some(exp), Some(got)) = (expected_sec1, p.p256_sec1()) {
                v["matches_exported_public_key"] = json!(exp == &got);
            }
            if let Some(name) = tpm::object_name(tpmt, p.name_alg) {
                v["computed_name"] = json!(hex(&name));
                if let Some(n) = tpm2b_name {
                    // PCP_TPM2BNAME may carry the 2-byte TPM2B size in front.
                    let n = if n.len() == name.len() + 2 {
                        &n[2..]
                    } else {
                        n
                    };
                    v["matches_PCP_TPM2BNAME"] = json!(n == name.as_slice());
                }
            }
        }
        Err(e) => v["tpmt_public"] = json!(format!("parse error: {e}")),
    }
    v
}

fn tpmt_json(p: &TpmtPublic) -> Value {
    let detail = match &p.detail {
        PublicDetail::Ecc {
            symmetric,
            scheme,
            scheme_hash,
            curve,
            kdf,
            ..
        } => json!({
            "symmetric": alg::name(*symmetric),
            "scheme": alg::name(*scheme),
            "scheme_hash": scheme_hash.and_then(alg::name),
            "curve": format!("0x{curve:04X}"),
            "curve_is_nist_p256": *curve == tpm::TPM_ECC_NIST_P256,
            "kdf": alg::name(*kdf),
        }),
        PublicDetail::Rsa {
            symmetric,
            scheme,
            scheme_hash,
            key_bits,
            exponent,
            modulus_len,
        } => json!({
            "symmetric": alg::name(*symmetric),
            "scheme": alg::name(*scheme),
            "scheme_hash": scheme_hash.and_then(alg::name),
            "key_bits": key_bits,
            "exponent": exponent,
            "modulus_len": modulus_len,
        }),
    };
    json!({
        "type": alg::name(p.alg),
        "name_alg": alg::name(p.name_alg),
        "object_attributes": format!("0x{:08X}", p.attributes),
        "object_attribute_names": tpm::object_attribute_names(p.attributes),
        "fixed_tpm": p.attributes & tpm::ATTR_FIXED_TPM != 0,
        "fixed_parent": p.attributes & tpm::ATTR_FIXED_PARENT != 0,
        "sensitive_data_origin": p.attributes & tpm::ATTR_SENSITIVE_DATA_ORIGIN != 0,
        "no_da": p.attributes & tpm::ATTR_NO_DA != 0,
        "auth_policy_len": p.auth_policy_len,
        "parameters": detail,
    })
}

/// Records a call in the step's call list and returns its report form: `"ok"` or the error.
fn record<T>(s: &mut Step, label: &str, r: &Result<T, WinErr>) -> Value {
    match r {
        Ok(_) => {
            s.ok(label);
            json!("ok")
        }
        Err(e) => {
            s.err(e);
            e.to_json()
        }
    }
}

/// An error's name, or its code when the probe has no name for it.
fn err_text(e: &WinErr) -> String {
    match e.name() {
        Some(n) => format!("{n} {}", code_hex(e.code)),
        None => code_hex(e.code),
    }
}

/// One PCP ECDH (TRUNCATE) with a fresh software peer, compared with software Z for `public`.
/// Returns whether Z matched (in either byte order) and a description.
fn one_ecdh(
    prov: &Provider,
    key: &Key,
    magic: u32,
    public: &[u8; 65],
) -> Result<(bool, String), WinErr> {
    let (peer, sw) = software_peer(public);
    let raw = pcp_raw_z(prov, key, magic, &peer)?;
    Ok(match zorder::classify(&raw, &sw) {
        m @ (ZMatch::LittleEndian | ZMatch::BigEndian | ZMatch::Both) => (
            true,
            format!(
                "Z matches software ({}, {} bytes)",
                zmatch_str(m),
                raw.len()
            ),
        ),
        m => (
            false,
            format!(
                "Z does not match software ({}, {} bytes)",
                zmatch_str(m),
                raw.len()
            ),
        ),
    })
}

/// One `NCryptSignHash` of a random message's SHA-256, verified in software against `public`
/// after low-S normalization. Returns whether it verified and a description.
fn one_signature(key: &Key, public: &[u8; 65]) -> Result<(bool, String), WinErr> {
    let msg = random_bytes(64);
    let digest: [u8; 32] = Sha256::digest(&msg).into();
    let sig = key.sign_hash(&digest)?;
    let rs = if sig.len() == 64 {
        let mut a = [0u8; 64];
        a.copy_from_slice(&sig);
        Ok(a)
    } else {
        der_to_rs(&sig)
    };
    Ok(match rs.and_then(|r| normalize_low_s(&r)) {
        Ok(norm) if verify(public, &msg, &norm).is_ok() => (
            true,
            "signature verified in software after low-S normalization".to_string(),
        ),
        Ok(_) => (
            false,
            "signature does not verify against the public key".to_string(),
        ),
        Err(e) => (false, format!("signature not decoded: {e}")),
    })
}

/// What one of step 5's no-DA keys showed.
struct NoDaOutcome {
    /// `NCryptSetProperty(PCP_NO_DA_PROTECTION)` succeeded before finalization.
    set_ok: bool,
    /// The key exists (`NCryptFinalizeKey` succeeded).
    created: bool,
    /// The noDA bit of the key's TPMT_PUBLIC (`None`: the OpaqueKeyBlob did not parse).
    no_da_bit: Option<bool>,
}

/// Creates one no-DA key for [`no_da_keys`]: (record, outcome, summary text).
fn no_da_key(
    prov: &Provider,
    st: &mut State,
    s: &mut Step,
    role: &'static str,
    alg: PCWSTR,
    usage: u32,
) -> (Value, NoDaOutcome, String) {
    let mut rec = Map::new();
    let mut outcome = NoDaOutcome {
        set_ok: false,
        created: false,
        no_da_bit: None,
    };
    let name = format!("{KEY_NAME_PREFIX}{}-{role}", st.run_id);
    let alg_text = pcwstr_text(alg);
    let created = Key::create_persisted(prov, alg, &name);
    rec.insert(
        "create".into(),
        record(
            s,
            &format!("NCryptCreatePersistedKey({alg_text}, {name})"),
            &created,
        ),
    );
    let key = match created {
        Ok(k) => k,
        Err(e) => {
            return (
                Value::Object(rec),
                outcome,
                format!("create_failed: {}", err_text(&e)),
            );
        }
    };
    st.created.push(CreatedKey {
        name: name.clone(),
        role,
        algorithm: alg_text,
        finalized: false,
    });
    let r = set_property(key.object(), NCRYPT_EXPORT_POLICY_PROPERTY, &u32_le(0));
    rec.insert(
        "export_policy_0".into(),
        record(s, "NCryptSetProperty(Export Policy)", &r),
    );
    let r = set_property(key.object(), NCRYPT_KEY_USAGE_PROPERTY, &u32_le(usage));
    rec.insert(
        "key_usage".into(),
        record(s, "NCryptSetProperty(Key Usage)", &r),
    );
    let label = "NCryptSetProperty(PCP_NO_DA_PROTECTION) before NCryptFinalizeKey";
    let dword = set_property(
        key.object(),
        NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY,
        &u32_le(1),
    );
    let mut attempts =
        vec![json!({ "value": "DWORD 1 (4 bytes)", "result": record(s, label, &dword) })];
    outcome.set_ok = dword.is_ok();
    if let Err(e) = &dword
        && !e.is_tpm_class()
    {
        let byte = set_property(key.object(), NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY, &[1u8]);
        attempts.push(json!({ "value": "BYTE 1 (1 byte)", "result": record(s, label, &byte) }));
        outcome.set_ok = byte.is_ok();
    }
    rec.insert("set_no_da_before_finalize".into(), json!(attempts));
    let t = Instant::now();
    let fin = key.finalize();
    rec.insert("finalize_ms".into(), json!(ms(t.elapsed())));
    rec.insert(
        "finalize".into(),
        record(s, &format!("NCryptFinalizeKey({role})"), &fin),
    );
    let set_text = if outcome.set_ok {
        "property accepted"
    } else {
        "property refused"
    };
    if let Err(e) = fin {
        return (
            Value::Object(rec),
            outcome,
            format!("{set_text}; NCryptFinalizeKey failed: {}", err_text(&e)),
        );
    }
    outcome.created = true;
    if let Some(c) = st.created.iter_mut().find(|c| c.name == name) {
        c.finalized = true;
    }
    let (pv, _) = prop(key.object(), NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY, true);
    rec.insert("PCP_NO_DA_PROTECTION_after_finalize".into(), pv);
    let public = export_ecc_public_with_magic(s, &key, role);
    match key.export(BCRYPT_OPAQUE_KEY_BLOB) {
        Ok(b) => {
            let b = b.to_vec();
            let r = opaque_blob_report(st, role, &b, public.as_ref().map(|(p, _)| p), None);
            outcome.no_da_bit = r
                .get("tpmt_public")
                .and_then(|t| t.get("no_da"))
                .and_then(Value::as_bool);
            rec.insert("opaque_key_blob".into(), r);
        }
        Err(e) => {
            s.err(&e);
            rec.insert("opaque_key_blob".into(), e.to_json());
        }
    }
    let used = match public {
        None => Err("not used: public key export failed".to_string()),
        Some((pk, own_magic)) if usage == NCRYPT_ALLOW_KEY_AGREEMENT_FLAG => {
            let magic = choose_peer_magic(prov, s, own_magic);
            one_ecdh(prov, &key, magic, &pk).map_err(|e| {
                s.err(&e);
                format!("ECDH refused: {}", err_text(&e))
            })
        }
        Some((pk, _)) => one_signature(&key, &pk).map_err(|e| {
            s.err(&e);
            format!("NCryptSignHash refused: {}", err_text(&e))
        }),
    };
    let use_text = match used {
        Ok((_, t)) | Err(t) => t,
    };
    rec.insert("used_once".into(), json!(use_text));
    let bit_text = match outcome.no_da_bit {
        Some(true) => "noDA set",
        Some(false) => "noDA clear",
        None => "noDA unknown (OpaqueKeyBlob not parsed)",
    };
    st.no_da.push((role, key));
    (
        Value::Object(rec),
        outcome,
        format!("{set_text}; key created; {bit_text}; used once: {use_text}"),
    )
}

/// Step 5, part `no_da_before_finalize`: spec 07 section 3.1's fallback (finding R2-026). One
/// ECDH P-256 and one ECDSA P-256 key with `NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY` set before
/// `NCryptFinalizeKey`, otherwise made as steps 2 and 3 make theirs.
/// - A refused property does not abandon the key: it is finalized anyway, so its TPMT_PUBLIC
///   shows what the PCP does by default.
/// - The value's format is not documented (Microsoft Learn's key storage property list has no
///   PCP entries; read 2026-12-08). The probe writes a DWORD 1 and, if that is refused with an
///   error that is not TPM-class, a single byte 1 [unverified which the PCP expects]. Step 5
///   also reads the property back from every key, which shows its stored form.
/// - Each key is used once, so a run during a TPM lockout (manual test W6) shows whether a
///   noDA key keeps working.
///
/// The keys are deleted in step 8 with the others (kept with `--keep`). Their export refusals
/// are not counted in `export_refused`.
fn no_da_keys(prov: &Provider, st: &mut State, s: &mut Step) {
    let mut data = Map::new();
    let mut texts = Map::new();
    let mut outcomes = Vec::new();
    for (role, alg, usage) in [
        (
            "ecdh-noda",
            NCRYPT_ECDH_P256_ALGORITHM,
            NCRYPT_ALLOW_KEY_AGREEMENT_FLAG,
        ),
        (
            "ecdsa-noda",
            NCRYPT_ECDSA_P256_ALGORITHM,
            NCRYPT_ALLOW_SIGNING_FLAG,
        ),
    ] {
        let (rec, outcome, text) = no_da_key(prov, st, s, role, alg, usage);
        data.insert(role.into(), rec);
        let short = if role == "ecdh-noda" { "ecdh" } else { "ecdsa" };
        texts.insert(short.into(), json!(text));
        outcomes.push(outcome);
    }
    let verdict = if outcomes
        .iter()
        .all(|o| o.set_ok && o.no_da_bit == Some(true))
    {
        "yes: the property was accepted before finalizing and both keys carry noDA"
    } else if outcomes.iter().all(|o| o.no_da_bit == Some(true)) {
        "noDA set on both keys, but the property was refused for at least one (the PCP's default?)"
    } else if outcomes
        .iter()
        .any(|o| o.set_ok && o.no_da_bit == Some(false))
    {
        "no: the property was accepted, but at least one key has noDA clear"
    } else if outcomes.iter().any(|o| o.no_da_bit == Some(false)) {
        "no: the property was refused and at least one key has noDA clear"
    } else if outcomes.iter().any(|o| !o.created) {
        "no answer: at least one key was not created"
    } else {
        "no answer: the noDA bit could not be read"
    };
    texts.insert("verdict".into(), json!(verdict));
    st.answer("pcp_no_da_settable", Value::Object(texts));
    s.set("no_da_before_finalize", Value::Object(data));
}

/// Step 5.
pub(crate) fn properties(prov: &Provider, st: &mut State, opts: &Options) -> Value {
    let mut s = Step::new(
        "5",
        "key_properties_and_storage",
        "Is export refused? What do the provider's platform-type and TPM-version properties say? Which TPM attributes do the keys carry, and where do their files live? Can NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY be set before NCryptFinalizeKey, and does the key then carry noDA?",
    );
    let mut pv = Map::new();
    for (label, p, show) in [
        ("PCP_PLATFORM_TYPE", NCRYPT_PCP_PLATFORM_TYPE_PROPERTY, true),
        (
            "PCP_PROVIDER_VERSION",
            NCRYPT_PCP_PROVIDER_VERSION_PROPERTY,
            true,
        ),
        ("PCP_TPM_VERSION", NCRYPT_PCP_TPM_VERSION_PROPERTY, true),
        (
            "PCP_TPM_MANUFACTURER_ID",
            NCRYPT_PCP_TPM_MANUFACTURER_ID_PROPERTY,
            true,
        ),
        (
            "PCP_TPM_FW_VERSION",
            NCRYPT_PCP_TPM_FW_VERSION_PROPERTY,
            true,
        ),
        ("Impl Type", NCRYPT_IMPL_TYPE_PROPERTY, true),
        ("Version", NCRYPT_VERSION_PROPERTY, true),
    ] {
        let (mut v, bytes) = prop(prov.object(), p, show);
        if label == "PCP_TPM_FW_VERSION"
            && let Some(b) = &bytes
        {
            v["decoded"] = fw_version(b);
        }
        if label == "PCP_TPM_MANUFACTURER_ID"
            && let Some(b) = &bytes
            && b.len() == 4
        {
            // Stored as a little-endian DWORD of the big-endian TPM_PT_MANUFACTURER value
            // [unverified]; both readings are shown.
            let le = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            v["as_four_cc"] = json!(tpm::four_cc(le));
            v["as_four_cc_byte_swapped"] = json!(tpm::four_cc(le.swap_bytes()));
        }
        pv.insert(label.to_string(), v);
    }
    pv.insert(
        "PCP_ALTERNATE_KEY_STORAGE_LOCATION".into(),
        path_property(
            st,
            prov.object(),
            NCRYPT_PCP_ALTERNATE_KEY_STORAGE_LOCATION_PROPERTY,
        ),
    );
    if let Some(t) = pv
        .get("PCP_PLATFORM_TYPE")
        .and_then(|v| v.get("string"))
        .cloned()
    {
        st.answer("pcp_platform_type", t);
    }
    s.set("provider_properties", Value::Object(pv));

    let mut keys_v = Map::new();
    let mut export_refusals = 0;
    let mut export_checks = 0;
    let roles: Vec<(&'static str, bool)> = vec![
        ("ecdh", st.ecdh.is_some()),
        ("ecdsa", st.ecdsa.is_some()),
        ("rsa-oaep", st.rsa.is_some()),
    ];
    for (role, present) in roles {
        if !present {
            continue;
        }
        let (obj, private_blob, expected) = match role {
            "ecdh" => {
                let (k, p) = st.ecdh.as_ref().expect("present");
                (k.object(), BCRYPT_ECCPRIVATE_BLOB, Some(*p))
            }
            "ecdsa" => {
                let (k, p) = st.ecdsa.as_ref().expect("present");
                (k.object(), BCRYPT_ECCPRIVATE_BLOB, Some(*p))
            }
            _ => {
                let (k, _) = st.rsa.as_ref().expect("present");
                (k.object(), BCRYPT_RSAPRIVATE_BLOB, None)
            }
        };
        let key: &Key = match role {
            "ecdh" => &st.ecdh.as_ref().expect("present").0,
            "ecdsa" => &st.ecdsa.as_ref().expect("present").0,
            _ => &st.rsa.as_ref().expect("present").0,
        };
        let mut kv = Map::new();
        let mut kp = Map::new();
        for (label, p, show) in [
            ("Export Policy", NCRYPT_EXPORT_POLICY_PROPERTY, true),
            ("Algorithm Name", NCRYPT_ALGORITHM_PROPERTY, true),
            ("Key Usage", NCRYPT_KEY_USAGE_PROPERTY, true),
            ("UI Policy", NCRYPT_UI_POLICY_PROPERTY, true),
            (
                "PCP_KEY_USAGE_POLICY",
                NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY,
                true,
            ),
            (
                "PCP_EXPORT_ALLOWED",
                NCRYPT_PCP_EXPORT_ALLOWED_PROPERTY,
                true,
            ),
            (
                "PCP_PASSWORD_REQUIRED",
                NCRYPT_PCP_PASSWORD_REQUIRED_PROPERTY,
                true,
            ),
            (
                "PCP_NO_DA_PROTECTION",
                NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY,
                true,
            ),
            ("PCP_PLATFORM_TYPE", NCRYPT_PCP_PLATFORM_TYPE_PROPERTY, true),
            (
                "PCP_PLATFORMHANDLE",
                NCRYPT_PCP_PLATFORMHANDLE_PROPERTY,
                true,
            ),
            ("PCP_TPM2BNAME", NCRYPT_PCP_TPM2BNAME_PROPERTY, true),
        ] {
            let (v, _) = prop(obj, p, show);
            kp.insert(label.to_string(), v);
        }
        kp.insert(
            "Unique Name".into(),
            path_property(st, obj, NCRYPT_UNIQUE_NAME_PROPERTY),
        );
        let policy = get_property(obj, NCRYPT_EXPORT_POLICY_PROPERTY).ok();
        let tpm2b_name = get_property(obj, NCRYPT_PCP_TPM2BNAME_PROPERTY).ok();
        kv.insert("properties".into(), Value::Object(kp));

        // Export attempts that must fail.
        let mut attempts = Map::new();
        let mut refused_all = true;
        for (label, blob_type) in [
            ("private_blob", private_blob),
            ("PKCS8_PRIVATEKEY", NCRYPT_PKCS8_PRIVATE_KEY_BLOB),
        ] {
            export_checks += 1;
            match key.export(blob_type) {
                Err(e) => {
                    export_refusals += 1;
                    attempts.insert(
                        label.into(),
                        json!({ "refused": true, "error": e.to_json() }),
                    );
                }
                Ok(b) => {
                    refused_all = false;
                    attempts.insert(
                        label.into(),
                        json!({ "refused": false, "finding": "private key export succeeded", "len": b.len() }),
                    );
                }
            }
        }
        // Try to turn export on after finalization.
        let allow = u32_le(NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG);
        export_checks += 1;
        match set_property(obj, NCRYPT_EXPORT_POLICY_PROPERTY, &allow) {
            Err(e) => {
                export_refusals += 1;
                attempts.insert(
                    "set_export_policy_after_finalize".into(),
                    json!({ "refused": true, "policy_set_accepted": false, "error": e.to_json() }),
                );
            }
            Ok(()) => {
                // The PCP took the new policy. Export is still refused if the private export
                // that follows fails; only a successful export is a finding.
                let again = key.export(private_blob);
                let refused = again.is_err();
                if refused {
                    export_refusals += 1;
                } else {
                    refused_all = false;
                }
                attempts.insert(
                    "set_export_policy_after_finalize".into(),
                    json!({
                        "refused": refused,
                        "policy_set_accepted": true,
                        "private_export_afterwards": match again {
                            Ok(b) => json!({ "finding": "private key export succeeded", "len": b.len() }),
                            Err(e) => e.to_json(),
                        },
                    }),
                );
            }
        }
        kv.insert("export_attempts".into(), Value::Object(attempts));
        kv.insert(
            "export_policy_is_zero".into(),
            json!(policy.as_deref() == Some(&[0, 0, 0, 0][..])),
        );
        kv.insert("private_export_refused".into(), json!(refused_all));

        // The TPM-wrapped blob, which is what a copy of the key file contains.
        match key.export(BCRYPT_OPAQUE_KEY_BLOB) {
            Ok(b) => {
                let b = b.to_vec();
                let r = opaque_blob_report(st, role, &b, expected.as_ref(), tpm2b_name.as_deref());
                kv.insert("opaque_key_blob".into(), r);
            }
            Err(e) => {
                kv.insert("opaque_key_blob".into(), e.to_json());
            }
        }
        keys_v.insert(role.to_string(), Value::Object(kv));
    }
    s.set("keys", Value::Object(keys_v));
    st.answer(
        "export_refused",
        json!(format!(
            "{export_refusals}/{export_checks} export attempts refused"
        )),
    );
    if let Some(attrs) = s
        .data
        .get("keys")
        .and_then(|k| k.get("ecdh"))
        .and_then(|k| k.get("opaque_key_blob"))
        .and_then(|k| k.get("tpmt_public"))
        .and_then(|k| k.get("object_attribute_names"))
        .cloned()
    {
        st.answer("ecdh_key_tpm_attributes", attrs);
    }

    // Spec 07 section 3.1's fallback. Before the file scan, so these keys' files are listed too.
    no_da_keys(prov, st, &mut s);

    // Key files: what appeared in the Crypto directories since the probe started.
    let (after, errors) = sys::snapshot_files(&key_dirs(), 6, 20_000);
    let mut new_files = Vec::new();
    if let Some(before) = &st.files_before {
        for (path, (size, mtime)) in &after {
            let changed = match before.get(path) {
                None => true,
                Some((s0, m0)) => s0 != size || m0 != mtime,
            };
            if !changed {
                continue;
            }
            let contents = std::fs::read(path).ok();
            let holds: Vec<&str> = st
                .opaque_privates
                .iter()
                .filter(|(_, p)| {
                    p.len() > 8
                        && contents
                            .as_ref()
                            .is_some_and(|c| c.windows(p.len()).any(|w| w == p.as_slice()))
                })
                .map(|(r, _)| *r)
                .collect();
            new_files.push(json!({
                "path": st.redact(path),
                "new": !before.contains_key(path),
                "size": size,
                "first_8_bytes": contents.as_ref().map(|c| hex(&c[..c.len().min(8)])),
                "contains_tpm2b_private_of": holds,
            }));
            st.new_files.push(path.clone());
        }
    }
    let dirs: std::collections::BTreeSet<String> = st
        .new_files
        .iter()
        .filter_map(|p| p.parent())
        .map(|p| st.redact(p))
        .collect();
    st.answer("key_file_directories", json!(dirs));
    s.set(
        "key_files",
        json!({
            "watched": key_dirs().iter().map(|p| st.redact(p)).collect::<Vec<_>>(),
            "new_or_changed": new_files,
            "unreadable": errors.iter().map(|e| crate::report::redact_path(e, &st.redact)).collect::<Vec<_>>(),
        }),
    );
    if !opts.include_identifiers {
        s.note(
            "Unique Name values are file or container names; they identify keys, not the machine.",
        );
    }
    let status = if export_checks > 0 && export_refusals == export_checks {
        Status::Pass
    } else if export_checks == 0 {
        Status::Skipped
    } else {
        Status::Partial
    };
    s.finish(status)
}

fn cert_json(c: &CertInfo, include_identifiers: bool) -> Value {
    // Validity to the second can narrow down one chip; without identifiers, keep the day only.
    let date = |t: i64| {
        let full = unix_to_iso8601(t);
        if include_identifiers {
            full
        } else {
            full[..10].to_string()
        }
    };
    let mut v = json!({
        "issuer": c.issuer,
        "subject": c.subject,
        "not_before": date(c.not_before),
        "not_after": date(c.not_after),
        "signature_algorithm_oid": c.signature_algorithm,
        "public_key_algorithm_oid": c.public_key_algorithm,
        "extension_oids": c.extension_oids,
        "authority_info_access": c.authority_info_access,
        "subject_alt_name": c.subject_alt_name,
        "der_len": c.der.len(),
    });
    if include_identifiers {
        v["der_hex"] = json!(hex(&c.der));
        v["sha256"] = json!(hex(&Sha256::digest(&c.der)));
    }
    v
}

/// Interprets an EK certificate property: a certificate-store handle (pointer-sized, as
/// go-attestation reads `PCP_*EKNVCERT`) or a DER certificate.
fn ek_cert_property(bytes: &[u8], include_identifiers: bool) -> (Value, usize) {
    if bytes.len() == std::mem::size_of::<usize>() {
        let mut a = [0u8; std::mem::size_of::<usize>()];
        a.copy_from_slice(bytes);
        let h = usize::from_le_bytes(a);
        if h == 0 {
            return (json!({ "format": "null store handle" }), 0);
        }
        // SAFETY: the PCP returned a store handle the caller now owns (go-attestation closes
        // it with CertCloseStore after enumerating, as certs_from_store does).
        let certs = unsafe { sys::certs_from_store(HCERTSTORE(h as *mut core::ffi::c_void)) };
        let n = certs.len();
        (
            json!({
                "format": "HCERTSTORE handle",
                "certificates": certs.iter().map(|c| cert_json(c, include_identifiers)).collect::<Vec<_>>(),
            }),
            n,
        )
    } else if bytes.first() == Some(&0x30) {
        match sys::cert_from_der(bytes) {
            Some(c) => (
                json!({ "format": "DER certificate", "certificates": [cert_json(&c, include_identifiers)] }),
                1,
            ),
            None => (
                json!({ "format": "starts like DER but crypt32 rejected it", "len": bytes.len() }),
                0,
            ),
        }
    } else {
        (
            json!({ "format": "unknown", "len": bytes.len(), "first_4_bytes": hex(&bytes[..bytes.len().min(4)]) }),
            0,
        )
    }
}

/// Verifies a WebAuthn-format key attestation statement from NCryptCreateClaim.
fn verify_webauthn(blob: &[u8], nonce: &[u8], subject_pub: &[u8; 65], aik: &Aik) -> Value {
    let stmt = match parse_webauthn_statement(blob) {
        Ok(s) => s,
        Err(e) => {
            return json!({ "parse": format!("not a 'KAWA' statement: {e}"), "summary": blobs::claim_summary(blob) });
        }
    };
    let mut v = json!({
        "version": stmt.version,
        "certify_info_len": stmt.certify_info.len(),
        "signature_len": stmt.signature.len(),
        "tpm_public_len": stmt.tpm_public.len(),
    });
    let mut checks = Map::new();
    let attest = tpm::parse_attest(stmt.certify_info);
    match &attest {
        Ok(a) => {
            checks.insert("tpms_attest_parses".into(), json!(true));
            checks.insert(
                "type_is_attest_certify".into(),
                json!(a.attest_type == tpm::TPM_ST_ATTEST_CERTIFY),
            );
            checks.insert(
                "extra_data_equals_nonce".into(),
                json!(a.extra_data == nonce),
            );
            v["clock_info"] = json!({ "reset_count": a.reset_count, "restart_count": a.restart_count, "safe": a.safe });
            v["firmware_version"] = json!(format!("0x{:016X}", a.firmware_version));
        }
        Err(e) => {
            checks.insert("tpms_attest_parses".into(), json!(format!("no: {e}")));
        }
    }
    let tpmt = tpm::strip_tpm2b_public(stmt.tpm_public);
    match tpm::parse_tpmt_public(tpmt) {
        Ok(p) => {
            v["subject_tpmt_public"] = tpmt_json(&p);
            checks.insert(
                "subject_public_key_equals_exported_key".into(),
                json!(p.p256_sec1().as_ref() == Some(subject_pub)),
            );
            if let (Some(name), Ok(a)) = (tpm::object_name(tpmt, p.name_alg), &attest) {
                checks.insert(
                    "certified_name_equals_name_of_subject_public".into(),
                    json!(a.certified.as_ref().map(|(n, _)| n.as_slice()) == Some(name.as_slice())),
                );
            }
            checks.insert(
                "subject_fixed_tpm".into(),
                json!(p.attributes & tpm::ATTR_FIXED_TPM != 0),
            );
        }
        Err(e) => {
            checks.insert(
                "subject_tpmt_public_parses".into(),
                json!(format!("no: {e}")),
            );
        }
    }
    // The AIK's hash: try SHA-256 (ARG-S1) first, then SHA-1. Chromium reports that the PCP
    // fixes ECC identity keys at SHA-1 (crypto/unexportable_key_win.cc), and a SHA-1 result is
    // outside ARG-S1 (spec 07 section 2.3 rule 4): it is reported under its own label, which
    // does not start with "verified", so it never counts as a pass (finding R2-011).
    let sha256: [u8; 32] = Sha256::digest(stmt.certify_info).into();
    let sha1 = sys::sha1(stmt.certify_info);
    if let Err(e) = &sha1 {
        v["sha1_unavailable"] = e.to_json();
    }
    let mut claimed_hash: Option<u16> = None;
    let mut signature_form = "unknown";
    let mut matched_hash: Option<&str> = None;
    let sig_check = if let Some(aik_pub) = &aik.ecc_public {
        let rs = if stmt.signature.len() == 64 {
            signature_form = "raw r||s (statement version 1)";
            let mut a = [0u8; 64];
            a.copy_from_slice(stmt.signature);
            Ok(a)
        } else {
            match tpm::parse_tpmt_signature(stmt.signature) {
                Ok(tpm::TpmtSignature::Ecc { r, s, hash, .. }) => {
                    signature_form = "TPMT_SIGNATURE";
                    claimed_hash = Some(hash);
                    rs_from_components(&r, &s).map_err(|e| e.to_string())
                }
                Ok(_) => Err("not an ECC signature".into()),
                Err(e) => match der_to_rs(stmt.signature) {
                    Ok(rs) => {
                        signature_form = "DER";
                        Ok(rs)
                    }
                    Err(_) => Err(e.to_string()),
                },
            }
        };
        match rs.and_then(|rs| normalize_low_s(&rs).map_err(|e| e.to_string())) {
            Ok(norm) => {
                // ECDSA uses the leftmost min(256, hash length) bits of the hash as an integer
                // (SEC 1 4.1.4), so a 20-byte SHA-1 digest left-padded with 12 zero bytes gives
                // the same integer through verify_prehash.
                let sha1_padded = sha1.as_ref().ok().map(|d| {
                    let mut p = [0u8; 32];
                    p[12..].copy_from_slice(d);
                    p
                });
                if verify_prehash(aik_pub, &sha256, &norm).is_ok() {
                    matched_hash = Some("SHA256");
                    json!(
                        "verified (ECDSA P-256, SHA-256 of certifyInfo, after low-S normalization)"
                    )
                } else if sha1_padded.is_some_and(|d| verify_prehash(aik_pub, &d, &norm).is_ok()) {
                    matched_hash = Some("SHA1");
                    json!("valid only as ECDSA-SHA1 (outside ARG-S1)")
                } else {
                    json!("does not verify as ECDSA-SHA256 or ECDSA-SHA1")
                }
            }
            Err(e) => json!(format!("signature not decoded: {e}")),
        }
    } else if let Some(blob) = &aik.rsa_public_blob {
        let raw = if stmt.signature.len() == 256 {
            signature_form = "raw (statement version 1)";
            Some(stmt.signature.to_vec())
        } else {
            match tpm::parse_tpmt_signature(stmt.signature) {
                Ok(tpm::TpmtSignature::Rsa { sig, hash, .. }) => {
                    signature_form = "TPMT_SIGNATURE";
                    claimed_hash = Some(hash);
                    Some(sig)
                }
                _ => None,
            }
        };
        match raw {
            Some(sig) => {
                match sys::software_rsa_pkcs1_verify(blob, BCRYPT_SHA256_ALGORITHM, &sha256, &sig) {
                    Ok(()) => {
                        matched_hash = Some("SHA256");
                        json!("verified (RSASSA-PKCS1-v1_5, SHA-256 of certifyInfo)")
                    }
                    Err(e256) => {
                        let ok1 = sha1.as_ref().is_ok_and(|d| {
                            sys::software_rsa_pkcs1_verify(blob, BCRYPT_SHA1_ALGORITHM, d, &sig)
                                .is_ok()
                        });
                        if ok1 {
                            matched_hash = Some("SHA1");
                            json!("valid only as RSASSA-SHA1 (outside ARG-S1)")
                        } else {
                            json!({ "result": "does not verify with SHA-256 or SHA-1", "sha256_attempt": e256.to_json() })
                        }
                    }
                }
            }
            None => json!("signature not decoded"),
        }
    } else {
        json!("no AIK public key")
    };
    v["signature_form"] = json!(signature_form);
    v["signature_hash_claimed"] = json!(
        claimed_hash.map(|h| alg::name(h).map_or_else(|| format!("0x{h:04X}"), str::to_string))
    );
    v["aik_signature_hash"] = json!(matched_hash);
    checks.insert("aik_signature".into(), sig_check);
    let other_checks_pass = checks
        .iter()
        .filter(|(k, _)| k.as_str() != "aik_signature")
        .all(|(_, c)| c.as_bool() == Some(true));
    let all_ok = checks.values().all(|c| {
        c.as_bool() == Some(true) || c.as_str().is_some_and(|s| s.starts_with("verified"))
    });
    v["checks"] = Value::Object(checks);
    v["all_checks_pass"] = json!(all_ok);
    v["valid_only_with_sha1"] = json!(other_checks_pass && matched_hash == Some("SHA1"));
    v
}

/// Generic description of a claim whose container format is not documented.
fn describe_claim(blob: &[u8]) -> Value {
    let offsets = tpm::find_generated_magic(blob);
    let attests: Vec<Value> = offsets
        .iter()
        .map(|&o| {
            let mut r = tpm::Reader::new(&blob[o..]);
            let _ = r.u32();
            let ty = r.u16().ok();
            json!({ "offset": o, "type": ty.map(|t| format!("0x{t:04X}")) })
        })
        .collect();
    json!({ "summary": blobs::claim_summary(blob), "tpm_generated_magic_at": attests })
}

fn create_aik(prov: &Provider, st: &mut State, s: &mut Step) -> Option<Aik> {
    let ecc = create_key(
        prov,
        st,
        s,
        "aik-ecdsa",
        NCRYPT_ECDSA_P256_ALGORITHM,
        &[(
            NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY,
            u32_le(NCRYPT_PCP_IDENTITY_KEY),
            true,
        )],
    );
    if let Some(key) = ecc {
        let public = export_ecc_public(s, &key, "aik-ecdsa");
        return Some(Aik {
            key,
            kind: "ECDSA P-256",
            ecc_public: public,
            rsa_public_blob: None,
        });
    }
    s.note("ECDSA P-256 identity key failed; trying RSA-2048 with RSASSA-SHA256 (Chromium's settings). The scheme properties are required: without them the PCP defaults to SHA-1 (Chromium, crypto/unexportable_key_win.cc).");
    let key = create_key(
        prov,
        st,
        s,
        "aik-rsa",
        NCRYPT_RSA_ALGORITHM,
        &[
            (NCRYPT_LENGTH_PROPERTY, u32_le(2048), true),
            (
                NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY,
                u32_le(NCRYPT_PCP_IDENTITY_KEY),
                true,
            ),
            (
                NCRYPT_PCP_RSA_SCHEME_PROPERTY,
                u32_le(u32::from(alg::RSASSA)),
                true,
            ),
            (
                NCRYPT_PCP_RSA_SCHEME_HASH_ALG_PROPERTY,
                u32_le(u32::from(alg::SHA256)),
                true,
            ),
        ],
    )?;
    let blob = s
        .track(
            "NCryptExportKey(RSAPUBLICBLOB, aik-rsa)",
            key.export(BCRYPT_RSAPUBLIC_BLOB),
        )
        .map(|b| b.to_vec());
    Some(Aik {
        key,
        kind: "RSA-2048",
        ecc_public: None,
        rsa_public_blob: blob,
    })
}

/// Sends one command through TBS and parses the response. Errors carry the command's name; a
/// TPM error code inside the response becomes a `TPM_RC` error with its name.
fn tbs_command<T>(
    tbs: &Tbs,
    label: &str,
    cmd: &[u8],
    parse: impl FnOnce(&[u8]) -> Result<T, tpm::ParseError>,
) -> Result<T, WinErr> {
    let resp = tbs.submit(cmd).map_err(|mut e| {
        e.api = format!("Tbsip_Submit_Command({label})");
        e
    })?;
    parse(&resp).map_err(|e| WinErr::tpm_parse(label, &e))
}

/// Credential activation as this user (finding R2-055; spec 07 section 3.9 step 7 relies on it).
///
/// The verifier's half runs on this machine's own TPM through TBS, standing in for a server:
/// TPM2_LoadExternal of the EK public area (PCP_EKPUB's modulus in the TCG default template L-1)
/// into the NULL hierarchy, TPM2_MakeCredential(EK, 32 random bytes, AIK name), then
/// TPM2_FlushContext. None of the three needs authorization. The device's half is what Arg's
/// client would do: NCryptSetProperty(AIK, PCP_TPM12_IDACTIVATION, TPM2B_ID_OBJECT ||
/// TPM2B_ENCRYPTED_SECRET), then NCryptGetProperty of the same property, which must return the
/// 32 bytes (google/go-attestation, attest/pcp_windows.go and key_windows.go, read 2026-12-08).
/// The PCP's TPM2_ActivateCredential uses the AIK's PCP-held authorization and the endorsement
/// hierarchy's; hierarchy authorizations are exempt from dictionary-attack lockout [TPM 2.0
/// Part 1; not re-read this session]. The EK public key and name are identifiers: they are
/// reported only with --include-identifiers.
fn credential_activation(
    prov: &Provider,
    aik: &Aik,
    aik_name: Option<&[u8]>,
    opts: &Options,
) -> Value {
    let mut calls: Vec<Value> = Vec::new();
    let fail = |stage: &str, calls: Vec<Value>| json!({ "result": format!("failed at {stage} (see step 6, credential_activation)"), "calls": calls });
    let Some(aik_name) = aik_name else {
        return json!({ "result": "skipped: the AIK's name is unknown (OpaqueKeyBlob and PCP_TPM2BNAME both unavailable)" });
    };
    // 1. The EK public key, as a verifier would get it from the client.
    let mut ek = None;
    for (label, p) in [
        ("PCP_EKPUB", NCRYPT_PCP_EKPUB_PROPERTY),
        ("PCP_RSA_EKPUB", NCRYPT_PCP_RSA_EKPUB_PROPERTY),
    ] {
        match get_property(prov.object(), p) {
            Ok(b) => match parse_rsa_public_blob(&b) {
                Ok(k) => {
                    calls.push(json!({ "api": format!("NCryptGetProperty({label})"), "ok": true, "len": b.len(), "bit_length": k.bit_length }));
                    ek = Some(k);
                    break;
                }
                Err(e) => calls.push(json!({ "api": format!("NCryptGetProperty({label})"), "ok": true, "len": b.len(), "parse": format!("not a BCRYPT_RSAPUBLIC_BLOB: {e}") })),
            },
            Err(e) => calls.push(e.to_json()),
        }
    }
    let Some(ek) = ek else {
        return fail("reading the RSA EK public key", calls);
    };
    let exponent = ek
        .exponent
        .iter()
        .fold(0u64, |a, b| (a << 8) | u64::from(*b));
    let Some(ek_public) = u32::try_from(exponent)
        .ok()
        .and_then(|e| tpm::ek_rsa2048_default_public(&ek.modulus, e))
    else {
        calls.push(
            json!({ "api": "EK template L-1", "ok": false, "modulus_len": ek.modulus.len() }),
        );
        return fail("building the EK public area (RSA-2048 expected)", calls);
    };
    // 2. The verifier's half, on this TPM.
    let tbs = match Tbs::open() {
        Ok(t) => t,
        Err(e) => {
            calls.push(e.to_json());
            return fail("Tbsi_Context_Create", calls);
        }
    };
    let loaded = tbs_command(
        &tbs,
        "TPM2_LoadExternal(EK public area, TPM_RH_NULL)",
        &tpm::load_external_public_command(&ek_public, tpm::TPM_RH_NULL),
        tpm::parse_load_external_response,
    );
    let (handle, ek_name) = match loaded {
        Ok(x) => x,
        Err(e) => {
            calls.push(e.to_json());
            return fail("TPM2_LoadExternal", calls);
        }
    };
    let name_ok = tpm::object_name(&ek_public, alg::SHA256).as_deref() == Some(ek_name.as_slice());
    let mut ok_call = json!({ "api": "TPM2_LoadExternal(EK public area, TPM_RH_NULL)", "ok": true, "returned_name_equals_computed_name": name_ok });
    if opts.include_identifiers {
        ok_call["ek_name"] = json!(hex(&ek_name));
    }
    calls.push(ok_call);
    let credential = random_bytes(32);
    let made = tbs_command(
        &tbs,
        "TPM2_MakeCredential",
        &tpm::make_credential_command(handle, &credential, aik_name),
        tpm::parse_make_credential_response,
    );
    // Flush whatever MakeCredential did; TBS would also flush it when the context closes.
    let flushed = tbs_command(
        &tbs,
        "TPM2_FlushContext",
        &tpm::flush_context_command(handle),
        tpm::parse_empty_response,
    );
    let made = match made {
        Ok(m) => {
            calls.push(json!({ "api": "TPM2_MakeCredential", "ok": true, "id_object_len": m.id_object.len(), "encrypted_secret_len": m.encrypted_secret.len() }));
            Some(m)
        }
        Err(e) => {
            calls.push(e.to_json());
            None
        }
    };
    match flushed {
        Ok(()) => calls.push(json!({ "api": "TPM2_FlushContext", "ok": true })),
        Err(e) => calls.push(e.to_json()),
    }
    let Some(made) = made else {
        return fail("TPM2_MakeCredential", calls);
    };
    // 3. The device's half, through the PCP.
    let blob = made.activation_blob();
    if let Err(e) = set_property_flags(
        aik.key.object(),
        NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY,
        &blob,
        NCRYPT_FLAGS(0),
    ) {
        calls.push(e.to_json());
        return fail("NCryptSetProperty(PCP_TPM12_IDACTIVATION)", calls);
    }
    calls.push(json!({ "api": "NCryptSetProperty(PCP_TPM12_IDACTIVATION)", "ok": true, "len": blob.len() }));
    let recovered = match get_property(aik.key.object(), NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY) {
        Ok(r) => r,
        Err(e) => {
            calls.push(e.to_json());
            return fail("NCryptGetProperty(PCP_TPM12_IDACTIVATION)", calls);
        }
    };
    calls.push(json!({ "api": "NCryptGetProperty(PCP_TPM12_IDACTIVATION)", "ok": true, "len": recovered.len() }));
    let exact = recovered[..] == credential[..];
    let as_tpm2b =
        recovered.len() == 34 && recovered[..2] == [0, 32] && recovered[2..] == credential[..];
    let result = if exact {
        "secret recovered through PCP_TPM12_IDACTIVATION"
    } else if as_tpm2b {
        "secret recovered through PCP_TPM12_IDACTIVATION (returned with a TPM2B size)"
    } else {
        "activation returned a value that is not the secret"
    };
    json!({
        "result": result,
        "ek_public_area": "PCP_EKPUB (or PCP_RSA_EKPUB) modulus in the TCG EK default template L-1 (RSA-2048, AES-128-CFB, PolicySecret(endorsement)); this assumes the PCP activates with that EK",
        "aik_name_len": aik_name.len(),
        "calls": calls,
    })
}

/// Step 6.
pub(crate) fn attestation(prov: &Provider, st: &mut State, opts: &Options) -> Value {
    let mut s = Step::new(
        "6",
        "attestation_evidence",
        "Without admin rights: can the EK certificate(s) be read, can an attestation identity key (AIK) be created, and does NCryptCreateClaim certify a PCP key (and the platform)?",
    );
    let mut ek = Map::new();
    let mut ek_certs = 0;
    for (label, p) in [
        ("PCP_EKCERT", NCRYPT_PCP_EKCERT_PROPERTY),
        ("PCP_EKNVCERT", NCRYPT_PCP_EKNVCERT_PROPERTY),
        ("PCP_RSA_EKCERT", NCRYPT_PCP_RSA_EKCERT_PROPERTY),
        ("PCP_RSA_EKNVCERT", NCRYPT_PCP_RSA_EKNVCERT_PROPERTY),
        ("PCP_ECC_EKCERT", NCRYPT_PCP_ECC_EKCERT_PROPERTY),
        ("PCP_ECC_EKNVCERT", NCRYPT_PCP_ECC_EKNVCERT_PROPERTY),
        (
            "PCP_INTERMEDIATE_CA_EKCERT",
            NCRYPT_PCP_INTERMEDIATE_CA_EKCERT_PROPERTY,
        ),
    ] {
        let v = match get_property(prov.object(), p) {
            Ok(b) => {
                let (v, n) = ek_cert_property(&b, opts.include_identifiers);
                if label != "PCP_INTERMEDIATE_CA_EKCERT" {
                    ek_certs += n;
                }
                v
            }
            Err(e) => e.to_json(),
        };
        ek.insert(label.into(), v);
    }
    s.set("ek_certificate_properties", Value::Object(ek));
    let mut pubs = Map::new();
    for (label, p) in [
        ("PCP_EKPUB", NCRYPT_PCP_EKPUB_PROPERTY),
        ("PCP_RSA_EKPUB", NCRYPT_PCP_RSA_EKPUB_PROPERTY),
        ("PCP_ECC_EKPUB", NCRYPT_PCP_ECC_EKPUB_PROPERTY),
        ("PCP_SRKPUB", NCRYPT_PCP_SRKPUB_PROPERTY),
    ] {
        let (v, _) = prop(prov.object(), p, opts.include_identifiers);
        pubs.insert(label.into(), v);
    }
    s.set("ek_and_srk_public_keys", Value::Object(pubs));
    st.answer("ek_certificates_readable", json!(ek_certs));

    // AIK.
    let Some(aik) = create_aik(prov, st, &mut s) else {
        st.answer("aik_created", json!(false));
        st.answer("key_attestation", json!("skipped: no AIK"));
        st.answer("credential_activation", json!("skipped: no AIK"));
        return s.finish(if ek_certs > 0 {
            Status::Partial
        } else {
            Status::Fail
        });
    };
    st.answer("aik_created", json!(aik.kind));
    let (idb, _) = prop(aik.key.object(), NCRYPT_PCP_TPM12_IDBINDING_PROPERTY, false);
    s.set("aik_PCP_TPM12_IDBINDING", idb);
    // The AIK's own scheme and name, from its OpaqueKeyBlob (TPMT_PUBLIC). The name is needed
    // for credential activation; the scheme hash says whether the PCP gave the AIK SHA-1.
    let tpm2b_name = get_property(aik.key.object(), NCRYPT_PCP_TPM2BNAME_PROPERTY).ok();
    let mut aik_name: Option<Vec<u8>> = None;
    match aik.key.export(BCRYPT_OPAQUE_KEY_BLOB) {
        Ok(b) => {
            let b = b.to_vec();
            let r = opaque_blob_report(
                st,
                "aik",
                &b,
                aik.ecc_public.as_ref(),
                tpm2b_name.as_deref(),
            );
            let (scheme, hash) = match r["tpmt_public"].get("parameters") {
                Some(p) => (p["scheme"].clone(), p["scheme_hash"].clone()),
                None => (json!("unknown: TPMT_PUBLIC not parsed"), Value::Null),
            };
            st.answer("aik_scheme", scheme);
            st.answer("aik_scheme_hash", hash);
            s.set("aik_opaque_key_blob", r);
            if let Ok(k) = parse_pcp_key_blob(&b) {
                let tpmt = tpm::strip_tpm2b_public(k.public);
                if let Ok(p) = tpm::parse_tpmt_public(tpmt) {
                    aik_name = tpm::object_name(tpmt, p.name_alg);
                }
            }
        }
        Err(e) => {
            st.answer(
                "aik_scheme",
                json!("unknown: OpaqueKeyBlob export failed (see step 6)"),
            );
            st.answer("aik_scheme_hash", Value::Null);
            s.set("aik_opaque_key_blob", e.to_json());
        }
    }
    if aik_name.is_none()
        && let Some(n) = &tpm2b_name
    {
        // PCP_TPM2BNAME may carry the 2-byte TPM2B size in front of the 34-byte name.
        aik_name = Some(if n.len() == 36 {
            n[2..].to_vec()
        } else {
            n.clone()
        });
    }

    // Claims. Answers are collected locally because `subjects` borrows the keys in `st`.
    let mut claims = Map::new();
    let mut answers: Vec<(&str, Value)> = Vec::new();
    let mut web_ok = 0;
    let mut web_sha1 = 0;
    let mut web_total = 0;
    let subjects: Vec<Subject<'_>> = vec![
        ("ecdsa", st.ecdsa.as_ref().map(|(k, p)| (k, *p))),
        ("ecdh", st.ecdh.as_ref().map(|(k, p)| (k, *p))),
    ];
    for (role, subject) in subjects.iter().copied() {
        let Some((key, public)) = subject else {
            continue;
        };
        web_total += 1;
        let nonce: [u8; 32] = Sha256::digest(random_bytes(32)).into();
        let params: [(u32, &[u8]); 1] = [(NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE, &nonce)];
        let v = match create_claim(
            Some(key),
            Some(&aik.key),
            NCRYPT_CLAIM_WEB_AUTH_SUBJECT_ONLY,
            &params,
            4096,
        ) {
            Ok(blob) => {
                let r = verify_webauthn(&blob, &nonce, &public, &aik);
                if r.get("all_checks_pass") == Some(&json!(true)) {
                    web_ok += 1;
                }
                if r.get("valid_only_with_sha1") == Some(&json!(true)) {
                    web_sha1 += 1;
                }
                r
            }
            Err(e) => e.to_json(),
        };
        claims.insert(format!("NCRYPT_CLAIM_WEB_AUTH_SUBJECT_ONLY({role})"), v);
    }
    // Only ECDSA-SHA256 (or the RSA fallback's RSASSA-SHA256) counts as verified. A statement
    // that is valid only with SHA-1 is reported separately and never as a pass.
    let mut web_text = format!("{web_ok}/{web_total} statements verified with SHA-256");
    if web_sha1 > 0 {
        web_text.push_str(&format!(
            "; {web_sha1}/{web_total} valid only with SHA-1 (outside ARG-S1)"
        ));
    }
    answers.push(("key_attestation_web_authn", json!(web_text)));

    if let Some((key, _)) = subjects[0].1 {
        let nonce: [u8; 32] = Sha256::digest(random_bytes(32)).into();
        let with_nonce: [(u32, &[u8]); 1] = [(NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE, &nonce)];
        let mut attempts = Vec::new();
        let mut outcome = json!("failed");
        for (label, params) in [("with nonce", &with_nonce[..]), ("no parameters", &[][..])] {
            match create_claim(
                Some(key),
                Some(&aik.key),
                NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT,
                params,
                8192,
            ) {
                Ok(blob) => {
                    attempts.push(
                        json!({ "parameters": label, "ok": true, "claim": describe_claim(&blob) }),
                    );
                    outcome = json!(format!("created ({label}), {} bytes", blob.len()));
                    break;
                }
                Err(e) => attempts.push(json!({ "parameters": label, "error": e.to_json() })),
            }
        }
        claims.insert(
            "NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT(ecdsa)".into(),
            json!(attempts),
        );
        answers.push(("key_attestation_authority_and_subject", outcome));
    }

    // Platform claim: PCRs 0-23, SHA-256 of a random challenge as the nonce.
    let nonce: [u8; 32] = Sha256::digest(random_bytes(32)).into();
    let mask = u32_le(0x00FF_FFFF);
    let params: [(u32, &[u8]); 2] = [
        (NCRYPTBUFFER_TPM_PLATFORM_CLAIM_PCR_MASK, &mask),
        (NCRYPTBUFFER_TPM_PLATFORM_CLAIM_NONCE, &nonce),
    ];
    let mut attempts = Vec::new();
    let mut platform = json!("failed");
    for (label, subj, auth) in [
        ("subject = AIK", Some(&aik.key), None),
        ("authority = AIK", None, Some(&aik.key)),
    ] {
        match create_claim(subj, auth, NCRYPT_CLAIM_PLATFORM, &params, 1 << 20) {
            Ok(blob) => {
                attempts
                    .push(json!({ "handles": label, "ok": true, "claim": describe_claim(&blob) }));
                platform = json!(format!("created ({label}), {} bytes", blob.len()));
                break;
            }
            Err(e) => attempts.push(json!({ "handles": label, "error": e.to_json() })),
        }
    }
    claims.insert("NCRYPT_CLAIM_PLATFORM".into(), json!(attempts));
    answers.push(("platform_claim", platform));

    // Key attestation recorded by the PCP at creation (AD CS style), if any.
    for (role, subject) in subjects.iter().copied() {
        if let Some((key, _)) = subject {
            let (v, _) = prop(key.object(), NCRYPT_PCP_KEYATTESTATION_PROPERTY, false);
            claims.insert(format!("PCP_TPM12_KEYATTESTATION({role})"), v);
        }
    }
    drop(subjects);
    for (k, v) in answers {
        st.answer(k, v);
    }

    // Credential activation (finding R2-055): can a standard user tie this AIK to the EK?
    let activation = credential_activation(prov, &aik, aik_name.as_deref(), opts);
    st.answer("credential_activation", activation["result"].clone());
    s.set("credential_activation", activation);
    s.set("aik_kind", json!(aik.kind));
    s.set("claims", Value::Object(claims));
    st.aik = Some(aik);
    let status = if web_total > 0 && web_ok == web_total && ek_certs > 0 {
        Status::Pass
    } else if web_ok > 0 || ek_certs > 0 {
        Status::Partial
    } else {
        Status::Fail
    };
    s.finish(status)
}

/// Runs TPM2_GetCapability from `start`, following moreData. For TPM properties it stops at
/// `start + count`, so one property group is read at a time.
fn query(
    tbs: &Tbs,
    capability: u32,
    start: u32,
    count: u32,
) -> Result<Vec<CapabilityData>, WinErr> {
    let mut out = Vec::new();
    let mut prop = start;
    for _ in 0..32 {
        let cmd = tpm::get_capability_command(capability, prop, count);
        let parsed = tbs_command(
            tbs,
            &format!("TPM2_GetCapability(cap={capability}, property=0x{prop:X})"),
            &cmd,
            |r| tpm::parse_get_capability_response(r, capability),
        )?;
        let next = tpm::next_property(&parsed.data);
        out.push(parsed.data);
        match (parsed.more_data, next) {
            (true, Some(n)) if capability != cap::TPM_PROPERTIES || n < start + count => prop = n,
            _ => break,
        }
    }
    Ok(out)
}

/// Step 7.
pub(crate) fn tbs_capabilities(st: &mut State) -> Value {
    let mut s = Step::new(
        "7",
        "dictionary_attack_parameters",
        "Can a standard user send TPM2_GetCapability through TBS, and what are TPM_PT_MAX_AUTH_FAIL, TPM_PT_LOCKOUT_INTERVAL, TPM_PT_LOCKOUT_RECOVERY and TPM_PT_PERMANENT (lockoutAuthSet)?",
    );
    let Some(tbs) = s.track("Tbsi_Context_Create(TPM 2.0)", Tbs::open()) else {
        st.answer(
            "tbs_get_capability",
            json!("Tbsi_Context_Create failed (see step 7)"),
        );
        return s.finish(Status::Fail);
    };
    let mut ok = 0;
    let mut props: Vec<(u32, u32)> = Vec::new();
    for (label, start, count) in [("fixed", pt::FIXED, 0x30u32), ("variable", pt::VAR, 0x20)] {
        match query(&tbs, cap::TPM_PROPERTIES, start, count) {
            Ok(list) => {
                ok += 1;
                s.ok(&format!("TPM2_GetCapability(TPM_PROPERTIES, {label})"));
                for d in list {
                    if let CapabilityData::Properties(v) = d {
                        props.extend(v);
                    }
                }
            }
            Err(e) => s.err(&e),
        }
    }
    let raw: Map<String, Value> = props
        .iter()
        .map(|(t, v)| {
            (
                pt::name(*t).map_or_else(|| format!("0x{t:X}"), |n| n.to_string()),
                json!(format!("0x{v:08X}")),
            )
        })
        .collect();
    s.set("tpm_properties_raw", Value::Object(raw));
    let p = |t| tpm::property(&props, t);
    if !props.is_empty() {
        let vendor: String = [
            pt::VENDOR_STRING_1,
            pt::VENDOR_STRING_2,
            pt::VENDOR_STRING_3,
            pt::VENDOR_STRING_4,
        ]
        .iter()
        .filter_map(|t| p(*t))
        .map(tpm::four_cc)
        .collect();
        let manufacturer = p(pt::MANUFACTURER).map(tpm::four_cc);
        s.set(
            "tpm",
            json!({
                "family": p(pt::FAMILY_INDICATOR).map(tpm::four_cc),
                "spec_revision": p(pt::REVISION).map(|r| format!("{}.{:02}", r / 100, r % 100)),
                "spec_year": p(pt::YEAR),
                "manufacturer": manufacturer,
                "vendor_string": vendor,
                "vendor_tpm_type": p(pt::VENDOR_TPM_TYPE),
                "firmware_version": match (p(pt::FIRMWARE_VERSION_1), p(pt::FIRMWARE_VERSION_2)) {
                    (Some(a), Some(b)) => json!(format!("{}.{}.{}.{}", a >> 16, a & 0xFFFF, b >> 16, b & 0xFFFF)),
                    _ => Value::Null,
                },
                "modes": p(pt::MODES).map(|m| format!("0x{m:08X}")),
            }),
        );
        st.answer("tpm_manufacturer", json!(manufacturer));
    }
    if let Some(perm) = p(pt::PERMANENT) {
        let d = tpm::decode_permanent(perm);
        s.set(
            "permanent",
            json!({
                "raw": format!("0x{perm:08X}"),
                "ownerAuthSet": d.owner_auth_set,
                "endorsementAuthSet": d.endorsement_auth_set,
                "lockoutAuthSet": d.lockout_auth_set,
                "disableClear": d.disable_clear,
                "inLockout": d.in_lockout,
                "tpmGeneratedEPS": d.tpm_generated_eps,
            }),
        );
    }
    if let Some(sc) = p(pt::STARTUP_CLEAR) {
        let d = tpm::decode_startup_clear(sc);
        s.set(
            "startup_clear",
            json!({ "raw": format!("0x{sc:08X}"), "phEnable": d.ph_enable, "shEnable": d.sh_enable, "ehEnable": d.eh_enable, "phEnableNV": d.ph_enable_nv, "orderly": d.orderly }),
        );
    }
    let da = tpm::da_summary(&props);
    let da_v = json!({
        "max_auth_fail": da.max_auth_fail,
        "lockout_interval_s": da.lockout_interval_s,
        "lockout_recovery_s": da.lockout_recovery_s,
        "lockout_counter": da.lockout_counter,
        "lockout_auth_set": p(pt::PERMANENT).map(|v| tpm::decode_permanent(v).lockout_auth_set),
        "in_lockout": p(pt::PERMANENT).map(|v| tpm::decode_permanent(v).in_lockout),
        "guesses_first_24h_if_never_reset": da.guesses_first_24h,
        "guesses_per_24h_after_if_never_reset": da.guesses_per_24h_after,
    });
    s.set("dictionary_attack", da_v.clone());
    st.answer("dictionary_attack", da_v);

    match query(&tbs, cap::ECC_CURVES, 0, 64) {
        Ok(list) => {
            ok += 1;
            let curves: Vec<String> = list
                .into_iter()
                .flat_map(|d| match d {
                    CapabilityData::EccCurves(v) => v,
                    _ => Vec::new(),
                })
                .map(|c| format!("0x{c:04X}"))
                .collect();
            s.set("ecc_curves", json!(curves));
            s.set(
                "nist_p256_listed",
                json!(curves.contains(&"0x0003".to_string())),
            );
        }
        Err(e) => s.err(&e),
    }
    match query(&tbs, cap::ALGS, 0, 128) {
        Ok(list) => {
            ok += 1;
            let algs: Vec<Value> = list
                .into_iter()
                .flat_map(|d| match d {
                    CapabilityData::Algorithms(v) => v,
                    _ => Vec::new(),
                })
                .map(|(a, attrs)| {
                    json!({ "id": format!("0x{a:04X}"), "name": alg::name(a), "attributes": format!("0x{attrs:08X}") })
                })
                .collect();
            s.set("algorithms", json!(algs));
        }
        Err(e) => s.err(&e),
    }
    match query(&tbs, cap::COMMANDS, cc::FIRST, 256) {
        Ok(list) => {
            ok += 1;
            let codes: Vec<u32> = list
                .into_iter()
                .flat_map(|d| match d {
                    CapabilityData::Commands(v) => v,
                    _ => Vec::new(),
                })
                .map(|a| a & 0xFFFF)
                .collect();
            let notable: Map<String, Value> = cc::NOTABLE
                .iter()
                .map(|(c, n)| (n.to_string(), json!(codes.contains(c))))
                .collect();
            s.set("command_count", json!(codes.len()));
            s.set("notable_commands", Value::Object(notable));
            st.answer(
                "tpm_implements_ecdh_zgen",
                json!(codes.contains(&cc::ECDH_ZGEN)),
            );
        }
        Err(e) => s.err(&e),
    }
    s.note("Read-only queries without authorization. Through TBS the probe sends only commands that need no authorization (TPM2_GetCapability here; TPM2_LoadExternal, TPM2_MakeCredential and TPM2_FlushContext in step 6), so TBS cannot count an authorization failure against this user.");
    st.answer(
        "tbs_get_capability",
        json!(if ok > 0 {
            "readable as this user"
        } else {
            "refused (see step 7 calls)"
        }),
    );
    s.finish(Status::from_counts(ok, 5))
}

/// Step 8.
pub(crate) fn delete_keys(prov: Option<&Provider>, st: &mut State, opts: &Options) -> Value {
    let mut s = Step::new(
        "8",
        "delete_keys",
        "Are all keys the probe created deleted, and are their files gone?",
    );
    if opts.keep {
        s.note(format!(
            "--keep given: keys were not deleted. Use them again with: arg-windows-pcp-probe reopen --run-id {}. Delete them with: arg-windows-pcp-probe --cleanup",
            st.run_id
        ));
        s.set(
            "kept_keys",
            json!(
                st.created
                    .iter()
                    .map(|k| k.name.clone())
                    .collect::<Vec<_>>()
            ),
        );
        st.answer("keys_deleted", json!("kept (--keep)"));
        st.answer("kept_run_id", json!(st.run_id));
        return s.finish(Status::Skipped);
    }
    let Some(prov) = prov else {
        st.answer("keys_deleted", json!("no provider"));
        return s.finish(Status::Skipped);
    };
    let mut handles: Vec<(&str, Key)> = Vec::new();
    if let Some((k, _)) = st.ecdh.take() {
        handles.push(("ecdh", k));
    }
    if let Some((k, _)) = st.ecdsa.take() {
        handles.push(("ecdsa", k));
    }
    if let Some((k, _)) = st.rsa.take() {
        handles.push(("rsa-oaep", k));
    }
    if let Some(a) = st.aik.take() {
        handles.push(("aik", a.key));
    }
    handles.append(&mut st.no_da);
    for (role, k) in handles {
        s.track(&format!("NCryptDeleteKey({role})"), k.delete());
    }
    // Confirm by name, which also catches keys created but never handed to a step. Only a
    // "not found" code proves absence; any other error (device not ready, access denied) leaves
    // the key unconfirmed (finding R2-079).
    let mut gone = 0;
    let mut unconfirmed = Vec::new();
    let mut results = Vec::new();
    for c in &st.created {
        match Key::open(prov, &c.name) {
            Err(e) => {
                let absent = e.is(NTE_BAD_KEYSET) || e.is(NTE_NOT_FOUND);
                if absent {
                    gone += 1;
                } else {
                    unconfirmed.push(c.name.clone());
                }
                results.push(json!({
                    "name": c.name,
                    "open_after_delete": e.to_json(),
                    "absent_by_error_code": absent,
                }));
            }
            Ok(k) => {
                let r = k.delete();
                if r.is_ok() {
                    gone += 1;
                }
                results.push(json!({ "name": c.name, "was_still_present": true, "second_delete": r.err().map(|e| e.to_json()) }));
            }
        }
    }
    s.set("by_name", json!(results));
    s.set("deletion_unconfirmed", json!(unconfirmed));
    // Leftovers from this run under the prefix (for example a key whose creation failed late).
    match prov.enum_keys() {
        Ok(list) => {
            let prefix = format!("{KEY_NAME_PREFIX}{}", st.run_id);
            let left: Vec<&String> = list
                .iter()
                .map(|(n, _)| n)
                .filter(|n| n.starts_with(&prefix))
                .collect();
            s.set("leftover_keys_from_this_run", json!(left));
            s.set("NCryptEnumKeys_total_user_keys_in_pcp", json!(list.len()));
        }
        Err(e) => s.err(&e),
    }
    let remaining: Vec<String> = st
        .new_files
        .iter()
        .filter(|p| p.exists())
        .map(|p| st.redact(p))
        .collect();
    s.set("key_files_still_present", json!(remaining));
    let all = gone == st.created.len();
    st.answer(
        "keys_deleted",
        json!(if all {
            "all".to_string()
        } else {
            format!("{gone}/{}", st.created.len())
        }),
    );
    s.finish(if all { Status::Pass } else { Status::Partial })
}

/// `--cleanup`: delete every key under [`KEY_NAME_PREFIX`].
pub(crate) fn cleanup_leftovers(prov: Option<&Provider>, st: &mut State) -> Value {
    let mut s = Step::new(
        "cleanup",
        "delete_leftover_keys",
        "Delete keys left by earlier runs (names starting with the probe's prefix).",
    );
    let Some(prov) = prov else {
        return s.finish(Status::Fail);
    };
    let Some(list) = s.track("NCryptEnumKeys", prov.enum_keys()) else {
        return s.finish(Status::Fail);
    };
    let mut deleted = 0;
    let mut targets = 0;
    let mut results = Vec::new();
    for (name, algorithm) in list
        .into_iter()
        .filter(|(n, _)| n.starts_with(KEY_NAME_PREFIX))
    {
        targets += 1;
        let r = Key::open(prov, &name).and_then(|k| k.delete());
        if r.is_ok() {
            deleted += 1;
        }
        results.push(json!({ "name": name, "algorithm": algorithm, "deleted": r.is_ok(), "error": r.err().map(|e| e.to_json()) }));
    }
    s.set("keys", json!(results));
    st.answer(
        "leftover_keys_deleted",
        json!(format!("{deleted}/{targets}")),
    );
    s.finish(if deleted == targets {
        Status::Pass
    } else {
        Status::Partial
    })
}

/// Keys opened by `reopen` step R1, used by step R2.
#[derive(Default)]
pub(crate) struct Kept {
    ecdh: Option<(String, Key)>,
    ecdsa: Option<(String, Key)>,
    /// Errors from NCryptOpenKey for keys that did not open.
    open_errors: Vec<WinErr>,
    /// Whether NCryptEnumKeys listed any name of each role (`None`: enumeration failed).
    listed: [Option<bool>; 2],
}

/// `reopen` step R1: open the kept keys by name (findings R2-003 and R2-002).
pub(crate) fn reopen_open(prov: Option<&Provider>, st: &mut State, run_id: &str) -> Value {
    let mut s = Step::new(
        "R1",
        "open_kept_keys",
        "Does NCryptOpenKey (NCRYPT_SILENT_FLAG) open the -ecdh and -ecdsa keys that the --keep run left, and does NCryptEnumKeys list them?",
    );
    st.answer("reopen_run_id", json!(run_id));
    let Some(prov) = prov else {
        st.answer(
            "reopen_verdict",
            json!("the PCP did not open (see summary.pcp_opened)"),
        );
        return s.finish(Status::Fail);
    };
    s.ok("NCryptOpenStorageProvider(Microsoft Platform Crypto Provider)");
    st.answer("pcp_opened", json!(true));
    let prefix = format!("{KEY_NAME_PREFIX}{run_id}-");
    let listed: Option<Vec<String>> = match prov.enum_keys() {
        Ok(l) => {
            s.ok("NCryptEnumKeys");
            Some(
                l.into_iter()
                    .map(|(n, _)| n)
                    .filter(|n| n.starts_with(&prefix))
                    .collect(),
            )
        }
        Err(e) => {
            s.err(&e);
            None
        }
    };
    s.set("listed_by_NCryptEnumKeys", json!(listed));
    let mut kept = Kept::default();
    let roles: [(&str, &[&str]); 2] = [("ecdh", &["ecdh", "ecdh-generic"]), ("ecdsa", &["ecdsa"])];
    for (i, (role, suffixes)) in roles.iter().enumerate() {
        let is_listed = listed.as_ref().map(|l| {
            suffixes
                .iter()
                .any(|suf| l.contains(&format!("{prefix}{suf}")))
        });
        kept.listed[i] = is_listed;
        st.answer(&format!("{role}_key_listed"), json!(is_listed));
        let mut attempts = Vec::new();
        let mut last_error = None;
        for suf in *suffixes {
            let name = format!("{prefix}{suf}");
            match Key::open(prov, &name) {
                Ok(k) => {
                    attempts.push(json!({ "name": name, "ok": true }));
                    match *role {
                        "ecdh" => kept.ecdh = Some((name, k)),
                        _ => kept.ecdsa = Some((name, k)),
                    }
                    last_error = None;
                    break;
                }
                Err(e) => {
                    let mut v = e.to_json();
                    v["name"] = json!(name);
                    attempts.push(v);
                    let not_found = e.is(NTE_BAD_KEYSET) || e.is(NTE_NOT_FOUND);
                    last_error = Some(e);
                    if !not_found {
                        break;
                    }
                }
            }
        }
        s.set(&format!("{role}_open_attempts"), json!(attempts));
        match last_error {
            None => st.answer(&format!("{role}_key_open"), json!("opened")),
            Some(e) => {
                st.answer(&format!("{role}_key_open"), e.to_json());
                kept.open_errors.push(e);
            }
        }
    }
    let opened = usize::from(kept.ecdh.is_some()) + usize::from(kept.ecdsa.is_some());
    st.kept = Some(kept);
    s.finish(Status::from_counts(opened, 2))
}

fn xos_error(e: &xos::OpenError<WinErr>) -> Value {
    match e {
        xos::OpenError::NotForThisKey => json!("not for this key"),
        xos::OpenError::Open(OpenWithError::Hpke(h)) => json!(format!("hpke: {h}")),
        xos::OpenError::Open(OpenWithError::KeyAgreement(w)) => w.to_json(),
        xos::OpenError::WrongPlaintext => json!("opened, but not to the fixed plaintext"),
    }
}

/// Opens, inside the PCP, every cross-OS message in `dir` addressed to `agent`'s key, and the
/// tampered copy of each (which must fail with OpenFailed). Returns (summary text, details).
fn open_xos_dir(agent: &PcpKeyAgreement<'_>, dir: &str) -> (String, Value) {
    let entries = match xos::read_dir(std::path::Path::new(dir)) {
        Ok(e) => e,
        Err(e) => return (format!("cannot read the directory: {e}"), Value::Null),
    };
    let (mut addressed, mut opened, mut refused, mut malformed, mut other) = (0, 0, 0, 0, 0);
    let mut files = Vec::new();
    for (path, parsed) in entries {
        let file = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        match parsed {
            Err(e) => {
                malformed += 1;
                files.push(json!({ "file": file, "malformed": e.to_string() }));
            }
            Ok(msg) if msg.recipient_public_key != agent.public => {
                other += 1;
                files.push(
                    json!({ "file": file, "result": "addressed to another key; not opened" }),
                );
            }
            Ok(msg) => {
                addressed += 1;
                let r = msg.open_with(agent);
                let t = msg.tampered().open_with(agent);
                let tampered_ok = matches!(
                    t,
                    Err(xos::OpenError::Open(OpenWithError::Hpke(
                        HpkeError::OpenFailed
                    )))
                );
                opened += usize::from(r.is_ok());
                refused += usize::from(tampered_ok);
                files.push(json!({
                    "file": file,
                    "sealer": msg.sealer.as_str(),
                    "sealing_os": msg.sealing_os,
                    "open": match &r { Ok(()) => json!("opened to the fixed plaintext"), Err(e) => xos_error(e) },
                    "tampered_copy_refused_with_open_failed": tampered_ok,
                    "tampered_copy": match &t { Ok(()) => json!("OPENED"), Err(e) => xos_error(e) },
                }));
            }
        }
    }
    (
        format!(
            "{opened}/{addressed} messages addressed to this key opened; {refused}/{addressed} tampered copies refused; {malformed} malformed; {other} for other keys"
        ),
        json!(files),
    )
}

/// `reopen` step R2: use each kept key once.
pub(crate) fn reopen_use(prov: Option<&Provider>, st: &mut State, open_dir: Option<&str>) -> Value {
    let mut s = Step::new(
        "R2",
        "use_kept_keys",
        "Does each kept key work in this process: PCP ECDH compared with software Z, one HPKE open, the cross-OS messages addressed to it, and one signature verified in software?",
    );
    let kept = st.kept.take().unwrap_or_default();
    let (Some(prov), true) = (prov, kept.ecdh.is_some() || kept.ecdsa.is_some()) else {
        if prov.is_none() {
            // Step R1 already gave the verdict: the PCP did not open.
            return s.finish(Status::Skipped);
        }
        let errs = &kept.open_errors;
        let not_found = !errs.is_empty()
            && errs
                .iter()
                .all(|e| e.is(NTE_BAD_KEYSET) || e.is(NTE_NOT_FOUND));
        let tpm_refused = !errs.is_empty() && errs.iter().all(WinErr::is_tpm_class);
        let listed = |l: Option<bool>| match l {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        };
        st.answer(
            "reopen_verdict",
            json!(if not_found {
                "keys not found (NTE_BAD_KEYSET or NTE_NOT_FOUND): the PCP did not find them. For a copy test this is inconclusive (the files are not where this PCP looks); for a persistence test the keys are gone".to_string()
            } else if tpm_refused {
                // The PCP may load the key into the TPM when it opens it.
                format!(
                    "keys refused at NCryptOpenKey with a TPM-class error (listed by NCryptEnumKeys: ecdh {}, ecdsa {})",
                    listed(kept.listed[0]),
                    listed(kept.listed[1])
                )
            } else {
                "keys could not be opened (see step R1)".to_string()
            }),
        );
        return s.finish(Status::Skipped);
    };
    let mut use_total = 0;
    let mut use_ok = 0;
    let mut use_errors: Vec<WinErr> = Vec::new();

    if let Some((name, key)) = &kept.ecdh {
        s.set("ecdh_key_name", json!(name));
        use_total += 1;
        match export_ecc_public_with_magic(&mut s, key, "ecdh") {
            Some((pk, own_magic)) => {
                st.answer("ecdh_public_key", json!(hex(&pk)));
                let magic = choose_peer_magic(prov, &mut s, own_magic);
                let mut tally = ZTally::default();
                let mut lengths = std::collections::BTreeSet::new();
                let mut err = None;
                for _ in 0..4 {
                    let (peer, sw) = software_peer(&pk);
                    match pcp_raw_z(prov, key, magic, &peer) {
                        Ok(raw) => {
                            lengths.insert(raw.len());
                            tally.add(zorder::classify(&raw, &sw));
                        }
                        Err(e) => {
                            err = Some(e);
                            break;
                        }
                    }
                }
                let verdict = tally.verdict();
                s.set(
                    "z_comparison",
                    json!({ "rounds": tally.total(), "matched_little_endian": tally.little_endian, "matched_big_endian": tally.big_endian, "matched_neither": tally.neither, "bad_length": tally.bad_length, "output_lengths": lengths.iter().collect::<Vec<_>>(), "verdict": verdict.map(|o| o.as_str()) }),
                );
                if let Some(e) = err {
                    s.err(&e);
                    st.answer("reopen_ecdh", e.to_json());
                    use_errors.push(e);
                } else if let Some(o) = verdict {
                    use_ok += 1;
                    s.ok("NCryptImportKey + NCryptSecretAgreement + NCryptDeriveKey(TRUNCATE), 4 rounds");
                    st.answer(
                        "reopen_ecdh",
                        json!(format!("Z matches software ({}) in 4/4 rounds", o.as_str())),
                    );
                } else {
                    st.answer(
                        "reopen_ecdh",
                        json!("Z does not match software consistently (see step R2)"),
                    );
                }
                if let Some(order) = verdict {
                    let agent = PcpKeyAgreement {
                        prov,
                        key,
                        magic,
                        public: pk,
                        order,
                    };
                    let info = b"arg/spike/windows-pcp/reopen";
                    let pt = random_bytes(32);
                    let (enc, mut ct) =
                        hpke_suite::seal(&pk, info, b"reopen", &pt).expect("software seal");
                    let opened = matches!(open_with(&agent, &enc, info, b"reopen", &ct), Ok(p) if p[..] == pt[..]);
                    ct[0] ^= 1;
                    let tamper = matches!(
                        open_with(&agent, &enc, info, b"reopen", &ct),
                        Err(OpenWithError::Hpke(HpkeError::OpenFailed))
                    );
                    st.answer(
                        "reopen_hpke_open",
                        json!(if opened && tamper { "pass" } else { "fail" }),
                    );
                    s.set(
                        "hpke_open",
                        json!({ "opened": opened, "tampered_ciphertext_rejected": tamper }),
                    );
                    if let Some(dir) = open_dir {
                        let (text, files) = open_xos_dir(&agent, dir);
                        st.answer("xos_messages", json!(text));
                        s.set("xos_messages", files);
                    }
                } else {
                    st.answer(
                        "reopen_hpke_open",
                        json!("skipped: no consistent byte order"),
                    );
                    if open_dir.is_some() {
                        st.answer("xos_messages", json!("skipped: no consistent byte order"));
                    }
                }
            }
            None => {
                // No public key to compare with; one agreement still records what the PCP does.
                let eph = hpke_suite::generate_key_pair();
                match pcp_raw_z(prov, key, BCRYPT_ECDH_PUBLIC_P256_MAGIC, &eph.public_key) {
                    Ok(raw) => st.answer(
                        "reopen_ecdh",
                        json!(format!("the PCP returned {} bytes, but the public key could not be exported to check them", raw.len())),
                    ),
                    Err(e) => {
                        s.err(&e);
                        st.answer("reopen_ecdh", e.to_json());
                        use_errors.push(e);
                    }
                }
                if open_dir.is_some() {
                    st.answer("xos_messages", json!("skipped: no public key"));
                }
            }
        }
    }

    if let Some((name, key)) = &kept.ecdsa {
        s.set("ecdsa_key_name", json!(name));
        use_total += 1;
        let public = export_ecc_public(&mut s, key, "ecdsa");
        let msg = random_bytes(64);
        let digest: [u8; 32] = Sha256::digest(&msg).into();
        match key.sign_hash(&digest) {
            Err(e) => {
                s.err(&e);
                st.answer("reopen_signature", e.to_json());
                use_errors.push(e);
            }
            Ok(sig) => {
                s.ok("NCryptSignHash");
                let rs = if sig.len() == 64 {
                    let mut a = [0u8; 64];
                    a.copy_from_slice(&sig);
                    Ok(a)
                } else {
                    der_to_rs(&sig)
                };
                let text = match (public, rs.and_then(|r| normalize_low_s(&r))) {
                    (Some(pk), Ok(norm)) if verify(&pk, &msg, &norm).is_ok() => {
                        use_ok += 1;
                        "verified in software after low-S normalization".to_string()
                    }
                    (Some(_), Ok(_)) => "does not verify against the exported public key".into(),
                    (_, Err(e)) => format!("signature not decoded: {e}"),
                    (None, Ok(_)) => {
                        "signed, but the public key could not be exported to verify it".into()
                    }
                };
                st.answer("reopen_signature", json!(text));
            }
        }
    }

    let listed: Vec<String> = kept
        .listed
        .iter()
        .map(|l| match l {
            Some(true) => "yes".to_string(),
            Some(false) => "no".to_string(),
            None => "unknown".to_string(),
        })
        .collect();
    let verdict = if use_total > 0 && use_ok == use_total && kept.open_errors.is_empty() {
        "the kept keys work here".to_string()
    } else if use_total > 0
        && use_errors.len() == use_total
        && use_errors
            .iter()
            .chain(kept.open_errors.iter())
            .all(WinErr::is_tpm_class)
    {
        format!(
            "keys found (listed by NCryptEnumKeys: ecdh {}, ecdsa {}), every use (and any failed open) refused with a TPM-class error",
            listed[0], listed[1]
        )
    } else {
        "mixed: see steps R1 and R2".to_string()
    };
    st.answer("reopen_verdict", json!(verdict));
    s.finish(Status::from_counts(use_ok, use_total))
}

/// `export-blob` step B1 (finding R2-003 (c)): write each kept key's `OpaqueKeyBlob`, with its
/// public key, to a file in `dir` for `import-blob`. Each blob is also parsed and compared with
/// the exported public key; it is written even if that check fails, because the PCP may still
/// accept it, and the check is recorded.
pub(crate) fn export_blobs(st: &mut State, run_id: &str, dir: &str) -> Value {
    let mut s = Step::new(
        "B1",
        "export_opaque_key_blobs",
        "Does NCryptExportKey(OpaqueKeyBlob) export each kept key, and is each written to a file that import-blob reads?",
    );
    let kept = st.kept.take().unwrap_or_default();
    if let Err(e) = std::fs::create_dir_all(dir) {
        s.note(format!("cannot create the directory: {e}"));
        st.answer(
            "blob_files_written",
            json!("none: the directory could not be created"),
        );
        return s.finish(Status::Fail);
    }
    let (mut total, mut written) = (0, 0);
    let mut files = Vec::new();
    for (role, entry) in [("ecdh", kept.ecdh.as_ref()), ("ecdsa", kept.ecdsa.as_ref())] {
        let Some((name, key)) = entry else {
            continue;
        };
        total += 1;
        let Some(public) = export_ecc_public(&mut s, key, role) else {
            s.note(format!("{role}: public key export failed; no file written"));
            continue;
        };
        let algorithm = get_property(key.object(), NCRYPT_ALGORITHM_PROPERTY)
            .ok()
            .and_then(|b| crate::report::utf16le_to_string(&b))
            .unwrap_or_default();
        let Some(blob) = s.track(
            &format!("NCryptExportKey(OpaqueKeyBlob, {role})"),
            key.export(BCRYPT_OPAQUE_KEY_BLOB),
        ) else {
            continue;
        };
        let blob = blob.to_vec();
        let check = opaque_blob_report(st, role, &blob, Some(&public), None);
        s.set(&format!("{role}_opaque_key_blob"), check);
        let file = BlobFile {
            run_id: run_id.to_string(),
            role: role.to_string(),
            key_name: name.clone(),
            algorithm,
            public_key: public,
            opaque_key_blob: blob,
        };
        match file.write_new(std::path::Path::new(dir)) {
            Ok(_) => {
                written += 1;
                s.ok(&format!("write {}", file.file_name()));
                files.push(json!(file.file_name()));
            }
            Err(e) => s.note(format!(
                "{role}: writing {} failed (an existing file is never overwritten): {e}",
                file.file_name()
            )),
        }
    }
    s.set("files_written", json!(files));
    st.answer("blob_files_written", json!(format!("{written}/{total}")));
    st.answer("blob_files", json!(files));
    s.finish(Status::from_counts(written, total))
}

/// What one `import-blob` file showed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ImportResult {
    /// Imported, and the key's ECDH or signature matched the file's public key.
    Works,
    /// The TPM refused the key ([`WinErr::is_tpm_refusal`]) at import or at first use.
    TpmRefused,
    /// Anything else: a PCP parameter or format error, an authorization failure, a result that
    /// does not match the public key.
    Inconclusive,
}

/// After `import-blob` deleted an imported key: confirms by name that it is gone, as step 8
/// does (only `NTE_BAD_KEYSET` or `NTE_NOT_FOUND` counts); a key still present is deleted.
fn confirm_absent(prov: &Provider, name: &str) -> (bool, Value) {
    match Key::open(prov, name) {
        Err(e) => {
            let absent = e.is(NTE_BAD_KEYSET) || e.is(NTE_NOT_FOUND);
            (
                absent,
                json!({ "name": name, "open_after_delete": e.to_json(), "absent_by_error_code": absent }),
            )
        }
        Ok(k) => {
            let r = k.delete();
            (
                r.is_ok(),
                json!({ "name": name, "was_still_present": true, "second_delete": r.err().map(|e| e.to_json()) }),
            )
        }
    }
}

/// Imports one blob file and uses the key once (`import-blob`). The named import that
/// Microsoft's PCPTool uses comes first; only if the PCP refuses it with something other than
/// a TPM refusal is an ephemeral import (no name) tried. A named key is deleted after use.
fn import_one(
    prov: &Provider,
    st: &mut State,
    s: &mut Step,
    b: &BlobFile,
) -> (ImportResult, String, Value) {
    let mut rec = Map::new();
    rec.insert("source_run_id".into(), json!(b.run_id));
    rec.insert("source_key_name".into(), json!(b.key_name));
    rec.insert("algorithm".into(), json!(b.algorithm));
    rec.insert("blob_len".into(), json!(b.opaque_key_blob.len()));
    let (role, import_role) = if b.role == "ecdh" {
        ("ecdh", "import-ecdh")
    } else {
        ("ecdsa", "import-ecdsa")
    };
    let name = format!("{KEY_NAME_PREFIX}{}-import-{}-{role}", st.run_id, b.run_id);
    st.created.push(CreatedKey {
        name: name.clone(),
        role: import_role,
        algorithm: b.algorithm.clone(),
        finalized: false,
    });
    let alg = (!b.algorithm.is_empty()).then_some(b.algorithm.as_str());
    let named = Key::import_named(prov, BCRYPT_OPAQUE_KEY_BLOB, &b.opaque_key_blob, &name, alg);
    rec.insert(
        "named_import".into(),
        record(
            s,
            &format!("NCryptImportKey(OpaqueKeyBlob, {name})"),
            &named,
        ),
    );
    let mut is_named = false;
    let imported = match named {
        Ok(k) => {
            is_named = true;
            if let Some(c) = st.created.iter_mut().find(|c| c.name == name) {
                c.finalized = true;
            }
            Ok(k)
        }
        Err(e) if e.is_tpm_refusal() => Err(e),
        Err(_) => {
            let eph = Key::import(prov, BCRYPT_OPAQUE_KEY_BLOB, &b.opaque_key_blob);
            rec.insert(
                "ephemeral_import".into(),
                record(s, "NCryptImportKey(OpaqueKeyBlob, no name)", &eph),
            );
            eph
        }
    };
    let (result, text) = match imported {
        Err(e) => {
            let r = if e.is_tpm_refusal() {
                ImportResult::TpmRefused
            } else {
                ImportResult::Inconclusive
            };
            (r, format!("import refused: {}", err_text(&e)))
        }
        Ok(key) => {
            rec.insert(
                "imported_as".into(),
                json!(if is_named { "named" } else { "ephemeral" }),
            );
            let own = export_ecc_public_with_magic(s, &key, import_role);
            if let Some((pk, _)) = own {
                rec.insert("public_key_matches_file".into(), json!(pk == b.public_key));
            }
            let used = if role == "ecdh" {
                let magic = choose_peer_magic(
                    prov,
                    s,
                    own.map_or(BCRYPT_ECDH_PUBLIC_P256_MAGIC, |(_, m)| m),
                );
                one_ecdh(prov, &key, magic, &b.public_key)
            } else {
                one_signature(&key, &b.public_key)
            };
            let out = match used {
                Ok((true, t)) => (ImportResult::Works, format!("imported and used: {t}")),
                Ok((false, t)) => (ImportResult::Inconclusive, format!("imported, but {t}")),
                Err(e) => {
                    s.err(&e);
                    let r = if e.is_tpm_refusal() {
                        ImportResult::TpmRefused
                    } else {
                        ImportResult::Inconclusive
                    };
                    (r, format!("imported; first use refused: {}", err_text(&e)))
                }
            };
            if is_named {
                let d = key.delete();
                rec.insert(
                    "delete".into(),
                    record(s, &format!("NCryptDeleteKey({name})"), &d),
                );
            }
            out
        }
    };
    rec.insert("result".into(), json!(text));
    (result, text, Value::Object(rec))
}

/// `import-blob` step I1 (finding R2-003 (c)): import every `*.opaque.json` file in `dir` into
/// this machine's PCP and use each key once. On the exporting machine this is the control (the
/// keys must work); on another machine it is the copy test (the TPM must refuse them). Only
/// [`WinErr::is_tpm_refusal`] counts as a refusal; a PCP parameter or format error is
/// inconclusive. The imported copies are deleted and their absence confirmed by name.
pub(crate) fn import_blobs(prov: Option<&Provider>, st: &mut State, dir: &str) -> Value {
    let mut s = Step::new(
        "I1",
        "import_opaque_key_blobs",
        "Does NCryptImportKey(OpaqueKeyBlob) accept each exported key blob in this PCP, and does the imported key work (ECDH compared with software Z, one signature verified in software), or does the TPM refuse it?",
    );
    let Some(prov) = prov else {
        st.answer(
            "import_verdict",
            json!("the PCP did not open (see summary.pcp_opened)"),
        );
        return s.finish(Status::Fail);
    };
    s.ok("NCryptOpenStorageProvider(Microsoft Platform Crypto Provider)");
    st.answer("pcp_opened", json!(true));
    let entries = match blob_file::read_dir(std::path::Path::new(dir)) {
        Ok(e) => e,
        Err(e) => {
            st.answer(
                "import_verdict",
                json!(format!("cannot read the directory: {e}")),
            );
            return s.finish(Status::Fail);
        }
    };
    let (mut works, mut refused, mut other, mut malformed) = (0, 0, 0, 0);
    let mut files = Vec::new();
    let mut texts = Vec::new();
    for (path, parsed) in entries {
        let file = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let b = match parsed {
            Ok(b) => b,
            Err(e) => {
                malformed += 1;
                files.push(json!({ "file": file, "malformed": e }));
                continue;
            }
        };
        let (r, text, mut rec) = import_one(prov, st, &mut s, &b);
        match r {
            ImportResult::Works => works += 1,
            ImportResult::TpmRefused => refused += 1,
            ImportResult::Inconclusive => other += 1,
        }
        texts.push(format!("{} {}: {text}", b.run_id, b.role));
        rec["file"] = json!(file);
        files.push(rec);
    }
    s.set("files", json!(files));
    let total = works + refused + other;
    // The imported copies: gone by name?
    let mut gone = 0;
    let mut checks = Vec::new();
    let names: Vec<String> = st.created.iter().map(|c| c.name.clone()).collect();
    for n in &names {
        let (absent, v) = confirm_absent(prov, n);
        gone += usize::from(absent);
        checks.push(v);
    }
    s.set("imported_keys_after_delete", json!(checks));
    st.answer(
        "import_keys_deleted",
        json!(format!("{gone}/{}", names.len())),
    );
    st.answer(
        "import_files",
        json!(format!("{total} read; {malformed} malformed")),
    );
    st.answer("import_results", json!(texts));
    let verdict = if total == 0 {
        "no blob files to import (see step I1)".to_string()
    } else if works == total {
        "the imported blobs work here".to_string()
    } else if refused == total {
        "every imported blob refused by the TPM (at import or first use)".to_string()
    } else {
        format!(
            "inconclusive: {works} worked, {refused} refused by the TPM, {other} other results (see summary.import_results)"
        )
    };
    st.answer("import_verdict", json!(verdict));
    s.finish(Status::from_counts(works, total))
}
