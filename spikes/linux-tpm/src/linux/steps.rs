//! The probe steps. Each returns its JSON record and writes its answers into `st.summary`.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arg_spike_hpke_core::external_z::{self, KeyAgreement, OpenWithError, SoftwareKeyAgreement};
use arg_spike_hpke_core::{ecdsa_p256, hpke_suite, validate_public_key, xos};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use tss_esapi::Context;
use tss_esapi::abstraction::AsymmetricAlgorithmSelection;
use tss_esapi::constants::PropertyTag;
use tss_esapi::handles::KeyHandle;
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{AttestInfo, Private, Public};
use tss_esapi::utils::TpmsContext;
use zeroize::Zeroizing;

use super::tpm::{self, R};
use super::{Created, KeyBlob, LocalUnlock, SecretCommand, State, Step, TpmErr};
use crate::report::{
    Expect, ItemOutcome, Options, Status, classify_load_failure, code_hex, from_hex, hex,
    reload_check,
};
use crate::{da, local_unlock as lu, rc, tpm_wire};

/// The fixed test password of step 5 (not a real password; the reload mode needs it).
pub(crate) const TEST_PASSWORD: &[u8] = b"arg-spike test password: correct horse battery staple";
/// The wrong password: one character longer.
const WRONG_PASSWORD: &[u8] = b"arg-spike test password: correct horse battery stapler";
/// HPKE `info` label for step 3, input as `EncLabel(l)` (docs/spec/00-overview.md section 6.1:
/// `test` class, accepted only by test builds). The wrong-`info` check uses the second one.
const HPKE_LABEL: &str = "arg/S1/test/linux-tpm-spike";
const HPKE_LABEL_OTHER: &str = "arg/S1/test/linux-tpm-spike-other";
/// Command codes for TPM_CAP_COMMANDS (tss2_tpm2_types.h, tpm2-tss 4.1.3).
const CC_ECDH_ZGEN: u16 = 0x0154;
const CC_CERTIFY: u16 = 0x0148;
const CC_UNSEAL: u16 = 0x015E;
const CC_CONTEXT_SAVE: u16 = 0x0162;
/// TCG EK certificate NV indices, as tss-esapi 7.7.0 src/abstraction/ek.rs lists them (low
/// range RSA 2048 and ECC P-256; high range ECC P-384 and RSA 3072).
const EK_CERT_RSA2048: u32 = 0x01C0_0002;
const EK_CERT_ECC_P256: u32 = 0x01C0_000A;
const EK_CERT_ECC_P384: u32 = 0x01C0_0016;
const EK_CERT_RSA3072: u32 = 0x01C0_001C;

/// The NV indices of the EK template and the EK nonce for an EK algorithm (TCG EK Credential
/// Profile: low range RSA 2048 nonce 0x01C00003 and template 0x01C00004, ECC P-256 nonce
/// 0x01C0000B and template 0x01C0000C [from the profile, not re-read this session]; high range
/// template at certificate index + 1: swtpm v0.10.2 src/swtpm_setup/swtpm.c,
/// TPM2_NV_INDEX_RSA3072_HI_EKTEMPLATE 0x01c0001d and TPM2_NV_INDEX_ECC_SECP384R1_HI_EKTEMPLATE
/// 0x01c00017, which also confirms 0x01c00004; no nonce index in the high range [unverified]).
fn ek_template_and_nonce_indices(alg: &AsymmetricAlgorithmSelection) -> (u32, Option<u32>) {
    match alg {
        AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa2048) => (0x01C0_0004, Some(0x01C0_0003)),
        AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP384) => (EK_CERT_ECC_P384 + 1, None),
        AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa3072) => (EK_CERT_RSA3072 + 1, None),
        // ECC P-256, the fallback.
        _ => (0x01C0_000C, Some(0x01C0_000B)),
    }
}

/// Manifest format of the step 9 work directory.
const MANIFEST: &str = "manifest.json";
/// DK_enc's public key as hex, written by step 9 for `seal --to-file` on any machine.
const DK_ENC_PUBLIC_KEY_FILE: &str = "dk_enc.public-key.hex";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random32() -> R<Zeroizing<[u8; 32]>> {
    lu::random::<32>()
        .map(Zeroizing::new)
        .map_err(|_| TpmErr::local("getrandom", "OS random number generator failed"))
}

fn ms(t: Instant) -> f64 {
    (t.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0
}

/// Takes the TPM context out of the state for the step, puts it back afterwards.
fn with_ctx(
    st: &mut State,
    s: &mut Step,
    f: impl FnOnce(&mut State, &mut Context, &mut Step) -> Status,
) -> Status {
    let Some(mut ctx) = st.ctx.take() else {
        s.note("skipped: no TPM connection (step 1 failed)");
        return Status::Skipped;
    };
    let status = f(st, &mut ctx, s);
    st.ctx = Some(ctx);
    status
}

/// Records the session attributes a secret-carrying command was sent with.
fn log_secret(
    st: &mut State,
    ctx: &mut Context,
    session: AuthSession,
    command: &'static str,
    secret: &'static str,
    direction: &'static str,
) {
    let (decrypt, encrypt) = tpm::session_flags(ctx, session);
    st.secret_command(SecretCommand {
        command,
        secret,
        direction,
        session: "HMAC, salted with the SRK, AES-128-CFB",
        decrypt,
        encrypt,
    });
}

// ---------------------------------------------------------------------------------------------
// Step 0
// ---------------------------------------------------------------------------------------------

fn read_trim(p: &str) -> Option<String> {
    std::fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
}

fn os_release() -> Value {
    let text = std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .unwrap_or_default();
    let mut m = Map::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=')
            && matches!(k, "ID" | "ID_LIKE" | "NAME" | "VERSION_ID" | "PRETTY_NAME")
        {
            m.insert(k.to_lowercase(), json!(v.trim_matches('"')));
        }
    }
    Value::Object(m)
}

fn group_names() -> HashMap<u32, String> {
    let mut out = HashMap::new();
    if let Ok(t) = std::fs::read_to_string("/etc/group") {
        for line in t.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 3
                && let Ok(g) = f[2].parse()
            {
                out.insert(g, f[0].to_string());
            }
        }
    }
    out
}

/// (euid, egid, supplementary groups) from /proc/self/status.
fn process_ids() -> (Option<u32>, Option<u32>, Vec<u32>) {
    let t = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        t.lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.split_whitespace().nth(2))
            .and_then(|v| v.parse().ok())
    };
    let groups = t
        .lines()
        .find(|l| l.starts_with("Groups:"))
        .map(|l| {
            l.split_whitespace()
                .skip(1)
                .filter_map(|g| g.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    (field("Uid:"), field("Gid:"), groups)
}

fn device_info(p: &str, groups: &HashMap<u32, String>) -> Value {
    match std::fs::metadata(p) {
        Ok(m) => json!({
            "present": true,
            "char_device": m.file_type().is_char_device(),
            "mode": format!("{:04o}", m.mode() & 0o7777),
            "owner_uid": m.uid(),
            "gid": m.gid(),
            "group": groups.get(&m.gid()),
        }),
        Err(e) => json!({ "present": false, "error": e.kind().to_string() }),
    }
}

pub(crate) fn environment(st: &mut State) -> Value {
    let mut s = Step::new(
        "0",
        "environment",
        "Which distribution, kernel and TPM device, which permissions does this user have, and which TCTI does the probe use?",
    );
    let groups = group_names();
    let (euid, egid, supplementary) = process_ids();
    let group_list: Vec<Value> = supplementary
        .iter()
        .map(|g| json!({ "gid": g, "name": groups.get(g) }))
        .collect();
    let in_tss = supplementary
        .iter()
        .chain(egid.iter())
        .any(|g| groups.get(g).map(String::as_str) == Some("tss"));
    s.set("os_release", os_release());
    s.set("kernel", json!(read_trim("/proc/sys/kernel/osrelease")));
    s.set("arch", json!(std::env::consts::ARCH));
    s.set("tcti", json!(st.tcti));
    s.set("tcti_source", json!(st.tcti_source.describe()));
    s.set("tcti_is_simulator", json!(st.simulator));
    s.set(
        "process",
        json!({ "euid": euid, "egid": egid, "groups": group_list, "in_group_tss": in_tss }),
    );
    let mut devices = Map::new();
    for p in ["/dev/tpmrm0", "/dev/tpm0"] {
        devices.insert(p.to_string(), device_info(p, &groups));
    }
    s.set("devices", Value::Object(devices));
    // Opening /dev/tpmrm0 starts an empty resource-manager space and changes nothing.
    let open = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tpmrm0")
    {
        Ok(_) => json!({ "opened": true }),
        Err(e) => {
            json!({ "opened": false, "error": e.kind().to_string(), "os_error": e.raw_os_error() })
        }
    };
    let can_open = open["opened"] == true;
    s.set("open_dev_tpmrm0_read_write", open);
    let driver = std::fs::read_link("/sys/class/tpm/tpm0/device/driver")
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()));
    s.set(
        "sysfs_tpm0",
        json!({
            "tpm_version_major": read_trim("/sys/class/tpm/tpm0/tpm_version_major"),
            "driver": driver,
        }),
    );
    s.set(
        "sandbox",
        json!({
            "flatpak": Path::new("/.flatpak-info").exists(),
            "snap": std::env::var_os("SNAP").is_some(),
            "container": Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists(),
        }),
    );
    st.answer(
        "dev_tpmrm0_present",
        json!(Path::new("/dev/tpmrm0").exists()),
    );
    st.answer("user_can_open_dev_tpmrm0", json!(can_open));
    st.answer("user_in_group_tss", json!(in_tss));
    s.note("Opening /dev/tpmrm0 needs read-write access; on Debian, Ubuntu and Fedora the device is owned by group tss [unverified per distribution; this step records what this machine has].");
    s.finish(Status::Pass)
}

// ---------------------------------------------------------------------------------------------
// Step 1
// ---------------------------------------------------------------------------------------------

/// A TPM_PT_* 32-bit value as up to four ASCII characters.
fn fourcc(v: u32) -> String {
    v.to_be_bytes()
        .iter()
        .filter(|b| b.is_ascii_graphic() || **b == b' ')
        .map(|&b| b as char)
        .collect::<String>()
        .trim()
        .to_string()
}

pub(crate) fn connect(st: &mut State) -> Value {
    let mut s = Step::new(
        "1",
        "connect_and_capabilities",
        "Does ESAPI connect through the TCTI? Who made the TPM, which firmware, and does it implement TPM2_ECDH_ZGen, TPM2_Certify, TPM2_Unseal and TPM2_ContextSave?",
    );
    let Some(mut ctx) = s.track("TctiNameConf + Esys_Initialize", tpm::connect(&st.tcti)) else {
        s.note("Could not connect. On a real TPM: does /dev/tpmrm0 exist and may this user open it (group tss)? For swtpm: is it running, and does the TCTI name its port?");
        st.answer("tpm_reachable", json!(false));
        return s.finish(Status::Fail);
    };
    let mut first = tpm::read_property(&mut ctx, PropertyTag::Manufacturer);
    if let Err(e) = &first
        && e.is_tpm(rc::TPM_RC_INITIALIZE)
    {
        s.err(e);
        if st.simulator {
            if s.track("TPM2_Startup(CLEAR)", tpm::startup_clear(&mut ctx))
                .is_some()
            {
                first = tpm::read_property(&mut ctx, PropertyTag::Manufacturer);
            }
        } else {
            s.note("TPM_RC_INITIALIZE from a real TPM: firmware did not start it. The probe sends TPM2_Startup only to simulators.");
        }
    }
    let manufacturer = match first {
        Ok(v) => {
            s.ok("TPM2_GetCapability(TPM_PT_MANUFACTURER)");
            v
        }
        Err(e) => {
            s.err(&e);
            st.answer("tpm_reachable", json!(false));
            return s.finish(Status::Fail);
        }
    };
    st.answer("tpm_reachable", json!(true));
    let mut passed = 0;
    let mut total = 0;
    let mut prop = |tag: PropertyTag| -> Option<u32> {
        match tpm::read_property(&mut ctx, tag) {
            Ok(v) => v,
            Err(e) => {
                s.err(&e);
                None
            }
        }
    };
    let vendor: String = [
        PropertyTag::VendorString1,
        PropertyTag::VendorString2,
        PropertyTag::VendorString3,
        PropertyTag::VendorString4,
    ]
    .into_iter()
    .filter_map(&mut prop)
    .map(fourcc)
    .collect::<Vec<_>>()
    .join("");
    let fw1 = prop(PropertyTag::FirmwareVersion1);
    let fw2 = prop(PropertyTag::FirmwareVersion2);
    let revision = prop(PropertyTag::Revision);
    let year = prop(PropertyTag::Year);
    let day = prop(PropertyTag::DayOfYear);
    let firmware = fw1.map(|a| {
        format!(
            "{}.{} (TPM_PT_FIRMWARE_VERSION_1 0x{a:08x}, _2 0x{:08x})",
            a >> 16,
            a & 0xffff,
            fw2.unwrap_or(0)
        )
    });
    let info = json!({
        "manufacturer": manufacturer.map(fourcc),
        "vendor_string": vendor,
        "firmware": firmware,
        "spec_revision": revision.map(|r| format!("{}.{:02}", r / 100, r % 100)),
        "spec_year": year,
        "spec_day_of_year": day,
    });
    s.set("tpm", info.clone());
    st.answer("tpm", info);
    let mut commands = Map::new();
    for (name, code) in [
        ("TPM2_ECDH_ZGen", CC_ECDH_ZGEN),
        ("TPM2_Certify", CC_CERTIFY),
        ("TPM2_Unseal", CC_UNSEAL),
        ("TPM2_ContextSave", CC_CONTEXT_SAVE),
    ] {
        total += 1;
        match tpm::implements_command(&mut ctx, code) {
            Ok(b) => {
                if b {
                    passed += 1;
                }
                commands.insert(name.into(), json!(b));
            }
            Err(e) => {
                s.err(&e);
                commands.insert(name.into(), Value::Null);
            }
        }
    }
    st.answer(
        "tpm_implements_ecdh_zgen",
        commands
            .get("TPM2_ECDH_ZGen")
            .cloned()
            .unwrap_or(Value::Null),
    );
    s.set("commands_implemented", Value::Object(commands));
    st.ctx = Some(ctx);
    s.finish(Status::from_counts(passed, total))
}

// ---------------------------------------------------------------------------------------------
// Step 2
// ---------------------------------------------------------------------------------------------

fn create_device_key(
    ctx: &mut Context,
    srk: KeyHandle,
    session: AuthSession,
    role: &'static str,
    template: R<Public>,
) -> R<KeyBlob> {
    let template = template?;
    let auth = random32()?;
    let api = if role == "DK_enc" {
        "TPM2_Create(DK_enc, ECC P-256 ECDH)"
    } else {
        "TPM2_Create(DK_sig, ECC P-256 ECDSA-SHA256)"
    };
    let (public, private) = tpm::create(ctx, srk, session, template, Some(&auth[..]), None, api)?;
    let point = tpm::ecc_point(&public)?;
    validate_public_key(&point)
        .map_err(|_| TpmErr::local(api, "the TPM returned an invalid P-256 public key"))?;
    let tpmt = tpm::marshal_public(&public)?;
    let own = tpm_wire::ecc_p256_point(&tpmt)
        .map_err(|e| TpmErr::local("tpm_wire::ecc_p256_point", e.to_string()))?;
    if own != point {
        return Err(TpmErr::local(
            "tpm_wire::ecc_p256_point",
            "our TPMT_PUBLIC parser disagrees with tss-esapi",
        ));
    }
    Ok(KeyBlob {
        role,
        public,
        private,
        auth,
        point,
    })
}

fn key_json(b: &KeyBlob) -> Value {
    let a = tpm::attributes_of(&b.public);
    json!({
        "public_key": hex(&b.point),
        "attributes": tpm_wire::attribute_names(a),
        "fixed_tpm_fixed_parent_no_da": a & (tpm_wire::FIXED_TPM | tpm_wire::FIXED_PARENT | tpm_wire::NO_DA)
            == (tpm_wire::FIXED_TPM | tpm_wire::FIXED_PARENT | tpm_wire::NO_DA),
        "admin_with_policy": a & tpm_wire::ADMIN_WITH_POLICY != 0,
        "tpm2b_private_len": b.private.value().len(),
    })
}

pub(crate) fn create_keys(st: &mut State) -> Value {
    let mut s = Step::new(
        "2",
        "create_keys",
        "Can this user create an ECC P-256 storage root key, and under it fixedTPM/fixedParent ECDH and ECDSA keys with a random authValue, through a salted session?",
    );
    let status = with_ctx(st, &mut s, |st, ctx, s| {
        let Some((srk, srk_public, srk_name)) =
            s.track("TPM2_CreatePrimary(SRK)", tpm::create_srk(ctx))
        else {
            s.note("No SRK: if the owner hierarchy has a password (ownerAuthSet), a normal user cannot create one; Arg would then need the persistent SRK at 0x81000001.");
            st.answer("srk_created", json!(false));
            return Status::Fail;
        };
        st.srk = Some(srk);
        st.srk_name = Some(srk_name.clone());
        st.created.push(Created {
            role: "SRK",
            kind: "transient primary object",
            detail: "ECC P-256 storage key, owner hierarchy; flushed in cleanup".into(),
            removed: false,
        });
        st.answer("srk_created", json!(true));
        if let Some(tpmt) = s.track("Public::marshall(SRK)", tpm::marshal_public(&srk_public)) {
            s.set(
                "srk_name_equals_sha256_name_of_tpmt_public",
                json!(tpm_wire::object_name_sha256(&tpmt) == srk_name),
            );
        }
        if st.include_identifiers {
            s.set("srk_name", json!(hex(&srk_name)));
        }
        let persistent = match tpm::persistent_name(ctx, 0x8100_0001) {
            Ok(n) => json!({ "present": true, "same_key_as_probe_srk": n == srk_name }),
            Err(e) if e.is_tpm(rc::TPM_RC_HANDLE) => json!({ "present": false }),
            Err(e) => {
                s.err(&e);
                json!({ "present": "unknown" })
            }
        };
        s.set("persistent_srk_0x81000001", persistent.clone());
        st.answer("persistent_srk_0x81000001", persistent);
        let Some(session) = s.track(
            "TPM2_StartAuthSession(salted with SRK)",
            tpm::salted_session(ctx, srk),
        ) else {
            return Status::Fail;
        };
        let (decrypt, encrypt) = tpm::session_flags(ctx, session);
        s.set(
            "session",
            json!({ "type": "HMAC", "salted_with": "SRK (ECC P-256, ECDH salt)", "symmetric": "AES-128-CFB", "hash": "SHA-256", "decrypt": decrypt, "encrypt": encrypt }),
        );
        let mut made = 0;
        for (role, template) in [
            ("DK_enc", tpm::ecdh_template()),
            ("DK_sig", tpm::ecdsa_template()),
        ] {
            match create_device_key(ctx, srk, session, role, template) {
                Ok(b) => {
                    s.ok(if role == "DK_enc" {
                        "TPM2_Create(DK_enc)"
                    } else {
                        "TPM2_Create(DK_sig)"
                    });
                    s.set(role, key_json(&b));
                    log_secret(
                        st,
                        ctx,
                        session,
                        "TPM2_Create",
                        "inSensitive.userAuth: the new key's authValue",
                        "command (first parameter)",
                    );
                    st.created.push(Created {
                        role,
                        kind: "TPM-wrapped key blob (in memory; files in step 9)",
                        detail: "ECC P-256 under the SRK; never made persistent in the TPM".into(),
                        removed: false,
                    });
                    if role == "DK_enc" {
                        st.dk_enc = Some(b);
                    } else {
                        st.dk_sig = Some(b);
                    }
                    made += 1;
                }
                Err(e) => s.err(&e),
            }
        }
        st.answer("device_keys_created", json!(made));
        if let Err(e) = tpm::flush_session(ctx, session) {
            s.err(&e);
        }
        s.note("DK_enc and DK_sig have noDA set and a random 32-byte authValue: they must stay usable during a TPM lockout (spec 02 section 3.12), so they cannot be dictionary-attack protected.");
        Status::from_counts(made, 2)
    });
    s.finish(status)
}

// ---------------------------------------------------------------------------------------------
// Step 3
// ---------------------------------------------------------------------------------------------

/// DK_enc in the TPM as hpke-core's [`KeyAgreement`].
struct TpmKeyAgreement<'a> {
    ctx: RefCell<&'a mut Context>,
    key: KeyHandle,
    session: AuthSession,
    public: [u8; 65],
}

impl KeyAgreement for TpmKeyAgreement<'_> {
    type Error = TpmErr;

    fn public_key(&self) -> [u8; 65] {
        self.public
    }

    fn ecdh_z(&self, peer: &[u8; 65]) -> Result<Zeroizing<[u8; 32]>, TpmErr> {
        let mut ctx = self.ctx.borrow_mut();
        tpm::ecdh_zgen(&mut ctx, self.key, self.session, peer).map(|(z, _)| z)
    }
}

fn software_z(eph_private: &[u8], peer: &[u8; 65]) -> Option<Zeroizing<[u8; 32]>> {
    SoftwareKeyAgreement::from_private_key(eph_private)
        .ok()?
        .ecdh_z(peer)
        .ok()
}

pub(crate) fn ecdh(st: &mut State, opts: &Options) -> Value {
    let mut s = Step::new(
        "3",
        "ecdh_and_hpke",
        "Does TPM2_ECDH_ZGen on DK_enc give the same Z as software ECDH, and how long is Z when it starts with a zero byte? Does an ARG-S1 HPKE message sealed in software open with the TPM's Z? Does the TPM refuse an off-curve point?",
    );
    let status = with_ctx(st, &mut s, |st, ctx, s| {
        let (Some(srk), Some(blob)) = (st.srk, st.dk_enc.clone()) else {
            s.note("skipped: no DK_enc (step 2)");
            return Status::Skipped;
        };
        let Some(session) = s.track(
            "TPM2_StartAuthSession(salted with SRK)",
            tpm::salted_session(ctx, srk),
        ) else {
            return Status::Fail;
        };
        let Some(key) = s.track(
            "TPM2_Load(DK_enc)",
            tpm::load(
                ctx,
                srk,
                session,
                &blob.public,
                &blob.private,
                Some(&blob.auth[..]),
            ),
        ) else {
            let _ = tpm::flush_session(ctx, session);
            return Status::Fail;
        };
        let mut checks: Vec<(&str, bool)> = Vec::new();

        // Z against software.
        let mut equal = 0;
        let mut done = 0;
        let mut lengths: BTreeMap<usize, usize> = BTreeMap::new();
        let mut total_ms = 0.0;
        for _ in 0..opts.ecdh_rounds {
            let eph = hpke_suite::generate_key_pair();
            let sw = software_z(&eph.private_key[..], &blob.point);
            let t = Instant::now();
            match tpm::ecdh_zgen(ctx, key, session, &eph.public_key) {
                Ok((z, len)) => {
                    total_ms += ms(t);
                    done += 1;
                    *lengths.entry(len).or_default() += 1;
                    if sw.is_some_and(|sw| sw[..] == z[..]) {
                        equal += 1;
                    }
                }
                Err(e) => {
                    s.err(&e);
                    break;
                }
            }
        }
        if done > 0 {
            s.ok("TPM2_ECDH_ZGen");
            log_secret(
                st,
                ctx,
                session,
                "TPM2_ECDH_ZGen",
                "outPoint: Z, the ECDH shared secret that opens HPKE",
                "response (first parameter)",
            );
        }
        s.set(
            "z_vs_software",
            json!({
                "rounds": opts.ecdh_rounds,
                "completed": done,
                "equal": equal,
                "x_coordinate_lengths": lengths.iter().map(|(k, v)| (k.to_string(), json!(v))).collect::<Map<_, _>>(),
                "mean_ms": if done > 0 { json!((total_ms / done as f64 * 100.0).round() / 100.0) } else { Value::Null },
            }),
        );
        checks.push((
            "z_equals_software",
            done == opts.ecdh_rounds && equal == done,
        ));

        // A peer whose Z starts with 0x00 (about 1 in 256 keys): how long is the TPM's x?
        let mut found = None;
        for tries in 1..=8192 {
            let eph = hpke_suite::generate_key_pair();
            if let Some(z) = software_z(&eph.private_key[..], &blob.point)
                && z[0] == 0
            {
                found = Some((eph, z, tries));
                break;
            }
        }
        let leading_zero = match found {
            Some((eph, z_sw, tries)) => match tpm::ecdh_zgen(ctx, key, session, &eph.public_key) {
                Ok((z, len)) => {
                    checks.push(("leading_zero_z_equal_after_padding", z[..] == z_sw[..]));
                    json!({ "software_keys_tried": tries, "tpm_x_length": len, "equal_after_left_padding": z[..] == z_sw[..] })
                }
                Err(e) => {
                    s.err(&e);
                    checks.push(("leading_zero_z_equal_after_padding", false));
                    json!({ "software_keys_tried": tries, "error": e.name() })
                }
            },
            None => json!({ "found": false }),
        };
        s.set("leading_zero_z", leading_zero.clone());
        st.answer("z_with_leading_zero", leading_zero);

        // HPKE: seal in software to DK_enc, open with the TPM's Z through hpke-core.
        let mut pt = [0u8; 48];
        let _ = getrandom::fill(&mut pt);
        let aad = b"linux-tpm spike aad";
        let info = lu::enc_label(HPKE_LABEL);
        let other_info = lu::enc_label(HPKE_LABEL_OTHER);
        let hpke = match hpke_suite::seal(&blob.point, &info, aad, &pt) {
            Ok((enc, ct)) => {
                let ka = TpmKeyAgreement {
                    ctx: RefCell::new(&mut *ctx),
                    key,
                    session,
                    public: blob.point,
                };
                let opened = external_z::open_with(&ka, &enc, &info, aad, &ct);
                let mut tampered = ct.clone();
                tampered[0] ^= 0x01;
                let refused = matches!(
                    external_z::open_with(&ka, &enc, &info, aad, &tampered),
                    Err(OpenWithError::Hpke(arg_spike_hpke_core::Error::OpenFailed))
                );
                let wrong_info = matches!(
                    external_z::open_with(&ka, &enc, &other_info, aad, &ct),
                    Err(OpenWithError::Hpke(arg_spike_hpke_core::Error::OpenFailed))
                );
                let ok = matches!(&opened, Ok(p) if p[..] == pt[..]);
                checks.push(("hpke_open_with_tpm_z", ok));
                checks.push(("hpke_tampered_ciphertext_refused", refused));
                checks.push(("hpke_wrong_info_refused", wrong_info));
                json!({
                    "suite": "ARG-S1 HPKE (0x0010, 0x0001, 0x0003), base mode",
                    "info": format!("EncLabel(\"{HPKE_LABEL}\")"),
                    "opened_with_tpm_z": ok,
                    "open_error": opened.err().map(|e| match e {
                        OpenWithError::Hpke(h) => h.to_string(),
                        OpenWithError::KeyAgreement(t) => t.to_string(),
                    }),
                    "tampered_ciphertext_refused": refused,
                    "wrong_info_refused": wrong_info,
                })
            }
            Err(e) => {
                checks.push(("hpke_open_with_tpm_z", false));
                json!({ "seal_error": e.to_string() })
            }
        };
        s.set("hpke", hpke.clone());
        st.answer("hpke_open_with_tpm_z", hpke["opened_with_tpm_z"].clone());

        // An off-curve point: software refuses it first; does the TPM? Only an error the TPM
        // itself returned for TPM2_ECDH_ZGen counts as its refusal; a warning, a TCTI or ESAPI
        // error, or a local error says nothing about the TPM's point check.
        let mut bad = hpke_suite::generate_key_pair().public_key;
        bad[64] ^= 0x01;
        let software_refuses = validate_public_key(&bad).is_err();
        let off_curve = match tpm::ecdh_zgen(ctx, key, session, &bad) {
            Ok(_) => {
                checks.push(("tpm_refuses_off_curve_point", false));
                json!({ "software_refuses": software_refuses, "tpm_refuses": false, "note": "the TPM computed with an invalid point: invalid-curve attacks may apply" })
            }
            Err(e) if e.api == "TPM2_ECDH_ZGen" && e.rc.is_some_and(rc::is_tpm_error) => {
                let expected = e.is_tpm(rc::TPM_RC_ECC_POINT);
                checks.push(("tpm_refuses_off_curve_point", true));
                json!({ "software_refuses": software_refuses, "tpm_refuses": true, "code": e.rc.map(crate::report::code_hex), "name": e.name(), "is_tpm_rc_ecc_point": expected })
            }
            Err(e) => {
                s.err(&e);
                checks.push(("tpm_off_curve_test_inconclusive", false));
                json!({ "software_refuses": software_refuses, "tpm_refuses": null, "inconclusive": "the call failed, but not with an error from the TPM's TPM2_ECDH_ZGen", "api": e.api, "code": e.rc.map(crate::report::code_hex), "name": e.name() })
            }
        };
        s.set("off_curve_point", off_curve.clone());
        st.answer(
            "tpm_refuses_off_curve_point",
            off_curve["tpm_refuses"].clone(),
        );

        if let Err(e) = tpm::flush(ctx, key) {
            s.err(&e);
        }
        if let Err(e) = tpm::flush_session(ctx, session) {
            s.err(&e);
        }
        let passed = checks.iter().filter(|(_, ok)| *ok).count();
        s.set(
            "checks",
            json!(
                checks
                    .iter()
                    .map(|(n, ok)| json!({ "check": n, "ok": ok }))
                    .collect::<Vec<_>>()
            ),
        );
        st.answer(
            "ecdh_p256",
            json!(format!("{passed}/{} checks passed", checks.len())),
        );
        Status::from_counts(passed, checks.len())
    });
    s.finish(status)
}

// ---------------------------------------------------------------------------------------------
// Step 4
// ---------------------------------------------------------------------------------------------

pub(crate) fn ecdsa(st: &mut State, opts: &Options) -> Value {
    let mut s = Step::new(
        "4",
        "ecdsa_p256",
        "Does DK_sig sign SHA-256 digests, how often is S high, and do the signatures verify in software after low-S normalization?",
    );
    let status = with_ctx(st, &mut s, |st, ctx, s| {
        let (Some(srk), Some(blob)) = (st.srk, st.dk_sig.clone()) else {
            s.note("skipped: no DK_sig (step 2)");
            return Status::Skipped;
        };
        let Some(session) = s.track(
            "TPM2_StartAuthSession(salted with SRK)",
            tpm::salted_session(ctx, srk),
        ) else {
            return Status::Fail;
        };
        let Some(key) = s.track(
            "TPM2_Load(DK_sig)",
            tpm::load(
                ctx,
                srk,
                session,
                &blob.public,
                &blob.private,
                Some(&blob.auth[..]),
            ),
        ) else {
            let _ = tpm::flush_session(ctx, session);
            return Status::Fail;
        };
        let (mut signed, mut verified, mut high_s, mut short, mut malformed) = (0, 0, 0, 0, 0);
        let mut high_s_refused_raw = true;
        let mut tamper_refused = true;
        let mut total_ms = 0.0;
        for i in 0..opts.sign_rounds {
            let mut msg = [0u8; 40];
            let _ = getrandom::fill(&mut msg[..32]);
            msg[32..].copy_from_slice(&(i as u64).to_be_bytes());
            let digest: [u8; 32] = Sha256::digest(msg).into();
            let t = Instant::now();
            let (r, sv) = match tpm::sign(ctx, key, session, &digest) {
                Ok(v) => v,
                Err(e) => {
                    s.err(&e);
                    break;
                }
            };
            total_ms += ms(t);
            signed += 1;
            if r.len() < 32 || sv.len() < 32 {
                short += 1;
            }
            let Ok(sig) = ecdsa_p256::rs_from_components(&r, &sv) else {
                malformed += 1;
                continue;
            };
            if !ecdsa_p256::is_low_s(&sig).unwrap_or(false) {
                high_s += 1;
                high_s_refused_raw &=
                    ecdsa_p256::verify_prehash(&blob.point, &digest, &sig).is_err();
            }
            let Ok(norm) = ecdsa_p256::normalize_low_s(&sig) else {
                malformed += 1;
                continue;
            };
            if ecdsa_p256::verify_prehash(&blob.point, &digest, &norm).is_ok() {
                verified += 1;
            }
            let mut other = digest;
            other[0] ^= 0x01;
            tamper_refused &= ecdsa_p256::verify_prehash(&blob.point, &other, &norm).is_err();
        }
        if signed > 0 {
            s.ok("TPM2_Sign");
        }
        s.set(
            "signatures",
            json!({
                "rounds": opts.sign_rounds,
                "signed": signed,
                "verified_after_low_s_normalization": verified,
                "high_s_as_returned": high_s,
                "high_s_refused_before_normalization": high_s_refused_raw,
                "r_or_s_shorter_than_32_bytes": short,
                "malformed": malformed,
                "other_digest_refused": tamper_refused,
                "mean_ms": if signed > 0 { json!((total_ms / signed as f64 * 100.0).round() / 100.0) } else { Value::Null },
            }),
        );
        st.answer(
            "ecdsa_p256",
            json!(format!(
                "{verified}/{} verified after low-S normalization",
                opts.sign_rounds
            )),
        );
        st.answer(
            "ecdsa_high_s",
            json!(format!("{high_s}/{signed} high-S as returned by the TPM")),
        );
        if let Err(e) = tpm::flush(ctx, key) {
            s.err(&e);
        }
        if let Err(e) = tpm::flush_session(ctx, session) {
            s.err(&e);
        }
        let ok = verified == opts.sign_rounds && tamper_refused && malformed == 0;
        if ok {
            Status::Pass
        } else if verified > 0 {
            Status::Partial
        } else {
            Status::Fail
        }
    });
    s.finish(status)
}

// ---------------------------------------------------------------------------------------------
// Step 5
// ---------------------------------------------------------------------------------------------

/// Why opening a local-unlock record failed.
#[derive(Debug)]
pub(crate) enum UnlockErr {
    /// The record did not decode, or its AEAD did not open with the unsealed LUK.
    Record(lu::Error),
    /// A TPM command failed (TPM_RC_AUTH_FAIL for a wrong password, TPM_RC_LOCKOUT in lockout).
    Tpm(TpmErr),
}

impl UnlockErr {
    fn to_json(&self) -> Value {
        match self {
            UnlockErr::Record(e) => json!({ "kind": "record", "error": e.to_string() }),
            UnlockErr::Tpm(e) => e.to_json(),
        }
    }
    /// The spec 02 error this maps to (section 3.9 table: LocalUnlockFailed, ChipLockedOut).
    fn spec_error(&self) -> &'static str {
        match self {
            UnlockErr::Tpm(e) if e.is_tpm(rc::TPM_RC_LOCKOUT) => "ChipLockedOut",
            UnlockErr::Tpm(e)
                if e.is_tpm(rc::TPM_RC_AUTH_FAIL) || e.is_tpm(rc::TPM_RC_BAD_AUTH) =>
            {
                "LocalUnlockFailed"
            }
            UnlockErr::Record(lu::Error::OpenFailed) => "LocalUnlockFailed",
            _ => "other (not a password failure)",
        }
    }
}

/// Timings of one unlock, and the (decrypt, encrypt) attributes of the session it used.
struct UnlockTimes {
    argon2id_ms: f64,
    tpm_ms: f64,
    session_flags: (bool, bool),
}

/// The sealed object's public and private parts from a record's protector.
fn protector_parts(rec: &lu::Record) -> Result<(Public, Private), UnlockErr> {
    let (p, q) = tpm_wire::protector_decode(&rec.header.protector)
        .map_err(|_| UnlockErr::Record(lu::Error::Malformed))?;
    let public = tpm::unmarshal_public(p).map_err(UnlockErr::Tpm)?;
    let private = tpm::private_from(q).map_err(UnlockErr::Tpm)?;
    Ok((public, private))
}

/// auth_value for a record and password (one Argon2id).
fn record_auth(rec: &lu::Record, password: &[u8]) -> Result<Zeroizing<[u8; 32]>, UnlockErr> {
    let s_pw = lu::s_pw(password, &rec.header.lu_salt).map_err(UnlockErr::Record)?;
    Ok(lu::auth_value(
        &s_pw,
        &rec.header.user_id,
        &rec.header.device_id,
        &rec.header.record_id,
    ))
}

/// Opens a local-unlock record: Argon2id, load the sealed object, TPM2_Unseal in a fresh
/// salted session, AEAD open. Returns the account key.
fn open_record(
    ctx: &mut Context,
    srk: KeyHandle,
    record: &[u8],
    password: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, UnlockTimes), UnlockErr> {
    open_record_staged(ctx, srk, record, password, &mut false)
}

/// [`open_record`], also telling whether TPM2_Load accepted the sealed object: `loaded` is set
/// to true as soon as it did, so a later failure (TPM2_Unseal, the AEAD) is not mistaken for a
/// refusal to load (the copy test).
fn open_record_staged(
    ctx: &mut Context,
    srk: KeyHandle,
    record: &[u8],
    password: &[u8],
    loaded: &mut bool,
) -> Result<(Zeroizing<[u8; 32]>, UnlockTimes), UnlockErr> {
    let rec = lu::Record::from_bytes(record).map_err(UnlockErr::Record)?;
    let t = Instant::now();
    let auth = record_auth(&rec, password)?;
    let argon2id_ms = ms(t);
    let (public, private) = protector_parts(&rec)?;
    let t = Instant::now();
    let session = tpm::salted_session(ctx, srk).map_err(UnlockErr::Tpm)?;
    let unsealed = (|| {
        let h = tpm::load(ctx, srk, session, &public, &private, None)?;
        *loaded = true;
        let r = tpm::set_auth(ctx, h, &auth[..]).and_then(|()| tpm::unseal(ctx, h, session));
        let _ = tpm::flush(ctx, h);
        r
    })();
    let session_flags = tpm::session_flags(ctx, session);
    let _ = tpm::flush_session(ctx, session);
    let tpm_ms = ms(t);
    let luk = unsealed.map_err(UnlockErr::Tpm)?;
    let ak = lu::open(&rec, &luk).map_err(UnlockErr::Record)?;
    Ok((
        ak,
        UnlockTimes {
            argon2id_ms,
            tpm_ms,
            session_flags,
        },
    ))
}

pub(crate) fn local_unlock(st: &mut State, opts: &Options) -> Value {
    let mut s = Step::new(
        "5",
        "local_unlock_object",
        "Does a sealed data object whose authValue comes from the master password (Argon2id, spec 02 section 2.7) unseal with the right password, refuse a wrong one with TPM_RC_AUTH_FAIL, and count the failure in TPM_PT_LOCKOUT_COUNTER?",
    );
    let status = with_ctx(st, &mut s, |st, ctx, s| {
        let Some(srk) = st.srk else {
            s.note("skipped: no SRK (step 2)");
            return Status::Skipped;
        };
        let mut checks: Vec<(&str, bool)> = Vec::new();
        let ids = (|| -> Result<_, lu::Error> {
            Ok((
                lu::random::<16>()?,
                lu::random::<16>()?,
                lu::random::<16>()?,
                lu::random::<16>()?,
            ))
        })();
        let Ok((user_id, device_id, record_id, lu_salt)) = ids else {
            s.note("OS random number generator failed");
            return Status::Error;
        };
        let t = Instant::now();
        let s_pw = match lu::s_pw(TEST_PASSWORD, &lu_salt) {
            Ok(v) => v,
            Err(e) => {
                s.note(format!("Argon2id failed: {e}"));
                return Status::Error;
            }
        };
        let argon2id_ms = ms(t);
        let auth = lu::auth_value(&s_pw, &user_id, &device_id, &record_id);
        drop(s_pw);
        let (Ok(luk), Ok(ak)) = (random32(), random32()) else {
            s.note("OS random number generator failed");
            return Status::Error;
        };
        let Some(session) = s.track(
            "TPM2_StartAuthSession(salted with SRK)",
            tpm::salted_session(ctx, srk),
        ) else {
            return Status::Fail;
        };
        let created = tpm::sealed_template().and_then(|tpl| {
            tpm::create(
                ctx,
                srk,
                session,
                tpl,
                Some(&auth[..]),
                Some(&luk[..]),
                "TPM2_Create(sealed data object, LUK)",
            )
        });
        if created.is_ok() {
            log_secret(
                st,
                ctx,
                session,
                "TPM2_Create",
                "inSensitive.userAuth (auth_value from the password) and inSensitive.data (LUK)",
                "command (first parameter)",
            );
        }
        let _ = tpm::flush_session(ctx, session);
        let Some((public, private)) = s.track("TPM2_Create(sealed LUK object)", created) else {
            return Status::Fail;
        };
        let attrs = tpm::attributes_of(&public);
        let da_protected = attrs & tpm_wire::NO_DA == 0;
        checks.push(("sealed_object_is_da_protected", da_protected));
        checks.push((
            "sealed_object_fixed_tpm_and_parent",
            attrs & (tpm_wire::FIXED_TPM | tpm_wire::FIXED_PARENT)
                == (tpm_wire::FIXED_TPM | tpm_wire::FIXED_PARENT),
        ));
        let Some(tpmt) = s.track("Public::marshall(sealed)", tpm::marshal_public(&public)) else {
            return Status::Error;
        };
        let now = now_unix();
        let header = lu::Header {
            suite: lu::SUITE_ARG_S1,
            record_id,
            user_id,
            device_id,
            protector_kind: lu::PROTECTOR_TPM2,
            lu_salt,
            protector: tpm_wire::protector_encode(&tpmt, private.value()),
            ak_generation: 1,
            issued_at: now,
            not_after: now + 14 * 86_400,
            clock_hwm: now,
        };
        let protector_len = header.protector.len();
        let record = match lu::seal(header, &luk, &ak) {
            Ok(r) => r.to_bytes(),
            Err(e) => {
                s.note(format!("AeadSeal failed: {e}"));
                return Status::Error;
            }
        };
        drop(luk);
        s.set(
            "record",
            json!({
                "len": record.len(),
                "protector_len": protector_len,
                "sealed_object_attributes": tpm_wire::attribute_names(attrs),
                "argon2id_ms": argon2id_ms,
                "argon2id": "m = 65536 KiB, t = 3, p = 4, T = 32, v = 0x13 (argon2 0.6.0, one thread)",
            }),
        );
        st.local_unlock = Some(LocalUnlock {
            record: record.clone(),
            password: TEST_PASSWORD.to_vec(),
            ak: ak.clone(),
        });
        st.created.push(Created {
            role: "local-unlock sealed object",
            kind: "TPM-wrapped sealed data object (in memory; file in step 9)",
            detail: "KeyedHash, DA-protected, under the SRK".into(),
            removed: false,
        });

        let counter = |ctx: &mut Context, s: &mut Step| match tpm::require_property(
            ctx,
            PropertyTag::LockoutCounter,
        ) {
            Ok(v) => Some(v),
            Err(e) => {
                s.err(&e);
                None
            }
        };
        let da_before = match tpm::read_da(ctx) {
            Ok(d) => Some(d),
            Err(e) => {
                s.err(&e);
                None
            }
        };
        let before = da_before.map(|d| d.failed_tries);

        // 1. Right password.
        let right = open_record(ctx, srk, &record, TEST_PASSWORD);
        let after_right = counter(ctx, s);
        let right_ok = matches!(&right, Ok((k, _)) if k[..] == ak[..]);
        checks.push(("right_password_unseals_and_opens", right_ok));
        let right_json = match &right {
            Ok((_, t)) => {
                json!({ "ok": right_ok, "argon2id_ms": t.argon2id_ms, "tpm_load_unseal_ms": t.tpm_ms })
            }
            Err(e) => json!({ "ok": false, "error": e.to_json(), "spec_error": e.spec_error() }),
        };
        if let Ok((_, t)) = &right {
            s.ok("TPM2_Unseal (right password)");
            st.secret_command(SecretCommand {
                command: "TPM2_Unseal",
                secret: "outData: LUK",
                direction: "response (first parameter)",
                session: "HMAC, salted with the SRK, AES-128-CFB",
                decrypt: t.session_flags.0,
                encrypt: t.session_flags.1,
            });
        }
        s.set("right_password", right_json);

        // 2. Wrong password, if it cannot lock the TPM out.
        let safe = match &da_before {
            Some(d) => da::wrong_guess_is_safe(d),
            None => Err("the lockout counter could not be read"),
        };
        let mut wrong_json = json!({ "ran": false });
        let mut after_wrong = None;
        match (safe, opts.allow_lockout_risk) {
            (Err(why), false) => {
                s.note(format!(
                    "wrong-password test skipped: {why} (use --allow-lockout-risk to run it anyway)"
                ));
                wrong_json["skipped_because"] = json!(why);
            }
            _ => {
                let wrong = open_record(ctx, srk, &record, WRONG_PASSWORD);
                after_wrong = counter(ctx, s);
                let auth_fail =
                    matches!(&wrong, Err(UnlockErr::Tpm(e)) if e.is_tpm(rc::TPM_RC_AUTH_FAIL));
                checks.push(("wrong_password_refused_with_tpm_rc_auth_fail", auth_fail));
                let counted = match (after_right, after_wrong, da_before) {
                    (Some(a), Some(b), Some(d)) if d.recovery_time_s != 0 => Some(b == a + 1),
                    _ => None,
                };
                if let Some(c) = counted {
                    checks.push(("failure_incremented_lockout_counter", c));
                }
                wrong_json = json!({
                    "ran": true,
                    "result": match &wrong { Ok(_) => json!("opened (unexpected)"), Err(e) => e.to_json() },
                    "spec_error": wrong.as_ref().err().map(UnlockErr::spec_error),
                    "lockout_counter_incremented": counted,
                });
            }
        }
        s.set("wrong_password", wrong_json);

        // 3. Right password again: a failure below the limit does not block the right password.
        let again = open_record(ctx, srk, &record, TEST_PASSWORD);
        let after_again = counter(ctx, s);
        let again_ok = matches!(&again, Ok((k, _)) if k[..] == ak[..]);
        checks.push(("right_password_still_works", again_ok));
        s.set(
            "lockout_counter",
            json!({
                "before": before,
                "after_right_password": after_right,
                "after_wrong_password": after_wrong,
                "after_right_password_again": after_again,
                "max_auth_fail": da_before.map(|d| d.max_tries),
            }),
        );
        let passed = checks.iter().filter(|(_, ok)| *ok).count();
        s.set(
            "checks",
            json!(
                checks
                    .iter()
                    .map(|(n, ok)| json!({ "check": n, "ok": ok }))
                    .collect::<Vec<_>>()
            ),
        );
        st.answer(
            "local_unlock",
            json!({
                "checks_passed": format!("{passed}/{}", checks.len()),
                "lockout_counter_before": before,
                "lockout_counter_after_wrong_password": after_wrong,
                "argon2id_ms": argon2id_ms,
            }),
        );
        s.note("The record follows docs/spec/02-auth-unlock.md section 2.7 exactly; protector = TPM2B_PUBLIC || TPM2B_PRIVATE of the sealed object is this spike's proposal for spec 07.");
        Status::from_counts(passed, checks.len())
    });
    s.finish(status)
}

// ---------------------------------------------------------------------------------------------
// Step 6
// ---------------------------------------------------------------------------------------------

pub(crate) fn dictionary_attack(st: &mut State) -> Value {
    let mut s = Step::new(
        "6",
        "dictionary_attack_parameters",
        "What are TPM_PT_MAX_AUTH_FAIL, TPM_PT_LOCKOUT_INTERVAL, TPM_PT_LOCKOUT_RECOVERY and lockoutAuthSet, and are they weak by plan section 3.2?",
    );
    let status = with_ctx(st, &mut s, |st, ctx, s| {
        let Some(p) = s.track("TPM2_GetCapability(DA properties)", tpm::read_da(ctx)) else {
            return Status::Fail;
        };
        st.da = Some(p);
        let a = da::assess(&p, da::WEAK_GUESSES_FIRST_24H);
        let v = json!({
            "max_auth_fail": p.max_tries,
            "lockout_interval_s": p.recovery_time_s,
            "lockout_recovery_s": p.lockout_recovery_s,
            "lockout_counter": p.failed_tries,
            "permanent": format!("0x{:08x}", p.permanent),
            "permanent_bits": da::permanent_bits(p.permanent),
            "lockout_auth_set": a.lockout_auth_set,
            "in_lockout": a.in_lockout,
            "guesses_first_24h": a.guesses_first_24h,
            "guesses_per_day_after": a.guesses_per_day_after,
            "failures_left_now": a.remaining_now,
            "weak": a.weak(),
            "weaknesses": a.weaknesses.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
            "threshold_guesses_first_24h": da::WEAK_GUESSES_FIRST_24H,
            "local_unlock_record_tier": a.local_unlock_record_tier(),
        });
        s.set("dictionary_attack", v.clone());
        st.answer("dictionary_attack", v);
        s.note("Rules (src/da.rs): lockout interval 0 (DA off), max tries 0 (permanent lockout), empty lockoutAuth (anyone with TPM access can reset the counter), or more than the threshold guesses in the first 24 hours make a TPM-protected local-unlock record tier C (spec 02 section 3.8 step 4). The threshold is a proposal for spec 07.");
        Status::Pass
    });
    s.finish(status)
}

// ---------------------------------------------------------------------------------------------
// Step 7
// ---------------------------------------------------------------------------------------------

pub(crate) fn parameter_encryption(st: &mut State) -> Value {
    let mut s = Step::new(
        "7",
        "parameter_encryption",
        "Did every command that carries a secret use a salted session with parameter encryption in the needed direction?",
    );
    // Commands that carry no secret on the bus, and why.
    s.set(
        "commands_without_secrets",
        json!([
            { "command": "TPM2_Load", "why": "inPrivate is already encrypted and integrity-protected by the TPM under the parent's seed" },
            { "command": "TPM2_Sign, TPM2_Certify, TPM2_Unseal (authorization)", "why": "the authValue is never sent; the session HMAC is keyed with sessionKey || authValue, and salting makes sessionKey unknown to a bus observer, so the HMAC does not allow offline password guessing" },
            { "command": "TPM2_CreatePrimary (SRK, EK)", "why": "empty authValue, no sensitive data" },
            { "command": "TPM2_ContextSave / TPM2_ContextLoad", "why": "the context blob is encrypted by the TPM; these commands take no sessions" },
            { "command": "TPM2_NV_Read (EK certificate), TPM2_MakeCredential, TPM2_Create (AK)", "why": "public data; the AK has an empty authValue" },
            { "command": "TPM2_ActivateCredential", "why": "returns the test credential in the clear in this probe (policy session without salt); a real enrollment challenge should use a salted session [design note for spec 07]" },
        ]),
    );
    let mut ok = 0;
    let entries: Vec<Value> = st
        .secret_commands
        .iter()
        .map(|c| {
            let needs_decrypt = c.direction.starts_with("command");
            let fine = if needs_decrypt { c.decrypt } else { c.encrypt };
            if fine {
                ok += 1;
            }
            json!({
                "command": c.command,
                "secret": c.secret,
                "direction": c.direction,
                "session": c.session,
                "decrypt_flag": c.decrypt,
                "encrypt_flag": c.encrypt,
                "protected": fine,
            })
        })
        .collect();
    let total = entries.len();
    s.set("secret_carrying_commands", json!(entries));
    s.set(
        "evidence_kind",
        json!("configuration record: the session attributes ESAPI holds after each command, not bytes observed on the bus"),
    );
    s.note("This step records configuration, it does not measure encryption. Every salted session is started with decrypt and encrypt set (tpm::salted_session), and ESAPI restores the attributes after each command, so each 'protected' value is true by construction: the count cannot come out below n/n while the probe sets the flags, unless reading the attributes back fails. Whether the bytes on the bus were encrypted needs a bus or wire capture (README, 'What remains to be run elsewhere').");
    s.note("ESAPI applies a session's decrypt/encrypt flags only to commands whose first command/response parameter is a sized buffer; for other commands it clears them for that command only and restores them afterwards (tpm2-tss 4.1.3 src/tss2-esys/esys_iutil.c, iesys_update_session_flags and iesys_restore_session_flags). So one session with both flags is safe for every command.");
    s.note("Salting with the SRK protects against a passive bus observer only. An active interposer could answer the SRK creation itself; pinning the SRK name at enrollment, or salting to an EK checked against its certificate, closes that (design note for spec 07).");
    st.answer(
        "parameter_encryption",
        json!(format!(
            "{ok}/{total} secret-carrying commands sent in a salted session with decrypt/encrypt set (configuration as ESAPI holds it; constant by construction; not observed bytes)"
        )),
    );
    s.finish(Status::from_counts(ok, total))
}

// ---------------------------------------------------------------------------------------------
// Step 8
// ---------------------------------------------------------------------------------------------

fn alg_label(a: &AsymmetricAlgorithmSelection) -> &'static str {
    match a {
        AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa2048) => "rsa2048",
        AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa3072) => "rsa3072",
        AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP256) => "ecc_nist_p256",
        AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP384) => "ecc_nist_p384",
        _ => "other",
    }
}

/// The AK as the verifier sees it: the point it verifies statements with, whether the AK's
/// TPMT_PUBLIC passed spec 07 section 3.9 step 5.
struct VerifierAk {
    point: [u8; 65],
    acceptable: bool,
}

/// One object to certify: role, kind for the attribute rules, the pinned point (device keys),
/// and what loading it needs.
struct CertifyTarget {
    role: &'static str,
    kind: tpm_wire::CertifiedKind,
    pinned: Option<[u8; 65]>,
    public: Public,
    private: Private,
    auth: Zeroizing<[u8; 32]>,
}

/// One TPM2_Certify of a loaded object, verified as a server would: the AK's signature, the
/// nonce, the certified name against the TPMT_PUBLIC, the object's attributes
/// ([`tpm_wire::check_certified_object`]), and an AK that passed [`tpm_wire::check_ak_public`].
fn certify_one(
    ctx: &mut Context,
    s: &mut Step,
    srk: KeyHandle,
    ak: KeyHandle,
    verifier_ak: &VerifierAk,
    target: &CertifyTarget,
    include_identifiers: bool,
) -> (bool, Value) {
    let (public, private, auth) = (&target.public, &target.private, &target.auth[..]);
    let ak_point = &verifier_ak.point;
    let Some(nonce) = s.track("getrandom", random32()) else {
        return (false, Value::Null);
    };
    let Some(tpmt) = s.track("Public::marshall", tpm::marshal_public(public)) else {
        return (false, Value::Null);
    };
    let Some(session) = s.track(
        "TPM2_StartAuthSession(salted with SRK)",
        tpm::salted_session(ctx, srk),
    ) else {
        return (false, Value::Null);
    };
    let result = (|| {
        let h = tpm::load(ctx, srk, session, public, private, Some(auth))?;
        let r = tpm::certify(ctx, h, session, ak, &nonce[..]);
        let _ = tpm::flush(ctx, h);
        r
    })();
    let _ = tpm::flush_session(ctx, session);
    let Some((attest, r, sv, parsed)) = s.track("TPM2_Certify", result) else {
        return (false, Value::Null);
    };
    let Ok(sig) = ecdsa_p256::rs_from_components(&r, &sv) else {
        return (false, json!({ "error": "malformed signature" }));
    };
    let check = match tpm_wire::check_certify(&attest, &sig, ak_point, &nonce[..], &tpmt) {
        Ok(c) => c,
        Err(e) => return (false, json!({ "error": e.to_string() })),
    };
    let tss_name = match parsed.attested() {
        AttestInfo::Certify { info } => Some(info.name().value().to_vec()),
        _ => None,
    };
    let parsers_agree = tss_name.as_deref() == Some(&check.attest.name[..])
        && parsed.extra_data().value() == &check.attest.extra_data[..];
    let a = check.attributes;
    let attributes = tpm_wire::check_certified_object(target.kind, &tpmt, target.pinned.as_ref());
    let ok = check.signature_ok
        && check.nonce_ok
        && check.name_ok
        && parsers_agree
        && attributes.is_ok()
        && verifier_ak.acceptable;
    let mut v = json!({
        "signature_ok": check.signature_ok,
        "signature_was_high_s": check.signature_was_high_s,
        "nonce_ok": check.nonce_ok,
        "name_ok": check.name_ok,
        "attributes_ok": attributes.is_ok(),
        "attributes_problem": attributes.err(),
        "ak_acceptable": verifier_ak.acceptable,
        "our_parser_agrees_with_tss_esapi": parsers_agree,
        "attributes": tpm_wire::attribute_names(a),
        "fixed_tpm": a & tpm_wire::FIXED_TPM != 0,
        "fixed_parent": a & tpm_wire::FIXED_PARENT != 0,
        "no_da": a & tpm_wire::NO_DA != 0,
        "clock_safe": check.attest.safe,
        "firmware_version": format!("0x{:016x}", check.attest.firmware_version),
    });
    if include_identifiers {
        v["evidence"] = json!({
            "tpmt_public": hex(&tpmt),
            "nonce": hex(&nonce[..]),
            "tpms_attest": hex(&attest),
            "signature_r_s": hex(&sig),
        });
    }
    (ok, v)
}

pub(crate) fn attestation(st: &mut State) -> Value {
    let mut s = Step::new(
        "8",
        "attestation_evidence",
        "Which EK certificates are in NV? Can this user create an EK and an AK, activate a credential, and get TPM2_Certify evidence for DK_enc, DK_sig and the local-unlock object that verifies in software?",
    );
    let status = with_ctx(st, &mut s, |st, ctx, s| {
        let Some(srk) = st.srk else {
            s.note("skipped: no SRK (step 2)");
            return Status::Skipped;
        };
        let ids = st.include_identifiers;
        let mut checks: Vec<(&str, bool)> = Vec::new();

        // NV indices in the TCG EK certificate range.
        let nv = match tpm::handles(ctx, 0x01C0_0000, 64) {
            Ok(h) => {
                s.ok("TPM2_GetCapability(TPM_CAP_HANDLES, 0x01C00000)");
                Some(
                    h.into_iter()
                        .filter(|i| *i <= 0x01C0_FFFF)
                        .collect::<Vec<_>>(),
                )
            }
            Err(e) => {
                s.err(&e);
                None
            }
        };
        s.set(
            "nv_indices_0x01c0xxxx",
            json!(
                nv.as_ref()
                    .map(|v| v.iter().map(|i| format!("0x{i:08x}")).collect::<Vec<_>>())
            ),
        );
        let candidates = [
            (
                EK_CERT_ECC_P256,
                AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP256),
            ),
            (
                EK_CERT_RSA2048,
                AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa2048),
            ),
            (
                EK_CERT_ECC_P384,
                AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP384),
            ),
            (
                EK_CERT_RSA3072,
                AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa3072),
            ),
        ];
        let mut certs = Map::new();
        let mut found: Vec<(AsymmetricAlgorithmSelection, Vec<u8>)> = Vec::new();
        for (index, alg) in candidates {
            let label = alg_label(&alg);
            if nv.as_ref().is_some_and(|v| !v.contains(&index)) {
                certs.insert(
                    label.into(),
                    json!({ "nv_index": format!("0x{index:08x}"), "present": false }),
                );
                continue;
            }
            match tpm::ek_certificate(ctx, alg) {
                Ok(der) => {
                    s.ok("TPM2_NV_Read (EK certificate)");
                    let mut v = json!({
                        "nv_index": format!("0x{index:08x}"),
                        "present": true,
                        "len": der.len(),
                        "starts_like_der_sequence": der.first() == Some(&0x30),
                    });
                    if ids {
                        v["sha256"] = json!(hex(&Sha256::digest(&der)));
                        v["der"] = json!(hex(&der));
                    }
                    certs.insert(label.into(), v);
                    found.push((alg, der));
                }
                Err(e) => {
                    s.err(&e);
                    certs.insert(label.into(), json!({ "nv_index": format!("0x{index:08x}"), "present": "unreadable", "error": e.name() }));
                }
            }
        }
        s.set("ek_certificates", Value::Object(certs.clone()));
        st.answer("ek_certificates", Value::Object(certs));
        checks.push(("ek_certificate_present", !found.is_empty()));

        // The EK whose certificate exists (P-256 preferred), else a P-256 EK without one.
        let (ek_alg, ek_cert) = found
            .first()
            .map(|(a, d)| (*a, Some(d.clone())))
            .unwrap_or((AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP256), None));
        // An EK template or EK nonce in NV means the certified EK was not made from the
        // default template, so the EK made below need not be the certified key.
        let (template_index, nonce_index) = ek_template_and_nonce_indices(&ek_alg);
        let in_nv = |i: u32| nv.as_ref().map(|v| v.contains(&i));
        let template_in_nv = in_nv(template_index);
        let nonce_in_nv = nonce_index.and_then(in_nv);
        let non_default_template = template_in_nv == Some(true) || nonce_in_nv == Some(true);
        let Some(ek) = s.track("TPM2_CreatePrimary(EK)", tpm::create_ek(ctx, ek_alg)) else {
            st.answer("ak_created", json!(false));
            return Status::Fail;
        };
        let ek_info = match tpm::read_public(ctx, ek) {
            Ok((p, _)) => {
                let key = tpm::public_key_bytes(&p);
                let in_cert = ek_cert.as_ref().map(|der| tpm_wire::contains(der, &key));
                if let Some(b) = in_cert
                    && !non_default_template
                {
                    checks.push(("ek_public_key_found_in_certificate", b));
                }
                let mut v = json!({
                    "algorithm": alg_label(&ek_alg),
                    "public_key_found_in_certificate": in_cert,
                    "template_nv_index": format!("0x{template_index:08x}"),
                    "template_in_nv": template_in_nv,
                    "nonce_nv_index": nonce_index.map(|i| format!("0x{i:08x}")),
                    "nonce_in_nv": nonce_in_nv,
                    "made_from_default_template": true,
                });
                if ids {
                    v["public_key"] = json!(hex(&key));
                }
                v
            }
            Err(e) => {
                s.err(&e);
                Value::Null
            }
        };
        if non_default_template {
            s.note("This TPM stores an EK template or EK nonce in NV for the EK's algorithm (TCG EK Credential Profile): the certified EK is created from them, but the probe made its EK from tss-esapi's default template (create_ek_object_2), so that EK need not be the certified key. public_key_found_in_certificate is reported but not counted as a check, and credential activation below binds the AK to the probe's EK, not to the certified one. swtpm_setup writes such a template with --allow-signing (swtpm_setup(8) v0.10.2).");
        }
        s.set("ek", ek_info);

        // AK under the EK.
        let ak_parts = s.track("TPM2_Create(AK)", tpm::create_ak(ctx, ek));
        let ak = ak_parts
            .as_ref()
            .and_then(|(p, q)| s.track("TPM2_Load(AK)", tpm::load_ak(ctx, ek, p, q)));
        let (Some((ak_public, _)), Some(ak)) = (ak_parts, ak) else {
            let _ = tpm::flush(ctx, ek);
            st.answer("ak_created", json!(false));
            return Status::Fail;
        };
        st.answer("ak_created", json!(true));
        let ak_attrs = tpm::attributes_of(&ak_public);
        // The verifier's view of the AK comes from its TPMT_PUBLIC bytes only: the attribute
        // check of spec 07 section 3.9 step 5, the point from our parser, and the name computed
        // from the same bytes (compared with TPM2_ReadPublic's, and given to MakeCredential).
        let Some(ak_tpmt) = s.track("Public::marshall(AK)", tpm::marshal_public(&ak_public)) else {
            let _ = tpm::flush(ctx, ak);
            let _ = tpm::flush(ctx, ek);
            return Status::Error;
        };
        let ak_check = tpm_wire::check_ak_public(&ak_tpmt);
        let ak_acceptable = ak_check.is_ok();
        checks.push(("ak_public_acceptable", ak_acceptable));
        let ak_point = match tpm_wire::ecc_p256_point(&ak_tpmt) {
            Ok(p) => p,
            Err(e) => {
                s.err(&TpmErr::local(
                    "tpm_wire::ecc_p256_point(AK)",
                    e.to_string(),
                ));
                let _ = tpm::flush(ctx, ak);
                let _ = tpm::flush(ctx, ek);
                return Status::Error;
            }
        };
        let parsers_agree = tpm::ecc_point(&ak_public).is_ok_and(|p| p == ak_point);
        let ak_name = tpm_wire::object_name_sha256(&ak_tpmt);
        let name_matches = match tpm::read_public(ctx, ak) {
            Ok((_, n)) => Some(n.value() == &ak_name[..]),
            Err(e) => {
                s.err(&e);
                None
            }
        };
        checks.push(("ak_name_matches_read_public", name_matches == Some(true)));
        let ak_no_da = ak_attrs & tpm_wire::NO_DA != 0;
        let mut ak_json = json!({
            "attributes": tpm_wire::attribute_names(ak_attrs),
            "no_da": ak_no_da,
            "public_key": hex(&ak_point),
            "acceptable_as_ak": ak_acceptable,
            "ak_check_problem": ak_check.err().map(|m| m.to_string()),
            "computed_name_matches_read_public": name_matches,
            "our_parser_agrees_with_tss_esapi": parsers_agree,
        });
        if !ak_no_da {
            s.note("The AK came back with noDA clear although the probe asked for it: while the TPM is in lockout this AK cannot certify or activate credentials, because authValue use on a DA-protected object is refused in lockout even when the authValue is empty (libtpms v0.10.3 src/tpm2/SessionProcess.c, CheckAuthSession).");
        }
        if ids {
            ak_json["tpmt_public"] = json!(hex(&ak_tpmt));
            ak_json["name"] = json!(hex(&ak_name));
        }
        s.set("ak", ak_json);
        let verifier_ak = VerifierAk {
            point: ak_point,
            acceptable: ak_acceptable,
        };

        // Credential activation (low-range EK templates only).
        let low_range = matches!(
            ek_alg,
            AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP256)
                | AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa2048)
        );
        let activation = if !low_range {
            json!({ "ran": false, "why": "the EK uses a high-range template whose policy needs PolicyOR; not implemented in this spike" })
        } else {
            // MakeCredential takes the name the verifier computed, not the TPM's own report.
            match (tpm::name_from(&ak_name), random32()) {
                (Ok(ak_name), Ok(cred)) => {
                    match tpm::credential_round_trip(ctx, ek, ak, ak_name, &cred[..]) {
                        Ok(out) => {
                            s.ok("TPM2_MakeCredential + TPM2_ActivateCredential");
                            let ok = out[..] == cred[..];
                            checks.push(("credential_activation", ok));
                            json!({ "ran": true, "credential_recovered": ok })
                        }
                        Err(e) => {
                            s.err(&e);
                            checks.push(("credential_activation", false));
                            json!({ "ran": true, "error": e.name() })
                        }
                    }
                }
                (Err(e), _) | (_, Err(e)) => {
                    s.err(&e);
                    json!({ "ran": false })
                }
            }
        };
        s.set("credential_activation", activation.clone());
        st.answer("credential_activation", activation);
        if let Err(e) = tpm::flush(ctx, ek) {
            s.err(&e);
        }

        // TPM2_Certify of each device key and of the local-unlock object.
        let mut certified = Map::new();
        let mut targets: Vec<CertifyTarget> = Vec::new();
        for b in [st.dk_enc.clone(), st.dk_sig.clone()].into_iter().flatten() {
            targets.push(CertifyTarget {
                role: b.role,
                kind: if b.role == "DK_enc" {
                    tpm_wire::CertifiedKind::DkEnc
                } else {
                    tpm_wire::CertifiedKind::DkSig
                },
                pinned: Some(b.point),
                public: b.public,
                private: b.private,
                auth: b.auth,
            });
        }
        if let Some(l) = st.local_unlock.clone()
            && let Ok(rec) = lu::Record::from_bytes(&l.record)
            && let (Ok((p, q)), Ok(auth)) = (protector_parts(&rec), record_auth(&rec, &l.password))
        {
            targets.push(CertifyTarget {
                role: "local_unlock_object",
                kind: tpm_wire::CertifiedKind::SealedObject,
                pinned: None,
                public: p,
                private: q,
                auth,
            });
        }
        for t in &targets {
            let (ok, v) = certify_one(ctx, s, srk, ak, &verifier_ak, t, ids);
            checks.push((t.role, ok));
            certified.insert(t.role.to_string(), v);
        }
        s.set("certify", Value::Object(certified.clone()));
        st.answer("certify", Value::Object(certified));
        if let Err(e) = tpm::flush(ctx, ak) {
            s.err(&e);
        }
        s.note("What this verifier checks, from bytes only: the AK's TPMT_PUBLIC as spec 07 section 3.9 step 5 says (ECC P-256, nameAlg SHA-256, ECDSA/SHA-256; restricted, sign, fixedTPM, fixedParent, sensitiveDataOrigin set; decrypt clear), and the AK name computed from those bytes, which is the name given to TPM2_MakeCredential; per TPM2_Certify statement, the AK's signature over the TPMS_ATTEST, the nonce, the certified name against the TPMT_PUBLIC, and the certified object's attributes (section 3.9 step 6.1, plus noDA from section 3.1, for DK_enc and DK_sig, whose point must also equal the pinned key; section 3.5 for the sealed object). Not checked: the EK certificate chain to the TPM maker's CA (no roots are bundled), qualifiedSigner against the AK's qualified name, the clock fields, and an activation by a party the client does not control (section 3.9 step 7; MakeCredential runs on this same TPM). So this is evidence for a server to verify, not a verdict.");
        let passed = checks.iter().filter(|(_, ok)| *ok).count();
        s.set(
            "checks",
            json!(
                checks
                    .iter()
                    .map(|(n, ok)| json!({ "check": n, "ok": ok }))
                    .collect::<Vec<_>>()
            ),
        );
        Status::from_counts(passed, checks.len())
    });
    s.finish(status)
}

// ---------------------------------------------------------------------------------------------
// Step 9 and reload
// ---------------------------------------------------------------------------------------------

fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)
}

fn key_files(dir: &Path, name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    (
        dir.join(format!("{name}.pub")),
        dir.join(format!("{name}.priv")),
    )
}

/// Writes the blobs, the record and the manifest. Returns the file names.
fn save_files(
    st: &State,
    dir: &Path,
    dk_enc: &KeyBlob,
    dk_sig: &KeyBlob,
    lu_state: &LocalUnlock,
) -> R<Vec<String>> {
    let io = |what: &str, e: std::io::Error| TpmErr::local(what, e.to_string());
    let mut names = Vec::new();
    let mut manifest = json!({
        "format": 1,
        "written_by": "arg-linux-tpm-probe",
        "srk_name": st.srk_name.as_ref().map(|n| hex(n)),
        "local_unlock_ak_sha256": hex(&Sha256::digest(&lu_state.ak[..])),
    });
    for b in [dk_enc, dk_sig] {
        let name = b.role.to_lowercase();
        let (pub_path, priv_path) = key_files(dir, &name);
        let tpmt = tpm::marshal_public(&b.public)?;
        write_private_file(&pub_path, &tpm_wire::tpm2b(&tpmt)).map_err(|e| io("write .pub", e))?;
        write_private_file(&priv_path, &tpm_wire::tpm2b(b.private.value()))
            .map_err(|e| io("write .priv", e))?;
        names.push(format!("{name}.pub"));
        names.push(format!("{name}.priv"));
        // The test keys' authValues sit next to their blobs (mode 0600). For a same-user
        // attacker that is no weaker than any other place the user can read; see README.
        manifest[name] = json!({ "public_key": hex(&b.point), "auth_value": hex(&b.auth[..]) });
    }
    // DK_enc's public key alone, as 130 hex digits, for the cross-OS matrix: any probe's
    // `seal --to-file` reads it, and unlike manifest.json it holds no authValue.
    write_private_file(
        &dir.join(DK_ENC_PUBLIC_KEY_FILE),
        format!("{}\n", hex(&dk_enc.point)).as_bytes(),
    )
    .map_err(|e| io("write public key", e))?;
    names.push(DK_ENC_PUBLIC_KEY_FILE.into());
    write_private_file(&dir.join("local-unlock.record"), &lu_state.record)
        .map_err(|e| io("write record", e))?;
    names.push("local-unlock.record".into());
    let text = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| TpmErr::local("manifest", e.to_string()))?;
    write_private_file(&dir.join(MANIFEST), &text).map_err(|e| io("write manifest", e))?;
    names.push(MANIFEST.into());
    Ok(names)
}

/// Reads a TPM2B file: its content.
fn read_tpm2b(path: &Path) -> R<Vec<u8>> {
    let bytes = std::fs::read(path).map_err(|e| TpmErr::local("read key file", e.to_string()))?;
    let mut r = tpm_wire::Reader::new(&bytes);
    let content = r
        .tpm2b("TPM2B file")
        .map_err(|e| TpmErr::local("read key file", e.to_string()))?
        .to_vec();
    if !r.rest().is_empty() {
        return Err(TpmErr::local("read key file", "trailing bytes"));
    }
    Ok(content)
}

/// A saved device key: public, private, authValue, public point.
type SavedKey = (Public, Private, Zeroizing<[u8; 32]>, [u8; 65]);

/// A key from the work directory.
fn load_key_files(dir: &Path, manifest: &Value, name: &str) -> R<SavedKey> {
    let (pub_path, priv_path) = key_files(dir, name);
    let public = tpm::unmarshal_public(&read_tpm2b(&pub_path)?)?;
    let private = tpm::private_from(&read_tpm2b(&priv_path)?)?;
    let m = &manifest[name];
    let auth: [u8; 32] = m["auth_value"]
        .as_str()
        .and_then(from_hex)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| TpmErr::local("manifest", "bad auth_value"))?;
    let point: [u8; 65] = m["public_key"]
        .as_str()
        .and_then(from_hex)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| TpmErr::local("manifest", "bad public_key"))?;
    Ok((public, private, Zeroizing::new(auth), point))
}

/// Uses a loaded key: ECDH against software for DK_enc, sign and verify for DK_sig.
fn exercise_key(
    ctx: &mut Context,
    h: KeyHandle,
    session: AuthSession,
    name: &str,
    point: &[u8; 65],
) -> R<bool> {
    if name == "dk_enc" {
        let eph = hpke_suite::generate_key_pair();
        let (z, _) = tpm::ecdh_zgen(ctx, h, session, &eph.public_key)?;
        Ok(software_z(&eph.private_key[..], point).is_some_and(|sw| sw[..] == z[..]))
    } else {
        let digest: [u8; 32] = Sha256::digest(b"arg linux tpm spike reload").into();
        let (r, sv) = tpm::sign(ctx, h, session, &digest)?;
        let ok = ecdsa_p256::rs_from_components(&r, &sv)
            .and_then(|sig| ecdsa_p256::normalize_low_s(&sig))
            .is_ok_and(|n| ecdsa_p256::verify_prehash(point, &digest, &n).is_ok());
        Ok(ok)
    }
}

/// One saved item's outcome in `reload`, with its report object.
struct ItemResult {
    outcome: ItemOutcome,
    json: Value,
}

/// The report object of an item TPM2_Load never accepted (refused, or something failed first).
fn not_loaded(s: &mut Step, e: &TpmErr) -> ItemResult {
    s.err(e);
    let outcome = classify_load_failure(&e.api, e.rc);
    ItemResult {
        outcome,
        json: json!({
            "outcome": outcome.as_str(),
            "loaded": false,
            "api": e.api,
            "error": e.name(),
            "code": e.rc.map(code_hex),
        }),
    }
}

/// Loads one saved key blob under `srk` in its own salted session and uses it once. TPM2_Load
/// is sent on its own (the authValue is set in ESAPI afterwards), so a failure after the load is
/// never taken for a refusal. With `open_dir` (DK_enc only), also opens the cross-OS messages
/// there while the key is loaded.
fn use_blob(
    ctx: &mut Context,
    s: &mut Step,
    srk: KeyHandle,
    dir: &Path,
    manifest: &Value,
    name: &str,
    open_dir: Option<&Path>,
) -> (ItemResult, Option<XosOpened>) {
    let (public, private, auth, point) = match load_key_files(dir, manifest, name) {
        Ok(k) => k,
        Err(e) => return (not_loaded(s, &e), None),
    };
    let session = match tpm::salted_session(ctx, srk) {
        Ok(x) => x,
        Err(e) => return (not_loaded(s, &e), None),
    };
    let h = match tpm::load(ctx, srk, session, &public, &private, None) {
        Ok(h) => h,
        Err(e) => {
            let _ = tpm::flush_session(ctx, session);
            return (not_loaded(s, &e), None);
        }
    };
    s.ok("TPM2_Load (saved blob)");
    let (used, xos) = match tpm::set_auth(ctx, h, &auth[..]) {
        Ok(()) => {
            let used = exercise_key(ctx, h, session, name, &point);
            let xos = open_dir.map(|d| open_xos_dir(ctx, h, session, &point, d));
            (used, xos)
        }
        Err(e) => (Err(e), None),
    };
    let _ = tpm::flush(ctx, h);
    let _ = tpm::flush_session(ctx, session);
    let result = match used {
        Ok(works) => {
            let outcome = if works {
                ItemOutcome::LoadedAndWorked
            } else {
                ItemOutcome::LoadedButFailed
            };
            ItemResult {
                outcome,
                json: json!({ "outcome": outcome.as_str(), "loaded": true, "works": works }),
            }
        }
        Err(e) => {
            s.err(&e);
            let outcome = ItemOutcome::LoadedButFailed;
            ItemResult {
                outcome,
                json: json!({
                    "outcome": outcome.as_str(),
                    "loaded": true,
                    "works": false,
                    "api": e.api,
                    "error": e.name(),
                    "code": e.rc.map(code_hex),
                }),
            }
        }
    };
    (result, xos)
}

/// Opens the local-unlock record with the test password and classifies the result.
fn use_record(ctx: &mut Context, srk: KeyHandle, dir: &Path, manifest: &Value) -> ItemResult {
    let rec = match std::fs::read(dir.join("local-unlock.record")) {
        Ok(r) => r,
        Err(e) => {
            let outcome = ItemOutcome::Inconclusive;
            return ItemResult {
                outcome,
                json: json!({ "outcome": outcome.as_str(), "loaded": false, "opened": false, "error": format!("cannot read local-unlock.record: {e}") }),
            };
        }
    };
    let mut loaded = false;
    match open_record_staged(ctx, srk, &rec, TEST_PASSWORD, &mut loaded) {
        Ok((ak, _)) => {
            let ok = manifest["local_unlock_ak_sha256"].as_str()
                == Some(hex(&Sha256::digest(&ak[..])).as_str());
            let outcome = if ok {
                ItemOutcome::LoadedAndWorked
            } else {
                ItemOutcome::LoadedButFailed
            };
            ItemResult {
                outcome,
                json: json!({ "outcome": outcome.as_str(), "loaded": true, "opened": true, "account_key_matches": ok }),
            }
        }
        Err(e) => {
            let outcome = match &e {
                _ if loaded => ItemOutcome::LoadedButFailed,
                UnlockErr::Tpm(t) => classify_load_failure(&t.api, t.rc),
                UnlockErr::Record(_) => ItemOutcome::Inconclusive,
            };
            ItemResult {
                outcome,
                json: json!({
                    "outcome": outcome.as_str(),
                    "loaded": loaded,
                    "opened": false,
                    "error": e.to_json(),
                    "spec_error": e.spec_error(),
                }),
            }
        }
    }
}

/// What opening the cross-OS messages of one directory gave.
struct XosOpened {
    /// One line for the summary.
    summary: String,
    /// Per file.
    files: Value,
    /// At least one message was addressed to this key, every one of them opened to the fixed
    /// plaintext, every tampered copy was refused with OpenFailed, and no file was malformed.
    all_ok: bool,
}

/// Opens, inside the TPM, every hpke-core cross-OS message (`*.xos.json`) in `dir` addressed
/// to the loaded DK_enc `key`, whose pinned public key (from the manifest) is `point`, and the
/// tampered copy of each, which must fail with OpenFailed. Messages for other keys are listed,
/// not opened. Everything goes through `xos::SealedMessage::open_with`: the external-Z path,
/// with `enc` validated before the TPM sees it.
fn open_xos_dir(
    ctx: &mut Context,
    key: KeyHandle,
    session: AuthSession,
    point: &[u8; 65],
    dir: &Path,
) -> XosOpened {
    let entries = match xos::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            return XosOpened {
                summary: format!("cannot read {}: {e}", dir.display()),
                files: Value::Null,
                all_ok: false,
            };
        }
    };
    let ka = TpmKeyAgreement {
        ctx: RefCell::new(&mut *ctx),
        key,
        session,
        public: *point,
    };
    let describe = |e: &xos::OpenError<TpmErr>| match e {
        xos::OpenError::NotForThisKey => json!("not for this key"),
        xos::OpenError::Open(OpenWithError::Hpke(h)) => json!(format!("hpke: {h}")),
        xos::OpenError::Open(OpenWithError::KeyAgreement(t)) => t.to_json(),
        xos::OpenError::WrongPlaintext => json!("opened, but not to the fixed plaintext"),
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
            Ok(msg) if msg.recipient_public_key != *point => {
                other += 1;
                files.push(json!({ "file": file, "sealer": msg.sealer.as_str(), "sealing_os": msg.sealing_os, "result": "addressed to another key; not opened" }));
            }
            Ok(msg) => {
                addressed += 1;
                let r = msg.open_with(&ka);
                let t = msg.tampered().open_with(&ka);
                let tampered_ok = matches!(
                    t,
                    Err(xos::OpenError::Open(OpenWithError::Hpke(
                        arg_spike_hpke_core::Error::OpenFailed
                    )))
                );
                opened += usize::from(r.is_ok());
                refused += usize::from(tampered_ok);
                files.push(json!({
                    "file": file,
                    "sealer": msg.sealer.as_str(),
                    "sealing_os": msg.sealing_os,
                    "open": match &r { Ok(()) => json!("opened to the fixed plaintext"), Err(e) => describe(e) },
                    "opened": r.is_ok(),
                    "tampered_copy_refused_with_open_failed": tampered_ok,
                    "tampered_copy": match &t { Ok(()) => json!("OPENED"), Err(e) => describe(e) },
                }));
            }
        }
    }
    XosOpened {
        summary: format!(
            "{opened}/{addressed} messages addressed to this DK_enc opened in the TPM; {refused}/{addressed} tampered copies refused; {malformed} malformed; {other} for other keys"
        ),
        files: json!(files),
        all_ok: addressed > 0 && opened == addressed && refused == addressed && malformed == 0,
    }
}

/// Loads and uses everything in the work directory: durable blobs under `srk`, the
/// local-unlock record, and the saved contexts. Returns (passed, total, data).
///
/// `expect` is what the caller says this TPM is (`reload --expect`, or Same for step 9); with
/// `None` it is derived from the SRK name and the report says so. Checks per item
/// ([`reload_check`]): on the same TPM each item must load and work; on another TPM, TPM2_Load
/// must refuse it with a TPM parameter error ([`classify_load_failure`]). A blob that loads on
/// another TPM fails whatever its use gave, and a failure anywhere else is a failed
/// `*_refusal_inconclusive` check, never a pass. Saved contexts are reported, not counted.
#[allow(clippy::too_many_arguments)]
fn use_saved(
    ctx: &mut Context,
    s: &mut Step,
    srk: KeyHandle,
    srk_name: &[u8],
    dir: &Path,
    expect: Option<Expect>,
    expect_source: &str,
    open_dir: Option<&Path>,
) -> (usize, usize, Value) {
    let mut out = Map::new();
    let mut checks: Vec<(String, bool)> = Vec::new();
    let manifest: Value = match std::fs::read(dir.join(MANIFEST))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
    {
        Some(m) => m,
        None => {
            s.note(format!("no readable {MANIFEST} in the work directory"));
            return (0, 1, json!({ "manifest": false }));
        }
    };
    let srk_same = manifest["srk_name"].as_str() == Some(hex(srk_name).as_str());
    out.insert("srk_name_matches_saved".into(), json!(srk_same));
    let (expect, source) = match expect {
        Some(e) => {
            checks.push((
                "srk_name_as_expected".into(),
                srk_same == (e == Expect::Same),
            ));
            (e, expect_source.to_string())
        }
        None => (
            if srk_same { Expect::Same } else { Expect::Other },
            "derived from the SRK name (no --expect given): the probe cannot tell a changed SRK from another TPM".to_string(),
        ),
    };
    out.insert("expect".into(), json!(expect.as_str()));
    out.insert("expectation_source".into(), json!(source));
    out.insert(
        "expectation".into(),
        json!(match expect {
            Expect::Same => "same TPM and storage seed: blobs load and work, the record opens",
            Expect::Other => "another TPM or a cleared storage seed (copy test): TPM2_Load must refuse every blob and the record with a TPM error on a parameter (TPM_RC_INTEGRITY expected); anything that loads fails, and any other error is inconclusive",
        }),
    );

    // Durable blobs.
    for name in ["dk_enc", "dk_sig"] {
        let open = if name == "dk_enc" { open_dir } else { None };
        let (r, xos) = use_blob(ctx, s, srk, dir, &manifest, name, open);
        checks.push(reload_check(
            &format!("{name}_blob"),
            "loads_and_works",
            expect,
            r.outcome,
        ));
        out.insert(format!("{name}_blob"), r.json);
        if let Some(d) = open_dir
            && name == "dk_enc"
        {
            let v = match xos {
                Some(x) => {
                    checks.push(("xos_messages_opened_in_tpm".into(), x.all_ok));
                    json!({ "dir": d.display().to_string(), "summary": x.summary, "files": x.files })
                }
                None => json!({
                    "dir": d.display().to_string(),
                    "summary": "not opened: DK_enc did not load (or its authValue could not be set) on this TPM",
                }),
            };
            out.insert("xos_messages".into(), v);
        }
    }

    // The local-unlock record.
    let r = use_record(ctx, srk, dir, &manifest);
    checks.push(reload_check(
        "local_unlock_record",
        "opens",
        expect,
        r.outcome,
    ));
    out.insert("local_unlock_record".into(), r.json);
    let record = std::fs::read(dir.join("local-unlock.record")).ok();

    // Saved contexts (expected to fail after a TPM Reset, e.g. a reboot).
    let mut ctxs = Map::new();
    for name in ["dk_enc", "dk_sig", "local_unlock"] {
        let path = dir.join(format!("{name}.ctx.json"));
        let Some(saved) = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<TpmsContext>(&b).ok())
        else {
            ctxs.insert(name.into(), json!({ "file": false }));
            continue;
        };
        let r = (|| -> R<bool> {
            let h = tpm::context_load(ctx, saved)?;
            let res = (|| {
                if name == "local_unlock" {
                    let rec = record
                        .as_ref()
                        .and_then(|b| lu::Record::from_bytes(b).ok())
                        .ok_or_else(|| TpmErr::local("record", "unreadable"))?;
                    let auth = record_auth(&rec, TEST_PASSWORD)
                        .map_err(|_| TpmErr::local("record", "auth"))?;
                    tpm::set_auth(ctx, h, &auth[..])?;
                    let session = tpm::salted_session(ctx, srk)?;
                    let luk = tpm::unseal(ctx, h, session);
                    let _ = tpm::flush_session(ctx, session);
                    Ok(lu::open(&rec, &luk?).is_ok())
                } else {
                    let (_, _, auth, point) = load_key_files(dir, &manifest, name)?;
                    tpm::set_auth(ctx, h, &auth[..])?;
                    let session = tpm::salted_session(ctx, srk)?;
                    let ok = exercise_key(ctx, h, session, name, &point);
                    let _ = tpm::flush_session(ctx, session);
                    ok
                }
            })();
            let _ = tpm::flush(ctx, h);
            res
        })();
        ctxs.insert(
            name.into(),
            match r {
                Ok(ok) => json!({ "loaded": true, "works": ok }),
                Err(e) => json!({ "loaded": false, "error": e.name(), "code": e.rc.map(crate::report::code_hex) }),
            },
        );
    }
    out.insert("saved_contexts".into(), Value::Object(ctxs));
    let passed = checks.iter().filter(|(_, ok)| *ok).count();
    out.insert(
        "checks".into(),
        json!(
            checks
                .iter()
                .map(|(n, ok)| json!({ "check": n, "ok": ok }))
                .collect::<Vec<_>>()
        ),
    );
    (passed, checks.len(), Value::Object(out))
}

pub(crate) fn save_and_reload(st: &mut State, opts: &Options) -> Value {
    let mut s = Step::new(
        "9",
        "save_and_reload",
        "Do the keys survive as TPM-wrapped files: after flushing everything and re-creating the SRK, do the blobs load and work? Do TPM2_ContextSave blobs load again in the same boot?",
    );
    let status = with_ctx(st, &mut s, |st, ctx, s| {
        let (Some(srk), Some(dk_enc), Some(dk_sig), Some(lu_state)) = (
            st.srk,
            st.dk_enc.clone(),
            st.dk_sig.clone(),
            st.local_unlock.clone(),
        ) else {
            s.note("skipped: needs the SRK, both device keys and the local-unlock record (steps 2 and 5)");
            return Status::Skipped;
        };
        let dir = st.work_dir.clone();
        if let Err(e) = std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            s.note(format!(
                "cannot create the work directory {}: {e} (it must not exist yet)",
                dir.display()
            ));
            return Status::Fail;
        }
        st.created.push(Created {
            role: "work directory",
            kind: "directory (mode 0700)",
            detail: dir.display().to_string(),
            removed: false,
        });
        let mut files = match save_files(st, &dir, &dk_enc, &dk_sig, &lu_state) {
            Ok(f) => f,
            Err(e) => {
                s.err(&e);
                return Status::Fail;
            }
        };
        s.ok("write .pub/.priv/.record/manifest");

        // Context blobs of each loaded object.
        let mut ctx_sizes = Map::new();
        let sealed = lu::Record::from_bytes(&lu_state.record)
            .ok()
            .and_then(|r| protector_parts(&r).ok());
        let mut objects: Vec<(&str, Public, Private)> = vec![
            ("dk_enc", dk_enc.public.clone(), dk_enc.private.clone()),
            ("dk_sig", dk_sig.public.clone(), dk_sig.private.clone()),
        ];
        if let Some((p, q)) = sealed {
            objects.push(("local_unlock", p, q));
        }
        for (name, public, private) in objects {
            let r = (|| -> R<usize> {
                let session = tpm::salted_session(ctx, srk)?;
                let h = tpm::load(ctx, srk, session, &public, &private, None);
                let _ = tpm::flush_session(ctx, session);
                let h = h?;
                let saved = tpm::context_save(ctx, h);
                let _ = tpm::flush(ctx, h);
                let saved = saved?;
                let len = saved.context_blob().len();
                let text = serde_json::to_vec(&saved)
                    .map_err(|e| TpmErr::local("serialize TpmsContext", e.to_string()))?;
                write_private_file(&dir.join(format!("{name}.ctx.json")), &text)
                    .map_err(|e| TpmErr::local("write .ctx.json", e.to_string()))?;
                Ok(len)
            })();
            match r {
                Ok(len) => {
                    ctx_sizes.insert(name.into(), json!(len));
                    files.push(format!("{name}.ctx.json"));
                }
                Err(e) => s.err(&e),
            }
        }
        s.set("context_blob_bytes", Value::Object(ctx_sizes));
        s.set("files", json!(files));

        // Flush the SRK, re-create it from the same template, load everything again.
        if let Err(e) = tpm::flush(ctx, srk) {
            s.err(&e);
        }
        st.srk = None;
        let Some((srk2, _, name2)) = s.track("TPM2_CreatePrimary(SRK again)", tpm::create_srk(ctx))
        else {
            return Status::Fail;
        };
        st.srk = Some(srk2);
        let same = st.srk_name.as_deref() == Some(&name2[..]);
        s.set("srk_recreated_with_same_name", json!(same));
        // Same TPM, same boot: everything must load. The SRK-name comparison is the check
        // srk_name_as_expected inside use_saved.
        let (passed, total, data) = use_saved(
            ctx,
            s,
            srk2,
            &name2,
            &dir,
            Some(Expect::Same),
            "step 9: same TPM, same boot",
            None,
        );
        // In the same boot (no TPM Reset since ContextSave) the saved contexts must load.
        let contexts_ok = data["saved_contexts"]
            .as_object()
            .is_some_and(|m| !m.is_empty() && m.values().all(|v| v["works"] == true));
        s.set("saved_contexts_load_in_same_boot", json!(contexts_ok));
        s.set("reload_same_boot", data.clone());
        st.answer("save_and_reload", data);

        // Remove the files unless --keep.
        if opts.keep {
            s.note(format!(
                "--keep: files left in {} for `arg-linux-tpm-probe reload {}`",
                dir.display(),
                dir.display()
            ));
        } else {
            let removed = std::fs::remove_dir_all(&dir).is_ok();
            if let Some(c) = st.created.iter_mut().find(|c| c.role == "work directory") {
                c.removed = removed;
            }
            s.set("work_directory_removed", json!(removed));
        }
        let passed = passed + usize::from(contexts_ok);
        Status::from_counts(passed, total + 1)
    });
    s.finish(status)
}

pub(crate) fn reload(st: &mut State, opts: &Options) -> Value {
    let mut s = Step::new(
        "R",
        "reload_saved_keys",
        "After a reboot, a TPM restart, or on another TPM (copy test): does the re-created SRK have the saved name, do the saved blobs load, and do saved contexts load?",
    );
    let status = with_ctx(st, &mut s, |st, ctx, s| {
        let Some((srk, _, name)) = s.track("TPM2_CreatePrimary(SRK)", tpm::create_srk(ctx)) else {
            return Status::Fail;
        };
        st.srk = Some(srk);
        st.srk_name = Some(name.clone());
        let dir = st.work_dir.clone();
        let source = match opts.expect {
            Some(Expect::Same) => "--expect same",
            Some(Expect::Other) => "--expect other",
            None => "",
        };
        let open_dir = opts.open_dir.as_deref().map(Path::new);
        let (passed, total, data) =
            use_saved(ctx, s, srk, &name, &dir, opts.expect, source, open_dir);
        if let Some(x) = data.get("xos_messages") {
            st.answer("xos_messages", x["summary"].clone());
        }
        s.set("reload", data.clone());
        st.answer("reload", data);
        if opts.expect.is_none() {
            s.note("No --expect given: the expectation was taken from the SRK name, so a reboot that changed the SRK (for example a TPM2_Clear) would be counted as a passing copy test. srk_name_matches_saved must be read against what the person intended; give --expect same or --expect other.");
        }
        s.note("Same TPM and seed: the blobs must load and work and the record must open. Another TPM (copy test): TPM2_Load must refuse each of them with a TPM error on a parameter, TPM_RC_INTEGRITY (parameter 1) expected; an item that loads fails the check whatever its use gave, and any other failure (files, session, TCTI, Argon2id, a TPM warning) is a failed *_refusal_inconclusive check. Saved contexts: expected to fail after any TPM Reset (a reboot), because their integrity HMAC includes the TPM's reset counter (libtpms v0.10.3 src/tpm2/Context_spt.c, ComputeContextIntegrity); reported, not counted.");
        Status::from_counts(passed, total)
    });
    s.finish(status)
}

// ---------------------------------------------------------------------------------------------
// Cleanup
// ---------------------------------------------------------------------------------------------

pub(crate) fn cleanup(st: &mut State, opts: &Options) -> Value {
    let mut s = Step::new(
        "cleanup",
        "cleanup",
        "Are the probe's transient TPM objects flushed and its files removed (unless --keep)?",
    );
    // Transient objects and loaded sessions still in the TPM after the probe flushed its own,
    // read with TPM2_GetCapability(TPM_CAP_HANDLES) before the connection closes. `None`: no
    // connection, or the TPM refused the query.
    let mut objects_left: Option<Vec<String>> = None;
    let mut sessions_left: Option<Vec<String>> = None;
    if let Some(mut ctx) = st.ctx.take() {
        if let Some(srk) = st.srk.take() {
            match tpm::flush(&mut ctx, srk) {
                Ok(()) => s.ok("TPM2_FlushContext(SRK)"),
                Err(e) => s.err(&e),
            }
        }
        let mut read =
            |s: &mut Step, start: u32, what: &str| match tpm::handles(&mut ctx, start, 64) {
                Ok(h) => {
                    s.ok(&format!("TPM2_GetCapability(TPM_CAP_HANDLES, {what})"));
                    Some(
                        h.into_iter()
                            .filter(|x| x >> 24 == start >> 24)
                            .map(|x| format!("0x{x:08x}"))
                            .collect::<Vec<_>>(),
                    )
                }
                Err(e) => {
                    s.err(&e);
                    None
                }
            };
        // TPM_HT_TRANSIENT 0x80; TPM_HT_LOADED_SESSION 0x02 (HMAC and policy sessions that are
        // loaded), tss2_tpm2_types.h, tpm2-tss 4.1.3.
        objects_left = read(&mut s, 0x8000_0000, "transient objects");
        sessions_left = read(&mut s, 0x0200_0000, "loaded sessions");
        if opts.tpm_shutdown && st.simulator {
            match tpm::shutdown_clear(&mut ctx) {
                Ok(()) => s.ok("TPM2_Shutdown(CLEAR)"),
                Err(e) => s.err(&e),
            }
        }
        // Dropping the context finalizes ESAPI; tss-esapi 7.7.0 flushes any handle it still
        // tracks (src/context.rs, Drop), and /dev/tpmrm0 flushes everything of this
        // connection when it is closed. swtpm, mssim and /dev/tpm0 have no resource manager.
        drop(ctx);
        s.ok("Esys_Finalize");
    }
    let tpm_clean = objects_left.as_ref().is_some_and(Vec::is_empty);
    for c in st.created.iter_mut() {
        if c.kind.starts_with("transient") || c.kind.starts_with("TPM-wrapped") {
            c.removed = tpm_clean;
        }
    }
    let files_left = st.work_dir.exists() && !matches!(opts.mode, crate::report::Mode::Reload(_));
    s.set(
        "work_directory_left",
        json!(files_left.then(|| st.work_dir.display().to_string())),
    );
    let scope = if st.tcti.starts_with("device:/dev/tpmrm") || st.tcti.starts_with("tabrmd") {
        "this connection's resource-manager space"
    } else {
        "the whole TPM (no resource manager on this TCTI: other clients' objects would be listed too)"
    };
    s.set(
        "tpm_handles_left",
        json!({
            "transient_objects": objects_left,
            "loaded_sessions": sessions_left,
            "scope": scope,
            "scope_note": "[unverified at run time] which handles a resource manager reports for TPM_CAP_HANDLES; on swtpm the list is the whole TPM",
            "persistent_objects_created": 0,
            "nv_indices_written": 0,
        }),
    );
    // The list of transient objects and loaded sessions the TPM still holds (empty is clean);
    // null if it could not be read. The probe never makes an object persistent
    // (TPM2_EvictControl) and never writes NV.
    st.answer(
        "tpm_objects_left",
        match (&objects_left, &sessions_left) {
            (Some(o), Some(x)) => json!(o.iter().chain(x).collect::<Vec<_>>()),
            (Some(o), None) => json!(o),
            _ => Value::Null,
        },
    );
    st.answer("files_left", json!(files_left));
    if objects_left.is_none() {
        s.note("No TPM connection, or the handle query failed: whether TPM objects were left is unknown.");
    }
    // Partial when the TPM still holds transient objects or loaded sessions. Files kept with
    // --keep are intended and do not count.
    let left = objects_left.as_ref().is_some_and(|v| !v.is_empty())
        || sessions_left.as_ref().is_some_and(|v| !v.is_empty());
    s.finish(if left { Status::Partial } else { Status::Pass })
}
