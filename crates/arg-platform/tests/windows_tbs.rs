//! A TPM sealed object through TPM Base Services (spec 07 section 3.5, "Windows enablement";
//! OQ-63; docs/m1/DESIGN.md WP8). Not product code: it measures what the spec needs to know
//! before Windows may use the `tpm_sealed` local-unlock protector.
//!
//! - Part 1 (`ARG_TEST_TBS=1`): a sealed KeyedHash object with 07 section 3.5's attributes
//!   (fixedTPM, fixedParent, userWithAuth; noDA clear) is created under the SRK Windows keeps at
//!   0x81000001, loaded and unsealed with its authorization value, through TBS. It must work for
//!   a standard user.
//! - Part 2 (`ARG_TEST_TBS_WRONG=N`, 1 to 8, with part 1): N unseals with a wrong value, each
//!   followed by one with the right value, recording every answer and the TPM's
//!   dictionary-attack counters before and after. It shows whether TBS throttles a standard user
//!   (4 failures per 8 hours, platforms.md [W19], unverified for TPM 2.0). Each wrong value
//!   raises the TPM's failure counter by one (it drops by one per lockout interval, 10 minutes by
//!   default), and the counter is shared with BitLocker PINs and Windows Hello. The test refuses
//!   to start part 2 if the counter could pass half of the TPM's limit. Run part 2 in a separate
//!   standard account: a throttle may block that account's TPM use for hours.
//!
//! Password sessions only: the encrypted session 07 section 3.5 also asks for is not tested
//! (WP8 decision), so this result alone cannot enable the protector. Whether the device keys
//! keep working under a throttle is checked by running tests/windows.rs right after
//! (scripts/hw/windows-wp8.ps1). Results are printed as `tbs:` lines; the sealed object is never
//! made persistent and is flushed at the end.

#![cfg(windows)]
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr::null_mut;
use std::time::Instant;

use windows::Win32::System::TpmBaseServices::{
    TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL, TBS_CONTEXT_PARAMS,
    TBS_CONTEXT_PARAMS2, TBS_SUCCESS, TPM_VERSION_20, Tbsi_Context_Create, Tbsip_Context_Close,
    Tbsip_Submit_Command,
};

const ST_NO_SESSIONS: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const CC_CREATE: u32 = 0x153;
const CC_LOAD: u32 = 0x157;
const CC_UNSEAL: u32 = 0x15E;
const CC_FLUSH_CONTEXT: u32 = 0x165;
const CC_READ_PUBLIC: u32 = 0x173;
const CC_GET_CAPABILITY: u32 = 0x17A;
const RS_PW: u32 = 0x4000_0009;
/// The storage root key Windows creates and keeps persistent (RSA 2048, empty authValue).
const SRK: u32 = 0x8100_0001;
const ALG_KEYEDHASH: u16 = 0x0008;
const ALG_SHA256: u16 = 0x000B;
const ALG_NULL: u16 = 0x0010;
/// fixedTPM (bit 1), fixedParent (bit 4), userWithAuth (bit 6); noDA (bit 10),
/// sensitiveDataOrigin (bit 5) and adminWithPolicy (bit 7) clear (07 section 3.5, Create).
const SEALED_ATTRIBUTES: u32 = (1 << 1) | (1 << 4) | (1 << 6);
const CAP_TPM_PROPERTIES: u32 = 6;
const PT_PERMANENT: u32 = 0x200;
const PT_LOCKOUT_COUNTER: u32 = 0x20E;
const PT_MAX_AUTH_FAIL: u32 = 0x20F;
const PT_LOCKOUT_INTERVAL: u32 = 0x210;
const PT_LOCKOUT_RECOVERY: u32 = 0x211;

/// A TBS context.
struct Tbs(*mut c_void);

impl Tbs {
    fn open() -> Result<Self, u32> {
        let mut params = TBS_CONTEXT_PARAMS2 {
            version: TPM_VERSION_20,
            ..Default::default()
        };
        // includeTpm20 (bit 2 of the tbs.h bitfield), as in spikes/windows-pcp.
        params.Anonymous.asUINT32 = 1 << 2;
        let mut ctx: *mut c_void = null_mut();
        // SAFETY: TBS_CONTEXT_PARAMS2 starts with the `version` field TBS reads to choose the
        // structure; `ctx` is a valid out pointer.
        let rc = unsafe {
            Tbsi_Context_Create(
                &params as *const TBS_CONTEXT_PARAMS2 as *const TBS_CONTEXT_PARAMS,
                &mut ctx,
            )
        };
        if rc == TBS_SUCCESS {
            Ok(Self(ctx))
        } else {
            Err(rc)
        }
    }

    /// Submits `command`. Err is a TBS failure (the command did not reach the TPM, or TBS
    /// refused it); a TPM error comes back inside the response.
    fn submit(&self, command: &[u8]) -> Result<Vec<u8>, u32> {
        let mut buf = vec![0u8; 4096];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` has `len` writable bytes; `command` outlives the call; the context is
        // open.
        let rc = unsafe {
            Tbsip_Submit_Command(
                self.0,
                TBS_COMMAND_LOCALITY_ZERO,
                TBS_COMMAND_PRIORITY_NORMAL,
                command,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if rc != TBS_SUCCESS {
            return Err(rc);
        }
        buf.truncate(len as usize);
        Ok(buf)
    }
}

impl Drop for Tbs {
    fn drop(&mut self) {
        // SAFETY: the context came from Tbsi_Context_Create and is closed once, here.
        let _ = unsafe { Tbsip_Context_Close(self.0) };
    }
}

/// `TPM2B`: a big-endian u16 length, then the bytes.
fn b(data: &[u8]) -> Vec<u8> {
    let mut v = (data.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(data);
    v
}

/// A command: header, handles, an optional password session (TPM_RS_PW with `password` as its
/// HMAC field), parameters.
fn command(cc: u32, handles: &[u32], password: Option<&[u8]>, params: &[u8]) -> Vec<u8> {
    let tag = if password.is_some() {
        ST_SESSIONS
    } else {
        ST_NO_SESSIONS
    };
    let mut c = tag.to_be_bytes().to_vec();
    c.extend_from_slice(&[0; 4]);
    c.extend_from_slice(&cc.to_be_bytes());
    for h in handles {
        c.extend_from_slice(&h.to_be_bytes());
    }
    if let Some(pw) = password {
        let mut auth = RS_PW.to_be_bytes().to_vec();
        auth.extend_from_slice(&b(&[])); // nonceCaller
        auth.push(0x01); // continueSession
        auth.extend_from_slice(&b(pw)); // hmac: the authorization value itself
        c.extend_from_slice(&(auth.len() as u32).to_be_bytes());
        c.extend_from_slice(&auth);
    }
    c.extend_from_slice(params);
    let len = c.len() as u32;
    c[2..6].copy_from_slice(&len.to_be_bytes());
    c
}

/// How a command ended.
#[derive(Debug)]
enum Outcome {
    /// The TPM answered success: the response handles and parameters.
    Ok(Vec<u32>, Vec<u8>),
    /// The TPM answered with this response code.
    Tpm(u32),
    /// TBS refused or failed with this code.
    Tbs(u32),
    /// The response could not be parsed.
    Garbled,
}

impl Outcome {
    fn describe(&self) -> String {
        match self {
            Outcome::Ok(..) => "ok".into(),
            Outcome::Tpm(rc) => format!("tpm_rc=0x{rc:03x}({})", rc_name(*rc)),
            Outcome::Tbs(rc) => format!("tbs_rc=0x{rc:08x}"),
            Outcome::Garbled => "garbled".into(),
        }
    }
}

fn rc_name(rc: u32) -> &'static str {
    match rc {
        0x98E => "AUTH_FAIL session 1",
        0x9A2 => "BAD_AUTH session 1",
        0x921 => "LOCKOUT",
        0x922 => "RETRY",
        0x908 => "YIELDED",
        0x18B => "HANDLE handle 1",
        _ => "other",
    }
}

fn submit(tbs: &Tbs, cmd: &[u8], response_handles: usize) -> Outcome {
    let resp = match tbs.submit(cmd) {
        Ok(r) => r,
        Err(rc) => return Outcome::Tbs(rc),
    };
    parse(&resp, response_handles).unwrap_or(Outcome::Garbled)
}

fn parse(resp: &[u8], response_handles: usize) -> Option<Outcome> {
    let u16_at = |at: usize| Some(u16::from_be_bytes(resp.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_be_bytes(resp.get(at..at + 4)?.try_into().ok()?));
    let tag = u16_at(0)?;
    if u32_at(2)? as usize != resp.len() {
        return None;
    }
    let rc = u32_at(6)?;
    if rc != 0 {
        return Some(Outcome::Tpm(rc));
    }
    let mut at = 10;
    let mut handles = Vec::new();
    for _ in 0..response_handles {
        handles.push(u32_at(at)?);
        at += 4;
    }
    let params = if tag == ST_SESSIONS {
        let n = u32_at(at)? as usize;
        resp.get(at + 4..at + 4 + n)?.to_vec()
    } else {
        resp.get(at..)?.to_vec()
    };
    Some(Outcome::Ok(handles, params))
}

/// Splits `n` consecutive TPM2B fields off the front of `p`, each with its length prefix.
fn tpm2bs(p: &[u8], n: usize) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    let mut at = 0;
    for _ in 0..n {
        let len = usize::from(u16::from_be_bytes(p.get(at..at + 2)?.try_into().ok()?));
        out.push(p.get(at..at + 2 + len)?);
        at += 2 + len;
    }
    Some(out)
}

/// The dictionary-attack properties, as `name=value` pairs.
fn da(tbs: &Tbs) -> Result<Vec<(&'static str, u32)>, String> {
    let mut p = CAP_TPM_PROPERTIES.to_be_bytes().to_vec();
    p.extend_from_slice(&PT_PERMANENT.to_be_bytes());
    p.extend_from_slice(&0x12u32.to_be_bytes());
    let Outcome::Ok(_, params) = submit(tbs, &command(CC_GET_CAPABILITY, &[], None, &p), 0) else {
        return Err("TPM2_GetCapability failed".into());
    };
    // moreData (1), capability (4), count (4), then (property, value) pairs.
    let count = u32::from_be_bytes(params.get(5..9).ok_or("short")?.try_into().unwrap());
    let mut out = Vec::new();
    for i in 0..count as usize {
        let at = 9 + i * 8;
        let pair = params.get(at..at + 8).ok_or("short")?;
        let tag = u32::from_be_bytes(pair[..4].try_into().unwrap());
        let value = u32::from_be_bytes(pair[4..].try_into().unwrap());
        let name = match tag {
            PT_PERMANENT => "permanent",
            PT_LOCKOUT_COUNTER => "lockout_counter",
            PT_MAX_AUTH_FAIL => "max_auth_fail",
            PT_LOCKOUT_INTERVAL => "lockout_interval_s",
            PT_LOCKOUT_RECOVERY => "lockout_recovery_s",
            _ => continue,
        };
        out.push((name, value));
    }
    Ok(out)
}

fn da_line(when: &str, props: &[(&str, u32)]) {
    let mut line = format!("tbs: da when={when}");
    for (k, v) in props {
        if *k == "permanent" {
            // inLockout is bit 9 of TPMA_PERMANENT.
            line.push_str(&format!(" in_lockout={}", (v >> 9) & 1));
        } else {
            line.push_str(&format!(" {k}={v}"));
        }
    }
    println!("{line}");
}

fn get(props: &[(&str, u32)], name: &str) -> Option<u32> {
    props.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
}

fn random32() -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(arg_proto::Id::random().unwrap().as_bytes());
    out[16..].copy_from_slice(arg_proto::Id::random().unwrap().as_bytes());
    out
}

fn unseal(tbs: &Tbs, item: u32, auth: &[u8]) -> (Outcome, u128) {
    let t = Instant::now();
    let o = submit(tbs, &command(CC_UNSEAL, &[item], Some(auth), &[]), 0);
    (o, t.elapsed().as_millis())
}

#[test]
fn tbs_sealed_object() {
    if std::env::var("ARG_TEST_TBS").as_deref() != Ok("1") {
        eprintln!("skipped: set ARG_TEST_TBS=1 to run (needs a TPM 2.0; see the file's header)");
        return;
    }
    let wrong: u32 = match std::env::var("ARG_TEST_TBS_WRONG") {
        Ok(v) => v
            .parse()
            .ok()
            .filter(|n| (1..=8).contains(n))
            .expect("ARG_TEST_TBS_WRONG must be 1 to 8"),
        Err(_) => 0,
    };
    let tbs = Tbs::open().unwrap_or_else(|rc| panic!("Tbsi_Context_Create: 0x{rc:08x}"));
    let before = da(&tbs).expect("dictionary-attack properties");
    da_line("start", &before);

    // The SRK: its type and name (07 section 3.5 stores the parent's name).
    let srk = submit(&tbs, &command(CC_READ_PUBLIC, &[SRK], None, &[]), 0);
    let Outcome::Ok(_, params) = &srk else {
        panic!("TPM2_ReadPublic(0x81000001): {}", srk.describe());
    };
    let fields = tpm2bs(params, 2).expect("ReadPublic response");
    let srk_type = u16::from_be_bytes(fields[0][2..4].try_into().unwrap());
    let srk_name: String = fields[1][2..].iter().map(|x| format!("{x:02x}")).collect();
    println!("tbs: srk handle=0x81000001 type=0x{srk_type:04x} name={srk_name}");

    // Part 1: create, load, unseal.
    let luk = random32();
    let auth = random32();
    let mut sensitive = b(&auth);
    sensitive.extend_from_slice(&b(&luk));
    let mut public = ALG_KEYEDHASH.to_be_bytes().to_vec();
    public.extend_from_slice(&ALG_SHA256.to_be_bytes());
    public.extend_from_slice(&SEALED_ATTRIBUTES.to_be_bytes());
    public.extend_from_slice(&b(&[])); // authPolicy
    public.extend_from_slice(&ALG_NULL.to_be_bytes()); // keyedHash scheme
    public.extend_from_slice(&b(&[])); // unique
    let mut create = b(&sensitive);
    create.extend_from_slice(&b(&public));
    create.extend_from_slice(&b(&[])); // outsideInfo
    create.extend_from_slice(&0u32.to_be_bytes()); // creationPCR: no selections
    let t = Instant::now();
    let created = submit(&tbs, &command(CC_CREATE, &[SRK], Some(&[]), &create), 0);
    println!(
        "tbs: create {} ms={}",
        created.describe(),
        t.elapsed().as_millis()
    );
    let Outcome::Ok(_, params) = &created else {
        panic!("TPM2_Create: {}", created.describe());
    };
    let blobs = tpm2bs(params, 2).expect("Create response");
    println!(
        "tbs: blobs private_bytes={} public_bytes={}",
        blobs[0].len(),
        blobs[1].len()
    );

    let mut load = blobs[0].to_vec();
    load.extend_from_slice(blobs[1]);
    let t = Instant::now();
    let loaded = submit(&tbs, &command(CC_LOAD, &[SRK], Some(&[]), &load), 1);
    println!(
        "tbs: load {} ms={}",
        loaded.describe(),
        t.elapsed().as_millis()
    );
    let Outcome::Ok(handles, _) = &loaded else {
        panic!("TPM2_Load: {}", loaded.describe());
    };
    let item = handles[0];

    let (o, ms) = unseal(&tbs, item, &auth);
    println!("tbs: unseal right {} ms={ms}", o.describe());
    let ok = matches!(&o, Outcome::Ok(_, p) if p.get(2..) == Some(&luk[..]));
    println!("tbs: part1 standard_user_seal_unseal={ok}");

    // Part 2: wrong values, each followed by the right one.
    let mut part2 = String::from("not run");
    if wrong > 0 && ok {
        let counter = get(&before, "lockout_counter");
        let max = get(&before, "max_auth_fail");
        match (counter, max) {
            (Some(c), Some(m)) if c + wrong < m / 2 => {
                let mut bad = auth;
                bad[31] ^= 1;
                let mut throttled_right = 0;
                for i in 1..=wrong {
                    let (w, wms) = unseal(&tbs, item, &bad);
                    let (r, rms) = unseal(&tbs, item, &auth);
                    if !matches!(r, Outcome::Ok(..)) {
                        throttled_right += 1;
                    }
                    println!(
                        "tbs: attempt={i} wrong={} wrong_ms={wms} right={} right_ms={rms}",
                        w.describe(),
                        r.describe()
                    );
                }
                part2 = format!("ran wrong={wrong} right_refused={throttled_right}");
            }
            _ => {
                part2 = format!(
                    "refused: lockout_counter={counter:?} + {wrong} is not below half of \
                     max_auth_fail={max:?}"
                );
            }
        }
    }
    println!("tbs: part2 {part2}");
    if let Ok(after) = da(&tbs) {
        da_line("end", &after);
    }

    let flushed = submit(
        &tbs,
        &command(CC_FLUSH_CONTEXT, &[], None, &item.to_be_bytes()),
        0,
    );
    println!("tbs: flush {}", flushed.describe());
    assert!(
        ok,
        "a standard user could not seal and unseal through TBS (see the tbs: lines)"
    );
}
