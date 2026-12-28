//! Argon2id with the ARG-S1 costs (spec 00 section 3.1): version 0x13, m = 65,536 KiB, t = 3,
//! p = 4, 32-byte output. OPAQUE uses it with salt `zeros(16)` ([`crate::opaque`]); every local
//! step uses `salt = Random(16)` ([`argon2id_s1`]).

use argon2::{Algorithm, Argon2, Params, Version};

use crate::{Error, Secret};

/// Memory cost in KiB.
pub const M_COST_KIB: u32 = 65_536;
/// Passes.
pub const T_COST: u32 = 3;
/// Lanes.
pub const P_COST: u32 = 4;

pub(crate) fn argon2id_s1_engine(out_len: Option<usize>) -> Argon2<'static> {
    let params =
        Params::new(M_COST_KIB, T_COST, P_COST, out_len).expect("ARG-S1 Argon2id costs are valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// A local Argon2id step: `Argon2id(P = password, S = salt, m, t, p, T = 32, v = 0x13)` (spec 02
/// section 2.7, `S_pw`; spec 07 section 3.5).
pub fn argon2id_s1(password: &[u8], salt: &[u8; 16]) -> Result<Secret<32>, Error> {
    let mut out = [0u8; 32];
    let r = argon2id_s1_engine(Some(32)).hash_password_into(password, salt, &mut out);
    let s = Secret::new(out);
    zeroize::Zeroize::zeroize(&mut out);
    r.map_err(|_| Error::KdfFailed)?;
    Ok(s)
}
