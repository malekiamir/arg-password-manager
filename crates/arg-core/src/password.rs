//! The master password: NFKD normalization and the OPAQUE input (02 section 2.3), and the
//! length rule of the sign-up policy (plan section 3.2). The strength estimate and the breach
//! check of 02 section 3.1, step 1, come with WP5.

use arg_proto::auth::opaque_password_input;
use arg_proto::types::Id;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::{Config, Error};

/// Characters a new master password needs at least.
pub const MIN_CHARS: usize = 12;

pub(crate) fn normalize(pw: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(pw.len() * 2));
    out.extend(pw.nfkd());
    out
}

/// `Encode(OpaquePasswordInput)` of the normalized password: rejected above 1,024 bytes or with
/// U+0000.
pub(crate) fn input(user: &Id, cfg: &Config, pw: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let n = normalize(pw);
    opaque_password_input(user, &cfg.deployment_id, &n).map_err(|_| Error::PasswordPolicy)
}

/// The sign-up rule: at least 12 characters once normalized.
pub(crate) fn check_policy(pw: &str) -> Result<(), Error> {
    let n = normalize(pw);
    if n.chars().count() < MIN_CHARS || n.len() > 1024 || n.contains('\0') {
        return Err(Error::PasswordPolicy);
    }
    Ok(())
}
