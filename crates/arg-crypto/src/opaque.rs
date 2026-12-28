//! OPAQUE (RFC 9807) for ARG-S1 through `opaque-ke` 5.0.0-pre.0 (spec 02 sections 2.1 and 2.2).
//!
//! The KSF is [`ArgS1Ksf`], whose `Default` is the ARG-S1 Argon2id configuration, so a call
//! that passes `ksf: None` cannot fall back to weaker costs (spec 02 section 2.2, rule 1).

use opaque_ke::errors::InternalError;
use opaque_ke::hybrid_array::{Array, ArraySize};
use opaque_ke::ksf::Ksf;

pub use opaque_ke;

/// The ARG-S1 key-stretching function: Argon2id v0x13, m = 65,536 KiB, t = 3, p = 4, salt
/// `zeros(16)`; output length = input length (spec 02 section 2.1).
pub struct ArgS1Ksf(argon2::Argon2<'static>);

impl Default for ArgS1Ksf {
    fn default() -> Self {
        ArgS1Ksf(crate::argon::argon2id_s1_engine(None))
    }
}

impl Ksf for ArgS1Ksf {
    fn hash<L: ArraySize>(&self, input: Array<u8, L>) -> Result<Array<u8, L>, InternalError> {
        self.0.hash(input)
    }
}

/// The OPAQUE cipher suite of ARG-S1: OPRF P256-SHA256, 3DH over P-256 with SHA-256, KSF
/// [`ArgS1Ksf`].
pub struct ArgS1;

impl opaque_ke::CipherSuite for ArgS1 {
    type OprfCs = p256::NistP256;
    type KeyExchange = opaque_ke::TripleDh<p256::NistP256, sha2::Sha256>;
    type Ksf = ArgS1Ksf;
}

/// RFC 9807 `Context`: `EncLabel("arg/S1/opaque/context")`, 25 bytes.
pub fn context() -> Vec<u8> {
    crate::reg::OPAQUE_CONTEXT.encoded()
}
