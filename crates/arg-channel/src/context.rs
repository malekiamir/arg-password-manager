//! What binds a handshake to its purpose: labels, pre-shared key and prologue (08 section 2.2).
//!
//! The labels are registered in `arg_crypto::reg` and repeated here, because the extension's
//! module does not contain the cipher suite. This module's test compares labels and functions
//! with the suite's.

use arg_proto::Encode;
use arg_proto::extension::ChannelContext;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

use crate::Key;

/// `code_check` (08 section 2.1).
pub const HASH_CODE_CHECKSUM: &str = "arg/S1/hash/pairing-code-checksum";
/// `psk`.
pub const KDF_PAIRING_PSK: &str = "arg/S1/kdf/pairing-psk";
/// Prologue of the pairing handshake.
pub const NOISE_PAIRING: &str = "arg/S1/noise/pairing";
/// Prologue of the session handshake.
pub const NOISE_SESSION: &str = "arg/S1/noise/session";

/// `EncLabel(l)` (00 section 2.1).
fn enc_label(label: &str) -> Vec<u8> {
    let mut out = (label.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(label.as_bytes());
    out
}

/// `LH(l, m)` (00 section 2.2).
pub fn labelled_hash(label: &str, m: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(enc_label(label))
        .chain_update(m)
        .finalize()
        .into()
}

/// `psk = Derive("arg/S1/kdf/pairing-psk", secret, "", Encode(ctx), 32)`.
pub fn psk(secret: &[u8; 16], ctx: &ChannelContext) -> Key {
    let mut out = Key::default();
    Hkdf::<Sha256>::new(None, secret)
        .expand_multi_info(
            &[&enc_label(KDF_PAIRING_PSK), &ctx.to_bytes()],
            &mut out[..],
        )
        .expect("32 bytes are within HKDF's limit");
    out
}

/// `prologue = EncLabel(l) || Encode(ctx)`.
pub fn prologue(label: &str, ctx: &ChannelContext) -> Vec<u8> {
    let mut out = enc_label(label);
    ctx.encode(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use arg_crypto::reg;
    use arg_proto::{Id, Text};

    #[test]
    fn same_as_the_suite() {
        assert_eq!(HASH_CODE_CHECKSUM, reg::HASH_PAIRING_CODE_CHECKSUM.as_str());
        assert_eq!(KDF_PAIRING_PSK, reg::KDF_PAIRING_PSK.as_str());
        assert_eq!(NOISE_PAIRING, reg::NOISE_PAIRING.as_str());
        assert_eq!(NOISE_SESSION, reg::NOISE_SESSION.as_str());
        let ctx = ChannelContext::new(
            Text::new("an-extension".into()).unwrap(),
            Id::new([3; 16]).unwrap(),
        );
        assert_eq!(
            labelled_hash(HASH_CODE_CHECKSUM, b"message"),
            arg_crypto::hash::lh(reg::HASH_PAIRING_CODE_CHECKSUM, b"message")
        );
        let suite = arg_crypto::kdf::derive32(reg::KDF_PAIRING_PSK, &[7; 16], &[], &ctx.to_bytes())
            .unwrap();
        assert_eq!(*psk(&[7; 16], &ctx), *suite.expose());
        assert_eq!(
            prologue(NOISE_PAIRING, &ctx),
            [reg::NOISE_PAIRING.encoded(), ctx.to_bytes()].concat()
        );
    }
}
