//! The pairing code (08 section 2.1).

use arg_proto::extension::ChannelContext;
use arg_proto::{Error as Spec, base32};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{Error, Key, Random, context};

/// Symbols in a code.
const SYMBOLS: usize = 28;
/// How the text of a Recovery Kit starts (06 section 2.1).
const KIT_PREFIX: &[u8] = b"ARGK1";

/// 128 random bits that the user carries from Arg's window to the extension's page.
pub struct PairingCode(Zeroizing<[u8; 16]>);

impl PairingCode {
    /// A new code. One whose text would start like a Recovery Kit's is drawn again.
    pub fn new(rng: &mut impl Random) -> Result<Self, Error> {
        loop {
            let mut code = Self(Zeroizing::default());
            rng.fill(&mut code.0[..])?;
            if !is_recovery_kit(&code.text()) {
                return Ok(code);
            }
        }
    }

    /// Reads what the user typed or pasted. Fails with `Malformed` unless it has 28 symbols,
    /// then with `CodeChecksumFailed`.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let mut symbols = base32::normalize(text)?;
        if symbols.len() != SYMBOLS {
            return Err(Spec::Malformed.into());
        }
        // 28 symbols are 140 bits. A zero symbol fills up the 18th byte.
        symbols.push(b'0');
        let bytes = base32::decode(&symbols)?;
        let mut code = Self(Zeroizing::default());
        code.0.copy_from_slice(&bytes[..16]);
        if bool::from(bytes[16..].ct_eq(&code.check())) {
            Ok(code)
        } else {
            Err(Spec::CodeChecksumFailed.into())
        }
    }

    /// The code as the app shows it: seven groups of four symbols.
    pub fn text(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new([0; 18]);
        bytes[..16].copy_from_slice(&self.0[..]);
        bytes[16..].copy_from_slice(&self.check());
        base32::grouped("", &base32::encode(&bytes[..]))
    }

    /// The first 12 bits of the labelled hash, then four zero bits.
    fn check(&self) -> [u8; 2] {
        let h = context::labelled_hash(context::HASH_CODE_CHECKSUM, &self.0[..]);
        [h[0], h[1] & 0xF0]
    }

    pub(crate) fn psk(&self, ctx: &ChannelContext) -> Key {
        context::psk(&self.0, ctx)
    }
}

/// Whether the text starts like a Recovery Kit. The extension then keeps nothing of it and warns
/// the user (08 section 2.1).
pub fn is_recovery_kit(text: &str) -> bool {
    // Symbol by symbol, since the rest of the text may hold anything.
    let symbols = text.chars().filter(|c| !matches!(c, '-' | ' '));
    let mut start = Zeroizing::new(String::with_capacity(4 * KIT_PREFIX.len()));
    start.extend(symbols.take(KIT_PREFIX.len()));
    base32::normalize(&start).is_ok_and(|s| *s == KIT_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serves the given bytes, then fails.
    struct Script(Vec<u8>);

    impl Random for Script {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
            if self.0.len() < out.len() {
                return Err(Error::Random);
            }
            let rest = self.0.split_off(out.len());
            out.copy_from_slice(&self.0);
            self.0 = rest;
            Ok(())
        }
    }

    #[test]
    fn typed_codes() {
        let code = PairingCode::new(&mut Script(vec![0xA5; 16])).unwrap();
        let text = code.text();
        assert_eq!(text.len(), 34);
        assert_eq!(text.split('-').count(), 7);
        for typed in [
            text.to_lowercase(),
            text.replace('-', ""),
            format!(" {} ", text.replace('-', " ")),
        ] {
            assert_eq!(*PairingCode::parse(&typed).unwrap().0, [0xA5; 16]);
        }
        let mut wrong = text.to_string();
        let first = if wrong.starts_with('0') { "1" } else { "0" };
        wrong.replace_range(..1, first);
        for (typed, error) in [
            (wrong.as_str(), Spec::CodeChecksumFailed),
            (&text[1..], Spec::Malformed),
            (&format!("{}0", *text), Spec::Malformed),
            ("", Spec::Malformed),
            ("U", Spec::Malformed),
        ] {
            assert_eq!(PairingCode::parse(typed).err(), Some(error.into()));
        }
    }

    #[test]
    fn a_recovery_kit_is_recognized() {
        for kit in ["ARGK1-ABCD", "argk1", " a-r-g-k-l0", "ARGKI-€"] {
            assert!(is_recovery_kit(kit), "{kit}");
        }
        for other in ["", "ARGK", "ARGK2-ABCD", "€ARGK1"] {
            assert!(!is_recovery_kit(other), "{other}");
        }
        // 0x5610... encodes to a text that starts with ARGK1. Such a code is drawn again.
        let mut kit_like = base32::decode(b"ARGK1000").unwrap().to_vec();
        kit_like.resize(16, 0);
        let mut script = Script([kit_like, vec![9; 16]].concat());
        assert_eq!(*PairingCode::new(&mut script).unwrap().0, [9; 16]);
    }
}
