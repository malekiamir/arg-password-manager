//! `H`, `LH`, `KeyHash`, `CiphertextHash` and `StatementHash` (spec 00 section 2.2).

use sha2::{Digest, Sha256};

use crate::label::{HashLabel, reg};

/// `H(m)`: SHA-256.
pub fn h(m: &[u8]) -> [u8; 32] {
    Sha256::digest(m).into()
}

/// `LH(l, m) = H(EncLabel(l) || m)`.
pub fn lh(label: HashLabel, m: &[u8]) -> [u8; 32] {
    lh_str(label.as_str(), m)
}

pub(crate) fn lh_str(label: &str, m: &[u8]) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update((label.len() as u32).to_be_bytes());
    d.update(label.as_bytes());
    d.update(m);
    d.finalize().into()
}

/// `LH` with a test-class label (spec 00 section 6.1, rule 7; section 11, rule 8).
#[cfg(any(test, feature = "test-vectors"))]
pub fn lh_test(label: crate::label::TestLabel, m: &[u8]) -> [u8; 32] {
    lh_str(label.as_str(), m)
}

/// `KeyHash(usage, pk) = LH("arg/S1/hash/public-key", u16(usage) || pk)`. Never truncated.
pub fn key_hash(usage: u16, public_key: &[u8; crate::PUBLIC_KEY_LEN]) -> [u8; 32] {
    let mut m = Vec::with_capacity(2 + public_key.len());
    m.extend_from_slice(&usage.to_be_bytes());
    m.extend_from_slice(public_key);
    lh(reg::HASH_PUBLIC_KEY, &m)
}

/// `StatementHash(tbs) = LH("arg/S1/hash/statement", Encode(tbs))`; takes the encoding.
pub fn statement_hash(encoded_tbs: &[u8]) -> [u8; 32] {
    lh(reg::HASH_STATEMENT, encoded_tbs)
}

/// `CiphertextHash(box) = LH("arg/S1/hash/ciphertext", Encode(box))`; takes the encoding.
pub fn ciphertext_hash(encoded_box: &[u8]) -> [u8; 32] {
    lh(reg::HASH_CIPHERTEXT, encoded_box)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn spec_00_section_4_5_examples() {
        // Item 3: LH over the 62-byte set<HeadRef; 16> encoding.
        let mut set = hex("0000003a0001");
        set.extend(hex("00112233445566778899aabbccddeeff"));
        set.extend(hex("0000000000000005"));
        set.extend(h(b"abc"));
        assert_eq!(set.len(), 62);
        assert_eq!(
            lh_test(reg::TEST_EXAMPLE, &set).to_vec(),
            hex("2e01df3b1fe3803f3bdc3ebbe78e740abae8eafbfe51e75048aa4b07c3bb0ad2")
        );
        // Item 5: KeyHash(0x0001, G).
        let g: [u8; 65] = hex(concat!(
            "04",
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        ))
        .try_into()
        .unwrap();
        assert_eq!(
            key_hash(0x0001, &g).to_vec(),
            hex("2070a45ba31eb93d06e3ec95808444d7370d084756289c0887667a69b4fb5ef3")
        );
    }
}
