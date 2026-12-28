//! Crockford Base32 for codes that people type or paste: the Recovery Kit (06 section 2.1) and
//! the pairing code (08 section 2.1). Most significant bits first, no padding.

use zeroize::{Zeroize, Zeroizing};

use crate::Error;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Upper case; `I` and `L` read as 1, `O` as 0; hyphens and spaces dropped. Anything outside the
/// alphabet (including `U`) is `Malformed`.
pub fn normalize(text: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
    for c in text.bytes() {
        let c = match c.to_ascii_uppercase() {
            b'-' | b' ' => continue,
            b'I' | b'L' => b'1',
            b'O' => b'0',
            c if ALPHABET.contains(&c) => c,
            _ => return Err(Error::Malformed),
        };
        out.push(c);
    }
    Ok(out)
}

/// The symbols of `bytes`: `floor(8 * len / 5)` of them. Bits left over at the end are dropped,
/// so the caller passes a length whose bits divide by 5, or zero bits at the end.
pub fn encode(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len() * 8 / 5));
    let mut acc: u64 = 0;
    let mut bits = 0;
    for &b in bytes {
        acc = (acc << 8) | u64::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize]);
        }
    }
    acc.zeroize();
    out
}

/// The bytes of normalized `symbols`: `floor(5 * len / 8)` of them. Bits left over are dropped.
pub fn decode(symbols: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut out = Zeroizing::new(Vec::with_capacity(symbols.len() * 5 / 8));
    let mut acc: u64 = 0;
    let mut bits = 0;
    for &c in symbols {
        let v = ALPHABET
            .iter()
            .position(|&a| a == c)
            .ok_or(Error::Malformed)?;
        acc = (acc << 5) | v as u64;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    acc.zeroize();
    Ok(out)
}

/// `prefix`, then the symbols in groups of four joined by `-`.
pub fn grouped(prefix: &str, symbols: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(
        prefix.len() + symbols.len() + symbols.len() / 4,
    ));
    out.push_str(prefix);
    for (i, group) in symbols.chunks(4).enumerate() {
        if i > 0 {
            out.push('-');
        }
        out.extend(group.iter().map(|&c| c as char));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_leftover_bits() {
        for n in [5usize, 10, 55] {
            let bytes: Vec<u8> = (0..n as u8)
                .map(|i| i.wrapping_mul(37).wrapping_add(200))
                .collect();
            let symbols = encode(&bytes);
            assert_eq!(symbols.len(), n * 8 / 5);
            assert_eq!(*decode(&symbols).unwrap(), bytes);
        }
        // 18 bytes whose last 4 bits are zero: 28 symbols, and back with one zero symbol added.
        let mut bytes = [0xA7u8; 18];
        bytes[17] = 0x50;
        let symbols = encode(&bytes);
        assert_eq!(symbols.len(), 28);
        let mut padded = symbols.to_vec();
        padded.push(b'0');
        assert_eq!(decode(&padded).unwrap()[..], bytes);
    }

    #[test]
    fn normalize_rules() {
        assert_eq!(&normalize("ab-c d1l iI oO0").unwrap()[..], b"ABCD1111000");
        assert_eq!(normalize("U").unwrap_err(), Error::Malformed);
        assert_eq!(normalize("é").unwrap_err(), Error::Malformed);
        assert_eq!(&grouped("X-", b"ABCDEFGH1")[..], "X-ABCD-EFGH-1");
    }
}
