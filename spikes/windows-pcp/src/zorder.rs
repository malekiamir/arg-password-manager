//! Byte order of the ECDH secret that CNG returns.
//!
//! RFC 9180 DHKEM(P-256) needs Z as the 32-byte **big-endian** x-coordinate of the shared point
//! (spikes/hpke-core, `external_z`). Microsoft documents that `NCryptDeriveKey` with
//! `BCRYPT_KDF_RAW_SECRET` ("TRUNCATE") "Returns the little-endian representation of the raw
//! secret without any modification"
//! (https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptderivekey,
//! read 2026-11-28). The probe does not trust that sentence: it compares every TPM result with a
//! software ECDH in both byte orders, and records which one matched.

/// The two candidate byte orders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZByteOrder {
    /// Most significant byte first, as RFC 9180 wants it.
    BigEndian,
    /// Least significant byte first, as Microsoft documents for TRUNCATE.
    LittleEndian,
}

impl ZByteOrder {
    /// The string written to the report.
    pub fn as_str(self) -> &'static str {
        match self {
            ZByteOrder::BigEndian => "big_endian",
            ZByteOrder::LittleEndian => "little_endian",
        }
    }
}

/// Result of comparing one CNG output with the software Z.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZMatch {
    /// The CNG bytes, read big-endian, equal the software Z.
    BigEndian,
    /// The CNG bytes, read little-endian, equal the software Z.
    LittleEndian,
    /// Both readings match (the value is a byte palindrome; probability about 2^-128).
    Both,
    /// Neither reading matches: the TPM computed something else.
    Neither,
    /// The CNG output is empty or longer than 32 bytes.
    BadLength(usize),
}

/// Interprets `cng` in byte order `order` and returns the 32-byte big-endian value.
///
/// A shorter output is accepted in case a provider drops zero bytes: for big-endian the missing
/// bytes are the leading (most significant) ones, for little-endian the trailing ones, which are
/// also the most significant. `None` for an empty or over-long input.
pub fn to_big_endian(cng: &[u8], order: ZByteOrder) -> Option<[u8; 32]> {
    if cng.is_empty() || cng.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    match order {
        ZByteOrder::BigEndian => out[32 - cng.len()..].copy_from_slice(cng),
        ZByteOrder::LittleEndian => {
            for (i, b) in cng.iter().enumerate() {
                out[31 - i] = *b;
            }
        }
    }
    Some(out)
}

/// Compares one CNG output with the software Z (32 bytes, big-endian).
pub fn classify(cng: &[u8], software_be: &[u8; 32]) -> ZMatch {
    let (Some(be), Some(le)) = (
        to_big_endian(cng, ZByteOrder::BigEndian),
        to_big_endian(cng, ZByteOrder::LittleEndian),
    ) else {
        return ZMatch::BadLength(cng.len());
    };
    match (&be == software_be, &le == software_be) {
        (true, true) => ZMatch::Both,
        (true, false) => ZMatch::BigEndian,
        (false, true) => ZMatch::LittleEndian,
        (false, false) => ZMatch::Neither,
    }
}

/// For an output longer than 32 bytes (for example x followed by y), how its first and its last
/// 32 bytes compare with the software Z, so an over-long output is still described. `None` for
/// 32 bytes or fewer.
pub fn classify_long(cng: &[u8], software_be: &[u8; 32]) -> Option<(ZMatch, ZMatch)> {
    if cng.len() <= 32 {
        return None;
    }
    Some((
        classify(&cng[..32], software_be),
        classify(&cng[cng.len() - 32..], software_be),
    ))
}

/// A software ephemeral key whose ECDH with the recipient gives an x-coordinate whose first
/// (most significant) byte is zero: the case where a provider may return 31 bytes.
pub struct LeadingZeroPeer {
    /// Keys generated, including this one.
    pub tries: usize,
    /// The ephemeral public key to give the chip.
    pub public_key: [u8; 65],
    /// Software Z for it, 32 bytes big-endian, `z[0] == 0`.
    pub z: zeroize::Zeroizing<[u8; 32]>,
}

/// Generates up to `max_tries` software ephemeral keys and returns the first whose ECDH with
/// `recipient` has a leading zero byte (probability 1/256 per key; 4096 tries miss with
/// probability about 1e-7). Software only: the chip is called once, by the caller, with the
/// result. `Ok(None)` if none was found; an error if `recipient` is not a valid point.
pub fn find_leading_zero_peer(
    recipient: &[u8; 65],
    max_tries: usize,
) -> Result<Option<LeadingZeroPeer>, arg_spike_hpke_core::Error> {
    use arg_spike_hpke_core::external_z::{KeyAgreement, SoftwareKeyAgreement};
    arg_spike_hpke_core::validate_public_key(recipient)?;
    for tries in 1..=max_tries {
        let eph = arg_spike_hpke_core::hpke_suite::generate_key_pair();
        let z = SoftwareKeyAgreement::from_private_key(&eph.private_key[..])?.ecdh_z(recipient)?;
        if z[0] == 0 {
            return Ok(Some(LeadingZeroPeer {
                tries,
                public_key: eph.public_key,
                z,
            }));
        }
    }
    Ok(None)
}

/// Counts of [`ZMatch`] outcomes over several rounds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZTally {
    /// Rounds that matched only big-endian.
    pub big_endian: usize,
    /// Rounds that matched only little-endian.
    pub little_endian: usize,
    /// Rounds that matched both ways.
    pub both: usize,
    /// Rounds that matched neither way.
    pub neither: usize,
    /// Rounds with an output of the wrong length.
    pub bad_length: usize,
}

impl ZTally {
    /// Adds one outcome.
    pub fn add(&mut self, m: ZMatch) {
        match m {
            ZMatch::BigEndian => self.big_endian += 1,
            ZMatch::LittleEndian => self.little_endian += 1,
            ZMatch::Both => self.both += 1,
            ZMatch::Neither => self.neither += 1,
            ZMatch::BadLength(_) => self.bad_length += 1,
        }
    }

    /// Number of rounds counted.
    pub fn total(&self) -> usize {
        self.big_endian + self.little_endian + self.both + self.neither + self.bad_length
    }

    /// The byte order every round agrees on, if there is one. A single mismatching round (or
    /// no rounds at all) gives `None`: the caller must then not use the TPM output.
    pub fn verdict(&self) -> Option<ZByteOrder> {
        let t = self.total();
        if t == 0 {
            None
        } else if self.little_endian > 0 && self.little_endian + self.both == t {
            Some(ZByteOrder::LittleEndian)
        } else if self.big_endian > 0 && self.big_endian + self.both == t {
            Some(ZByteOrder::BigEndian)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> [u8; 32] {
        let mut z = [0u8; 32];
        for (i, b) in z.iter_mut().enumerate() {
            *b = (i as u8) + 1;
        }
        z
    }

    #[test]
    fn big_endian_output_is_recognized() {
        let z = sample();
        assert_eq!(classify(&z, &z), ZMatch::BigEndian);
    }

    #[test]
    fn little_endian_output_is_recognized() {
        let z = sample();
        let mut rev = z;
        rev.reverse();
        assert_eq!(classify(&rev, &z), ZMatch::LittleEndian);
        assert_eq!(to_big_endian(&rev, ZByteOrder::LittleEndian), Some(z));
    }

    #[test]
    fn mismatch_and_lengths() {
        let z = sample();
        let mut other = z;
        other[5] ^= 1;
        assert_eq!(classify(&other, &z), ZMatch::Neither);
        assert_eq!(classify(&[], &z), ZMatch::BadLength(0));
        assert_eq!(classify(&[0u8; 33], &z), ZMatch::BadLength(33));
        let pal = [7u8; 32];
        assert_eq!(classify(&pal, &pal), ZMatch::Both);
    }

    #[test]
    fn short_outputs_are_padded_on_the_significant_side() {
        // Z = 0x00 0x00 0x01 ... with two leading zero bytes.
        let mut z = sample();
        z[0] = 0;
        z[1] = 0;
        // A big-endian provider that strips leading zeros returns z[2..].
        assert_eq!(classify(&z[2..], &z), ZMatch::BigEndian);
        // A little-endian provider that strips the (trailing, most significant) zeros.
        let mut le = z;
        le.reverse();
        assert_eq!(classify(&le[..30], &z), ZMatch::LittleEndian);
    }

    #[test]
    fn long_outputs_are_described_by_both_ends() {
        let z = sample();
        assert_eq!(classify_long(&z, &z), None);
        // x || y with x big-endian first.
        let mut xy = z.to_vec();
        xy.extend_from_slice(&[0xEE; 32]);
        assert_eq!(
            classify_long(&xy, &z),
            Some((ZMatch::BigEndian, ZMatch::Neither))
        );
        // Little-endian x at the end.
        let mut le = z;
        le.reverse();
        let mut yx = vec![0xEE; 32];
        yx.extend_from_slice(&le);
        assert_eq!(
            classify_long(&yx, &z),
            Some((ZMatch::Neither, ZMatch::LittleEndian))
        );
    }

    #[test]
    fn leading_zero_search_finds_a_short_x() {
        use arg_spike_hpke_core::external_z::{KeyAgreement, SoftwareKeyAgreement};
        let recipient = arg_spike_hpke_core::hpke_suite::generate_key_pair();
        let found = find_leading_zero_peer(&recipient.public_key, 4096)
            .unwrap()
            .expect("a leading-zero x within 4096 keys (misses with probability about 1e-7)");
        assert_eq!(found.z[0], 0);
        assert!(found.tries >= 1 && found.tries <= 4096);
        // The recipient's side computes the same Z.
        let z = SoftwareKeyAgreement::from_private_key(&recipient.private_key[..])
            .unwrap()
            .ecdh_z(&found.public_key)
            .unwrap();
        assert_eq!(z[..], found.z[..]);
        // A provider that drops the zero byte returns 31 bytes, little-endian: the conversion
        // restores Z.
        let mut le = *found.z;
        le.reverse();
        assert_eq!(
            to_big_endian(&le[..31], ZByteOrder::LittleEndian),
            Some(*found.z)
        );
        assert!(find_leading_zero_peer(&[0u8; 65], 1).is_err());
    }

    #[test]
    fn tally_verdicts() {
        let mut t = ZTally::default();
        assert_eq!(t.verdict(), None);
        t.add(ZMatch::LittleEndian);
        t.add(ZMatch::LittleEndian);
        t.add(ZMatch::Both);
        assert_eq!(t.verdict(), Some(ZByteOrder::LittleEndian));
        t.add(ZMatch::Neither);
        assert_eq!(t.verdict(), None);
        let mut t = ZTally::default();
        t.add(ZMatch::BigEndian);
        assert_eq!(t.verdict(), Some(ZByteOrder::BigEndian));
        t.add(ZMatch::LittleEndian);
        assert_eq!(t.verdict(), None);
        let mut t = ZTally::default();
        t.add(ZMatch::Both);
        assert_eq!(t.verdict(), None, "a palindrome alone decides nothing");
        assert_eq!(t.total(), 1);
    }
}
