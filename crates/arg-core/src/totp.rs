//! TOTP (DESIGN section 4.8): RFC 6238 codes within 05 section 2.2's ranges, and `otpauth://`
//! URIs (Google's key-URI format) parsed in the core. The UI receives only the code and the
//! seconds left.

use arg_proto::types::{Bytes, Text};
use arg_proto::vault::{TotpAlgorithm, TotpParams};
use hmac::{Hmac, KeyInit, Mac as _};
use zeroize::Zeroizing;

use crate::Error;

macro_rules! hmac_of {
    ($d:ty, $k:expr, $m:expr) => {{
        let mut h = <Hmac<$d> as KeyInit>::new_from_slice($k).map_err(|_| Error::Internal)?;
        h.update($m);
        h.finalize().into_bytes().to_vec()
    }};
}

/// RFC 4226 section 5.3 with RFC 6238's counter: the code at `unix_secs`, and the seconds
/// until it changes.
pub fn code(p: &TotpParams, unix_secs: u64) -> Result<(Zeroizing<String>, u32), Error> {
    p.check()?;
    let period = u64::from(p.period);
    let counter = (unix_secs / period).to_be_bytes();
    let digest: Zeroizing<Vec<u8>> = Zeroizing::new(match p.algorithm {
        TotpAlgorithm::HmacSha1 => hmac_of!(sha1::Sha1, &p.secret, &counter),
        TotpAlgorithm::HmacSha256 => hmac_of!(sha2::Sha256, &p.secret, &counter),
        TotpAlgorithm::HmacSha512 => hmac_of!(sha2::Sha512, &p.secret, &counter),
    });
    let off = (digest[digest.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([
        digest[off],
        digest[off + 1],
        digest[off + 2],
        digest[off + 3],
    ]) & 0x7fff_ffff;
    let digits = u32::from(p.digits);
    let n = bin % 10u32.pow(digits);
    let code = Zeroizing::new(format!("{n:0width$}", width = digits as usize));
    let left = (period - unix_secs % period) as u32;
    Ok((code, left))
}

/// Parses an `otpauth://totp/` URI. Absent parameters take RFC 6238's defaults (SHA-1, 6
/// digits, 30 s). A secret of 10 to 15 bytes is accepted (05 section 2.2, rule 2).
pub fn parse_uri(uri: &str) -> Result<TotpParams, Error> {
    let bad = || Error::InvalidInput;
    let rest = strip_prefix_ci(uri.trim(), "otpauth://totp/").ok_or_else(bad)?;
    let (label, query) = rest.split_once('?').ok_or_else(bad)?;
    let label = percent_decode(label).ok_or_else(bad)?;
    let (label_issuer, account) = match label.split_once(':') {
        Some((i, a)) => (Some(i.trim().to_string()), a.trim().to_string()),
        None => (None, label.trim().to_string()),
    };
    let mut secret = None;
    let mut issuer = label_issuer;
    let mut algorithm = TotpAlgorithm::HmacSha1;
    let mut digits = 6u8;
    let mut period = 30u32;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = Zeroizing::new(percent_decode(v).ok_or_else(bad)?);
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(base32_decode(&v).ok_or_else(bad)?),
            "issuer" => issuer = Some(v.to_string()),
            "algorithm" => {
                algorithm = match v.to_ascii_uppercase().as_str() {
                    "SHA1" => TotpAlgorithm::HmacSha1,
                    "SHA256" => TotpAlgorithm::HmacSha256,
                    "SHA512" => TotpAlgorithm::HmacSha512,
                    _ => return Err(bad()),
                }
            }
            "digits" => digits = v.parse().map_err(|_| bad())?,
            "period" => period = v.parse().map_err(|_| bad())?,
            _ => {}
        }
    }
    let secret = secret.ok_or_else(bad)?;
    params(
        &secret,
        algorithm,
        digits,
        period,
        issuer.as_deref().unwrap_or(""),
        &account,
    )
}

/// Parameters from a bare base32 secret, with the defaults.
pub fn from_secret(base32: &str) -> Result<TotpParams, Error> {
    let secret = base32_decode(base32).ok_or(Error::InvalidInput)?;
    params(&secret, TotpAlgorithm::HmacSha1, 6, 30, "", "")
}

/// A URI or a bare secret, as an importer or the editor receives it.
pub fn parse_any(s: &str) -> Result<TotpParams, Error> {
    if strip_prefix_ci(s.trim(), "otpauth://").is_some() {
        parse_uri(s)
    } else {
        from_secret(s)
    }
}

fn params(
    secret: &[u8],
    algorithm: TotpAlgorithm,
    digits: u8,
    period: u32,
    issuer: &str,
    account: &str,
) -> Result<TotpParams, Error> {
    let p = TotpParams {
        secret: Bytes::new(secret.to_vec()).map_err(|_| Error::InvalidInput)?,
        algorithm,
        digits,
        period,
        issuer: Text::new(issuer.to_string()).map_err(|_| Error::InvalidInput)?,
        account: Text::new(account.to_string()).map_err(|_| Error::InvalidInput)?,
    };
    p.check().map_err(|_| Error::InvalidInput)?;
    Ok(p)
}

/// The secret as base32 without padding, for an explicit reveal.
pub fn secret_base32(p: &TotpParams) -> Zeroizing<String> {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Zeroizing::new(String::new());
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in p.secret.iter() {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            out.push(A[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
        buf &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The parameters as an `otpauth://totp/` URI that [`parse_uri`] reads back: the label
/// `issuer:account` and every parameter written out, percent-encoded. For export only.
pub(crate) fn uri(p: &TotpParams) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::from("otpauth://totp/"));
    percent_encode(&mut out, p.issuer.as_str());
    out.push(':');
    percent_encode(&mut out, p.account.as_str());
    out.push_str("?secret=");
    out.push_str(&secret_base32(p));
    out.push_str("&issuer=");
    percent_encode(&mut out, p.issuer.as_str());
    out.push_str(match p.algorithm {
        TotpAlgorithm::HmacSha1 => "&algorithm=SHA1",
        TotpAlgorithm::HmacSha256 => "&algorithm=SHA256",
        TotpAlgorithm::HmacSha512 => "&algorithm=SHA512",
    });
    out.push_str(&format!("&digits={}&period={}", p.digits, p.period));
    out
}

/// RFC 3986 percent-encoding of everything but the unreserved characters.
fn percent_encode(out: &mut String, s: &str) {
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
}

/// RFC 4648 base32, case-insensitive, ignoring spaces, hyphens and padding.
pub(crate) fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            b' ' | b'-' | b'=' => continue,
            _ => return None,
        };
        buf = (buf << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            out.push((buf >> (bits - 8)) as u8);
            bits -= 8;
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

/// Percent-decoding of a URI component; `+` stays `+` (RFC 3986).
pub(crate) fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = |c: u8| (c as char).to_digit(16);
            let hi = h(*b.get(i + 1)?)?;
            let lo = h(*b.get(i + 2)?)?;
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 appendix B: the seeds are the ASCII strings of 20, 32 and 64 bytes.
    fn seed(n: usize) -> Vec<u8> {
        b"12345678901234567890"
            .iter()
            .copied()
            .cycle()
            .take(n)
            .collect()
    }

    fn p(alg: TotpAlgorithm, n: usize) -> TotpParams {
        TotpParams {
            secret: Bytes::new(seed(n)).unwrap(),
            algorithm: alg,
            digits: 8,
            period: 30,
            issuer: Text::new(String::new()).unwrap(),
            account: Text::new(String::new()).unwrap(),
        }
    }

    #[test]
    fn rfc6238_appendix_b() {
        let rows: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];
        for (t, s1, s256, s512) in rows {
            assert_eq!(*code(&p(TotpAlgorithm::HmacSha1, 20), t).unwrap().0, s1);
            assert_eq!(*code(&p(TotpAlgorithm::HmacSha256, 32), t).unwrap().0, s256);
            assert_eq!(*code(&p(TotpAlgorithm::HmacSha512, 64), t).unwrap().0, s512);
        }
        assert_eq!(code(&p(TotpAlgorithm::HmacSha1, 20), 59).unwrap().1, 1);
    }

    #[test]
    fn uris() {
        let q = parse_uri(
            "otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30",
        )
        .unwrap();
        assert_eq!(q.issuer.as_str(), "ACME Co");
        assert_eq!(q.account.as_str(), "john.doe@email.com");
        assert_eq!(q.secret.len(), 20);
        assert_eq!(&*secret_base32(&q), "HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ");
        // A 10-byte secret is accepted; a 9-byte one is not (05 section 2.2, rule 2).
        assert!(from_secret("JBSWY3DPEHPK3PXP").is_ok());
        assert!(from_secret("JBSWY3DPEHPK3PX").is_err());
        assert!(parse_uri("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9").is_err());
        assert!(parse_uri("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP").is_err());
    }
}
