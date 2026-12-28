//! Length-prefixed types, identifiers and shared types (spec 00 sections 3.3, 4.2, 4.4 and 5).
//! The types that need the cipher suite are in the private module `suite`.

use core::fmt;
use core::ops::Deref;

use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::codec::{Decode, Encode, Reader, encode_prefixed};

#[cfg(feature = "suite")]
mod suite;
#[cfg(feature = "suite")]
pub use suite::{AeadBox, HpkeBox, PublicKey};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `bytes<M>`: a `u32` length `L ≤ M`, then `L` bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const M: u32>(Vec<u8>);

impl<const M: u32> Bytes<M> {
    /// Fails with `Malformed` if `v` is longer than `M`.
    pub fn new(v: Vec<u8>) -> Result<Self, Error> {
        if v.len() > M as usize {
            Err(Error::Malformed)
        } else {
            Ok(Self(v))
        }
    }

    /// The bytes.
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }

    /// For the structures that hold a secret in one.
    #[cfg(feature = "suite")]
    pub(crate) fn wipe(&mut self) {
        self.0.zeroize();
    }
}

impl<const M: u32> Deref for Bytes<M> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl<const M: u32> Encode for Bytes<M> {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_prefixed(out, |o| o.extend_from_slice(&self.0));
    }
}

impl<const M: u32> Decode for Bytes<M> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let len = u32::decode(r)?;
        if len > M {
            return Err(Error::Malformed);
        }
        Ok(Self(r.take(len as usize)?.to_vec()))
    }
}

/// `text<M>`: as `bytes<M>`, holding valid UTF-8 with no U+0000. Never normalized
/// (section 4.3, rule 5). Wiped when dropped, because the texts of an item are vault content.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Text<const M: u32>(String);

impl<const M: u32> Drop for Text<M> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<const M: u32> Text<M> {
    /// Fails with `Malformed` if `s` is longer than `M` bytes or contains U+0000.
    pub fn new(s: String) -> Result<Self, Error> {
        if s.len() > M as usize || s.contains('\0') {
            Err(Error::Malformed)
        } else {
            Ok(Self(s))
        }
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<const M: u32> Encode for Text<M> {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_prefixed(out, |o| o.extend_from_slice(self.0.as_bytes()));
    }
}

/// The bytes of a `text<M>`, which the caller copies once.
fn decode_text<'a, const M: u32>(r: &mut Reader<'a>) -> Result<&'a str, Error> {
    let len = u32::decode(r)?;
    if len > M {
        return Err(Error::Malformed);
    }
    core::str::from_utf8(r.take(len as usize)?).map_err(|_| Error::Malformed)
}

impl<const M: u32> Decode for Text<M> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Self::new(decode_text::<M>(r)?.to_owned())
    }
}

/// `text<M>` that holds a secret, such as a password: wiped when dropped and never printed.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretText<const M: u32>(Zeroizing<String>);

impl<const M: u32> SecretText<M> {
    /// Fails with `Malformed` if `s` is longer than `M` bytes or contains U+0000.
    pub fn new(s: Zeroizing<String>) -> Result<Self, Error> {
        if s.len() > M as usize || s.contains('\0') {
            Err(Error::Malformed)
        } else {
            Ok(Self(s))
        }
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<const M: u32> fmt::Debug for SecretText<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretText").finish_non_exhaustive()
    }
}

impl<const M: u32> Encode for SecretText<M> {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_prefixed(out, |o| o.extend_from_slice(self.0.as_bytes()));
    }
}

impl<const M: u32> Decode for SecretText<M> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Self::new(Zeroizing::new(decode_text::<M>(r)?.to_owned()))
    }
}

/// `list<T; M>`: a `u32` byte length, then element encodings that fill it exactly; at most `M`
/// elements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List<T, const M: u32>(Vec<T>);

impl<T, const M: u32> List<T, M> {
    /// Fails with `Malformed` if there are more than `M` elements.
    pub fn new(v: Vec<T>) -> Result<Self, Error> {
        if v.len() > M as usize {
            Err(Error::Malformed)
        } else {
            Ok(Self(v))
        }
    }

    /// The elements.
    pub fn into_vec(self) -> Vec<T> {
        self.0
    }
}

impl<T, const M: u32> Default for List<T, M> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T, const M: u32> Deref for List<T, M> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: Encode, const M: u32> Encode for List<T, M> {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_prefixed(out, |o| self.0.iter().for_each(|e| e.encode(o)));
    }
}

impl<T: Decode, const M: u32> Decode for List<T, M> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let mut body = r.prefixed()?;
        let mut v = Vec::new();
        while !body.is_empty() {
            // The bound also stops elements that encode to zero bytes.
            if v.len() == M as usize {
                return Err(Error::Malformed);
            }
            v.push(T::decode(&mut body)?);
        }
        Ok(Self(v))
    }
}

/// `set<T; M>`: as `list<T; M>`, with elements in strictly ascending bytewise order of their
/// encodings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Set<T, const M: u32>(Vec<T>);

impl<T: Encode, const M: u32> Set<T, M> {
    /// Sorts `v` by encoding. Fails with `Malformed` on duplicates or more than `M` elements.
    pub fn new(v: Vec<T>) -> Result<Self, Error> {
        if v.len() > M as usize {
            return Err(Error::Malformed);
        }
        let mut keyed: Vec<(Vec<u8>, T)> = v.into_iter().map(|e| (e.to_bytes(), e)).collect();
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        if keyed.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(Error::Malformed);
        }
        Ok(Self(keyed.into_iter().map(|(_, e)| e).collect()))
    }
}

impl<T, const M: u32> Set<T, M> {
    /// The elements, in encoding order.
    pub fn into_vec(self) -> Vec<T> {
        self.0
    }
}

impl<T, const M: u32> Default for Set<T, M> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T, const M: u32> Deref for Set<T, M> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: Encode, const M: u32> Encode for Set<T, M> {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_prefixed(out, |o| self.0.iter().for_each(|e| e.encode(o)));
    }
}

impl<T: Decode, const M: u32> Decode for Set<T, M> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let mut body = r.prefixed()?;
        let mut v = Vec::new();
        let mut prev: Option<&[u8]> = None;
        while !body.is_empty() {
            if v.len() == M as usize {
                return Err(Error::Malformed);
            }
            let start = body.rest();
            v.push(T::decode(&mut body)?);
            let enc = &start[..start.len() - body.remaining()];
            if prev.is_some_and(|p| enc <= p) {
                return Err(Error::Malformed);
            }
            prev = Some(enc);
        }
        Ok(Self(v))
    }
}

/// `Id`: 16 random bytes, never all zero (section 5, rules 1 and 2).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Id([u8; 16]);

impl Id {
    /// Fails with `Malformed` if `b` is all zero.
    pub fn new(b: [u8; 16]) -> Result<Self, Error> {
        if b == [0; 16] {
            Err(Error::Malformed)
        } else {
            Ok(Self(b))
        }
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id({})", hex(&self.0))
    }
}

/// Lowercase hex (section 5, rule 7).
impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(&self.0))
    }
}

impl Encode for Id {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl Decode for Id {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Self::new(r.array()?)
    }
}

/// `Hash`: 32 bytes.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    /// `zeros(32)`, the `prev` of a genesis entry (section 8.1).
    pub const ZERO: Self = Self([0; 32]);
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({})", hex(&self.0))
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(&self.0))
    }
}

impl Encode for Hash {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl Decode for Hash {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self(r.array()?))
    }
}

/// `Signature`: fixed `r || s`. It decodes as 64 opaque bytes; range and low-S checks belong
/// to verification (section 4.3, rule 4).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature(pub [u8; 64]);

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({})", hex(&self.0))
    }
}

impl Encode for Signature {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl Decode for Signature {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self(r.array()?))
    }
}
