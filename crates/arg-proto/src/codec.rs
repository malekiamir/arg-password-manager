//! Canonical encoding (spec 00 sections 4.2 and 4.3): integers, `bool`, `bytes[N]` and
//! `optional<T>`. Length-prefixed types are in [`crate::types`].

use crate::Error;

/// A cursor over input bytes. Every read checks the remaining length before it copies or
/// allocates anything (section 4.3, rule 2).
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader over `input`.
    pub fn new(input: &'a [u8]) -> Self {
        Self { rest: input }
    }

    /// Bytes not yet read.
    pub fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Whether every byte has been read.
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The unread bytes, without consuming them.
    pub(crate) fn rest(&self) -> &'a [u8] {
        self.rest
    }

    /// Reads exactly `n` bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.rest.len() {
            return Err(Error::Malformed);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    /// Reads exactly `N` bytes into an array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    /// Reads a `u32` byte length and returns a reader over exactly that many bytes.
    pub fn prefixed(&mut self) -> Result<Reader<'a>, Error> {
        let len = u32::decode(self)?;
        let len = usize::try_from(len).map_err(|_| Error::Malformed)?;
        Ok(Reader::new(self.take(len)?))
    }
}

/// Types with a canonical encoding.
pub trait Encode {
    /// Appends the encoding to `out`.
    fn encode(&self, out: &mut Vec<u8>);

    /// The encoding as a new vector.
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}

/// Types with a strict decoder: it returns a complete value or an error, and never panics.
pub trait Decode: Sized {
    /// Decodes one value from the front of `r`.
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error>;

    /// Decodes a top-level object. Leftover bytes make it `Malformed` (section 4.3, rule 1).
    fn from_bytes(input: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(input);
        let v = Self::decode(&mut r)?;
        if r.is_empty() {
            Ok(v)
        } else {
            Err(Error::Malformed)
        }
    }
}

macro_rules! integers {
    ($($t:ty),*) => {$(
        impl Encode for $t {
            fn encode(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_be_bytes());
            }
        }
        impl Decode for $t {
            fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
                Ok(<$t>::from_be_bytes(r.array()?))
            }
        }
    )*};
}
integers!(u8, u16, u32, u64);

impl Encode for bool {
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(u8::from(*self));
    }
}

impl Decode for bool {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        match u8::decode(r)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Malformed),
        }
    }
}

/// `bytes[N]`: exactly `N` bytes with no prefix.
impl<const N: usize> Encode for [u8; N] {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}

impl<const N: usize> Decode for [u8; N] {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.array()
    }
}

/// `optional<T>`: `0x00`, or `0x01` followed by `T`.
impl<T: Encode> Encode for Option<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            None => out.push(0),
            Some(v) => {
                out.push(1);
                v.encode(out);
            }
        }
    }
}

impl<T: Decode> Decode for Option<T> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        match u8::decode(r)? {
            0 => Ok(None),
            1 => Ok(Some(T::decode(r)?)),
            _ => Err(Error::Malformed),
        }
    }
}

/// Appends a `u32` byte length followed by what `body` writes.
pub(crate) fn encode_prefixed(out: &mut Vec<u8>, body: impl FnOnce(&mut Vec<u8>)) {
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    body(out);
    // Constructors bound every length-prefixed value by its declared maximum, far below 2^32.
    let len = u32::try_from(out.len() - start - 4).expect("length below 2^32");
    out[start..start + 4].copy_from_slice(&len.to_be_bytes());
}

/// `u32` fields declared `≥ 1` (01 section 2.3, rule 3: a `generation` or `version` of 0 is
/// `Malformed`; 05 section 2.1, `ik_serial`). Zero is rejected at decode, like an all-zero `Id`
/// (00 section 4.3, rule 4), so the `key-ref-encoding.json` negative "generation 0" (01
/// section 6.3, item 4) fails at decode.
impl Encode for core::num::NonZeroU32 {
    fn encode(&self, out: &mut Vec<u8>) {
        self.get().encode(out);
    }
}

impl Decode for core::num::NonZeroU32 {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        core::num::NonZeroU32::new(u32::decode(r)?).ok_or(Error::Malformed)
    }
}
