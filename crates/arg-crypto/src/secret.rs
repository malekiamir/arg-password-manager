use arg_secmem::Locked;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// A fixed-size secret, at most 64 bytes, that lives in locked memory (`arg_secmem`), is wiped
/// on drop, prints nothing and compares in constant time.
pub struct Secret<const N: usize>(Locked<N>);

impl<const N: usize> Secret<N> {
    /// Takes ownership of `bytes`, copies them into locked memory and wipes the argument. The
    /// caller should wipe any other copy it keeps.
    pub fn new(mut bytes: [u8; N]) -> Self {
        let mut out = Locked::zeroed();
        out.copy_from_slice(&bytes);
        bytes.zeroize();
        Self(out)
    }
    /// Copies from a slice of exactly `N` bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, crate::Error> {
        if bytes.len() != N {
            return Err(crate::Error::Malformed);
        }
        let mut out = Locked::zeroed();
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }
    /// `N` bytes from the operating system's random generator.
    pub fn random() -> Result<Self, crate::Error> {
        let mut out = Locked::zeroed();
        crate::random::fill(&mut out[..])?;
        Ok(Self(out))
    }
    /// The secret bytes. Do not copy them into memory that is not wiped.
    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }
    /// Constant-time equality (spec 00 section 10.1, rule 4).
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0[..].ct_eq(&other.0[..]))
    }
}

impl<const N: usize> Clone for Secret<N> {
    fn clone(&self) -> Self {
        let mut out = Locked::zeroed();
        out.copy_from_slice(&self.0[..]);
        Self(out)
    }
}

impl<const N: usize> core::fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Secret<{N}>(..)")
    }
}
