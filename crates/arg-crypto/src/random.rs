//! `Random(n)`: the operating system's generator through `getrandom` (spec 00 section 2.1).

use rand_core::UnwrapErr;

/// Fills `out` from the OS generator.
pub fn fill(out: &mut [u8]) -> Result<(), crate::Error> {
    getrandom::fill(out).map_err(|_| crate::Error::RandomUnavailable)
}

/// `Random(N)` as an array. For identifiers and nonces, not for secrets (use
/// [`crate::Secret::random`]).
pub fn array<const N: usize>() -> Result<[u8; N], crate::Error> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

/// A `CryptoRng` over the OS generator, for library APIs that take one (`opaque-ke`). It panics
/// if the OS generator fails, as those libraries require an infallible generator.
pub fn os_rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}
