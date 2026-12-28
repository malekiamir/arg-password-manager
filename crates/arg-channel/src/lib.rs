//! The encrypted channel between Arg's browser extension and the desktop app
//! (docs/spec/08-extension.md, "08" in this crate).
//!
//! One source for both ends: the app links this crate, and `arg-channel-wasm` wraps
//! [`extension`] for the browser. So it knows neither the cipher suite nor the operating system,
//! and the caller passes in randomness ([`Random`]) and the time.
//!
//! - [`code`]: the pairing code (2.1).
//! - [`extension`]: the extension's end of a port (3.3 to 3.5).
//! - [`app`]: the app's end, with every check in the order of the spec.
//! - `noise`: the handshakes, on `snow` with Arg's own choice of primitives (2.2).
//! - `context`: labels, the pre-shared key and the prologues (2.2).
//!
//! No I/O. No input makes it panic.

pub mod app;
pub mod code;
#[cfg(feature = "test-vectors")]
pub mod context;
#[cfg(not(feature = "test-vectors"))]
mod context;
pub mod extension;
#[cfg(feature = "test-vectors")]
pub mod noise;
#[cfg(not(feature = "test-vectors"))]
mod noise;
#[cfg(feature = "lock-scan")]
#[doc(hidden)]
pub mod scan;

use arg_proto::extension::Frame;
use arg_proto::{Encode, Id};
use zeroize::Zeroizing;

/// `Random(n)`: the operating system's generator in the app, the browser's in the extension.
pub trait Random {
    /// Fills `out`, or fails with [`Error::Random`], which ends the port.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error>;
}

/// Why something failed. It stays on this device (08 section 6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A code of 00 section 10.2 or 08 section 6.2.
    Protocol(arg_proto::Error),
    /// The generator failed.
    Random,
    /// The caller used a port that is closed, or that is not at this point.
    WrongState,
}

impl From<arg_proto::Error> for Error {
    fn from(e: arg_proto::Error) -> Self {
        Self::Protocol(e)
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for Error {}

/// A private X25519 key, or another secret of that size.
pub type Key = Zeroizing<[u8; 32]>;

fn random_key(rng: &mut impl Random) -> Result<Key, Error> {
    let mut key = Key::default();
    rng.fill(&mut key[..])?;
    Ok(key)
}

fn random_id(rng: &mut impl Random) -> Result<Id, Error> {
    loop {
        let mut id = [0; 16];
        rng.fill(&mut id)?;
        if let Ok(id) = Id::new(id) {
            return Ok(id);
        }
    }
}

fn noise_frame(message: Vec<u8>) -> Result<Vec<u8>, Error> {
    Ok(Frame::noise(message)?.to_bytes())
}
