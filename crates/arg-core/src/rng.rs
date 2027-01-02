//! `Random` (00 section 2.2) for the core. Tests and the `vectors` feature can script it on one
//! thread, so the code that generates keys and seals wraps in the product is the code that
//! produces the spec vectors (00 section 11, rule 4).

use arg_crypto::Secret;
use arg_proto::types::Id;
use zeroize::Zeroizing;

use crate::Error;

/// Fills `out` from the OS generator, or from the script installed on this thread.
pub(crate) fn fill(out: &mut [u8]) -> Result<(), Error> {
    #[cfg(any(test, feature = "vectors"))]
    if script::take(out) {
        return Ok(());
    }
    arg_crypto::random::fill(out).map_err(|_| Error::Internal)
}

/// `Random(N)`.
pub(crate) fn array<const N: usize>() -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

/// A random 32-byte secret.
pub(crate) fn secret() -> Result<Secret<32>, Error> {
    let mut out = Zeroizing::new([0u8; 32]);
    fill(&mut out[..])?;
    Ok(Secret::new(*out))
}

/// A random non-zero `Id`.
pub(crate) fn id() -> Result<Id, Error> {
    loop {
        if let Ok(id) = Id::new(array()?) {
            return Ok(id);
        }
    }
}

/// Scripted randomness: the draws are recorded so a vector can list them in order.
#[cfg(any(test, feature = "vectors"))]
pub(crate) mod script {
    use std::cell::RefCell;

    struct Script {
        bytes: Vec<u8>,
        draws: Vec<Vec<u8>>,
        /// The OS generator serves what comes after the script.
        ends: bool,
    }

    thread_local! {
        static SCRIPT: RefCell<Option<Script>> = const { RefCell::new(None) };
    }

    /// Serves `bytes` as `Random` on this thread until [`finish`].
    pub(crate) fn install(bytes: Vec<u8>) {
        SCRIPT.with(|s| {
            *s.borrow_mut() = Some(Script {
                bytes,
                draws: Vec::new(),
                ends: false,
            })
        });
    }

    /// Serves `bytes` as the next draws on this thread, and then real random values again.
    #[cfg(test)]
    pub(crate) fn next(bytes: Vec<u8>) {
        install(bytes);
        SCRIPT.with(|s| s.borrow_mut().as_mut().expect("a script").ends = true);
    }

    pub(super) fn take(out: &mut [u8]) -> bool {
        SCRIPT.with(|s| {
            let mut s = s.borrow_mut();
            if s.as_ref().is_some_and(|sc| sc.ends && sc.bytes.is_empty()) {
                *s = None;
            }
            let Some(sc) = s.as_mut() else {
                return false;
            };
            assert!(out.len() <= sc.bytes.len(), "scripted randomness exhausted");
            let rest = sc.bytes.split_off(out.len());
            out.copy_from_slice(&sc.bytes);
            sc.draws.push(std::mem::replace(&mut sc.bytes, rest));
            true
        })
    }

    /// Removes the script and returns its draws in order. Panics if bytes are left over.
    pub(crate) fn finish() -> Vec<Vec<u8>> {
        let sc = SCRIPT
            .with(|s| s.borrow_mut().take())
            .expect("no script installed");
        assert!(
            sc.bytes.is_empty(),
            "{} scripted bytes unused",
            sc.bytes.len()
        );
        sc.draws
    }
}
