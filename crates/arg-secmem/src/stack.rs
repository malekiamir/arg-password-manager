//! Stack hygiene (docs/m1/DESIGN.md section 4.5). `Secret` and `Zeroizing` wipe a key where it is dropped,
//! but moving a value copies it and leaves the old bytes behind, and the cryptography libraries
//! keep intermediate values in their stack frames. Every public call of the core that handles keys therefore
//! runs through [`scrubbed`], which overwrites the stack the call used once it returns, on the
//! thread that made it. The lock scan (crates/arg-core/tests/lock_scan.rs) checks the result.

use zeroize::Zeroize;

/// How much stack below a core call is overwritten after it. On the development Mac (debug
/// build, 2026-12-10) the lock scan found 7 copies of keys in worker-thread stacks without the
/// scrub and none with 64 KiB; the rest is margin for deeper paths and other systems' frames.
const SCRUB: usize = 256 * 1024;

/// Runs `f`, then overwrites the stack it used.
///
/// `f` runs in a frame of its own below this one, and the scrub's frame then covers the same
/// addresses, so `f`'s locals and everything it called are overwritten. Only the value `f`
/// returns survives, moved out by the caller.
#[inline(never)]
pub fn scrubbed<T>(f: impl FnOnce() -> T) -> T {
    let out = call(f);
    scrub_stack();
    out
}

#[inline(never)]
fn call<T>(f: impl FnOnce() -> T) -> T {
    f()
}

/// Overwrites the stack below the caller: what earlier calls have left there.
#[inline(never)]
pub fn scrub_stack() {
    let mut area = [0u8; SCRUB];
    area.zeroize();
    std::hint::black_box(&area);
}
