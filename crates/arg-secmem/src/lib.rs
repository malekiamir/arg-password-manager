//! Locked memory for keys (docs/m2/DESIGN.md section 4.9; docs/DECISIONS.md M2-12).
//!
//! Every `arg_crypto::Secret` lives in a [`Locked`] slot. Slots are cut from chunks of 64 KiB,
//! each allocated once and never freed. When a chunk is allocated it is:
//! - locked against swap: `mlock`, or `VirtualLock` on Windows, raising the working-set minimum
//!   once if Windows refuses;
//! - left out of crash dumps where the system allows that: `MADV_DONTDUMP` on Linux,
//!   `WerRegisterExcludedMemoryBlock` on Windows. macOS has neither, and `RLIMIT_CORE = 0`
//!   (`arg_platform::process`) covers it.
//!
//! If locking fails, for example under a low `RLIMIT_MEMLOCK`, the slot still works and
//! [`status`] says so, so the app can show it rather than ignore it (DESIGN section 4.9).
//!
//! A slot is zeroized when its [`Locked`] is dropped, then goes back to a free list.
//!
//! Not covered: copies that code makes elsewhere (stack frames, registers, a library's own
//! temporaries). [`stack`] and the lock scan deal with those.

#![allow(unsafe_code)]

pub mod stack;

use std::alloc::{Layout, alloc_zeroed, handle_alloc_error};
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::sync::{Mutex, MutexGuard, PoisonError};

use zeroize::Zeroize;

/// Bytes per slot: the largest secret a slot holds.
pub const SLOT: usize = 64;
/// Bytes per chunk.
const CHUNK: usize = 64 * 1024;
/// Chunk alignment. At least the page size of every supported system (4 KiB on x86-64, 16 KiB
/// on Apple silicon), so a chunk covers whole pages that hold nothing else.
const ALIGN: usize = 64 * 1024;
const SLOTS_PER_CHUNK: usize = CHUNK / SLOT;

/// A free slot's address. Keeps the chunk allocation's provenance.
struct SlotPtr(NonNull<u8>);

// SAFETY: a `SlotPtr` names memory inside a chunk that the arena owns for the life of the
// process. It is only an address while on the free list; nothing reads or writes through it
// there, so moving it between threads is sound.
unsafe impl Send for SlotPtr {}

struct Arena {
    free: Vec<SlotPtr>,
    status: Status,
}

static ARENA: Mutex<Arena> = Mutex::new(Arena {
    free: Vec::new(),
    status: Status {
        chunks: 0,
        locked: 0,
        dump_excluded: 0,
    },
});

fn arena() -> MutexGuard<'static, Arena> {
    // The arena's state stays consistent between statements, so a panic elsewhere while the
    // lock was held leaves nothing half-done.
    ARENA.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Arena {
    fn take(&mut self) -> NonNull<u8> {
        if let Some(SlotPtr(p)) = self.free.pop() {
            return p;
        }
        let layout = Layout::from_size_align(CHUNK, ALIGN).expect("constant layout is valid");
        // SAFETY: the layout has a non-zero size.
        let base = unsafe { alloc_zeroed(layout) };
        let Some(base) = NonNull::new(base) else {
            handle_alloc_error(layout)
        };
        if sys::lock(base, CHUNK) {
            self.status.locked += 1;
        }
        if sys::exclude_from_dumps(base, CHUNK) {
            self.status.dump_excluded += 1;
        }
        self.status.chunks += 1;
        self.free.reserve(SLOTS_PER_CHUNK - 1);
        for i in (1..SLOTS_PER_CHUNK).rev() {
            // SAFETY: `i * SLOT < CHUNK`, so the result stays inside the chunk's allocation.
            self.free.push(SlotPtr(unsafe { base.add(i * SLOT) }));
        }
        base
    }
}

/// How the arena's chunks are protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    /// Chunks allocated so far.
    pub chunks: usize,
    /// Chunks locked against swap.
    pub locked: usize,
    /// Chunks left out of crash dumps.
    pub dump_excluded: usize,
}

impl Status {
    /// Whether every chunk is locked against swap. True before the first chunk exists; call
    /// [`prepare`] first for an answer that means something.
    pub fn all_locked(&self) -> bool {
        self.locked == self.chunks
    }
}

/// The arena's protection so far.
pub fn status() -> Status {
    arena().status
}

/// Allocates the first chunk if there is none yet, and returns [`status`]. The app calls this
/// at start, so settings can say whether key memory is locked before any key exists.
pub fn prepare() -> Status {
    drop(Locked::<1>::zeroed());
    status()
}

/// `N` bytes in a locked slot, zeroized on drop. Owns its slot as a `Box<[u8; N]>` owns its
/// allocation.
pub struct Locked<const N: usize> {
    ptr: NonNull<[u8; N]>,
}

// SAFETY: a `Locked` has exclusive ownership of its slot, like `Box<[u8; N]>`, which is `Send`.
unsafe impl<const N: usize> Send for Locked<N> {}
// SAFETY: shared access only reads through `&self`, like `Box<[u8; N]>`, which is `Sync`.
unsafe impl<const N: usize> Sync for Locked<N> {}

impl<const N: usize> Locked<N> {
    /// A slot of `N` zero bytes.
    pub fn zeroed() -> Self {
        const { assert!(N <= SLOT, "a secret larger than a slot") };
        let p = arena().take();
        // A slot is zero here: chunks are allocated zeroed, and `drop` zeroizes a slot before
        // it returns to the free list.
        Self { ptr: p.cast() }
    }
}

impl<const N: usize> Deref for Locked<N> {
    type Target = [u8; N];

    fn deref(&self) -> &[u8; N] {
        // SAFETY: `ptr` points at a slot of `SLOT >= N` bytes inside a chunk that is never
        // freed; `[u8; N]` has alignment 1; this `Locked` owns the slot exclusively, so no
        // mutable reference to it exists while `&self` is borrowed.
        unsafe { self.ptr.as_ref() }
    }
}

impl<const N: usize> DerefMut for Locked<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] {
        // SAFETY: as in `deref`, and `&mut self` makes this the only reference.
        unsafe { self.ptr.as_mut() }
    }
}

impl<const N: usize> Drop for Locked<N> {
    fn drop(&mut self) {
        self.deref_mut().zeroize();
        arena().free.push(SlotPtr(self.ptr.cast()));
    }
}

#[cfg(unix)]
mod sys {
    use std::ptr::NonNull;

    pub fn lock(base: NonNull<u8>, len: usize) -> bool {
        // SAFETY: `[base, base + len)` is a live allocation that the arena owns; `mlock` only
        // changes how the pages are paged.
        unsafe { libc::mlock(base.as_ptr().cast(), len) == 0 }
    }

    #[cfg(target_os = "linux")]
    pub fn exclude_from_dumps(base: NonNull<u8>, len: usize) -> bool {
        // SAFETY: as for `lock`; `base` is page-aligned (`ALIGN`), as `madvise` requires, and
        // `MADV_DONTDUMP` only changes what a core dump includes.
        unsafe { libc::madvise(base.as_ptr().cast(), len, libc::MADV_DONTDUMP) == 0 }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn exclude_from_dumps(_base: NonNull<u8>, _len: usize) -> bool {
        false
    }
}

#[cfg(windows)]
mod sys {
    use std::ptr::NonNull;

    use windows::Win32::System::ErrorReporting::WerRegisterExcludedMemoryBlock;
    use windows::Win32::System::Memory::{
        GetProcessWorkingSetSizeEx, SETPROCESSWORKINGSETSIZEEX_FLAGS, SetProcessWorkingSetSizeEx,
        VirtualLock,
    };
    use windows::Win32::System::Threading::GetCurrentProcess;

    pub fn lock(base: NonNull<u8>, len: usize) -> bool {
        let p = base.as_ptr().cast_const().cast();
        // SAFETY: `[p, p + len)` is a live allocation that the arena owns; `VirtualLock` only
        // changes how the pages are paged.
        if unsafe { VirtualLock(p, len) }.is_ok() {
            return true;
        }
        // The default working-set minimum allows only a few locked pages. Raise it by two
        // chunks and try once more.
        // SAFETY: a pseudo-handle for this process; nothing to release.
        let process = unsafe { GetCurrentProcess() };
        let (mut min, mut max, mut flags) = (0usize, 0usize, 0u32);
        // SAFETY: the three out-pointers are valid locals for the duration of the call.
        if !unsafe { GetProcessWorkingSetSizeEx(process, &mut min, &mut max, &mut flags) }.as_bool()
        {
            return false;
        }
        let new_min = min.saturating_add(2 * len);
        let new_max = max.max(new_min).saturating_add(2 * len);
        // SAFETY: plain values; the flags are the process's own.
        let raised = unsafe {
            SetProcessWorkingSetSizeEx(
                process,
                new_min,
                new_max,
                SETPROCESSWORKINGSETSIZEEX_FLAGS(flags),
            )
        };
        // SAFETY: as for the first call.
        raised.is_ok() && unsafe { VirtualLock(p, len) }.is_ok()
    }

    pub fn exclude_from_dumps(base: NonNull<u8>, len: usize) -> bool {
        let Ok(len) = u32::try_from(len) else {
            return false;
        };
        // SAFETY: the block is a live allocation that the arena never frees, as Windows
        // Error Reporting requires of a registered block.
        unsafe { WerRegisterExcludedMemoryBlock(base.as_ptr().cast_const().cast(), len) }.is_ok()
    }
}

#[cfg(not(any(unix, windows)))]
mod sys {
    use std::ptr::NonNull;

    pub fn lock(_base: NonNull<u8>, _len: usize) -> bool {
        false
    }

    pub fn exclude_from_dumps(_base: NonNull<u8>, _len: usize) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_slots_are_zero_after_reuse() {
        for i in 0..4096u32 {
            let mut s = Locked::<32>::zeroed();
            assert_eq!(*s, [0u8; 32], "slot not zero at round {i}");
            s.fill(0xA5);
        }
    }

    #[test]
    fn live_slots_do_not_overlap_across_chunks() {
        let mut live: Vec<Locked<32>> =
            (0..3 * SLOTS_PER_CHUNK).map(|_| Locked::zeroed()).collect();
        for (i, s) in live.iter_mut().enumerate() {
            s.copy_from_slice(&[(i % 251) as u8; 32]);
        }
        for (i, s) in live.iter().enumerate() {
            assert_eq!(**s, [(i % 251) as u8; 32]);
        }
        let st = status();
        assert!(st.chunks >= 3, "{st:?}");
        assert!(
            st.locked <= st.chunks && st.dump_excluded <= st.chunks,
            "{st:?}"
        );
    }

    #[test]
    fn prepare_reports_a_chunk() {
        let st = prepare();
        assert!(st.chunks >= 1);
        // Visible with --nocapture: whether this machine locked the memory.
        println!("arg-secmem: {st:?}");
    }

    #[test]
    fn slots_are_in_distinct_threads_safely() {
        let handles: Vec<_> = (0..8)
            .map(|t| {
                std::thread::spawn(move || {
                    for _ in 0..500 {
                        let mut s = Locked::<64>::zeroed();
                        s.fill(t);
                        assert!(s.iter().all(|&b| b == t));
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("thread");
        }
    }
}
