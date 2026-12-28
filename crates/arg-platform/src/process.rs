//! Process hardening at start (docs/m2/DESIGN.md section 4.9).
//!
//! | System | Crash dumps | Debugger |
//! |---|---|---|
//! | macOS | `RLIMIT_CORE` = 0 | `PT_DENY_ATTACH`, in release builds only |
//! | Linux | `RLIMIT_CORE` = 0 and `PR_SET_DUMPABLE` = 0 | `PR_SET_DUMPABLE` = 0 also stops ptrace by the user's other processes (not by root) |
//! | Windows | Windows Error Reporting without the heap; key memory is also left out of dumps (`arg_secmem`) | Not attempted: it would only deter an administrator (plan section 7) |
//!
//! These deter; they do not stop an administrator or root (plan section 7).

use std::sync::OnceLock;

/// What [`harden`] achieved, for the settings screen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hardening {
    /// Crash dumps are off, or leave out the heap.
    pub dumps_limited: bool,
    /// Other processes of the same user cannot attach a debugger.
    pub debugger_refused: bool,
}

static DONE: OnceLock<Hardening> = OnceLock::new();

/// Hardens this process and reserves locked memory for keys (`arg_secmem::prepare`). Call
/// once, early in `main`; later calls return the first result.
///
/// Not for test processes that read their own memory: on Linux, `PR_SET_DUMPABLE` = 0 makes
/// `/proc/self/mem` owned by root, which the lock scan reads.
pub fn harden() -> Hardening {
    *DONE.get_or_init(|| {
        arg_secmem::prepare();
        imp::harden()
    })
}

/// What [`harden`] achieved, if it has run.
pub fn hardening() -> Option<Hardening> {
    DONE.get().copied()
}

/// Whether key memory exists and every page of it is locked against swap, now.
pub fn memory_locked() -> bool {
    let s = arg_secmem::status();
    s.chunks > 0 && s.all_locked()
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod imp {
    use super::Hardening;
    #[cfg(not(target_os = "linux"))]
    use super::deny_attach;

    pub fn harden() -> Hardening {
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `none` is a valid `rlimit` for the duration of the call.
        let core_off = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } == 0;
        #[cfg(target_os = "linux")]
        let (dumps_limited, debugger_refused) = {
            // SAFETY: PR_SET_DUMPABLE takes one integer argument; the rest are ignored.
            let ok = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0;
            (core_off && ok, ok)
        };
        #[cfg(not(target_os = "linux"))]
        let (dumps_limited, debugger_refused) = (core_off, deny_attach());
        Hardening {
            dumps_limited,
            debugger_refused,
        }
    }
}

/// macOS release builds: refuse debuggers with `PT_DENY_ATTACH`.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
#[allow(unsafe_code)]
fn deny_attach() -> bool {
    // SAFETY: PT_DENY_ATTACH takes no address or data; it only marks this process.
    unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) == 0 }
}

/// Debug builds, and other Unix systems: no debugger refusal.
#[cfg(all(
    unix,
    not(target_os = "linux"),
    any(debug_assertions, not(target_os = "macos"))
))]
fn deny_attach() -> bool {
    false
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use windows::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags};

    use super::Hardening;

    pub fn harden() -> Hardening {
        // SAFETY: sets a flag of this process's error-reporting settings.
        let dumps_limited = unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) }.is_ok();
        Hardening {
            dumps_limited,
            debugger_refused: false,
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use super::Hardening;

    pub fn harden() -> Hardening {
        Hardening::default()
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[allow(unsafe_code)]
    #[test]
    fn harden_turns_core_dumps_off() {
        let h = super::harden();
        assert!(h.dumps_limited, "{h:?}");
        assert_eq!(super::harden(), h, "a second call returns the first result");
        assert_eq!(super::hardening(), Some(h));
        // `harden` reserved the first chunk of key memory.
        assert!(arg_secmem::status().chunks >= 1);
        let mut now = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: `now` is a valid out-parameter for the duration of the call.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut now) }, 0);
        assert_eq!((now.rlim_cur, now.rlim_max), (0, 0));
    }
}
