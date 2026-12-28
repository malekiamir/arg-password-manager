//! Searches this process's writable memory for keys and passwords: the lock scan of
//! docs/m1/DESIGN.md section 8.4.
//!
//! The keys arrive masked (key XOR mask) and are compared as `memory XOR mask == masked`, so
//! this crate never writes a key in the clear: a hit means a copy exists somewhere else. The
//! one plain fact kept is each key's first byte, for the candidate table.
//!
//! DESIGN describes a parent process reading a child's `/proc/<pid>/mem`. A process reading its
//! own memory finds the same copies, and also runs on macOS (where reading another process
//! needs `task_for_pid`, which an unsigned test cannot have), so the test runs on the
//! development Mac as well as on Linux CI.
//!
//! | System | Regions | Read |
//! |---|---|---|
//! | Linux | `/proc/self/maps`, readable and writable mappings except `[vvar]` and `[vsyscall]` | `/proc/self/mem` |
//! | macOS | `mach_vm_region`, regions whose current protection is read and write | `mach_vm_read_overwrite` |
//!
//! Read-only memory is skipped: a copy of a key needs a write. Pages that fail to read are
//! counted, not searched.

use std::io;

/// A key or a password to look for, as `key XOR mask`.
pub struct Needle {
    /// What the key is, for reports.
    pub name: String,
    /// `key XOR mask`: at most 32 bytes, and enough of them that no other text is the same.
    pub masked: Vec<u8>,
}

/// A copy of a key in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// The needle's name.
    pub name: String,
    /// Where the copy starts.
    pub address: u64,
    /// The mapping it is in (Linux: the path or `[heap]`, `[stack]`; macOS: empty).
    pub region: String,
}

/// What a scan covered and found.
#[derive(Debug, Default)]
pub struct Report {
    /// Every copy found.
    pub hits: Vec<Hit>,
    /// Regions searched.
    pub regions: usize,
    /// Bytes searched.
    pub bytes: u64,
    /// Chunks that failed to read.
    pub unreadable: usize,
}

/// One mapping of this process.
#[derive(Debug, Clone)]
struct Region {
    start: u64,
    end: u64,
    name: String,
}

const CHUNK: usize = 1 << 20;

/// Searches every writable region of this process for each needle.
pub fn scan(needles: &[Needle], mask: &[u8; 32]) -> io::Result<Report> {
    // For each possible byte value, the needles whose key starts with it.
    let mut first: [Vec<usize>; 256] = std::array::from_fn(|_| Vec::new());
    for (i, n) in needles.iter().enumerate() {
        first[usize::from(n.masked[0] ^ mask[0])].push(i);
    }
    let regions = sys::regions()?;
    // The buffer is allocated once, before the scan, and wiped after it. Its own addresses are
    // skipped: while a chunk is read, it holds copies of memory found elsewhere.
    let mut buf = vec![0u8; CHUNK + 31];
    let own = buf.as_ptr() as u64..buf.as_ptr() as u64 + buf.len() as u64;
    let mut report = Report::default();
    let mut mem = sys::Memory::open()?;
    for r in &regions {
        report.regions += 1;
        let mut at = r.start;
        while at < r.end {
            let len = usize::try_from((r.end - at).min((CHUNK + 31) as u64)).unwrap_or(CHUNK);
            let chunk = &mut buf[..len];
            if mem.read(at, chunk).is_err() {
                report.unreadable += 1;
                at = at.saturating_add(CHUNK as u64);
                continue;
            }
            report.bytes += len.min(CHUNK) as u64;
            // Start positions in this chunk; the 31 extra bytes belong to the next one.
            for (i, &b) in chunk[..len.min(CHUNK)].iter().enumerate() {
                for &k in &first[usize::from(b)] {
                    let m = &needles[k].masked;
                    let here = chunk.get(i..i + m.len());
                    if here.is_some_and(|c| {
                        let mut bytes = c.iter().zip(mask).zip(m);
                        bytes.all(|((&c, &x), &n)| c ^ x == n)
                    }) {
                        let address = at + i as u64;
                        if !own.contains(&address) {
                            report.hits.push(Hit {
                                name: needles[k].name.clone(),
                                address,
                                region: r.name.clone(),
                            });
                        }
                    }
                }
            }
            at = at.saturating_add(CHUNK as u64);
        }
    }
    wipe(&mut buf);
    Ok(report)
}

/// An allocator for the scanning test: a freed block of up to 64 KiB stays as it was and is
/// never used again. Otherwise the system's allocator hides what a program forgot to wipe:
/// macOS clears small blocks when they are freed, glibc writes over their first 16 bytes, and
/// both hand them out again.
pub struct KeepFreed;

/// The largest block kept. Larger ones are few, and the memory of Argon2 is among them.
const KEPT: usize = 64 * 1024;

// SAFETY: every call goes to the system's allocator with the arguments the caller promised to be
// right, except a free that is left out, which only leaks. `realloc` is the trait's own: a new
// block, a copy and a free.
#[allow(unsafe_code)]
unsafe impl std::alloc::GlobalAlloc for KeepFreed {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        // SAFETY: as above.
        unsafe { std::alloc::System.alloc(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: std::alloc::Layout) {
        if layout.size() > KEPT {
            // SAFETY: as above.
            unsafe { std::alloc::System.dealloc(at, layout) }
        }
    }
}

/// Overwrites `buf` with zeros in a way the compiler keeps.
fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    std::hint::black_box(&*buf);
}

#[cfg(target_os = "linux")]
mod sys {
    use std::fs::File;
    use std::io;
    use std::os::unix::fs::FileExt;

    use super::Region;

    pub fn regions() -> io::Result<Vec<Region>> {
        let maps = std::fs::read_to_string("/proc/self/maps")?;
        let mut out = Vec::new();
        for line in maps.lines() {
            // start-end perms offset dev inode [path]
            let mut f = line.split_whitespace();
            let (Some(range), Some(perms)) = (f.next(), f.next()) else {
                continue;
            };
            let name = f.nth(3).unwrap_or("").to_string();
            if !perms.starts_with("rw") || name == "[vvar]" || name == "[vsyscall]" {
                continue;
            }
            let Some((a, b)) = range.split_once('-') else {
                continue;
            };
            let (Ok(start), Ok(end)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16))
            else {
                continue;
            };
            out.push(Region { start, end, name });
        }
        Ok(out)
    }

    pub struct Memory(File);

    impl Memory {
        pub fn open() -> io::Result<Self> {
            File::open("/proc/self/mem").map(Self)
        }

        pub fn read(&mut self, at: u64, buf: &mut [u8]) -> io::Result<()> {
            self.0.read_exact_at(buf, at)
        }
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod sys {
    use std::io;

    use super::Region;

    type KernReturn = i32;
    type MachPort = u32;

    const KERN_SUCCESS: KernReturn = 0;
    const VM_REGION_BASIC_INFO_64: i32 = 9;
    /// `sizeof(vm_region_basic_info_data_64_t) / sizeof(int)`: the struct is 36 bytes under
    /// `#pragma pack(4)` (mach/vm_region.h).
    const VM_REGION_BASIC_INFO_COUNT_64: u32 = 9;
    const VM_PROT_READ: i32 = 1;
    const VM_PROT_WRITE: i32 = 2;

    unsafe extern "C" {
        static mach_task_self_: MachPort;
        fn mach_vm_region(
            task: MachPort,
            address: *mut u64,
            size: *mut u64,
            flavor: i32,
            info: *mut i32,
            count: *mut u32,
            object_name: *mut MachPort,
        ) -> KernReturn;
        fn mach_vm_read_overwrite(
            task: MachPort,
            address: u64,
            size: u64,
            data: u64,
            out_size: *mut u64,
        ) -> KernReturn;
    }

    fn task() -> MachPort {
        // SAFETY: `mach_task_self_` is set by libSystem before main and never changes; this is
        // what the `mach_task_self()` macro reads.
        unsafe { mach_task_self_ }
    }

    pub fn regions() -> io::Result<Vec<Region>> {
        let mut out = Vec::new();
        let mut address = 0u64;
        loop {
            let mut size = 0u64;
            let mut info = [0i32; VM_REGION_BASIC_INFO_COUNT_64 as usize];
            let mut count = VM_REGION_BASIC_INFO_COUNT_64;
            let mut object = 0;
            // SAFETY: every pointer is to a live local of the type and size the call expects;
            // `info` holds `count` ints.
            let kr = unsafe {
                mach_vm_region(
                    task(),
                    &mut address,
                    &mut size,
                    VM_REGION_BASIC_INFO_64,
                    info.as_mut_ptr(),
                    &mut count,
                    &mut object,
                )
            };
            if kr != KERN_SUCCESS {
                // KERN_INVALID_ADDRESS: no region at or above `address`.
                break;
            }
            let protection = info[0];
            if protection & (VM_PROT_READ | VM_PROT_WRITE) == VM_PROT_READ | VM_PROT_WRITE {
                out.push(Region {
                    start: address,
                    end: address.saturating_add(size),
                    name: String::new(),
                });
            }
            address = address.saturating_add(size);
        }
        Ok(out)
    }

    pub struct Memory;

    impl Memory {
        pub fn open() -> io::Result<Self> {
            Ok(Self)
        }

        pub fn read(&mut self, at: u64, buf: &mut [u8]) -> io::Result<()> {
            let mut got = 0u64;
            // SAFETY: the kernel writes at most `buf.len()` bytes into `buf`, which is live and
            // exclusively borrowed; a source page that cannot be read makes the call fail
            // instead of faulting.
            let kr = unsafe {
                mach_vm_read_overwrite(
                    task(),
                    at,
                    buf.len() as u64,
                    buf.as_mut_ptr() as u64,
                    &mut got,
                )
            };
            if kr == KERN_SUCCESS && got == buf.len() as u64 {
                Ok(())
            } else {
                Err(io::Error::other(format!("mach_vm_read_overwrite: {kr}")))
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod sys {
    use std::io;

    use super::Region;

    pub fn regions() -> io::Result<Vec<Region>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the lock scan runs on Linux and macOS",
        ))
    }

    pub struct Memory;

    impl Memory {
        pub fn open() -> io::Result<Self> {
            Ok(Self)
        }

        pub fn read(&mut self, _at: u64, _buf: &mut [u8]) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}

// The scan reads its own process on these two systems only.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn finds_a_heap_copy_and_misses_a_wiped_one() {
        let mask: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0xa5);
        // The key is mask XOR (1, 2, ..., 32), so its masked form is (1, 2, ..., 32) and the
        // test never holds the key anywhere but in `held`.
        let mut held = Box::new([0u8; 32]);
        for (i, b) in held.iter_mut().enumerate() {
            *b = mask[i] ^ (i as u8 + 1);
        }
        let n = vec![Needle {
            name: "held".into(),
            masked: (1..=32).collect(),
        }];
        let r = scan(&n, &mask).unwrap();
        assert!(r.regions > 0 && r.bytes > 0, "{r:?}");
        let at = held.as_ptr() as u64;
        assert!(r.hits.iter().any(|h| h.address == at), "{r:?}");

        wipe(&mut held[..]);
        let r = scan(&n, &mask).unwrap();
        assert!(!r.hits.iter().any(|h| h.address == at), "{r:?}");
    }

    #[global_allocator]
    static ALLOCATOR: KeepFreed = KeepFreed;

    /// A password is shorter than a key, and the block that held it may be free again.
    #[test]
    fn finds_a_short_one_in_freed_memory() {
        let mask: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(91) ^ 0x3c);
        let held: Box<[u8]> = (0..20u8).map(|i| mask[usize::from(i)] ^ (i + 50)).collect();
        let at = held.as_ptr() as u64;
        drop(held);
        let n = vec![Needle {
            name: "freed".into(),
            masked: (50..70).collect(),
        }];
        let r = scan(&n, &mask).unwrap();
        assert!(r.hits.iter().any(|h| h.address == at), "{r:?}");
    }
}
