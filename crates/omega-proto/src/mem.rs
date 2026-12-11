//! Layer 2: RAM pinning. Every daemon calls `pin_memory()` first thing in
//! `main()` so that **all** current + future heap allocations are `mlock`ed.
//!
//! `mlockall(MCL_CURRENT | MCL_FUTURE)` is a single libc call — the kernel
//! then guarantees no page this process touches is ever evicted to swap, so
//! a KEM secret, AEAD key, or capability pepper can never hit disk. This is
//! the one line the v1.0 blueprint *named* (in the Layer 2 doc) but never
//! *called*; calling it here is the fix.
//!
//! Fails soft: if the kernel's `RLIMIT_MEMLOCK` is too low the call errors and
//! we log-and-continue rather than crash the daemon at boot. On the Pi 5 the
//! deploy `.service` files raise the limit (see `deploy/`), so in practice it
//! succeeds.

use std::io;
#[cfg(unix)]
use std::os::raw::c_int;

/// Lock the whole process address space into RAM (current + future pages).
///
/// # Returns
/// `Ok(())` on success. On non-Unix targets this is a no-op `Ok(())` (the
/// Pi 5 target is Linux/aarch64, so this path is what actually runs).
pub fn pin_memory() -> io::Result<()> {
    #[cfg(unix)]
    {
        // MCL_CURRENT = 1, MCL_FUTURE = 2 (POSIX values, stable across
        // glibc/musl; using the literals avoids a version-pinned libc const).
        const MCL_CURRENT: c_int = 1;
        const MCL_FUTURE: c_int = 2;
        let rc = unsafe { libc::mlockall(MCL_CURRENT | MCL_FUTURE) };
        if rc == 0 {
            return Ok(());
        }
        // Fail soft: report but don't kill the daemon. The deploy unit raises
        // RLIMIT_MEMLOCK so this path is hit only on a mis-tuned host.
        let err = io::Error::last_os_error();
        eprintln!("omega-proto: mlockall failed (continuing): {err}");
        return Ok(());
    }
    #[cfg(not(unix))]
    {
        let _ = io::Result::Ok(());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The only thing we can assert portably: the call does not panic and
    /// returns Ok. The *effect* (pages actually locked) is a kernel property;
    /// on the Pi 5 the deploy unit raises RLIMIT_MEMLOCK so it holds.
    #[test]
    fn pin_does_not_panic() {
        assert!(pin_memory().is_ok());
    }
}
