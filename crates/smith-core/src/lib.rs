//! Core smart-card session management, PIN caching, pinentry integration, Assuan helpers,
//! and protocol runtime primitives shared across `smith-agent` protocol frontends.

pub mod assuan;
pub mod cache;
pub mod card;
pub mod error;
pub mod idle;
pub mod io;
pub mod pin_cache;
pub mod pinentry;
pub mod protocol;
pub mod rsa;

pub use cache::Cache;
pub use error::Error;
pub use io::ZeroizingBufReader;
pub use pin_cache::PinCacheStrategy;
pub use protocol::{AgentContext, BoxFuture, ProtocolAgent};
pub use secrecy;

/// Strategy for managing PC/SC connections to a smart-card applet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnectionMode {
    /// Hold an exclusive PC/SC transaction open to a single applet across requests so on-card PIN verification persists.
    Exclusive,
    /// Open and close a PC/SC transaction per operation so the card can be shared with other applets and tools.
    #[default]
    Shared,
}

/// Disables core dumps (`RLIMIT_CORE=0`) on Unix and marks the process
/// non-dumpable (`PR_SET_DUMPABLE=0`) on Linux so secrets are not written to
/// core files or inspected via ptrace by same-UID processes.
#[cfg(unix)]
pub fn harden_process_memory() {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, initialized `libc::rlimit` passed by const pointer
    // for the duration of the `setrlimit` call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const limit) } != 0 {
        tracing::warn!(
            error = %std::io::Error::last_os_error(),
            "failed to disable core dumps (RLIMIT_CORE=0)"
        );
    }

    #[cfg(target_os = "linux")]
    if let Err(errno) = prctl::set_dumpable(false) {
        tracing::warn!(
            error = %std::io::Error::from_raw_os_error(errno),
            "failed to disable process dumpability (PR_SET_DUMPABLE=0)"
        );
    }
}

/// No-op on non-Unix platforms.
#[cfg(not(unix))]
pub fn harden_process_memory() {}

#[cfg(all(test, unix))]
mod tests {
    #[test]
    fn harden_process_memory_disables_core_dumps() {
        super::harden_process_memory();

        let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: `limit` points to writable stack storage for `libc::rlimit`.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_CORE, limit.as_mut_ptr()) },
            0
        );
        // SAFETY: `getrlimit` succeeded and initialized `limit`.
        let limit = unsafe { limit.assume_init() };
        assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));

        #[cfg(target_os = "linux")]
        assert_eq!(prctl::get_dumpable(), Ok(false));
    }
}
