//! The limit of open files. The system starts a daemon with a low soft limit, for old programs that use
//! `select`: 1024 under systemd, 256 under launchd. A busy subnet router reaches that early, and the
//! engine takes the ceiling of its flows from it.
//!
//! Go raises the soft limit at the start of every program and gives each child process the original one
//! back (`syscall/rlimit.go`, `syscall/exec_linux.go` and `syscall/exec_libc2.go` of Go 1.27.4, which
//! `tailscaled` v1.106.8 is built with). The engine is a library and must not change the limit of its
//! host process, so the daemon does it.

use std::io;
use std::sync::OnceLock;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// The limits before and after [`raise`], for the child processes.
static RAISED: OnceLock<Raised> = OnceLock::new();

/// What [`raise`] changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Raised {
    /// The limits that the process was started with.
    pub from: Rlimit,
    /// The limits that it has now.
    pub to: Rlimit,
}

unsafe extern "C" {
    // The `libc` crate does not declare it for macOS.
    fn pthread_atfork(
        prepare: Option<unsafe extern "C" fn()>,
        parent: Option<unsafe extern "C" fn()>,
        child: Option<unsafe extern "C" fn()>,
    ) -> libc::c_int;
}

/// Raise the soft limit of open files to the hard limit less one, on macOS at most to
/// `kern.maxfilesperproc`. `None` if there is nothing to raise.
///
/// A child process that `fork` makes gets the original limits back. That is each child that changes its
/// user or runs code before `exec`, so each SSH session. Go does it for all children. Here the others,
/// the network tools such as `ip`, start through `posix_spawn`, which has no such step, and keep the
/// raised limit.
///
/// Only the first raise of a process counts. A later call changes nothing and gives `None`, because the
/// children get back the limits from before the first one.
pub fn raise() -> io::Result<Option<Raised>> {
    if RAISED.get().is_some() {
        return Ok(None);
    }
    let from = getrlimit(Resource::Nofile);
    let Some(soft) = from.current else {
        return Ok(None);
    };
    // No hard limit is the largest number, as in Go.
    let hard = from.maximum.unwrap_or(u64::MAX);
    if hard == 0 || soft >= hard - 1 {
        return Ok(None);
    }
    let mut target = hard - 1;
    if let Some(max) = max_files_per_process() {
        target = target.min(max);
    }
    if target <= soft {
        return Ok(None);
    }
    let to = Rlimit {
        current: Some(target),
        maximum: from.maximum,
    };
    // First, so that no child can start between the two with the raised limit.
    // SAFETY: the handler only makes calls that are allowed after a `fork`.
    let error = unsafe { pthread_atfork(None, None, Some(restore_in_child)) };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error));
    }
    let raised = Raised { from, to };
    let _ = RAISED.set(raised);
    setrlimit(Resource::Nofile, raised.to)?;
    Ok(Some(raised))
}

/// Runs in the child after a `fork`. It must not allocate or take a lock: reading a `OnceLock` that is
/// set is one atomic load, and the rest is two system calls. If the limit is not the one of [`raise`],
/// something else has changed it on purpose, and it stays, as in Go.
unsafe extern "C" fn restore_in_child() {
    if let Some(raised) = RAISED.get()
        && getrlimit(Resource::Nofile) == raised.to
    {
        let _ = setrlimit(Resource::Nofile, raised.from);
    }
}

/// `setrlimit` refuses a limit without an end on older macOS, so Go stops at this value
/// (`syscall/rlimit_darwin.go`).
#[cfg(target_os = "macos")]
fn max_files_per_process() -> Option<u64> {
    let mut max: libc::c_int = 0;
    let mut len = size_of_val(&max);
    // SAFETY: the name ends with a NUL, and `len` is the size of `max`.
    let done = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&raw mut max).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (done == 0).then(|| u64::try_from(max).ok()).flatten()
}

#[cfg(not(target_os = "macos"))]
fn max_files_per_process() -> Option<u64> {
    None
}
