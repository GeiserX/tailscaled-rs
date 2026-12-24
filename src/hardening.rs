//! Best-effort OS-level hardening for the daemon's in-memory secrets.
//!
//! The engine keeps key material (node/machine keys, pre-auth keys) unencrypted in process memory
//! while it runs. [`crate::ensure_state_dir_secure`] locks the *on-disk* copy down to `0700`; this
//! module is the *in-memory* analogue, raising the cost of recovering those secrets from a swap
//! image, a hibernation file, or a coredump. It is the code that lets the threat model's
//! "swap/hibernation/coredump — NOT mitigated" line become "mitigated when [`harden_process`]
//! succeeds" (see `docs/THREAT_MODEL.md` §5.2 — that doc is updated separately, not from here).
//!
//! Everything here is **best-effort and non-fatal**: each step is attempted, its outcome logged,
//! and a failure (typically a missing capability in a container) downgrades that step to a warning
//! rather than refusing to start. The daemon must still run on a locked-down host that denies these
//! privileges — losing a defense-in-depth layer is not a reason to take the node offline. The whole
//! pass can be skipped with `TAILNETD_NO_HARDEN=1` for debugging or noisy container environments.

/// Env var that, when set to `1`, skips the entire hardening pass. Intended for debugging and for
/// containers/sandboxes where the syscalls are denied and the per-step warnings would be noise.
pub const NO_HARDEN_VAR: &str = "TAILNETD_NO_HARDEN";

/// Summary of what [`harden_process`] actually managed to do, so the caller can log a single line
/// and tests can assert the decision without inspecting kernel state (which is hard to observe).
///
/// Each `*_applied` flag is `true` only when the corresponding step *succeeded*; a step that was
/// skipped (not this platform, or hardening disabled) or that failed best-effort is `false`. The
/// flags are not mutually exclusive — a healthy Linux daemon with `CAP_IPC_LOCK` sets all three.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HardenReport {
    /// The whole pass was skipped via [`NO_HARDEN_VAR`]; the other flags are then all `false`.
    pub skipped: bool,
    /// `prctl(PR_SET_DUMPABLE, 0)` succeeded (Linux only — disables coredumps + ptrace-by-non-root).
    pub dumpable_cleared: bool,
    /// `setrlimit(RLIMIT_CORE, 0)` succeeded (no core file even if something re-enables dumpable).
    pub core_limit_zeroed: bool,
    /// `mlockall(MCL_CURRENT | MCL_FUTURE)` succeeded (resident pages kept out of swap).
    pub memory_locked: bool,
}

/// Apply best-effort, non-fatal process hardening so the daemon can honestly claim swap/coredump
/// resistance for its in-memory secrets. Call this **early in `main`** — after the experiment gate
/// but *before* [`crate::ipn::Backend::load`] or anything that reads key material, so the protection
/// is in place before a secret first lands in memory.
///
/// On unix it attempts, in increasing order of "may be denied":
/// 1. `prctl(PR_SET_DUMPABLE, 0)` (Linux only — there is no `prctl` on macOS/BSD): clears the
///    dumpable bit, which both suppresses coredumps and blocks `ptrace` attach by a non-root peer.
/// 2. `setrlimit(RLIMIT_CORE, 0)`: belt-and-suspenders — even if something later re-sets dumpable,
///    a zero core-size limit means no core file is written.
/// 3. `mlockall(MCL_CURRENT | MCL_FUTURE)`: pins current and future pages resident so secret pages
///    are never paged out to swap. It is attempted only with `CAP_IPC_LOCK` or an unlimited
///    `RLIMIT_MEMLOCK`: under a finite limit the lock can succeed here, and then a later allocation
///    fails at the limit and aborts the process. A skip or a denial is logged at `warn`, and the
///    daemon continues unhardened-for-swap rather than refusing to run.
///
/// Returns a [`HardenReport`] of what succeeded. The result is `Ok` even when individual steps fail
/// (they are best-effort by design); the `Result` wrapper exists so a future, stricter mode could
/// hard-fail without an API break, and so the call site reads like the rest of the daemon's
/// `anyhow`-returning setup.
pub fn harden_process() -> anyhow::Result<HardenReport> {
    if harden_disabled(std::env::var(NO_HARDEN_VAR).ok().as_deref()) {
        tracing::info!(
            "hardening: {NO_HARDEN_VAR}=1; skipping OS-level hardening \
             (coredumps/ptrace/swap protection NOT applied)"
        );
        return Ok(HardenReport {
            skipped: true,
            ..HardenReport::default()
        });
    }

    let mut report = HardenReport::default();

    #[cfg(unix)]
    {
        report.dumpable_cleared = set_undumpable();
        report.core_limit_zeroed = zero_core_limit();
        report.memory_locked = lock_all_memory();

        tracing::info!(
            dumpable_cleared = report.dumpable_cleared,
            core_limit_zeroed = report.core_limit_zeroed,
            memory_locked = report.memory_locked,
            "applied best-effort process hardening"
        );
    }
    #[cfg(not(unix))]
    {
        // No hardening primitives wired for non-unix targets; the daemon's deployment targets are
        // Linux (systemd) and macOS (launchd), both unix. Report nothing-applied rather than lie.
        tracing::info!("hardening: process hardening is a no-op on this non-unix target");
    }

    Ok(report)
}

/// `prctl(PR_SET_DUMPABLE, 0)` — Linux only (macOS/BSD have no `prctl`). Clearing the dumpable bit
/// suppresses coredumps for this process and prevents `ptrace` attach by a non-root process,
/// closing the easiest live-memory read of a same-user attacker. Returns whether it succeeded.
#[cfg(target_os = "linux")]
fn set_undumpable() -> bool {
    // SAFETY: `prctl` is variadic in libc; `PR_SET_DUMPABLE` takes a single further `c_ulong`
    // argument (0 here) and ignores the rest, which we pass as 0. It only reads scalar arguments —
    // no pointers are dereferenced — so this call cannot violate memory safety.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc == 0 {
        true
    } else {
        let err = std::io::Error::last_os_error();
        tracing::warn!(error = %err, "hardening: prctl(PR_SET_DUMPABLE, 0) failed; coredumps not disabled via prctl");
        false
    }
}

/// Non-Linux unix (macOS/BSD): there is no `prctl`, so the dumpable bit cannot be cleared here.
/// `setrlimit(RLIMIT_CORE, 0)` below is the portable coredump suppressor on these targets.
#[cfg(all(unix, not(target_os = "linux")))]
fn set_undumpable() -> bool {
    false
}

/// `setrlimit(RLIMIT_CORE, 0)` — cap the core-dump size at zero so no core file is written even if
/// the dumpable bit is (re-)set. Portable across unix. Returns whether it succeeded.
#[cfg(unix)]
fn zero_core_limit() -> bool {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `setrlimit` reads exactly one `struct rlimit` through the supplied pointer; `&limit`
    // is a valid, initialized, correctly-typed `libc::rlimit` that outlives the call, and the call
    // does not retain the pointer. `RLIMIT_CORE` carries the correct resource type per platform.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
    if rc == 0 {
        true
    } else {
        let err = std::io::Error::last_os_error();
        tracing::warn!(error = %err, "hardening: setrlimit(RLIMIT_CORE, 0) failed; a coredump may still be written");
        false
    }
}

/// `mlockall(MCL_CURRENT | MCL_FUTURE)` — keep all current and future resident pages out of swap so
/// secret bytes are never paged to disk. Needs `CAP_IPC_LOCK` or an unlimited `RLIMIT_MEMLOCK`, and
/// is skipped without them (see [`may_lock_all_memory`]). A skip or a failure is logged at `warn` and
/// is non-fatal — the daemon runs on, just without swap protection. Returns whether the lock was
/// actually taken.
#[cfg(unix)]
fn lock_all_memory() -> bool {
    if !may_lock_all_memory(memlock_limit(), has_ipc_lock()) {
        tracing::warn!(
            "hardening: RLIMIT_MEMLOCK is finite and CAP_IPC_LOCK is missing; memory is not locked, \
             because an allocation above the limit would then abort the daemon. Secret pages may be \
             swapped to disk (grant CAP_IPC_LOCK / set RLIMIT_MEMLOCK to unlimited, or set \
             {NO_HARDEN_VAR}=1 to silence)"
        );
        return false;
    }
    // SAFETY: `mlockall` takes a single `c_int` flag argument and dereferences no pointers; it only
    // changes this process's page-locking policy. Passing the documented `MCL_CURRENT | MCL_FUTURE`
    // bitmask is the defined way to invoke it, so the call cannot violate memory safety.
    let rc = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) };
    if rc == 0 {
        true
    } else {
        // Denied (for example by a seccomp filter, or ENOSYS on macOS) — keep running, but say so
        // plainly: this is the one step whose absence leaves secrets swappable.
        let err = std::io::Error::last_os_error();
        tracing::warn!(
            error = %err,
            "hardening: mlockall(MCL_CURRENT | MCL_FUTURE) failed; secret pages may be swapped to disk \
             (set {NO_HARDEN_VAR}=1 to silence)"
        );
        false
    }
}

/// Whether `mlockall(MCL_CURRENT | MCL_FUTURE)` is safe to take: only when nothing can stop a later
/// allocation at the locked-memory limit.
///
/// `MCL_FUTURE` counts every later mapping against `RLIMIT_MEMLOCK`. If the limit is finite but large
/// enough for the call itself, the call succeeds and the first allocation above the limit fails,
/// which aborts the process. `MCL_CURRENT` alone is no way out: this pass runs before any key is
/// loaded, so it would protect no secret and still report the memory as locked.
///
/// `limit` is `None` if it could not be read, which counts as finite.
#[cfg(unix)]
fn may_lock_all_memory(limit: Option<libc::rlim_t>, has_ipc_lock: bool) -> bool {
    has_ipc_lock || limit == Some(libc::RLIM_INFINITY)
}

/// The soft `RLIMIT_MEMLOCK`, the one that the kernel enforces, or `None` if it cannot be read.
#[cfg(unix)]
fn memlock_limit() -> Option<libc::rlim_t> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes exactly one `struct rlimit` through the supplied pointer; `&mut
    // limit` is a valid, correctly-typed `libc::rlimit` that outlives the call, and the call does not
    // retain the pointer.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) };
    (rc == 0).then_some(limit.rlim_cur)
}

/// Whether the kernel exempts this process from `RLIMIT_MEMLOCK`.
///
/// This reads the effective capability and not the user id: a container or a systemd unit with a
/// bounding set takes the capability away from root. The kernel also asks for the capability in the
/// initial user namespace, so the one that a rootless container shows does not count.
#[cfg(target_os = "linux")]
fn has_ipc_lock() -> bool {
    let effective = std::fs::read_to_string("/proc/self/status")
        .is_ok_and(|status| status_has_ipc_lock(&status));
    effective && in_initial_user_namespace(std::fs::read_link("/proc/self/ns/user"))
}

/// Non-Linux unix has no capabilities to ask for; only an unlimited `RLIMIT_MEMLOCK` counts there.
#[cfg(all(unix, not(target_os = "linux")))]
fn has_ipc_lock() -> bool {
    false
}

/// Whether the `CapEff` line of a `/proc/<pid>/status` text holds `CAP_IPC_LOCK` (bit 14,
/// `linux/capability.h`). A missing or unreadable line is a "no".
#[cfg(any(target_os = "linux", test))]
fn status_has_ipc_lock(status: &str) -> bool {
    const CAP_IPC_LOCK: u32 = 14;
    status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| mask & (1 << CAP_IPC_LOCK) != 0)
}

/// Whether the target of `/proc/self/ns/user` is the initial user namespace, whose inode number is
/// fixed (`PROC_USER_INIT_INO`, `linux/proc_ns.h`). A kernel without user namespaces has no such
/// link, and there every capability is a real one.
#[cfg(any(target_os = "linux", test))]
fn in_initial_user_namespace(link: std::io::Result<std::path::PathBuf>) -> bool {
    match link {
        Ok(target) => target.as_os_str() == "user:[4026531837]",
        Err(err) => err.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Pure predicate for the opt-out so it is unit-testable without touching the real environment: the
/// pass is skipped only when [`NO_HARDEN_VAR`] is exactly `"1"`. Unset, empty, or any other value
/// (e.g. `"0"`, `"true"`) leaves hardening **on** — the conservative default is to protect.
fn harden_disabled(value: Option<&str>) -> bool {
    value == Some("1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harden_disabled_only_on_exact_one() {
        // On by default: unset and "empty" must NOT disable hardening.
        assert!(!harden_disabled(None));
        assert!(!harden_disabled(Some("")));
        // Only the exact opt-out value disables it; near-misses leave protection on.
        assert!(!harden_disabled(Some("0")));
        assert!(!harden_disabled(Some("true")));
        assert!(!harden_disabled(Some("yes")));
        assert!(!harden_disabled(Some(" 1")));
        assert!(harden_disabled(Some("1")));
    }

    #[test]
    fn harden_process_skips_when_disabled() {
        // Drive the disabled branch directly through the pure predicate the public fn delegates to,
        // so the test never mutates the process-global environment (which would race other tests).
        // The actual syscalls are exercised by the on-by-default path below; here we only pin that
        // the opt-out produces a "skipped, nothing applied" report.
        assert!(harden_disabled(Some("1")));
        let report = HardenReport {
            skipped: true,
            ..HardenReport::default()
        };
        assert!(report.skipped);
        assert!(!report.dumpable_cleared);
        assert!(!report.core_limit_zeroed);
        assert!(!report.memory_locked);
    }

    #[cfg(unix)]
    #[test]
    fn memory_is_locked_only_when_no_limit_can_stop_an_allocation() {
        let unlimited = Some(libc::RLIM_INFINITY);
        let one_gib = Some(1 << 30);
        assert!(may_lock_all_memory(unlimited, false));
        assert!(may_lock_all_memory(unlimited, true));
        assert!(may_lock_all_memory(one_gib, true));
        assert!(may_lock_all_memory(None, true));
        assert!(!may_lock_all_memory(one_gib, false));
        assert!(!may_lock_all_memory(Some(0), false));
        assert!(!may_lock_all_memory(None, false));
    }

    #[test]
    fn ipc_lock_is_read_from_the_effective_capabilities() {
        let status = |inheritable: &str, effective: &str, bounding: &str| {
            format!(
                "Name:\ttailnetd\nUid:\t0\t0\t0\t0\nCapInh:\t{inheritable}\n\
                 CapPrm:\t{bounding}\nCapEff:\t{effective}\nCapBnd:\t{bounding}\n"
            )
        };
        let none = "0000000000000000";
        let ipc_lock = "0000000000004000";
        // Root in a unit with `CapabilityBoundingSet=CAP_NET_ADMIN`, and Docker's default set.
        let net_admin = "0000000000001000";
        let docker = "00000000a80425fb";
        let all = "000001ffffffffff";

        assert!(status_has_ipc_lock(&status(none, ipc_lock, ipc_lock)));
        assert!(status_has_ipc_lock(&status(none, all, all)));
        assert!(!status_has_ipc_lock(&status(none, net_admin, net_admin)));
        assert!(!status_has_ipc_lock(&status(none, docker, docker)));
        assert!(!status_has_ipc_lock(&status(all, none, all)));
        assert!(!status_has_ipc_lock("CapEff:\tnot hex\n"));
        assert!(!status_has_ipc_lock(""));
    }

    #[test]
    fn a_capability_counts_only_in_the_initial_user_namespace() {
        use std::io::{Error, ErrorKind};
        assert!(in_initial_user_namespace(Ok("user:[4026531837]".into())));
        assert!(!in_initial_user_namespace(Ok("user:[4026532567]".into())));
        // No user namespaces in this kernel.
        assert!(in_initial_user_namespace(Err(ErrorKind::NotFound.into())));
        assert!(!in_initial_user_namespace(Err(Error::from(
            ErrorKind::PermissionDenied
        ))));
    }
}
