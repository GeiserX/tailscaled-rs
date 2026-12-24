//! `harden_process` changes the whole process, so it has a test binary of its own. In the library's
//! test binary a successful `mlockall` also locked the memory of every other test.

use tailscaled_rs::hardening::{NO_HARDEN_VAR, harden_process};

/// The "never fatal" guarantee: the pass is always `Ok`, also where the system denies a step. Under a
/// finite locked-memory limit it must leave the memory unlocked, or a later allocation above the
/// limit aborts the process.
#[test]
fn harden_process_is_best_effort_and_survives_a_memory_limit() {
    // The kernel checks the soft limit. Lowering it needs no privilege.
    #[cfg(unix)]
    {
        const LIMIT: libc::rlim_t = 1 << 30;
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: both calls get a valid pointer to one initialized `libc::rlimit` and do not keep it.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit), 0);
            limit.rlim_cur = limit.rlim_max.min(LIMIT);
            assert_eq!(libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit), 0);
        }
    }

    let report = harden_process().expect("harden_process is always Ok (best-effort, non-fatal)");
    if std::env::var(NO_HARDEN_VAR).as_deref() == Ok("1") {
        assert!(
            report.skipped,
            "with the opt-out in force the pass must skip"
        );
        return;
    }
    assert!(!report.skipped, "without the opt-out the pass must run");

    // More than the limit. If the memory is locked and the process is not exempt, this aborts. The
    // kernel checks the limit when it reserves the memory, so nothing has to be written to it.
    let above_the_limit = vec![0_u8; 1200 << 20];
    assert_eq!(std::hint::black_box(&above_the_limit).last(), Some(&0));
}
