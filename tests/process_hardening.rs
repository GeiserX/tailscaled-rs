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
        use rustix::process::{Resource, getrlimit, setrlimit};
        const LIMIT: u64 = 1 << 30;
        let mut limit = getrlimit(Resource::Memlock);
        limit.current = Some(limit.maximum.map_or(LIMIT, |max| max.min(LIMIT)));
        setrlimit(Resource::Memlock, limit).unwrap();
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

    // Ask the system, not only the report.
    #[cfg(unix)]
    {
        assert!(report.core_limit_zeroed);
        let core = rustix::process::getrlimit(rustix::process::Resource::Core);
        assert_eq!((core.current, core.maximum), (Some(0), Some(0)));
        assert_eq!(report.dumpable_cleared, cfg!(target_os = "linux"));
    }
    #[cfg(target_os = "linux")]
    assert_eq!(
        rustix::process::dumpable_behavior().unwrap(),
        rustix::process::DumpableBehavior::NotDumpable
    );

    // More than the limit. If the memory is locked and the process is not exempt, this aborts. The
    // kernel checks the limit when it reserves the memory, so nothing has to be written to it.
    let above_the_limit = vec![0_u8; 1200 << 20];
    assert_eq!(std::hint::black_box(&above_the_limit).last(), Some(&0));
}

/// The opt-out is read from the environment, so this runs the test above in a process that has it.
#[test]
fn the_opt_out_skips_the_pass() {
    let test = "harden_process_is_best_effort_and_survives_a_memory_limit";
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test])
        .env(NO_HARDEN_VAR, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{out:?}"
    );
}

/// macOS can lock no memory, so a warning at each start asked for something that nobody can do. Its
/// advice, the opt-out, also takes away what does work there.
#[cfg(target_os = "macos")]
#[test]
fn a_start_on_macos_does_not_advise_the_opt_out() {
    use std::io::BufRead as _;
    let dir = std::env::temp_dir().join(format!("tailnetd-harden-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // The daemon reads its environment file over what the test sets, so give it an empty one.
    let env_file = dir.join("env");
    std::fs::write(&env_file, "").unwrap();
    let mut daemon = std::process::Command::new(env!("CARGO_BIN_EXE_tailnetd"))
        .arg("--statedir")
        .arg(&dir)
        .arg("--socket")
        .arg(dir.join("s"))
        .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
        .env("TAILNETD_LOG", "info")
        .env("TS_DEBUG_ENV_FILE", &env_file)
        .env_remove(NO_HARDEN_VAR)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let (sender, lines) = std::sync::mpsc::channel();
    let stdout = std::io::BufReader::new(daemon.stdout.take().unwrap());
    std::thread::spawn(move || {
        stdout
            .lines()
            .map_while(Result::ok)
            .try_for_each(|line| sender.send(line))
    });
    // One deadline for all lines. Without the line, the test fails below and does not wait for ever.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut log = Vec::new();
    while let Some(left) = deadline.checked_duration_since(std::time::Instant::now())
        && let Ok(line) = lines.recv_timeout(left)
    {
        let last = line.contains("applied best-effort process hardening");
        log.push(line);
        if last {
            break;
        }
    }
    let _ = daemon.kill();
    let _ = daemon.wait();
    std::fs::remove_dir_all(&dir).unwrap();
    let log = log.join("\n");
    assert!(log.contains("applied best-effort"), "{log}");
    assert!(!log.contains(NO_HARDEN_VAR), "{log}");
    assert!(log.contains("macOS cannot lock the memory"), "{log}");
}
