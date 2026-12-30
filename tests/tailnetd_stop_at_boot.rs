//! A signal to stop that comes while `tailnetd` still starts its node at boot. It ends the daemon in
//! order: by default the signal would kill it, and leave on the host what the start has put there.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tailscaled_rs::prefs::Prefs;

/// Stop `tailnetd` with `signal` while its start waits: it reads the serve config from a pipe. With `goes_on`
/// the pipe gets one after the signal, and without it the start hangs. How the daemon ended, and its log.
fn stop_during_the_start(
    signal: &str,
    goes_on: bool,
) -> (std::process::ExitStatus, Duration, String) {
    let dir = std::env::temp_dir().join(format!(
        "tailnetd-boot-{signal}-{goes_on}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let prefs = Prefs {
        want_running: true,
        control_url: Some("http://127.0.0.1:9".to_string()),
        ..Default::default()
    };
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(prefs.save(&dir.join("prefs.json")))
        .unwrap();
    let pipe = dir.join("serve-config.json");
    assert!(
        Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    let (log, socket) = (dir.join("log"), dir.join("s"));
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_tailnetd"))
        .arg("--statedir")
        .arg(&dir)
        .arg("--socket")
        .arg(&socket)
        .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
        .stdout(std::fs::File::create(&log).unwrap())
        .stderr(Stdio::null())
        .spawn()
        .expect("start tailnetd");

    // Without a reader this open fails, so it works as soon as the start is at the pipe.
    let deadline = Instant::now() + Duration::from_secs(30);
    let open = || {
        std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&pipe)
    };
    let mut writer = loop {
        match open() {
            Ok(writer) => break Some(writer),
            Err(_) if Instant::now() > deadline => break None,
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    let begun = Instant::now();
    let sent = Command::new("kill")
        .args([&format!("-{signal}"), &daemon.id().to_string()])
        .status();
    let received =
        |log: &std::path::Path| std::fs::read_to_string(log).unwrap().contains(" received");
    while goes_on && !received(&log) && begun.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(20));
    }
    if goes_on && let Some(mut pipe) = writer.take() {
        pipe.write_all(b"{}").unwrap();
    }
    let exit = loop {
        if let Some(exit) = daemon.try_wait().unwrap() {
            break Some(exit);
        }
        if begun.elapsed() > Duration::from_secs(30) {
            let _ = daemon.kill();
            let _ = daemon.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let took = begun.elapsed();
    let said = std::fs::read_to_string(&log).unwrap();
    let served = socket.exists();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        goes_on || writer.is_some(),
        "the start does not read the serve config: {said}"
    );
    assert!(sent.unwrap().success());
    assert!(!served, "the start was done already: {said}");
    (exit.expect("tailnetd does not stop"), took, said)
}

#[test]
fn a_signal_during_the_start_at_boot_ends_the_daemon_in_order() {
    std::thread::scope(|s| {
        for signal in ["TERM", "INT"] {
            s.spawn(move || {
                let (exit, took, said) = stop_during_the_start(signal, false);
                assert!(exit.success(), "SIG{signal}: {exit}: {said}");
                assert!(said.contains(&format!("SIG{signal} received")), "{said}");
                assert!(said.contains("dropping it"), "{said}");
                // 2 seconds for the start, and 5 for the read that cannot be cut off.
                assert!(took < Duration::from_secs(15), "SIG{signal}: {took:?}");
            });
        }
        // This start is done after the signal, so there is a node to stop.
        s.spawn(|| {
            let (exit, _, said) = stop_during_the_start("TERM", true);
            assert!(exit.success(), "{exit}: {said}");
            let at = |what| {
                said.find(what)
                    .unwrap_or_else(|| panic!("no {what:?}: {said}"))
            };
            assert!(at("SIGTERM received") < at("device installed"), "{said}");
            assert!(at("device installed") < at("device torn down"), "{said}");
        });
    });
}
