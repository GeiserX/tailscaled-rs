//! Go v1.106.0 cmd/tailscale/cli/netcheck.go:52-58,140-156. Only a nonzero
//! duration requests another report. Exercise the CLI against a local stub.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use tailscaled_rs::localapi::{NetcheckReport, Response};

/// Answer once, then refuse the next request so even a repeating command exits.
fn netcheck(name: &str, args: &[&str]) -> Output {
    netcheck_asking(name, args, r#"{"cmd":"netcheck"}"#)
}

/// The same, for a command that sends `request`.
fn netcheck_asking(name: &str, args: &[&str], request: &str) -> Output {
    let path = std::env::temp_dir().join(format!("tnet-nc-{}-{name}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&path)
        .args(["netcheck", "--format=json-line"])
        .args(args)
        .env_remove("TS_DEBUG_NETCHECK_UDP_BIND")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut first = true;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&path);
            panic!("netcheck hung for {args:?}");
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                assert_eq!(line.trim_end(), request);
                let reply = if first {
                    first = false;
                    Response::Netcheck(Box::new(NetcheckReport {
                        now: "2026-12-01T10:00:00Z".into(),
                        ..Default::default()
                    }))
                } else {
                    Response::Error {
                        message: "second request".into(),
                    }
                };
                writeln!(stream, "{}", serde_json::to_string(&reply).unwrap()).unwrap();
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("accept: {e}"),
        }
    }
    std::fs::remove_file(path).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn netcheck_omitted_or_zero_prints_once() {
    for args in [&[][..], &["--every=0"], &["--every", "0s"]] {
        let out = netcheck("once", args);
        assert!(out.status.success(), "{args:?}: {out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout).lines().count(), 1);
    }
}

#[test]
fn netcheck_nonzero_duration_requests_another_report() {
    let out = netcheck("repeat", &["--every=500ms"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("second request"));
    assert_eq!(String::from_utf8_lossy(&out.stdout).lines().count(), 1);
}

/// Go `createNetcheckBindString`, `cmd/tailscale/cli/netcheck.go:288-322`.
#[test]
fn the_bind_flags_reach_the_daemon() {
    for (args, bind) in [
        (
            &["--bind-address=127.0.0.1"][..],
            r#""bind_address":"127.0.0.1","bind_port":0"#,
        ),
        (&["--bind-port", "4000"], r#""bind_port":4000"#),
        (
            &["--bind-address=::1", "--bind-port=1"],
            r#""bind_address":"::1","bind_port":1"#,
        ),
    ] {
        let request = format!(r#"{{"cmd":"netcheck",{bind}}}"#);
        let out = netcheck_asking("bind", args, &request);
        assert!(out.status.success(), "{args:?}: {out:?}");
    }
    for (arg, text) in [
        ("--bind-address=", r#"invalid bind address: """#),
        ("--bind-address=host", r#"invalid bind address: "host""#),
        ("--bind-port=65536", "invalid bind port number: 65536"),
        ("--bind-port=-1", "invalid bind port number: -1"),
    ] {
        let out = netcheck("bad-bind", &[arg]);
        assert_eq!(out.status.code(), Some(1), "{arg}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(text),
            "{arg}: {out:?}"
        );
    }
}
