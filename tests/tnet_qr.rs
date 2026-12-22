//! Go v1.106.0 parity: `up`/`login` `--qr` and `--qr-format`, and the `QR` field of `up --json`
//! (`cmd/tailscale/cli/up.go:98-101,790-815`).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const URL: &str = "https://login.tailscale.com/a/abc123";
/// What Go's QR library prints for [`URL`].
const GO_SMALL: &str = include_str!("data/qr-small.txt");
const GO_LARGE: &str = include_str!("data/qr-large.txt");

/// Run `tnet` against a stub daemon whose node waits for a login at [`URL`].
fn tnet(args: &[&str]) -> Output {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("tnet-qr-{}-{id}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = BufReader::new(stream.unwrap());
            let mut line = String::new();
            while stream.read_line(&mut line).unwrap_or(0) > 0 {
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let reply = if req["cmd"] == "status" {
                    format!(r#"{{"kind":"status","state":"NeedsLogin","auth_url":"{URL}"}}"#)
                } else {
                    r#"{"kind":"ok","message":"done"}"#.to_string()
                };
                writeln!(stream.get_mut(), "{reply}").unwrap();
                line.clear();
            }
        }
    });
    let out = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&path)
        .args(args)
        .env_remove("TS_AUTH_KEY")
        .env_remove("SSH_CLIENT")
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    out
}

#[test]
fn up_and_login_print_gos_qr_code_on_stderr() {
    let ascii = GO_LARGE.replace('█', "#");
    for (args, want) in [
        (&["up", "--qr", "--qr-format=small"][..], GO_SMALL),
        (&["up", "--qr=true", "--qr-format", "large"], GO_LARGE),
        (&["login", "--qr", "--qr-format=ascii"], &ascii),
        (&["up"], ""),
        (&["up", "--qr=false"], ""),
        (&["login", "--qr-format=small"], ""),
    ] {
        let out = tnet(args);
        assert!(out.status.success(), "{args:?}: {out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), want, "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(URL),
            "{args:?}"
        );
    }
}

/// Go checks the format only when it draws the code, and logs the error (`up.go:809-814`).
#[test]
fn an_unknown_format_is_reported_and_the_login_goes_on() {
    let out = tnet(&["up", "--qr", "--qr-format=huge"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "unknown QR code format: \"huge\"\n"
    );
}

#[test]
fn up_json_carries_the_qr_code_without_the_flag() {
    for args in [&["up", "--json"][..], &["up", "--json", "--qr"]] {
        let out = tnet(args);
        assert!(out.status.success(), "{out:?}");
        assert!(out.stderr.is_empty(), "{out:?}");
        let mut objects =
            serde_json::Deserializer::from_slice(&out.stdout).into_iter::<serde_json::Value>();
        let first = objects.next().unwrap().unwrap();
        assert_eq!(first["AuthURL"], URL);
        assert!(
            first["QR"]
                .as_str()
                .is_some_and(|qr| qr.starts_with("data:image/png;base64,")),
            "{first}"
        );
    }
}
