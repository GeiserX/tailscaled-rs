//! What `tnet routecheck`, `tnet debug control-knobs` and `tnet debug derp-map` ask the daemon, and
//! what they print, against a stub daemon. Go v1.106.0 `cmd/tailscale/cli/routecheck.go:33-69` and
//! `debug.go:734-745,1488-1500`.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::process::{Command, Output};

/// Run `tnet` against a daemon that answers one request with `reply`. Returns the request too, or
/// `None` when `tnet` ended without one.
fn tnet(name: &str, args: &[&str], reply: &str) -> (Output, Option<serde_json::Value>) {
    let path = std::env::temp_dir().join(format!("tnet-rck-{}-{name}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let reply = reply.to_string();
    let daemon = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        if line.is_empty() {
            return None;
        }
        writeln!(stream, "{reply}").unwrap();
        Some(serde_json::from_str(&line).unwrap())
    });
    let mut command = Command::new(env!("CARGO_BIN_EXE_tnet"));
    let out = command.arg("--socket").arg(&path).args(args).output();
    // Ends the daemon when `tnet` did not connect.
    drop(std::os::unix::net::UnixStream::connect(&path));
    let request = daemon.join().unwrap();
    std::fs::remove_file(path).unwrap();
    (out.unwrap(), request)
}

#[test]
fn routecheck_passes_its_flags_on() {
    let router = |n: u8| {
        serde_json::json!({
            "id": n, "name": format!("r{n}.example.ts.net."), "addr": format!("100.64.0.{n}"),
            "routes": ["10.1.0.0/16"],
        })
    };
    let reply = serde_json::json!({
        "kind": "route_check",
        "report": {"done": "2026-12-01T10:00:00Z", "reachable": [router(1), router(2)]},
    })
    .to_string();
    for (args, probe, json) in [
        (&["routecheck"][..], false, false),
        (&["routecheck", "--probe"], true, false),
        (&["routecheck", "--json"], false, true),
        (&["routecheck", "--probe", "--format=json"], true, true),
    ] {
        let (out, request) = tnet("route", args, &reply);
        assert!(out.status.success(), "{args:?}: {out:?}");
        let request = request.unwrap();
        assert_eq!(request["cmd"], "route_check", "{args:?}");
        let asked = request.get("probe").and_then(serde_json::Value::as_bool);
        assert_eq!(asked.unwrap_or(false), probe, "{args:?}");
        let printed = serde_json::from_slice::<serde_json::Value>(&out.stdout);
        assert_eq!(printed.is_ok(), json, "{args:?}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("r1.example.ts.net"),
            "{args:?}: {out:?}"
        );
    }
}

#[test]
fn control_knobs_prints_the_answer_and_takes_no_arguments() {
    let reply = r#"{"kind":"control_knobs","knobs":{"SilentDisco":true,"OneCGNAT":null}}"#;
    let (out, request) = tnet("knobs", &["debug", "control-knobs"], reply);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(request.unwrap()["cmd"], "debug_control_knobs");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "{\n  \"OneCGNAT\": null,\n  \"SilentDisco\": true\n}\n"
    );
    let (out, request) = tnet("knobs-args", &["debug", "control-knobs", "x"], reply);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(request, None);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unexpected arguments"),
        "{out:?}"
    );
}

/// Before the first network map the daemon has no DERP map (Go `cmd/tailscale/cli/debug.go:734-745`).
#[test]
fn derp_map_without_a_map_prints_gos_empty_one() {
    let reply = r#"{"kind":"derp_map","derp_map":null}"#;
    let (out, request) = tnet("derp-map", &["debug", "derp-map"], reply);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(request.unwrap()["cmd"], "derp_map");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "{\n\t\"Regions\": null\n}\n"
    );
}
