//! The Linux router flags of `up` and `set`: `--snat-subnet-routes`, `--stateful-filtering` and
//! `--netfilter-mode` (Go v1.106.0 `cmd/tailscale/cli/up.go:126-134,369-413`, `set.go:115-187,
//! 270-277`). Each test runs the built `tnet` against a stub daemon and looks at the requests, the
//! output and the exit code.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

/// Run `tnet` against a daemon with these stored settings. Returns its output and the requests
/// that change something.
fn tnet(args: &[&str], prefs: Value) -> (Output, Vec<Value>) {
    static UNIQUE: AtomicU64 = AtomicU64::new(0);
    let n = UNIQUE.fetch_add(1, Ordering::Relaxed);
    let socket = std::env::temp_dir().join(format!("tnet-router-{}-{n}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).expect("bind the stub daemon socket");
    let (seen, requests) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("accept");
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            reader.read_line(&mut line).expect("read the request");
            let request: Value = serde_json::from_str(&line).expect("a JSON request");
            let reply = if request["cmd"] == "get_prefs" {
                let mut reply = prefs.clone();
                reply["kind"] = "prefs".into();
                reply
            } else {
                let _ = seen.send(request);
                json!({"kind": "error", "message": "stub"})
            };
            let _ = stream.write_all(format!("{reply}\n").as_bytes());
        }
    });
    let out = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&socket)
        .args(args)
        .output()
        .expect("run tnet");
    let _ = std::fs::remove_file(&socket);
    (out, requests.try_iter().collect())
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[cfg(target_os = "linux")]
#[test]
fn up_and_set_send_only_the_settings_they_name() {
    for cmd in ["up", "set"] {
        for (args, want) in [
            (
                &["--snat-subnet-routes=false"][..],
                json!({"snat_subnet_routes": false}),
            ),
            (
                &["--stateful-filtering", "--netfilter-mode=on"],
                json!({"stateful_filtering": true, "netfilter_mode": "on"}),
            ),
        ] {
            let (out, requests) = tnet(&[&[cmd], args].concat(), json!({}));
            assert_eq!(requests.len(), 1, "{cmd} {args:?}: {}", stderr(&out));
            assert_eq!(requests[0]["cmd"], cmd);
            assert_eq!(requests[0]["linux_netfilter"], want, "{cmd} {args:?}");
            assert!(!stderr(&out).contains("Warning"), "{}", stderr(&out));
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_mode_that_leaves_work_to_the_user_warns() {
    for cmd in ["up", "set"] {
        for (mode, warning) in [
            (
                "nodivert",
                "Warning: netfilter=nodivert; add iptables calls to ts-* chains manually.\n",
            ),
            (
                "off",
                "Warning: netfilter=off; configure iptables yourself.\n",
            ),
        ] {
            let (out, requests) = tnet(&[cmd, "--netfilter-mode", mode], json!({}));
            assert!(stderr(&out).starts_with(warning), "{cmd}: {}", stderr(&out));
            assert_eq!(requests[0]["linux_netfilter"]["netfilter_mode"], mode);
        }
        let (out, requests) = tnet(&[cmd, "--netfilter-mode=maybe"], json!({}));
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(stderr(&out), "invalid value --netfilter-mode=\"maybe\"\n");
        assert!(requests.is_empty(), "nothing is sent");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_exit_node_without_snat_warns() {
    const WARNING: &str = "Warning: --snat-subnet-routes=false is set with --advertise-exit-node; \
                           internet traffic through this exit node may not work as expected\n";
    let exit_node = json!({"advertise_exit_node": true, "snat_subnet_routes": true});
    let no_snat = json!({"advertise_exit_node": false, "snat_subnet_routes": false});
    for (args, prefs, warns) in [
        (&["set", "--snat-subnet-routes=false"][..], &exit_node, true),
        (&["set", "--advertise-exit-node"], &no_snat, true),
        (&["up", "--advertise-exit-node"], &no_snat, true),
        (&["up", "--reset", "--advertise-exit-node"], &no_snat, false),
        (&["set", "--snat-subnet-routes=false"], &no_snat, false),
    ] {
        let (out, requests) = tnet(args, prefs.clone());
        assert_eq!(stderr(&out).contains(WARNING), warns, "{args:?}");
        assert_eq!(requests.len(), 1, "a warning does not stop {args:?}");
    }
}

/// Go registers the flags on Linux only.
#[cfg(not(target_os = "linux"))]
#[test]
fn other_platforms_do_not_have_the_flags() {
    for cmd in ["up", "set"] {
        for (arg, name) in [
            ("--snat-subnet-routes", "snat-subnet-routes"),
            ("--stateful-filtering=false", "stateful-filtering"),
            ("--netfilter-mode=on", "netfilter-mode"),
        ] {
            let (out, requests) = tnet(&[cmd, arg], json!({}));
            assert_eq!(out.status.code(), Some(2), "{cmd} {arg}");
            assert_eq!(
                stderr(&out),
                format!("flag provided but not defined: -{name}\n")
            );
            assert!(requests.is_empty(), "nothing is sent");
        }
    }
}
