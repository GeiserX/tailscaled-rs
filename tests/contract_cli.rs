//! What a script or a unit file uses of the two programs, apart from the socket: the command lines and
//! the environment variables. The files in `tests/golden/` hold the names; how to update them:
//! `tests/support/golden.rs`.

#![cfg(unix)]

#[path = "support/golden.rs"]
mod golden;
#[path = "support/source.rs"]
mod source;

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixListener;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value, json};

/// The command lines are private to the binaries, so the tests that compare them are there. This one
/// fails if one of them gets lost when code moves.
#[test]
fn both_binaries_check_their_command_line() {
    let sources = source::sources();
    for binary in ["src/bin/tailnetd", "src/bin/tnet"] {
        let test = "#[cfg(test)]\n#[test]\nfn golden_command_line() {\n    clap_tree::check(";
        let found = sources
            .iter()
            .filter(|s| s.path.starts_with(binary) && s.text.contains(test));
        assert_eq!(
            found.count(),
            1,
            "{binary}: files with `golden_command_line`"
        );
    }
}

/// The environment variables that the code names. One that only the engine reads is not here.
#[test]
fn golden_environment_variables() {
    let mut names = BTreeSet::new();
    for source in source::sources() {
        // Every second part is between two quotes. Escaped quotes and quotes in character literals
        // would shift that, so go line by line and only take what looks like a name.
        for line in source.code.lines() {
            let parts: Vec<&str> = line.split('"').collect();
            for pair in parts.windows(2) {
                let [before, name] = pair else { continue };
                let shouted = !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
                let ours = shouted
                    && (["TS_", "TAILNETD_", "XDG_", "LC_"]
                        .iter()
                        .any(|p| name.starts_with(p))
                        || name.ends_with("_PROXY")
                        || *name == "LANG");
                // The proxy variables also have a name in small letters.
                let proxy = name
                    .strip_suffix("_proxy")
                    .is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_lowercase()));
                let read = ["var(", "var_os("].iter().any(|r| before.ends_with(r));
                if (ours || proxy || read) && !before.ends_with("env!(") {
                    names.insert((*name).to_owned());
                }
            }
        }
    }
    let names: Vec<String> = names.into_iter().collect();
    assert!(names.iter().any(|n| n == "TAILNETD_STATE_DIR"), "{names:?}");
    golden::check("environment.txt", &(names.join("\n") + "\n"));
}

/// Run `tnet` against a daemon that refuses everything. Returns its output and the requests that it
/// sent, without the keys that are `null` and without the reads.
fn tnet(args: &[&str]) -> (Output, Vec<Value>) {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let socket = std::env::temp_dir().join(format!("tnet-cli-{}-{n}", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).expect("bind the stub daemon socket");
    let (seen, requests) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("accept");
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            reader.read_line(&mut line).expect("read the request");
            let mut request: Value = serde_json::from_str(&line).expect("a JSON request");
            let reply = if request["cmd"] == "get_prefs" {
                json!({"kind": "prefs"})
            } else {
                let keys = request.as_object_mut().expect("an object");
                keys.retain(|_, v| !v.is_null());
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
        // `up` puts this key in its request.
        .env_remove("TS_AUTH_KEY")
        .output()
        .expect("run tnet");
    let _ = std::fs::remove_file(&socket);
    (out, requests.try_iter().collect())
}

/// Flags that no other test gives, and the request that each has to become.
#[test]
fn flags_reach_the_request() {
    for (args, want) in [
        (
            &["up", "--tun", "--tun-name", "tun9", "--tun-mtu", "1400"][..],
            json!({"tun": true, "tun_name": "tun9", "tun_mtu": 1400}),
        ),
        (&["up", "--no-ssh"], json!({"ssh": false})),
        (
            &["up", "--no-advertise-exit-node"],
            json!({"advertise_exit_node": false}),
        ),
        (&["up", "--ephemeral"], json!({"ephemeral": true})),
        (&["up", "--no-ephemeral"], json!({"ephemeral": false})),
        (&["set", "--no-ssh"], json!({"ssh": false})),
        (
            &["set", "--no-advertise-exit-node"],
            json!({"advertise_exit_node": false}),
        ),
        (
            &["debug", "capture", "/tmp/a", "--seconds", "7"],
            json!({"cmd": "debug_capture", "path": "/tmp/a", "seconds": 7}),
        ),
    ] {
        let mut whole = json!({"cmd": args[0]});
        if args[0] == "up" {
            whole = json!({"cmd": "up", "reset": false, "force_reauth": false});
        }
        let whole_keys = whole.as_object_mut().expect("an object");
        whole_keys.extend(want.as_object().expect("an object").clone());
        let (out, requests) = tnet(args);
        assert_eq!(requests, [whole], "{args:?}: {out:?}");
    }
}

/// Two flags that no other test gives, and that act without the daemon.
#[test]
fn flags_that_need_no_daemon() {
    for (args, code, stdout, stderr) in [
        (
            &["version", "--upstream"][..],
            1,
            "",
            "fetching latest version not supported in this build\n",
        ),
        (
            &["debug", "resolve", "--net", "ip4", "192.0.2.1"],
            0,
            "192.0.2.1\n",
            "",
        ),
        (
            &["debug", "resolve", "--net", "ip6", "192.0.2.1"],
            1,
            "",
            "Error: address 192.0.2.1: no suitable address found\n",
        ),
    ] {
        let (out, requests) = tnet(args);
        assert_eq!(out.status.code(), Some(code), "{args:?}: {out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), stdout, "{args:?}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), stderr, "{args:?}");
        assert!(requests.is_empty(), "{args:?}: {requests:?}");
    }
}
