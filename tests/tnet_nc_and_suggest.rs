//! `tnet nc` and `tnet exit-node suggest --force-probe`, against a daemon that the test plays.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const RUNNING: &str = r#"{"kind":"status","state":"Running"}"#;
const ACK: &str = r#"{"kind":"ok","message":"connected"}"#;

/// The socket of a daemon that gives each connection to `serve`, with its request line.
fn daemon(
    name: &str,
    connections: usize,
    serve: impl Fn(usize, String, BufReader<UnixStream>) + Send + 'static,
) -> (PathBuf, JoinHandle<()>) {
    let socket = std::env::temp_dir().join(format!("tnet-{name}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).unwrap();
    let thread = std::thread::spawn(move || {
        for n in 0..connections {
            let mut stream = BufReader::new(listener.accept().unwrap().0);
            let mut line = String::new();
            stream.read_line(&mut line).unwrap();
            serve(n, line, stream);
        }
    });
    (socket, thread)
}

fn say(stream: &mut BufReader<UnixStream>, line: &str) {
    writeln!(stream.get_mut(), "{line}").unwrap();
}

fn tnet(socket: &PathBuf, args: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(socket)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// The output of `child`, which must end by itself while its stdin stays open.
fn ends(mut child: Child) -> Output {
    let stdin = child.stdin.take();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(20) {
            child.kill().unwrap();
            panic!("tnet still runs: {:?}", child.wait_with_output().unwrap());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(stdin);
    child.wait_with_output().unwrap()
}

#[test]
fn nc_ends_when_the_peer_closes() {
    let (socket, daemon) = daemon("nc-close", 2, |n, line, mut stream| {
        if n == 0 {
            assert_eq!(line, "{\"cmd\":\"status\",\"peers\":false}\n");
            return say(&mut stream, RUNNING);
        }
        assert!(line.contains("\"nc\""), "{line}");
        say(&mut stream, ACK);
        stream.get_mut().write_all(b"bye\n").unwrap();
    });
    let out = ends(tnet(&socket, &["nc", "peer", "22"]));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"bye\n");
    daemon.join().unwrap();
}

#[test]
fn nc_prints_the_answer_that_comes_after_the_end_of_stdin() {
    let (socket, daemon) = daemon("nc-half", 2, |n, _, mut stream| {
        if n == 0 {
            return say(&mut stream, RUNNING);
        }
        say(&mut stream, ACK);
        let mut question = String::new();
        stream.read_to_string(&mut question).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        write!(stream.get_mut(), "you said {question}").unwrap();
    });
    let mut child = tnet(&socket, &["nc", "peer", "22"]);
    child.stdin.take().unwrap().write_all(b"hello").unwrap();
    let out = ends(child);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"you said hello");
    daemon.join().unwrap();
}

#[test]
fn nc_says_that_the_node_is_stopped_and_keeps_stdout_clean() {
    let (socket, daemon) = daemon("nc-stopped", 1, |_, _, mut stream| {
        say(&mut stream, r#"{"kind":"status","state":"Stopped"}"#);
    });
    let out = ends(tnet(&socket, &["nc", "peer", "22"]));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(out.stderr, b"Tailscale is stopped.\n");
    assert!(out.stdout.is_empty(), "{out:?}");
    daemon.join().unwrap();
}

#[test]
fn force_probe_probes_before_it_suggests() {
    let (socket, daemon) = daemon("suggest", 2, |n, line, mut stream| {
        if n == 0 {
            assert!(
                line.contains("\"route_check\"") && line.contains("\"probe\":true"),
                "{line}"
            );
            return say(&mut stream, r#"{"kind":"route_check"}"#);
        }
        assert!(line.contains("\"suggest_exit_node\""), "{line}");
        let found = r#"{"kind":"exit_node_suggestion","suggestion":{"id":"n1","name":"exit-1"}}"#;
        say(&mut stream, found);
    });
    let out = ends(tnet(&socket, &["exit-node", "suggest", "--force-probe"]));
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("Suggested exit node: exit-1\n"));
    daemon.join().unwrap();
}

/// A failed probe is an error, as in Go, and not a suggestion from an old report.
#[test]
fn force_probe_reports_a_failed_probe() {
    let (socket, daemon) = daemon("suggest-err", 1, |_, _, mut stream| {
        say(
            &mut stream,
            r#"{"kind":"error","message":"node is not up"}"#,
        );
    });
    let out = ends(tnet(&socket, &["exit-node", "suggest", "--force-probe"]));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("suggest exit node: node is not up"));
    daemon.join().unwrap();
}
