//! Go v1.106.0 parity: `debug capture [-o FILE]` (`cmd/tailscale/cli/debug-capture.go:43-83`).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const ACK: &[u8] = b"{\"kind\":\"ok\",\"message\":\"capturing\"}\n";
/// Not text, and with newlines and NULs in it, as a pcap has.
const PCAP: &[u8] = b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\n\x00\xffpacket\n\x00tail";

/// A scratch directory, removed at the end of the test.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("tnet-cap-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run `tnet debug capture <args>` in `dir`, against a daemon that answers the stream request with
/// `parts`, one write each, and then hangs up.
fn capture(dir: &Dir, args: &[&str], parts: &'static [&'static [u8]]) -> Output {
    let socket = dir.0.join("sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let daemon = std::thread::spawn(move || {
        let mut stream = BufReader::new(listener.accept().unwrap().0);
        let mut line = String::new();
        stream.read_line(&mut line).unwrap();
        assert_eq!(line, "{\"cmd\":\"debug_capture_stream\"}\n");
        for part in parts {
            stream.get_mut().write_all(part).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    });
    // An open umask, so that a created file shows the mode it was asked for.
    let out = Command::new("/bin/sh")
        .args(["-c", "umask 0; exec \"$@\"", "sh"])
        .arg(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&socket)
        .args(["debug", "capture"])
        .args(args)
        .current_dir(&dir.0)
        .env("PATH", &dir.0)
        .env("TMPDIR", &dir.0)
        .output()
        .unwrap();
    // A client that never sent the request leaves the daemon thread waiting; say what it said.
    assert!(
        daemon.is_finished() || out.status.code() != Some(2),
        "{out:?}"
    );
    daemon.join().unwrap();
    out
}

#[test]
fn dash_o_writes_the_stream_to_the_callers_file() {
    let dir = Dir::new();
    std::fs::write(dir.0.join("out.pcap"), vec![b'x'; 4096]).unwrap();
    let out = capture(&dir, &["-o", "out.pcap"], &[ACK, PCAP, PCAP]);
    assert!(out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert_eq!(out.stderr, b"Press Ctrl-C to stop the capture.\n");
    // Truncated first, as Go opens it.
    assert_eq!(
        std::fs::read(dir.0.join("out.pcap")).unwrap(),
        [PCAP, PCAP].concat()
    );
}

/// Go creates the file with mode 0644 (`debug-capture.go:73`), whatever the umask allows.
#[test]
fn a_new_file_is_not_group_or_world_writable() {
    let dir = Dir::new();
    let out = capture(&dir, &["-o", "new.pcap"], &[ACK, PCAP]);
    assert!(out.status.success(), "{out:?}");
    let mode = std::fs::metadata(dir.0.join("new.pcap"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o644, "{mode:o}");
}

#[test]
fn dash_o_dash_writes_the_stream_to_stdout() {
    let dir = Dir::new();
    let out = capture(&dir, &["-o", "-"], &[ACK, PCAP]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, PCAP);
    assert_eq!(out.stderr, b"Press Ctrl-C to stop the capture.\n");
}

/// Go opens the file only after the daemon has answered, so a refusal leaves it alone.
#[test]
fn a_refused_capture_leaves_the_file_alone() {
    let dir = Dir::new();
    std::fs::write(dir.0.join("out.pcap"), "keep").unwrap();
    let out = capture(
        &dir,
        &["-o", "out.pcap"],
        &[b"{\"kind\":\"error\",\"message\":\"node is not up\"}\n"],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(out.stderr, b"error: node is not up\n");
    assert_eq!(std::fs::read(dir.0.join("out.pcap")).unwrap(), b"keep");
}

/// Without `-o`, Wireshark reads the stream with the dissector loaded.
#[test]
fn without_dash_o_wireshark_gets_the_stream() {
    let dir = Dir::new();
    let fake = dir.0.join("wireshark");
    std::fs::write(
        &fake,
        "#!/bin/sh\necho \"$1 $3 $4 $5\"\n/bin/cat \"${2#lua_script:}\" > script.lua\n\
         /bin/ls -l \"${2#lua_script:}\" > mode.txt\n\
         /bin/cat > stdin.pcap\nexit 3\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();

    let out = capture(&dir, &[], &[ACK, PCAP]);
    assert_eq!(out.stdout, b"-X -k -i -\n", "{out:?}");
    assert_eq!(std::fs::read(dir.0.join("stdin.pcap")).unwrap(), PCAP);
    let script = std::fs::read_to_string(dir.0.join("script.lua")).unwrap();
    assert!(script.contains("Proto(\"tsdebug\""), "{script}");
    // Nobody else may write to a script that Wireshark runs, whatever the umask allows.
    let mode = std::fs::read_to_string(dir.0.join("mode.txt")).unwrap();
    assert!(mode.starts_with("-rw-------"), "{mode}");
    // Wireshark's failure is ours, and the script is gone.
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let left: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with("ts-dissector"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// A Wireshark that is closed while packets still come must not end `tnet` before it has cleaned up.
#[test]
fn closing_wireshark_is_not_the_end_of_tnet() {
    let dir = Dir::new();
    let fake = dir.0.join("wireshark");
    std::fs::write(&fake, "#!/bin/sh\nexec 0<&-\n/bin/sleep 2\nexit 3\n").unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();

    // About a second of packets, so most of them meet the closed pipe.
    const PARTS: &[&[u8]] = &{
        let mut parts = [PCAP; 20];
        parts[0] = ACK;
        parts
    };
    let out = capture(&dir, &[], PARTS);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("wireshark: exit status: 3"), "{out:?}");
    let script = |e: std::io::Result<std::fs::DirEntry>| {
        let name = e.unwrap().file_name();
        name.to_string_lossy().starts_with("ts-dissector")
    };
    assert!(!std::fs::read_dir(&dir.0).unwrap().any(script));
}
