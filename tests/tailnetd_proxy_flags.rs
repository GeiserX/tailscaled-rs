//! `tailnetd --socks5-server` and `--outbound-http-proxy-listen` must each open the proxy they name,
//! at the address they name. The node does not have to be up for that.

#![cfg(unix)]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// A running `tailnetd` with its state folder. Both are gone at the end of the test.
struct Daemon {
    child: Child,
    dir: std::path::PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Daemon {
    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }

    /// Wait until the daemon says that its proxies listen on `ports`. `false`: it ended because a port
    /// was taken. Without those lines, a port can be of another program. With both of them, the
    /// daemon has no more ports to open, so it does not end.
    fn listens(&mut self, ports: [(&str, u16); 2]) -> bool {
        // A busy machine can need many seconds.
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let ended = self.child.try_wait().unwrap();
            let log = self.log();
            if let Some(status) = ended {
                assert!(
                    log.contains("binding "),
                    "tailnetd ended ({status}):\n{log}"
                );
                return false;
            }
            let missing = ports.iter().find(|(proxy, port)| {
                let (says, at) = (format!("{proxy} listening"), format!("127.0.0.1:{port}"));
                !log.lines().any(|l| l.contains(&says) && l.contains(&at))
            });
            let Some((proxy, port)) = missing else {
                return true;
            };
            assert!(Instant::now() < deadline, "no {proxy} on {port}:\n{log}");
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

fn connect(port: u16) -> TcpStream {
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    stream
}

fn start(attempt: u32, socks: &str, http: &str) -> Daemon {
    let name = format!("tnd-proxy-{}-{attempt}", std::process::id());
    let dir = std::env::temp_dir().join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = std::fs::File::create(dir.join("log")).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_tailnetd"))
        .arg("--statedir")
        .arg(&dir)
        .arg("--socket")
        .arg(dir.join("sock"))
        .args(["--syspolicy-file", ""])
        .args(["--socks5-server", socks])
        .args(["--outbound-http-proxy-listen", http])
        .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
        .env("TAILNETD_LOG", "info")
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    Daemon { child, dir }
}

#[test]
fn each_proxy_flag_opens_its_own_proxy() {
    for attempt in 0..10 {
        // Two ports that are free now. Another program can take one before the daemon does; then the
        // daemon ends, and the next attempt uses other ports.
        let free = [(); 2].map(|()| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
        let [socks, http] = free.map(|l| l.local_addr().unwrap().port());
        // One flag takes a whole address, the other only a port.
        let mut daemon = start(attempt, &format!("127.0.0.1:{socks}"), &http.to_string());

        if !daemon.listens([("SOCKS5 proxy", socks), ("outbound HTTP proxy", http)]) {
            continue;
        }

        assert!(
            !daemon.log().contains("has no password"),
            "{}",
            daemon.log()
        );

        let mut stream = connect(socks);
        // SOCKS5 with one method, "no authentication"; the proxy picks it (RFC 1928, section 3).
        stream.write_all(&[5, 1, 0]).unwrap();
        let mut answer = [0xff; 2];
        let read = stream.read_exact(&mut answer);
        assert!(read.is_ok(), "--socks5-server: {read:?}\n{}", daemon.log());
        assert_eq!(answer, [5, 0], "--socks5-server");

        let mut stream = connect(http);
        // The node is not up, so the HTTP proxy cannot send the request on, and says so.
        stream
            .write_all(
                b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        let mut answer = String::new();
        let read = stream.read_to_string(&mut answer);
        assert!(
            answer.starts_with("HTTP/1.1 502 ") && answer.ends_with("node is not up"),
            "--outbound-http-proxy-listen: {read:?} {answer:?}\n{}",
            daemon.log()
        );
        return;
    }
    panic!("the ports were taken ten times");
}

#[test]
fn a_proxy_that_others_can_reach_is_named_in_a_warning() {
    let mut daemon = start(99, "0.0.0.0:0", "0.0.0.0:0");
    let deadline = Instant::now() + Duration::from_secs(120);
    for flag in ["--socks5-server", "--outbound-http-proxy-listen"] {
        let says = format!("{flag} listens on 0.0.0.0:");
        while !daemon
            .log()
            .lines()
            .any(|l| l.contains("WARN") && l.contains(&says) && l.contains("has no password"))
        {
            let ended = daemon.child.try_wait().unwrap();
            let late = Instant::now() >= deadline;
            assert!(
                ended.is_none() && !late,
                "no warning for {flag}:\n{}",
                daemon.log()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}
