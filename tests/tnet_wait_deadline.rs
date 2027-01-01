//! Go v1.106.0 cmd/tailscale/cli/wait.go:69-128 and up.go:827-851 bound the whole
//! readiness wait, including pending status requests and time between attempts.

use std::process::{Command, Output, Stdio};
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::{sleep, timeout};

const RUNNING: &str = r#"{"kind":"status","state":"Running","self_ipv4":"100.64.0.1"}"#;
const TIMEOUT: &str = "timed out waiting for the node to reach Running (waited 1s)";

async fn request(listener: &UnixListener, cmd: &str) -> UnixStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut line = String::new();
    BufReader::new(&mut stream)
        .read_line(&mut line)
        .await
        .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["cmd"], cmd);
    stream
}

/// Wait until `tnet` closes a connection.
async fn closed(mut stream: UnixStream) {
    assert!(stream.read_u8().await.is_err(), "`tnet` sent more");
}

/// Answer an `up`, and give the first status request after that answer.
///
/// After 500 ms without an answer, `tnet` asks for the status, to see if the daemon holds the command back. It drops
/// that early request when it has the answer, so the request must not count as the one that the test is about. With
/// `late`, the answer comes only after the early request.
async fn status_after_up(listener: &UnixListener, late: bool) -> UnixStream {
    let mut up = request(listener, "up").await;
    // It gets no reply, so `tnet` sends no second one.
    let early = if late {
        Some(request(listener, "status").await)
    } else {
        None
    };
    up.write_all(b"{\"kind\":\"ok\",\"message\":\"accepted\"}\n")
        .await
        .unwrap();
    // `tnet` closes this connection when it has read the answer, and then drops the early request.
    closed(up).await;
    if let Some(early) = early {
        closed(early).await;
        return request(listener, "status").await;
    }
    // On a slow machine an early request can come here too. `tnet` has the answer, so it drops that one immediately.
    loop {
        let mut status = request(listener, "status").await;
        let dropped = timeout(Duration::from_millis(200), status.read_u8()).await;
        if dropped.is_err() {
            return status;
        }
    }
}

/// Accept the first status request, then either hold it open or reply after a delay.
/// Leave any further requests unanswered, including a best-effort JSON state lookup.
async fn run(args: &[&str], reply: Option<(u64, &str)>) -> Output {
    serve(args, reply, None, false).await
}

/// [`run`] for an `up` that the daemon answers at once, and for one that it answers after `tnet` has asked for the
/// status.
async fn run_up(args: &[&str], reply: (u64, &str)) -> [(&'static str, Output); 2] {
    let (at_once, late) = tokio::join!(
        serve(args, Some(reply), None, false),
        serve(args, Some(reply), None, true),
    );
    [("at once", at_once), ("late", late)]
}

/// Held while a test starts `tnet`. On macOS, a program that another thread starts at the same moment inherits the
/// new pipes. Then the output of this one ends only when that one does too, which can take 20 seconds.
static START: Mutex<()> = Mutex::new(());

/// Like [`run`], but answer every later status request with `later`. For `late`, see [`status_after_up`].
async fn serve(
    args: &[&str],
    reply: Option<(u64, &str)>,
    later: Option<&str>,
    late: bool,
) -> Output {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("wait-{}-{id}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    let one_at_a_time = START.lock().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&path)
        .args(args)
        .env_remove("TS_AUTH_KEY")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(one_at_a_time);

    // An `up` without a key looks 20 seconds for a login link.
    let finished = timeout(Duration::from_secs(40), async {
        let mut status = if args[0] == "up" {
            status_after_up(&listener, late).await
        } else {
            request(&listener, "status").await
        };
        if let Some((delay_ms, body)) = reply {
            sleep(Duration::from_millis(delay_ms)).await;
            // A client that timed out will already have closed the socket.
            let _ = status.write_all(format!("{body}\n").as_bytes()).await;
        }
        let answer_later = async {
            let Some(body) = later else {
                return std::future::pending::<()>().await;
            };
            loop {
                let mut stream = request(&listener, "status").await;
                let _ = stream.write_all(format!("{body}\n").as_bytes()).await;
            }
        };
        let exited = async {
            while child.try_wait().unwrap().is_none() {
                sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            () = answer_later => {}
            () = exited => {}
        }
    })
    .await;
    if finished.is_err() {
        let _ = child.kill();
    }
    let out = child.wait_with_output().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(
        finished.is_ok(),
        "{args:?} hung on a status request: {out:?}"
    );
    out
}

#[tokio::test]
async fn wait_times_out_while_status_is_silent() {
    let out = run(&["wait", "--timeout=1s"], None).await;
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains(TIMEOUT));
}

#[tokio::test]
async fn wait_rejects_running_after_the_deadline() {
    let out = run(&["wait", "--timeout=1s"], Some((1300, RUNNING))).await;
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains(TIMEOUT));
}

#[tokio::test]
async fn up_timeout_json_does_not_hang_fetching_state() {
    let out = run(&["up", "--authkey=test", "--timeout=1s", "--json"], None).await;
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        json!({"Error": TIMEOUT})
    );
    assert!(out.stderr.is_empty());
}

#[tokio::test]
async fn interactive_up_timeout_covers_auth_url_polling() {
    let out = run(&["up", "--timeout=1s"], None).await;
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(out.stdout, b"ok: accepted\n");
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), TIMEOUT);
}

#[tokio::test]
async fn zero_and_omitted_wait_accept_a_delayed_running_reply() {
    for args in [&["wait"][..], &["wait", "--timeout=0"]] {
        let out = run(args, Some((1300, RUNNING))).await;
        assert!(out.status.success(), "{out:?}");
        assert!(out.stdout.is_empty() && out.stderr.is_empty());
    }
}

#[tokio::test]
async fn wait_does_not_poll_again_when_the_deadline_falls_during_backoff() {
    // Less than one 500 ms retry interval remains. Another request would hang.
    let starting = r#"{"kind":"status","state":"Starting"}"#;
    let out = run(&["wait", "--timeout=1s"], Some((750, starting))).await;
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains(TIMEOUT));
}

#[tokio::test]
async fn up_json_reports_confirmed_running_without_another_reply() {
    let args = ["up", "--authkey=test", "--timeout=3s", "--json"];
    for (when, out) in run_up(&args, (0, RUNNING)).await {
        assert!(out.status.success(), "{when}: {out:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap(),
            json!({"BackendState": "Running"}),
            "{when}"
        );
        assert!(out.stderr.is_empty(), "{when}: {out:?}");
    }
}

#[tokio::test]
async fn up_json_preserves_terminal_error_when_state_lookup_stalls() {
    let failed = r#"{"kind":"status","state":"NeedsLogin","error":"key expired"}"#;
    let args = ["up", "--authkey=test", "--timeout=3s", "--json"];
    for (when, out) in run_up(&args, (0, failed)).await {
        assert_eq!(out.status.code(), Some(1), "{when}: {out:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap(),
            json!({"Error": "node registration failed: key expired"}),
            "{when}"
        );
        assert!(out.stderr.is_empty(), "{when}: {out:?}");
    }
}

#[tokio::test]
async fn up_json_without_timeout_does_not_wait_for_running() {
    let starting = r#"{"kind":"status","state":"Starting"}"#;
    for (when, out) in run_up(&["up", "--authkey=test", "--json"], (0, starting)).await {
        assert!(out.status.success(), "{when}: {out:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap(),
            json!({"BackendState": "Starting"}),
            "{when}"
        );
        assert!(out.stderr.is_empty(), "{when}: {out:?}");
    }
}

#[tokio::test]
async fn up_timeout_json_reports_state_from_a_responsive_daemon() {
    // The wait's deadline is spent, but the daemon still answers the state lookup.
    let starting = r#"{"kind":"status","state":"Starting"}"#;
    let args = ["up", "--authkey=test", "--timeout=1s", "--json"];
    let out = serve(&args, Some((0, starting)), Some(starting), false).await;
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        json!({"BackendState": "Starting", "Error": TIMEOUT})
    );
    assert!(out.stderr.is_empty());
}

/// Go's `up` (v1.106.8 cmd/tailscale/cli/up.go:732-851) returns without an error only for a node that
/// runs. Without `--timeout` this one gives up on the link after 20 seconds, and says what is missing.
#[tokio::test]
async fn up_without_a_link_is_not_a_success() {
    let outcome = async |args: &[&str], state: &str| {
        let wants = state != "Stopped";
        let status = json!({"kind": "status", "state": state, "want_running": wants}).to_string();
        let status = status.as_str();
        serve(args, Some((0, status)), Some(status), false).await
    };
    let up = &["up"][..];
    let up_json = &["up", "--json"][..];
    let (expired, connecting, stopped, approval, expired_json, approval_json) = tokio::join!(
        outcome(up, "NeedsLogin"),
        outcome(up, "Starting"),
        // A `tnet down` during the wait.
        outcome(up, "Stopped"),
        outcome(up, "NeedsMachineAuth"),
        outcome(up_json, "NeedsLogin"),
        outcome(up_json, "NeedsMachineAuth"),
    );
    for (out, state, next) in [
        (expired, "NeedsLogin", "The daemon keeps trying"),
        (connecting, "Starting", "The daemon keeps trying"),
        (stopped, "Stopped", "Run `tnet status` to see why"),
    ] {
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.starts_with("the node is not connected: no login link came")
                && stderr.contains(&format!("(state: {state}). {next}")),
            "{out:?}"
        );
    }
    assert!(approval.status.success(), "{approval:?}");
    let stdout = String::from_utf8_lossy(&approval.stdout);
    assert!(stdout.contains("an admin must approve it"), "{stdout}");

    let object = |out: &Output| serde_json::from_slice::<Value>(&out.stdout).unwrap();
    assert_eq!(expired_json.status.code(), Some(1), "{expired_json:?}");
    let expired = object(&expired_json);
    assert_eq!(expired["BackendState"], "NeedsLogin");
    let error = expired["Error"].as_str().unwrap();
    assert!(error.contains("no login link came"), "{error}");
    assert!(approval_json.status.success(), "{approval_json:?}");
    assert_eq!(
        object(&approval_json),
        json!({"BackendState": "NeedsMachineAuth"})
    );
}

/// The daemon holds an `up` back while the node before it still takes its settings off the host. The command
/// says so, and `--timeout` counts from there.
#[tokio::test]
async fn up_says_that_it_waits_for_the_host_and_counts_that() {
    let warning = tailscaled_rs::ipn::WARN_HOST_CLEANUP;
    let status = format!(r#"{{"kind":"status","state":"Starting","health":["{warning}"]}}"#);
    for (json, answers) in [(false, false), (true, false), (false, true)] {
        let path =
            std::env::temp_dir().join(format!("held-{}-{json}-{answers}.sock", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        let mut tnet = tokio::process::Command::new(env!("CARGO_BIN_EXE_tnet"));
        tnet.arg("--socket").arg(&path);
        tnet.args(["up", "--authkey=test", "--timeout=1s"]);
        if json {
            tnet.arg("--json");
        }
        tnet.stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let tnet = {
            let _one_at_a_time = START.lock().unwrap();
            tnet.spawn().unwrap()
        };
        let mut out = std::pin::pin!(tnet.wait_with_output());
        let daemon = async {
            let mut up = request(&listener, "up").await;
            let mut told = false;
            loop {
                let mut stream = request(&listener, "status").await;
                let body = if answers && told { RUNNING } else { &status };
                let _ = stream.write_all(format!("{body}\n").as_bytes()).await;
                if answers && !told {
                    sleep(Duration::from_millis(300)).await;
                    up.write_all(b"{\"kind\":\"ok\",\"message\":\"accepted\"}\n")
                        .await
                        .unwrap();
                }
                told = true;
            }
        };
        let out = timeout(Duration::from_secs(20), async {
            tokio::select! { out = &mut out => out.unwrap(), () = daemon => unreachable!() }
        });
        let out = out.await.expect("`up` hangs");
        std::fs::remove_file(path).unwrap();
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        if answers {
            assert_eq!(out.status.code(), Some(0), "{out:?}");
            assert_eq!((&*stdout, stderr.trim()), ("ok: accepted\n", warning));
        } else if json {
            assert_eq!(out.status.code(), Some(1), "{out:?}");
            assert_eq!(
                serde_json::from_str::<Value>(&stdout).unwrap(),
                json!({"BackendState": "Starting", "Error": TIMEOUT})
            );
            assert!(stderr.is_empty(), "{stderr}");
        } else {
            assert_eq!(out.status.code(), Some(1), "{out:?}");
            assert_eq!(stderr.lines().collect::<Vec<_>>(), [warning, TIMEOUT]);
            assert!(stdout.is_empty(), "{stdout}");
        }
    }
}
