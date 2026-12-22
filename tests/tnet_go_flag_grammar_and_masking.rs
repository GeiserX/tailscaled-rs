//! End-to-end CLI tests against a stub LocalAPI socket for Go flag grammar, hostname validation,
//! and secret masking across parse errors, hostname refusals, sudo hints, and daemon errors.

use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::time::{sleep, timeout};

/// Run `tnet --socket <tmp> <args...>` against a stub LocalAPI socket that records every received
/// request and answers each one with `reply` (JSON line without trailing newline).
async fn run_against_stub(args: &[&str], reply: &str) -> (Output, Vec<String>) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("flags-{}-{id}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&path)
        .args(args)
        .env_remove("TS_AUTH_KEY")
        .env_remove("SSH_CONNECTION")
        .env_remove("SSH_CLIENT")
        .env_remove("SSH_TTY")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen);
    let reply_line = format!("{reply}\n");

    let finished = timeout(Duration::from_secs(5), async {
        let serve = async {
            loop {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut line = String::new();
                    let _ = BufReader::new(&mut stream).read_line(&mut line).await;
                    seen_bg.lock().await.push(line);
                    let _ = stream.write_all(reply_line.as_bytes()).await;
                    let _ = stream.flush().await;
                }
            }
        };
        let exited = async {
            while child.try_wait().unwrap().is_none() {
                sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            () = serve => {}
            () = exited => {}
        }
    })
    .await;

    if finished.is_err() {
        let _ = child.kill();
    }
    let out = child.wait_with_output().unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(finished.is_ok(), "{args:?} hung against stub daemon");
    let requests = seen.lock().await.clone();
    (out, requests)
}

#[tokio::test]
async fn up_login_and_set_refuse_invalid_hostname_before_daemon() {
    for sub in ["up", "login", "set"] {
        let (out, requests) = run_against_stub(
            &[sub, "--hostname", "--shields-up"],
            r#"{"kind":"ok","message":"done"}"#,
        )
        .await;
        assert!(
            !out.status.success(),
            "{sub} --hostname --shields-up must fail"
        );
        assert!(
            requests.is_empty(),
            "{sub} must reject invalid hostname before talking to daemon, saw: {requests:?}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("not a valid DNS label"),
            "unexpected stderr for {sub}: {stderr}"
        );
    }
}

/// Over a Tailscale SSH session, `--ssh` asks the daemon for the current state first. The hostname is
/// checked before that.
#[test]
fn an_invalid_hostname_is_refused_before_the_ssh_risk_check() {
    for sub in ["up", "set"] {
        let out = Command::new(env!("CARGO_BIN_EXE_tnet"))
            .args([
                "--socket",
                "/nonexistent/s",
                sub,
                "--hostname=bad_name",
                "--ssh",
            ])
            .env("SSH_CLIENT", "100.64.0.9 50000 22")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success());
        assert!(stderr.contains("not a valid DNS label"), "{sub}: {stderr}");
    }
}

#[tokio::test]
async fn swallowed_secrets_never_leak_in_hostname_sudo_hint_or_daemon_errors() {
    let secret = "S3CR3T_VALUE_99";
    let tskey = "tskey-auth-S3CR3T_VALUE_99";

    // Swallowed into `--hostname` on `up`, `login`, and `set`: hostname error must mask the secret.
    for (sub, flag_val) in [
        ("up", format!("--auth-key={tskey}")),
        ("set", format!("--auth-key={tskey}")),
        ("login", format!("--client-secret={secret}")),
        ("up", format!("--client-secret={secret}")),
    ] {
        let (out, requests) = run_against_stub(
            &[sub, "--hostname", &flag_val],
            r#"{"kind":"ok","message":"done"}"#,
        )
        .await;
        assert!(!out.status.success(), "{sub} must refuse invalid hostname");
        assert!(requests.is_empty(), "{sub} must not reach daemon");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains(secret) && !combined.contains(tskey),
            "hostname error leaked secret for {sub} {flag_val}:\n{combined}"
        );
    }

    // A message can hold one label of the hostname only, quote the value with escapes, or show a
    // flag nested one level deeper.
    for argv in [
        ["--hostname", "--id-token=S3CR3T.b_.c"],
        ["--timeout", "--auth-key=S3CR3T\"x"],
        ["--timeout", "--auth-key=S3CR3Té"],
        ["--accept-dns=x=--auth-key=S3CR3T", "--ssh"],
    ] {
        let (out, requests) = run_against_stub(
            &["up", argv[0], argv[1]],
            r#"{"kind":"ok","message":"done"}"#,
        )
        .await;
        assert!(!out.status.success() && requests.is_empty(), "{argv:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("<redacted>"), "{argv:?}:\n{stderr}");
        assert!(!stderr.contains("S3CR3T"), "{argv:?} leaked:\n{stderr}");
    }

    // Swallowed into `--exit-node` when daemon replies "access denied": sudo hint must not leak.
    let exit_flag = format!("--auth-key={secret}");
    let (out, _) = run_against_stub(
        &["up", "--exit-node", &exit_flag],
        r#"{"kind":"error","message":"access denied"}"#,
    )
    .await;
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains(secret),
        "sudo hint leaked secret swallowed by --exit-node:\n{combined}"
    );

    // Daemon error echoing a swallowed secret after `--operator`, `--advertise-routes`,
    // `--login-server`, `--qr-format`, `--accept-risk` must be masked by the client.
    for front in [
        "--operator",
        "--advertise-routes",
        "--login-server",
        "--qr-format",
        "--accept-risk",
    ] {
        let auth = format!("--auth-key={secret}");
        let err_reply = format!(r#"{{"kind":"error","message":"rejected value {auth}"}}"#);
        let (out, _) = run_against_stub(&["up", front, &auth], &err_reply).await;
        assert!(!out.status.success());
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains(secret),
            "daemon error leaked secret after {front}:\n{combined}"
        );
    }

    // `login` with `--login-server --auth-key=S` and `--nickname --auth-key=S`: daemon error must mask.
    for front in ["--login-server", "--nickname"] {
        let auth = format!("--auth-key={secret}");
        let err_reply = format!(r#"{{"kind":"error","message":"invalid value {auth}"}}"#);
        let (out, _) = run_against_stub(&["login", front, &auth], &err_reply).await;
        assert!(!out.status.success());
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains(secret),
            "login daemon error leaked secret after {front}:\n{combined}"
        );
    }

    // `--login-server https://u:S@h`: hide password in sudo hint.
    let url = format!("https://u:{secret}@h");
    let (out, _) = run_against_stub(
        &["up", "--login-server", &url],
        r#"{"kind":"error","message":"access denied"}"#,
    )
    .await;
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains(secret),
        "sudo hint leaked control URL password:\n{combined}"
    );

    // `lock disable disablement-secret: S` and `lock disable -- x S`: mask every positional arg.
    for argv in [
        vec!["lock", "disable", "disablement-secret:", secret],
        vec!["lock", "disable", "--", "x", secret],
    ] {
        let err_reply = format!(r#"{{"kind":"error","message":"bad disablement {secret}"}}"#);
        let (out, _) = run_against_stub(&argv, &err_reply).await;
        assert!(!out.status.success());
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains(secret),
            "lock disable leaked positional secret for {argv:?}:\n{combined}"
        );
    }
}

#[tokio::test]
async fn revert_guard_includes_explicit_flags_masks_swallowed_secrets_and_refuses_placeholder() {
    // Explicit flags must actually reach the revert-guard suggestion printed by `tnet up`.
    let guard_reply = r#"{"kind":"revert_guard","reverts":[{"key":"hostname","value":"saved-box"},{"key":"exit_node","value":"100.64.0.9"},{"key":"exit_node_allow_lan_access","value":"true"}]}"#;
    let (out, requests) =
        run_against_stub(&["up", "--timeout=45s", "--qr=false", "--ssh"], guard_reply).await;
    assert!(!out.status.success(), "revert guard must exit non-zero");
    assert_eq!(requests.len(), 1);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Error: changing settings via 'tnet up' requires mentioning all"),
        "guard prefix missing:\n{stderr}"
    );
    assert!(
        stderr.contains("--qr=false --ssh --timeout=45s"),
        "explicit flags must reach guard message sorted by name:\n{stderr}"
    );
    assert!(
        stderr.contains("--exit-node-allow-lan-access --exit-node=100.64.0.9 --hostname=saved-box"),
        "missing flags must sort by full rendered text like Go:\n{stderr}"
    );

    // Swallowed secret `--exit-node --auth-key=tskey-auth-S`: guard must mask it and tell the
    // user to fill it in.
    let tskey = "tskey-auth-GUARDSECRET99";
    let swallowed = format!("--auth-key={tskey}");
    let (out, _) = run_against_stub(&["up", "--exit-node", &swallowed], guard_reply).await;
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains(tskey) && !combined.contains("GUARDSECRET99"),
        "revert guard leaked swallowed secret:\n{combined}"
    );
    assert!(
        combined.contains("fill it in before running"),
        "revert guard must note masked value:\n{combined}"
    );

    // Pasting the guard's `--login-server=http://<credentials>@host` unchanged must be refused
    // before any daemon request on both `up` and `login`.
    for sub in ["up", "login"] {
        let (out, requests) = run_against_stub(
            &[sub, "--login-server=http://<credentials>@host"],
            r#"{"kind":"ok","message":"done"}"#,
        )
        .await;
        assert!(
            !out.status.success(),
            "{sub} must refuse --login-server containing <credentials>"
        );
        assert!(
            requests.is_empty(),
            "{sub} must refuse <credentials> placeholder before talking to daemon, saw: {requests:?}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("replace <credentials>"),
            "refusal must tell user what to do for {sub}:\n{stderr}"
        );
    }
}
