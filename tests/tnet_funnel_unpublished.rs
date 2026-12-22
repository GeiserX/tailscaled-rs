//! `serve status`, `funnel status` and the two commands that switch Funnel on must not present a
//! port as public when the daemon does not publish it. The built `tnet` runs against a stub daemon
//! that answers with a stored config and keeps the config it is sent.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

const NOTE: &str = "If the daemon has not been restarted since an upgrade, restart it: an older daemon can still publish such a port.";
const MOUNTS: &str = "this build needs a single proxy at `/`, and this port has 2 mounts; use a \
                      separate port for Funnel: `tnet funnel --https=<port> <target>`";
const RENAMED: &str = "this node is named host.ts.net, and the port is stored under another name; \
                       run `tnet serve --https=443 off`, then set the port up again";
const TCP: &str = "this build needs a single proxy at `/`, and this port is a TCP forward; use a \
                   separate port for Funnel: `tnet funnel --https=<port> <target>`";

/// Run `tnet` on the node `host.ts.net` with `cfg` stored. Returns stdout, stderr and the config
/// that is stored afterwards.
async fn tnet(cfg: &Value, args: &[&str]) -> (String, String, Value) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path: PathBuf = std::env::temp_dir().join(format!(
        "tnet-funnel-{}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let stored = Arc::new(Mutex::new(cfg.clone()));
    let answers = stored.clone();
    let daemon = tokio::spawn(async move {
        loop {
            let mut conn = BufReader::new(listener.accept().await.unwrap().0);
            let mut line = String::new();
            conn.read_line(&mut line).await.unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            let reply = match request["cmd"].as_str().unwrap() {
                "status" => json!({
                    "kind": "status", "state": "Running", "want_running": true,
                    "self_name": "host.ts.net", "peers": [], "prefs": {},
                }),
                "get_serve_config" => {
                    let mut reply = answers.lock().unwrap().clone();
                    reply["kind"] = "serve_config".into();
                    reply
                }
                "set_serve_config" => {
                    *answers.lock().unwrap() = request["config"].clone();
                    json!({"kind": "ok", "message": "stored"})
                }
                other => panic!("unexpected request {other}"),
            };
            let _ = conn.write_all(format!("{reply}\n").as_bytes()).await;
        }
    });
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tnet"));
    cmd.arg("--socket").arg(&path).args(args);
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    daemon.abort();
    let _ = std::fs::remove_file(&path);
    let text = |bytes| String::from_utf8(bytes).unwrap();
    let (stdout, stderr) = (text(out.stdout), text(out.stderr));
    assert!(out.status.success(), "{args:?}: {stdout}{stderr}");
    let stored = stored.lock().unwrap().clone();
    (stdout, stderr, stored)
}

/// A config with Funnel on for `target` and `handlers` on HTTPS port 443 of `name`.
fn web(name: &str, target: &str, handlers: Value) -> Value {
    json!({
        "TCP": {"443": {"HTTPS": true}},
        "Web": {format!("{name}:443"): {"Handlers": handlers}},
        "AllowFunnel": {target: true},
    })
}

fn proxy() -> Value {
    json!({"/": {"Proxy": "127.0.0.1:3000"}})
}

fn two_mounts() -> Value {
    json!({
        "/": {"Proxy": "127.0.0.1:3000"},
        "/old": {"Redirect": "301:https://host.ts.net/new"},
    })
}

fn tcp_forward() -> Value {
    json!({
        "TCP": {"443": {"TCPForward": "127.0.0.1:22"}},
        "AllowFunnel": {"host.ts.net:443": true},
    })
}

#[tokio::test]
async fn status_gives_a_url_only_for_a_target_that_the_daemon_publishes() {
    let here = "host.ts.net:443";
    let mut wrong = Vec::new();
    for (cfg, want) in [
        (
            web("host.ts.net", here, proxy()),
            "Funnel (configured for the public internet):\n  https://host.ts.net:443\n".into(),
        ),
        (
            web("host.ts.net", here, two_mounts()),
            format!("Funnel (enabled, but NOT published):\n  {here}: {MOUNTS}\n  {NOTE}\n"),
        ),
        (
            web("before.ts.net", "before.ts.net:443", proxy()),
            format!(
                "Funnel (enabled, but NOT published):\n  before.ts.net:443: {RENAMED}\n  {NOTE}\n"
            ),
        ),
        (
            tcp_forward(),
            format!("Funnel (enabled, but NOT published):\n  {here}: {TCP}\n  {NOTE}\n"),
        ),
    ] {
        for verb in ["serve", "funnel"] {
            let (out, ..) = tnet(&cfg, &[verb, "status"]).await;
            let funnel = out.find("Funnel (").map(|at| &out[at..]);
            if funnel != Some(want.as_str()) {
                wrong.push(format!("{verb} status, want {want}got {out}"));
            }
            // JSON stays what the daemon stored.
            let (out, ..) = tnet(&cfg, &[verb, "status", "--json"]).await;
            assert_eq!(serde_json::from_str::<Value>(&out).unwrap(), cfg, "{verb}");
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn switching_funnel_on_says_whether_the_port_gets_published() {
    let toggle = ["funnel", "443", "on"].as_slice();
    let https = ["funnel", "--bg", "--https=443", "127.0.0.1:3000"].as_slice();
    let tcp = ["funnel", "--bg", "--tcp=443", "127.0.0.1:22"].as_slice();
    let off = |mut cfg: Value| {
        cfg["AllowFunnel"] = json!({});
        cfg
    };
    let here = "host.ts.net:443";
    let mut wrong = Vec::new();
    for (args, cfg, reason) in [
        (toggle, off(web("host.ts.net", here, proxy())), None),
        (https, json!({}), None),
        (
            toggle,
            off(web("host.ts.net", here, two_mounts())),
            Some(MOUNTS),
        ),
        (
            https,
            off(web("host.ts.net", here, two_mounts())),
            Some(MOUNTS),
        ),
        (
            toggle,
            off(web("before.ts.net", here, proxy())),
            Some(RENAMED),
        ),
        (
            https,
            off(web("before.ts.net", here, proxy())),
            Some(RENAMED),
        ),
        (toggle, off(tcp_forward()), Some(TCP)),
        (tcp, json!({}), Some(TCP)),
    ] {
        let (out, err, _) = tnet(&cfg, args).await;
        let (line, warning) = match reason {
            None => ("funnel configured: https://host.ts.net:443", String::new()),
            Some(reason) => (
                "funnel enabled for host.ts.net:443",
                format!("warning: host.ts.net:443 is NOT published: {reason}. {NOTE}\n"),
            ),
        };
        if out.lines().last() != Some(line) || err != warning {
            wrong.push(format!(
                "{args:?} with {cfg}, want {line}\n{warning}got {out}{err}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The advice for a renamed node must lead to a published port.
#[tokio::test]
async fn a_renamed_port_can_be_set_up_again_as_advised() {
    let cfg = web("before.ts.net", "before.ts.net:443", proxy());
    let (.., cfg) = tnet(&cfg, &["serve", "--https=443", "off"]).await;
    let (.., cfg) = tnet(&cfg, &["funnel", "--bg", "--https=443", "127.0.0.1:3000"]).await;
    let (out, ..) = tnet(&cfg, &["funnel", "status"]).await;
    let want = "Funnel (configured for the public internet):\n  https://host.ts.net:443\n";
    assert!(out.ends_with(want), "{out}");
}
