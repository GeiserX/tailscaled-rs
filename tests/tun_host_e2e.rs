//! Kernel-TUN and host-DNS end-to-end test against a self-hosted Headscale, on a real Linux host.
//!
//! Every other live test runs the engine's userspace netstack, which never touches the host. In
//! TUN mode the engine opens a kernel interface, steers routes into it with `ip` (policy table 52,
//! as Go `wgengine/router/osrouter/router_linux.go` does) and points systemd-resolved at the
//! MagicDNS address with `resolvectl` (Go `net/dns/resolved.go`). Unit tests can only check the
//! argv those commands get. This test checks what the host actually ends up with:
//!
//! 1. the node's tailnet IPv4 is on the TUN interface;
//! 2. table 52 routes `100.100.100.100` into the interface;
//! 3. systemd-resolved lists `100.100.100.100` as the interface's DNS server;
//! 4. the host resolver answers the node's own MagicDNS name with its tailnet address. That query
//!    goes from systemd-resolved through the route into the TUN, and the engine answers it;
//! 5. after shutdown the interface, its table 52 routes and rules and its resolver settings are gone.
//!
//! `tun_host_routes_and_dns_are_programmed_and_removed` covers 1-3 and 5.
//! `tun_host_magicdns_answers_through_the_tun` covers 4, and also asks quad-100 directly over UDP
//! and TCP. CI runs both.
//!
//! Host commands block until they finish, and a DNS query only gets its answer if the engine's
//! tasks keep running meanwhile. So every command runs on tokio's blocking pool, on a
//! multi-threaded runtime. On the default single-threaded test runtime a blocking `resolvectl
//! query` starves the engine, and the query times out for a reason that has nothing to do with
//! the data path.
//!
//! It needs root, a Linux host with systemd-resolved, a daemon built with `--features tun`, and a
//! Headscale with MagicDNS on. It is `#[ignore]` and env-gated like `tests/headscale_e2e.rs`, and
//! it skips (with a `SKIP tun_host_` line) when any of those is missing. CI's `tun + host dns e2e`
//! job provides all of them and fails on a skip.
//!
//! ```bash
//! cargo test --features tun --test tun_host_e2e --no-run   # then run the binary with sudo:
//! sudo --preserve-env=TS_RS_EXPERIMENT,TAILNETD_HS_URL,TAILNETD_HS_AUTHKEY \
//!     target/debug/deps/tun_host_e2e-<hash> --ignored --nocapture --test-threads=1
//! ```
#![cfg(feature = "tun")]

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use tailscaled_rs::ipn::alwayson::Actor;
use tailscaled_rs::ipn::{Backend, UpOptions};

/// The engine's default Linux interface name, which the daemon keeps when `--tun-name` is unset.
const IF_NAME: &str = "tailscale0";
/// The MagicDNS service address the host resolver is pointed at.
const QUAD_100: &str = "100.100.100.100";
/// Go's Linux policy-routing table (`router_linux.go`, `tailscaleRouteTable = "52"`).
const TABLE: &str = "52";
/// How long the node gets to reach Running, and the host to show each setting.
const WAIT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(500);

/// Runs a host command and returns its exit status and combined output.
fn host(cmd: &str, args: &[&str]) -> (bool, String) {
    match Command::new(cmd).args(args).output() {
        Ok(out) => (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        ),
        Err(e) => (false, format!("cannot run {cmd}: {e}")),
    }
}

/// [`host`] on tokio's blocking pool, so the engine's tasks keep running while it waits.
async fn host_async(cmd: &str, args: &[&str]) -> (bool, String) {
    let cmd = cmd.to_string();
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        host(&cmd, &args)
    })
    .await
    .unwrap_or_else(|e| (false, format!("host command task failed: {e}")))
}

/// Polls a host command until `ok` accepts its output or `WAIT` runs out. Returns the last output.
async fn host_until(
    cmd: &str,
    args: &[&str],
    ok: impl Fn(bool, &str) -> bool,
) -> Result<String, String> {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let (status, out) = host_async(cmd, args).await;
        if ok(status, &out) {
            return Ok(out);
        }
        if tokio::time::Instant::now() + POLL >= deadline {
            return Err(format!(
                "`{cmd} {}` never matched within {WAIT:?}; last output:\n{out}",
                args.join(" ")
            ));
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Host state for a failed DNS check: which hop dropped the query.
async fn diagnose(fqdn: &str) -> String {
    let at_quad_100 = format!("@{QUAD_100}");
    let checks: [(&str, Vec<&str>); 7] = [
        // RX/TX counters: did the queries enter the TUN, and did anything come back?
        ("ip", vec!["-s", "link", "show", "dev", IF_NAME]),
        ("ip", vec!["rule"]),
        ("ip", vec!["route", "get", QUAD_100]),
        ("resolvectl", vec!["status", IF_NAME]),
        (
            "sysctl",
            vec![
                "net.ipv4.conf.all.rp_filter",
                "net.ipv4.conf.tailscale0.rp_filter",
            ],
        ),
        // Straight to quad-100, without systemd-resolved: does the TUN path answer at all?
        ("dig", vec!["+time=2", "+tries=1", &at_quad_100, fqdn, "A"]),
        (
            "dig",
            vec!["+time=2", "+tries=1", "+tcp", &at_quad_100, fqdn, "A"],
        ),
    ];
    let mut report = Vec::new();
    for (cmd, args) in &checks {
        let (_, out) = host_async(cmd, args).await;
        report.push(format!("--- {cmd} {}\n{out}", args.join(" ")));
    }
    report.join("\n")
}

/// Whether `ip -o addr` output holds `addr` as an address (not as a prefix of a longer one).
fn has_address(ip_addr_output: &str, addr: &str) -> bool {
    ip_addr_output
        .split_whitespace()
        .any(|word| word.split('/').next() == Some(addr))
}

/// Whether `ip route show table 52` output routes `dest` into `if_name`.
fn routes_into(ip_route_output: &str, dest: &str, if_name: &str) -> bool {
    ip_route_output.lines().any(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let dest_matches = words
            .first()
            .is_some_and(|d| *d == dest || *d == format!("{dest}/32"));
        dest_matches && words.windows(2).any(|w| w == ["dev", if_name])
    })
}

fn unique_state_dir() -> PathBuf {
    std::env::temp_dir().join(format!("tailnetd-tun-e2e-{}", std::process::id()))
}

/// Whether this host can run the live tests. Prints the `SKIP <test>` line CI fails on otherwise.
fn live_env(test: &str) -> Option<(String, String)> {
    let skip = |why: &str| {
        eprintln!("SKIP {test}: {why}");
        None
    };
    let (Ok(url), Ok(key)) = (
        std::env::var("TAILNETD_HS_URL"),
        std::env::var("TAILNETD_HS_AUTHKEY"),
    ) else {
        return skip("set TAILNETD_HS_URL and TAILNETD_HS_AUTHKEY");
    };
    if url.is_empty() || key.is_empty() {
        return skip("set TAILNETD_HS_URL and TAILNETD_HS_AUTHKEY");
    }
    if !cfg!(target_os = "linux") {
        return skip("Linux only (ip and resolvectl)");
    }
    if tailscaled_rs::tunflag::euid() != 0 {
        return skip("run as root (it creates the TUN interface)");
    }
    if !host("resolvectl", &["status"]).0 {
        return skip("systemd-resolved is not running");
    }
    assert_eq!(
        std::env::var("TS_RS_EXPERIMENT").as_deref(),
        Ok("this_is_unstable_software"),
        "export TS_RS_EXPERIMENT=this_is_unstable_software"
    );
    // A leftover interface would make every check pass or fail for the wrong reason.
    assert!(
        !host("ip", &["link", "show", "dev", IF_NAME]).0,
        "{IF_NAME} already exists on this host; remove it before running this test"
    );
    Some((url, key))
}

/// Brings a node up in TUN mode, runs `checks` with its tailnet IPv4 and MagicDNS name, then
/// always shuts it down and checks the host was put back.
async fn with_tun_node<F, Fut>(hs_url: String, hs_authkey: String, checks: F)
where
    F: FnOnce(String, String) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let state_dir = unique_state_dir();
    let _ = tokio::fs::remove_dir_all(&state_dir).await;
    tokio::fs::create_dir_all(&state_dir)
        .await
        .expect("state dir");
    let mut backend = Backend::load(&state_dir).await.expect("Backend::load");
    backend
        .up(
            Some(secrecy::SecretString::from(hs_authkey)),
            UpOptions {
                hostname: Some(format!("tsd-tun-{}", std::process::id())),
                control_url: Some(hs_url.clone()),
                tun: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap_or_else(|e| panic!("up(tun) against headscale {hs_url} failed: {e:?}"));

    let outcome = async {
        // Each status() call is bounded by the same deadline, so a hung call fails the test.
        let deadline = tokio::time::Instant::now() + WAIT;
        let mut last = String::from("no status() call answered");
        let (self_ipv4, self_name) = loop {
            let Ok(report) = tokio::time::timeout_at(deadline, backend.status()).await else {
                return Err(format!(
                    "the node never reached Running in TUN mode (last state: {last})"
                ));
            };
            if report.state == "Running"
                && let Some(node) = report.self_ipv4.clone().zip(report.self_name.clone())
            {
                break node;
            }
            last = report.state;
            if tokio::time::Instant::now() + POLL >= deadline {
                return Err(format!(
                    "the node never reached Running in TUN mode (last state: {last})"
                ));
            }
            tokio::time::sleep(POLL).await;
        };
        let fqdn = self_name.trim_end_matches('.').to_string();
        if !fqdn.contains('.') {
            return Err(format!(
                "self name {self_name:?} has no domain: is MagicDNS on in the headscale config?"
            ));
        }
        checks(self_ipv4, fqdn).await
    }
    .await;

    // Always tear down, then check the host was put back.
    let _ = backend.down(Actor::Operator { reason: None }).await;
    backend.shutdown().await;
    drop(backend);
    let _ = tokio::fs::remove_dir_all(&state_dir).await;

    if let Err(why) = outcome {
        panic!("{why}");
    }

    // The reverse: nothing is left on the host.
    host_until("ip", &["link", "show", "dev", IF_NAME], |ok, _| !ok)
        .await
        .unwrap_or_else(|e| panic!("{IF_NAME} outlived the shutdown: {e}"));
    host_until("ip", &["-4", "route", "show", "table", TABLE], |_, out| {
        !out.split_whitespace().any(|w| w == IF_NAME)
    })
    .await
    .unwrap_or_else(|e| panic!("table {TABLE} still routes into {IF_NAME}: {e}"));
    let (_, rules) = host("ip", &["rule"]);
    assert!(
        !rules
            .lines()
            .any(|l| l.contains(&format!("lookup {TABLE}"))),
        "the table {TABLE} policy rules outlived the shutdown:\n{rules}"
    );
    let (_, global) = host("resolvectl", &["dns"]);
    assert!(
        !global.contains(IF_NAME),
        "systemd-resolved still lists {IF_NAME} after the shutdown:\n{global}"
    );
}

/// Checks 1-3 and 5 of the module docs: what the engine programs on the host, and its removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires root, Linux with systemd-resolved, --features tun and a headscale with MagicDNS + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY; see the module docs"]
async fn tun_host_routes_and_dns_are_programmed_and_removed() {
    let Some((url, key)) = live_env("tun_host_routes_and_dns_are_programmed_and_removed") else {
        return;
    };
    with_tun_node(url, key, |self_ipv4, _fqdn| async move {
        // 1. The tailnet address is on the kernel interface.
        host_until(
            "ip",
            &["-4", "-o", "addr", "show", "dev", IF_NAME],
            |ok, out| ok && has_address(out, &self_ipv4),
        )
        .await?;
        // 2. Quad-100 is routed into the interface through the policy table, and the kernel
        //    picks that route.
        host_until("ip", &["-4", "route", "show", "table", TABLE], |ok, out| {
            ok && routes_into(out, QUAD_100, IF_NAME)
        })
        .await?;
        host_until("ip", &["-4", "route", "get", QUAD_100], |ok, out| {
            ok && out
                .split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .any(|w| w == ["dev", IF_NAME])
        })
        .await?;
        // 3. systemd-resolved sends this link's queries to quad-100.
        host_until("resolvectl", &["dns", IF_NAME], |ok, out| {
            ok && out.contains(QUAD_100)
        })
        .await?;
        Ok(())
    })
    .await;
}

/// Check 4 of the module docs: the node's own name resolves through the TUN.
///
/// It asks quad-100 directly over UDP and over TCP, then through the host resolver
/// (systemd-resolved, the link's DNS server, the table 52 route, the TUN). Each answer must be
/// the node's tailnet IPv4. On failure it prints which hop dropped the query.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires root, Linux with systemd-resolved and dig, --features tun and a headscale with MagicDNS + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY; see the module docs"]
async fn tun_host_magicdns_answers_through_the_tun() {
    let Some((url, key)) = live_env("tun_host_magicdns_answers_through_the_tun") else {
        return;
    };
    with_tun_node(url, key, |self_ipv4, fqdn| async move {
        host_until("resolvectl", &["dns", IF_NAME], |ok, out| {
            ok && out.contains(QUAD_100)
        })
        .await?;
        let at_quad_100 = format!("@{QUAD_100}");
        let queries: [(&str, Vec<&str>); 3] = [
            (
                "dig",
                vec!["+short", "+time=2", "+tries=1", &at_quad_100, &fqdn, "A"],
            ),
            (
                "dig",
                vec![
                    "+short",
                    "+time=2",
                    "+tries=1",
                    "+tcp",
                    &at_quad_100,
                    &fqdn,
                    "A",
                ],
            ),
            ("resolvectl", vec!["query", "--cache=no", "-4", &fqdn]),
        ];
        for (cmd, args) in &queries {
            if let Err(e) = host_until(cmd, args, |ok, out| {
                ok && has_address(&out.replace(':', " "), &self_ipv4)
            })
            .await
            {
                return Err(format!("{e}\n{}", diagnose(&fqdn).await));
            }
        }
        Ok(())
    })
    .await;
}

/// Offline tests of the output parsers, so the live checks cannot pass on a misread.
mod parsers {
    use super::{has_address, routes_into};

    #[test]
    fn an_address_matches_whole_not_by_prefix() {
        let out = "5: tailscale0    inet 100.64.0.12/32 scope global tailscale0\\       valid_lft forever";
        assert!(has_address(out, "100.64.0.12"));
        assert!(!has_address(out, "100.64.0.1"));
        assert!(has_address(
            "tsd-tun-1.example.com  100.64.0.3 -- link tailscale0",
            "100.64.0.3"
        ));
        assert!(!has_address(
            "tsd-tun-1.example.com  100.64.0.33 -- link tailscale0",
            "100.64.0.3"
        ));
    }

    #[test]
    fn a_route_needs_both_destination_and_device() {
        let table =
            "100.100.100.100 dev tailscale0 \nthrow 192.168.1.0/24 \n100.64.0.0/10 dev tailscale0";
        assert!(routes_into(table, "100.100.100.100", "tailscale0"));
        assert!(!routes_into(table, "100.100.100.100", "eth0"));
        assert!(!routes_into(table, "100.100.100.10", "tailscale0"));
        assert!(routes_into(
            "100.100.100.100/32 dev tailscale0",
            "100.100.100.100",
            "tailscale0"
        ));
        assert!(!routes_into("", "100.100.100.100", "tailscale0"));
    }
}
