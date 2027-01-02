//! Kernel-TUN and host-DNS end-to-end test against a self-hosted Headscale, on a real Linux host.
//!
//! Every other live test runs the engine's userspace netstack, which never touches the host. In
//! TUN mode the engine opens a kernel interface, steers routes into it with `ip` (policy table 52,
//! as Go `wgengine/router/osrouter/router_linux.go` does) and points systemd-resolved at the
//! MagicDNS address with `resolvectl` (Go `net/dns/resolved.go`). Unit tests can only check the
//! argv those commands get. This test checks what the host actually ends up with:
//!
//! 1. the node's tailnet IPv4 is on the TUN interface;
//! 2. table 52 routes `100.100.100.100` into the interface, and the four policy rules (5210, 5230,
//!    5250, 5270) are in for IPv4, and for IPv6 when the host and the node have it;
//! 3. systemd-resolved lists `100.100.100.100` as the interface's DNS server;
//! 4. the host resolver answers the node's own MagicDNS name with its tailnet address. That query
//!    goes from systemd-resolved through the route into the TUN, and the engine answers it;
//! 5. the firewall has the `ts-*` chains, and `set` changes them on the running node;
//! 6. after shutdown the interface, its table 52 routes, the policy rules of both families, its
//!    resolver settings and its firewall chains are gone.
//!
//! Every inspection must exit 0, so a failed command never counts as a clean host, and each
//! check polls until the state settles. Every host command runs under coreutils `timeout`.
//!
//! `tun_host_routes_and_dns_are_programmed_and_removed` covers 1-3 and 6.
//! `tun_host_magicdns_answers_through_the_tun` covers 4, and also asks quad-100 directly over UDP
//! and TCP. `tun_host_firewall_follows_the_settings` covers 5.
//! `tun_host_node_starts_again_after_refused_routes` runs the daemon itself, with an `ip` that refuses
//! routes at first, and checks that the node says so and comes back.
//! `tun_host_stop_waits_for_a_program_that_hangs` stops it while `ip` hangs, and
//! `tun_host_start_and_stop_wait_after_a_down` does so after a `down`, once with a start in between.
//! `tun_host_flag_holds_after_a_profile_switch` runs `tailnetd --tun` and switches the profile. CI runs all
//! seven.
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
use std::sync::Arc;
use std::time::Duration;

use tailscaled_rs::ipn::alwayson::Actor;
use tailscaled_rs::ipn::{Backend, SetOptions, UpOptions, drive_set};
use tailscaled_rs::prefs::LinuxNetfilterEdit;
use tokio::sync::Mutex;

/// The engine's default Linux interface name, which the daemon keeps when `--tun-name` is unset.
const IF_NAME: &str = "tailscale0";
/// The MagicDNS service address the host resolver is pointed at.
const QUAD_100: &str = "100.100.100.100";
/// Go's Linux policy-routing table (`router_linux.go`, `tailscaleRouteTable = "52"`).
const TABLE: &str = "52";
/// How long the node gets to reach Running, and the host to show each setting.
const WAIT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(500);

/// The longest a single host command may run. coreutils `timeout` kills it after that.
const COMMAND_TIMEOUT: &str = "10";

/// Runs a host command under a hard timeout and returns its exit status and combined output.
fn host(cmd: &str, args: &[&str]) -> (bool, String) {
    match Command::new("timeout")
        .args(["--kill-after=2", COMMAND_TIMEOUT, cmd])
        .args(args)
        .output()
    {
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

/// The four policy rules the engine installs per family, by priority, as `ip rule` prints them
/// (Go v1.106.0 `wgengine/router/osrouter/router_linux.go:1601-1635`).
const POLICY_RULES: [(&str, &[&str]); 4] = [
    ("5210", &["fwmark", "0x80000/0xff0000", "lookup", "main"]),
    ("5230", &["fwmark", "0x80000/0xff0000", "lookup", "default"]),
    ("5250", &["fwmark", "0x80000/0xff0000", "unreachable"]),
    ("5270", &["lookup", TABLE]),
];

/// The words of the `ip rule` line at priority `pref`, if there is one.
fn rule_at<'a>(ip_rule_output: &'a str, pref: &str) -> Option<Vec<&'a str>> {
    ip_rule_output.lines().find_map(|line| {
        let (p, rest) = line.trim().split_once(':')?;
        (p == pref).then(|| rest.split_whitespace().collect())
    })
}

/// Whether all four policy rules are there, each with its own selector and action.
fn has_policy_rules(ip_rule_output: &str) -> bool {
    POLICY_RULES.iter().all(|(pref, want)| {
        rule_at(ip_rule_output, pref)
            .is_some_and(|words| words.windows(want.len()).any(|w| w == *want))
    })
}

/// Whether any of the four policy priorities is still in use.
fn any_policy_rule(ip_rule_output: &str) -> bool {
    POLICY_RULES
        .iter()
        .any(|(pref, _)| rule_at(ip_rule_output, pref).is_some())
}

/// Reads an `ip -6 rule` probe the way the engine does (exit 0 means IPv6 policy routing).
///
/// A kernel without IPv6 or without IPv6 policy routing answers "not supported", and only that
/// means "unavailable". Any other failure (a missing `ip`, a timeout, a permission error) is an
/// error, so the IPv6 checks cannot be skipped by accident.
fn v6_policy_routing(probe_ok: bool, probe_out: &str) -> Result<bool, String> {
    if probe_ok {
        return Ok(true);
    }
    let unsupported = [
        "Address family not supported by protocol",
        "Protocol not supported",
    ];
    if unsupported.iter().any(|m| probe_out.contains(m)) {
        Ok(false)
    } else {
        Err(format!("`ip -6 rule` failed: {probe_out:?}"))
    }
}

/// Whether IPv6 is usable on the interface, from a read of its `disable_ipv6` knob.
///
/// Port of Go v1.106.0 `wgengine/router/osrouter/router_linux.go:972-996`
/// (`interfaceV6UsableForTun`), which the engine follows: a missing knob means unavailable; any
/// other read error, and a value `strconv.ParseBool` rejects, mean usable.
fn v6_usable_on_link(read: std::io::Result<String>) -> bool {
    match read {
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        Ok(value) => match value.trim() {
            "1" | "t" | "T" | "TRUE" | "true" | "True" => false,
            "0" | "f" | "F" | "FALSE" | "false" | "False" => true,
            _ => true,
        },
    }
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
async fn with_tun_node(
    hs_url: String,
    hs_authkey: String,
    checks: impl AsyncFnOnce(&Arc<Mutex<Backend>>, String, String) -> Result<(), String>,
) {
    // Whether the kernel has IPv6 policy routing. The engine installs IPv6 rules only then.
    // Only the kernel's "not supported" answer means no; any other failure stops the test.
    let (probe_ok, probe_out) = host("ip", &["-6", "rule"]);
    let v6_policy_routing = v6_policy_routing(probe_ok, &probe_out)
        .unwrap_or_else(|e| panic!("cannot tell whether IPv6 policy routing works: {e}"));

    let state_dir = unique_state_dir();
    let _ = tokio::fs::remove_dir_all(&state_dir).await;
    tokio::fs::create_dir_all(&state_dir)
        .await
        .expect("state dir");
    let backend = Backend::load(&state_dir).await.expect("Backend::load");
    let backend = Arc::new(Mutex::new(backend));

    let outcome = async {
        backend
            .lock()
            .await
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
            .map_err(|e| format!("up(tun) against headscale {hs_url} failed: {e:?}"))?;

        // Each status() call is bounded by the same deadline, so a hung call fails the test.
        let deadline = tokio::time::Instant::now() + WAIT;
        let mut last = String::from("no status() call answered");
        let (self_ipv4, self_name) = loop {
            let status = async { backend.lock().await.status().await };
            let Ok(report) = tokio::time::timeout_at(deadline, status).await else {
                return Err(format!(
                    "the node never reached Running in TUN mode (last state: {last})"
                ));
            };
            if report.state == "Running"
                && let Some((ipv4, name)) = report.self_ipv4.clone().zip(report.self_name.clone())
            {
                break (ipv4, name);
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

        // The four policy rules of each family (Go v1.106.0
        // wgengine/router/osrouter/router_linux.go:1601-1635). The engine adds the IPv6 set when
        // the kernel has IPv6 policy routing and IPv6 is enabled on the interface, as Go does
        // (router_linux.go:972-996).
        host_until("ip", &["-4", "rule"], |ok, out| ok && has_policy_rules(out)).await?;
        // The engine reads this knob as Go does, and needs no self IPv6 address for the rules.
        let v6_on_link = v6_usable_on_link(std::fs::read_to_string(format!(
            "/proc/sys/net/ipv6/conf/{IF_NAME}/disable_ipv6"
        )));
        if v6_policy_routing && v6_on_link {
            eprintln!("IPv6 policy rules expected: checking install and removal of both families");
            host_until("ip", &["-6", "rule"], |ok, out| ok && has_policy_rules(out)).await?;
        } else {
            eprintln!(
                "IPv6 policy rules not expected (kernel policy routing {v6_policy_routing}, IPv6 \
                 on {IF_NAME} {v6_on_link}): checking IPv4 only, and that no IPv6 rule is left"
            );
        }

        checks(&backend, self_ipv4, fqdn).await
    }
    .await;

    // Always tear down, also when `up` failed, and keep the errors.
    let mut backend = backend.lock().await;
    let down = backend.down(Actor::Operator { reason: None }).await;
    backend.shutdown().await;
    drop(backend);
    let _ = tokio::fs::remove_dir_all(&state_dir).await;

    if let Err(why) = outcome {
        panic!("{why}");
    }
    if let Err(e) = down {
        panic!("down() failed: {e:?}");
    }

    // The reverse: nothing is left on the host. Each check polls until the state settles, and a
    // failed inspection command never counts as clean.
    host_until("ip", &["link", "show", "dev", IF_NAME], |ok, out| {
        !ok && out.contains("does not exist")
    })
    .await
    .unwrap_or_else(|e| panic!("{IF_NAME} outlived the shutdown: {e}"));
    host_until("ip", &["-4", "route", "show", "table", TABLE], |ok, out| {
        ok && !out.split_whitespace().any(|w| w == IF_NAME)
    })
    .await
    .unwrap_or_else(|e| panic!("table {TABLE} still routes into {IF_NAME}: {e}"));
    host_until("ip", &["-4", "rule"], |ok, out| ok && !any_policy_rule(out))
        .await
        .unwrap_or_else(|e| panic!("IPv4 policy rules outlived the shutdown: {e}"));
    if v6_policy_routing {
        host_until("ip", &["-6", "rule"], |ok, out| ok && !any_policy_rule(out))
            .await
            .unwrap_or_else(|e| panic!("IPv6 policy rules outlived the shutdown: {e}"));
    }
    host_until("resolvectl", &["dns"], |ok, out| {
        ok && !out.contains(IF_NAME)
    })
    .await
    .unwrap_or_else(|e| panic!("systemd-resolved still lists {IF_NAME} after the shutdown: {e}"));
    firewall_until(|rules| !has_daemon_chain(rules))
        .await
        .unwrap_or_else(|e| panic!("firewall chains outlived the shutdown: {e}"));
}

/// Whether `rules`, as `iptables -S` prints them, declare a chain of the daemon.
fn has_daemon_chain(rules: &str) -> bool {
    rules.lines().any(|rule| {
        let chain = rule.strip_prefix("-N ").map(str::trim);
        matches!(chain, Some("ts-input" | "ts-forward" | "ts-postrouting"))
    })
}

#[test]
fn only_the_daemons_chains_count_as_left_behind() {
    for chain in ["ts-input", "ts-forward", "ts-postrouting"] {
        assert!(has_daemon_chain(&format!("-P INPUT ACCEPT\n-N {chain}\n")));
    }
    let others = "-P INPUT ACCEPT\n-N widgets-input\n-N ts-input-mine\n\
                  -A INPUT -m comment --comment \"ts-input\" -j widgets-input\n";
    assert!(!has_daemon_chain(others));
}

/// Polls the IPv4 firewall until `ok` accepts it: the filter and the nat table as `iptables -S`
/// prints them. A failed command never counts.
async fn firewall_until(ok: impl Fn(&str) -> bool) -> Result<(), String> {
    let script = "iptables -w 5 -S && iptables -w 5 -t nat -S";
    host_until("sh", &["-c", script], |status, out| status && ok(out))
        .await
        .map(drop)
}

/// Checks 1-3 and 6 of the module docs: what the engine programs on the host, and its removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires root, Linux with systemd-resolved, --features tun and a headscale with MagicDNS + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY; see the module docs"]
async fn tun_host_routes_and_dns_are_programmed_and_removed() {
    let Some((url, key)) = live_env("tun_host_routes_and_dns_are_programmed_and_removed") else {
        return;
    };
    with_tun_node(url, key, async |_, self_ipv4, _fqdn| {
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
    with_tun_node(url, key, async |_, self_ipv4, fqdn| {
        host_until("resolvectl", &["dns", IF_NAME], |ok, out| {
            ok && out.contains(QUAD_100)
        })
        .await?;
        let at_quad_100 = format!("@{QUAD_100}");
        let queries: [(&str, Vec<&str>); 3] = [
            (
                "dig",
                vec![
                    "+short",
                    "+notcp",
                    "+ignore",
                    "+time=2",
                    "+tries=1",
                    &at_quad_100,
                    &fqdn,
                    "A",
                ],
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

/// Check 5 of the module docs: Go's rules (v1.106.0 `util/linuxfw/iptables_runner.go:351-376,
/// 453-520,697-719`) are in the kernel, and each `set` changes them without a reconnect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires root, Linux with systemd-resolved and iptables, --features tun and a headscale with MagicDNS + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY; see the module docs"]
async fn tun_host_firewall_follows_the_settings() {
    let Some((url, key)) = live_env("tun_host_firewall_follows_the_settings") else {
        return;
    };
    // Each rule by the start and the end of its line: a comment can sit in between.
    const CHAIN: (&str, &str) = ("-N ts-forward", "");
    const JUMP: (&str, &str) = ("-A FORWARD ", " -j ts-forward");
    const SNAT: (&str, &str) = ("-A ts-postrouting ", " -j MASQUERADE");
    const STATEFUL: (&str, &str) = ("-A ts-forward ", " ! --ctstate RELATED,ESTABLISHED -j DROP");
    with_tun_node(url, key, async |backend, _self_ipv4, _fqdn| {
        // What the firewall has: the chains, the jump to them, the SNAT rule, the stateful rule, and the
        // open port of WireGuard.
        let expect = async |step: &str, want: [bool; 5]| {
            let has = |rules: &str| {
                let rule = |start: &str, middle: &str, end: &str| {
                    let mut lines = rules.lines().map(str::trim_end);
                    lines.any(|l| l.starts_with(start) && l.contains(middle) && l.ends_with(end))
                };
                let [chain, jump, snat, stateful] =
                    [CHAIN, JUMP, SNAT, STATEFUL].map(|(start, end)| rule(start, "", end));
                let port = rule("-A ts-input -p udp ", " --dport ", " -j ACCEPT");
                [chain, jump, snat, stateful, port]
            };
            firewall_until(|rules| has(rules) == want)
                .await
                .map_err(|e| format!("{step}: want {want:?}: {e}"))
        };
        expect("by default", [true, true, true, false, true]).await?;
        let none = LinuxNetfilterEdit::default();
        for (step, linux_netfilter, want) in [
            (
                "stateful filtering on",
                LinuxNetfilterEdit {
                    stateful_filtering: Some(true),
                    ..none
                },
                [true, true, true, true, true],
            ),
            (
                "SNAT off",
                LinuxNetfilterEdit {
                    snat_subnet_routes: Some(false),
                    ..none
                },
                [true, true, false, true, true],
            ),
            (
                "nodivert",
                LinuxNetfilterEdit {
                    netfilter_mode: Some(tailscale::NetfilterMode::NoDivert),
                    ..none
                },
                [true, false, false, true, true],
            ),
            (
                "off",
                LinuxNetfilterEdit {
                    netfilter_mode: Some(tailscale::NetfilterMode::Off),
                    ..none
                },
                [false; 5],
            ),
            (
                "everything back on",
                LinuxNetfilterEdit {
                    snat_subnet_routes: Some(true),
                    stateful_filtering: Some(false),
                    netfilter_mode: Some(tailscale::NetfilterMode::On),
                },
                [true, true, true, false, true],
            ),
        ] {
            drive_set(
                backend,
                SetOptions {
                    linux_netfilter,
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| format!("{step}: {e:#}"))?;
            expect(step, want).await?;
        }
        Ok(())
    })
    .await;
}

/// Everything that the engine puts on the host is gone.
async fn host_is_clean() -> Result<(), String> {
    // A kernel without IPv6 or without a table that was never used says so. Another error is no answer.
    let looked = |ok: bool, out: &str| {
        ok || out.contains("not supported") || out.contains("FIB table does not exist")
    };
    host_until("ip", &["link", "show", "dev", IF_NAME], |ok, out| {
        !ok && out.contains("does not exist")
    })
    .await?;
    for family in ["-4", "-6"] {
        host_until(
            "ip",
            &[family, "route", "show", "table", TABLE],
            |ok, out| looked(ok, out) && !out.split_whitespace().any(|w| w == IF_NAME),
        )
        .await?;
        host_until("ip", &[family, "rule"], |ok, out| {
            looked(ok, out) && !any_policy_rule(out)
        })
        .await?;
    }
    host_until("resolvectl", &["dns"], |ok, out| {
        ok && !out.contains(IF_NAME)
    })
    .await?;
    firewall_until(|rules| !has_daemon_chain(rules)).await
}

/// A `tailnetd` of its own, whose `ip` refuses routes while the file `broken` exists, and hangs while the
/// file `hangs` exists.
struct Daemon {
    child: std::process::Child,
    dir: PathBuf,
}

impl Daemon {
    fn start() -> Self {
        Self::start_with(&[])
    }

    /// Start it with these flags more.
    fn start_with(flags: &[&str]) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("tailnetd-tun-again-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let (_, real) = host("sh", &["-c", "command -v ip"]);
        let script = format!(
            "#!/bin/sh\n[ -e '{}' ] && exec sleep 60\ncase \" $* \" in *\" route add \"*|*\" route replace \"*)\n\
             [ -e '{}' ] && {{ echo 'the test refuses this route' >&2; exit 2; }};; esac\n\
             exec {} \"$@\"\n",
            dir.join("hangs").display(),
            dir.join("broken").display(),
            real.trim()
        );
        let ip = dir.join("bin/ip");
        std::fs::write(&ip, script).unwrap();
        std::fs::set_permissions(&ip, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::var("PATH").unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_tailnetd"))
            .arg("--statedir")
            .arg(&dir)
            .arg("--socket")
            .arg(dir.join("s"))
            .args(flags)
            .env("PATH", format!("{}:{path}", dir.join("bin").display()))
            .env("TS_DEBUG_ENV_FILE", "/dev/null")
            .env_remove("TS_AUTH_KEY")
            .env_remove("TS_AUTHKEY")
            .spawn()
            .unwrap();
        Self { child, dir }
    }

    /// Make every `ip` of the daemon do `what` (`broken` or `hangs`) from now on.
    fn ip_is(&self, what: &str) {
        std::fs::write(self.dir.join(what), "").unwrap();
    }

    /// Ask the daemon to end, and wait up to `limit`. How long it took, or `None` if it still runs.
    fn stop(&mut self, limit: Duration) -> Option<Duration> {
        let begin = std::time::Instant::now();
        let _ = host("kill", &["-TERM", &self.child.id().to_string()]);
        while begin.elapsed() < limit {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return Some(begin.elapsed());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        None
    }

    fn tnet(&self, args: &[&str]) -> Command {
        let mut tnet = Command::new(env!("CARGO_BIN_EXE_tnet"));
        tnet.arg("--socket").arg(self.dir.join("s")).args(args);
        tnet
    }

    /// Polls `tnet status` until `ok` accepts its exit code and its text.
    async fn status_until(&self, ok: impl Fn(bool, &str) -> bool) -> Result<String, String> {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let mut tnet = tokio::process::Command::from(self.tnet(&["status"]));
            tnet.kill_on_drop(true);
            let out = tokio::time::timeout_at(deadline, tnet.output()).await;
            let out = out.map_err(|_| "`tnet status` hangs".to_owned())?.unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            if ok(out.status.success(), &text) {
                return Ok(text);
            }
            if tokio::time::Instant::now() + POLL >= deadline {
                return Err(format!("`tnet status` never matched; last output:\n{text}"));
            }
            tokio::time::sleep(POLL).await;
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // Not SIGKILL first: the daemon has to take its routes out.
        if matches!(self.child.try_wait(), Ok(None)) {
            self.stop(Duration::from_secs(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The engine sets its first routes when the first network map comes, long after its start has
/// succeeded, and it ends itself when that fails. The daemon then says so, leaves nothing on the host and
/// starts the node again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires root, Linux with systemd-resolved and iptables, --features tun and a headscale with MagicDNS + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY; see the module docs"]
async fn tun_host_node_starts_again_after_refused_routes() {
    use tailscaled_rs::ipn::{WARN_ENGINE_ENDED, WARN_STARTS_AGAIN};
    let Some((url, key)) = live_env("tun_host_node_starts_again_after_refused_routes") else {
        return;
    };
    let daemon = Daemon::start();
    daemon.ip_is("broken");
    let outcome = async {
        daemon.status_until(|_, out| !out.is_empty()).await?;
        let up = daemon
            .tnet(&["up", "--tun", "--timeout=20s", "--login-server", &url])
            .args(["--auth-key", &key])
            .output()
            .unwrap();
        eprintln!("up: {}", String::from_utf8_lossy(&up.stderr));
        let down = daemon
            .status_until(|ok, out| {
                !ok && out.contains(WARN_ENGINE_ENDED) && out.contains(WARN_STARTS_AGAIN)
            })
            .await?;
        eprintln!("status with refused routes:\n{down}");
        if !down.contains("route program command failed") {
            return Err(format!("the status does not name the cause:\n{down}"));
        }
        // Each new start fails too. After that one the host is as it was.
        host_is_clean().await?;
        std::fs::remove_file(daemon.dir.join("broken")).unwrap();
        daemon
            .status_until(|ok, out| ok && out.contains("Running") && out.contains("100.64."))
            .await?;
        host_until("ip", &["-4", "route", "show", "table", TABLE], |ok, out| {
            ok && routes_into(out, QUAD_100, IF_NAME)
        })
        .await
        .map(drop)
    }
    .await;
    drop(daemon);
    if let Err(why) = outcome {
        panic!("{why}");
    }
    host_is_clean()
        .await
        .unwrap_or_else(|e| panic!("something outlived the daemon: {e}"));
}

/// Bring the node of `daemon` up, and wait until its rules are on the host. Returns what `up` said.
async fn up_in_tun_mode(daemon: &Daemon, url: &str, key: &str) -> Result<String, String> {
    daemon.status_until(|_, out| !out.is_empty()).await?;
    let mut up = daemon.tnet(&["up", "--tun", "--timeout=60s", "--login-server", url]);
    up.args(["--auth-key", key]);
    let up = tokio::task::block_in_place(|| up.output()).unwrap();
    let said = String::from_utf8_lossy(&up.stderr).into_owned();
    if !up.status.success() {
        return Err(format!("`tnet up` failed: {said}"));
    }
    host_until("ip", &["-4", "rule"], |ok, out| ok && has_policy_rules(out)).await?;
    firewall_until(has_daemon_chain).await?;
    Ok(said)
}

/// Stop `daemon` while its `ip` hangs. The engine gives up on `ip` after about 15 seconds and only then
/// removes its firewall rules, so a daemon that ends before that leaves them on the host.
async fn stop_removes_the_firewall_rules(daemon: &mut Daemon) -> Result<(), String> {
    let took = tokio::task::block_in_place(|| daemon.stop(Duration::from_secs(80)));
    let took = took.ok_or("the daemon still runs after 80 seconds")?;
    eprintln!("the daemon ended after {took:?}");
    firewall_until(|rules| !has_daemon_chain(rules))
        .await
        .map_err(|e| format!("firewall chains are left after a stop of {took:?}: {e}"))
}

/// Remove what an engine could not, because its `ip` hung. Then nothing may be left.
async fn end_after_a_hang(daemon: Daemon, outcome: Result<(), String>) {
    drop(daemon);
    for family in ["-4", "-6"] {
        for (pref, _) in POLICY_RULES {
            host("ip", &[family, "rule", "del", "pref", pref]);
        }
        host("ip", &[family, "route", "flush", "table", TABLE]);
    }
    if let Err(why) = outcome {
        panic!("{why}");
    }
    host_is_clean()
        .await
        .unwrap_or_else(|e| panic!("something outlived the daemon: {e}"));
}

/// `ip` hangs from the stop on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires root, Linux with systemd-resolved and iptables, --features tun and a headscale with MagicDNS + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY; see the module docs"]
async fn tun_host_stop_waits_for_a_program_that_hangs() {
    let Some((url, key)) = live_env("tun_host_stop_waits_for_a_program_that_hangs") else {
        return;
    };
    let mut daemon = Daemon::start();
    let outcome = async {
        up_in_tun_mode(&daemon, &url, &key).await?;
        daemon.ip_is("hangs");
        stop_removes_the_firewall_rules(&mut daemon).await
    }
    .await;
    end_after_a_hang(daemon, outcome).await;
}

/// `ip` hangs from a `down` on, which does not wait for it. The next start waits until the old node is done,
/// and says so. The end of the daemon waits too, also without a start in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires root, Linux with systemd-resolved and iptables, --features tun and a headscale with MagicDNS + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY; see the module docs"]
async fn tun_host_start_and_stop_wait_after_a_down() {
    use tailscaled_rs::ipn::WARN_HOST_CLEANUP;
    let Some((url, key)) = live_env("tun_host_start_and_stop_wait_after_a_down") else {
        return;
    };
    let mut daemon = Daemon::start();
    let outcome = async {
        let down = |daemon: &Daemon| {
            daemon.ip_is("hangs");
            let begin = std::time::Instant::now();
            let down = tokio::task::block_in_place(|| daemon.tnet(&["down"]).output()).unwrap();
            let took = begin.elapsed();
            eprintln!("`tnet down` took {took:?}");
            // Longer than its own limit would hold up every other command.
            if down.status.success() && took < Duration::from_secs(10) {
                Ok(())
            } else {
                Err(format!("`tnet down` after {took:?}: {down:?}"))
            }
        };
        up_in_tun_mode(&daemon, &url, &key).await?;
        down(&daemon)?;
        // Only the `ip` of the old node that runs already hangs on.
        std::fs::remove_file(daemon.dir.join("hangs")).unwrap();
        let said = up_in_tun_mode(&daemon, &url, &key).await?;
        if !said.contains(WARN_HOST_CLEANUP) {
            return Err(format!("the start did not wait: {said}"));
        }
        daemon
            .status_until(|ok, out| ok && !out.contains(WARN_HOST_CLEANUP))
            .await?;
        // The end of the old node took nothing of the new one.
        host_until("ip", &["-4", "route", "show", "table", TABLE], |ok, out| {
            ok && routes_into(out, QUAD_100, IF_NAME)
        })
        .await?;
        down(&daemon)?;
        stop_removes_the_firewall_rules(&mut daemon).await
    }
    .await;
    end_after_a_hang(daemon, outcome).await;
}

/// `--tun` belongs to the daemon and not to a profile, as in Go: a new profile has the interface too, and
/// so has the first one after the way back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires root, Linux with systemd-resolved and iptables, --features tun and a headscale with MagicDNS + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY; see the module docs"]
async fn tun_host_flag_holds_after_a_profile_switch() {
    let Some((url, key)) = live_env("tun_host_flag_holds_after_a_profile_switch") else {
        return;
    };
    let daemon = Daemon::start_with(&["--tun", IF_NAME]);
    let outcome = async {
        let tnet = |args: &[&str]| {
            let out = tokio::task::block_in_place(|| daemon.tnet(args).output()).unwrap();
            if out.status.success() {
                Ok(())
            } else {
                Err(format!("`tnet {}` failed: {out:?}", args[0]))
            }
        };
        let routed = async || {
            host_until("ip", &["-4", "route", "show", "table", TABLE], |ok, out| {
                ok && routes_into(out, QUAD_100, IF_NAME)
            })
            .await
            .map(drop)
        };
        // Without `--tun`: only the daemon has the flag.
        let up = [
            "up",
            "--timeout=60s",
            "--login-server",
            &url,
            "--auth-key",
            &key,
        ];
        daemon.status_until(|_, out| !out.is_empty()).await?;
        tnet(&up)?;
        routed().await.map_err(|e| format!("first profile: {e}"))?;
        tnet(&["switch", "--new", "second"])?;
        // So that the next check cannot pass on what the first profile left.
        host_is_clean().await?;
        tnet(&up)?;
        routed().await.map_err(|e| format!("new profile: {e}"))?;
        tnet(&["switch", "default"])?;
        daemon
            .status_until(|ok, out| ok && out.contains("Running"))
            .await?;
        routed()
            .await
            .map_err(|e| format!("first profile again: {e}"))
    }
    .await;
    drop(daemon);
    if let Err(why) = outcome {
        panic!("{why}");
    }
    host_is_clean()
        .await
        .unwrap_or_else(|e| panic!("something outlived the daemon: {e}"));
}

/// Offline tests of the output parsers, so the live checks cannot pass on a misread.
mod parsers {
    use std::io::{Error, ErrorKind};

    use super::{
        any_policy_rule, has_address, has_policy_rules, routes_into, v6_policy_routing,
        v6_usable_on_link,
    };

    #[test]
    fn only_a_not_supported_answer_skips_ipv6_rules() {
        assert_eq!(v6_policy_routing(true, ""), Ok(true));
        assert_eq!(
            v6_policy_routing(
                false,
                "RTNETLINK answers: Address family not supported by protocol\n"
            ),
            Ok(false)
        );
        // A missing `ip`, a timeout (exit 124, no output) or another error stops the test.
        assert!(
            v6_policy_routing(false, "timeout: failed to run command 'ip': No such file").is_err()
        );
        assert!(v6_policy_routing(false, "").is_err());
        assert!(v6_policy_routing(false, "RTNETLINK answers: Operation not permitted").is_err());
    }

    #[test]
    fn the_disable_ipv6_knob_is_read_like_go() {
        assert!(!v6_usable_on_link(Err(Error::from(ErrorKind::NotFound))));
        assert!(v6_usable_on_link(Err(Error::from(
            ErrorKind::PermissionDenied
        ))));
        assert!(v6_usable_on_link(Err(Error::other("read failed"))));
        assert!(v6_usable_on_link(Ok("0\n".into())));
        assert!(!v6_usable_on_link(Ok("1\n".into())));
        assert!(!v6_usable_on_link(Ok("true".into())));
        assert!(v6_usable_on_link(Ok("False".into())));
        assert!(v6_usable_on_link(Ok("garbage".into())));
    }

    /// `ip -4 rule` on a Linux runner with the engine's rules in.
    const RULES_IN: &str = "0:\tfrom all lookup local\n\
        5210:\tfrom all fwmark 0x80000/0xff0000 lookup main\n\
        5230:\tfrom all fwmark 0x80000/0xff0000 lookup default\n\
        5250:\tfrom all fwmark 0x80000/0xff0000 unreachable\n\
        5270:\tfrom all lookup 52\n\
        32766:\tfrom all lookup main\n\
        32767:\tfrom all lookup default\n";
    const RULES_OUT: &str = "0:\tfrom all lookup local\n\
        32766:\tfrom all lookup main\n\
        32767:\tfrom all lookup default\n";

    #[test]
    fn all_four_policy_rules_must_be_in() {
        assert!(has_policy_rules(RULES_IN));
        assert!(!has_policy_rules(RULES_OUT));
        for pref in ["5210:", "5230:", "5250:", "5270:"] {
            let missing: String = RULES_IN
                .lines()
                .filter(|l| !l.starts_with(pref))
                .map(|l| format!("{l}\n"))
                .collect();
            assert!(!has_policy_rules(&missing), "{pref} missing must fail");
            assert!(any_policy_rule(&missing), "the other three are still left");
        }
    }

    #[test]
    fn a_policy_rule_needs_its_own_action() {
        let wrong_table = RULES_IN.replace("lookup 52", "lookup 520");
        assert!(!has_policy_rules(&wrong_table));
        let no_mark = RULES_IN.replace(
            "5250:\tfrom all fwmark 0x80000/0xff0000 unreachable",
            "5250:\tfrom all unreachable",
        );
        assert!(!has_policy_rules(&no_mark));
    }

    #[test]
    fn any_leftover_priority_counts() {
        assert!(!any_policy_rule(RULES_OUT));
        assert!(!any_policy_rule(""));
        assert!(any_policy_rule("5250:\tfrom all unreachable\n"));
        assert!(!any_policy_rule("52500:\tfrom all lookup main\n"));
    }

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
