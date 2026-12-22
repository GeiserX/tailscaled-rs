//! Go v1.106.0 parity: `status` on a node that is not up (`cmd/tailscale/cli/status.go:140-157`) and
//! the "System DNS configuration" section of `dns status` (`cmd/tailscale/cli/dns-status.go:330-374`).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Run `tnet` against a stub daemon that answers each request `cmd` with its canned line.
fn tnet(args: &[&str], replies: &'static [(&'static str, &'static str)]) -> Output {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("tnet-ssd-{}-{id}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = BufReader::new(stream.unwrap());
            let mut line = String::new();
            while stream.read_line(&mut line).unwrap_or(0) > 0 {
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let reply = replies
                    .iter()
                    .find(|(cmd, _)| req["cmd"] == *cmd)
                    .map(|(_, reply)| *reply)
                    .unwrap_or(r#"{"kind":"error","message":"unexpected request"}"#);
                writeln!(stream.get_mut(), "{reply}").unwrap();
                line.clear();
            }
        }
    });
    let out = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&path)
        .args(args)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    out
}

/// stdout, stderr and exit code of `status`, which must print nothing but Go's text.
fn check_status(reply: &'static [(&'static str, &'static str)], want: &str, code: i32) {
    let out = tnet(&["status"], reply);
    assert_eq!(String::from_utf8_lossy(&out.stdout), want);
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
}

#[test]
fn status_of_a_node_that_is_not_up_is_gos_line_and_exit_1() {
    // Health is printed only in NoState (Go `status.go:151-154`).
    check_status(
        &[(
            "status",
            r#"{"kind":"status","state":"Stopped","health":["Tailscale is stopped."]}"#,
        )],
        "Tailscale is stopped.\n",
        1,
    );
    check_status(
        &[("status", r#"{"kind":"status","state":"NeedsLogin"}"#)],
        "Logged out.\n",
        1,
    );
    check_status(
        &[(
            "status",
            r#"{"kind":"status","state":"NeedsLogin","auth_url":"https://login.example.com/a/1"}"#,
        )],
        "Logged out.\nLog in at: https://login.example.com/a/1\n",
        1,
    );
    check_status(
        &[("status", r#"{"kind":"status","state":"NeedsMachineAuth"}"#)],
        "Machine is not yet approved by tailnet admin.\n",
        1,
    );
    check_status(
        &[(
            "status",
            r#"{"kind":"status","state":"NoState","health":["no network"]}"#,
        )],
        "# Health check:\n#     - no network\n\nunexpected state: NoState\n",
        1,
    );
}

#[test]
fn status_json_and_a_starting_node_are_not_gated() {
    let out = tnet(
        &["status", "--json"],
        &[("status", r#"{"kind":"status","state":"Stopped"}"#)],
    );
    assert!(out.status.success(), "{out:?}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["BackendState"], "Stopped");

    let out = tnet(
        &["status"],
        &[("status", r#"{"kind":"status","state":"Starting"}"#)],
    );
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("Starting"));
}

/// Go has no such field, so its text stays alone on stdout and the reason goes to stderr.
#[test]
fn status_keeps_a_registration_failure_on_stderr() {
    let out = tnet(
        &["status"],
        &[(
            "status",
            r#"{"kind":"status","state":"NeedsLogin","error":"invalid key"}"#,
        )],
    );
    assert_eq!(out.stdout, b"Logged out.\n");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("registration failed: invalid key"),
        "{stderr}"
    );
}

const DNS_STATUS: (&str, &str) = ("dns_status", r#"{"kind":"dns_status","magic_dns":true}"#);
const INTRO: &str = "=== System DNS configuration ===\n\nThis is the DNS configuration that Tailscale \
believes your operating system is using.\nTailscale may use this configuration if 'Override Local DNS' \
is disabled in the admin console,\nor if no resolvers are provided by the coordination server.\n\n";

/// The system DNS section of a `dns status` run: from its heading up to the closing note.
fn system_section(args: &[&str], replies: &'static [(&'static str, &'static str)]) -> String {
    let out = tnet(args, replies);
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    let start = text
        .find("=== System DNS configuration ===")
        .unwrap_or_else(|| panic!("no system DNS section: {text}"));
    let end = text.find("\n(note:").unwrap();
    text[start..end].to_string()
}

#[test]
fn dns_status_prints_gos_system_dns_section() {
    const REPLIES: &[(&str, &str)] = &[
        DNS_STATUS,
        (
            "dns_os_config",
            r#"{"kind":"dns_os_config","nameservers":["192.0.2.53","2001:db8::53"],"search_domains":["lan"],"match_domains":["corp.example"]}"#,
        ),
    ];
    let short = format!(
        "{INTRO}Nameservers:\n  - 192.0.2.53\n  - 2001:db8::53\n\nSearch domains:\n  - lan\n"
    );
    assert_eq!(system_section(&["dns", "status"], REPLIES), short);
    assert_eq!(
        system_section(&["dns", "status", "--all"], REPLIES),
        format!("{short}\nMatch domains:\n  - corp.example\n")
    );

    let out = tnet(&["dns", "status", "--json"], REPLIES);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        v["SystemDNS"],
        serde_json::json!({
            "Nameservers": ["192.0.2.53", "2001:db8::53"],
            "SearchDomains": ["lan"],
            "MatchDomains": ["corp.example"],
        })
    );
    assert!(v.get("SystemDNSError").is_none(), "{v}");
}

#[test]
fn dns_status_prints_gos_lines_for_an_empty_system_config() {
    assert_eq!(
        system_section(
            &["dns", "status", "--all"],
            &[DNS_STATUS, ("dns_os_config", r#"{"kind":"dns_os_config"}"#)]
        ),
        format!(
            "{INTRO}Nameservers:\n  (no nameservers found, DNS queries might fail\nunless the \
             coordination server is providing a nameserver)\n\nSearch domains:\n  (no search domains \
             found)\n\nMatch domains:\n  (no match domains found)\n"
        )
    );
}

#[test]
fn dns_status_reports_a_system_dns_error_inside_the_section() {
    const UNSUPPORTED: &[(&str, &str)] = &[
        DNS_STATUS,
        (
            "dns_os_config",
            r#"{"kind":"error","message":"getting OS base config is not supported"}"#,
        ),
    ];
    assert_eq!(
        system_section(&["dns", "status"], UNSUPPORTED),
        format!(
            "{INTRO}  (reading the system DNS configuration is not supported on this platform)\n"
        )
    );
    let out = tnet(&["dns", "status", "--json"], UNSUPPORTED);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["SystemDNSError"], "not supported on this platform");
    assert!(v.get("SystemDNS").is_none(), "{v}");

    // A caller without write access (Go names the 403 "Access denied").
    assert_eq!(
        system_section(
            &["dns", "status"],
            &[
                DNS_STATUS,
                (
                    "dns_os_config",
                    r#"{"kind":"error","message":"dns-osconfig dump access denied"}"#
                )
            ]
        ),
        format!(
            "{INTRO}  (failed to read system DNS configuration: Access denied: dns-osconfig dump \
             access denied)\n"
        )
    );
}
