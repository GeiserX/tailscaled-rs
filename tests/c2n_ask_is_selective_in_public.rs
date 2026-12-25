//! The c2n ask in `docs/ENGINE_ASKS.md` must say which of control's requests this fork answers.
//!
//! Ask #43 asks the engine for one primitive, a way to register a control-to-node handler. It also
//! sorts upstream's ~20 c2n handlers into three lists: those the daemon would answer with that hook,
//! those the engine answers itself, and those that nothing answers. The `/debug/*` family is a remote
//! read of daemon internals *by the control plane*, and `docs/THREAT_MODEL.md` names a compromised
//! control plane as adversary (d). So each of those paths that is answered is named there too.
//!
//! `control_can_read_only_what_the_documents_say` in `src/ipn/late_start_tests.rs` compares the engine's
//! list with what the engine really answers.
//!
//! Here the lists are checked against each other, and against the two pref doc comments that point at
//! this ask for their missing behaviour. The paths are parsed out of the document rather
//! than written down here: a path this file never heard of is still held to the rule.
//!
//! Held with [`include_str!`], the same trick `tests/engine_ask_reason_covers_down.rs` and
//! `tests/engine_doc_publish_verdicts.rs` use to keep a document honest against something firmer
//! than the next editor's memory.

#[path = "support/source.rs"]
mod source;

const ASKS: &str = include_str!("../docs/ENGINE_ASKS.md");
const THREAT_MODEL: &str = include_str!("../docs/THREAT_MODEL.md");

/// Every c2n handler upstream registers at `0b1472be1ee128b85c6214f3076941d7ac5f877e` (v1.106.8),
/// method prefix dropped, each with the Go file that registers it. A census that misses one scopes
/// the hook against a table that is not upstream's. For a new Go version, take the list from
/// `git grep RegisterC2N` in Go's tree. The path that ends in a slash is a prefix.
const GO_C2N_HANDLERS: &[(&str, &str)] = &[
    ("/echo", "ipn/ipnlocal/c2n.go"),
    ("/logtail/flush", "ipn/ipnlocal/c2n.go"),
    ("/sockstats", "ipn/ipnlocal/c2n.go"),
    ("/debug/pprof/heap", "ipn/ipnlocal/c2n.go"),
    ("/debug/pprof/allocs", "ipn/ipnlocal/c2n.go"),
    ("/debug/goroutines", "ipn/ipnlocal/c2n.go"),
    ("/debug/prefs", "ipn/ipnlocal/c2n.go"),
    ("/debug/metrics", "ipn/ipnlocal/c2n.go"),
    ("/debug/component-logging", "ipn/ipnlocal/c2n.go"),
    ("/debug/logheap", "ipn/ipnlocal/c2n.go"),
    ("/debug/netmap", "ipn/ipnlocal/c2n.go"),
    ("/debug/health", "ipn/ipnlocal/c2n.go"),
    ("/netfilter-kind", "ipn/ipnlocal/c2n.go"),
    ("/update", "feature/clientupdate/clientupdate.go"),
    ("/posture/identity", "feature/posture/posture.go"),
    (
        "/appconnector/routes",
        "feature/appconnectors/appconnectors.go",
    ),
    ("/wol", "feature/wakeonlan/wakeonlan.go"),
    ("/vip-services", "ipn/ipnlocal/serve.go"),
    ("/tls-cert-status", "ipn/ipnlocal/cert.go"),
    ("/ssh/usernames", "ssh/tailssh/tailssh.go"),
    ("/debug/tka/log", "feature/tailnetlock/tailnetlock.go"),
    ("/debug/rejects", "feature/connreject/connreject.go"),
    (
        "/remoteapi/localapi/",
        "feature/remoteconfig/remoteconfig.go",
    ),
    ("/conn25/state", "feature/conn25/conn25.go"),
];

/// The ask, matched by its number so a retitle that keeps the ask intact still resolves.
const ASK_HEADING_PREFIX: &str = "## 43.";

/// The subsection naming what this fork would answer once the hook exists.
const ANSWERED_HEADING: &str = "### The handlers this fork would answer first";

/// The subsection naming what the engine answers without the hook.
const ENGINE_HEADING: &str = "### The handlers the engine answers itself";

/// The subsection naming what nothing answers, and why.
const DECLINED_HEADING: &str = "### The handlers nothing answers yet";

/// The threat-model section on what control can read.
const THREAT_HEADING: &str = "### 5.9 ";

/// The pref doc comments that record a reduction this ask is the mechanism behind, each paired with
/// the field's declaration as it is written in `Prefs`.
const REDUCED_PREFS: &[&str] = &["posture_checking", "auto_update_apply"];

/// Body of ask #43, heading excluded, up to the next top-level heading.
fn ask_section() -> &'static str {
    let start = ASKS.find(ASK_HEADING_PREFIX).unwrap_or_else(|| {
        panic!("docs/ENGINE_ASKS.md should still contain a `{ASK_HEADING_PREFIX}` section")
    });
    let body = &ASKS[start + ASK_HEADING_PREFIX.len()..];
    match body.find("\n## ") {
        Some(end) => &body[..end],
        None => body,
    }
}

/// Body of one `###` subsection of ask #43, heading excluded, up to the next `###`.
fn subsection(heading: &'static str) -> &'static str {
    let section = ask_section();
    let start = section
        .find(heading)
        .unwrap_or_else(|| panic!("ask #43 should still contain a `{heading}` subsection"));
    let body = &section[start + heading.len()..];
    match body.find("\n### ") {
        Some(end) => &body[..end],
        None => body,
    }
}

/// Every single-backtick code span in `text`, in order, contents only.
fn code_spans(text: &str) -> Vec<&str> {
    let mut spans = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find('`') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('`') else { break };
        spans.push(&after[..close]);
        rest = &after[close + 1..];
    }
    spans
}

/// The c2n request paths named in `text`, method prefix dropped and deduplicated.
///
/// A c2n path is written in this document the way control sends it: a code span that is either the
/// path itself (`` `/echo` ``) or an HTTP method and the path (`` `POST /update` ``). Everything
/// else in a code span — Go identifiers, Go source paths like `feature/posture/posture.go`, pref
/// names — is not a request path and is skipped, because only a leading `/` (after an optional
/// method) marks one.
fn c2n_paths(text: &str) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    for span in code_spans(text) {
        let candidate = match span.split_once(' ') {
            Some((method, rest)) if method.chars().all(|c| c.is_ascii_uppercase()) => rest,
            _ => span,
        };
        if !candidate.starts_with('/') {
            continue;
        }
        let path = candidate.trim().to_string();
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    paths
}

/// The section number a markdown heading opens with, if it opens with one: `"## 3. Adversaries"`
/// and `"### 5.4 Tailnet Lock is INERT"` are `3` and `5.4`. The trailing period is optional in
/// `docs/THREAT_MODEL.md` — `§3` writes one and `§5.4` does not — so it is not part of the number.
fn heading_number(line: &str) -> Option<&str> {
    let rest = line.strip_prefix('#')?.trim_start_matches('#').trim_start();
    let token = rest.split_whitespace().next()?.trim_end_matches('.');
    token
        .chars()
        .all(|c| c.is_ascii_digit() || c == '.')
        .then_some(token)
        .filter(|t| !t.is_empty())
}

/// The doc comment above a `Prefs` field, joined into one line.
fn pref_doc(field: &str) -> String {
    let prefs = source::body_of("struct Prefs");
    let (above, _) = prefs
        .split_once(&format!("    pub {field}: "))
        .unwrap_or_else(|| panic!("`Prefs` should still declare `{field}`"));
    let mut lines: Vec<&str> = above
        .lines()
        .rev()
        .map_while(|line| line.trim_start().strip_prefix("///"))
        .map(str::trim)
        .collect();
    lines.reverse();
    assert!(
        !lines.is_empty(),
        "`{field}` should still carry the doc comment that records what it cannot do"
    );
    lines.join(" ")
}

/// The `/debug/*` family is a remote read of daemon internals: the daemon promises none of it, and the
/// threat model names each path that returns something.
#[test]
fn every_debug_read_is_in_the_threat_model() {
    let promised = c2n_paths(subsection(ANSWERED_HEADING));
    assert!(
        !promised.iter().any(|p| p.starts_with("/debug")),
        "ask #43 lists a `/debug/*` path among the handlers the daemon would add: {promised:?}"
    );

    let (_, threat) = THREAT_MODEL
        .split_once(THREAT_HEADING)
        .expect("docs/THREAT_MODEL.md should say what control can read");
    let threat = c2n_paths(threat.split("\n## ").next().unwrap());
    // The engine has nothing behind these and answers with an error.
    let empty = ["/debug/logheap", "/debug/pprof/heap", "/debug/pprof/allocs"];
    let read: Vec<String> = c2n_paths(subsection(ENGINE_HEADING))
        .into_iter()
        .filter(|p| p.starts_with("/debug/") && p != "/debug/*" && !empty.contains(&p.as_str()))
        .collect();
    assert!(!read.is_empty(), "the ask names no debug path");
    for path in &read {
        assert!(
            threat.contains(path),
            "control can ask for `{path}`, and THREAT_MODEL §5.9 does not say what it returns"
        );
    }
}

/// A handler is on one list only: the lists say who answers it.
#[test]
fn no_handler_is_on_two_lists() {
    let lists = [ANSWERED_HEADING, ENGINE_HEADING, DECLINED_HEADING].map(subsection);
    let mut seen = Vec::new();
    for path in lists.into_iter().flat_map(c2n_paths) {
        assert!(!seen.contains(&path), "ask #43 has `{path}` on two lists");
        seen.push(path);
    }
}

/// Every threat-model section that the ask cites has to exist.
#[test]
fn the_asks_threat_model_citations_resolve() {
    let engine = subsection(ENGINE_HEADING);

    let mut cited = Vec::new();
    let mut rest = engine;
    while let Some(at) = rest.find('§') {
        let after = &rest[at + '§'.len_utf8()..];
        let number: String = after
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let number = number.trim_end_matches('.').to_string();
        if !number.is_empty() && !cited.contains(&number) {
            cited.push(number);
        }
        rest = after;
    }

    assert!(
        !cited.is_empty(),
        "the ask should cite the threat model for what control can read"
    );
    for number in &cited {
        assert!(
            THREAT_MODEL
                .lines()
                .any(|line| heading_number(line) == Some(number.as_str())),
            "ask #43 cites THREAT_MODEL §{number}, which docs/THREAT_MODEL.md has no heading for"
        );
    }
}

/// The prefs that document a reduction because of the missing c2n channel must point at this ask,
/// and the handler each of them names must be one the ask actually commits to answering first —
/// otherwise the pointer leads to a document that would not fix the pref.
#[test]
fn the_reduced_prefs_point_at_an_ask_that_covers_them() {
    let answered = c2n_paths(subsection(ANSWERED_HEADING));

    for field in REDUCED_PREFS {
        let doc = pref_doc(field);
        assert!(
            doc.contains("ask #43"),
            "`Prefs::{field}` documents behaviour the missing c2n channel costs it, so it should \
             name the ask that would restore it (`ask #43`)"
        );

        let needed = c2n_paths(&doc);
        assert!(
            !needed.is_empty(),
            "`Prefs::{field}` should name the c2n path that would answer for it, so a reader can \
             find the handler rather than the subsystem"
        );
        for path in &needed {
            assert!(
                answered.contains(path),
                "`Prefs::{field}` points at ask #43 for `{path}`, but that path is not among the \
                 handlers the ask would answer first ({answered:?}) — the pref's pointer leads \
                 nowhere"
            );
        }
    }
}

/// The bullet of the answered subsection whose bold lead names `path`, up to the next bullet.
fn answered_bullet(path: &str) -> &'static str {
    subsection(ANSWERED_HEADING)
        .split("\n- ")
        .skip(1)
        .find(|bullet| {
            bullet
                .lines()
                .next()
                .is_some_and(|lead| lead.starts_with("**") && lead.contains(path))
        })
        .unwrap_or_else(|| panic!("ask #43 should still answer `{path}` in its own bullet"))
}

/// Every upstream c2n handler is accounted for: it is on one of the three lists.
#[test]
fn the_census_names_every_handler_go_registers() {
    let lists = [ANSWERED_HEADING, ENGINE_HEADING, DECLINED_HEADING].map(subsection);
    let listed: Vec<String> = lists.into_iter().flat_map(c2n_paths).collect();

    for (path, go_file) in GO_C2N_HANDLERS {
        assert!(
            listed.iter().any(|p| p == path),
            "Go registers c2n `{path}` in `{go_file}`, but ask #43 does not say who answers it"
        );
    }
}

/// Go's `handleC2NUpdatePost` checks `Enabled` before `Supported`, so a node with the pref unset or
/// `false` answers `not enabled`; `not supported` is only the answer once the pref is `true`.
#[test]
fn post_update_refuses_not_enabled_before_not_supported() {
    let bullet = answered_bullet("/update");
    let not_enabled = bullet.find("\"not enabled\"").unwrap_or_else(|| {
        panic!(
            "ask #43's `/update` handler omits Go's `\"not enabled\"` refusal, which is what \
             `POST /update` answers while `Prefs::auto_update_apply` is unset or false"
        )
    });
    let not_supported = bullet
        .find("\"not supported\"")
        .expect("ask #43's `/update` handler should still carry Go's `\"not supported\"` refusal");
    assert!(
        not_enabled < not_supported,
        "ask #43 should give `\"not enabled\"` before `\"not supported\"`, in \
         `handleC2NUpdatePost`'s order"
    );
}

/// Go decides `PostureDisabled` from the `PostureChecking` policy's `ShouldEnable` over the pref,
/// not from the pref alone, and the daemon's syspolicy must carry that key for the handler to read.
#[test]
fn posture_disabled_honours_the_posture_checking_policy() {
    let bullet = answered_bullet("/posture/identity");
    assert!(
        bullet.contains("`PostureChecking` policy") && bullet.contains("should_enable"),
        "ask #43's `/posture/identity` handler must let the `PostureChecking` policy override \
         `Prefs::posture_checking` through `PreferenceOption::should_enable`, as Go's \
         `choice.ShouldEnable(prefs.PostureChecking())` does"
    );
    assert!(
        bullet.contains("failed policy read"),
        "ask #43's `/posture/identity` handler must say a failed `PostureChecking` read leaves the \
         pref to decide, as Go's handler logs the error and falls through to `ShouldEnable`"
    );
    let definition = "def(\"PostureChecking\", ValueType::PreferenceOption)";
    assert!(
        source::sources()
            .iter()
            .any(|s| s.code.contains(definition)),
        "src/ should still register `PostureChecking` as a PreferenceOption, the policy ask #43's \
         posture handler reads"
    );
}
