//! Whether two control-server URLs name the same server.
//!
//! Another control server means another registration: the node key is not known there. So Go's `up`
//! refuses to change the server of a Running node without `--force-reauth` (`cmd/tailscale/cli/up.go`,
//! `can't change --login-server without --force-reauth`), and `--force-reauth` keeps the node key
//! only when the server stays (see [`crate::ipn::Backend::begin_up`]).
//!
//! The URLs compared here are the ones the engine is built with
//! ([`control_server`](super::config::control_server)), not the saved pref. A node without a saved
//! URL talks to `TS_CONTROL_URL` when that is set, which need not be the default server.

/// The two default Tailscale control servers, which Go treats as interchangeable
/// (`ipn.IsLoginServerSynonym`, `ipn/prefs.go`).
const LOGIN_SERVER_SYNONYMS: [&str; 2] = [
    "https://login.tailscale.com/",
    "https://controlplane.tailscale.com/",
];

/// Whether this is Tailscale's own control server, under either of its names.
pub(super) fn is_default(server: &url::Url) -> bool {
    LOGIN_SERVER_SYNONYMS.contains(&server.as_str())
}

/// Whether two URLs name the same control server.
pub(super) fn same_server(a: &url::Url, b: &url::Url) -> bool {
    a == b || (is_default(a) && is_default(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_two_default_names_are_synonyms() {
        let url = |s: &str| s.parse::<url::Url>().unwrap();
        let (login, plane) = (
            url("https://login.tailscale.com"),
            url("https://controlplane.tailscale.com"),
        );
        let (custom, other) = (url("https://hs.example.com"), url("https://other.example"));
        assert!(is_default(&login) && is_default(&plane) && !is_default(&custom));
        assert!(same_server(&login, &plane) && same_server(&plane, &login));
        assert!(same_server(&custom, &url("https://hs.example.com/")));
        assert!(!same_server(&custom, &other));
        assert!(!same_server(&custom, &login) && !same_server(&login, &custom));
        // Another scheme or port is another server.
        assert!(!is_default(&url("http://login.tailscale.com")));
        assert!(!same_server(&custom, &url("https://hs.example.com:8443")));
    }
}
