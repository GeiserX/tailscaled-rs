//! TEMPORARY: no exit node while the node runs in TUN mode.
//!
//! The engine at the current pin cannot run a TUN-mode exit node safely:
//!
//! - the node's own WireGuard, DERP and control sockets are not kept out of the tunnel, so routing
//!   the default route through the exit peer can take the node offline;
//! - there is no Linux policy-routing table (table 52) and no socket mark, so traffic the split
//!   default route does not match can go around the exit node;
//! - IPv6 is not routed through the exit node at all.
//!
//! The engine work that fixes this is in flight as one chain (underlay socket bypass, Linux table 52
//! rules, control socket bypass, the TUN default route, IPv6 and LAN access). Until the daemon is
//! pinned to an engine release that carries all of it, the daemon refuses every request that would
//! combine an exit node with TUN mode, and it never hands such an exit node to the engine. Netstack
//! mode (the default) is unaffected: its exit node only carries traffic sent through the daemon and
//! never touches the host's routes.
//!
//! **Removing the rule:** the pin bump to that engine release sets [`TUN_EXIT_NODE_BLOCKED`] to
//! `false`, or deletes this module and its call sites (each one calls a function below, so a search
//! for `tun_exit::` finds them all).

use anyhow::{Result, anyhow};

use crate::prefs::Prefs;

/// The switch. `true` while the engine pin lacks the TUN exit-node routing chain.
pub(crate) const TUN_EXIT_NODE_BLOCKED: bool = true;

/// The refusal every edit path returns. Says it is temporary and names the way that works today.
pub(crate) const REFUSAL: &str = "an exit node cannot be used in TUN mode yet: this daemon's \
     engine does not yet keep its own connections out of the tunnel or route IPv6 through the exit \
     node, so the node could go offline or leak traffic. This is temporary. Use an exit node in \
     netstack mode (`tnet up --no-tun --exit-node=<tailnet-IP>` for an unmanaged node, or `tnet \
     up --no-tun` if policy manages the exit node; restate any other non-default `up` settings), \
     or keep TUN mode without an exit node (`tnet set --exit-node=` for an \
     unmanaged node, or ask an administrator to change the policy or switch to netstack mode if \
     managed by policy)";

/// The health warning shown while saved prefs (or an administrator's policy) combine the two. The
/// node stays up; the exit node is not used.
pub(crate) const HEALTH_WARNING: &str = "An exit node is configured, but it is not in use because \
     this node runs in TUN mode, where exit nodes are temporarily unsupported. Traffic leaves \
     directly from this device. Clear the exit node (`tnet set --exit-node=` for an unmanaged \
     node, or ask an administrator to change the policy if managed by policy) or switch to \
     netstack mode (`tnet up --no-tun --exit-node=<tailnet-IP>` for an unmanaged node, or `tnet \
     up --no-tun` if policy manages the exit node; restate any other non-default `up` settings).";

/// Refuse a request whose RESULT would use an exit node in TUN mode.
///
/// `tun` and `exit_node` are the values the request would leave behind. `request_names_it` is
/// whether the request itself selects an exit node or turns TUN on: a request that does neither
/// (a plain `up` on boot, a `set --hostname`) is not refused for a combination saved earlier, so a
/// node with such saved prefs still comes up. [`engine_exit_node`] keeps the exit node out of the
/// engine in that case, and [`health_warning`] reports it.
///
/// Open work that adds other exit-node entry points (automatic selection) calls this same function.
pub(crate) fn check(tun: bool, exit_node: Option<&str>, request_names_it: bool) -> Result<()> {
    if TUN_EXIT_NODE_BLOCKED && request_names_it && tun && exit_node.is_some() {
        return Err(anyhow!(REFUSAL));
    }
    Ok(())
}

/// Any exit-node selector stored in `prefs`: concrete `exit_node` or non-empty `auto_exit_node`.
fn configured_exit_node(prefs: &Prefs) -> Option<&str> {
    prefs
        .exit_node
        .as_deref()
        .or_else(|| prefs.auto_exit_node.as_deref().filter(|e| !e.is_empty()))
}

/// Evaluate [`check`] for an `up` request against the current `prefs` and whether system policy
/// currently pins `ExitNodeIP`.
///
/// When `ExitNodeIP` is pinned by policy and the request does not explicitly select an exit node,
/// the inherited selector came from policy rather than an unmanaged user preference: allow TUN to
/// start (both with and without `--reset`), letting policy keep the selector in prefs while
/// [`engine_exit_node`] omits it from the engine config. Explicit exit-node selections and
/// unmanaged saved selectors are still refused when TUN is enabled.
///
/// `keep_tun` is [`UpOptions::preserve_tun_on_reset`](super::UpOptions::preserve_tun_on_reset):
/// the request keeps the saved TUN settings through `--reset` and writes none of its own, so the
/// check judges the saved TUN value, not the reset default or the request's TUN flag.
pub(crate) fn check_up(
    prefs: &Prefs,
    reset: bool,
    keep_tun: bool,
    opt_tun: Option<bool>,
    opt_exit_node: Option<Option<&str>>,
    policy_pinned: bool,
) -> Result<()> {
    let opt_tun = if keep_tun { None } else { opt_tun };
    let base_tun = (keep_tun || !reset) && prefs.tun_enabled;
    let base_exit = if reset || policy_pinned {
        None
    } else {
        configured_exit_node(prefs)
    };
    let tun = opt_tun.unwrap_or(base_tun);
    let exit = opt_exit_node.unwrap_or(base_exit);
    let names_it = matches!(opt_exit_node, Some(Some(_))) || opt_tun == Some(true);
    check(tun, exit, names_it)
}

/// Whether these prefs ask for a combination the daemon will not run.
pub(crate) fn suppressed(prefs: &Prefs) -> bool {
    TUN_EXIT_NODE_BLOCKED && prefs.tun_enabled && configured_exit_node(prefs).is_some()
}

/// The exit-node selector the engine gets for these prefs: the saved one, or `None` while
/// [`suppressed`].
pub(crate) fn engine_exit_node(prefs: &Prefs) -> Option<&str> {
    if suppressed(prefs) {
        return None;
    }
    prefs.exit_node.as_deref()
}

/// The auto exit-node expression the engine gets for these prefs: the saved one, or `None` while
/// [`suppressed`].
pub(crate) fn engine_auto_exit_node(prefs: &Prefs) -> Option<&str> {
    if suppressed(prefs) {
        return None;
    }
    prefs.auto_exit_node.as_deref().filter(|e| !e.is_empty())
}

/// The health warning for these prefs, if any.
pub(crate) fn health_warning(prefs: &Prefs) -> Option<&'static str> {
    suppressed(prefs).then_some(HEALTH_WARNING)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefs(tun: bool, exit: Option<&str>) -> Prefs {
        Prefs {
            tun_enabled: tun,
            exit_node: exit.map(str::to_string),
            ..Prefs::default()
        }
    }

    #[test]
    fn a_request_that_names_the_combination_is_refused() {
        let err = check(true, Some("100.64.0.9"), true).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("TUN mode") && msg.contains("temporary"),
            "{msg}"
        );
        assert!(
            msg.contains("--no-tun --exit-node=<tailnet-IP>"),
            "the refusal names the netstack recovery command with the exit node: {msg}"
        );
        assert!(
            msg.contains("non-default"),
            "the refusal notes other non-default up settings: {msg}"
        );
        assert!(
            msg.contains("policy"),
            "the refusal distinguishes policy-managed exit nodes: {msg}"
        );
        assert!(
            HEALTH_WARNING.contains("--no-tun --exit-node=<tailnet-IP>")
                && HEALTH_WARNING.contains("non-default")
                && HEALTH_WARNING.contains("policy"),
            "health warning covers recovery and policy guidance: {HEALTH_WARNING}"
        );
    }

    #[test]
    fn check_up_allows_inherited_policy_exit_node_with_tun() {
        let saved = prefs(false, Some("100.64.0.9"));
        // Inherited policy-pinned exit node: `up --tun` and `up --reset --tun` both pass.
        check_up(&saved, false, false, Some(true), None, true).unwrap();
        check_up(&saved, true, false, Some(true), None, true).unwrap();
        // Explicit `--exit-node` is still refused even when policy pins one.
        check_up(
            &saved,
            false,
            false,
            Some(true),
            Some(Some("100.64.0.9")),
            true,
        )
        .unwrap_err();
        // Unmanaged saved exit node is still refused on `up --tun` without `--reset`.
        check_up(&saved, false, false, Some(true), None, false).unwrap_err();
        // `--reset` clears an unmanaged saved exit node, so `up --reset --tun` passes.
        check_up(&saved, true, false, Some(true), None, false).unwrap();
    }

    /// A caller that may not change TUN settings keeps them through `up --reset`, so its exit node
    /// is judged against the saved TUN mode: refused on a TUN node, whatever TUN flag it sent. An
    /// owner reset still returns TUN to its default, so the same request passes.
    #[test]
    fn check_up_judges_kept_tun_settings_on_reset() {
        let tun_node = prefs(true, None);
        let exit = Some(Some("100.64.0.9"));
        check_up(&tun_node, true, true, None, exit, false).unwrap_err();
        check_up(&tun_node, true, true, Some(false), exit, false).unwrap_err();
        check_up(&tun_node, true, false, None, exit, false).unwrap();
        let netstack_node = prefs(false, None);
        check_up(&netstack_node, true, true, Some(true), exit, false).unwrap();
    }

    /// A policy pin refuses every explicit `--exit-node`, even one naming the pinned IP, so the
    /// netstack command shown for a managed node must not carry one; `up --no-tun` alone passes
    /// and keeps the pinned selector.
    #[test]
    fn managed_node_guidance_switches_to_netstack_without_an_exit_node_edit() {
        let managed = "`tnet up --no-tun` if policy manages the exit node";
        let unmanaged = "`tnet up --no-tun --exit-node=<tailnet-IP>` for an unmanaged node";
        for (name, text) in [("refusal", REFUSAL), ("health warning", HEALTH_WARNING)] {
            let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(
                text.contains(managed),
                "{name} lacks the managed command: {text}"
            );
            assert!(
                text.contains(unmanaged),
                "{name} lacks the unmanaged command: {text}"
            );
            assert!(text.contains("non-default"), "{name}: {text}");
        }
        let pinned_in_tun = prefs(true, Some("100.64.0.9"));
        check_up(&pinned_in_tun, false, false, Some(false), None, true).unwrap();
    }

    #[test]
    fn other_combinations_pass() {
        check(false, Some("100.64.0.9"), true).unwrap();
        check(true, None, true).unwrap();
        // A saved combination does not block an unrelated request; the engine is kept from it.
        check(true, Some("100.64.0.9"), false).unwrap();
    }

    #[test]
    fn saved_combination_keeps_the_exit_node_from_the_engine_and_warns() {
        let p = prefs(true, Some("exit-a"));
        assert_eq!(engine_exit_node(&p), None);
        assert_eq!(health_warning(&p), Some(HEALTH_WARNING));
        let netstack = prefs(false, Some("exit-a"));
        assert_eq!(engine_exit_node(&netstack), Some("exit-a"));
        assert_eq!(health_warning(&netstack), None);
        assert_eq!(health_warning(&prefs(true, None)), None);
    }

    #[test]
    fn auto_exit_node_follows_the_same_tun_rules() {
        let saved_auto = Prefs {
            tun_enabled: false,
            auto_exit_node: Some("any".into()),
            ..Prefs::default()
        };
        check_up(&saved_auto, false, false, Some(true), None, false).unwrap_err();
        check_up(&saved_auto, true, false, Some(true), None, false).unwrap();

        let tun_auto = Prefs {
            tun_enabled: true,
            auto_exit_node: Some("any".into()),
            ..Prefs::default()
        };
        assert!(suppressed(&tun_auto));
        assert_eq!(engine_auto_exit_node(&tun_auto), None);
        assert_eq!(health_warning(&tun_auto), Some(HEALTH_WARNING));
        assert!(!suppressed(&saved_auto));
        assert_eq!(engine_auto_exit_node(&saved_auto), Some("any"));
    }
}
