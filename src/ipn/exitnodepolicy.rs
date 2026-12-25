//! The exit-node edit gate — the refusal an administrator's `ExitNodeID` or `ExitNodeIP` policy is owed, and the
//! bounded exemption `ExitNode.AllowOverride` buys.
//!
//! This is the exit-node half of Go's `checkEditPrefsAccessLocked` (`ipn/ipnlocal/local.go`), which
//! runs before a prefs edit is applied: when the edit touches the exit node and the policy manages
//! it, the edit is rejected with `exit node cannot be changed: managed by policy`
//! (`fmt.Errorf("exit node cannot be changed: %w", errManagedByPolicy)`). It is the same shape as
//! the always-on disconnect gate next door ([`alwayson`](super::alwayson)), for the same reason: a
//! policy that only *re-applies* the administrator's value silently overwrites whatever the operator
//! typed, so the command reports success and does the opposite of what it says.
//!
//! Four answers, in this order:
//!
//! 1. the edit does not name an exit node → [`ExitNodeEdit::Untouched`]. Go masks on
//!    `mp.ExitNodeIDSet || mp.ExitNodeIPSet || mp.AutoExitNodeSet`, so a `set --hostname` under an
//!    exit-node policy is not an exit-node edit and is not gated.
//! 2. neither `ExitNodeID` nor `ExitNodeIP` is configured → [`ExitNodeEdit::NoOverride`]: an ordinary
//!    edit on an unmanaged node, which is the overwhelmingly common case (no policy file at all).
//! 3. managed, and `ExitNode.AllowOverride` unset or false → **refused**
//!    ([`ExitNodeEditRefused::ManagedByPolicy`]).
//! 4. managed, override allowed → the edit is accepted **unless it would turn off an exit node that
//!    is in use**, which Go refuses with the same message (its `changeDisablesExitNodeLocked` guard):
//!    the administrator allowed the user to move the egress, not to turn it off. An accepted edit
//!    that differs from what the policy requires is an [`ExitNodeEdit::Override`], the exemption the
//!    backend then remembers; one that names the required node is [`ExitNodeEdit::NoOverride`],
//!    because there is nothing to exempt.
//!
//! "Managed" is Go's `HasAnyOf(pkey.ExitNodeID, pkey.ExitNodeIP)`: a configured key counts even when
//! its value is empty or unusable.
//!
//! ## The window an override buys
//!
//! An accepted override would be undone at the very next reconcile point, because
//! [`syspolicy::apply_to_prefs`](super::syspolicy::apply_to_prefs) re-applies the required value after
//! every prefs write. Go's answer is `b.overrideExitNodePolicy`, and it is ported whole:
//! [`Backend::override_exit_node_policy`](super::Backend::override_exit_node_policy) suppresses that
//! re-apply while the override stands, and is cleared on exactly the events Go clears it on — the
//! node connecting or disconnecting, a profile switch, and the administrator changing `ExitNodeID`,
//! `ExitNodeIP` or `ExitNode.AllowOverride`. An exemption that is never cleared would be worse than
//! one that never existed: the administrator's pin would survive in the policy file and nowhere else.
//!
//! Upstream: `ipn/ipnlocal/local.go` (`checkEditPrefsAccessLocked`, `changeDisablesExitNodeLocked`,
//! `onEditPrefsLocked`, `sysPolicyChanged`) @ `bbcd7d1fc2054b9189ebc1531acf74bd880ca0c8`.

use super::syspolicy::ExitNodePolicy;
use crate::prefs::ExitNodeChoice;

/// An exit-node edit the policy refused, and the message Go prints for it.
///
/// One variant because Go has one error site: both the "no override allowed" case and the "override
/// allowed but this edit turns the exit node off" case produce `exit node cannot be changed: managed
/// by policy`. Splitting them here would invent a distinction an operator comparing `tnet` against
/// `tailscale` would not see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitNodeEditRefused {
    /// The effective policy pins the exit node and this edit is not one it permits.
    ManagedByPolicy,
}

impl ExitNodeEditRefused {
    /// Go's message for this refusal, verbatim.
    pub const fn message(self) -> &'static str {
        // `fmt.Errorf("exit node cannot be changed: %w", errManagedByPolicy)`, where
        // `errManagedByPolicy = errors.New("managed by policy")`.
        match self {
            Self::ManagedByPolicy => "exit node cannot be changed: managed by policy",
        }
    }
}

impl std::fmt::Display for ExitNodeEditRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ExitNodeEditRefused {}

/// What a permitted edit means for the standing exit-node exemption — the bookkeeping half of Go's
/// `onEditPrefsLocked`, decided by the same function that decided whether to allow the edit at all
/// so the two can never disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExitNodeEdit {
    /// The edit does not name an exit node, so it says nothing about the exemption: whatever stood
    /// before still stands. Go's mask guard.
    Untouched,
    /// The edit names an exit node and leaves nothing to exempt — either no policy pins one, or the
    /// operator picked the pinned node itself. Any standing exemption ends.
    NoOverride,
    /// The operator picked a different node than the policy's, as `ExitNode.AllowOverride` permits.
    /// The exemption is granted: the re-apply must leave this choice alone until something clears
    /// it.
    Override,
}

/// Decide whether this edit may change the exit node, and what it means for the exemption — Go's
/// `checkEditPrefsAccessLocked` exit-node arm together with the `onEditPrefsLocked` assignment that
/// follows it.
///
/// `named` is the edit as `up`/`set` carry it: the outer `Option` is the "unchanged unless named"
/// sentinel (`None` = this command did not mention `--exit-node`) and the inner one is the value,
/// where `None` is `--exit-node=` — the clear. `policy` is
/// [`syspolicy::exit_node_policy`](super::syspolicy::exit_node_policy)'s answer, passed in rather
/// than read here so the decision is testable without the process-global policy registry — the same
/// split the policy module uses throughout.
///
/// `in_use` is whether the prefs name an exit node now.
///
/// Pure, so it runs before a single pref is mutated or persisted: a refused edit leaves the node
/// exactly as it was, which is the whole point of a gate that sits in front of the write.
pub(super) fn check_exit_node_edit(
    named: Option<Option<&str>>,
    policy: &ExitNodePolicy,
    in_use: bool,
) -> Result<ExitNodeEdit, ExitNodeEditRefused> {
    // (1) Go's mask: an edit that does not touch the exit node is not an exit-node edit.
    let Some(wanted) = named else {
        return Ok(ExitNodeEdit::Untouched);
    };
    // (2) Nothing configured, nothing to manage.
    let ExitNodePolicy::Managed {
        required,
        allow_override,
    } = policy
    else {
        return Ok(ExitNodeEdit::NoOverride);
    };
    // (3) The default, and (4) Go's `changeDisablesExitNodeLocked`: an override may move the egress,
    // never turn it off.
    let disables = wanted.is_none() && in_use;
    if !allow_override || disables {
        return Err(ExitNodeEditRefused::ManagedByPolicy);
    }
    // Go `onEditPrefsLocked`: it is an override when applying the policy would change the result.
    let overrides = required.is_some() && wanted.map(ExitNodeChoice::from_arg) != *required;
    Ok(if overrides {
        ExitNodeEdit::Override
    } else {
        ExitNodeEdit::NoOverride
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn managed(required: Option<ExitNodeChoice>, allow_override: bool) -> ExitNodePolicy {
        ExitNodePolicy::Managed {
            required,
            allow_override,
        }
    }

    /// An administrator who set `ExitNodeIP` and nothing else.
    fn pinned() -> ExitNodePolicy {
        managed(Some(ExitNodeChoice::from_arg("100.64.0.9")), false)
    }

    /// The same pin, with the administrator's opt-in to user overrides.
    fn pinned_with_override() -> ExitNodePolicy {
        managed(Some(ExitNodeChoice::from_arg("100.64.0.9")), true)
    }

    /// A node no administrator has managed: the gate is invisible, whatever the edit says.
    #[test]
    fn an_unmanaged_node_may_change_its_exit_node_freely() {
        let unmanaged = ExitNodePolicy::default();
        for named in [None, Some(None), Some(Some("100.64.0.3")), Some(Some(""))] {
            let expected = match named {
                None => ExitNodeEdit::Untouched,
                Some(_) => ExitNodeEdit::NoOverride,
            };
            assert_eq!(
                check_exit_node_edit(named, &unmanaged, true),
                Ok(expected),
                "with no policy pinning an exit node nothing may be refused ({named:?})"
            );
        }
    }

    /// The bead's case: the policy pins a node, the operator names another, and the answer is a
    /// visible error rather than a success that stores the administrator's value.
    #[test]
    fn a_pinned_exit_node_refuses_every_edit_that_names_one() {
        for named in [Some(None), Some(Some("100.64.0.3")), Some(Some("peer-a"))] {
            assert_eq!(
                check_exit_node_edit(named, &pinned(), true),
                Err(ExitNodeEditRefused::ManagedByPolicy),
                "a pinned exit node is not the operator's to move ({named:?})"
            );
        }
        assert_eq!(
            ExitNodeEditRefused::ManagedByPolicy.to_string(),
            "exit node cannot be changed: managed by policy",
            "Go's message, verbatim"
        );
        // Even re-typing the policy's own value is refused without the override key: Go gates on the
        // mask, not on whether the edit would change anything.
        assert_eq!(
            check_exit_node_edit(Some(Some("100.64.0.9")), &pinned(), true),
            Err(ExitNodeEditRefused::ManagedByPolicy)
        );
    }

    /// A policy that pins an exit node still leaves every other pref alone — the mask guard. Without
    /// it, `tnet set --hostname kiosk-3` on a managed node would be refused for naming no exit node
    /// at all.
    #[test]
    fn an_edit_that_names_no_exit_node_is_never_gated() {
        for policy in [ExitNodePolicy::default(), pinned(), pinned_with_override()] {
            assert_eq!(
                check_exit_node_edit(None, &policy, true),
                Ok(ExitNodeEdit::Untouched),
                "{policy:?}"
            );
        }
    }

    /// The administrator's opt-in: the egress may move, and the move is remembered.
    #[test]
    fn an_allowed_override_may_move_the_egress() {
        assert_eq!(
            check_exit_node_edit(Some(Some("100.64.0.3")), &pinned_with_override(), true),
            Ok(ExitNodeEdit::Override),
            "ExitNode.AllowOverride exists precisely so a user may pick a different node"
        );
        // Picking the policy's own node is not an override, so it ends any that stood — Go clears
        // the flag when the user switches back to the state the policy requires.
        assert_eq!(
            check_exit_node_edit(Some(Some("100.64.0.9")), &pinned_with_override(), true),
            Ok(ExitNodeEdit::NoOverride)
        );
    }

    /// The bound on the opt-in: an override can move the egress but never turn it off.
    #[test]
    fn an_allowed_override_may_not_disable_the_exit_node() {
        assert_eq!(
            check_exit_node_edit(Some(None), &pinned_with_override(), true),
            Err(ExitNodeEditRefused::ManagedByPolicy),
            "`--exit-node=` under a pinning policy is a disconnect from the administrator's egress, \
             which is what Go's changeDisablesExitNodeLocked refuses"
        );
    }

    /// Go's `changeDisablesExitNodeLocked` lets `--exit-node=` pass when no exit node is in use, and
    /// the policy still counts as overridden.
    #[test]
    fn clearing_is_allowed_only_while_no_exit_node_is_in_use() {
        assert_eq!(
            check_exit_node_edit(Some(None), &pinned_with_override(), false),
            Ok(ExitNodeEdit::Override)
        );
        assert_eq!(
            check_exit_node_edit(Some(None), &pinned(), false),
            Err(ExitNodeEditRefused::ManagedByPolicy)
        );
    }

    /// An ID and `auto:` in the policy are compared as what they are: the operator's value is an
    /// address, a name or automatic mode, never an ID.
    #[test]
    fn an_id_and_an_expression_are_overridden_by_anything_else() {
        let id = managed(Some(ExitNodeChoice::StableId("nABC123CNTRL".into())), true);
        let auto = managed(Some(ExitNodeChoice::Auto("any".into())), true);
        for (policy, named, expected) in [
            (&id, "100.64.0.9", ExitNodeEdit::Override),
            (&id, "nABC123CNTRL", ExitNodeEdit::Override),
            (&id, "auto:any", ExitNodeEdit::Override),
            (&auto, "auto:any", ExitNodeEdit::NoOverride),
            (&auto, "100.64.0.9", ExitNodeEdit::Override),
        ] {
            assert_eq!(
                check_exit_node_edit(Some(Some(named)), policy, true),
                Ok(expected),
                "{policy:?} {named}"
            );
        }
    }

    /// A configured key with an unusable value still locks the preference, as Go's `HasAnyOf` does.
    #[test]
    fn a_managed_policy_without_a_usable_value_still_locks() {
        assert_eq!(
            check_exit_node_edit(Some(Some("100.64.0.3")), &managed(None, false), true),
            Err(ExitNodeEditRefused::ManagedByPolicy)
        );
        assert_eq!(
            check_exit_node_edit(Some(Some("100.64.0.3")), &managed(None, true), true),
            Ok(ExitNodeEdit::NoOverride)
        );
    }
}
