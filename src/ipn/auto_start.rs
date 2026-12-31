//! The start that the daemon makes by itself, without an operator's `up`: at boot, again after a
//! SIGHUP or by [`restart_loop`](super::restart_loop), after a `reload-config` on a node that is down,
//! and after a `switch`. All of them go through
//! [`Backend::begin_auto_start`], so the choice of the key and the checks are the same.

use anyhow::Result;
use secrecy::{ExposeSecret, SecretString};

use super::{
    Backend, PendingUp, SwitchOutcome, UpOptions, UpOrigin, build_device, build_until_settled,
    config, shutdown_orphan,
};

/// The start of the health warning about a start of the daemon's own that failed. `tnet status` looks
/// for it.
pub const WARN_NODE_NOT_STARTED: &str = "The node could not start";
/// The same for an engine that ended by itself.
pub const WARN_ENGINE_ENDED: &str = "The node is down, because its engine stopped";
/// Why a node that has an auth key in its config file is still not logged in. `tnet status` looks for it.
pub const WARN_FILE_KEY_REFUSED: &str = "The control server refused the AuthKey in the config \
     file. To log in with a key, put a new AuthKey in the file and run \"tnet reload-config\".";

/// Which auth key a start of the daemon's own may use.
#[derive(Clone)]
pub(super) enum StartKey {
    /// The key from the config file, or else the choice of [`Backend::begin_auto_start`].
    AsAtBoot(Option<SecretString>),
    /// A new key from the config file, because the server had ended the login. The login on record does
    /// not count until this one has worked.
    NewLogin(SecretString),
    /// None at all: the node starts with the login that it has.
    KeepLogin,
}

impl StartKey {
    /// The key from the config file, if this choice has one.
    pub(super) fn of_the_file(&self) -> Option<&SecretString> {
        match self {
            Self::AsAtBoot(key) => key.as_ref(),
            Self::NewLogin(key) => Some(key),
            Self::KeepLogin => None,
        }
    }
}

pub(super) type Shared = std::sync::Arc<tokio::sync::Mutex<Backend>>;

/// The auto-start against a shared [`Backend`], for the retry after a SIGHUP and for the starts of
/// [`restart_loop`](super::restart_loop). No operator asked for
/// it: it resumes the saved prefs, so a combination that only an operator's `up` is refused for does
/// not keep the node down. It uses the auth key of the start that failed, or none if that one used none
/// ([`Backend::retry_key`]).
///
/// The locked step that begins the bring-up decides, because a `down`, a `logout` or a `switch` can get
/// in before it. Nothing starts if the node is meant to be down, or if the daemon has not tried to start
/// this profile. Nothing starts either while the node starts already or is up: that start can have an
/// auth key that this one does not have.
pub async fn drive_auto_start(backend: &Shared) -> Result<()> {
    start_again(backend, None).await
}

/// [`drive_auto_start`], for the start that [`restart_loop`](super::restart_loop) planned in the
/// [`generation`](Backend::generation) `planned`. Somebody can decide something else before this gets
/// the lock, and then nothing starts.
pub(super) async fn start_again(backend: &Shared, planned: Option<u64>) -> Result<()> {
    let begun = {
        let mut be = backend.lock().await;
        if planned.is_some_and(|planned| planned != be.generation) {
            tracing::info!("auto-start retry: a newer decision has replaced the planned start");
            return Ok(());
        }
        let state = be.status_with_peers(false).await.state;
        if be.bring_up_in_flight() || matches!(state.as_str(), "Running" | "Starting") {
            tracing::info!("auto-start retry: the node is starting already or is up");
            return Ok(());
        }
        if !be.boot_attempted_up() {
            tracing::info!("auto-start retry: the daemon has not tried to start this profile");
            return Ok(());
        }
        // A key that the server has refused is not sent again.
        be.open_login();
        let key = be.retry_key.clone().unwrap_or(StartKey::AsAtBoot(None));
        // Without its node key the start would make a new one and stop at a login link. A key file that
        // cannot be read is not lost: the start repairs its mode, or fails and says why.
        if matches!(key, StartKey::KeepLogin) && super::is_missing(&be.key_path).await {
            tracing::warn!(
                "auto-start retry: the node key is gone, so the node has no login to start with; \
                 run `tnet reload-config` or `tnet up`"
            );
            return Ok(());
        }
        be.begin_auto_start(key).await?
    };
    let Some((pending, authkey)) = begun else {
        tracing::info!("auto-start retry: the node is meant to be down by now");
        return Ok(());
    };
    finish_auto_start(backend, pending, authkey).await
}

/// `switch`: [`Backend::switch_profile`], and then the start of the target, if that profile is meant to
/// be up and has its node key. Go does the same (`resetForProfileChangeLocked` ends with `startLocked`,
/// `ipn/ipnlocal/local.go:8947-9006`). The start gets no auth key: a key from the environment or the
/// policy is not meant for each profile that an operator switches to.
///
/// The start begins in the locked step of the switch, so a bring-up of the outgoing profile cannot come in
/// between. As in Go, the caller does not wait for the build. `tnet status` shows how it ends.
pub async fn drive_switch_profile(backend: &Shared, target: &str) -> Result<SwitchOutcome> {
    let mut be = backend.lock().await;
    let outcome = be.switch_profile(target).await?;
    let SwitchOutcome::Switched { id, .. } = &outcome else {
        return Ok(outcome);
    };
    if !be.wants_running() || super::is_missing(&be.key_path).await {
        return Ok(outcome);
    }
    let id = id.clone();
    let failed = |e: &anyhow::Error| {
        tracing::warn!(error = %format!("{e:#}"), "switch: the node did not start");
    };
    match be.begin_auto_start(StartKey::KeepLogin).await {
        Ok(Some((pending, authkey))) => {
            let backend = backend.clone();
            tokio::spawn(async move {
                let done = finish_auto_start(&backend, pending, authkey).await;
                done.unwrap_or_else(|e| failed(&e));
            });
            Ok(SwitchOutcome::Started { id, failed: None })
        }
        Ok(None) => Ok(outcome),
        Err(e) => {
            failed(&e);
            let why = be.failed_start_health();
            let failed = Some(why.unwrap_or_else(|| WARN_NODE_NOT_STARTED.to_string()));
            Ok(SwitchOutcome::Started { id, failed })
        }
    }
}

/// Build and install what [`Backend::begin_auto_start`] began, without the lock during the build.
pub(super) async fn finish_auto_start(
    backend: &Shared,
    pending: PendingUp,
    authkey: Option<SecretString>,
) -> Result<()> {
    build_until_settled(backend, pending, authkey, None, UpOrigin::Daemon, true).await
}

impl Backend {
    /// Start the node at boot if it is meant to be up. Returns whether it is up now.
    ///
    /// `config_authkey` is the key from the `--config` file. For a caller that is the only owner of
    /// the backend; [`drive_auto_start`] is the same for a shared one.
    pub async fn auto_start(&mut self, config_authkey: Option<SecretString>) -> Result<bool> {
        let Some((pending, authkey)) = self
            .begin_auto_start(StartKey::AsAtBoot(config_authkey))
            .await?
        else {
            return Ok(false);
        };
        let sent = authkey.clone();
        let built = self.build_and_install(pending, authkey).await;
        if let Err(e) = &built {
            self.record_failed_start(e, sent.as_ref());
        }
        built.map(|()| true)
    }

    /// Build the device of `pending` and install it, all while the caller owns the backend.
    pub(super) async fn build_and_install(
        &mut self,
        mut pending: PendingUp,
        authkey: Option<SecretString>,
    ) -> Result<()> {
        pending.has_credentials |= authkey.is_some();
        let built = build_device(&pending, authkey).await;
        // In practice nothing supersedes this build, so there is no orphan.
        let orphan = self.finish_up(pending, built).await?;
        shutdown_orphan(orphan).await;
        Ok(())
    }

    /// Begin the daemon's own start, or `None` if the node is meant to be down.
    ///
    /// The key for the registration, first match wins: the key from the config file,
    /// `TS_AUTH_KEY`, the node key that is saved, the `AuthKey` of the system policy. With
    /// [`StartKey::KeepLogin`] it is always the node key.
    pub(super) async fn begin_auto_start(
        &mut self,
        key: StartKey,
    ) -> Result<Option<(PendingUp, Option<SecretString>)>> {
        if !self.wants_running() {
            return Ok(None);
        }
        // A SIGHUP only tries a start again that this process has tried before.
        self.mark_boot_attempted_up();
        let env_authkey = || {
            config::env_auth_key()
                .filter(|k| !k.is_empty())
                .map(SecretString::from)
        };
        let keep_login = matches!(key, StartKey::KeepLogin);
        let retry_key = key.clone();
        let explicit = match key {
            StartKey::AsAtBoot(config_authkey) => config_authkey.or_else(env_authkey),
            StartKey::NewLogin(config_authkey) => Some(config_authkey),
            StartKey::KeepLogin => None,
        };
        let has_key = self.has_persisted_node_key().await;
        let (authkey, resuming) = resume_decision(has_key, explicit);
        log_resume_decision(resuming, authkey.is_some(), self.prefs_ephemeral());
        // Policy only when nothing else supplied a key.
        let authkey = match authkey {
            Some(key) => Some(key),
            None if keep_login => None,
            None => self.policy_auth_key(UpOrigin::Daemon).await,
        };
        let begun = self
            .begin_up_from(UpOptions::default(), None, UpOrigin::Daemon, None)
            .await;
        // Also if it failed, and after the bring-up, which forgets the choice of the start before.
        self.remember_start(retry_key);
        match begun {
            Ok(mut pending) => {
                if keep_login {
                    pending.start_with_the_login();
                } else {
                    // As for the auth key, a start at boot uses them also with a login.
                    config::use_env_workload_identity(&mut pending.config);
                }
                Ok(Some((pending, authkey)))
            }
            Err(e) => {
                self.record_failed_start(&e, authkey.as_ref());
                Err(e)
            }
        }
    }

    /// Remember the auth key of a start for its retry. In the locked step that replaces the device, or
    /// that finds that it stays: [`enrolment_loop`](super::enrolment_loop) looks again then, and forgets
    /// the choice if the node is `Running`.
    pub(super) fn remember_start(&mut self, key: StartKey) {
        self.retry_key = Some(key);
        let _ = self.lifecycle_tx.send(self.generation);
    }

    /// The choice of the last start, if that has the auth key of the config file and the login with that
    /// key is open: the control server has neither taken nor refused it. A server that does not answer, or
    /// answers with an error of its own, leaves the login open. Every build until then needs the key,
    /// whichever command asked for it. Go keeps the key in its control client in the same way.
    ///
    /// Ask before the device of that login is stopped, because the device has the answer. An answer is
    /// kept: after it, the key is forgotten.
    pub(super) fn open_login(&mut self) -> Option<StartKey> {
        let key = self.retry_key.clone();
        let key = key.filter(|key| key.of_the_file().is_some())?;
        let state = self.current_device_state();
        if state.as_ref().is_some_and(refuses_the_key) {
            self.forget_refused_key();
            return None;
        }
        if self.confirmed_server().is_some() {
            self.remember_start(StartKey::KeepLogin);
            return None;
        }
        Some(key)
    }

    /// The control server has refused the key of the config file. Later starts do without it, until the
    /// file has another one.
    pub(super) fn forget_refused_key(&mut self) {
        self.file_key_refused = true;
        self.remember_start(match self.is_enrolled() {
            true => StartKey::KeepLogin,
            false => StartKey::AsAtBoot(None),
        });
    }

    /// Keep why the daemon's own start failed, for `tnet status`: nobody waits for that start, so it
    /// has no command that could show the error. The next bring-up clears it. A failure that a newer
    /// bring-up or a `down` has overtaken does not count. Call it in the locked step that found the
    /// failure, so that the profile is still the one of that start.
    ///
    /// `authkey` is the key of that start: every user of the node can read the status, so the text must
    /// not contain it.
    pub(super) fn record_failed_start(
        &mut self,
        error: &anyhow::Error,
        authkey: Option<&SecretString>,
    ) {
        if self.device.is_some() || !self.wants_running() || self.bring_up_in_flight() {
            return;
        }
        // The cause alone, because the whole error can name files.
        let env_authkey = config::env_auth_key().map(SecretString::from);
        let keys = [authkey, env_authkey.as_ref()];
        let cause = without_secrets(&error.root_cause().to_string(), &keys);
        let cause = cause.trim_end_matches('.');
        self.failed_start = Some(format!("{WARN_NODE_NOT_STARTED}: {cause}"));
        self.plan_start_after(error);
        let _ = self.lifecycle_tx.send(self.generation);
    }

    /// The same for an engine that ended by itself. `router_warning` is what the engine last said about
    /// the routes and the firewall.
    pub(super) fn record_ended_engine(&mut self, router_warning: Option<String>) {
        let cause = router_warning.map(|warning| without_secrets(&warning, &[]));
        // Not "because of": the engine can also have ended for another reason.
        let last = |cause: String| {
            let cause = cause.trim_end_matches('.');
            format!(". The last router warning was: {cause}")
        };
        let cause = cause.map(last).unwrap_or_default();
        self.failed_start = Some(format!("{WARN_ENGINE_ENDED}{cause}"));
    }

    /// The health warning about a start that failed or an engine that ended, while the node is down
    /// because of it.
    pub(super) fn failed_start_health(&self) -> Option<String> {
        if self.device.is_some() || !self.wants_running() {
            return None;
        }
        let why = self.failed_start.as_ref()?;
        let next = self.next_start_health();
        let next = next.map(|next| format!(" {next}."));
        let next = next.unwrap_or_default();
        Some(format!("{why}.{next} The log of tailnetd has the details."))
    }
}

/// Whether the control server has given a clear no to the auth key of this device.
pub(super) fn refuses_the_key(state: &tailscale::DeviceState) -> bool {
    use tailscale::{DeviceState, RegistrationError};
    matches!(
        state,
        DeviceState::Failed(RegistrationError::AuthRejected(_))
    )
}

/// `text` without the given auth keys, without anything that looks like one, and without the credentials
/// of a URL. Headscale also has keys without a prefix, so the prefix alone does not find every key.
fn without_secrets(text: &str, keys: &[Option<&SecretString>]) -> String {
    let mut text = text.to_string();
    for key in keys.iter().flatten() {
        let key = key.expose_secret().trim();
        if !key.is_empty() {
            text = text.replace(key, "<redacted>");
        }
    }
    let text = crate::prefs::mask_auth_keys(&text);
    crate::prefs::redact_url_credentials_in_text(&text)
}

/// The resume-vs-fresh-auth decision, pure so it is unit-testable without an engine.
///
/// Returns `(authkey_to_use, resuming)`. We resume (no key) only when a persisted node key exists
/// AND no env key was provided; otherwise the env key (possibly `None`) governs. An explicit
/// `TS_AUTH_KEY` always wins, so an operator can force re-auth / rotate. With neither a persisted key
/// nor an env key, we still attempt `up(None)` so the engine yields the authoritative needs-login
/// state rather than the daemon guessing.
fn resume_decision(
    has_persisted_key: bool,
    env_authkey: Option<secrecy::SecretString>,
) -> (Option<secrecy::SecretString>, bool) {
    if has_persisted_key && env_authkey.is_none() {
        (None, true)
    } else {
        (env_authkey, false)
    }
}

/// Emit the operator-facing log line explaining which auth path the bring-up took.
fn log_resume_decision(resuming: bool, have_authkey: bool, ephemeral: bool) {
    if resuming {
        tracing::info!(
            "persisted intent is up and a persisted node key exists; \
             resuming registration without an auth key"
        );
        // Honest caveat: an ephemeral node (the default — see `ipn::Backend::build_config`) is
        // garbage-collected by control shortly after it disconnects, so its persisted key may
        // already be invalid after a reboot and this resume can still fail at registration. A
        // node meant to survive reboots and resume from its key alone needs `ephemeral = false`.
        if ephemeral {
            tracing::warn!(
                "node is configured ephemeral; control may have garbage-collected it after \
                 its last disconnect, so resume-without-authkey may fail — a node that must \
                 survive reboots needs ephemeral=false (or pass TS_AUTH_KEY to re-register)"
            );
        }
    } else if have_authkey {
        tracing::info!(
            "persisted intent is up; auto-starting with the auth key from the config file or TS_AUTH_KEY"
        );
    } else {
        // No key to resume from and none provided — surface why so the operator can act.
        tracing::warn!(
            "persisted intent is up but there is no persisted node key and no TS_AUTH_KEY; \
             cannot resume or authenticate — set TS_AUTH_KEY (or run `tnet up`) to register"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_status_never_shows_an_auth_key() {
        let without_prefix = sk("0123456789abcdef");
        let text = "bad key \"0123456789abcdef\", tskey-auth-kX-Y or hskey-auth-a_b-c, \
                    at http://user:pass@host/";
        let shown = without_secrets(text, &[Some(&without_prefix), Some(&sk("")), None]);
        for secret in ["0123456789abcdef", "kX-Y", "a_b-c", "pass"] {
            assert!(!shown.contains(secret), "{shown}");
        }
        assert!(
            shown.starts_with("bad key \"<redacted>\", tskey-"),
            "{shown}"
        );
        assert!(shown.ends_with("@host/"), "{shown}");
    }

    // `resume_decision` is the resume-vs-fresh-auth path selection shared by the boot and SIGHUP
    // auto-start paths. It is pure, so the four quadrants are table-testable without an engine — and
    // a regression here (e.g. inverting the priority so the env key loses to a persisted key) would
    // otherwise be invisible. `secrecy::SecretString` has no value-equality, so we assert on
    // `is_some()` + the `resuming` flag, which fully characterizes the decision.
    fn sk(s: &str) -> secrecy::SecretString {
        secrecy::SecretString::from(s.to_owned())
    }

    #[test]
    fn resume_decision_persisted_key_no_env_resumes() {
        // Persisted key, no env key → resume with NO auth key.
        let (key, resuming) = resume_decision(true, None);
        assert!(resuming);
        assert!(key.is_none());
    }

    #[test]
    fn resume_decision_env_key_always_wins() {
        // Env key present → fresh auth, even when a persisted key also exists (operator forcing a
        // re-pair / rotation must win over resume).
        let (key, resuming) = resume_decision(true, Some(sk("tskey-auth-x")));
        assert!(!resuming);
        assert!(key.is_some());

        let (key, resuming) = resume_decision(false, Some(sk("tskey-auth-x")));
        assert!(!resuming);
        assert!(key.is_some());
    }

    #[test]
    fn resume_decision_no_key_no_env_attempts_unauthed() {
        // Neither a persisted key nor an env key → not "resuming", and no key to send; the daemon
        // still attempts `up(None)` so the engine yields the authoritative needs-login state.
        let (key, resuming) = resume_decision(false, None);
        assert!(!resuming);
        assert!(key.is_none());
    }
}
