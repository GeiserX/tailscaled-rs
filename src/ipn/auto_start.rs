//! The start that the daemon makes by itself, without an operator's `up`: at boot, again after a
//! SIGHUP or by [`restart_loop`](super::restart_loop), after a `reload-config` on a node that is down,
//! and after a `switch`. All of them go through
//! [`Backend::begin_auto_start`], so the choice of the key and the checks are the same.

use anyhow::Result;
use secrecy::{ExposeSecret, SecretString};
use tailscale::{DeviceState, RegistrationError};

use super::{
    Backend, PendingUp, SwitchOutcome, UpOptions, UpOrigin, build_device, build_until_settled,
    config, confirms_enrolment, login_server_name, names_login_server, shutdown_orphan,
};

/// The start of the health warning about a start of the daemon's own that failed. `tnet status` looks
/// for it.
pub const WARN_NODE_NOT_STARTED: &str = "The node could not start";
/// The same for an engine that ended by itself.
pub const WARN_ENGINE_ENDED: &str = "The node is down, because its engine stopped";
/// Why a node that has an auth key in its config file is still not logged in. `tnet status` looks for it.
pub const WARN_FILE_KEY_REFUSED: &str = "The control server refused the AuthKey in the config \
     file. To log in with a key, put a new AuthKey in the file and run \"tnet reload-config\".";

/// What a start of the daemon's own does without the key of the config file ([`FileLogin`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StartKey {
    /// The choice of [`Backend::begin_auto_start`].
    AsAtBoot,
    /// No auth key: the node starts with the login that it has.
    KeepLogin,
}

/// The login that the auth key of the config file is for, until the control server takes the key. Every
/// build for that server gets the key, whichever command asked for the build, because a server that does not
/// answer, or answers with an error of its own, leaves the login open. Go keeps the key in its control
/// client in the same way. In memory only: the key must not reach a file or the log.
///
/// `None` in [`Backend::file_login`] means that no build needs a key of the file. That is so once the server
/// has registered a device that got the key. If the node still had a good login, the server can have
/// registered it for that one: the key may be unused then, but nobody needs it. When that login ends, a
/// reload decides again, as for each key that a node with a good login did not need.
#[derive(Clone, Debug)]
pub(super) struct FileLogin {
    key: SecretString,
    /// The server that the file named, without credentials.
    server: String,
    /// The login on record does not count until this one has worked: the server had ended it.
    renews: bool,
    /// The server gave a clear no to the key. It is not sent again, and `tnet status` says so.
    pub(super) refused: bool,
    /// The device that was built for this login and is installed now. Another device says nothing about
    /// it.
    pub(super) device: Option<FileDevice>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FileDevice {
    /// The [`generation`](Backend::generation) at which the device was installed.
    pub(super) installed: u64,
    /// Whether it got the key. It does not after a refusal.
    has_key: bool,
}

/// What a control server says about the key of the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FileAnswer {
    /// The node is registered.
    Taken,
    Refused,
}

impl FileDevice {
    /// The answer in `state`, if there is one. A key is only for the first registration of a device, so each
    /// state that comes after the registration is an answer to it. Without the key, an ended login can be
    /// the one of before.
    pub(super) fn answer(self, state: &DeviceState) -> Option<FileAnswer> {
        match state {
            DeviceState::Failed(RegistrationError::AuthRejected(_)) if self.has_key => {
                Some(FileAnswer::Refused)
            }
            DeviceState::Running | DeviceState::NeedsMachineAuth => Some(FileAnswer::Taken),
            state => (self.has_key && confirms_enrolment(state)).then_some(FileAnswer::Taken),
        }
    }
}

impl FileLogin {
    pub(super) fn new(key: SecretString, server: &url::Url, renews: bool) -> Self {
        Self {
            key,
            server: login_server_name(server),
            renews,
            refused: false,
            device: None,
        }
    }

    pub(super) fn is_at(&self, server: &url::Url) -> bool {
        names_login_server(Some(&self.server), server)
    }

    pub(super) fn has(&self, key: &SecretString) -> bool {
        self.key.expose_secret() == key.expose_secret()
    }

    /// Whether a reload that finds `key` in the file goes on with this login or begins a new one, although
    /// the node has a login on record. While a start at boot is open, nobody knows if the login on record
    /// has ended. Another key then ends this login, and is used by the next reload that finds the login on
    /// record ended.
    pub(super) fn wants(&self, key: &SecretString) -> bool {
        match self.refused {
            true => !self.has(key),
            false => self.renews || self.has(key),
        }
    }
}

/// What a bring-up does with [`Backend::file_login`], in the step after the old device has stopped. Until
/// then nothing changes, because the bring-up can fail and leave that device as it is.
#[derive(Debug, Default)]
pub(super) enum FileChange {
    /// The key is for this bring-up too, if the server is the same.
    #[default]
    Keep,
    /// The user logs in, so the key of the file is not needed any more. Only once the bring-up has its
    /// config: a command that fails before that changes nothing.
    UserLogin,
    /// A start at boot or a reload has read the file.
    Read {
        /// `None`: the login that is there goes on.
        login: Option<Option<FileLogin>>,
        /// The login that goes on takes the place of the one on record ([`FileLogin::renews`]).
        renews: bool,
        /// For [`Backend::config_auth_key`].
        seen: Option<SecretString>,
    },
}

pub(super) type Shared = std::sync::Arc<tokio::sync::Mutex<Backend>>;

/// The auto-start against a shared [`Backend`], for the retry after a SIGHUP and for the starts of
/// [`restart_loop`](super::restart_loop). No operator asked for
/// it: it resumes the saved prefs, so a combination that only an operator's `up` is refused for does
/// not keep the node down. It uses the auth key of the start that failed, or none if that one used none
/// ([`Backend::start_key`] and [`Backend::file_login`]).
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
        let key = be.start_key.unwrap_or(StartKey::AsAtBoot);
        // Without its node key the start would make a new one and stop at a login link. A key file that
        // cannot be read is not lost: the start repairs its mode, or fails and says why.
        if key == StartKey::KeepLogin
            && !be.file_login_is_open()
            && super::is_missing(&be.key_path).await
        {
            tracing::warn!(
                "auto-start retry: the node key is gone, so the node has no login to start with; \
                 run `tnet reload-config` or `tnet up`"
            );
            return Ok(());
        }
        be.begin_auto_start(key, FileChange::Keep).await?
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
    match be
        .begin_auto_start(StartKey::KeepLogin, FileChange::Keep)
        .await
    {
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
        let server = config::control_server(self.prefs.control_url.as_deref()).ok();
        let login = config_authkey
            .zip(server)
            .map(|(key, server)| FileLogin::new(key, &server, false));
        let file = FileChange::Read {
            login: Some(login),
            renews: false,
            seen: self.config_auth_key.clone(),
        };
        let Some((pending, authkey)) = self.begin_auto_start(StartKey::AsAtBoot, file).await?
        else {
            return Ok(false);
        };
        let sent = pending.auth_key(authkey.as_ref());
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
        let authkey = pending.auth_key(authkey.as_ref());
        pending.has_credentials |= authkey.is_some();
        let built = build_device(&pending, authkey).await;
        // In practice nothing supersedes this build, so there is no orphan.
        let orphan = self.finish_up(pending, built).await?;
        shutdown_orphan(orphan).await;
        Ok(())
    }

    /// Begin the daemon's own start, or `None` if the node is meant to be down.
    ///
    /// The key for the registration, first match wins: the key from the config file ([`FileLogin`], which
    /// the returned [`PendingUp`] has), `TS_AUTH_KEY`, the node key that is saved, the `AuthKey` of the
    /// system policy. With [`StartKey::KeepLogin`] it is the node key, if the file has no key for it.
    pub(super) async fn begin_auto_start(
        &mut self,
        key: StartKey,
        file: FileChange,
    ) -> Result<Option<(PendingUp, Option<SecretString>)>> {
        if !self.wants_running() {
            return Ok(None);
        }
        // A SIGHUP only tries a start again that this process has tried before.
        self.mark_boot_attempted_up();
        let env_authkey = match key {
            StartKey::AsAtBoot => config::env_auth_key()
                .filter(|k| !k.is_empty())
                .map(SecretString::from),
            StartKey::KeepLogin => None,
        };
        let of_the_file = match &file {
            FileChange::Read {
                login: Some(login), ..
            } => login.is_some(),
            _ => self.file_login_is_open(),
        };
        let has_key = self.has_persisted_node_key().await;
        let (authkey, resuming) = resume_decision(has_key, env_authkey);
        log_resume_decision(
            resuming && !of_the_file,
            authkey.is_some() || of_the_file,
            self.prefs_ephemeral(),
        );
        // Policy only when nothing else supplied a key.
        let authkey = match authkey {
            Some(key) => Some(key),
            None if key == StartKey::KeepLogin || of_the_file => None,
            None => self.policy_auth_key(UpOrigin::Daemon).await,
        };
        let begun = self
            .begin_up_from(UpOptions::default(), None, UpOrigin::Daemon, None, file)
            .await;
        // Also if it failed, and after the bring-up, which forgets the choice of the start before.
        self.remember_start(key);
        match begun {
            Ok(mut pending) => {
                if key == StartKey::KeepLogin && pending.file_key.is_none() {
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

    /// Remember the choice of a start for its retry. In the locked step that replaces the device, or
    /// that finds that it stays: [`enrolment_loop`](super::enrolment_loop) looks again then, and forgets
    /// the choice if the node is `Running`.
    pub(super) fn remember_start(&mut self, key: StartKey) {
        self.start_key = Some(key);
        let _ = self.lifecycle_tx.send(self.generation);
    }

    /// Whether the next build for the same server needs the key of the config file.
    pub(super) fn file_login_is_open(&self) -> bool {
        self.file_login.as_ref().is_some_and(|login| !login.refused)
    }

    /// Do `change`, once no device is installed any more.
    pub(super) fn change_file_login(&mut self, change: FileChange) {
        match change {
            FileChange::Keep => {}
            FileChange::UserLogin => self.file_login = None,
            FileChange::Read {
                login,
                renews,
                seen,
            } => {
                match (login, &mut self.file_login) {
                    (Some(login), old) => *old = login,
                    (None, Some(login)) => login.renews |= renews,
                    // The server took the key when the old device stopped.
                    (None, None) => {}
                }
                self.config_auth_key = seen;
            }
        }
    }

    /// The key of the config file for a build that talks to `server`. A login for another server ends here:
    /// its key must not go there, and the user has left the server that it is for.
    pub(super) fn file_key_for(&mut self, server: &url::Url) -> Option<SecretString> {
        self.file_login = self.file_login.take().filter(|login| login.is_at(server));
        let login = self.file_login.as_ref()?;
        (!login.refused).then(|| login.key.clone())
    }

    /// The device that was built with `key` of the file is installed.
    pub(super) fn file_login_has_device(&mut self, key: Option<&SecretString>) {
        let installed = self.generation;
        if let Some(login) = &mut self.file_login {
            let has_key = key.is_some_and(|key| login.has(key));
            login.device = Some(FileDevice { installed, has_key });
        }
    }

    /// Look at the state of the installed device for an answer to the key of the file.
    pub(super) fn look_for_file_answer(&mut self) {
        let device = self.file_login.as_ref().and_then(|login| login.device);
        if let (Some(device), Some(state)) = (device, self.current_device_state()) {
            self.file_answer(device, &state);
        }
    }

    /// The control server has answered `device`, which was then in `state`. An answer to a device that is
    /// not the one of the login any more does not count: whoever saw it can be late.
    pub(super) fn file_answer(&mut self, device: FileDevice, state: &DeviceState) {
        let Some(login) = &mut self.file_login else {
            return;
        };
        if login.device != Some(device) {
            return;
        }
        match device.answer(state) {
            None => return,
            Some(FileAnswer::Taken) => self.file_login = None,
            Some(FileAnswer::Refused) => login.refused = true,
        }
        // Later starts do without the key.
        self.remember_start(match self.is_enrolled() || confirms_enrolment(state) {
            true => StartKey::KeepLogin,
            false => StartKey::AsAtBoot,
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
        let file_key = self.file_login.as_ref().map(|login| &login.key);
        let keys = [authkey, env_authkey.as_ref(), file_key];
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
