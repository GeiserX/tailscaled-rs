//! Multi-profile state layout — the Rust analogue of Go's `profileManager` (`ipn/ipnlocal/
//! profiles.go`) over the `StateStore` key scheme (`ipn/store.go`).
//!
//! ## Layout (backward-compatible by construction)
//!
//! A daemon persists each profile's prefs + node key as two files. The **default** profile lives at
//! the *existing* top-level paths so a pre-profiles install keeps working untouched (no migration,
//! no data movement — the safest possible upgrade for state that includes a node key):
//!
//! ```text
//! <state_dir>/prefs.json            ← default profile's prefs   (unchanged legacy path)
//! <state_dir>/node.key.json         ← default profile's node key (unchanged legacy path)
//! <state_dir>/netmap-cache/         ← default profile's netmap cache + TKA chain dir
//! <state_dir>/profiles/<id>/prefs.json      ← a named profile's prefs
//! <state_dir>/profiles/<id>/node.key.json   ← a named profile's node key
//! <state_dir>/profiles/<id>/netmap-cache/   ← a named profile's netmap cache + TKA chain dir
//! <state_dir>/profiles.json         ← metadata map: { "<id>": { "name": "<display>" } }
//! <state_dir>/current-profile       ← the current profile id (see `load_current_profile`)
//! ```
//!
//! This mirrors Go's design where the device **machine key is shared** and only the **prefs blob
//! (which carries the node key) is per-profile** — here each profile simply owns its own
//! `prefs.json` + `node.key.json`, and switching swaps which pair is active. The `default` id is the
//! reserved analogue of Go's migrated legacy `_daemon` state.

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use serde::{Deserialize, Serialize};

use crate::atomicfile::Prepared;

/// The reserved id of the always-present default profile (lives at the legacy top-level paths).
pub(super) const DEFAULT_PROFILE_ID: &str = "default";

/// One profile's metadata (the analogue of the parts of Go's `ipn.LoginProfile` we can fill). The
/// prefs + node key themselves live in the profile's files, not here.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct ProfileMeta {
    /// User-visible display name. Defaults to the id when unset.
    #[serde(default)]
    pub(super) name: String,
}

/// The on-disk `profiles.json` metadata map (id → [`ProfileMeta`]). The default profile is implicit
/// (it always exists) and is included here once it has been touched, so `--list` can show it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct ProfilesFile {
    /// All known profiles, keyed by id. The default profile may or may not appear; callers always
    /// treat [`DEFAULT_PROFILE_ID`] as existing regardless.
    #[serde(default)]
    pub(super) profiles: std::collections::BTreeMap<String, ProfileMeta>,
}

/// Whether `id` is a syntactically valid profile id: non-empty, and only `[A-Za-z0-9_-]` so it is a
/// safe single path component (no traversal, no separators). The reserved `default` is valid.
pub(super) fn is_valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Resolve a user-supplied `tnet switch <target>` / `tnet switch remove <target>` to a canonical
/// profile **id** — the analogue of Go's `matchProfile` (`cmd/tailscale/cli/switch.go`), which
/// `switch` and `switch remove` share there exactly as `switch_profile`/`delete_profile` share this.
///
/// Go runs FOUR ordered passes over every profile — `ID`, `NetworkProfile.DomainName` (the tailnet),
/// `Name` (the nickname, printed in `--list`'s Account column), then `NetworkProfile.DisplayName` —
/// and each pass returns its FIRST hit, so a value two profiles happen to share resolves rather than
/// erroring. Two of the four are portable here; the two `NetworkProfile` passes are not, because the
/// engine surfaces no per-profile tailnet — it carries no netmap `Domain` at all — which is the same
/// gap that leaves Go's `Tailnet`/`Account` `--list` columns with nothing to print
/// (`docs/PARITY_GAP_ANALYSIS.md`, "Commands and flags"). So the passes here are Go's first and third:
/// 1. `target` is a valid id that names a known profile (the reserved [`DEFAULT_PROFILE_ID`], or a
///    key present in `profiles.json`) → that id. First, so an exact-id target is never shadowed by a
///    coincidental name — Go's ordering.
/// 2. `target` equals some profile's [`ProfileMeta::name`] → that profile's id. That name is Go's
///    `LoginProfile.Name`, what `tnet set --nickname` writes. Like Go's pass this takes the FIRST
///    match in profile-list order (`cmd/tailscale/cli/switch.go:243-260`). Here
///    [`Backend::list_profiles`](super::Backend::list_profiles) lists the default profile first,
///    then the remaining profiles in id order.
/// 3. `target` equals a known id when ASCII case is ignored → that id. A fork extension: Go's ids
///    are always generated lowercase hex (`ipn/ipnlocal/profiles.go:494-498`), but here a user may
///    choose one, and each id is a directory that a case-insensitive file system shares between
///    `Work` and `work`. Last, so every target that pass 1 or 2 matches keeps resolving as before.
/// 4. otherwise `None`.
///
/// Every id this returns is guaranteed to satisfy [`is_valid_profile_id`] — including the ones read
/// out of `profiles.json` by the name arm — so a caller may join it as a single path component.
///
/// Pure over the parsed `profiles.json` (no I/O) so it is unit-testable; the caller loads the file.
/// `None` means "no such profile", and every caller treats it as Go does — `switch` and
/// `switch remove` both refuse with `No profile named %q`. A *syntactically* valid id that is not a
/// known profile is NOT a match: creating a profile is the separate, explicit
/// [`Backend::create_profile`](super::Backend::create_profile) (`tnet switch --new`), which uses a
/// `Some` here as its "already exists" refusal rather than as a target.
pub(super) fn resolve_target_to_id(target: &str, meta: &ProfilesFile) -> Option<String> {
    // 1. Exact id match against a KNOWN profile (default is always known).
    if is_valid_profile_id(target)
        && (target == DEFAULT_PROFILE_ID || meta.profiles.contains_key(target))
    {
        return Some(target.to_string());
    }
    // 2. Check the first row of `switch --list` before walking the sorted map. Generated ids
    // such as "0001" can sort ahead of "default" even though they appear after it in the list.
    if meta
        .profiles
        .get(DEFAULT_PROFILE_ID)
        .is_some_and(|m| m.name == target)
    {
        return Some(DEFAULT_PROFILE_ID.to_string());
    }

    // Validate the key from profiles.json before returning it. Callers join it as a path
    // component, so even a nickname match must reject an invalid id from a corrupted map.
    if let Some(id) = meta
        .profiles
        .iter()
        .find(|(id, m)| m.name == target && is_valid_profile_id(id))
        .map(|(id, _)| id.clone())
    {
        return Some(id);
    }

    // 3. Id match ignoring ASCII case. A key that equals a valid target up to case is itself a
    // valid id, so it is safe as a path component.
    if !is_valid_profile_id(target) {
        return None;
    }
    if target.eq_ignore_ascii_case(DEFAULT_PROFILE_ID) {
        return Some(DEFAULT_PROFILE_ID.to_string());
    }
    meta.profiles
        .keys()
        .find(|id| id.eq_ignore_ascii_case(target))
        .cloned()
}

/// The refusal for a target [`resolve_target_to_id`] matches to no profile. Go's `switchProfile` and
/// `removeProfile` (`cmd/tailscale/cli/switch.go`) both write `errf("No profile named %q\n",
/// args[0])`, capitalised, and `tnet` prints this line with no `error: ` in front so stderr reads the
/// same. `%q` goes through the crate's one spelling of it, [`quoted`](super::syspolicy::quoted).
pub(super) fn no_profile_named(target: &str) -> String {
    format!("No profile named {}", super::syspolicy::quoted(target))
}

/// Pick an id for a new, empty profile — Go's `profileManager.newUnusedID`
/// (`ipn/ipnlocal/profiles.go:494-498`), which formats two random bytes as four lowercase hex
/// digits and draws again while the id is already known.
///
/// `is_taken` is wider than "known" in Go, see `Backend::profile_that_has`. An id that has a directory
/// under `state_dir` is skipped as well: it can be a saved profile that the list does not have, for
/// example while the user makes a lost `profiles.json` again.
///
/// Go loops without bound. This gives up after a fixed number of draws and returns `None`, so a
/// hand-edited map cannot hang the daemon. `draw` supplies the random bytes, so the loop is testable
/// without an entropy source.
pub(super) fn unused_profile_id<E>(
    state_dir: &Path,
    is_taken: impl Fn(&str) -> bool,
    mut draw: impl FnMut() -> Result<[u8; 2], E>,
) -> Result<Option<String>, E> {
    for _ in 0..256 {
        let [hi, lo] = draw()?;
        let id = format!("{hi:02x}{lo:02x}");
        let has_files = || {
            state_dir
                .join("profiles")
                .join(&id)
                .try_exists()
                .unwrap_or(true)
        };
        if !is_taken(&id) && !has_files() {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// Whether ids `a` and `b` name the same files under [`profile_paths`]. A named profile's id is a
/// directory, and a case-insensitive file system gives `Work` and `work` the same one, so named ids
/// compare ignoring ASCII case. The reserved [`DEFAULT_PROFILE_ID`] lives at the top level instead,
/// so it matches only itself: a legacy named profile `DEFAULT` has its own `profiles/DEFAULT/`.
pub(super) fn same_profile(a: &str, b: &str) -> bool {
    a == b || (a != DEFAULT_PROFILE_ID && b != DEFAULT_PROFILE_ID && a.eq_ignore_ascii_case(b))
}

/// The key for per-profile state about files (the netmap-cache coordinators and in-flight builds):
/// two ids get the same key exactly when they name the same files under `state_dir`. On a
/// case-insensitive file system `Work` and a deleted `work` share one directory, so they share
/// their entry. On a case-sensitive one they are two directories, so clearing one must not clear
/// the other. The reserved [`DEFAULT_PROFILE_ID`] keeps its own key, apart from a named `DEFAULT`.
pub(super) fn profile_files_key(state_dir: &Path, id: &str) -> String {
    if id == DEFAULT_PROFILE_ID {
        id.to_string()
    } else if ignores_case(state_dir) {
        format!("profiles/{}", id.to_ascii_lowercase())
    } else {
        format!("profiles/{id}")
    }
}

/// Whether the file system that holds `state_dir` ignores case: `PROFILES` then names the
/// `profiles` directory. Without that directory no named profile has files yet, so the answer does
/// not matter, and the safe one (share the entry) is given.
fn ignores_case(state_dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let id = |name: &str| {
        std::fs::metadata(state_dir.join(name))
            .ok()
            .map(|m| (m.dev(), m.ino()))
    };
    let real = id("profiles");
    real.is_none() || id("PROFILES") == real
}

/// The `(prefs.json, node.key.json)` paths for profile `id` under `state_dir`. The default profile
/// maps to the legacy top-level paths (so existing installs are untouched); every other profile maps
/// under `profiles/<id>/`. `id` MUST already be validated by [`is_valid_profile_id`] — this joins it
/// as a path component.
pub(super) fn profile_paths(state_dir: &Path, id: &str) -> (PathBuf, PathBuf) {
    if id == DEFAULT_PROFILE_ID {
        (
            state_dir.join("prefs.json"),
            state_dir.join("node.key.json"),
        )
    } else {
        let dir = state_dir.join("profiles").join(id);
        (dir.join("prefs.json"), dir.join("node.key.json"))
    }
}

/// The per-profile `netmap-cache` directory under `state_dir` — passed to the engine as
/// `tailscale::Config.netmap_cache_dir`, which stores both the cached netmap and the persisted
/// Tailnet-Lock chain (`tka-chain` / `tka-chain.lock`).
///
/// Mirrors Go's `profileDataPathLocked(id, "netmap-cache")` (`ipn/ipnlocal/diskcache.go:76`,
/// `ipn/ipnlocal/local.go:6707-6716`): the default profile uses `<state_dir>/netmap-cache` next to
/// its top-level `prefs.json`/`node.key.json`, and every named profile uses
/// `<state_dir>/profiles/<id>/netmap-cache`. `id` MUST already be validated by
/// [`is_valid_profile_id`].
pub(super) fn profile_netmap_cache_dir(state_dir: &Path, id: &str) -> PathBuf {
    if id == DEFAULT_PROFILE_ID {
        state_dir.join("netmap-cache")
    } else {
        state_dir.join("profiles").join(id).join("netmap-cache")
    }
}

/// The folder for TLS certificates and the ACME account key, which the engine makes at the first order
/// (`tailscale::Config.cert_dir`). All profiles share it, and a logout or the end of a profile leaves it, as
/// in Go: each file is for one name (v1.106.8 `feature/acme/certstore.go:68-86`).
pub(super) fn cert_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("certs")
}

/// Path of the `current-profile` pointer file.
pub(super) fn current_profile_path(state_dir: &Path) -> PathBuf {
    state_dir.join("current-profile")
}

/// Path of the `profiles.json` metadata file.
pub(super) fn profiles_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join("profiles.json")
}

/// Read the current profile id from the pointer file. `None` means that the pointer is lost, and the
/// daemon must start a new, empty profile: it cannot know which one was active, and another one can be
/// another node. Go does the same (`newProfileManagerWithGOOS`, `ipn/ipnlocal/profiles.go:964-987`).
///
/// A legacy or new state directory has no pointer either. It has no named profile, so there a missing
/// or zero-length file means the default profile. A file that cannot be read is an error, as in Go
/// (`readAutoStartKey`, `ipn/ipnlocal/profiles.go:911-923`).
pub(super) async fn load_current_profile(state_dir: &Path) -> std::io::Result<Option<String>> {
    let path = current_profile_path(state_dir);
    let bytes = match tokio::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    if bytes.is_empty() {
        let lost = has_named_profile(state_dir).await?;
        return Ok((!lost).then(|| DEFAULT_PROFILE_ID.to_string()));
    }
    let id = String::from_utf8_lossy(&bytes).trim().to_string();
    Ok(is_valid_profile_id(&id).then_some(id))
}

/// Whether there is a profile other than the default one: in the list, or as a directory, because the
/// list can be lost or damaged.
///
/// A damaged list is not an error here. That differs from Go on purpose: Go does not start
/// (`readKnownProfiles`, `ipn/ipnlocal/profiles.go:925-941`), and a node with only the default profile
/// can stay up without the list.
async fn has_named_profile(state_dir: &Path) -> std::io::Result<bool> {
    match load_profiles_file(state_dir).await {
        Ok(meta) if meta.profiles.keys().any(|id| id != DEFAULT_PROFILE_ID) => return Ok(true),
        Ok(_) => {}
        // A profile that has prefs or a key also has a directory.
        Err(e) => tracing::warn!("profile: looking for profile directories only: {e:#}"),
    }
    Ok(!profiles_with_files(state_dir).await?.is_empty())
}

/// The named profiles that have prefs or a node key. A directory with neither is no profile: one stays
/// after a deletion if it holds a file that is not the daemon's.
async fn profiles_with_files(state_dir: &Path) -> std::io::Result<Vec<String>> {
    let mut ids = Vec::new();
    let mut dirs = match tokio::fs::read_dir(state_dir.join("profiles")).await {
        Ok(dirs) => dirs,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ids),
        Err(e) => return Err(e),
    };
    while let Some(entry) = dirs.next_entry().await? {
        let Ok(id) = entry.file_name().into_string() else {
            continue;
        };
        if id == DEFAULT_PROFILE_ID
            || !is_valid_profile_id(&id)
            || !entry.file_type().await?.is_dir()
        {
            continue;
        }
        let (prefs, key) = profile_paths(state_dir, &id);
        if tokio::fs::try_exists(prefs).await? || tokio::fs::try_exists(key).await? {
            ids.push(id);
        }
    }
    Ok(ids)
}

/// Whether a profile other than `current` has logged in: what Go's `len(b.pm.Profiles()) > 0` says of
/// a current profile that is new. A profile that cannot be read counts, because the answer keeps the
/// daemon from enrolling this machine a second time.
pub(super) async fn another_has_logged_in(state_dir: &Path, current: &str) -> bool {
    let mut ids = vec![DEFAULT_PROFILE_ID.to_string()];
    match load_profiles_file(state_dir).await {
        Ok(meta) => ids.extend(
            meta.profiles
                .into_keys()
                .filter(|id| is_valid_profile_id(id)),
        ),
        Err(e) => tracing::warn!("profile: looking for profile directories only: {e:#}"),
    }
    match profiles_with_files(state_dir).await {
        Ok(found) => ids.extend(found),
        Err(e) => {
            tracing::warn!(error = %e, "profile: cannot look for the other profiles");
            return true;
        }
    }
    // On a file system that tells case apart, `ABCD` is not the current profile `abcd`.
    let current = profile_files_key(state_dir, current);
    for id in ids {
        if profile_files_key(state_dir, &id) == current {
            continue;
        }
        let (prefs, key) = profile_paths(state_dir, &id);
        match crate::prefs::Prefs::load_profile(&prefs, &key).await {
            Ok(prefs) if !prefs.has_logged_in => {}
            Ok(_) => return true,
            Err(e) => {
                tracing::warn!(error = %e, path = %prefs.display(), "profile: cannot read the prefs");
                return true;
            }
        }
    }
    false
}

/// Persist the current profile pointer. A cut pointer would lose the active selection.
pub(super) async fn save_current_profile(state_dir: &Path, id: &str) -> std::io::Result<()> {
    prepare_current_profile(state_dir, id).await?.commit().await
}

/// The first step of [`save_current_profile`], which does not change the pointer yet.
pub(super) async fn prepare_current_profile(
    state_dir: &Path,
    id: &str,
) -> std::io::Result<Prepared> {
    tokio::fs::create_dir_all(state_dir).await?;
    crate::atomicfile::prepare(&current_profile_path(state_dir), id.as_bytes()).await
}

/// Load the `profiles.json` metadata map. Only a missing file is an empty map. A file that cannot be
/// read or parsed is an error, as in Go (`readKnownProfiles`, `ipn/ipnlocal/profiles.go:925-941`):
/// saving an empty map over it would lose every other profile.
pub(super) async fn load_profiles_file(state_dir: &Path) -> anyhow::Result<ProfilesFile> {
    let path = profiles_file_path(state_dir);
    match tokio::fs::read(&path).await {
        Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| {
            format!(
                "{} is damaged; repair it, or move it away to start a new profile list",
                path.display()
            )
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ProfilesFile::default()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Persist the `profiles.json` metadata map.
pub(super) async fn save_profiles_file(state_dir: &Path, f: &ProfilesFile) -> std::io::Result<()> {
    tokio::fs::create_dir_all(state_dir).await?;
    let bytes = serde_json::to_vec_pretty(f).expect("profiles file serialize");
    crate::atomicfile::write(&profiles_file_path(state_dir), &bytes).await
}

/// A new `profiles.json` that is ready to replace the old one, and the old one, ready to come back. So
/// neither step needs space on the disk.
pub(super) struct ListChange {
    new: Prepared,
    old: ListBefore,
}

/// The `profiles.json` before a [`ListChange`].
pub(super) struct ListBefore {
    path: PathBuf,
    /// `None` if there was no file.
    file: Option<Prepared>,
}

impl ListChange {
    pub(super) async fn prepare(state_dir: &Path, list: &ProfilesFile) -> std::io::Result<Self> {
        let path = profiles_file_path(state_dir);
        let file = match tokio::fs::read(&path).await {
            Ok(old) => Some(crate::atomicfile::prepare(&path, &old).await?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let bytes = serde_json::to_vec_pretty(list).expect("profiles file serialize");
        let new = crate::atomicfile::prepare(&path, &bytes).await?;
        let old = ListBefore { path, file };
        Ok(Self { new, old })
    }

    /// Save the new list. Returns the way back.
    pub(super) async fn commit(self) -> std::io::Result<ListBefore> {
        self.new.commit().await?;
        Ok(self.old)
    }
}

impl ListBefore {
    pub(super) async fn restore(self) -> std::io::Result<()> {
        match self.file {
            Some(file) => file.commit().await,
            None => crate::atomicfile::remove(&self.path).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_removal_of_a_list_that_was_not_there_before_is_synced() {
        let dir = std::env::temp_dir().join(format!("tailnetd-list-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let list = ListChange::prepare(&dir, &ProfilesFile::default()).await;
        let before = list.unwrap().commit().await.unwrap();
        let (seen_tx, seen) = std::sync::mpsc::channel();
        let _hook = crate::atomicfile::on_sync::set(&dir, move |changed| {
            seen_tx.send(changed.exists()).unwrap();
            Ok(())
        });
        before.restore().await.unwrap();
        assert_eq!(seen.try_iter().collect::<Vec<_>>(), [false]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Two ids get one key exactly when they name the same files, on the file system the test runs
    /// on: ids that differ only in case are one profile on macOS and two on Linux.
    #[test]
    fn profile_files_key_follows_the_file_system() {
        let dir = std::env::temp_dir().join(format!("tailnetd-files-key-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("profiles/work")).unwrap();
        let ignores_case = dir.join("profiles/WORK").exists();
        let ids = [
            "default", "DEFAULT", "Default", "work", "Work", "WORK", "home", "a1b2", "A1B2",
        ];
        for a in ids {
            for b in ids {
                assert_eq!(
                    profile_files_key(&dir, a) == profile_files_key(&dir, b),
                    a == b || (ignores_case && same_profile(a, b)),
                    "{a} vs {b}, ignores case: {ignores_case}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_ids() {
        assert!(is_valid_profile_id("default"));
        assert!(is_valid_profile_id("work"));
        assert!(is_valid_profile_id("1ab3"));
        assert!(is_valid_profile_id("my-profile_2"));
        // Invalid: empty, traversal, separators, too long.
        assert!(!is_valid_profile_id(""));
        assert!(!is_valid_profile_id(".."));
        assert!(!is_valid_profile_id("a/b"));
        assert!(!is_valid_profile_id("a.b"));
        assert!(!is_valid_profile_id(&"x".repeat(65)));
    }

    #[test]
    fn unused_profile_id_is_four_hex_digits_and_skips_taken_ones() {
        let nowhere = Path::new("/nonexistent");
        let mut meta = ProfilesFile::default();
        meta.profiles
            .insert("beef".to_string(), ProfileMeta::default());
        meta.profiles.insert(
            "cafe".to_string(),
            ProfileMeta {
                name: "0a0b".to_string(),
            },
        );
        let taken = |id: &str| resolve_target_to_id(id, &meta).is_some();
        // `beef` is an id and `0a0b` is a nickname, so both draws are skipped.
        let mut draws = [[0xbe, 0xef], [0x0a, 0x0b], [0x01, 0x2c]].into_iter();
        let id = unused_profile_id(nowhere, taken, || {
            Ok::<_, ()>(draws.next().expect("drew too often"))
        });
        assert_eq!(id, Ok(Some("012c".to_string())));
        assert!(is_valid_profile_id("012c"));

        // A source that only ever repeats a taken id gives up instead of looping forever.
        assert_eq!(
            unused_profile_id(nowhere, taken, || Ok::<_, ()>([0xbe, 0xef])),
            Ok(None)
        );
        // A failed draw is returned, not retried.
        assert_eq!(
            unused_profile_id(nowhere, taken, || Err("no entropy")),
            Err("no entropy")
        );
    }

    #[test]
    fn default_profile_uses_legacy_top_level_paths() {
        let sd = Path::new("/var/lib/tailnetd");
        let (prefs, key) = profile_paths(sd, DEFAULT_PROFILE_ID);
        assert_eq!(prefs, sd.join("prefs.json"));
        assert_eq!(key, sd.join("node.key.json"));
    }

    #[test]
    fn named_profile_nests_under_profiles_dir() {
        let sd = Path::new("/var/lib/tailnetd");
        let (prefs, key) = profile_paths(sd, "work");
        assert_eq!(prefs, sd.join("profiles").join("work").join("prefs.json"));
        assert_eq!(key, sd.join("profiles").join("work").join("node.key.json"));
    }

    #[tokio::test]
    async fn current_profile_round_trips_and_defaults() {
        let dir = std::env::temp_dir().join(format!("tailnetd-prof-cur-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.unwrap();
        // Missing pointer → default.
        assert_eq!(
            load_current_profile(&dir).await.unwrap().as_deref(),
            Some(DEFAULT_PROFILE_ID)
        );
        // Round-trip a real id.
        save_current_profile(&dir, "work").await.unwrap();
        assert_eq!(
            load_current_profile(&dir).await.unwrap().as_deref(),
            Some("work")
        );
        // A garbage pointer names no profile (never an invalid path component).
        tokio::fs::write(current_profile_path(&dir), b"../evil")
            .await
            .unwrap();
        assert_eq!(load_current_profile(&dir).await.unwrap(), None);
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    /// Without a pointer, a named profile counts from the list or from its files alone, and also
    /// when the list is damaged. The default profile and stray files do not count.
    #[tokio::test]
    async fn a_missing_pointer_looks_for_named_profiles() {
        let dir = std::env::temp_dir().join(format!("tailnetd-prof-named-{}", std::process::id()));
        let empty = r#"{"profiles":{}}"#;
        let cases: [(&str, Option<&str>, bool); 9] = [
            (empty, None, false),
            (r#"{"profiles":{"default":{"name":"home"}}}"#, None, false),
            (r#"{"profiles":{"work":{}}}"#, None, true),
            (empty, Some("work/prefs.json"), true),
            (empty, Some("work/node.key.json"), true),
            ("{", Some("work/prefs.json"), true),
            ("{", None, false),
            // What a deletion leaves if the directory holds a file that is not the daemon's.
            (empty, Some("work/.DS_Store"), false),
            (empty, Some(".DS_Store/prefs.json"), false),
        ];
        for (list, file, named) in cases {
            let _ = tokio::fs::remove_dir_all(&dir).await;
            tokio::fs::create_dir_all(dir.join("profiles"))
                .await
                .unwrap();
            tokio::fs::write(profiles_file_path(&dir), list)
                .await
                .unwrap();
            if let Some(file) = file {
                let file = dir.join("profiles").join(file);
                std::fs::create_dir(file.parent().unwrap()).unwrap();
                std::fs::write(file, "{}").unwrap();
            }
            let id = load_current_profile(&dir).await.unwrap();
            assert_eq!(id.is_none(), named, "{list} {file:?}");
        }
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    /// `ABCD` is another profile than the current `abcd` only where the file system tells them apart.
    #[tokio::test]
    async fn a_login_counts_as_another_one_by_its_files() {
        let dir = std::env::temp_dir().join(format!("tailnetd-prof-other-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let login = dir.join("profiles").join("ABCD");
        std::fs::create_dir_all(&login).unwrap();
        std::fs::write(login.join("prefs.json"), r#"{"has_logged_in":true}"#).unwrap();
        let same_files = dir.join("profiles").join("abcd").exists();
        assert!(another_has_logged_in(&dir, "work").await);
        assert!(!another_has_logged_in(&dir, "ABCD").await);
        assert_eq!(another_has_logged_in(&dir, "abcd").await, !same_files);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn profiles_file_round_trips() {
        let dir = std::env::temp_dir().join(format!("tailnetd-prof-meta-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.unwrap();
        // Missing → empty.
        assert!(load_profiles_file(&dir).await.unwrap().profiles.is_empty());
        let mut f = ProfilesFile::default();
        f.profiles.insert(
            "work".to_string(),
            ProfileMeta {
                name: "Work tailnet".to_string(),
            },
        );
        save_profiles_file(&dir, &f).await.unwrap();
        let back = load_profiles_file(&dir).await.unwrap();
        assert_eq!(back.profiles.get("work").unwrap().name, "Work tailnet");
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn resolve_target_matches_id_then_name_and_takes_the_first_hit_like_go() {
        let mut meta = ProfilesFile::default();
        meta.profiles.insert(
            "work".into(),
            ProfileMeta {
                name: "Work tailnet".into(),
            },
        );
        meta.profiles.insert(
            "home".into(),
            ProfileMeta {
                name: "Home".into(),
            },
        );

        // Exact id match (known profile) → that id.
        assert_eq!(resolve_target_to_id("work", &meta).as_deref(), Some("work"));
        // The reserved default is always a known id.
        assert_eq!(
            resolve_target_to_id(DEFAULT_PROFILE_ID, &meta).as_deref(),
            Some(DEFAULT_PROFILE_ID)
        );
        // Display-name match (the name has a space → not a valid id, so this proves the name path).
        assert_eq!(
            resolve_target_to_id("Work tailnet", &meta).as_deref(),
            Some("work")
        );
        // A syntactically-valid id that is NOT yet known → None (caller treats it as a new-profile id).
        assert_eq!(resolve_target_to_id("brand-new", &meta), None);
        // Neither a known id/name nor (here) relevant → None.
        assert_eq!(resolve_target_to_id("nope", &meta), None);

        // A name two profiles SHARE resolves to the first match rather than being refused: Go's
        // `matchProfile` pass is `for _, p := range all { if p.Name == arg { return p.ID, true } }`,
        // which returns the first hit and has no ambiguity case at all. With no default nickname,
        // the first matching row is the one with the lowest id.
        let mut amb = ProfilesFile::default();
        amb.profiles
            .insert("b".into(), ProfileMeta { name: "dup".into() });
        amb.profiles
            .insert("a".into(), ProfileMeta { name: "dup".into() });
        assert_eq!(
            resolve_target_to_id("dup", &amb).as_deref(),
            Some("a"),
            "a shared display name must resolve (Go takes the first hit), not be refused"
        );

        // id precedence over name: a target that is BOTH a known id AND some other profile's name
        // resolves to the id. (Set up "home" id whose name coincides with a target that is also an id.)
        let mut prec = ProfilesFile::default();
        prec.profiles.insert(
            "work".into(),
            ProfileMeta {
                name: "home".into(), // "work"'s display name is literally "home"
            },
        );
        prec.profiles.insert(
            "home".into(),
            ProfileMeta {
                name: "Home tailnet".into(),
            },
        );
        // "home" is a known id → resolves to id "home", NOT to "work" (whose name is "home").
        assert_eq!(resolve_target_to_id("home", &prec).as_deref(), Some("home"));
    }

    #[tokio::test]
    async fn shared_nickname_follows_list_order_across_switch_restart_and_remove() {
        use crate::ipn::{Backend, DeleteOutcome, SwitchOutcome};

        let dir = std::env::temp_dir().join(format!("tailnetd-prof-order-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        let mut meta = ProfilesFile::default();
        // "0001" sorts before "default" on disk, but the default profile is listed first.
        for id in ["0001", DEFAULT_PROFILE_ID] {
            meta.profiles.insert(
                id.into(),
                ProfileMeta {
                    name: "shared".into(),
                },
            );
        }
        save_profiles_file(&dir, &meta).await.unwrap();
        save_current_profile(&dir, "0001").await.unwrap();
        let mut backend = Backend::load(&dir).await.unwrap();
        let listed = backend.list_profiles().await;
        assert_eq!(listed[0].id, DEFAULT_PROFILE_ID);
        assert!(listed[1].current);
        assert!(matches!(
            backend.switch_profile("shared").await.unwrap(),
            SwitchOutcome::Switched { id, .. } if id == listed[0].id
        ));
        drop(backend);

        let mut backend = Backend::load(&dir).await.unwrap();
        assert!(backend.list_profiles().await[0].current);
        assert_eq!(
            backend.delete_profile("shared").await.unwrap(),
            DeleteOutcome::AlreadyCurrent {
                id: listed[0].id.clone()
            }
        );
        assert_eq!(backend.list_profiles().await.len(), 2);
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn the_unmatched_target_refusal_is_gos_text() {
        // Go: `errf("No profile named %q\n", args[0])`. Capital N, no prefix, the target quoted.
        assert_eq!(no_profile_named("wrok"), r#"No profile named "wrok""#);
        assert_eq!(
            no_profile_named(r#"a "b" c"#),
            r#"No profile named "a \"b\" c""#
        );
    }

    #[test]
    fn resolve_never_returns_an_id_that_is_unsafe_as_a_path_component() {
        // `profiles.json` is a file on disk: a hand-edited or corrupted map can carry a key that is
        // not a legal profile id. The id arm rejects such a target because it validates the target
        // itself; the NAME arm returns the map's key, so it must validate the key. Both callers
        // (`switch_profile`, `delete_profile`) join the resolved id as a path component, so a
        // traversal key must never come back out.
        let mut meta = ProfilesFile::default();
        meta.profiles.insert(
            "../../etc".into(),
            ProfileMeta {
                name: "escape".into(),
            },
        );
        assert_eq!(
            resolve_target_to_id("escape", &meta),
            None,
            "a name whose id is not a safe path component must not resolve"
        );
        // Same key, looked up directly: the id arm already refused it.
        assert_eq!(resolve_target_to_id("../../etc", &meta), None);

        // A traversal key alongside a legitimate one sharing the same name resolves to the safe id:
        // the bad key is filtered out of the pass entirely, so it can never be the "first hit".
        let mut mixed = ProfilesFile::default();
        mixed
            .profiles
            .insert("../../etc".into(), ProfileMeta { name: "dup".into() });
        mixed
            .profiles
            .insert("work".into(), ProfileMeta { name: "dup".into() });
        assert_eq!(resolve_target_to_id("dup", &mixed).as_deref(), Some("work"));
    }

    #[test]
    fn resolve_target_matches_ids_ignoring_ascii_case() {
        let mut meta = ProfilesFile::default();
        meta.profiles.insert("work".into(), ProfileMeta::default());
        meta.profiles
            .insert("MixedCase".into(), ProfileMeta::default());

        assert_eq!(resolve_target_to_id("Work", &meta).as_deref(), Some("work"));
        assert_eq!(resolve_target_to_id("WORK", &meta).as_deref(), Some("work"));
        assert_eq!(
            resolve_target_to_id("mixedcase", &meta).as_deref(),
            Some("MixedCase")
        );
        assert_eq!(
            resolve_target_to_id("MixedCase", &meta).as_deref(),
            Some("MixedCase")
        );
        assert_eq!(
            resolve_target_to_id("DEFAULT", &meta).as_deref(),
            Some(DEFAULT_PROFILE_ID)
        );

        // When a legacy map lists both cases, an exact match still wins.
        let mut legacy = ProfilesFile::default();
        legacy
            .profiles
            .insert("Work".into(), ProfileMeta::default());
        legacy
            .profiles
            .insert("work".into(), ProfileMeta::default());
        assert_eq!(
            resolve_target_to_id("Work", &legacy).as_deref(),
            Some("Work")
        );
        assert_eq!(
            resolve_target_to_id("work", &legacy).as_deref(),
            Some("work")
        );
        assert!(resolve_target_to_id("WORK", &legacy).is_some());

        // Matching ids ignoring case comes after the nickname passes, so a target that already
        // named a profile by nickname keeps resolving to it.
        let mut nick = ProfilesFile::default();
        nick.profiles.insert("work".into(), ProfileMeta::default());
        nick.profiles.insert(
            "laptop".into(),
            ProfileMeta {
                name: "Work".into(),
            },
        );
        nick.profiles.insert(
            "phone".into(),
            ProfileMeta {
                name: "DEFAULT".into(),
            },
        );
        assert_eq!(
            resolve_target_to_id("Work", &nick).as_deref(),
            Some("laptop")
        );
        assert_eq!(
            resolve_target_to_id("DEFAULT", &nick).as_deref(),
            Some("phone")
        );
        assert_eq!(resolve_target_to_id("WORK", &nick).as_deref(), Some("work"));
    }

    #[test]
    fn unused_profile_id_skips_case_colliding_ids() {
        let nowhere = Path::new("/nonexistent");
        // Go draws lowercase hex (`ipn/ipnlocal/profiles.go:494-498`). An existing uppercase id
        // such as `ABCD` shares a directory with `abcd` on case-insensitive volumes, so the draw
        // must skip it.
        let mut meta = ProfilesFile::default();
        meta.profiles.insert("ABCD".into(), ProfileMeta::default());
        let taken = |id: &str| resolve_target_to_id(id, &meta).is_some();
        let mut draws = [[0xab, 0xcd], [0x12, 0x34]].into_iter();
        let id = unused_profile_id(nowhere, taken, || {
            Ok::<_, ()>(draws.next().expect("drew too often"))
        });
        assert_eq!(id, Ok(Some("1234".to_string())));

        // Repeating only a case-colliding draw gives up rather than returning it.
        assert_eq!(
            unused_profile_id(nowhere, taken, || Ok::<_, ()>([0xab, 0xcd])),
            Ok(None)
        );
    }

    #[test]
    fn profile_netmap_cache_dir_is_scoped_per_profile() {
        let root = Path::new("/var/lib/tailnetd");
        assert_eq!(
            profile_netmap_cache_dir(root, DEFAULT_PROFILE_ID),
            PathBuf::from("/var/lib/tailnetd/netmap-cache")
        );
        assert_eq!(
            profile_netmap_cache_dir(root, "work"),
            PathBuf::from("/var/lib/tailnetd/profiles/work/netmap-cache")
        );
        // The cache sits beside the profile's prefs and key, for every id `profile_paths` accepts:
        // a mixed-case id keeps its own spelling (#727), and a legacy named `DEFAULT` profile is a
        // named profile, not the top-level default.
        for id in [DEFAULT_PROFILE_ID, "work", "Work", "DEFAULT"] {
            let (prefs, _) = profile_paths(root, id);
            assert_eq!(
                profile_netmap_cache_dir(root, id),
                prefs.parent().unwrap().join("netmap-cache"),
                "cache dir of {id:?} must sit in its profile directory"
            );
        }
        assert_eq!(
            profile_netmap_cache_dir(root, "DEFAULT"),
            PathBuf::from("/var/lib/tailnetd/profiles/DEFAULT/netmap-cache")
        );
    }
}
