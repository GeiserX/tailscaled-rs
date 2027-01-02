//! Engine [`tailscale::Config`] construction from persisted [`Prefs`].
//!
//! This is the single seam where the daemon's reconfigurable *intent* ([`Prefs`] + the on-disk key
//! file) becomes the engine's *immutable* construction config. Split out of [`super`] as a free
//! function ([`build_config`]) that reads only `prefs`, `key_path` and the serve config (no `Backend` `self`), so it is
//! straightforward to read and test in isolation; [`Backend::build_config`](super::Backend) is a
//! thin shim over it so the internal callers (`begin_up` / `begin_set` / `drive_set` preflight) are
//! unchanged.

#[cfg(unix)]
use crate::sys::{Access, access_as_euid};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};

use crate::prefs::Prefs;

use super::serve::ServeConfig;

/// Lowest PeerAPI port: Go sets bit 15, so every port is in `32768..=65535`
/// (`ipn/ipnlocal/peerapi.go:143`).
const PEERAPI_PORT_MIN: u16 = 32 << 10;

/// How many hashed ports Go tries before it falls back (`ipn/ipnlocal/peerapi.go:139`).
const PEERAPI_HASH_TRIES: u8 = 5;

/// CRC-32 (IEEE), the checksum Go's `hash/crc32.ChecksumIEEE` computes.
fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// The port of a `host:port` serve key (`ServeConfig.web`, `ServeConfig.allow_funnel`).
fn host_port_port(host_port: &str) -> Option<u16> {
    host_port.rsplit_once(':').and_then(|(_, p)| p.parse().ok())
}

/// Every overlay TCP port the daemon's own serve, funnel and foreground-serve listeners use.
fn serve_ports(cfg: &ServeConfig, out: &mut BTreeSet<u16>) {
    out.extend(cfg.tcp.keys().filter_map(|k| k.parse::<u16>().ok()));
    out.extend(cfg.web.keys().filter_map(|k| host_port_port(k)));
    out.extend(
        cfg.allow_funnel
            .iter()
            .filter(|&(_, &on)| on)
            .filter_map(|(k, _)| host_port_port(k)),
    );
    for fg in cfg.foreground.values() {
        serve_ports(fg, out);
    }
}

/// The PeerAPI port for a node whose identity hashes from `seed`, kept off `taken`.
///
/// Go `ipn/ipnlocal/peerapi.go:131-150`: try `(32 << 10) | uint16(crc32(seed))` five times, adding
/// the try number to `seed[0]`, and take the first port that binds; then fall back to an ephemeral
/// port. Here a port "binds" when the daemon's own listeners do not use it: the engine binds
/// PeerAPI on a fresh userspace netstack, in TUN mode too, before anything else listens there, so
/// those listeners are the only possible collision. The fallback walks up from the last try instead of asking the
/// OS, so the choice stays the same on every start.
fn pick_peerapi_port(seed: [u8; 3], taken: &BTreeSet<u16>) -> Option<u16> {
    let hashed = |try_idx: u8| {
        let mut data = seed;
        data[0] = data[0].wrapping_add(try_idx);
        PEERAPI_PORT_MIN | crc32_ieee(&data) as u16
    };
    if let Some(port) = (0..PEERAPI_HASH_TRIES)
        .map(hashed)
        .find(|p| !taken.contains(p))
    {
        return Some(port);
    }
    let start = hashed(PEERAPI_HASH_TRIES - 1) - PEERAPI_PORT_MIN;
    (1..=PEERAPI_PORT_MIN)
        .map(|step| PEERAPI_PORT_MIN + (start.wrapping_add(step) & (PEERAPI_PORT_MIN - 1)))
        .find(|p| !taken.contains(p))
}

/// The PeerAPI port this node advertises and binds, derived again on every start.
///
/// Go hashes the last three bytes of the node's tailnet address (`ipn/ipnlocal/peerapi.go:138-143`)
/// once the netmap has assigned it, then rebuilds `Hostinfo.Services` from the listener
/// (`ipn/ipnlocal/local.go:6852-6888`). The engine advertises `peerapi4` from the config in the very
/// first registration, before any address exists, so we hash the last three bytes of the node
/// public key instead: it is known before registration and stays the same across restarts. Nothing
/// is stored, as in Go: peers read the port from the netmap, so a port that changes after a key
/// rotation or a new serve port is harmless.
fn peerapi_port(node_public_key: &[u8; 32], serve: &ServeConfig) -> Result<u16> {
    let mut taken = BTreeSet::new();
    serve_ports(serve, &mut taken);
    let seed = [
        node_public_key[29],
        node_public_key[30],
        node_public_key[31],
    ];
    pick_peerapi_port(seed, &taken).ok_or_else(|| {
        anyhow!("no free PeerAPI port in {PEERAPI_PORT_MIN}..=65535: serve uses all of them")
    })
}

/// Translate [`Prefs`] + the on-disk key file into a [`tailscale::Config`] for the engine. This is
/// the single seam where the daemon's reconfigurable intent becomes the engine's immutable
/// construction config (Phase-3 platform config will grow here), so `up` stays a thin orchestrator
/// over it.
///
/// Control-server precedence (highest wins): `prefs.control_url` > `TS_CONTROL_URL` > engine
/// default (real Tailscale). The base is built from [`tailscale::Config::default_from_env`] so
/// the env var is honored, then the node key is loaded in (mirroring
/// `Config::default_with_key_file`, which is just `{ key_state: load_key_file(..), ..default() }`
/// over the *non*-env default), then prefs override hostname/ephemeral/accept_routes, and finally
/// `prefs.control_url` overrides the control server last so an explicit pref always wins over the
/// environment.
pub(super) async fn build_config(
    prefs: &Prefs,
    key_path: &Path,
    listen_port: Option<u16>,
    serve: &ServeConfig,
) -> Result<tailscale::Config> {
    // Start from the env-aware default so `TS_CONTROL_URL` (and the other `TS_*` vars) are
    // honored, then fold in the persisted node key — `default_with_key_file` does the same
    // `load_key_file` but over the plain (non-env) default, which would silently ignore the env.
    let key_state = tailscale::config::load_key_file(key_path, Default::default())
        .await
        .map_err(|e| {
            let message = format!("load key file {}: {e:?}", key_path.display());
            super::restart::engine_error(&e, message)
        })?;
    build_config_with_key(prefs, key_state, listen_port, serve)
}

/// Read-only check that `key_path` is either absent in a directory where the engine can create it
/// (the real loader mints a fresh key) or parses in either the current (`PersistState`) or legacy
/// (`NodeState`) on-disk key-file format, AND that the engine's mandatory `mk_state_dir`
/// preparation (`paths.MkStateDir` / `ensureStateDirPermsUnix`, Go v1.106.0
/// `paths/paths.go:147-152`, `paths/paths_unix.go:74-91`) will succeed. Never creates, migrates or
/// renames anything, and never touches the state directory, so it is safe to run before the
/// node-key writer barrier.
///
/// It makes one change, the one the loader makes first (`restrict_existing_key_file`): a key file
/// that this process cannot read today but could read after the owner-only `chmod(0600)` repair is
/// repaired, then read and parsed, because only a parse proves the key loads. The repair only
/// removes access, the next load would make it anyway, and it stays in place whatever this check
/// decides.
///
/// Mirrors `tailscale::config::load_key_file` (`BadFormatBehavior::Error`) and Go v1.106.0
/// `initMachineKeyLocked` (`ipn/ipnlocal/local.go:4826-4850`) / `loadSavedPrefs`
/// (`ipn/ipnlocal/profiles.go:669-698`): a missing key is accepted only when the parent directory
/// can hold the new key file, while an unreadable, malformed, or uncreatable key fails with the
/// same error `build_config` returns.
pub(super) async fn check_key_file_readable(key_path: &Path) -> Result<()> {
    #[cfg(unix)]
    let (euid, egid) = (crate::sys::euid(), rustix::process::getegid().as_raw());
    let outcome = check_key_file_readable_inner(
        key_path,
        #[cfg(unix)]
        euid,
        #[cfg(unix)]
        egid,
        #[cfg(unix)]
        None,
        #[cfg(unix)]
        None,
    )
    .await?;
    if let Some(warning) = outcome.warning {
        tracing::warn!(path = %key_path.display(), "{warning}");
    }
    Ok(())
}

/// Outcome of a passing key-file preflight check.
#[derive(Debug, Default, PartialEq, Eq)]
struct KeyPreflightOutcome {
    /// Non-fatal operational warning surfaced by preflight (for example, a state directory
    /// repair that leaves the daemon read-only via `CAP_DAC_READ_SEARCH`, so the existing key
    /// loads now but later key rotation saves will fail).
    warning: Option<String>,
}

async fn check_key_file_readable_inner(
    key_path: &Path,
    #[cfg(unix)] euid: u32,
    #[cfg(unix)] egid: u32,
    #[cfg(unix)] caps: Option<FsCaps>,
    #[cfg(unix)] read_only_mount: Option<bool>,
) -> Result<KeyPreflightOutcome> {
    // Exact mirror of the pinned engine's `KeyFile` / `KeyFileOld` / `KeyFileNew`
    // (`tailscale-rs/src/config.rs:661-707`): newtype enum variants wrapping structs so Serde
    // accepts the exact same inputs as `load_key_file` (including a one-element JSON array
    // wrapping a `key_state` object, which Serde accepts for struct newtype variants).
    #[derive(serde::Deserialize)]
    struct KeyFileOld {
        #[allow(dead_code, deprecated)]
        key_state: tailscale::keys::NodeState,
    }
    #[derive(serde::Deserialize)]
    struct KeyFileNew {
        #[allow(dead_code)]
        key_state: tailscale::keys::PersistState,
    }
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    #[allow(dead_code)]
    enum KeyFile {
        #[allow(deprecated)]
        Old(KeyFileOld),
        New(KeyFileNew),
    }

    #[cfg(unix)]
    let resolved_caps = caps.unwrap_or_else(|| FsCaps::for_current_process(euid));

    // Mirror `load_or_init`: mandatory `mk_state_dir` preparation runs before reading the key,
    // even when an existing key file is readable.
    let prep_path = key_path.to_path_buf();
    let plan = tokio::task::spawn_blocking(move || {
        check_key_dir_prep(
            &prep_path,
            #[cfg(unix)]
            euid,
            #[cfg(unix)]
            egid,
            #[cfg(unix)]
            resolved_caps,
        )
    })
    .await
    .map_err(|e| std::io::Error::other(e.to_string()))
    .and_then(|r| r);
    let plan = match plan {
        Ok(plan) => plan,
        Err(e) => {
            tracing::error!(
                error = %e,
                path = %key_path.display(),
                "checking key file state directory preparation during preflight"
            );
            return Err(anyhow!(
                "load key file {}: {:?}",
                key_path.display(),
                tailscale::Error::KeyFileWrite
            ));
        }
    };

    // The loader's `chmod(0700)` of a `tailscale` state directory is mandatory: unlike the key
    // file repair, its failure stops the load (pinned engine `src/state_file.rs:50`). On a
    // read-only mount it fails with EROFS, so refuse now rather than after teardown.
    #[cfg(unix)]
    if matches!(plan, StateDirPlan::WillRepairTo0700 { .. }) {
        let parent = key_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if read_only_mount.unwrap_or_else(|| on_read_only_mount(parent)) {
            tracing::error!(
                path = %parent.display(),
                "the state directory needs its 0700 repair, but its mount is read-only"
            );
            return Err(anyhow!(
                "load key file {}: {:?}",
                key_path.display(),
                tailscale::Error::KeyFileWrite
            ));
        }
    }

    if plan == StateDirPlan::WillCreate0700 {
        // Parent does not exist yet: `mk_state_dir` will create it at 0700 owned by this euid,
        // so the missing key file is creatable without touching disk during preflight.
        return Ok(KeyPreflightOutcome::default());
    }

    // Mirror `restrict_existing_key_file` (pinned engine `src/config.rs:1196-1215`), which runs
    // after `mk_state_dir` and before `tokio::fs::read(key_path)`. If it will `chmod(0600)` a
    // foreign-owned key file via `CAP_FOWNER` and strip this process's read access, refuse now;
    // if it will repair an owner-unreadable file (such as `0040`) to `0600` and restore read
    // access, allow preflight to proceed even when `tokio::fs::read` hits `PermissionDenied`.
    #[cfg(unix)]
    let key_file_repair = match tokio::fs::metadata(key_path).await {
        Ok(meta) => {
            use std::os::unix::fs::MetadataExt as _;
            let chmod = classify_key_file_chmod(
                euid,
                egid,
                meta.uid(),
                meta.gid(),
                resolved_caps,
                meta.mode(),
            );
            // On a read-only mount the loader's `chmod(0600)` fails with EROFS, which it logs and
            // ignores exactly as it does EPERM, and it then reads the key with the mode it has.
            let chmod = if chmod != KeyFileChmod::Unchanged
                && read_only_mount.unwrap_or_else(|| on_read_only_mount(key_path))
            {
                KeyFileChmod::DeniedIgnored
            } else {
                chmod
            };
            if chmod == KeyFileChmod::LosesReadAccess {
                tracing::error!(
                    path = %key_path.display(),
                    mode = format_args!("{:04o}", meta.mode() & 0o777),
                    uid = meta.uid(),
                    euid,
                    "planned 0600 repair on key file via CAP_FOWNER would strip read access"
                );
                return Err(anyhow!(
                    "load key file {}: {:?}",
                    key_path.display(),
                    tailscale::Error::KeyFileRead
                ));
            }
            Some((meta.is_file(), chmod))
        }
        Err(_) => None,
    };

    #[cfg(unix)]
    let readonly_dir_warning = matches!(plan, StateDirPlan::WillRepairTo0700 { can_create: false })
        .then(|| {
            format!(
                "state directory {} will be repaired to 0700 leaving euid {} read-only \
                 (CAP_DAC_READ_SEARCH without CAP_DAC_OVERRIDE); the existing key can load, \
                 but later key rotation saves will fail",
                key_path.parent().unwrap_or(Path::new(".")).display(),
                euid
            )
        });
    #[cfg(not(unix))]
    let readonly_dir_warning: Option<String> = None;

    // A `tailscale` directory the loader would repair but that lacks search permission today
    // cannot be looked into without changing it, so the key read fails and the preflight refuses.
    // That is a safe refusal: the device stays installed, and the operator can fix the mode.
    let bytes = match tokio::fs::read(key_path).await {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            if let StateDirPlan::WillRepairTo0700 { can_create } = plan {
                // `mk_state_dir` will chmod this `tailscale` directory to 0700 before
                // `write_atomic` opens it and creates the key file. Only proceed when the process
                // retains read + write + search access under 0700 (owner or CAP_DAC_OVERRIDE).
                if !can_create || key_path.file_name().is_none() {
                    if !can_create {
                        tracing::error!(
                            path = %key_path.display(),
                            "planned 0700 repair on state directory leaves no write access to create missing key"
                        );
                    }
                    return Err(anyhow!(
                        "load key file {}: {:?}",
                        key_path.display(),
                        tailscale::Error::KeyFileWrite
                    ));
                }
                return Ok(KeyPreflightOutcome::default());
            }
            let path = key_path.to_path_buf();
            let creatable = tokio::task::spawn_blocking(move || check_key_dir_creatable(&path))
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))
                .and_then(|r| r);
            if let Err(e) = creatable {
                tracing::error!(
                    error = %e,
                    path = %key_path.display(),
                    "checking key file parent directory during preflight"
                );
                return Err(anyhow!(
                    "load key file {}: {:?}",
                    key_path.display(),
                    tailscale::Error::KeyFileWrite
                ));
            }
            return Ok(KeyPreflightOutcome::default());
        }
        #[cfg(unix)]
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                && matches!(
                    key_file_repair,
                    Some((true, KeyFileChmod::RepairedReadable))
                ) =>
        {
            // The loader would chmod this file to 0600 and then read it. A permission forecast
            // does not prove the contents parse, and a refused key found only after teardown
            // would leave the node down. So make the same owner-only repair the loader makes
            // (it only removes access), then read and parse the key as below.
            use std::os::unix::fs::PermissionsExt as _;
            let repaired = match tokio::fs::set_permissions(
                key_path,
                std::fs::Permissions::from_mode(KEY_FILE_REPAIR_MODE),
            )
            .await
            {
                Ok(()) => {
                    tracing::warn!(
                        path = %key_path.display(),
                        "key file was readable by other users; restricted it to owner-only"
                    );
                    tokio::fs::read(key_path).await
                }
                Err(e) => Err(e),
            };
            match repaired {
                Ok(bytes) => bytes,
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        path = %key_path.display(),
                        "repairing and reading key file during preflight"
                    );
                    return Err(anyhow!(
                        "load key file {}: {:?}",
                        key_path.display(),
                        tailscale::Error::KeyFileRead
                    ));
                }
            }
        }
        Err(e) => {
            tracing::error!(
                error = %e,
                path = %key_path.display(),
                "reading key file during preflight"
            );
            return Err(anyhow!(
                "load key file {}: {:?}",
                key_path.display(),
                tailscale::Error::KeyFileRead
            ));
        }
    };
    if let Err(e) = serde_json::from_slice::<KeyFile>(&bytes) {
        tracing::error!(
            error = %e,
            path = %key_path.display(),
            "parsing key file during preflight"
        );
        return Err(anyhow!(
            "load key file {}: {:?}",
            key_path.display(),
            tailscale::Error::KeyFileRead
        ));
    }
    Ok(KeyPreflightOutcome {
        warning: readonly_dir_warning,
    })
}

/// Whether `path` sits on a read-only mount (`statvfs` `ST_RDONLY`), where any `chmod` fails with
/// EROFS. An unanswerable `statvfs` counts as writable, which keeps the stricter forecast.
#[cfg(unix)]
fn on_read_only_mount(path: &Path) -> bool {
    use rustix::fs::StatVfsMountFlags;
    rustix::fs::statvfs(path).is_ok_and(|st| st.f_flag.contains(StatVfsMountFlags::RDONLY))
}

/// Mode `ensure_state_dir_perms` (Go v1.106.0 `paths/paths_unix.go:74-91`, pinned engine
/// `src/state_file.rs:34-51`) sets on an existing `tailscale` directory.
#[cfg(unix)]
const STATE_DIR_REPAIR_MODE: u32 = 0o700;

/// Mode `restrict_existing_key_file` (pinned engine `src/config.rs:1196-1215`) sets on an
/// existing key file that has any group or other permission bits (`mode & 0o077 != 0`).
#[cfg(unix)]
const KEY_FILE_REPAIR_MODE: u32 = 0o600;

/// Outcome of the engine's `restrict_existing_key_file` (`src/config.rs:1196-1215`) chmod check
/// on an existing key file, including whether this process retains read access under `0600`.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyFileChmod {
    /// Mode already has no group/other bits (`mode & 0o077 == 0`); left unchanged.
    Unchanged,
    /// Mode has group/other bits, but `chmod(0600)` would fail: EPERM (`euid != st_uid` and no
    /// `CAP_FOWNER`) or EROFS (the key sits on a read-only mount). `restrict_existing_key_file`
    /// logs a warning and continues with the existing permissions.
    DeniedIgnored,
    /// Mode has group/other bits, `chmod(0600)` will succeed, and this process retains read
    /// access afterwards (owner, `CAP_DAC_OVERRIDE`, or `CAP_DAC_READ_SEARCH`).
    RepairedReadable,
    /// Mode has group/other bits, `chmod(0600)` will succeed via `CAP_FOWNER`, and the
    /// resulting `0600` mode strips this process's read access (non-owner without DAC bypass).
    LosesReadAccess,
}

/// Pure decision helper mirroring `restrict_existing_key_file` (pinned engine
/// `src/config.rs:1196-1215`): only a file with `mode & 0o077 != 0` is chmodded to `0600`,
/// `chmod` succeeds only for the file's owner or a process with `CAP_FOWNER` (EPERM is logged
/// and ignored), and after `chmod(0600)` a non-owner keeps read access only via
/// `CAP_DAC_OVERRIDE` or `CAP_DAC_READ_SEARCH`.
#[cfg(unix)]
fn classify_key_file_chmod(
    euid: u32,
    egid: u32,
    st_uid: u32,
    st_gid: u32,
    caps: FsCaps,
    mode: u32,
) -> KeyFileChmod {
    if mode & 0o077 == 0 {
        return KeyFileChmod::Unchanged;
    }
    if euid != st_uid && !caps.fowner {
        return KeyFileChmod::DeniedIgnored;
    }
    let access = post_chmod_dir_access(euid, egid, st_uid, st_gid, KEY_FILE_REPAIR_MODE, caps);
    if access.read {
        KeyFileChmod::RepairedReadable
    } else {
        KeyFileChmod::LosesReadAccess
    }
}

/// Post-`mk_state_dir` state of `key_path`'s parent directory, evaluated read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StateDirPlan {
    /// Parent is missing; its nearest existing ancestor permits creating subdirectories, so
    /// `mk_state_dir` will create the missing path at `0700` owned by this euid.
    WillCreate0700,
    /// Parent exists as a `tailscale` directory with mode != `0700`, `chmod(0700)` will succeed,
    /// and this process retains search access afterwards. `can_create` is true only when this
    /// process also retains read + write + search access to open the directory and create a
    /// missing key file (`write_atomic`).
    #[cfg(unix)]
    WillRepairTo0700 { can_create: bool },
    /// Parent exists and `mk_state_dir` will leave its mode unchanged.
    ExistingUnchanged,
}

/// Effective filesystem capabilities of the daemon process.
///
/// On Linux these come from `CapEff:` in `/proc/self/status`, not from `euid == 0`: a root daemon
/// whose unit clears its capability bounding set has none of them, while a non-root daemon may
/// hold `CAP_FOWNER` without DAC bypass. Elsewhere all three follow `euid == 0`.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct FsCaps {
    fowner: bool,
    dac_override: bool,
    dac_read_search: bool,
}

#[cfg(unix)]
impl FsCaps {
    fn for_current_process(euid: u32) -> Self {
        #[cfg(target_os = "linux")]
        {
            let _ = euid;
            std::fs::read_to_string("/proc/self/status")
                .map(|status| Self {
                    fowner: status_cap_eff_has_bit(&status, CAP_FOWNER),
                    dac_override: status_cap_eff_has_bit(&status, CAP_DAC_OVERRIDE),
                    dac_read_search: status_cap_eff_has_bit(&status, CAP_DAC_READ_SEARCH),
                })
                .unwrap_or_default()
        }
        #[cfg(not(target_os = "linux"))]
        {
            let root = euid == 0;
            Self {
                fowner: root,
                dac_override: root,
                dac_read_search: root,
            }
        }
    }
}

/// Directory access rights a process retains after `chmod` to a predicted mode.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirAccess {
    read: bool,
    write: bool,
    search: bool,
}

/// Compute directory access under `predicted_mode` for `(euid, egid)` against `(st_uid, st_gid)`
/// and effective DAC capabilities (`CAP_DAC_OVERRIDE` grants r/w/x; `CAP_DAC_READ_SEARCH` grants
/// r/x only).
#[cfg(unix)]
fn post_chmod_dir_access(
    euid: u32,
    egid: u32,
    st_uid: u32,
    st_gid: u32,
    predicted_mode: u32,
    caps: FsCaps,
) -> DirAccess {
    let class_bits = if euid == st_uid {
        (predicted_mode >> 6) & 0o7
    } else if egid == st_gid {
        (predicted_mode >> 3) & 0o7
    } else {
        predicted_mode & 0o7
    };
    DirAccess {
        read: (class_bits & 0o4 != 0) || caps.dac_override || caps.dac_read_search,
        write: (class_bits & 0o2 != 0) || caps.dac_override,
        search: (class_bits & 0o1 != 0) || caps.dac_override || caps.dac_read_search,
    }
}

/// Outcome of the engine's `ensure_state_dir_perms` (`paths/paths_unix.go:74-91`) chmod check
/// on an existing directory, including whether this process keeps access under the resulting
/// `0700` mode.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StateDirChmod {
    /// Directory is not named `tailscale`, or is already `0700`; mode is left unchanged.
    Unchanged,
    /// Directory is named `tailscale` with mode != `0700`, `chmod(0700)` succeeds, and this
    /// process retains read, write, and search access (owner or `CAP_DAC_OVERRIDE`).
    RepairedTo0700,
    /// Directory is named `tailscale` with mode != `0700`, `chmod(0700)` succeeds, and this
    /// process retains search/read access (`CAP_DAC_READ_SEARCH`) but cannot write to create a
    /// missing key.
    RepairedReadOnlyTo0700,
    /// Directory is named `tailscale` with mode != `0700` and `chmod(0700)` would fail with EPERM.
    Denied,
    /// Directory is named `tailscale` with mode != `0700`, `chmod(0700)` would succeed via
    /// `CAP_FOWNER`, and the resulting `0700` mode would strip this process's search access.
    LosesAccess,
}

/// Pure decision helper mirroring `ensure_state_dir_perms` (Go v1.106.0 `paths/paths_unix.go:74-91`,
/// pinned engine `src/state_file.rs:34-51`): only a directory whose base name is exactly
/// `tailscale` and whose mode differs from `0700` is chmodded, `chmod` succeeds only for the
/// directory's owner or a process with `CAP_FOWNER`, and after `chmod(0700)` a non-owner keeps
/// directory access only via `CAP_DAC_OVERRIDE` (rwx) or `CAP_DAC_READ_SEARCH` (rx only).
#[cfg(unix)]
fn classify_state_dir_chmod(
    euid: u32,
    egid: u32,
    st_uid: u32,
    st_gid: u32,
    caps: FsCaps,
    mode: u32,
    dir_name: Option<&std::ffi::OsStr>,
) -> StateDirChmod {
    if dir_name != Some(std::ffi::OsStr::new("tailscale")) {
        return StateDirChmod::Unchanged;
    }
    if mode & 0o777 == STATE_DIR_REPAIR_MODE {
        return StateDirChmod::Unchanged;
    }
    if euid != st_uid && !caps.fowner {
        return StateDirChmod::Denied;
    }
    let access = post_chmod_dir_access(euid, egid, st_uid, st_gid, STATE_DIR_REPAIR_MODE, caps);
    if !access.search {
        StateDirChmod::LosesAccess
    } else if access.read && access.write {
        StateDirChmod::RepairedTo0700
    } else {
        StateDirChmod::RepairedReadOnlyTo0700
    }
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const CAP_DAC_OVERRIDE: u32 = 1;
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const CAP_DAC_READ_SEARCH: u32 = 2;
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const CAP_FOWNER: u32 = 3;

/// Whether capability `bit` is set in the `CapEff:` line of a Linux `/proc/<pid>/status`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn status_cap_eff_has_bit(status: &str, bit: u32) -> bool {
    bit < u64::BITS
        && status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))
            .and_then(|caps| u64::from_str_radix(caps.trim(), 16).ok())
            .is_some_and(|caps| caps & (1u64 << bit) != 0)
}

/// A path that `metadata` reports missing may still be a symlink whose target is gone.
/// `create_dir_all` then fails with EEXIST on the link instead of creating a directory, so the
/// preflight must refuse it.
fn refuse_dangling_symlink(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err(std::io::Error::other(format!(
            "{} is a symlink to a missing target",
            path.display()
        ))),
        Err(_) => Ok(()),
    }
}

/// Read-only check of the mandatory `mk_state_dir` step (`paths/paths.go:147-152`,
/// `paths/paths_unix.go:74-91`) that `load_or_init` runs before reading or creating `key_path`.
fn check_key_dir_prep(
    key_path: &Path,
    #[cfg(unix)] euid: u32,
    #[cfg(unix)] egid: u32,
    #[cfg(unix)] caps: FsCaps,
) -> std::io::Result<StateDirPlan> {
    let parent = key_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let meta = match std::fs::metadata(parent) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            refuse_dangling_symlink(parent)?;
            if key_path.file_name().is_none() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{} has no file name", key_path.display()),
                ));
            }
            // Walk up to the nearest existing ancestor; `mk_state_dir` will create the missing
            // directories at 0700 if that ancestor is a directory permitting subdirectory creation.
            let mut cur = parent;
            loop {
                let next = match cur.parent() {
                    Some(p) if !p.as_os_str().is_empty() => p,
                    Some(_) if cur != Path::new(".") => Path::new("."),
                    _ => return Err(e),
                };
                match std::fs::metadata(next) {
                    Ok(ancestor_meta) => {
                        if !ancestor_meta.is_dir() {
                            return Err(std::io::Error::other(format!(
                                "expected {} to be a directory",
                                next.display()
                            )));
                        }
                        #[cfg(unix)]
                        access_as_euid(next, Access::WRITE_OK | Access::EXEC_OK)?;
                        #[cfg(not(unix))]
                        if ancestor_meta.permissions().readonly() {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                format!("{} is read-only", next.display()),
                            ));
                        }
                        return Ok(StateDirPlan::WillCreate0700);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        refuse_dangling_symlink(next)?;
                        cur = next;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        Err(e) => return Err(e),
    };
    if !meta.is_dir() {
        return Err(std::io::Error::other(format!(
            "expected {} to be a directory",
            parent.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        match classify_state_dir_chmod(
            euid,
            egid,
            meta.uid(),
            meta.gid(),
            caps,
            meta.mode(),
            parent.file_name(),
        ) {
            StateDirChmod::Denied => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{} has mode {:04o}, is not owned by euid {} and this process may not change \
                     another user's file mode; chmod 0700 would fail",
                    parent.display(),
                    meta.mode() & 0o777,
                    euid
                ),
            )),
            StateDirChmod::LosesAccess => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{} has mode {:04o} and is owned by uid {}; chmod 0700 via CAP_FOWNER would \
                     strip euid {}'s access without CAP_DAC_OVERRIDE or CAP_DAC_READ_SEARCH",
                    parent.display(),
                    meta.mode() & 0o777,
                    meta.uid(),
                    euid
                ),
            )),
            StateDirChmod::RepairedTo0700 => {
                Ok(StateDirPlan::WillRepairTo0700 { can_create: true })
            }
            StateDirChmod::RepairedReadOnlyTo0700 => {
                Ok(StateDirPlan::WillRepairTo0700 { can_create: false })
            }
            StateDirChmod::Unchanged => Ok(StateDirPlan::ExistingUnchanged),
        }
    }
    #[cfg(not(unix))]
    {
        Ok(StateDirPlan::ExistingUnchanged)
    }
}

/// Verify without creating anything that `key_path`'s parent directory exists and allows the
/// engine's `write_atomic` to open the directory and create a temporary file in it.
fn check_key_dir_creatable(key_path: &Path) -> std::io::Result<()> {
    if key_path.file_name().is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} has no file name", key_path.display()),
        ));
    }
    let parent = key_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let meta = std::fs::metadata(parent)?;
    if !meta.is_dir() {
        return Err(std::io::Error::other(format!(
            "expected {} to be a directory",
            parent.display()
        )));
    }
    #[cfg(unix)]
    {
        access_as_euid(parent, Access::READ_OK | Access::WRITE_OK | Access::EXEC_OK)?;
        // Mirror `write_atomic`, which opens the parent directory before creating the temp file.
        let _dir = std::fs::File::open(parent)?;
    }
    #[cfg(not(unix))]
    {
        if meta.permissions().readonly() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is read-only", parent.display()),
            ));
        }
    }
    Ok(())
}

/// The auth key in `TS_AUTHKEY` or `TS_AUTH_KEY`. Only a build of a node without a login carries it.
pub(super) fn env_auth_key() -> Option<String> {
    #[cfg(test)]
    if let Some(key) = super::tests::ENV_AUTH_KEY.with(|k| k.borrow().clone()) {
        return Some(key);
    }
    tailscale::config::auth_key_from_env()
}

/// Set the workload-identity fields to those of the environment. The engine gets an auth key with them.
pub(super) fn use_env_workload_identity(config: &mut tailscale::Config) {
    let env = tailscale::Config::default_from_env();
    config.client_id = env.client_id;
    config.client_secret = env.client_secret;
    config.id_token = env.id_token;
    config.audience = env.audience;
    #[cfg(test)]
    super::tests::ENV_CLIENT_SECRET.with(|s| config.client_secret.clone_from(&s.borrow()));
}

/// The control server that a device built with this [`Prefs::control_url`] talks to: that URL, else
/// `TS_CONTROL_URL`, else the engine default. Whatever has to know whether two settings mean the
/// same server asks here, so that its answer is the one the build uses.
///
/// A malformed URL fails loudly rather than silently falling back — pointing at the wrong control
/// plane must never be silent. Only `http`/`https` are accepted (defense-in-depth: the value is
/// operator-trusted, but rejecting a stray scheme is cheap).
pub(super) fn control_server(control_url: Option<&str>) -> Result<url::Url> {
    let Some(s) = control_url else {
        #[cfg(test)]
        if let Some(url) = super::tests::ENV_CONTROL_URL.with(|u| u.borrow().clone()) {
            return Ok(url);
        }
        return Ok(tailscale::Config::default_from_env().control_server_url);
    };
    let url = url::Url::parse(s).with_context(|| format!("invalid control_url {s:?}"))?;
    match url.scheme() {
        "http" | "https" => Ok(url),
        other => Err(anyhow!(
            "invalid control_url {s:?}: scheme {other:?} is not http or https"
        )),
    }
}

/// Whether anything names the server that [`control_server`] gives for this
/// [`Prefs::control_url`], so that it is not just the engine default. The engine ignores a
/// `TS_CONTROL_URL` that is no URL.
pub(super) fn names_control_server(control_url: Option<&str>) -> bool {
    #[cfg(test)]
    if super::tests::ENV_CONTROL_URL.with(|u| u.borrow().is_some()) {
        return true;
    }
    control_url.is_some()
        || std::env::var("TS_CONTROL_URL").is_ok_and(|url| url::Url::parse(&url).is_ok())
}

/// What the daemon tells control about itself (Go v1.106.8 `hostinfo/hostinfo.go:55-75`).
///
/// - The package is empty on Linux, as in Go outside a snap or a container build. On macOS Go sends the
///   name of its daemon, so this sends `tailnetd`.
/// - `can_update` says whether an operator can update this installation with `tnet update`. Only then does
///   `--auto-update` reach control. The daemon does not update itself when control asks: the engine answers
///   that request with an error (`docs/ENGINE_ASKS.md`, ask #43).
/// - The state is in plain files (`docs/THREAT_MODEL.md` §5.8).
fn program_info(os: &str, can_update: bool) -> tailscale::ProgramInfo {
    tailscale::ProgramInfo {
        package: if os == "macos" { "tailnetd" } else { "" }.to_owned(),
        can_update,
        state_encrypted: Some(false),
    }
}

/// What the node offers to other nodes, as the engine takes it: the subnet routes, and whether it offers an
/// exit node. In the prefs an exit node can also be the two default routes, as in Go
/// ([`offers_exit_node`](crate::prefs::offers_exit_node)). The engine offers one only for its flag, so those
/// two are never among the routes.
///
/// A malformed CIDR is an error that names it. Left out without a word, the gap would be hard to notice. (The
/// engine advertises IPv4, IPv6 and 4via6 prefixes. It logs and leaves out one that it would never forward to,
/// such as a link-local one.)
pub(super) fn advertised(prefs: &Prefs) -> Result<(Vec<ipnet::IpNet>, bool)> {
    let mut routes = Vec::new();
    for s in &prefs.advertise_routes {
        let route: ipnet::IpNet = s
            .parse()
            .with_context(|| format!("invalid advertise route {s:?}"))?;
        if route.prefix_len() > 0 {
            routes.push(route);
        }
    }
    let exit_node =
        crate::prefs::offers_exit_node(prefs.advertise_exit_node, &prefs.advertise_routes);
    Ok((routes, exit_node))
}

/// [`build_config`] over a key state the caller already holds, so the key file is neither read nor
/// written. A preflight passes a throwaway key: loading the real file can create it, or migrate a
/// legacy one with a rename, and that rename could land over a key the node-key writer has just
/// saved.
pub(super) fn build_config_with_key(
    prefs: &Prefs,
    key_state: tailscale::keys::PersistState,
    listen_port: Option<u16>,
    serve: &ServeConfig,
) -> Result<tailscale::Config> {
    let mut config = tailscale::Config::default_from_env();
    config.auth_key = env_auth_key();
    use_env_workload_identity(&mut config);
    // An admin who expires a node wants a new login. The engine would register it again by itself with
    // the auth key it keeps. Go keeps the key too, but waits for a login (v1.106.8
    // `ipn/ipnlocal/local.go:7305-7310`).
    config.reauth_on_expiry = false;
    config.key_state = key_state;
    config.requested_hostname = prefs.hostname.clone();
    // Ephemeral defaults to `false` (persistent), matching Go `tailscaled` — a persistent node keeps
    // its registration across reboots and resumes from its key alone. The operator opts INTO an
    // ephemeral node with `tnet up --ephemeral` (short-lived CI/containers); control then GCs it
    // shortly after disconnect, so an ephemeral node will NOT rejoin after a reboot without a fresh
    // auth key — `tailnetd`'s auto-start logging surfaces that honestly. Either way it is a
    // registration-time *intent* carried verbatim from prefs, never flipped silently by the daemon.
    config.ephemeral = prefs.ephemeral;
    // On Windows in TUN mode, this daemon supports no exit nodes and accepted subnet routes yet. Refuse
    // saved prefs here with the clear way out before building an engine Config.
    super::check_windows_tun_prefs(prefs, std::env::consts::OS)?;
    config.accept_routes = prefs.accept_routes;
    // Accept-MagicDNS (Go `CorpDNS` / `--accept-dns`, default-on): gate the engine's MagicDNS
    // responder on the control-pushed DNS config. `false` ignores the pushed config.
    config.accept_dns = prefs.accept_dns;
    // Shields-up (Go `ShieldsUp`): block inbound peer connections terminating on this node. The
    // engine wraps the live packet filter in its `ShieldsUpFilter` when this is set.
    config.block_incoming = prefs.shields_up;
    // Exit node. `None` is direct egress. While the engine finds no peer for the selector, it drops the
    // traffic that belongs to the exit node.
    config.exit_node = prefs.initial_exit_node_selector();
    if config.exit_node.is_some() {
        // LEAK-SAFETY POSTURE (tsd-iqq.3). In TUN mode the engine sends the traffic of the whole
        // host to the exit node. In netstack mode (the default) the OS default route and resolver
        // are UNTOUCHED, so an exit node only affects traffic that apps send *through the daemon*
        // (via LocalAPI/loopback). It is NOT OS-wide and has no OS-level DNS-leak surface — but an
        // operator expecting "all my machine's traffic now exits residential" will NOT get that
        // without TUN. Warn so the expectation gap is visible, not silent.
        if !prefs.tun_enabled {
            tracing::warn!(
                "config: exit node configured in netstack mode (TUN off): only traffic routed THROUGH \
                 this daemon uses the exit — the OS default route and resolver are untouched, \
                 so this is NOT machine-wide egress. Run the daemon in TUN mode for that."
            );
        }
    }
    (config.advertise_routes, config.advertise_exit_node) = advertised(prefs)?;
    // Forward every port of the advertised routes. The engine forwards in user space in both transport
    // modes, as Go does where it does not leave it to the kernel (`handleSubnetsInNetstack`,
    // `cmd/tailscaled/tailscaled.go:831-845,881,950`), and forwards nothing without this. Always set:
    // it has no runtime setter, and `set --advertise-routes` does not rebuild the device.
    config.forward_all_ports = true;
    // The same for an exit node. Without `--advertise-exit-node` the engine refuses this traffic and
    // the DNS questions of peers, so here it is always set as well.
    config.forward_exit_egress = true;
    // ACL tags requested at registration (Go `--advertise-tags`). Stored as raw `tag:<name>` strings
    // in prefs (validated at the `up`/`set` boundary), mapped verbatim to the engine's
    // `requested_tags`. Empty = a user-owned node.
    config.requested_tags = prefs.advertise_tags.clone();
    // The Go `up`/`set` pref flags that map 1:1 onto engine `Config` fields. Two groups, and the
    // difference decides how `set` reconciles a RUNNING node (see `SetOptions::needs_rebuild`):
    //
    // (a) ADVERTISED — these cross the control wire. The engine folds `advertise_app_connector` into
    //     `Hostinfo.AppConnector` and `auto_update_apply == Some(true)` into `Hostinfo.AllowsUpdate`
    //     (only if `program.can_update` is set too), at registration AND on every map request. They are construction-time `Config` fields with
    //     no runtime setter, so changing one on a live node requires rebuilding the device.
    // (b) CARRIED — the engine stores them (threading each to `ts_control::Config`) but never acts on
    //     them and never sends them; its own field docs say so. The daemon is the layer that would
    //     act on them, and today it doesn't either (see each `Prefs` field's doc for exactly what is
    //     and isn't implemented). They are set here anyway so the engine's pref state is the faithful
    //     mirror of Go's and a future consumer — in either layer — reads the operator's real intent
    //     instead of a default.
    //
    // The engine refuses `advertise_app_connector = true` (`ConfigError::AppConnectorUnsupported`).
    // A saved `true` from an older daemon is refused here with the flag and the way out, rather
    // than with the engine's error after the old device is gone: startup, reload and the rebuild
    // preflight all build their config here first.
    super::check_app_connector(prefs.advertise_app_connector)?;
    config.advertise_app_connector = prefs.advertise_app_connector;
    config.auto_update_apply = prefs.auto_update_apply;
    config.program = program_info(
        std::env::consts::OS,
        super::selfupdate::auto_update_refusal().is_none(),
    );
    config.auto_update_check = prefs.auto_update_check;
    config.operator_user = prefs.operator_user.clone();
    config.node_nickname = prefs.node_nickname.clone();
    config.posture_checking = prefs.posture_checking;
    config.run_web_client = prefs.run_web_client;
    // Not carried: since engine v0.68.0 it shapes the TUN exit-node routes. Set here at
    // construction; `set` changes it live (`Device::set_exit_node_allow_lan_access`).
    config.exit_node_allow_lan_access = prefs.exit_node_allow_lan_access;
    config.linux_netfilter = prefs.linux_netfilter();
    config.control_server_url = control_server(prefs.control_url.as_deref())?;
    // Allow the unauthenticated `/key` bootstrap to use plain http when (and only when) the
    // control URL is itself `http://`. The engine defaults `allow_http_key_fetch` to `false`,
    // which force-upgrades the `GET /key` fetch to `https` even for an `http://` control server —
    // so a plain-http control plane (a self-hosted Headscale on `http://host:port` with no TLS,
    // common on a LAN / NodePort) fails registration with a TLS error against the plaintext
    // listener. Go's client honors the control URL's scheme for the key fetch, so this matches
    // upstream. It is scoped to an operator-configured `http://` URL (an explicit, deliberate
    // choice) and has NO effect on the normal `https://` path; an `https://` control URL leaves
    // the fail-closed default in place. (Setting it for `https` would be a harmless no-op, but we
    // gate on the scheme so the relaxation is visible and never silently applies to https.)
    if prefs.control_url.is_some() {
        config.allow_http_key_fetch = config.control_server_url.scheme() == "http";
    }
    // TUN-mode data path. Default is the engine's userspace netstack (unprivileged); TUN hands
    // packets to a real kernel interface, which needs (a) a daemon built with the `tun` cargo
    // feature [`tailscale/tun`] and (b) the privilege to create the device. We preflight (a) and the
    // part of (b) Go pre-judges, and FAIL LOUDLY — never silently downgrade to netstack, because the
    // operator asked for OS-wide connectivity and a silent fallback would be a confusing,
    // hard-to-notice half-working state.
    if prefs.tun_enabled {
        #[cfg(not(feature = "tun"))]
        {
            return Err(anyhow!(
                "TUN mode requested (tun_enabled) but this daemon was built without the `tun` \
                 feature; rebuild with `cargo build --features tun` (and run as root) to use it"
            ));
        }
        #[cfg(feature = "tun")]
        {
            // Privilege preflight, macOS only — the same judgment `--tun` resolution makes. Off
            // macOS the uid proves nothing (a non-root daemon with `CAP_NET_ADMIN` can create the
            // device), so the engine's device open decides, as Go's `tryEngine` does; a truly
            // unprivileged open still fails loudly there with the engine's `RootUserRequired`.
            crate::tunflag::kernel_tun_privilege(super::captive::goos(), crate::tunflag::euid())
                .map_err(|e| anyhow!("TUN mode requested (tun_enabled) but {e}"))?;
            // Select the kernel-TUN transport. The engine (v0.6.7+) re-exports `TransportMode`
            // and `TunConfig` from the facade, so the daemon can construct the value directly.
            //
            // Interface name: when the operator did not pass `--tun-name`, we must pick a
            // free `utunN` on macOS, where the kernel requires that form. On Linux we leave `None` so
            // the engine's `tailscale0` default stands. See `default_tun_name`.
            let tun_name = prefs
                .tun_name
                .clone()
                .or_else(super::state::default_tun_name);
            config.transport_mode = tailscale::TransportMode::Tun(tailscale::TunConfig {
                name: tun_name,
                mtu: prefs.tun_mtu,
            });
        }
    }
    // Tailscale SSH server preflight. Unlike TUN, SSH is NOT an engine `Config` knob — the server
    // is a daemon-spawned task (see `spawn_ssh_task`), so `ssh_enabled` sets NO field on
    // `config`. It only gates the spawn, plus these two fail-loud preflights mirroring TUN's, so
    // an impossible `--ssh` fails the bring-up here rather than silently doing nothing:
    // (a) the host or its operator has ruled the server out — Go's `featureknob.CanRunTailscaleSSH`,
    //     chiefly `TS_DISABLE_SSH_SERVER`, the administrative off-switch an image build or a
    //     configuration-managed host uses to hold the SSH server down regardless of the prefs;
    // (b) built without the `ssh` cargo feature → there is no server to spawn.
    // Both fail loudly here (never a silent no-SSH node when SSH was explicitly requested). Whether
    // the daemon can change the user is asked by `up` and `set` (`Backend::ssh_gate`) and again by
    // `spawn_ssh_task`, which keeps the node up without the server.
    //
    // (a) is checked FIRST, matching Go, where `checkSSHPrefsLocked` calls `CanRunTailscaleSSH()`
    // before anything else: on a host that is administratively barred from running SSH at all, that
    // is the sentence the operator needs, not an invitation to rebuild with another cargo feature.
    // The `up`/`set` paths run the same gate BEFORE persisting, so this is the merged-pref backstop —
    // it catches an `ssh_enabled` that was persisted before the knob was set on the host, including
    // one that arrived through the config file (`RunSSHServer`) or the daemon's auto-start.
    if prefs.ssh_enabled {
        crate::featureknob::can_run_tailscale_ssh()?;
        #[cfg(not(feature = "ssh"))]
        {
            return Err(anyhow!(
                "SSH requested (ssh_enabled) but this daemon was built without the `ssh` \
                 feature; rebuild with `cargo build --features ssh` (and run as root) to use it"
            ));
        }
    }
    // Taildrop receive directory. `Some(dir)` enables RECEIVING (the engine builds its receive
    // store under this path and accepts inbound `PUT /v0/put/<name>` transfers from peers);
    // `None` leaves `config.taildrop_dir` at its default of `None`, where the engine is
    // **fail-closed** — `taildrop_waiting_files` returns an empty list and inbound transfers are
    // refused. Sending (`file_cp`) does NOT depend on this; only receiving does. The raw pref
    // string maps straight to the engine's `Option<PathBuf>` (no parse can fail).
    config.taildrop_dir = prefs.taildrop_dir.as_ref().map(PathBuf::from);
    // WireGuard/disco UDP listen port (Go `tailscaled --port` / `PORT`). A daemon-startup setting, not
    // a pref — it is fixed for the process lifetime, so it is threaded in here rather than stored in
    // `Prefs`. `None` (the default + Go's `0`) lets the OS pick an ephemeral port; `Some(p)` pins the
    // magicsock bind to `p` so the node's UDP endpoint is stable across restarts (what a fixed-pinhole
    // firewall needs). The engine falls back to an ephemeral port if `p` is already taken at startup
    // (a collision must not fail bring-up), so this is a *preference*, not a hard requirement.
    config.wireguard_listen_port = listen_port;
    // PeerAPI (Go runs it on every node: `ipn/ipnlocal/local.go:6827-6888`). Without it a Go client
    // that picks this node as its exit node sends its DNS to a PeerAPI DoH URL that does not exist
    // (`local.go:8359-8372,8400-8416`), and peers cannot send it files. It is not tied to
    // `taildrop_dir`: Go serves PeerAPI with or without a Taildrop store.
    let node_key = config.key_state.node_key.public_key().to_bytes();
    config.peerapi_port = Some(peerapi_port(&node_key, serve)?);
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefs::Prefs;

    /// A `build_config` over a throwaway key path with the given control_url override. The key file
    /// is created on first read, so each call gets a unique temp path to stay parallel-safe.
    async fn config_for_control_url(control_url: Option<&str>) -> tailscale::Config {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let key_path = std::env::temp_dir().join(format!(
            "tailnetd-cfgtest-{}-{}.key",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let prefs = Prefs {
            control_url: control_url.map(String::from),
            ..Default::default()
        };
        let cfg = build_config(&prefs, &key_path, None, &ServeConfig::default())
            .await
            .expect("build_config should succeed for a valid control_url");
        let _ = std::fs::remove_file(&key_path);
        cfg
    }

    /// Run `build_config` with the given `listen_port` over a throwaway key path (the port path does
    /// not touch control, so default prefs suffice). Returns the built engine config.
    async fn config_for_listen_port(listen_port: Option<u16>) -> tailscale::Config {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let key_path = std::env::temp_dir().join(format!(
            "tailnetd-portcfgtest-{}-{}.key",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let cfg = build_config(
            &Prefs::default(),
            &key_path,
            listen_port,
            &ServeConfig::default(),
        )
        .await
        .expect("build_config should succeed");
        let _ = std::fs::remove_file(&key_path);
        cfg
    }

    /// `build_config` over the given prefs with a throwaway key path. Parallel-safe (unique path per
    /// call, like the helpers above).
    async fn config_for_prefs(prefs: &Prefs) -> tailscale::Config {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let key_path = std::env::temp_dir().join(format!(
            "tailnetd-prefcfgtest-{}-{}.key",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let cfg = build_config(prefs, &key_path, None, &ServeConfig::default())
            .await
            .expect("build_config should succeed");
        let _ = std::fs::remove_file(&key_path);
        cfg
    }

    #[tokio::test]
    async fn an_expired_node_does_not_log_in_by_itself() {
        let config = config_for_prefs(&Prefs::default()).await;
        assert!(!config.reauth_on_expiry);
    }

    #[tokio::test]
    async fn a_saved_app_connector_is_refused_with_the_way_out() {
        // Go `tailscale up/set --advertise-connector` → `ipn.Prefs.AppConnector.Advertise`. The
        // engine refuses `true` since v0.68.0, so a saved `true` must fail here, naming the flag
        // and the command that clears it, not later inside `Device::new`.
        let off = config_for_prefs(&Prefs::default()).await;
        assert!(!off.advertise_app_connector, "default is not advertising");
        let key_path = std::env::temp_dir().join(format!(
            "tailnetd-appconn-{}-{}.json",
            std::process::id(),
            line!()
        ));
        let err = build_config(
            &Prefs {
                advertise_app_connector: true,
                ..Prefs::default()
            },
            &key_path,
            None,
            &ServeConfig::default(),
        )
        .await
        .err()
        .expect("a saved app connector must not reach the engine");
        let _ = std::fs::remove_file(&key_path);
        assert_eq!(format!("{err:#}"), super::super::APP_CONNECTOR_REFUSAL);
    }

    #[tokio::test]
    async fn auto_update_apply_reaches_the_engine_config_as_a_tristate() {
        // Go `tailscale set --auto-update` → `ipn.Prefs.AutoUpdate.Apply` (an `opt.Bool`). WIRE pref:
        // `Some(true)` sets `Hostinfo.AllowsUpdate`. All THREE states must survive the seam — an
        // explicit `Some(false)` must not collapse into the unstated `None`.
        let unset = config_for_prefs(&Prefs::default()).await;
        assert_eq!(unset.auto_update_apply, None, "default is unstated");
        let on = config_for_prefs(&Prefs {
            auto_update_apply: Some(true),
            ..Prefs::default()
        })
        .await;
        assert_eq!(on.auto_update_apply, Some(true));
        let off = config_for_prefs(&Prefs {
            auto_update_apply: Some(false),
            ..Prefs::default()
        })
        .await;
        assert_eq!(
            off.auto_update_apply,
            Some(false),
            "an explicit --no-auto-update must stay distinct from never-stated"
        );
    }

    #[test]
    fn the_program_says_what_it_is() {
        for (os, package) in [("linux", ""), ("macos", "tailnetd")] {
            for can_update in [false, true] {
                let program = program_info(os, can_update);
                assert_eq!(program.package, package, "{os}");
                assert_eq!(program.can_update, can_update);
                assert_eq!(program.state_encrypted, Some(false));
            }
        }
    }

    #[tokio::test]
    async fn update_check_reaches_the_engine_config_and_defaults_on() {
        // Go `tailscale set --update-check` → `ipn.Prefs.AutoUpdate.Check`, default TRUE
        // (`ipn.NewPrefs`). Carried pref: stored, never advertised.
        let dflt = config_for_prefs(&Prefs::default()).await;
        assert!(
            dflt.auto_update_check,
            "the Go default (Check: true) must reach the engine Config"
        );
        let off = config_for_prefs(&Prefs {
            auto_update_check: false,
            ..Prefs::default()
        })
        .await;
        assert!(!off.auto_update_check);
    }

    #[tokio::test]
    async fn operator_reaches_the_engine_config() {
        // Go `tailscale up/set --operator` → `ipn.Prefs.OperatorUser`. Carried pref.
        let none = config_for_prefs(&Prefs::default()).await;
        assert_eq!(none.operator_user, None);
        let set = config_for_prefs(&Prefs {
            operator_user: Some("alice".into()),
            ..Prefs::default()
        })
        .await;
        assert_eq!(set.operator_user.as_deref(), Some("alice"));
    }

    #[tokio::test]
    async fn nickname_reaches_the_engine_config() {
        // Go `tailscale set --nickname` → `ipn.Prefs.ProfileName`. Carried pref.
        let none = config_for_prefs(&Prefs::default()).await;
        assert_eq!(none.node_nickname, None);
        let set = config_for_prefs(&Prefs {
            node_nickname: Some("laptop".into()),
            ..Prefs::default()
        })
        .await;
        assert_eq!(set.node_nickname.as_deref(), Some("laptop"));
    }

    #[tokio::test]
    async fn report_posture_reaches_the_engine_config() {
        // Go `tailscale up/set --report-posture` → `ipn.Prefs.PostureChecking`. Carried pref: there
        // is deliberately no Hostinfo field, because posture is a c2n PULL this fork does not serve.
        let off = config_for_prefs(&Prefs::default()).await;
        assert!(!off.posture_checking);
        let on = config_for_prefs(&Prefs {
            posture_checking: true,
            ..Prefs::default()
        })
        .await;
        assert!(on.posture_checking);
    }

    #[tokio::test]
    async fn webclient_reaches_the_engine_config() {
        // Go `tailscale set --webclient` → `ipn.Prefs.RunWebClient`. Carried pref: no web server is
        // started by either layer.
        let off = config_for_prefs(&Prefs::default()).await;
        assert!(!off.run_web_client);
        let on = config_for_prefs(&Prefs {
            run_web_client: true,
            ..Prefs::default()
        })
        .await;
        assert!(on.run_web_client);
    }

    #[tokio::test]
    async fn linux_router_settings_reach_the_engine_config() {
        use tailscale::{LinuxNetfilter, NetfilterMode};
        // The engine leaves the firewall alone unless it is told otherwise. Go's default is `on`.
        let netfilter = config_for_prefs(&Prefs::default()).await.linux_netfilter;
        assert_eq!(
            netfilter,
            LinuxNetfilter {
                mode: NetfilterMode::On,
                snat_subnet_routes: true,
                stateful_filtering: false,
            }
        );
        let netfilter = LinuxNetfilter {
            mode: NetfilterMode::NoDivert,
            snat_subnet_routes: false,
            stateful_filtering: true,
        };
        let config = config_for_prefs(&Prefs {
            netfilter_mode: netfilter.mode,
            snat_subnet_routes: netfilter.snat_subnet_routes,
            stateful_filtering: netfilter.stateful_filtering,
            ..Prefs::default()
        })
        .await;
        assert_eq!(config.linux_netfilter, netfilter);
    }

    #[tokio::test]
    async fn exit_node_allow_lan_access_reaches_the_engine_config() {
        // Go `tailscale up/set --exit-node-allow-lan-access` → `ipn.Prefs.ExitNodeAllowLANAccess`.
        // Carried pref: an OS-router route-shaping flag with no host-route layer to shape here.
        let off = config_for_prefs(&Prefs::default()).await;
        assert!(!off.exit_node_allow_lan_access);
        let on = config_for_prefs(&Prefs {
            exit_node_allow_lan_access: true,
            ..Prefs::default()
        })
        .await;
        assert!(on.exit_node_allow_lan_access);
    }

    #[tokio::test]
    async fn auto_exit_node_seeds_unresolved_blackhole_selector_until_resolved() {
        // Go `ipn/prefs.go:106-108,1194-1201`: when `AutoExitNode` is set, the engine must start
        // fail-closed (`UnresolvedExitNodeID = "auto:any"`) so traffic cannot leak to the local
        // network before the suggestion loop picks an actual exit node.
        let cfg = config_for_prefs(&Prefs {
            auto_exit_node: Some("any".to_string()),
            ..Prefs::default()
        })
        .await;
        assert_eq!(
            cfg.exit_node,
            Some(tailscale::ExitNodeSelector::StableId(
                tailscale::StableNodeId(crate::prefs::UNRESOLVED_EXIT_NODE_ID.to_string())
            ))
        );
    }

    #[tokio::test]
    async fn auto_exit_node_reaches_the_engine_in_tun_and_netstack_mode() {
        // Since engine v0.68.0 a TUN node blackholes while `auto:any` is unresolved, so both modes
        // hand the unresolved sentinel to the engine. A TUN config builds only with the `tun`
        // feature, and on macOS only as root, as in
        // `a_tun_node_hands_its_saved_exit_node_to_the_engine`.
        let sentinel = Some(tailscale::ExitNodeSelector::StableId(
            tailscale::StableNodeId(crate::prefs::UNRESOLVED_EXIT_NODE_ID.to_string()),
        ));
        #[cfg(feature = "tun")]
        {
            if !(super::super::captive::goos() == "darwin" && crate::tunflag::euid() != 0) {
                let tun = Prefs {
                    tun_enabled: true,
                    auto_exit_node: Some("any".to_string()),
                    ..Prefs::default()
                };
                assert_eq!(config_for_prefs(&tun).await.exit_node, sentinel);
            }
        }
        let netstack = Prefs {
            auto_exit_node: Some("any".to_string()),
            ..Prefs::default()
        };
        assert_eq!(config_for_prefs(&netstack).await.exit_node, sentinel);
    }

    #[tokio::test]
    async fn wire_advertised_prefs_reach_the_control_config_register_and_map_requests_read() {
        // The pref that genuinely crosses the control wire must survive the LAST seam the daemon
        // can observe: `tailscale::Config` → `ts_control::Config`. That struct is exactly what the
        // engine's registration (`ts_control/src/tokio/register.rs`, `allows_update`) and every streaming map request
        // (`ts_control/src/tokio/client.rs`, `.allows_update(...)`) read when they build `HostInfo`.
        // The MapRequest builder itself is private to the engine, so this is the furthest the daemon
        // can assert — and it is the point where a dropped daemon→engine mapping would actually show
        // up. `--advertise-connector` no longer gets this far: `build_config` refuses it
        // (`a_saved_app_connector_is_refused_with_the_way_out`).
        let advertising = config_for_prefs(&Prefs {
            auto_update_apply: Some(true),
            ..Prefs::default()
        })
        .await;
        let control: ts_control::Config = (&advertising).into();
        assert_eq!(
            control.auto_update_apply,
            Some(true),
            "--auto-update must reach the control config that fills HostInfo.AllowsUpdate"
        );
        let can_update = super::super::selfupdate::auto_update_refusal().is_none();
        assert_eq!(
            control.program,
            program_info(std::env::consts::OS, can_update),
            "without `can_update` the engine keeps --auto-update off the wire"
        );

        // A default node advertises neither (`AppConnector:false`, `AllowsUpdate` omitted), so the
        // daemon must not silently opt a node into either.
        let plain: ts_control::Config = (&config_for_prefs(&Prefs::default()).await).into();
        assert!(!plain.advertise_app_connector);
        assert_eq!(plain.auto_update_apply, None);

        // `--no-auto-update` is an explicit decline, NOT "never stated": the engine gates
        // `AllowsUpdate` on `== Some(true)`, so both are off the wire, but the pref must stay
        // distinguishable end-to-end (Go's `opt.Bool`).
        let declined: ts_control::Config = (&config_for_prefs(&Prefs {
            auto_update_apply: Some(false),
            ..Prefs::default()
        })
        .await)
            .into();
        assert_eq!(declined.auto_update_apply, Some(false));
    }

    #[tokio::test]
    async fn carried_prefs_reach_the_control_config_but_are_never_advertised() {
        // The six CARRIED prefs are threaded on to `ts_control::Config` too (that is where the engine
        // parks them), so a downstream consumer sees the operator's real intent. Nothing in
        // register.rs / client.rs reads them, which is why `tnet set` does not rebuild for them —
        // pin the threading so a future engine that DOES advertise one is a visible change here.
        let control: ts_control::Config = (&config_for_prefs(&Prefs {
            auto_update_check: false,
            operator_user: Some("alice".into()),
            node_nickname: Some("laptop".into()),
            posture_checking: true,
            run_web_client: true,
            exit_node_allow_lan_access: true,
            ..Prefs::default()
        })
        .await)
            .into();
        assert!(!control.auto_update_check);
        assert_eq!(control.operator_user.as_deref(), Some("alice"));
        assert_eq!(control.node_nickname.as_deref(), Some("laptop"));
        assert!(control.posture_checking);
        assert!(control.run_web_client);
        assert!(control.exit_node_allow_lan_access);
    }

    #[tokio::test]
    async fn listen_port_none_is_ephemeral_some_is_pinned() {
        // `--port`/`PORT` threads through to the engine's wireguard_listen_port: None (default) leaves
        // the OS-chosen ephemeral port; Some(p) pins the magicsock bind. Pin both so a refactor that
        // drops the threading (or maps it to the wrong field) is caught.
        let ephemeral = config_for_listen_port(None).await;
        assert_eq!(
            ephemeral.wireguard_listen_port, None,
            "no --port → ephemeral (None), matching Go's port 0"
        );
        let pinned = config_for_listen_port(Some(41641)).await;
        assert_eq!(
            pinned.wireguard_listen_port,
            Some(41641),
            "--port 41641 must pin the engine's WireGuard listen port"
        );
    }

    /// A TUN pref must reach the engine as the kernel-TUN transport whatever the uid, everywhere but
    /// macOS. The bug this guards: `build_config` used to refuse any non-zero euid, so a Linux daemon
    /// running with `CAP_NET_ADMIN` but no root — which `--tun` resolution already accepts — failed at
    /// bring-up for a device it could create. On macOS a non-root process is still refused, as Go
    /// refuses it.
    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn tun_pref_is_not_refused_on_uid_off_macos() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let key_path = std::env::temp_dir().join(format!(
            "tailnetd-tuncfgtest-{}-{}.key",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let prefs = Prefs {
            tun_enabled: true,
            ..Default::default()
        };
        let result = build_config(&prefs, &key_path, None, &ServeConfig::default()).await;
        let _ = std::fs::remove_file(&key_path);
        if super::super::captive::goos() == "darwin" && crate::tunflag::euid() != 0 {
            let Err(err) = result else {
                panic!("macOS refuses a kernel TUN device to a non-root process");
            };
            assert!(
                err.to_string().contains("requires root"),
                "should say root is required; got:\n{err}"
            );
        } else {
            let cfg = result.expect("the uid must not refuse a TUN pref off macOS");
            assert!(
                matches!(cfg.transport_mode, tailscale::TransportMode::Tun(_)),
                "a TUN pref must select the kernel-TUN transport"
            );
            assert!(cfg.peerapi_port.is_some(), "PeerAPI is served in TUN mode");
            assert!(cfg.forward_all_ports, "subnet routes are forwarded");
        }
    }

    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn a_tun_node_hands_its_saved_exit_node_to_the_engine() {
        // Both modes keep the saved exit node. Until engine v0.68.0 TUN mode dropped it.
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let key_path = std::env::temp_dir().join(format!(
            "tailnetd-tunexitcfg-{}-{}.key",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let netstack = Prefs {
            exit_node: Some("100.64.0.9".into()),
            ..Default::default()
        };
        let cfg = build_config(&netstack, &key_path, None, &ServeConfig::default())
            .await
            .unwrap();
        assert!(cfg.exit_node.is_some(), "netstack mode keeps its exit node");
        let tun = Prefs {
            tun_enabled: true,
            ..netstack
        };
        let result = build_config(&tun, &key_path, None, &ServeConfig::default()).await;
        let _ = std::fs::remove_file(&key_path);
        if super::super::captive::goos() == "darwin" && crate::tunflag::euid() != 0 {
            return; // macOS refuses TUN to non-root before the exit node matters.
        }
        assert_eq!(
            result.unwrap().exit_node,
            Some(tailscale::ExitNodeSelector::Ip(
                "100.64.0.9".parse().unwrap()
            )),
            "TUN mode must get the exit node"
        );
    }

    #[tokio::test]
    async fn http_control_url_enables_plaintext_key_fetch() {
        // The bug this guards: a plaintext `http://` control server (self-hosted Headscale, no TLS)
        // could never register because the engine force-upgraded the unauthenticated `/key` bootstrap
        // to https. An `http://` control_url must set `allow_http_key_fetch` so the key fetch honors
        // the scheme (matching Go).
        let cfg = config_for_control_url(Some("http://localhost:8080")).await;
        assert!(
            cfg.allow_http_key_fetch,
            "an http:// control_url must allow the plain-http /key bootstrap"
        );
        assert_eq!(cfg.control_server_url.scheme(), "http");
    }

    #[tokio::test]
    async fn https_control_url_keeps_failclosed_key_fetch() {
        // An `https://` control URL must leave the fail-closed default in place (no relaxation): the
        // key fetch stays over TLS, as it should for a real control plane.
        let cfg = config_for_control_url(Some("https://hs.example.com")).await;
        assert!(
            !cfg.allow_http_key_fetch,
            "an https:// control_url must NOT relax the /key bootstrap"
        );
        assert_eq!(cfg.control_server_url.scheme(), "https");
    }

    #[test]
    fn crc32_ieee_matches_the_standard_check_value() {
        // Go `hash/crc32.ChecksumIEEE([]byte("123456789")) == 0xcbf43926`.
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn hashed_ports_match_go_for_the_same_three_bytes() {
        // Go `ipn/ipnlocal/peerapi.go:138-143` for the address 100.101.102.103: the last three
        // bytes are 0x65 0x66 0x67. These five ports are what Go v1.106.0 prints for its five tries.
        let go = [59395u16, 54874, 48237, 64336, 37223];
        let seed = [0x65, 0x66, 0x67];
        let mut taken = BTreeSet::new();
        for want in go {
            assert_eq!(pick_peerapi_port(seed, &taken), Some(want));
            taken.insert(want);
        }
        // All five taken: the fallback is in range, free, and the same on every call.
        let fallback = pick_peerapi_port(seed, &taken).expect("a free port remains");
        assert!(fallback >= PEERAPI_PORT_MIN && !taken.contains(&fallback));
        assert_eq!(pick_peerapi_port(seed, &taken), Some(fallback));
    }

    #[test]
    fn the_fallback_skips_taken_ports_and_wraps_inside_the_range() {
        let seed = [0x65, 0x66, 0x67];
        // Take everything from the fifth try up to 65535: the walk must wrap to 32768.
        let mut taken: BTreeSet<u16> = [59395u16, 54874, 48237].into_iter().collect();
        taken.extend(37223..=u16::MAX);
        assert_eq!(pick_peerapi_port(seed, &taken), Some(PEERAPI_PORT_MIN));
        // Every port in the range taken: no port, never one below 32768.
        taken.extend(PEERAPI_PORT_MIN..37223);
        assert_eq!(pick_peerapi_port(seed, &taken), None);
    }

    #[test]
    fn serve_ports_covers_tcp_web_funnel_and_foreground() {
        let mut fg = ServeConfig::default();
        fg.tcp.insert("40100".into(), Default::default());
        fg.web
            .insert("node.ts.net:40101".into(), Default::default());
        let mut serve = ServeConfig::default();
        serve.tcp.insert("40001".into(), Default::default());
        serve
            .web
            .insert("node.ts.net:40002".into(), Default::default());
        serve.allow_funnel.insert("node.ts.net:40003".into(), true);
        serve.allow_funnel.insert("node.ts.net:40004".into(), false);
        serve.foreground.insert("session-1".into(), fg);
        let mut ports = BTreeSet::new();
        serve_ports(&serve, &mut ports);
        assert_eq!(
            ports,
            [40001, 40002, 40003, 40100, 40101].into_iter().collect(),
            "a funnel entry switched off holds no port"
        );
    }

    /// A node forwards what it advertises. The flags are set without routes and without an exit node
    /// too, because both can come later without a new device.
    #[tokio::test]
    async fn advertised_routes_are_forwarded() {
        for advertise_routes in [vec![], vec!["10.0.0.0/24".to_string()]] {
            let cfg = config_for_prefs(&Prefs {
                advertise_routes,
                ..Default::default()
            })
            .await;
            assert!(cfg.forward_all_ports);
            assert!(cfg.forward_exit_egress);
            assert!(!cfg.advertise_exit_node);
        }
    }

    /// A unique throwaway key path; `load_key_file` creates the key on first read.
    fn peerapi_key_path() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "tailnetd-peerapi-{}-{}.key",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[tokio::test]
    async fn netstack_enables_peerapi_on_a_port_derived_from_the_node_key() {
        let key_path = peerapi_key_path();
        let serve = ServeConfig::default();
        // No `taildrop_dir`: Go runs PeerAPI whether or not a Taildrop store exists.
        let cfg1 = build_config(&Prefs::default(), &key_path, None, &serve)
            .await
            .expect("build_config");
        let port = cfg1
            .peerapi_port
            .expect("netstack mode must enable PeerAPI");
        let key = cfg1.key_state.node_key.public_key().to_bytes();
        assert_eq!(
            Some(port),
            pick_peerapi_port([key[29], key[30], key[31]], &BTreeSet::new()),
            "the port is Go's first hashed try over the node key's last three bytes"
        );

        // Same profile, next start: the same port, with nothing persisted in prefs.
        let prefs = Prefs {
            taildrop_dir: Some("/tmp/taildrop-inbox".into()),
            ..Default::default()
        };
        let cfg2 = build_config(&prefs, &key_path, None, &serve)
            .await
            .expect("second build_config");
        assert_eq!(cfg2.peerapi_port, Some(port), "stable across starts");
        assert_eq!(
            cfg2.taildrop_dir,
            Some(PathBuf::from("/tmp/taildrop-inbox")),
            "taildrop_dir still maps through"
        );

        // The engine advertises what Go advertises for that listener.
        let control = ts_control::Config {
            peerapi_port: cfg1.peerapi_port,
            ..Default::default()
        };
        let services = serde_json::to_value(control.advertised_services()).expect("serialize");
        let services = services.as_array().expect("array");
        assert!(
            services
                .iter()
                .any(|s| s["Proto"] == "peerapi4" && s["Port"] == port),
            "peerapi4:{port} missing from {services:?}"
        );
        assert!(
            services
                .iter()
                .any(|s| s["Proto"] == "peerapi-dns-proxy" && s["Port"] == 1),
            "peerapi-dns-proxy:1 missing from {services:?}"
        );

        // A serve on that port moves PeerAPI to Go's next try on the next start.
        let mut busy = ServeConfig::default();
        busy.tcp.insert(port.to_string(), Default::default());
        let cfg3 = build_config(&Prefs::default(), &key_path, None, &busy)
            .await
            .expect("build_config with a serve on the port");
        let taken: BTreeSet<u16> = [port].into_iter().collect();
        assert_eq!(
            cfg3.peerapi_port,
            pick_peerapi_port([key[29], key[30], key[31]], &taken),
        );
        assert_ne!(cfg3.peerapi_port, Some(port));
        let _ = std::fs::remove_file(&key_path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn check_key_file_readable_rejects_missing_key_in_uncreatable_dir() {
        use std::os::unix::fs::PermissionsExt as _;

        if crate::sys::euid() == 0 {
            return;
        }

        let dir = std::env::temp_dir().join(format!(
            "tailnetd-key-preflight-perms-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("node.key");

        // A missing key in a writable, readable, searchable directory is accepted without creating it.
        check_key_file_readable(&key_path)
            .await
            .expect("missing key in 0700 dir must pass");
        assert!(!key_path.exists(), "preflight must not create the key file");

        // Mode 0300 (writable + searchable, not readable): the engine's write_atomic opens the
        // parent directory before creating the temp file and fails with EACCES.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).unwrap();
        let err = check_key_file_readable(&key_path)
            .await
            .expect_err("missing key in 0300 dir must fail preflight");
        assert!(format!("{err:#}").contains("KeyFileWrite"), "{err:#}");

        // Mode 0500 (readable + searchable, not writable): creating the temp file fails with EACCES.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let err = check_key_file_readable(&key_path)
            .await
            .expect_err("missing key in 0500 dir must fail preflight");
        assert!(format!("{err:#}").contains("KeyFileWrite"), "{err:#}");

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn classify_state_dir_chmod_matches_mk_state_dir_rules() {
        let ts = Some(std::ffi::OsStr::new("tailscale"));
        let other = Some(std::ffi::OsStr::new("other"));
        let none = FsCaps::default();
        let fowner_only = FsCaps {
            fowner: true,
            ..FsCaps::default()
        };
        let fowner_and_dac_override = FsCaps {
            fowner: true,
            dac_override: true,
            dac_read_search: false,
        };
        let fowner_and_dac_read_search = FsCaps {
            fowner: true,
            dac_override: false,
            dac_read_search: true,
        };
        let dac_only = FsCaps {
            fowner: false,
            dac_override: true,
            dac_read_search: true,
        };

        // Non-owned `tailscale` dir with mode != 0700: chmod(0700) fails with EPERM without CAP_FOWNER.
        assert_eq!(
            classify_state_dir_chmod(1000, 1000, 2000, 1000, none, 0o040_770, ts),
            StateDirChmod::Denied
        );
        // The owner can chmod the `tailscale` dir to 0700 and keeps full owner rwx access.
        assert_eq!(
            classify_state_dir_chmod(1000, 1000, 1000, 1000, none, 0o040_770, ts),
            StateDirChmod::RepairedTo0700
        );
        // Foreign-owned 0770 `tailscale` dir (even with matching group): CAP_FOWNER alone can
        // chmod to 0700, which strips group access and leaves the daemon unable to traverse it.
        assert_eq!(
            classify_state_dir_chmod(1000, 1000, 2000, 1000, fowner_only, 0o040_770, ts),
            StateDirChmod::LosesAccess
        );
        assert_eq!(
            classify_state_dir_chmod(0, 0, 2000, 0, fowner_only, 0o040_770, ts),
            StateDirChmod::LosesAccess
        );
        // CAP_FOWNER + CAP_DAC_OVERRIDE keeps full rwx access after chmod(0700).
        assert_eq!(
            classify_state_dir_chmod(
                1000,
                1000,
                2000,
                1000,
                fowner_and_dac_override,
                0o040_770,
                ts
            ),
            StateDirChmod::RepairedTo0700
        );
        assert_eq!(
            classify_state_dir_chmod(0, 0, 2000, 0, fowner_and_dac_override, 0o040_770, ts),
            StateDirChmod::RepairedTo0700
        );
        // CAP_FOWNER + CAP_DAC_READ_SEARCH keeps search/read (existing key), not write (missing key).
        assert_eq!(
            classify_state_dir_chmod(
                1000,
                1000,
                2000,
                1000,
                fowner_and_dac_read_search,
                0o040_770,
                ts
            ),
            StateDirChmod::RepairedReadOnlyTo0700
        );
        // uid 0 alone is not chmod authority: root without CAP_FOWNER gets EPERM on Linux.
        assert_eq!(
            classify_state_dir_chmod(0, 0, 2000, 0, dac_only, 0o040_770, ts),
            StateDirChmod::Denied
        );
        // `tailscale` dir already 0700 needs no chmod, even if owned by another user.
        assert_eq!(
            classify_state_dir_chmod(1000, 1000, 2000, 1000, none, 0o040_700, ts),
            StateDirChmod::Unchanged
        );
        // Any other directory name is never chmodded by `mk_state_dir`.
        assert_eq!(
            classify_state_dir_chmod(1000, 1000, 2000, 1000, none, 0o040_770, other),
            StateDirChmod::Unchanged
        );
        assert_eq!(
            classify_state_dir_chmod(1000, 1000, 2000, 1000, none, 0o040_770, None),
            StateDirChmod::Unchanged
        );
    }

    #[cfg(unix)]
    #[test]
    fn status_cap_eff_has_fowner_reads_bit_3() {
        let status =
            |caps: &str| format!("Name:\ttailnetd\nCapPrm:\t000001ffffffffff\nCapEff:\t{caps}\n");
        let fowner = |status: &str| status_cap_eff_has_bit(status, CAP_FOWNER);
        // Root under a unit with an empty capability bounding set.
        assert!(!fowner(&status("0000000000000000")));
        assert!(fowner(&status("0000000000000008")));
        assert!(fowner(&status("000001ffffffffff")));
        // CAP_NET_ADMIN only.
        assert!(!fowner(&status("0000000000001000")));
        // An unreadable status grants nothing.
        assert!(!fowner("Name:\ttailnetd\n"));
    }

    #[cfg(unix)]
    #[test]
    fn status_cap_eff_has_bit_reads_dac_caps() {
        let status = |caps: &str| format!("Name:\ttailnetd\nCapEff:\t{caps}\n");
        // Bit 1 = CAP_DAC_OVERRIDE (0x2), bit 2 = CAP_DAC_READ_SEARCH (0x4), bit 3 = CAP_FOWNER (0x8).
        let dac_override_only = status("0000000000000002");
        assert!(status_cap_eff_has_bit(&dac_override_only, CAP_DAC_OVERRIDE));
        assert!(!status_cap_eff_has_bit(
            &dac_override_only,
            CAP_DAC_READ_SEARCH
        ));
        assert!(!status_cap_eff_has_bit(&dac_override_only, CAP_FOWNER));

        let dac_read_search_only = status("0000000000000004");
        assert!(!status_cap_eff_has_bit(
            &dac_read_search_only,
            CAP_DAC_OVERRIDE
        ));
        assert!(status_cap_eff_has_bit(
            &dac_read_search_only,
            CAP_DAC_READ_SEARCH
        ));
        assert!(!status_cap_eff_has_bit(&dac_read_search_only, CAP_FOWNER));

        assert!(!status_cap_eff_has_bit(&status("ffffffffffffffff"), 64));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn check_key_file_readable_checks_state_dir_prep_for_existing_key() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        if crate::sys::euid() == 0 {
            return;
        }

        let dir = std::env::temp_dir().join(format!(
            "tailnetd-key-preflight-prep-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Non-directory parent: `mk_state_dir` fails with `KeyFileWrite` before reading.
        let not_a_dir = dir.join("not-a-dir");
        std::fs::write(&not_a_dir, b"file").unwrap();
        let err = check_key_file_readable(&not_a_dir.join("node.key"))
            .await
            .expect_err("non-directory parent must fail preflight");
        assert!(
            format!("{err:#}").contains("KeyFileWrite"),
            "expected KeyFileWrite, got: {err:#}"
        );

        // Existing valid readable key in a `0700` `tailscale` dir passes.
        let ts_dir = dir.join("tailscale");
        std::fs::create_dir(&ts_dir).unwrap();
        std::fs::set_permissions(&ts_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let key_path = ts_dir.join("node.key");
        tailscale::config::load_key_file(&key_path, Default::default())
            .await
            .unwrap();
        check_key_file_readable(&key_path)
            .await
            .expect("existing key in 0700 tailscale dir must pass");

        // Existing valid readable key in a `0770` `tailscale` dir not owned by this euid must
        // fail with `KeyFileWrite` before teardown, because `mk_state_dir` cannot chmod it.
        // Without root we cannot chown the tempdir, so pass a distinct non-root euid.
        std::fs::set_permissions(&ts_dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        let ts_meta = std::fs::metadata(&ts_dir).unwrap();
        let owner_uid = ts_meta.uid();
        let owner_gid = ts_meta.gid();
        let other_euid = if owner_uid == 1 {
            2
        } else {
            owner_uid.wrapping_add(1).max(1)
        };
        let err = check_key_file_readable_inner(&key_path, other_euid, owner_gid, None, None)
            .await
            .expect_err("non-owned 0770 tailscale dir must fail preflight even with readable key");
        assert!(
            format!("{err:#}").contains("KeyFileWrite"),
            "expected KeyFileWrite, got: {err:#}"
        );

        // Foreign-owned `0770` `tailscale` dir with `CAP_FOWNER` but no DAC bypass: chmod 0700
        // would succeed and strip group access, so preflight must refuse even with a readable key.
        let fowner_only = FsCaps {
            fowner: true,
            ..FsCaps::default()
        };
        let err = check_key_file_readable_inner(
            &key_path,
            other_euid,
            owner_gid,
            Some(fowner_only),
            None,
        )
        .await
        .expect_err("CAP_FOWNER without DAC caps must fail preflight on foreign 0770 dir");
        assert!(
            format!("{err:#}").contains("KeyFileWrite"),
            "expected KeyFileWrite, got: {err:#}"
        );

        // Foreign-owned `0770` `tailscale` dir with `CAP_FOWNER` + `CAP_DAC_OVERRIDE`: passes for
        // both existing and missing keys.
        let fowner_dac_override = FsCaps {
            fowner: true,
            dac_override: true,
            dac_read_search: false,
        };
        check_key_file_readable_inner(
            &key_path,
            other_euid,
            owner_gid,
            Some(fowner_dac_override),
            None,
        )
        .await
        .expect("CAP_FOWNER + CAP_DAC_OVERRIDE must pass preflight for existing key");

        // Foreign-owned `0770` `tailscale` dir with `CAP_FOWNER` + `CAP_DAC_READ_SEARCH`: passes
        // for an existing key (search + read), but refuses a missing key (no write to create).
        let fowner_dac_read_search = FsCaps {
            fowner: true,
            dac_override: false,
            dac_read_search: true,
        };
        check_key_file_readable_inner(
            &key_path,
            other_euid,
            owner_gid,
            Some(fowner_dac_read_search),
            None,
        )
        .await
        .expect("CAP_FOWNER + CAP_DAC_READ_SEARCH must pass preflight for existing key");
        let missing_key = ts_dir.join("missing.key");
        let err = check_key_file_readable_inner(
            &missing_key,
            other_euid,
            owner_gid,
            Some(fowner_dac_read_search),
            None,
        )
        .await
        .expect_err("CAP_FOWNER + CAP_DAC_READ_SEARCH must refuse missing key on foreign 0770 dir");
        assert!(
            format!("{err:#}").contains("KeyFileWrite"),
            "expected KeyFileWrite, got: {err:#}"
        );
        check_key_file_readable_inner(
            &missing_key,
            other_euid,
            owner_gid,
            Some(fowner_dac_override),
            None,
        )
        .await
        .expect("CAP_FOWNER + CAP_DAC_OVERRIDE must pass preflight for missing key");

        // Owner euid on the same `0770` `tailscale` dir passes WITHOUT chmodding during preflight.
        check_key_file_readable_inner(&key_path, owner_uid, owner_gid, None, None)
            .await
            .expect("owned 0770 tailscale dir with readable key must pass");
        assert_eq!(
            std::fs::metadata(&ts_dir).unwrap().permissions().mode() & 0o777,
            0o770,
            "preflight must never chmod the directory"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn check_key_file_readable_allows_repairable_tailscale_and_missing_parent() {
        use std::os::unix::fs::PermissionsExt as _;

        if crate::sys::euid() == 0 {
            return;
        }

        let dir = std::env::temp_dir().join(format!(
            "tailnetd-key-preflight-repair-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Owned `tailscale` dir at mode 0300 with missing key: `mk_state_dir` will chmod it to
        // 0700 before `write_atomic` opens it, so preflight must accept it without modifying it.
        let ts_dir = dir.join("tailscale");
        std::fs::create_dir(&ts_dir).unwrap();
        std::fs::set_permissions(&ts_dir, std::fs::Permissions::from_mode(0o300)).unwrap();
        let ts_key = ts_dir.join("node.key");
        check_key_file_readable(&ts_key)
            .await
            .expect("owned 0300 tailscale dir with missing key must pass preflight");
        assert_eq!(
            std::fs::metadata(&ts_dir).unwrap().permissions().mode() & 0o777,
            0o300,
            "preflight must not chmod the tailscale dir"
        );
        assert!(
            !ts_key.exists(),
            "preflight must not create the missing key file"
        );

        // Ordinary dir at mode 0300 with missing key: `mk_state_dir` leaves its mode alone, so
        // `write_atomic` will fail to open it and preflight must reject with KeyFileWrite.
        let ord_dir = dir.join("ordinary");
        std::fs::create_dir(&ord_dir).unwrap();
        std::fs::set_permissions(&ord_dir, std::fs::Permissions::from_mode(0o300)).unwrap();
        let err = check_key_file_readable(&ord_dir.join("node.key"))
            .await
            .expect_err("ordinary 0300 dir with missing key must fail preflight");
        assert!(format!("{err:#}").contains("KeyFileWrite"), "{err:#}");

        // Missing parent under a writable dir: `mk_state_dir` will create it at 0700 owned by us.
        let missing_parent = dir.join("missing").join("nested");
        let missing_key = missing_parent.join("node.key");
        check_key_file_readable(&missing_key)
            .await
            .expect("missing parent under writable dir must pass preflight");
        assert!(
            !missing_parent.exists(),
            "preflight must not create missing parent dirs"
        );

        // Missing parent under a read-only (0500) ancestor: `mk_state_dir` cannot create it.
        let ro_ancestor = dir.join("ro-ancestor");
        std::fs::create_dir(&ro_ancestor).unwrap();
        std::fs::set_permissions(&ro_ancestor, std::fs::Permissions::from_mode(0o500)).unwrap();
        let err = check_key_file_readable(&ro_ancestor.join("child").join("node.key"))
            .await
            .expect_err("missing parent under 0500 ancestor must fail preflight");
        assert!(format!("{err:#}").contains("KeyFileWrite"), "{err:#}");

        std::fs::set_permissions(&ts_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&ord_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&ro_ancestor, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn check_key_file_readable_rejects_dangling_symlink_in_parent_chain() {
        let dir = std::env::temp_dir().join(format!(
            "tailnetd-key-preflight-dangling-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // The state dir is a symlink whose target is gone (an unmounted volume, say). The
        // engine's `create_dir_all` hits EEXIST on the link, finds no directory behind it and
        // fails with KeyFileWrite, so the preflight must refuse it before teardown.
        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("gone"), &dangling).unwrap();
        let err = check_key_file_readable(&dangling.join("node.key"))
            .await
            .expect_err("dangling symlink as the key's parent must fail preflight");
        assert!(format!("{err:#}").contains("KeyFileWrite"), "{err:#}");

        // The same link further up the missing chain.
        let err = check_key_file_readable(&dangling.join("sub").join("node.key"))
            .await
            .expect_err("dangling symlink as an ancestor must fail preflight");
        assert!(format!("{err:#}").contains("KeyFileWrite"), "{err:#}");
        assert!(
            !dir.join("gone").exists(),
            "preflight must not create the link target"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn check_key_file_readable_accepts_one_element_array_like_engine_loader() {
        let dir = std::env::temp_dir().join(format!(
            "tailnetd-key-preflight-array-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("node.key");

        // Write a real key file via the engine, extract its `key_state` value, and re-encode it
        // as a one-element JSON array `[key_state]`. Serde accepts sequence input for the
        // engine's newtype enum variants `KeyFile::Old(KeyFileOld)` / `KeyFile::New(KeyFileNew)`,
        // so both `load_key_file` and preflight must accept it.
        let _ = tailscale::config::load_key_file(
            &key_path,
            tailscale::config::BadFormatBehavior::Error,
        )
        .await
        .unwrap();
        let raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&key_path).unwrap()).unwrap();
        let seq_bytes = serde_json::to_vec(&serde_json::json!([raw["key_state"]])).unwrap();
        std::fs::write(&key_path, &seq_bytes).unwrap();

        check_key_file_readable(&key_path)
            .await
            .expect("preflight must accept one-element JSON array key file like the engine loader");
        tailscale::config::load_key_file(&key_path, tailscale::config::BadFormatBehavior::Error)
            .await
            .expect("engine loader must accept the same one-element JSON array key file");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn classify_key_file_chmod_tracks_owner_fowner_and_post_repair_read() {
        let none = FsCaps::default();
        let fowner_only = FsCaps {
            fowner: true,
            ..FsCaps::default()
        };
        let fowner_dac_override = FsCaps {
            fowner: true,
            dac_override: true,
            dac_read_search: false,
        };
        let fowner_dac_read_search = FsCaps {
            fowner: true,
            dac_override: false,
            dac_read_search: true,
        };

        // Already owner-only (including 0000): restrict_existing_key_file leaves it unchanged.
        assert_eq!(
            classify_key_file_chmod(1000, 1000, 1000, 1000, none, 0o100_600),
            KeyFileChmod::Unchanged
        );
        assert_eq!(
            classify_key_file_chmod(1000, 1000, 1000, 1000, none, 0o100_000),
            KeyFileChmod::Unchanged
        );
        // Owner with 0040: chmod(0600) succeeds and restores owner read.
        assert_eq!(
            classify_key_file_chmod(1000, 1000, 1000, 1000, none, 0o100_040),
            KeyFileChmod::RepairedReadable
        );
        // Non-owner without CAP_FOWNER on 0640: chmod EPERM is ignored, mode stays 0640.
        assert_eq!(
            classify_key_file_chmod(1000, 1000, 2000, 1000, none, 0o100_640),
            KeyFileChmod::DeniedIgnored
        );
        // Non-owner with CAP_FOWNER only on 0640: chmod(0600) strips group read access.
        assert_eq!(
            classify_key_file_chmod(1000, 1000, 2000, 1000, fowner_only, 0o100_640),
            KeyFileChmod::LosesReadAccess
        );
        // Non-owner with CAP_FOWNER + CAP_DAC_OVERRIDE or CAP_DAC_READ_SEARCH retains read.
        assert_eq!(
            classify_key_file_chmod(1000, 1000, 2000, 1000, fowner_dac_override, 0o100_640),
            KeyFileChmod::RepairedReadable
        );
        assert_eq!(
            classify_key_file_chmod(1000, 1000, 2000, 1000, fowner_dac_read_search, 0o100_640),
            KeyFileChmod::RepairedReadable
        );
    }

    /// A foreign key file that an owner-only repair would make unreadable, on a read-only mount:
    /// the loader's `chmod(0600)` fails with EROFS, which it ignores, and it reads the key with the
    /// mode it has. The preflight must pass it too, without touching the file. On a writable mount
    /// the refusal stands.
    #[cfg(unix)]
    #[tokio::test]
    async fn check_key_file_readable_passes_a_readable_key_on_a_read_only_mount() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        if crate::sys::euid() == 0 {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "tailnetd-key-preflight-erofs-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("node.key");
        let _ = tailscale::config::load_key_file(
            &key_path,
            tailscale::config::BadFormatBehavior::Error,
        )
        .await
        .unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let meta = std::fs::metadata(&key_path).unwrap();
        let other_euid = if meta.uid() == 1 {
            2
        } else {
            meta.uid().wrapping_add(1).max(1)
        };
        let fowner_only = FsCaps {
            fowner: true,
            ..FsCaps::default()
        };

        check_key_file_readable_inner(
            &key_path,
            other_euid,
            meta.gid(),
            Some(fowner_only),
            Some(true),
        )
        .await
        .expect("a readable key on a read-only mount loads, so preflight must pass");
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o640,
            "preflight must not try the repair the mount refuses"
        );

        let err = check_key_file_readable_inner(
            &key_path,
            other_euid,
            meta.gid(),
            Some(fowner_only),
            Some(false),
        )
        .await
        .expect_err("on a writable mount the repair strips read access");
        assert!(format!("{err:#}").contains("KeyFileRead"), "{err:#}");
        assert!(!on_read_only_mount(&key_path), "the temp dir is writable");

        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `tailscale` state directory that needs the loader's mandatory 0700 repair, on a read-only
    /// mount: that `chmod` fails with EROFS and stops the load, so the preflight must refuse even
    /// though the key itself is readable. The same directory on a writable mount passes.
    #[cfg(unix)]
    #[tokio::test]
    async fn check_key_file_readable_refuses_a_state_dir_repair_on_a_read_only_mount() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir = std::env::temp_dir().join(format!(
            "tailnetd-key-preflight-erofs-dir-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let ts_dir = dir.join("tailscale");
        std::fs::create_dir_all(&ts_dir).unwrap();
        let key_path = ts_dir.join("node.key");
        let _ = tailscale::config::load_key_file(
            &key_path,
            tailscale::config::BadFormatBehavior::Error,
        )
        .await
        .unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::set_permissions(&ts_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let meta = std::fs::metadata(&ts_dir).unwrap();

        let err = check_key_file_readable_inner(
            &key_path,
            meta.uid(),
            meta.gid(),
            Some(FsCaps::default()),
            Some(true),
        )
        .await
        .expect_err("the state directory repair fails on a read-only mount");
        assert!(format!("{err:#}").contains("KeyFileWrite"), "{err:#}");
        assert_eq!(
            std::fs::metadata(&ts_dir).unwrap().permissions().mode() & 0o777,
            0o755
        );

        check_key_file_readable_inner(
            &key_path,
            meta.uid(),
            meta.gid(),
            Some(FsCaps::default()),
            Some(false),
        )
        .await
        .expect("on a writable mount the owner can repair the directory");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `on_read_only_mount` against a real mount: a read-only one where this host has one, and the
    /// writable temp directory. Skipped (with a note) when no read-only mount can be found; one
    /// cannot be created without privileges.
    #[cfg(unix)]
    #[test]
    fn on_read_only_mount_reads_real_mounts() {
        assert!(!on_read_only_mount(&std::env::temp_dir()));
        let Some(read_only) = find_read_only_mount() else {
            eprintln!("no read-only mount found on this host; positive case skipped");
            return;
        };
        assert!(
            on_read_only_mount(&read_only),
            "{} is on a read-only mount",
            read_only.display()
        );
    }

    /// A directory on a read-only mount: macOS's sealed system volume, or the first visible `ro`
    /// entry of Linux's mount table that this process can reach.
    #[cfg(unix)]
    fn find_read_only_mount() -> Option<std::path::PathBuf> {
        if cfg!(target_os = "macos") {
            return Some(std::path::PathBuf::from("/usr"));
        }
        let mounts = std::fs::read_to_string("/proc/self/mounts").ok()?;
        visible_read_only_mounts(&mounts)
            .into_iter()
            .find(|path| std::fs::metadata(path).is_ok())
    }

    /// The read-only mount points in a `/proc/self/mounts` table that no later entry covers. A later
    /// mount at the same point, or at a parent of it, hides the earlier one.
    #[cfg(unix)]
    fn visible_read_only_mounts(mounts: &str) -> Vec<std::path::PathBuf> {
        let entries: Vec<(std::path::PathBuf, bool)> = mounts
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let target = unescape_mount_field(fields.nth(1)?);
                let read_only = fields.nth(1)?.split(',').any(|o| o == "ro");
                Some((target, read_only))
            })
            .collect();
        entries
            .iter()
            .enumerate()
            .filter(|(i, (path, read_only))| {
                *read_only
                    && !entries[i + 1..]
                        .iter()
                        .any(|(later, _)| path.starts_with(later))
            })
            .map(|(_, (path, _))| path.clone())
            .collect()
    }

    /// Undo the kernel's escaping of a mount-table field: space, tab, newline and backslash are
    /// written as a backslash and three octal digits (`\040`, `\011`, `\012`, `\134`).
    #[cfg(unix)]
    fn unescape_mount_field(field: &str) -> std::path::PathBuf {
        use std::os::unix::ffi::OsStringExt as _;
        let bytes = field.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            let escaped = match bytes.get(i..i + 4) {
                Some([b'\\', digits @ ..]) => std::str::from_utf8(digits)
                    .ok()
                    .and_then(|d| u8::from_str_radix(d, 8).ok()),
                _ => None,
            };
            out.push(escaped.unwrap_or(bytes[i]));
            i += if escaped.is_some() { 4 } else { 1 };
        }
        std::ffi::OsString::from_vec(out).into()
    }

    #[cfg(unix)]
    #[test]
    fn read_only_mounts_are_unescaped_and_overmounted_ones_are_left_out() {
        let table = r"/dev/a / ext4 rw,relatime 0 0
/dev/b /mnt/a\040b\011c\012d\134e ext4 ro,relatime 0 0
/dev/c /mnt/covered ext4 ro 0 0
tmpfs /mnt/covered tmpfs rw 0 0
/dev/d /srv/child ext4 ro 0 0
tmpfs /srv tmpfs rw 0 0
/dev/e /mnt/twice ext4 rw 0 0
/dev/f /mnt/twice ext4 ro 0 0
/dev/g /mnt/erofs ext4 rw,errors=remount-ro 0 0
";
        assert_eq!(
            visible_read_only_mounts(table),
            [
                std::path::PathBuf::from("/mnt/a b\tc\nd\\e"),
                std::path::PathBuf::from("/mnt/twice"),
            ]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn check_key_file_readable_models_key_file_chmod_repair_and_readonly_dir_warning() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        if crate::sys::euid() == 0 {
            return;
        }

        let dir = std::env::temp_dir().join(format!(
            "tailnetd-key-preflight-file-repair-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("node.key");
        let _ = tailscale::config::load_key_file(
            &key_path,
            tailscale::config::BadFormatBehavior::Error,
        )
        .await
        .unwrap();

        let meta = std::fs::metadata(&key_path).unwrap();
        let owner_uid = meta.uid();
        let owner_gid = meta.gid();
        let other_euid = if owner_uid == 1 {
            2
        } else {
            owner_uid.wrapping_add(1).max(1)
        };

        // 1. Owned key file at mode 0040: unreadable today, but restrict_existing_key_file
        // repairs it to 0600 before reading. Preflight makes the same repair, then parses the
        // key, so a valid key passes.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o040)).unwrap();
        check_key_file_readable(&key_path)
            .await
            .expect("owned 0040 key file must pass preflight because loader repairs it to 0600");
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600,
            "preflight makes the loader's owner-only repair before it reads the key"
        );

        // 1b. The same repairable mode with contents the loader refuses: the permission forecast
        // alone must not pass, or a rebuild would tear the device down before the load fails.
        let good = std::fs::read(&key_path).unwrap();
        std::fs::write(&key_path, b"{\"not\":\"a key\"}").unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o040)).unwrap();
        let err = check_key_file_readable(&key_path)
            .await
            .expect_err("a malformed key behind a repairable mode must fail preflight");
        assert!(format!("{err:#}").contains("KeyFileRead"), "{err:#}");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&key_path, good).unwrap();

        // 2. Owned key file at mode 0000: mode & 0o077 == 0, so loader does NOT chmod it.
        // Preflight must still refuse with KeyFileRead.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let err = check_key_file_readable(&key_path)
            .await
            .expect_err("owned 0000 key file must fail preflight because loader will not chmod it");
        assert!(format!("{err:#}").contains("KeyFileRead"), "{err:#}");

        // 3. Non-owner with CAP_FOWNER only on a 0640 key file in a non-tailscale dir:
        // restrict_existing_key_file chmods it to 0600 and strips read access.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let fowner_only = FsCaps {
            fowner: true,
            ..FsCaps::default()
        };
        let err = check_key_file_readable_inner(
            &key_path,
            other_euid,
            owner_gid,
            Some(fowner_only),
            None,
        )
        .await
        .expect_err("CAP_FOWNER without DAC caps must refuse foreign 0640 key file");
        assert!(format!("{err:#}").contains("KeyFileRead"), "{err:#}");

        // Without CAP_FOWNER, chmod EPERM is ignored and the group-readable key stays readable.
        check_key_file_readable_inner(
            &key_path,
            other_euid,
            owner_gid,
            Some(FsCaps::default()),
            None,
        )
        .await
        .expect("non-owner without CAP_FOWNER keeps group read on 0640 key file");

        // 4. Read-only access after a `tailscale` directory repair (CAP_FOWNER +
        // CAP_DAC_READ_SEARCH): existing key loads, but preflight surfaces a warning that later
        // key rotation saves will fail.
        let ts_dir = dir.join("tailscale");
        std::fs::create_dir_all(&ts_dir).unwrap();
        let ts_key = ts_dir.join("node.key");
        let _ =
            tailscale::config::load_key_file(&ts_key, tailscale::config::BadFormatBehavior::Error)
                .await
                .unwrap();
        std::fs::set_permissions(&ts_dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        let fowner_dac_read_search = FsCaps {
            fowner: true,
            dac_override: false,
            dac_read_search: true,
        };
        let outcome = check_key_file_readable_inner(
            &ts_key,
            other_euid,
            owner_gid,
            Some(fowner_dac_read_search),
            None,
        )
        .await
        .expect("CAP_FOWNER + CAP_DAC_READ_SEARCH must allow existing key");
        let warning = outcome
            .warning
            .expect("read-only post-repair directory must emit a rotation warning");
        assert!(
            warning.contains("read-only") && warning.contains("rotation"),
            "unexpected warning: {warning}"
        );

        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
