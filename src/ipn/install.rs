//! System-daemon install/uninstall — the Rust analogue of Go `tailscaled install-system-daemon` /
//! `uninstall-system-daemon` (`cmd/tailscaled`), turning `tailnetd` from a foreground process into a
//! boot service.
//!
//! `tnet install` copies the `tailnetd` that lies beside `tnet` to the canonical path, writes the OS
//! service unit (the committed `packaging/{systemd,launchd}` files, embedded via [`include_str!`] so
//! they ship with the binary AND stay byte-for-byte in lockstep with the repo), then starts the service
//! now and at each boot. `tnet uninstall` reverses it and **leaves the state dir** (node key material).
//!
//! ## A failed install changes nothing
//!
//! [`apply_install`] first writes every new file beside its destination. Only then does it stop the old
//! service, rename the files into place and start the new one. If a step fails, it puts the old files
//! back and starts the old version again. A rename also replaces a symbolic link instead of writing to its target, and lets a
//! running daemon keep its own file until it stops.
//!
//! ## Pure plan vs. privileged apply
//!
//! - [`plan`] changes nothing: it returns an [`InstallPlan`] with every path and command for this OS.
//!   Off Linux/macOS, or without systemd on Linux, it returns a clear error.
//! - Every command has a full path, and [`command`] gives it a fixed `PATH`: they run as root, and the
//!   `PATH` of the caller must not choose the program.
//! - [`apply_install`] / [`apply_uninstall`] do the work. The CLI entry points [`run_install`] /
//!   [`run_uninstall`] let only root reach them with the real plan; the tests use one of their own.

use std::fs::File;
use std::io::{Read, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

/// One command line: the program, then its arguments.
type Argv = Vec<String>;

/// How long a service may take to stop. The service files let it take 90 seconds, then it is killed.
const STOP_TIMEOUT: Duration = Duration::from_secs(100);

/// Where the commands of a plan find the programs that they start themselves.
const SYSTEM_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// A per-OS install/uninstall plan: every location + command needed to (un)install the system daemon.
///
/// Built by [`plan`], which changes nothing, so it can be asserted by value in tests. `unit_content` is the
/// [`include_str!`] of the committed packaging file, so the embedded unit ships with the binary and
/// stays in lockstep with the repo.
pub(crate) struct InstallPlan {
    /// Where the `tailnetd` binary is copied to (the canonical path both units reference).
    pub(crate) bin_dest: PathBuf,
    /// Where the service unit file is written.
    pub(crate) unit_path: PathBuf,
    /// The embedded unit file content (the committed packaging file, via [`include_str!`]).
    pub(crate) unit_content: &'static str,
    /// Files that only `owner` and its group may read, made before the service writes to them.
    pub(crate) log_files: Vec<PathBuf>,
    /// The user and the group that own every installed file.
    pub(crate) owner: (u32, u32),
    /// Succeeds while the service runs.
    pub(crate) running_argv: Argv,
    /// Succeeds if the service starts at each boot, where a service can be installed without that.
    pub(crate) enabled_argv: Option<Argv>,
    /// Stops the service. It starts again at the next boot.
    pub(crate) stop_argv: Argv,
    /// Makes the service manager read a new or removed unit file, where it does not do so by itself.
    pub(crate) reload_argv: Option<Argv>,
    /// Starts the service at each boot, where the unit file alone does not do so.
    pub(crate) enable_argv: Option<Argv>,
    /// Starts the service now.
    pub(crate) start_argv: Argv,
    /// Stops the service and does not start it at boot any more.
    pub(crate) disable_argv: Argv,
}

/// A command line from its words.
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
fn argv(words: &[&str]) -> Argv {
    words.iter().map(|w| w.to_string()).collect()
}

/// The first of these programs that exists.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn systemctl(places: &[&str]) -> Result<String> {
    match places.iter().find(|p| Path::new(p).is_file()) {
        Some(found) => Ok(found.to_string()),
        None => bail!(
            "found no {}. `tnet install` and `tnet uninstall` work only on a Linux system with systemd \
             in its usual place. On another system, such as NixOS, declare a service that runs \
             `tailnetd` in the configuration of the system",
            places.join(" or ")
        ),
    }
}

/// Build the install/uninstall [`InstallPlan`] for the current OS. It changes nothing.
///
/// `cfg`-branched per target OS so the embedded unit + paths + argv are resolved at compile time:
/// - **Linux (systemd):** `/etc/systemd/system/tailnetd.service`, started with `systemctl restart`,
///   because `systemctl enable --now` leaves an old version running.
/// - **macOS (launchd):** `/Library/LaunchDaemons/cloud.tailscaled-rs.tailnetd.plist`, started with
///   `launchctl bootstrap`, which refuses a service that is still loaded.
/// - **Other:** a clear "unsupported OS" error (no daemon manager to target).
pub(crate) fn plan() -> Result<InstallPlan> {
    #[cfg(target_os = "linux")]
    {
        Ok(linux_plan(&systemctl(&[
            "/usr/bin/systemctl",
            "/bin/systemctl",
        ])?))
    }
    #[cfg(target_os = "macos")]
    {
        const PLIST: &str = "/Library/LaunchDaemons/cloud.tailscaled-rs.tailnetd.plist";
        const SERVICE: &str = "system/cloud.tailscaled-rs.tailnetd";
        const LAUNCHCTL: &str = "/bin/launchctl";
        Ok(InstallPlan {
            bin_dest: PathBuf::from("/usr/local/bin/tailnetd"),
            unit_path: PathBuf::from(PLIST),
            unit_content: include_str!(
                "../../packaging/launchd/cloud.tailscaled-rs.tailnetd.plist"
            ),
            // launchd makes these files readable for everybody if they are missing.
            log_files: vec![
                PathBuf::from("/var/log/tailnetd.log"),
                PathBuf::from("/var/log/tailnetd.err.log"),
            ],
            owner: (0, 0),
            running_argv: argv(&[LAUNCHCTL, "print", SERVICE]),
            enabled_argv: None,
            stop_argv: argv(&[LAUNCHCTL, "bootout", SERVICE]),
            reload_argv: None,
            enable_argv: None,
            start_argv: argv(&[LAUNCHCTL, "bootstrap", "system", PLIST]),
            disable_argv: argv(&[LAUNCHCTL, "bootout", SERVICE]),
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        bail!("tnet install is only supported on Linux (systemd) and macOS (launchd)")
    }
}

/// The [`InstallPlan`] for systemd, with the `systemctl` at this path.
#[cfg(target_os = "linux")]
fn linux_plan(systemctl: &str) -> InstallPlan {
    // Pick the systemd unit that matches how this daemon was BUILT. A `tun`-feature build creates
    // a kernel TUN interface and would fail closed under the userspace unit's sandbox (which hides
    // /dev/net/tun, strips CAP_NET_ADMIN, and blocks the interface-config syscalls); a userspace
    // build needs none of those grants and is better off fully locked down. The unit is chosen at
    // compile time (`cfg!`) from the features of `tnet`, so `tnet` and `tailnetd` must be built with
    // the same ones, as docs/getting-started.md says. Then an operator never gets a TUN binary under
    // a sandbox that silently breaks it (or a userspace binary needlessly granted CAP_NET_ADMIN).
    // Both units are embedded so neither path needs the packaging tree at install time.
    let unit_content: &str = if cfg!(feature = "tun") {
        include_str!("../../packaging/systemd/tailnetd-tun.service")
    } else {
        include_str!("../../packaging/systemd/tailnetd.service")
    };
    InstallPlan {
        bin_dest: PathBuf::from("/usr/local/bin/tailnetd"),
        unit_path: PathBuf::from("/etc/systemd/system/tailnetd.service"),
        unit_content,
        log_files: vec![],
        owner: (0, 0),
        running_argv: argv(&[systemctl, "is-active", "--quiet", "tailnetd"]),
        enabled_argv: Some(argv(&[systemctl, "is-enabled", "--quiet", "tailnetd"])),
        stop_argv: argv(&[systemctl, "stop", "tailnetd"]),
        reload_argv: Some(argv(&[systemctl, "daemon-reload"])),
        enable_argv: Some(argv(&[systemctl, "enable", "tailnetd"])),
        start_argv: argv(&[systemctl, "restart", "tailnetd"]),
        disable_argv: argv(&[systemctl, "disable", "--now", "tailnetd"]),
    }
}

/// Print a line of progress. A closed output must not stop an install halfway, so an error is ignored.
fn say(line: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stdout(), "→ {line}");
}

/// A command that finds programs only where the system has them.
fn command(argv: &Argv) -> std::process::Command {
    let mut command = std::process::Command::new(&argv[0]);
    command.args(&argv[1..]).env("PATH", SYSTEM_PATH);
    command
}

/// Run one command, and fail if it cannot start or does not succeed.
fn run_step(argv: &Argv) -> Result<()> {
    let line = argv.join(" ");
    say(format_args!("{line}"));
    let status = command(argv)
        .status()
        .with_context(|| format!("running `{line}`"))?;
    if !status.success() {
        bail!("`{line}` failed: {status}");
    }
    Ok(())
}

/// Run one command whose failure changes nothing for the steps after it, and only report it.
fn try_step(argv: &Argv) {
    if let Err(e) = run_step(argv) {
        let _ = writeln!(std::io::stderr(), "  (continuing) {e:#}");
    }
}

/// Run one command that only asks something.
fn succeeds(argv: &Argv) -> bool {
    command(argv)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Whether the service runs now.
fn is_running(plan: &InstallPlan) -> bool {
    succeeds(&plan.running_argv)
}

/// Stop the service and wait until it has stopped: `launchctl bootout` returns before that.
fn stop_and_wait(plan: &InstallPlan) -> Result<()> {
    run_step(&plan.stop_argv)?;
    wait_until_stopped(plan)
}

/// Wait until the service has stopped.
fn wait_until_stopped(plan: &InstallPlan) -> Result<()> {
    let deadline = Instant::now() + STOP_TIMEOUT;
    while is_running(plan) {
        if Instant::now() >= deadline {
            bail!("the service did not stop within {STOP_TIMEOUT:?}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// Whether a group with more power than it should have may write to a file or directory with this
/// mode, owner and group. Three groups give nobody new power, and usual installs have them:
/// - group 0 is root's own;
/// - on macOS, the members of `admin` can use `sudo`, and Homebrew lets them write to its directories;
/// - the private group of the owner has only the owner in it. Ubuntu and Fedora make one for each user,
///   and let it write to every new file.
fn writable_by_a_group(mode: u32, uid: u32, gid: u32, macos: bool) -> bool {
    const MACOS_ADMIN: u32 = 80;
    mode & 0o020 != 0 && gid != 0 && gid != uid && !(macos && gid == MACOS_ADMIN)
}

/// Open the `tailnetd` that was built or unpacked together with the program at `exe`.
///
/// `exe` is `tnet`, a program of its own, so it must never be installed as the daemon. A link such as
/// `/usr/local/bin/tnet` is followed first: beside the link can lie an older `tailnetd`.
///
/// Root will run this program, so it must come from root or from the owner of `tnet`, and not from a
/// place where every user or a group of users can write ([`writable_by_a_group`]). The checks look at the
/// open file, and the caller installs from it.
fn daemon_beside(exe: &Path) -> Result<(PathBuf, File)> {
    let real = exe.canonicalize().ok();
    for exe in real.as_deref().into_iter().chain([exe]) {
        let path = exe.with_file_name("tailnetd");
        let Ok(file) = File::options()
            .read(true)
            // Without waiting for the writer of a pipe.
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
        else {
            continue;
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.mode() & 0o111 == 0 {
            continue;
        }
        let shown = path.display();
        let owner = std::fs::metadata(exe)
            .with_context(|| format!("reading {}", exe.display()))?
            .uid();
        if meta.uid() != 0 && meta.uid() != owner {
            bail!(
                "{shown} belongs to uid {}. It must belong to root or to the owner of `tnet` (uid \
                 {owner})",
                meta.uid()
            );
        }
        let dir = path.parent().unwrap_or(Path::new("/"));
        let dir_meta =
            std::fs::metadata(dir).with_context(|| format!("reading {}", dir.display()))?;
        if (meta.mode() | dir_meta.mode()) & 0o002 != 0 {
            bail!(
                "every user can change {shown}. Build or unpack both programs into a directory that \
                 only you can write to"
            );
        }
        let shared: Vec<String> = [(path.as_path(), &meta), (dir, &dir_meta)]
            .into_iter()
            .filter(|(_, m)| {
                writable_by_a_group(m.mode(), m.uid(), m.gid(), cfg!(target_os = "macos"))
            })
            .map(|(place, _)| quoted(place))
            .collect();
        if !shared.is_empty() {
            bail!(
                "a group of users can change {shown}, and root would run it. Run `chmod g-w {}`, and \
                 then install again",
                shared.join(" ")
            );
        }
        return Ok((path, file));
    }
    bail!(
        "there is no `tailnetd` program in the directory of {}. `tnet install` installs the one that \
         lies beside it, so build or unpack both into one directory",
        real.as_deref().unwrap_or(exe).display()
    )
}

/// `path` as one word of a shell command.
fn quoted(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', r"'\''"))
}

/// The users besides root and `owner` that can replace the program at `path`: they own it, what it
/// links to, or a directory above one of these. Each comes with the first place that it owns.
fn who_can_replace(path: &Path, owner: u32) -> Vec<(u32, PathBuf)> {
    let mut found: Vec<(u32, PathBuf)> = Vec::new();
    let real = path.canonicalize().ok();
    for place in path
        .ancestors()
        .chain(real.iter().flat_map(|real| real.ancestors()))
    {
        // Of a link itself: its owner can point it somewhere else.
        if let Ok(meta) = std::fs::symlink_metadata(place)
            && ![0, owner].contains(&meta.uid())
            && !found.iter().any(|(uid, _)| *uid == meta.uid())
        {
            found.push((meta.uid(), place.to_path_buf()));
        }
    }
    found
}

/// A new version of an installed file, first beside its destination and then in its place.
///
/// On drop, only the file at the destination stays.
struct NewFile {
    dest: PathBuf,
    /// The new version, until [`install`](Self::install) renames it.
    new: PathBuf,
    /// A second name for the version that was there, if there was one.
    old: Option<PathBuf>,
    /// Whether the new version is in its place.
    installed: bool,
}

/// Make a rename or a removal in the directory of `path` hold after a power loss, if the file system
/// can do that.
fn sync_dir_of(path: &Path) {
    if let Some(dir) = path.parent() {
        let _ = File::open(dir).and_then(|dir| dir.sync_all());
    }
}

impl NewFile {
    /// Write the new version of `dest` beside it, complete and on disk. `dest` does not change.
    fn write(dest: &Path, from: &mut dyn Read, mode: u32, owner: (u32, u32)) -> Result<Self> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = dest
            .file_name()
            .with_context(|| format!("{} names no file", dest.display()))?
            .to_string_lossy();
        let beside = |what: &str| {
            let id = std::process::id();
            dest.with_file_name(format!(".{name}.{what}.{id}.{stamp:x}"))
        };
        // Another user can own the directory. `create_new` follows no link and opens no file of theirs,
        // and the owner and the mode are set through the open file. Until then only we can use it.
        let new = beside("new");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&new)
            .with_context(|| format!("creating {}", new.display()))?;
        let mut this = Self {
            dest: dest.to_path_buf(),
            new,
            old: None,
            installed: false,
        };
        std::io::copy(from, &mut file)
            .and_then(|_| std::os::unix::fs::fchown(&file, Some(owner.0), Some(owner.1)))
            .and_then(|()| file.set_permissions(std::fs::Permissions::from_mode(mode)))
            .and_then(|()| file.sync_all())
            .with_context(|| format!("writing {}", this.new.display()))?;

        let old = beside("old");
        let kept = match std::fs::symlink_metadata(dest) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(this),
            Err(e) => Err(e),
            Ok(m) if m.is_symlink() => {
                std::fs::read_link(dest).and_then(|to| std::os::unix::fs::symlink(to, &old))
            }
            Ok(_) => std::fs::hard_link(dest, &old),
        };
        kept.with_context(|| format!("keeping the old {}", dest.display()))?;
        this.old = Some(old);
        Ok(this)
    }

    /// Put the new version in its place, in one step.
    fn install(&mut self) -> Result<()> {
        std::fs::rename(&self.new, &self.dest)
            .with_context(|| format!("replacing {}", self.dest.display()))?;
        self.installed = true;
        sync_dir_of(&self.dest);
        say(format_args!("installed {}", self.dest.display()));
        Ok(())
    }

    /// Put back what was there before [`install`](Self::install).
    fn restore(&mut self) -> Result<()> {
        if !self.installed {
            return Ok(());
        }
        match self.old.take() {
            Some(old) => std::fs::rename(old, &self.dest),
            None => std::fs::remove_file(&self.dest),
        }
        .with_context(|| format!("restoring {}", self.dest.display()))?;
        self.installed = false;
        sync_dir_of(&self.dest);
        Ok(())
    }
}

impl Drop for NewFile {
    fn drop(&mut self) {
        if !self.installed {
            let _ = std::fs::remove_file(&self.new);
        }
        if let Some(old) = &self.old {
            let _ = std::fs::remove_file(old);
        }
    }
}

/// Make a log file that only its owner and group may read, or set that on the one that is there.
fn prepare_log(path: &Path, owner: (u32, u32)) -> Result<()> {
    let file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o640)
        // Not through a link, and without waiting for the reader of a pipe.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening the log {} (is it a link?)", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("reading the log {}", path.display()))?;
    if !meta.is_file() {
        bail!("the log {} is not a regular file", path.display());
    }
    // The owner and the mode belong to the file, so they would change under its other names too.
    if meta.nlink() > 1 {
        bail!(
            "the log {} has more than one name (hard link)",
            path.display()
        );
    }
    std::os::unix::fs::fchown(&file, Some(owner.0), Some(owner.1))
        .and_then(|()| file.set_permissions(std::fs::Permissions::from_mode(0o640)))
        .with_context(|| format!("setting the owner and mode of {}", path.display()))
}

/// What an old version did when the install began.
struct Before {
    /// There was a service unit.
    installed: bool,
    running: bool,
    /// It started at each boot.
    enabled: bool,
}

/// Apply an [`InstallPlan`]: put the `daemon` program (its path, and the open file) and the unit in their places, then start the
/// service. If a step fails, the version that was there before runs on.
fn apply_install(plan: &InstallPlan, daemon: &Path, mut program: File) -> Result<()> {
    let bin_dir = plan
        .bin_dest
        .parent()
        .context("no directory to install to")?;
    if !bin_dir.exists() {
        std::fs::create_dir_all(bin_dir)
            .and_then(|()| {
                std::fs::set_permissions(bin_dir, std::fs::Permissions::from_mode(0o755))
            })
            .with_context(|| format!("creating {}", bin_dir.display()))?;
    }
    let mut files = Vec::new();
    // As in Go, a link to this very program stays: a package manager made it (`install_darwin.go`).
    let same =
        |a: &std::fs::Metadata, b: &std::fs::Metadata| (a.dev(), a.ino()) == (b.dev(), b.ino());
    let linked = plan.bin_dest.is_symlink()
        && matches!((plan.bin_dest.metadata(), program.metadata()), (Ok(a), Ok(b)) if same(&a, &b));
    if linked {
        say(format_args!(
            "{} already links to {}",
            plan.bin_dest.display(),
            daemon.display()
        ));
    } else {
        files.push(NewFile::write(
            &plan.bin_dest,
            &mut program,
            0o755,
            plan.owner,
        )?);
    }
    let unit = &mut plan.unit_content.as_bytes();
    files.push(NewFile::write(&plan.unit_path, unit, 0o644, plan.owner)?);
    for log in &plan.log_files {
        prepare_log(log, plan.owner)?;
    }

    // Until here, nothing that the service uses has changed.
    let before = Before {
        installed: files.last().is_some_and(|unit| unit.old.is_some()),
        running: is_running(plan),
        enabled: plan.enabled_argv.as_ref().is_none_or(succeeds),
    };
    let mut change = || {
        // With its own unit still in place.
        if before.running {
            stop_and_wait(plan)?;
        }
        files.iter_mut().try_for_each(NewFile::install)?;
        start(plan, true)
    };
    let Err(e) = change() else {
        let _ = writeln!(
            std::io::stdout(),
            "installed; the daemon was started, and starts at each boot. Check it with `tnet status`"
        );
        for (uid, place) in who_can_replace(&plan.bin_dest, plan.owner.0) {
            let _ = writeln!(
                std::io::stderr(),
                "warning: root runs {}, and the user with uid {uid} can replace it, because {} belongs \
                 to this user",
                plan.bin_dest.display(),
                place.display()
            );
        }
        return Ok(());
    };
    match roll_back(plan, &mut files, &before) {
        Ok(()) => Err(e.context("the install failed, and everything is as it was before")),
        Err(also) => Err(e.context(format!(
            "the install failed, and the old version could not be put back completely ({also:#})"
        ))),
    }
}

/// Start the service from the files that are in place now, and `at_boot` too.
fn start(plan: &InstallPlan, at_boot: bool) -> Result<()> {
    if let Some(reload) = &plan.reload_argv {
        run_step(reload)?;
    }
    if let Some(enable) = plan.enable_argv.as_ref().filter(|_| at_boot) {
        run_step(enable)?;
    }
    run_step(&plan.start_argv)
}

/// Undo a failed [`apply_install`]: put the old files back, and leave the old service as it was.
fn roll_back(plan: &InstallPlan, files: &mut [NewFile], before: &Before) -> Result<()> {
    // Whether the new version has gone. If not, the old files come back all the same.
    let mut gone = Ok(());
    let mut disabled = false;
    // The new version starts only after the last file is in its place.
    if files.iter().all(|f| f.installed) {
        // It can run, wait for its next start, or start at boot from now on.
        disabled = !(before.installed && before.enabled);
        gone = end_new_version(plan, disabled);
    }
    let any_installed = files.iter().any(|f| f.installed);
    let mut result = Ok(());
    for file in files.iter_mut().rev() {
        result = result.and(file.restore());
    }
    result?;
    let started = if before.running && !is_running(plan) {
        // If nothing disabled it, it starts at boot as before, perhaps in a way that `enable` changes.
        start(plan, before.enabled && disabled)
    } else if any_installed {
        plan.reload_argv.as_ref().map_or(Ok(()), run_step)
    } else {
        Ok(())
    };
    match (gone, started) {
        (Err(gone), Err(also)) => Err(anyhow::anyhow!("{gone:#}; {also:#}")),
        (gone, started) => gone.and(started),
    }
}

/// Stop the version that a failed install started, and `disable` it too. That command also fails if
/// there is nothing to stop, so what counts is what the service does afterwards.
fn end_new_version(plan: &InstallPlan, disable: bool) -> Result<()> {
    let end = if disable {
        &plan.disable_argv
    } else {
        &plan.stop_argv
    };
    match run_step(end) {
        Ok(()) => wait_until_stopped(plan)?,
        Err(e) if is_running(plan) => return Err(e.context("the new version still runs")),
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "  (continuing) {e:#}");
        }
    }
    if disable && plan.enabled_argv.as_ref().is_some_and(succeeds) {
        bail!("the service still starts at boot");
    }
    Ok(())
}

/// Remove a file. It is no error if there is none.
fn remove(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => say(format_args!("removed {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            say(format_args!("{} is already absent", path.display()));
        }
        Err(e) => return Err(e).with_context(|| format!("removing {}", path.display())),
    }
    Ok(())
}

/// Apply the uninstall side of an [`InstallPlan`]: stop and disable the service, then remove the unit
/// and the program (Go `uninstallSystemDaemonDarwin`). A program that is a link stays, as in Go: a
/// package manager made it. **Never touches the state dir**, so a later `install` resumes the node.
fn apply_uninstall(plan: &InstallPlan) -> Result<()> {
    // It can be stopped or absent already.
    try_step(&plan.disable_argv);
    let mut result = remove(&plan.unit_path);
    if result.is_err() {
        // The unit still names the program, so the program stays too.
    } else if plan.bin_dest.is_symlink() {
        say(format_args!(
            "{} is a link and stays",
            plan.bin_dest.display()
        ));
    } else {
        result = remove(&plan.bin_dest);
    }
    if let Some(reload) = &plan.reload_argv {
        try_step(reload);
    }
    result?;
    let _ = writeln!(
        std::io::stdout(),
        "uninstalled; the node state was left in place"
    );
    Ok(())
}

/// Finish what was begun when the terminal goes away or somebody presses Ctrl-C. An install over the
/// tailnet ends its own connection when it restarts the service. The commands that this one runs do
/// stop at Ctrl-C, and the install then puts the old version back.
fn outlive_the_terminal() -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    crate::survive_sigpipe()
        .and_then(|()| signal(SignalKind::hangup()).map(drop))
        .and_then(|()| signal(SignalKind::interrupt()).map(drop))
        .context("handling signals")
}

/// `tnet install`: install the `tailnetd` that lies beside this program as a system service.
pub fn run_install() -> Result<()> {
    require_root("install")?;
    let plan = plan()?;
    let exe = std::env::current_exe().context("finding the path of this program")?;
    let (daemon, program) = daemon_beside(&exe)?;
    outlive_the_terminal()?;
    apply_install(&plan, &daemon, program)
}

/// `tnet uninstall`: remove the system service, and leave the node state.
pub fn run_uninstall() -> Result<()> {
    require_root("uninstall")?;
    let plan = plan()?;
    outlive_the_terminal()?;
    apply_uninstall(&plan)
}

/// Fail with a clear "must run as root" error unless the effective uid is 0. `verb` is the
/// subcommand name (`install`/`uninstall`) so the message names what to re-run under `sudo`.
fn require_root(verb: &str) -> Result<()> {
    if crate::auth::current_euid() != 0 {
        bail!("tnet {verb} must run as root (try: sudo tnet {verb})");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The plan is per-OS; the tests are `cfg`-gated to match, asserting the exact paths/argv and that
    // the embedded unit (`include_str!`) is present + carries an OS-specific sentinel. The sentinel
    // round-trips the include against the committed file: both are the same literal, so a present,
    // non-empty content containing the canonical bin path / launchd label proves the include resolved.

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_plan_paths_and_argv() {
        let ctl = "/usr/bin/systemctl";
        let p = linux_plan(ctl);
        assert_eq!(p.bin_dest, PathBuf::from("/usr/local/bin/tailnetd"));
        assert_eq!(
            p.unit_path,
            PathBuf::from("/etc/systemd/system/tailnetd.service")
        );
        assert_eq!(p.owner, (0, 0));
        assert_eq!(p.reload_argv, Some(argv(&[ctl, "daemon-reload"])));
        assert_eq!(p.enable_argv, Some(argv(&[ctl, "enable", "tailnetd"])));
        // `enable --now` would leave an old version running.
        assert_eq!(p.start_argv, argv(&[ctl, "restart", "tailnetd"]));
        assert_eq!(p.disable_argv, argv(&[ctl, "disable", "--now", "tailnetd"]));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_unit_content_is_the_embedded_systemd_unit() {
        let p = linux_plan("/usr/bin/systemctl");
        // The include resolved (file built) and is a systemd unit: non-empty + the canonical
        // ExecStart sentinel, present in BOTH the userspace and TUN units.
        assert!(!p.unit_content.is_empty());
        assert!(
            p.unit_content.contains("ExecStart=/usr/local/bin/tailnetd"),
            "embedded unit missing the canonical ExecStart sentinel"
        );
        // The selected unit must match how the daemon was built (cfg!(feature = "tun")) — a true
        // round-trip against the file `plan()` embeds for this build.
        let expected = if cfg!(feature = "tun") {
            include_str!("../../packaging/systemd/tailnetd-tun.service")
        } else {
            include_str!("../../packaging/systemd/tailnetd.service")
        };
        assert_eq!(p.unit_content, expected);
    }

    /// What the firewall needs from the sandbox: legacy `iptables` cannot work without its lock file, and
    /// a node that cannot read `/proc/sys` takes the host for one without IPv6.
    #[test]
    fn the_tun_unit_lets_the_node_set_its_firewall_rules() {
        let unit = include_str!("../../packaging/systemd/tailnetd-tun.service");
        let active: Vec<&str> = unit.lines().filter(|l| !l.starts_with('#')).collect();
        let at = |line: &str| {
            let found = active.iter().position(|l| *l == line);
            found.unwrap_or_else(|| panic!("the unit needs `{line}`"))
        };
        let made = at("ExecStartPre=-+/bin/sh -c ': >> /run/xtables.lock'");
        assert!(made < at("ExecStart=/usr/local/bin/tailnetd"));
        at("ReadWritePaths=-/run/xtables.lock");
        assert!(!active.iter().any(|l| l.starts_with("ProcSubset=")));
    }

    /// Only a node in TUN mode sets the DNS of the host, so only its unit opens `/etc`.
    #[test]
    fn only_the_tun_unit_lets_the_daemon_write_the_dns_files() {
        let tun = include_str!("../../packaging/systemd/tailnetd-tun.service");
        let user = include_str!("../../packaging/systemd/tailnetd.service");
        let opens = |unit: &'static str| -> Vec<&str> {
            let paths = unit
                .lines()
                .filter_map(|l| l.strip_prefix("ReadWritePaths="));
            paths.collect()
        };
        assert_eq!(opens(user), ["/var/lib/tailnetd"]);
        let state_and_lock = ["/var/lib/tailnetd", "-/run/xtables.lock"];
        assert_eq!(opens(tun)[..2], state_and_lock);
        assert_eq!(opens(tun)[2..], ["/etc", "-/run/resolvconf"]);
    }

    /// A daemon that is killed while it takes its settings off the host leaves them there. The time is that
    /// for the host and the other waits at the end of `tailnetd`: 20 s for the lock and 5 s for saves.
    /// `tnet install` waits longer than the service manager.
    #[test]
    fn the_services_wait_for_the_end_of_the_daemon() {
        let need = super::super::host_cleanup::HOST_CLEANUP_TIMEOUT.as_secs() + 25;
        let times = need + 1..STOP_TIMEOUT.as_secs();
        let unit = include_str!("../../packaging/systemd/tailnetd-tun.service");
        let limit = unit.lines().find_map(|l| l.strip_prefix("TimeoutStopSec="));
        assert!(times.contains(&limit.unwrap().parse().unwrap()));
        let plist = include_str!("../../packaging/launchd/cloud.tailscaled-rs.tailnetd.plist");
        let (_, after) = plist.split_once("<key>ExitTimeOut</key>").unwrap();
        let limit = after.trim_start().strip_prefix("<integer>").unwrap();
        let (limit, _) = limit.split_once("</integer>").unwrap();
        assert!(times.contains(&limit.parse().unwrap()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_tun_unit_is_selected_and_relaxed_under_tun_feature() {
        // The TUN-feature build must select the TUN-relaxed unit (the grants the kernel TUN data path
        // needs), and the userspace build must NOT carry those grants (stays fully sandboxed). This
        // pins the feature-aware selection so a refactor can't silently ship a TUN binary under the
        // userspace sandbox (which would fail closed at /dev/net/tun) or grant CAP_NET_ADMIN to a
        // userspace build that has no need for it.
        // Distinguish the units by ACTIVE directives only. A plain `contains(..)` would false-match
        // the userspace unit's Phase-3 NOTE, which *documents* the TUN directives (`DeviceAllow=...`,
        // `PrivateDevices=false`, `CAP_NET_ADMIN`) as commented examples — so a substring search hits
        // them in BOTH units. We therefore match line-anchored directives: trim each line and require
        // it to EQUAL the directive (a leading `#` makes the trimmed line `"# ..."`, never equal), so
        // commented examples can't satisfy the check.
        let p = linux_plan("/usr/bin/systemctl");
        let has_directive =
            |unit: &str, directive: &str| unit.lines().any(|l| l.trim_start() == directive);
        let grants_tun = has_directive(p.unit_content, "DeviceAllow=/dev/net/tun rw")
            && has_directive(p.unit_content, "PrivateDevices=false");
        if cfg!(feature = "tun") {
            assert!(
                grants_tun,
                "TUN-feature build must select the TUN-relaxed unit (DeviceAllow=/dev/net/tun + PrivateDevices=false)"
            );
        } else {
            assert!(
                !grants_tun && has_directive(p.unit_content, "PrivateDevices=true"),
                "userspace build must keep the locked-down unit (PrivateDevices=true, no /dev/net/tun)"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_unit_wires_cleanup_and_envfile_like_go() {
        // Go's tailscaled.service wires `ExecStopPost=tailscaled --cleanup` (revert OS state on
        // stop/crash) and `EnvironmentFile=` (operator env seam). BOTH embedded units must carry the
        // faithful equivalents, regardless of cfg!(feature = "tun"). Pin them so a future unit edit
        // can't silently drop the crash-cleanup hook or the env seam. Line-anchored match (== on the
        // trimmed line) so the explanatory comments above each directive can't false-satisfy it.
        let p = linux_plan("/usr/bin/systemctl");
        let has_directive =
            |unit: &str, directive: &str| unit.lines().any(|l| l.trim_start() == directive);
        assert!(
            has_directive(
                p.unit_content,
                "ExecStopPost=-/usr/local/bin/tailnetd --cleanup"
            ),
            "unit missing the crash/stop cleanup hook (Go: ExecStopPost=tailscaled --cleanup)"
        );
        // The cleanup hook MUST invoke the same binary as ExecStart (so it resolves the same socket
        // under this unit's TAILNETD_STATE_DIR) and MUST pass --cleanup (not a bare re-exec, which
        // would start a second daemon at stop time).
        assert!(
            has_directive(p.unit_content, "ExecStart=/usr/local/bin/tailnetd"),
            "unit missing the canonical ExecStart"
        );
        // EnvironmentFile uses the optional `-` prefix: a host without /etc/default/tailnetd must
        // still start (a non-optional EnvironmentFile would fail the unit when the file is absent).
        assert!(
            has_directive(p.unit_content, "EnvironmentFile=-/etc/default/tailnetd"),
            "unit missing the optional operator EnvironmentFile seam (must use the `-` optional prefix)"
        );
        // The env seam must NOT be able to fight the sandbox: the state dir is pinned by hardcoded
        // Environment=/StateDirectory= lines, which systemd applies AFTER EnvironmentFile, so they
        // win. Assert the pin is still present (regression guard on the ordering invariant).
        assert!(
            has_directive(
                p.unit_content,
                "Environment=TAILNETD_STATE_DIR=/var/lib/tailnetd"
            ),
            "unit missing the hardcoded state-dir pin (must follow EnvironmentFile so the file can't relocate state)"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_plan_paths_and_argv() {
        let p = plan().expect("macos plan");
        assert_eq!(p.bin_dest, PathBuf::from("/usr/local/bin/tailnetd"));
        assert_eq!(
            p.unit_path,
            PathBuf::from("/Library/LaunchDaemons/cloud.tailscaled-rs.tailnetd.plist")
        );
        assert_eq!(p.owner, (0, 0));
        let service = "system/cloud.tailscaled-rs.tailnetd";
        // `bootstrap` refuses a service that is loaded, so it needs the `bootout` before it.
        assert_eq!(p.running_argv, argv(&["/bin/launchctl", "print", service]));
        assert_eq!(p.stop_argv, argv(&["/bin/launchctl", "bootout", service]));
        assert_eq!(p.disable_argv, p.stop_argv);
        assert_eq!(
            p.start_argv,
            argv(&[
                "/bin/launchctl",
                "bootstrap",
                "system",
                "/Library/LaunchDaemons/cloud.tailscaled-rs.tailnetd.plist"
            ])
        );
        for log in &p.log_files {
            let line = format!("<string>{}</string>", log.display());
            assert!(p.unit_content.contains(&line), "the plist must name {line}");
        }
        assert_eq!(p.log_files.len(), 2);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_unit_content_is_the_embedded_launchd_plist() {
        let p = plan().expect("macos plan");
        // The include resolved (file built) and is the launchd plist: non-empty + the label sentinel
        // (byte-for-byte the committed packaging/launchd/cloud.tailscaled-rs.tailnetd.plist).
        assert!(!p.unit_content.is_empty());
        assert!(
            p.unit_content.contains("cloud.tailscaled-rs.tailnetd"),
            "embedded plist missing the launchd label sentinel"
        );
        assert!(
            p.unit_content.contains("/usr/local/bin/tailnetd"),
            "embedded plist missing the canonical program path"
        );
        // The include is the same literal the test references — a true round-trip against the file.
        assert_eq!(
            p.unit_content,
            include_str!("../../packaging/launchd/cloud.tailscaled-rs.tailnetd.plist")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_plist_documents_the_operator_env_file() {
        // The plist this installer writes is the macOS counterpart of the systemd unit's
        // `EnvironmentFile=-/etc/default/tailnetd`, except launchd has no such directive: the daemon
        // reads the file itself (`crate::envknob`). The plist is therefore the only place an operator
        // looking for "where do I set an envknob" will look, so it must NAME that file — and it must
        // name the one the daemon actually reads, which is why this asserts the constant rather than
        // a literal. `tnet install` rewrites this plist verbatim, so a dict edit does not survive;
        // the pointer to the file that does is what keeps that from being a silent trap.
        let p = plan().expect("macos plan");
        assert!(
            p.unit_content.contains(crate::envknob::MACOS_ENV_FILE),
            "embedded plist must point operators at {} for their own environment",
            crate::envknob::MACOS_ENV_FILE
        );
    }

    // On an unsupported OS, `plan()` must surface a clear error rather than a bogus plan. This arm
    // only compiles off Linux/macOS, so it is a no-op on the CI targets — present for completeness.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn unsupported_os_errors() {
        let err = plan().expect_err("plan() must error on an unsupported OS");
        assert!(err.to_string().contains("only supported on Linux"));
    }

    /// A path as one word of a shell line.
    /// A directory with a service of its own, that is a few shell lines instead of systemd or launchd.
    ///
    /// The service "runs" while the file `running` exists, and starts at boot while `enabled` does. That file holds a copy of the program that
    /// was started. A program with the text `BROKEN` does not start.
    struct Host {
        dir: PathBuf,
        plan: InstallPlan,
    }

    const UNIT: &str = "NEW UNIT";

    impl Host {
        fn new(name: &str) -> Self {
            use std::os::unix::fs::MetadataExt as _;
            // With a quote, as the path of a temporary directory can have.
            let dir = std::env::temp_dir().join(format!("tnet'inst-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            for sub in ["build", "bin", "units", "log"] {
                std::fs::create_dir_all(dir.join(sub)).unwrap();
            }
            // Whatever the umask is.
            std::fs::set_permissions(dir.join("build"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let owner = std::fs::metadata(&dir).unwrap();
            let sh = |line: &str| {
                let line = format!("cd {} && {line}", quoted(&dir));
                argv(&["/bin/sh", "-c", &line])
            };
            let plan = InstallPlan {
                bin_dest: dir.join("bin/tailnetd"),
                unit_path: dir.join("units/unit"),
                unit_content: UNIT,
                log_files: vec![dir.join("log/out")],
                owner: (owner.uid(), owner.gid()),
                running_argv: sh("test -e running"),
                // As `launchctl bootout`, it returns before the service has stopped.
                enabled_argv: Some(sh("test -e enabled")),
                stop_argv: sh("test -e running && cp units/unit stopped_with && \
                     { (sleep 0.3; rm running) >&- 2>&- & }"),
                reload_argv: Some(sh("echo reload >> steps")),
                enable_argv: Some(sh("touch enabled")),
                // As `launchctl bootstrap`, it refuses a service that still runs.
                start_argv: sh(
                    "test ! -e running && ! grep -q BROKEN bin/tailnetd && cp bin/tailnetd running",
                ),
                disable_argv: sh("rm -f running enabled"),
            };
            let host = Self { dir, plan };
            host.write("build/tnet", "CLI");
            host.build("NEW DAEMON");
            host
        }

        /// Write the program that the next install takes.
        fn build(&self, text: &str) {
            self.write("build/tailnetd", text);
            self.set_mode("build/tailnetd", 0o755);
        }

        fn write(&self, name: &str, text: &str) {
            std::fs::write(self.dir.join(name), text).unwrap();
        }

        fn set_mode(&self, name: &str, mode: u32) {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(self.dir.join(name), mode).unwrap();
        }

        /// An old version that is installed and runs.
        fn with_old_version(self) -> Self {
            self.write("bin/tailnetd", "OLD DAEMON");
            self.write("units/unit", "OLD UNIT");
            self.write("running", "OLD DAEMON");
            self.write("enabled", "");
            self
        }

        fn read(&self, name: &str) -> Option<String> {
            std::fs::read_to_string(self.dir.join(name)).ok()
        }

        fn mode(&self, name: &str) -> u32 {
            let meta = std::fs::symlink_metadata(self.dir.join(name)).unwrap();
            meta.permissions().mode() & 0o7777
        }

        fn install(&self) -> Result<()> {
            self.install_from("build/tnet")
        }

        /// Run `tnet install` as the program with this name.
        fn install_from(&self, tnet: &str) -> Result<()> {
            let (daemon, program) = daemon_beside(&self.dir.join(tnet))?;
            apply_install(&self.plan, &daemon, program)
        }

        /// No file of an install that ended may stay beside the installed ones.
        fn assert_no_leftovers(&self) {
            for sub in ["bin", "units"] {
                for entry in std::fs::read_dir(self.dir.join(sub)).unwrap() {
                    let name = entry.unwrap().file_name();
                    assert!(!name.to_string_lossy().starts_with('.'), "left {name:?}");
                }
            }
        }

        fn assert_old_version_runs(&self) {
            assert_eq!(self.read("bin/tailnetd").as_deref(), Some("OLD DAEMON"));
            assert_eq!(self.read("units/unit").as_deref(), Some("OLD UNIT"));
            assert_eq!(self.read("running").as_deref(), Some("OLD DAEMON"));
            assert!(self.read("enabled").is_some());
            self.assert_no_leftovers();
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn the_daemon_beside_the_cli_is_the_one_to_install() {
        let host = Host::new("beside");
        let daemon_beside = |exe: &Path| daemon_beside(exe).map(|(path, _)| path);
        let daemon = host.dir.join("build/tailnetd").canonicalize().unwrap();
        assert_eq!(daemon_beside(&host.dir.join("build/tnet")).unwrap(), daemon);

        // Through a link in a directory that has an older daemon of its own.
        host.write("bin/tailnetd", "OLD DAEMON");
        host.set_mode("bin/tailnetd", 0o755);
        std::os::unix::fs::symlink("../build/tnet", host.dir.join("bin/tnet")).unwrap();
        assert_eq!(daemon_beside(&host.dir.join("bin/tnet")).unwrap(), daemon);

        // Something that cannot run is not a daemon.
        host.write("units/tnet", "CLI");
        host.write("units/tailnetd", "TEXT");
        for name in ["units/tnet", "log/tnet"] {
            let err = daemon_beside(&host.dir.join(name)).unwrap_err();
            assert!(err.to_string().contains("no `tailnetd` program"), "{err}");
        }
    }

    #[test]
    fn a_first_install_starts_the_daemon() {
        let host = Host::new("first");
        // The directory can be missing, as on a new Mac.
        std::fs::remove_dir(host.dir.join("bin")).unwrap();
        host.install().unwrap();
        assert_eq!(host.read("bin/tailnetd").as_deref(), Some("NEW DAEMON"));
        assert_eq!(host.read("units/unit").as_deref(), Some(UNIT));
        assert_eq!(host.read("running").as_deref(), Some("NEW DAEMON"));
        assert!(host.read("enabled").is_some());
        assert_eq!(host.mode("bin") & 0o777, 0o755);
        assert_eq!(host.mode("bin/tailnetd"), 0o755);
        assert_eq!(host.mode("units/unit"), 0o644);
        assert_eq!(host.mode("log/out"), 0o640);
        host.assert_no_leftovers();
    }

    #[test]
    fn a_second_install_replaces_the_running_version() {
        let host = Host::new("second").with_old_version();
        host.set_mode("bin/tailnetd", 0o777);
        host.write("log/out", "old lines");
        host.install().unwrap();
        assert_eq!(host.read("running").as_deref(), Some("NEW DAEMON"));
        assert_eq!(host.mode("bin/tailnetd"), 0o755);
        assert_eq!(host.read("log/out").as_deref(), Some("old lines"));
        host.assert_no_leftovers();

        // And from the installed program itself.
        host.write("bin/tnet", "CLI");
        host.install_from("bin/tnet").unwrap();
        assert_eq!(host.read("running").as_deref(), Some("NEW DAEMON"));
        host.assert_no_leftovers();
    }

    /// The running program of the next test: a copy of this test binary that only runs this.
    #[test]
    #[ignore = "a helper process of a_running_program_keeps_its_file"]
    fn a_program_that_runs() {
        if std::env::var_os("TNET_INSTALL_TEST_RUNS").is_some() {
            println!("runs");
            std::thread::sleep(std::time::Duration::from_secs(30));
        }
    }

    /// Linux refuses to write into the file of a running program.
    #[test]
    fn a_running_program_keeps_its_file() {
        use std::io::BufRead as _;
        let host = Host::new("busy");
        std::fs::copy(std::env::current_exe().unwrap(), &host.plan.bin_dest).unwrap();
        let mut program = std::process::Command::new(&host.plan.bin_dest);
        program
            .args(["--ignored", "--nocapture", "--exact"])
            .arg("ipn::install::tests::a_program_that_runs")
            .env("TNET_INSTALL_TEST_RUNS", "1")
            .stdout(std::process::Stdio::piped());
        // A process that another test starts during the copy has the copy open until its own program
        // runs, and Linux does not run a file that is open for writing.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut old = loop {
            match program.spawn() {
                Err(e)
                    if e.kind() == std::io::ErrorKind::ExecutableFileBusy
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                old => break old.unwrap(),
            }
        };
        let out = std::io::BufReader::new(old.stdout.take().unwrap());
        let runs = out.lines().any(|line| line.unwrap().contains("runs"));
        let result = host.install();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let ended = old.try_wait().unwrap();
        let _ = old.kill();
        let _ = old.wait();
        assert!(runs, "the old program must run before the install");
        result.unwrap();
        assert_eq!(ended, None);
        assert_eq!(host.read("bin/tailnetd").as_deref(), Some("NEW DAEMON"));
    }

    #[test]
    fn a_link_is_replaced_and_its_target_stays() {
        let host = Host::new("link");
        host.write("other", "OTHER");
        host.set_mode("other", 0o600);
        for dest in [&host.plan.bin_dest, &host.plan.unit_path] {
            std::os::unix::fs::symlink(host.dir.join("other"), dest).unwrap();
        }
        host.install().unwrap();
        assert_eq!(host.read("other").as_deref(), Some("OTHER"));
        assert_eq!(host.mode("other"), 0o600);
        assert!(!host.plan.bin_dest.is_symlink() && !host.plan.unit_path.is_symlink());
        assert_eq!(host.read("bin/tailnetd").as_deref(), Some("NEW DAEMON"));
        host.assert_no_leftovers();
    }

    #[test]
    fn a_link_to_the_same_program_stays() {
        let host = Host::new("same");
        host.set_mode("build/tailnetd", 0o555);
        std::os::unix::fs::symlink("../build/tailnetd", &host.plan.bin_dest).unwrap();
        host.install().unwrap();
        assert!(host.plan.bin_dest.is_symlink());
        assert_eq!(host.mode("build/tailnetd"), 0o555);
        assert_eq!(host.read("running").as_deref(), Some("NEW DAEMON"));

        apply_uninstall(&host.plan).unwrap();
        assert!(host.plan.bin_dest.is_symlink(), "a package manager owns it");
        assert_eq!(host.read("units/unit"), None);
    }

    #[test]
    fn a_new_version_that_does_not_start_gives_way_to_the_old_one() {
        let host = Host::new("broken").with_old_version();
        host.build("BROKEN");
        let err = format!("{:#}", host.install().unwrap_err());
        assert!(err.contains("as it was before"), "{err}");
        host.assert_old_version_runs();

        // A link that was there comes back as a link.
        std::fs::rename(&host.plan.bin_dest, host.dir.join("cellar")).unwrap();
        std::os::unix::fs::symlink("../cellar", &host.plan.bin_dest).unwrap();
        host.install().unwrap_err();
        assert!(host.plan.bin_dest.is_symlink());
        host.assert_old_version_runs();
    }

    #[test]
    fn an_old_version_that_did_not_run_is_not_started() {
        let host = Host::new("stopped").with_old_version();
        std::fs::remove_file(host.dir.join("running")).unwrap();
        host.build("BROKEN");
        host.install().unwrap_err();
        assert_eq!(host.read("bin/tailnetd").as_deref(), Some("OLD DAEMON"));
        assert_eq!(host.read("running"), None);
        assert!(host.read("enabled").is_some());
    }

    #[test]
    fn a_first_install_that_fails_leaves_nothing() {
        let host = Host::new("nothing");
        host.build("BROKEN");
        host.install().unwrap_err();
        for name in ["bin/tailnetd", "units/unit", "running", "enabled"] {
            assert_eq!(host.read(name), None, "{name}");
        }
        host.assert_no_leftovers();
    }

    #[test]
    fn a_failure_before_the_last_file_does_not_touch_the_service() {
        // The new files cannot be written, or a log is a link.
        let mut host = Host::new("early").with_old_version();
        let unit = std::mem::replace(&mut host.plan.unit_path, "/nonexistent/unit".into());
        host.install().unwrap_err();
        host.plan.unit_path = unit;
        host.write("other", "OTHER");
        std::os::unix::fs::symlink("../other", host.dir.join("log/out")).unwrap();
        let err = format!("{:#}", host.install().unwrap_err());
        assert!(err.contains("log/out"), "{err}");
        assert_eq!(host.read("other").as_deref(), Some("OTHER"));
        host.assert_old_version_runs();
        assert_eq!(host.read("steps"), None, "the service was touched");
    }

    #[test]
    fn a_failure_between_two_files_puts_the_first_one_back() {
        let mut host = Host::new("between").with_old_version();
        // The new unit is gone when it should take its place.
        let stop = host.plan.stop_argv.last_mut().unwrap();
        *stop = stop.replace("cp units", "rm units/.unit.new.* && cp units");
        let err = format!("{:#}", host.install().unwrap_err());
        assert!(err.contains("as it was before"), "{err}");
        assert!(host.read("stopped_with").is_some(), "the service must stop");
        host.assert_old_version_runs();
    }

    /// `systemctl enable` would turn `enable --runtime` into a start at each boot.
    #[test]
    fn a_rollback_does_not_enable_a_service_that_is_still_enabled() {
        let mut host = Host::new("runtime").with_old_version();
        let enable = host.plan.enable_argv.as_mut().unwrap().last_mut().unwrap();
        enable.push_str(" && touch enabled_again");
        let stop = host.plan.stop_argv.last_mut().unwrap();
        *stop = stop.replace("cp units", "rm units/.unit.new.* && cp units");
        host.install().unwrap_err();
        host.assert_old_version_runs();
        assert_eq!(host.read("enabled_again"), None);
    }

    #[test]
    fn a_new_version_that_does_not_go_away_is_reported() {
        // It starts, the start still fails, and then it cannot be stopped or disabled.
        for (enabled, says) in [(true, "still runs"), (false, "still starts at boot")] {
            let mut host = Host::new("stays").with_old_version();
            let start = host.plan.start_argv.last_mut().unwrap();
            if enabled {
                start.push_str(" && false");
                let stop = host.plan.stop_argv.last_mut().unwrap();
                *stop = stop.replace("test -e running", "grep -q OLD running");
            } else {
                std::fs::remove_file(host.dir.join("enabled")).unwrap();
                *start = "false".into();
                let disable = host.plan.disable_argv.last_mut().unwrap();
                *disable = disable.replace(" enabled", "");
            }
            let err = format!("{:#}", host.install().unwrap_err());
            assert!(err.contains("could not be put back completely"), "{err}");
            assert!(err.contains(says), "{err}");
            assert_eq!(host.read("bin/tailnetd").as_deref(), Some("OLD DAEMON"));
        }
    }

    #[test]
    fn a_rollback_reports_each_step_that_failed() {
        let mut host = Host::new("both").with_old_version();
        std::fs::remove_file(host.dir.join("enabled")).unwrap();
        *host.plan.start_argv.last_mut().unwrap() = "echo no start >&2; false".into();
        let disable = host.plan.disable_argv.last_mut().unwrap();
        *disable = disable.replace(" enabled", "");
        let err = format!("{:#}", host.install().unwrap_err());
        let (_, rollback) = err.split_once("could not be put back completely").unwrap();
        // The error of the install itself comes after the parenthesis.
        let (rollback, _) = rollback.split_once("): ").unwrap();
        assert!(rollback.contains("still starts at boot"), "{err}");
        assert!(rollback.contains("no start"), "{err}");
    }

    /// systemd runs the `ExecStop` and `ExecStopPost` lines of the unit that is in place.
    #[test]
    fn the_old_version_stops_with_its_own_unit() {
        let host = Host::new("order").with_old_version();
        host.install().unwrap();
        assert_eq!(host.read("stopped_with").as_deref(), Some("OLD UNIT"));
        assert_eq!(host.read("units/unit").as_deref(), Some(UNIT));
    }

    #[test]
    fn a_failed_upgrade_leaves_a_disabled_service_disabled() {
        for running in [true, false] {
            let host = Host::new("disabled").with_old_version();
            std::fs::remove_file(host.dir.join("enabled")).unwrap();
            if !running {
                std::fs::remove_file(host.dir.join("running")).unwrap();
            }
            host.build("BROKEN");
            host.install().unwrap_err();
            assert_eq!(host.read("bin/tailnetd").as_deref(), Some("OLD DAEMON"));
            assert_eq!(host.read("running").is_some(), running);
            assert_eq!(host.read("enabled"), None);
        }
    }

    /// Only what the install itself did counts, not which files lie there afterwards.
    #[test]
    fn a_file_that_was_not_installed_is_not_restored() {
        let host = Host::new("memory").with_old_version();
        let dest = &host.plan.bin_dest;
        let from = &mut "NEW DAEMON".as_bytes();
        let mut file = NewFile::write(dest, from, 0o755, host.plan.owner).unwrap();
        std::fs::remove_file(&file.new).unwrap();
        host.write("bin/other", "OTHER");
        std::fs::rename(host.dir.join("bin/other"), dest).unwrap();
        file.restore().unwrap();
        assert_eq!(host.read("bin/tailnetd").as_deref(), Some("OTHER"));
    }

    #[test]
    fn the_program_is_installed_from_the_file_that_was_checked() {
        let host = Host::new("open");
        let (path, program) = daemon_beside(&host.dir.join("build/tnet")).unwrap();
        host.write("build/other", "OTHER");
        std::fs::rename(host.dir.join("build/other"), &path).unwrap();
        apply_install(&host.plan, &path, program).unwrap();
        assert_eq!(host.read("bin/tailnetd").as_deref(), Some("NEW DAEMON"));
    }

    #[test]
    fn a_program_that_every_user_can_change_is_refused() {
        for (name, mode) in [
            ("build", 0o777),
            ("build", 0o1777),
            ("build/tailnetd", 0o757),
        ] {
            let host = Host::new("shared").with_old_version();
            host.set_mode(name, mode);
            let err = host.install().unwrap_err().to_string();
            assert!(err.contains("every user can change"), "{name}: {err}");
            host.assert_old_version_runs();
        }
    }

    #[test]
    fn only_groups_that_give_nobody_new_power_may_write() {
        // `S_IFDIR` and `S_IFREG`, whose type is not the same on each system.
        const DIR: u32 = 0o040_000;
        const FILE: u32 = 0o100_000;
        for kind in [DIR, FILE] {
            for (who, uid, gid, refused_on_linux, refused_on_macos) in [
                ("root or wheel", 501, 0, false, false),
                ("wheel, and root owns it", 0, 0, false, false),
                ("admin on macOS", 501, 80, true, false),
                ("admin on macOS, and root owns it", 0, 80, true, false),
                ("the private group of the owner", 1000, 1000, false, false),
                ("the private group of somebody else", 1000, 1001, true, true),
                ("a private group, and root owns it", 0, 1000, true, true),
                ("staff, with every local user", 501, 20, true, true),
                ("another group", 1000, 100, true, true),
            ] {
                let may = |mode, macos| writable_by_a_group(kind | mode, uid, gid, macos);
                assert_eq!(may(0o775, false), refused_on_linux, "{who}, Linux");
                assert_eq!(may(0o775, true), refused_on_macos, "{who}, macOS");
                assert!(!may(0o755, false) && !may(0o755, true), "{who}, 755");
            }
        }
    }

    /// What `cargo build` makes with umask 002.
    #[test]
    fn a_program_that_a_group_can_change_is_refused() {
        for shared in [
            &["build/tailnetd"][..],
            &["build"],
            &["build/tailnetd", "build"],
        ] {
            let host = Host::new("group");
            for name in shared {
                host.set_mode(name, 0o775);
            }
            let (uid, gid) = host.plan.owner;
            let allowed = [0, uid, if cfg!(target_os = "macos") { 80 } else { 0 }];
            if !allowed.contains(&gid) {
                let err = host.install().unwrap_err().to_string();
                let real = host.dir.canonicalize().unwrap();
                let places = shared.iter().map(|n| format!(" {}", quoted(&real.join(n))));
                let command = format!("`chmod g-w{}`", places.collect::<String>());
                assert!(err.contains(&command), "{err}");
                assert_eq!(host.read("bin/tailnetd"), None);
                for name in shared {
                    host.set_mode(name, 0o755);
                }
            }
            host.install().unwrap();
            assert_eq!(host.read("running").as_deref(), Some("NEW DAEMON"));
        }
    }

    /// Homebrew links `bin/tnet` into its cellar, and the group `admin` may write to both.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_install_from_homebrew_works() {
        let host = Host::new("brew");
        std::fs::create_dir(host.dir.join("brew")).unwrap();
        std::os::unix::fs::symlink("../build/tnet", host.dir.join("brew/tnet")).unwrap();
        std::os::unix::fs::symlink("../build/tailnetd", host.dir.join("brew/tailnetd")).unwrap();
        host.set_mode("build/tailnetd", 0o555);
        for name in ["brew", "build"] {
            if std::os::unix::fs::chown(host.dir.join(name), None, Some(80)).is_err() {
                eprintln!("skipping: this user is not in the group admin");
                return;
            }
            host.set_mode(name, 0o775);
        }
        host.install_from("brew/tnet").unwrap();
        assert_eq!(host.read("running").as_deref(), Some("NEW DAEMON"));
    }

    #[test]
    fn a_program_of_somebody_else_is_refused() {
        let host = Host::new("foreign");
        if host.plan.owner.0 == 0 {
            return;
        }
        // `tnet` belongs to root here, and the program beside it does not.
        std::fs::remove_file(host.dir.join("build/tnet")).unwrap();
        std::os::unix::fs::symlink("/bin/sh", host.dir.join("build/tnet")).unwrap();
        let err = host.install().unwrap_err().to_string();
        assert!(err.contains("must belong to root or to the owner"), "{err}");
        assert_eq!(host.read("bin/tailnetd"), None);
    }

    /// A pipe in the place of the program must not hold the install up.
    #[test]
    fn a_pipe_is_not_a_program() {
        let host = Host::new("pipe");
        std::fs::remove_file(host.dir.join("build/tailnetd")).unwrap();
        let made = std::process::Command::new("mkfifo")
            .args(["-m", "755"])
            .arg(host.dir.join("build/tailnetd"))
            .status();
        assert!(made.unwrap().success());
        let err = host.install().unwrap_err().to_string();
        assert!(err.contains("no `tailnetd` program"), "{err}");
    }

    #[test]
    fn the_users_that_can_replace_the_program_are_found() {
        let host = Host::new("owner");
        host.install().unwrap();
        let me = host.plan.owner.0;
        let bin = &host.plan.bin_dest;
        assert!(who_can_replace(bin, me).iter().all(|(uid, _)| *uid != me));
        if me != 0 {
            assert!(who_can_replace(bin, 0).contains(&(me, bin.clone())));
            // Through a link, too. `/` belongs to root and `target` does not.
            let link = host.dir.join("bin/link");
            std::os::unix::fs::symlink("tailnetd", &link).unwrap();
            assert!(who_can_replace(&link, 0).contains(&(me, link)));
        }
    }

    #[test]
    fn commands_do_not_use_the_path_of_the_caller() {
        let plan = plan();
        if let Ok(plan) = plan {
            let some = [&plan.reload_argv, &plan.enable_argv, &plan.enabled_argv];
            for argv in [
                &plan.running_argv,
                &plan.stop_argv,
                &plan.start_argv,
                &plan.disable_argv,
            ]
            .into_iter()
            .chain(some.into_iter().flatten())
            {
                assert!(argv[0].starts_with('/'), "{argv:?}");
            }
        }
        let host = Host::new("path");
        let line = format!("echo $PATH > {}", quoted(&host.dir.join("path")));
        run_step(&argv(&["/bin/sh", "-c", &line])).unwrap();
        let path = host.read("path").unwrap();
        assert_eq!(path.trim(), SYSTEM_PATH);
    }

    #[test]
    fn a_system_without_systemctl_gets_a_reason() {
        assert_eq!(systemctl(&["/nonexistent", "/bin/sh"]).unwrap(), "/bin/sh");
        let err = systemctl(&["/nonexistent", "/none"])
            .unwrap_err()
            .to_string();
        assert!(err.contains("found no /nonexistent or /none"), "{err}");
    }

    #[test]
    fn a_log_with_a_second_name_is_refused() {
        let host = Host::new("names").with_old_version();
        host.write("other", "OTHER");
        host.set_mode("other", 0o604);
        std::fs::hard_link(host.dir.join("other"), host.dir.join("log/out")).unwrap();
        let err = format!("{:#}", host.install().unwrap_err());
        assert!(err.contains("more than one name"), "{err}");
        assert_eq!(host.mode("other"), 0o604);
        host.assert_old_version_runs();
    }

    #[test]
    fn uninstall_keeps_the_program_while_the_unit_stays() {
        let host = Host::new("unit-stays").with_old_version();
        // A directory in place of the unit cannot be removed as a file.
        std::fs::remove_file(&host.plan.unit_path).unwrap();
        std::fs::create_dir(&host.plan.unit_path).unwrap();
        apply_uninstall(&host.plan).unwrap_err();
        assert_eq!(host.read("bin/tailnetd").as_deref(), Some("OLD DAEMON"));
    }

    #[test]
    fn uninstall_removes_the_program_and_can_run_twice() {
        let host = Host::new("uninstall").with_old_version();
        for _ in 0..2 {
            apply_uninstall(&host.plan).unwrap();
            for name in ["bin/tailnetd", "units/unit", "running", "enabled"] {
                assert_eq!(host.read(name), None, "{name}");
            }
        }
    }
}
