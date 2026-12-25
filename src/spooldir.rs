//! Where root puts a file for the daemon.
//!
//! `tnet file cp -` hands stdin to the daemon as a file beside the daemon's socket. When root runs
//! it, the file must belong to the daemon's user, or a daemon that is not root cannot read it.
//! Making a file as root is only safe in a directory that no third user can change, reached without
//! a link that one could have placed. [`SpoolDir::open`] checks that, one path component at a time
//! and on open directories, so nothing can be swapped between the check and the use.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

/// Links followed before the path counts as a loop, as in the Linux kernel (`MAXSYMLINKS`).
const MAX_LINKS: u32 = 40;

/// The directory of a daemon's socket, held open and checked.
#[derive(Debug)]
pub struct SpoolDir {
    dir: OwnedFd,
    path: PathBuf,
    owner: u32,
}

/// A file made by [`SpoolDir::create`]. Dropping it does not remove it.
#[derive(Debug)]
pub struct SpoolFile {
    dir: OwnedFd,
    name: OsString,
}

impl SpoolFile {
    /// Remove the file from the directory it was made in, whatever its path names by now.
    pub fn remove(&self) {
        let _ = rustix::fs::unlinkat(&self.dir, &self.name, AtFlags::empty());
    }
}

impl SpoolDir {
    /// Open the directory of `socket`, the absolute path of a socket of the user `owner`.
    ///
    /// Refused unless every directory on the way, and every link followed, belongs to root or
    /// `owner`, no other user can write to those directories, none of them has an ACL, and the
    /// socket is `owner`'s.
    pub fn open(socket: &Path, owner: u32) -> io::Result<Self> {
        let root = std::fs::File::open("/")?.into();
        Self::open_below(root, socket, owner, 0)
    }

    /// [`Self::open`] with `root` as the root directory and `admin` as root's uid, so that a test
    /// can check the rules without being root.
    fn open_below(root: OwnedFd, socket: &Path, owner: u32, admin: u32) -> io::Result<Self> {
        let trusted = |uid: u32| uid == admin || uid == owner;
        let refuse = |path: &Path, why: &str| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{}: {why}", path.display()),
            )
        };
        let check_dir = |dir: &OwnedFd, path: &Path| {
            let st = rustix::fs::fstat(dir)?;
            if !trusted(st.st_uid) {
                return Err(refuse(path, "belongs to another user"));
            }
            // Also when the group is root's: it can have members who are not root.
            if Mode::from_raw_mode(st.st_mode).intersects(Mode::WGRP | Mode::WOTH) {
                return Err(refuse(path, "other users can write to it"));
            }
            // The mode does not show what an ACL grants.
            match has_acl(dir) {
                Ok(false) => Ok(()),
                Ok(true) => Err(refuse(path, "has an ACL, which can let other users in")),
                Err(e) => Err(refuse(path, &format!("cannot tell if it has an ACL: {e}"))),
            }
        };
        check_dir(&root, Path::new("/"))?;

        // The open directories from the root to the current one, with their names.
        let mut open: Vec<(OwnedFd, OsString)> = Vec::new();
        let mut rest = components(socket);
        let mut links = 0;
        while let Some(name) = rest.pop_front() {
            if name == ".." {
                open.pop();
                continue;
            }
            let here = open.last().map_or(&root, |(dir, _)| dir);
            let mut path = PathBuf::from("/");
            path.extend(open.iter().map(|(_, name)| name));
            path.push(&name);
            // The entry itself, not what a link points to.
            let st = rustix::fs::statat(here, &name, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|e| with_path(&path, e.into()))?;
            match FileType::from_raw_mode(st.st_mode) {
                FileType::Symlink => {
                    if !trusted(st.st_uid) {
                        return Err(refuse(&path, "is a link of another user"));
                    }
                    links += 1;
                    if links > MAX_LINKS {
                        return Err(refuse(&path, "too many links"));
                    }
                    let target = rustix::fs::readlinkat(here, &name, Vec::new())
                        .map_err(|e| with_path(&path, e.into()))?;
                    let target = PathBuf::from(OsString::from_vec(target.into_bytes()));
                    if target.is_absolute() {
                        open.clear();
                    }
                    for part in components(&target).into_iter().rev() {
                        rest.push_front(part);
                    }
                }
                FileType::Directory => {
                    let dir = open_in(here, &name, OFlags::RDONLY | OFlags::DIRECTORY)
                        .map_err(|e| with_path(&path, e))?;
                    check_dir(&dir, &path)?;
                    open.push((dir, name));
                }
                FileType::Socket if rest.is_empty() => {
                    if st.st_uid != owner {
                        return Err(refuse(&path, "is not a socket of the daemon's user"));
                    }
                    path.pop();
                    let dir = open.pop().map_or(root, |(dir, _)| dir);
                    return Ok(Self { dir, path, owner });
                }
                _ => return Err(refuse(&path, "is not the daemon's socket")),
            }
        }
        Err(refuse(socket, "is not the daemon's socket"))
    }

    /// The directory's path, with no links in it.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Make a new, empty file `name` that only the directory's daemon (and root) can read.
    pub fn create(&self, name: &str) -> io::Result<(std::fs::File, SpoolFile)> {
        let name = OsStr::new(name);
        // Before the file is made: without this handle nothing could remove it.
        let dir = self.dir.try_clone()?;
        let new = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL;
        let fd = open_in(&self.dir, name, new)?;
        let name = name.to_os_string();
        let made = SpoolFile { dir, name };
        // On the open file, so it cannot be another one by now. `None` keeps the group.
        if let Err(e) = std::os::unix::fs::fchown(&fd, Some(self.owner), None) {
            made.remove();
            return Err(e);
        }
        Ok((fd.into(), made))
    }
}

/// Whether `dir` has an ACL: one on the directory itself, or a default one for the files made in it.
#[cfg(target_os = "linux")]
fn has_acl(dir: &OwnedFd) -> io::Result<bool> {
    use rustix::io::Errno;
    for name in [c"system.posix_acl_access", c"system.posix_acl_default"] {
        // Room for nothing: only the size is asked for.
        match rustix::fs::fgetxattr(dir, name, &mut [0u8; 0][..]) {
            Ok(_) => return Ok(true),
            // No such ACL, or a filesystem without ACLs.
            Err(Errno::NODATA | Errno::OPNOTSUPP) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}

#[cfg(target_os = "macos")]
use crate::sys::has_acl;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn has_acl(_dir: &OwnedFd) -> io::Result<bool> {
    Err(io::ErrorKind::Unsupported.into())
}

/// The names in `path`. A relative link's names continue from its directory.
fn components(path: &Path) -> VecDeque<OsString> {
    use std::path::Component;
    path.components()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name.to_os_string()),
            Component::ParentDir => Some("..".into()),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
        })
        .collect()
}

fn with_path(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

/// Open `name` in `dir`, never through a link. A new file gets mode 0600.
fn open_in(dir: &OwnedFd, name: &OsStr, flags: OFlags) -> io::Result<OwnedFd> {
    let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mode = Mode::RUSR | Mode::WUSR;
    Ok(rustix::fs::openat(dir, name, flags, mode)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::os::unix::net::UnixListener;

    /// A directory that stands in for `/`, with a socket at `/run/daemon/s`.
    struct Fixture {
        root: PathBuf,
        me: u32,
        _listener: UnixListener,
    }

    /// A uid that owns nothing in a [`Fixture`].
    const NOBODY: u32 = 4_000_000;

    impl Fixture {
        fn new(name: &str) -> Self {
            Self::new_in(&std::env::temp_dir(), name)
        }

        fn new_in(parent: &Path, name: &str) -> Self {
            let root = parent.join(format!("spd-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("run/daemon")).unwrap();
            for dir in ["", "run", "run/daemon"] {
                chmod(&root.join(dir), 0o755);
            }
            let listener = UnixListener::bind(root.join("run/daemon/s")).unwrap();
            let me = crate::sys::euid();
            Self {
                root,
                me,
                _listener: listener,
            }
        }

        fn open(&self, socket: &str, owner: u32, admin: u32) -> io::Result<SpoolDir> {
            let root = std::fs::File::open(&self.root).unwrap().into();
            SpoolDir::open_below(root, Path::new(socket), owner, admin)
        }

        /// The refusal for `socket` when the daemon's user owns everything.
        fn refusal(&self, socket: &str) -> String {
            self.open(socket, self.me, self.me).unwrap_err().to_string()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_file_is_made_beside_the_real_socket_and_removed_there() {
        use std::os::unix::fs::MetadataExt as _;
        let fx = Fixture::new("create");
        std::fs::create_dir(fx.root.join("etc")).unwrap();
        chmod(&fx.root.join("etc"), 0o755);
        // An absolute link, then a relative one with a `..`, both of the daemon's user.
        symlink("/etc/t.sock", fx.root.join("link")).unwrap();
        symlink("../run/./daemon/s", fx.root.join("etc/t.sock")).unwrap();
        // A target that no small buffer holds.
        let long = format!("{}run/daemon/s", "./".repeat(400));
        symlink(long, fx.root.join("long")).unwrap();
        for socket in ["/run/daemon/s", "/link", "/long", "/run/../run/daemon/s"] {
            let dir = fx.open(socket, fx.me, NOBODY - 1).err();
            // Root's uid is not ours here, but the daemon's is, and that is enough.
            assert!(dir.is_none(), "{socket}: {dir:?}");
            let dir = fx.open(socket, fx.me, fx.me).unwrap();
            assert_eq!(dir.path(), Path::new("/run/daemon"), "{socket}");
            let (file, made) = dir.create("spool").unwrap();
            let real = fx.root.join("run/daemon/spool");
            let meta = std::fs::symlink_metadata(&real).unwrap();
            assert_eq!(meta.ino(), file.metadata().unwrap().ino());
            assert_eq!((meta.uid(), meta.mode() & 0o777), (fx.me, 0o600));
            // Nothing that this process starts gets the file or the directory.
            for fd in [file.as_fd(), dir.dir.as_fd(), made.dir.as_fd()] {
                let flags = rustix::io::fcntl_getfd(fd).unwrap();
                assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
            }
            made.remove();
            assert!(!real.exists());
        }
    }

    #[test]
    fn a_path_that_another_user_controls_is_refused() {
        let fx = Fixture::new("control");
        // Everything belongs to a third user: neither root nor the daemon's.
        let e = fx.open("/run/daemon/s", NOBODY, NOBODY - 1).unwrap_err();
        assert!(e.to_string().contains("belongs to another user"), "{e}");
        // Directories of root, but the socket is not the daemon's.
        let e = fx.open("/run/daemon/s", NOBODY, fx.me).unwrap_err();
        assert!(
            e.to_string().contains("is not a socket of the daemon"),
            "{e}"
        );
        for (dir, mode) in [
            ("run/daemon", 0o777),
            ("run/daemon", 0o775),
            ("run", 0o1777),
            ("", 0o757),
        ] {
            chmod(&fx.root.join(dir), mode);
            let e = fx.refusal("/run/daemon/s");
            assert!(e.contains("other users can write to it"), "{dir}: {e}");
            chmod(&fx.root.join(dir), 0o755);
        }
    }

    /// Root's own group can have members who are not root. On macOS a new directory gets the group of
    /// its parent, and `/tmp` belongs to root's group. The Linux case needs root:
    /// `tests/tnet_file_cp_root.rs`.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_directory_that_the_group_of_root_can_write_to_is_refused() {
        let fx = Fixture::new_in(Path::new("/private/tmp"), "group");
        let dir = fx.root.join("run/daemon");
        chmod(&dir, 0o775);
        let meta = std::fs::metadata(&dir).unwrap();
        assert_eq!(std::os::unix::fs::MetadataExt::gid(&meta), 0);
        let e = fx.refusal("/run/daemon/s");
        assert!(e.contains("other users can write to it"), "{e}");
    }

    /// An ACL does not show in the mode, so its presence is enough to refuse. The mode is one that
    /// passes without it.
    #[test]
    fn a_directory_with_an_acl_is_refused() {
        #[cfg(target_os = "linux")]
        fn with_acl(dir: &Path, kind: &std::ffi::CStr) {
            // The kernel's xattr form: version 2, then tag, permissions and id of each entry. The
            // third user may read and enter, the others as mode 0755.
            let mut acl = 2u32.to_le_bytes().to_vec();
            for (tag, perm, id) in [
                (0x01u16, 7u16, u32::MAX),
                (0x02, 5, NOBODY),
                (0x04, 5, u32::MAX),
                (0x10, 5, u32::MAX),
                (0x20, 5, u32::MAX),
            ] {
                acl.extend(tag.to_le_bytes());
                acl.extend(perm.to_le_bytes());
                acl.extend(id.to_le_bytes());
            }
            rustix::fs::setxattr(dir, kind, &acl, rustix::fs::XattrFlags::empty()).unwrap();
        }
        #[cfg(target_os = "linux")]
        let kinds = [c"system.posix_acl_access", c"system.posix_acl_default"];
        #[cfg(target_os = "macos")]
        fn with_acl(dir: &Path, entry: &str) {
            let chmod = std::process::Command::new("/bin/chmod")
                .args(["+a", entry])
                .arg(dir)
                .status();
            assert!(chmod.unwrap().success());
        }
        #[cfg(target_os = "macos")]
        let kinds = [
            "everyone allow add_file",
            "everyone allow read,file_inherit,only_inherit",
        ];
        for dir in ["run", "run/daemon"] {
            for (i, kind) in kinds.into_iter().enumerate() {
                let fx = Fixture::new(&format!("acl-{}-{i}", dir.len()));
                assert!(fx.open("/run/daemon/s", fx.me, fx.me).is_ok());
                with_acl(&fx.root.join(dir), kind);
                let e = fx.refusal("/run/daemon/s");
                assert!(e.contains(&format!("/{dir}: has an ACL")), "{kind:?}: {e}");
            }
        }
    }

    #[test]
    fn a_path_that_does_not_end_at_a_socket_is_refused() {
        let fx = Fixture::new("end");
        std::fs::write(fx.root.join("run/file"), "").unwrap();
        symlink("loop", fx.root.join("loop")).unwrap();
        for (socket, why) in [
            ("/run/daemon", "is not the daemon's socket"),
            ("/run/file", "is not the daemon's socket"),
            ("/run/daemon/s/x", "is not the daemon's socket"),
            ("/loop", "too many links"),
            ("/run/absent", "/run/absent: "),
        ] {
            let e = fx.refusal(socket);
            assert!(e.contains(why), "{socket}: {e}");
        }
    }

    /// Only root can give a file away.
    #[test]
    fn a_file_that_cannot_be_given_to_the_daemon_is_removed() {
        let fx = Fixture::new("give");
        if fx.me == 0 {
            return;
        }
        let mut dir = fx.open("/run/daemon/s", fx.me, fx.me).unwrap();
        dir.owner = NOBODY;
        let e = dir.create("spool").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(!fx.root.join("run/daemon/spool").exists());
    }

    /// Also when the link appears after the check of the entry.
    #[test]
    fn nothing_is_opened_through_a_link() {
        let fx = Fixture::new("nofollow");
        symlink("daemon", fx.root.join("run/link")).unwrap();
        let run = OwnedFd::from(std::fs::File::open(fx.root.join("run")).unwrap());
        let open = |name: &str| open_in(&run, OsStr::new(name), OFlags::RDONLY);
        open("daemon").unwrap();
        let e = open("link").unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP));
    }

    #[test]
    fn a_name_that_is_taken_is_not_reused() {
        let fx = Fixture::new("taken");
        let dir = fx.open("/run/daemon/s", fx.me, fx.me).unwrap();
        // A link placed at the name does not redirect the file.
        symlink("/victim", fx.root.join("run/daemon/spool")).unwrap();
        let e = dir.create("spool").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert!(!fx.root.join("victim").exists());
    }
}
