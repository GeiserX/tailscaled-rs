//! Where root puts a file for the daemon.
//!
//! `tnet file cp -` hands stdin to the daemon as a file beside the daemon's socket. When root runs
//! it, the file must belong to the daemon's user, or a daemon that is not root cannot read it.
//! Making a file as root is only safe in a directory that no third user can change, reached without
//! a link that one could have placed. [`SpoolDir::open`] checks that, one path component at a time
//! and on open directories, so nothing can be swapped between the check and the use.

use std::collections::VecDeque;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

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
    name: CString,
}

impl SpoolFile {
    /// Remove the file from the directory it was made in, whatever its path names by now.
    pub fn remove(&self) {
        // SAFETY: an open directory and a NUL-terminated name.
        unsafe { libc::unlinkat(self.dir.as_raw_fd(), self.name.as_ptr(), 0) };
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
            let st = fstat(dir)?;
            if !trusted(st.st_uid) {
                return Err(refuse(path, "belongs to another user"));
            }
            // Also when the group is root's: it can have members who are not root.
            if st.st_mode & (libc::S_IWGRP | libc::S_IWOTH) != 0 {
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
            let c_name = c_string(&name)?;
            let st = fstatat(here, &c_name).map_err(|e| with_path(&path, e))?;
            match st.st_mode & libc::S_IFMT {
                libc::S_IFLNK => {
                    if !trusted(st.st_uid) {
                        return Err(refuse(&path, "is a link of another user"));
                    }
                    links += 1;
                    if links > MAX_LINKS {
                        return Err(refuse(&path, "too many links"));
                    }
                    let target = readlinkat(here, &c_name).map_err(|e| with_path(&path, e))?;
                    if target.is_absolute() {
                        open.clear();
                    }
                    for part in components(&target).into_iter().rev() {
                        rest.push_front(part);
                    }
                }
                libc::S_IFDIR => {
                    let dir = openat(here, &c_name, libc::O_RDONLY | libc::O_DIRECTORY)
                        .map_err(|e| with_path(&path, e))?;
                    check_dir(&dir, &path)?;
                    open.push((dir, name));
                }
                libc::S_IFSOCK if rest.is_empty() => {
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
        let c_name = c_string(OsStr::new(name))?;
        // Before the file is made: without this handle nothing could remove it.
        let dir = self.dir.try_clone()?;
        let fd = openat(
            &self.dir,
            &c_name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )?;
        let made = SpoolFile { dir, name: c_name };
        // On the open file, so it cannot be another one by now. `gid_t::MAX` (-1) keeps the group.
        // SAFETY: an open file.
        if unsafe { libc::fchown(fd.as_raw_fd(), self.owner, libc::gid_t::MAX) } != 0 {
            let e = io::Error::last_os_error();
            made.remove();
            return Err(e);
        }
        Ok((fd.into(), made))
    }
}

/// Whether `dir` has an ACL: one on the directory itself, or a default one for the files made in it.
#[cfg(target_os = "linux")]
fn has_acl(dir: &OwnedFd) -> io::Result<bool> {
    for name in [c"system.posix_acl_access", c"system.posix_acl_default"] {
        // SAFETY: an open directory and a NUL-terminated name; size 0 writes nothing.
        let size =
            unsafe { libc::fgetxattr(dir.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0) };
        if size >= 0 {
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        // No such ACL, or a filesystem without ACLs.
        if !matches!(e.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP)) {
            return Err(e);
        }
    }
    Ok(false)
}

/// Whether `dir` has an ACL, inherited entries included.
#[cfg(target_os = "macos")]
fn has_acl(dir: &OwnedFd) -> io::Result<bool> {
    use std::ffi::{c_int, c_void};
    // `sys/acl.h`; the `libc` crate does not have these.
    const ACL_TYPE_EXTENDED: c_int = 0x100;
    unsafe extern "C" {
        fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
        fn acl_free(acl: *mut c_void) -> c_int;
    }
    // SAFETY: an open directory. The result is null or an ACL that is ours to free, once.
    let acl = unsafe { acl_get_fd_np(dir.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let e = io::Error::last_os_error();
        // No ACL, or a filesystem without ACLs.
        return match e.raw_os_error() {
            Some(libc::ENOENT | libc::ENOTSUP | libc::EOPNOTSUPP) => Ok(false),
            _ => Err(e),
        };
    }
    // SAFETY: as above.
    unsafe { acl_free(acl) };
    Ok(true)
}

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

fn c_string(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(io::Error::from)
}

fn fstat(dir: &OwnedFd) -> io::Result<libc::stat> {
    let mut st = std::mem::MaybeUninit::uninit();
    // SAFETY: an open descriptor and room for one `stat`.
    if unsafe { libc::fstat(dir.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: filled in by the successful call.
    Ok(unsafe { st.assume_init() })
}

/// The entry `name` of `dir` itself, not what a link points to.
fn fstatat(dir: &OwnedFd, name: &CStr) -> io::Result<libc::stat> {
    let mut st = std::mem::MaybeUninit::uninit();
    // SAFETY: an open directory, a NUL-terminated name and room for one `stat`.
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: filled in by the successful call.
    Ok(unsafe { st.assume_init() })
}

/// Open `name` in `dir`, never through a link. A new file gets mode 0600.
fn openat(dir: &OwnedFd, name: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: an open directory and a NUL-terminated name; the mode is read for `O_CREAT` only.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn readlinkat(dir: &OwnedFd, name: &CStr) -> io::Result<PathBuf> {
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: an open directory, a NUL-terminated name and `buf.len()` writable bytes.
    let n = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    buf.truncate(n);
    Ok(OsString::from_vec(buf).into())
}

#[cfg(test)]
mod tests {
    use super::*;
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
            // SAFETY: geteuid has no preconditions.
            let me = unsafe { libc::geteuid() };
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
        for socket in ["/run/daemon/s", "/link", "/run/../run/daemon/s"] {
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
        fn with_acl(dir: &Path, kind: &CStr) {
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
            let dir = c_string(dir.as_os_str()).unwrap();
            // SAFETY: NUL-terminated strings and `acl.len()` readable bytes.
            let rc = unsafe {
                libc::setxattr(
                    dir.as_ptr(),
                    kind.as_ptr(),
                    acl.as_ptr().cast(),
                    acl.len(),
                    0,
                )
            };
            assert_eq!(rc, 0, "setxattr: {}", io::Error::last_os_error());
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
