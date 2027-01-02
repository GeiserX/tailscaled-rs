//! The system calls that need `unsafe` code, each behind a safe function.

use std::ffi::{CString, c_char, c_int};
use std::mem::MaybeUninit;

/// Take the default action of SIGPIPE, which ends the process. The Rust runtime ignores the signal
/// before `main`, and then `println!` panics when nobody reads the output any more.
/// [`crate::survive_sigpipe`] undoes this.
pub fn default_sigpipe() {
    // SAFETY: `SIG_DFL` installs no handler, so no code of ours runs in a signal context. The call
    // changes one setting of the process and may be made while other threads run.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

/// The effective user id of this process: the one that the kernel checks its access with.
pub fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

// No `use` of `fs` in this file: `tests/hostreap_touches_no_files.rs` says why.
pub(crate) type Access = rustix::fs::Access;

/// Whether this process may do `access` to `path`, asked for the effective user id: the answer of the
/// kernel, with group membership and ACLs in it. Nothing is opened or changed.
///
/// Do not replace this call of the C library with `rustix::fs::accessat`. Linux before 5.8 has no
/// `faccessat2`, and a seccomp filter can block it (`ENOSYS`). If the real and the effective id also
/// differ, `rustix` gives an error, and the daemon would refuse a key directory that it can use. glibc
/// works out the answer.
pub(crate) fn access_as_euid(path: &std::path::Path, access: Access) -> std::io::Result<()> {
    let path = CString::new(std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()))?;
    let mode = access.bits() as c_int;
    // SAFETY: `path` is a NUL-terminated string that outlives the call, which only reads it.
    match unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), mode, libc::AT_EACCESS) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// The start size of the buffer for an account record, and the largest one tried.
const RECORD_BUF: usize = 1024;
const MAX_RECORD_BUF: usize = 65_536;

/// Look a record up with `call`, one of the `get*_r` functions, and return what `read` takes from it.
/// `None` when there is no such record or the lookup fails.
///
/// The strings of a record lie in a buffer of the caller, which starts at `size` bytes and doubles
/// until they fit. These functions return the error and do not always set `errno`: macOS does not.
fn record<T, R>(
    mut size: usize,
    call: impl Fn(&mut MaybeUninit<T>, &mut [c_char], &mut *mut T) -> c_int,
    read: impl FnOnce(&T) -> Option<R>,
) -> Option<R> {
    loop {
        let mut buf: Vec<c_char> = vec![0; size];
        let mut record = MaybeUninit::uninit();
        let mut found = std::ptr::null_mut();
        match call(&mut record, &mut buf, &mut found) {
            0 if found.is_null() => return None,
            // SAFETY: a `get*_r` function that returns 0 and a record has filled in `record`. Its
            // strings lie in `buf`, which stays as it is until `read` is done.
            0 => return read(unsafe { record.assume_init_ref() }),
            libc::ERANGE if size < MAX_RECORD_BUF => size *= 2,
            _ => return None,
        }
    }
}

/// The uid of the user `name`.
pub(crate) fn lookup_uid_by_name(name: &str) -> Option<u32> {
    uid_by_name(name, RECORD_BUF)
}

fn uid_by_name(name: &str, size: usize) -> Option<u32> {
    let name = CString::new(name).ok()?;
    record(
        size,
        // SAFETY: a NUL-terminated name, `buf.len()` writable bytes and two valid out-pointers.
        |pwd, buf, found| unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                pwd.as_mut_ptr(),
                buf.as_mut_ptr(),
                buf.len(),
                found,
            )
        },
        |pwd: &libc::passwd| Some(pwd.pw_uid),
    )
}

/// The name and the main group of the user `uid`.
#[cfg(target_os = "macos")]
pub(crate) fn lookup_user_by_uid(uid: u32) -> Option<(CString, c_int)> {
    user_by_uid(uid, RECORD_BUF)
}

/// The name of the user `uid`.
pub(crate) fn user_name(uid: u32) -> Option<String> {
    let (name, _) = user_by_uid(uid, RECORD_BUF)?;
    name.into_string().ok()
}

fn user_by_uid(uid: u32, size: usize) -> Option<(CString, c_int)> {
    record(
        size,
        // SAFETY: `buf.len()` writable bytes and two valid out-pointers.
        |pwd, buf, found| unsafe {
            libc::getpwuid_r(uid, pwd.as_mut_ptr(), buf.as_mut_ptr(), buf.len(), found)
        },
        |pwd: &libc::passwd| {
            if pwd.pw_name.is_null() {
                return None;
            }
            // SAFETY: not null, and `getpwuid_r` made it point to a NUL-terminated string in the
            // buffer, which `record` keeps until this returns.
            let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }.to_owned();
            Some((name, pwd.pw_gid as c_int))
        },
    )
}

/// The gid of the group `name`.
#[cfg(target_os = "macos")]
pub(crate) fn lookup_gid_by_name(name: &str) -> Option<c_int> {
    gid_by_name(name, RECORD_BUF)
}

#[cfg(any(target_os = "macos", test))]
fn gid_by_name(name: &str, size: usize) -> Option<c_int> {
    let name = CString::new(name).ok()?;
    record(
        size,
        // SAFETY: a NUL-terminated name, `buf.len()` writable bytes and two valid out-pointers.
        |grp, buf, found| unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                grp.as_mut_ptr(),
                buf.as_mut_ptr(),
                buf.len(),
                found,
            )
        },
        |grp: &libc::group| Some(grp.gr_gid as c_int),
    )
}

/// Whether the open directory `dir` has an ACL, inherited entries included.
#[cfg(target_os = "macos")]
pub(crate) fn has_acl(dir: &std::os::fd::OwnedFd) -> std::io::Result<bool> {
    use std::ffi::c_void;
    use std::os::fd::AsRawFd as _;
    // `sys/acl.h`; neither `libc` nor `rustix` has these.
    const ACL_TYPE_EXTENDED: c_int = 0x100;
    // SAFETY: the signatures of `sys/acl.h`. An `acl_t` is a pointer and an `acl_type_t` an enum of
    // the size of an int.
    unsafe extern "C" {
        fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
        fn acl_free(acl: *mut c_void) -> c_int;
    }
    // SAFETY: the call takes no pointer, and `dir` is open.
    let acl = unsafe { acl_get_fd_np(dir.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let e = std::io::Error::last_os_error();
        // No ACL, or a filesystem without ACLs.
        return match e.raw_os_error() {
            Some(libc::ENOENT | libc::ENOTSUP | libc::EOPNOTSUPP) => Ok(false),
            _ => Err(e),
        };
    }
    // SAFETY: `acl` is not null, came from `acl_get_fd_np`, and is not used again.
    unsafe { acl_free(acl) };
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kernel gives a new file to the effective user, not to the real one.
    #[test]
    fn euid_is_the_owner_of_a_new_file() {
        let path = std::env::temp_dir().join(format!("tailnetd-euid-{}", std::process::id()));
        let file = std::fs::File::create(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let owner = std::os::unix::fs::MetadataExt::uid(&file.metadata().unwrap());
        assert_eq!(euid(), owner);
    }

    #[test]
    fn access_as_euid_gives_the_error_of_the_system() {
        use std::io::ErrorKind;
        use std::path::Path;
        let all = Access::READ_OK | Access::WRITE_OK | Access::EXEC_OK;
        assert!(access_as_euid(&std::env::temp_dir(), all).is_ok());
        let kind = |path: &str, access| {
            let path = Path::new(path);
            access_as_euid(path, access).unwrap_err().kind()
        };
        let read = Access::READ_OK;
        assert_eq!(kind("/nonexistent/dir", read), ErrorKind::NotFound);
        assert_eq!(kind("/tmp\0", read), ErrorKind::InvalidInput);
        assert!(access_as_euid(Path::new("/usr"), read | Access::EXEC_OK).is_ok());
        if euid() != 0 {
            // macOS keeps `/usr` on a read-only volume.
            let denied = kind("/usr", Access::WRITE_OK | Access::EXEC_OK);
            assert!(
                matches!(
                    denied,
                    ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
                ),
                "{denied:?}"
            );
        }
    }

    /// The largest record can be longer than the first buffer: a group lists all its members.
    #[test]
    fn a_lookup_grows_its_buffer_until_the_record_fits() {
        // The group with gid 0, which has members on macOS.
        let group = if cfg!(target_os = "macos") {
            "wheel"
        } else {
            "root"
        };
        for size in [1, 7, RECORD_BUF] {
            assert_eq!(uid_by_name("root", size), Some(0), "{size}");
            assert_eq!(user_by_uid(0, size), Some((c"root".into(), 0)), "{size}");
            assert_eq!(gid_by_name(group, size), Some(0), "{size}");
        }
    }

    #[test]
    fn a_lookup_ends_when_no_buffer_is_large_enough() {
        let sizes = std::cell::RefCell::new(Vec::new());
        let never_fits = record(
            RECORD_BUF,
            |_: &mut MaybeUninit<libc::passwd>, buf, _| {
                sizes.borrow_mut().push(buf.len());
                libc::ERANGE
            },
            |_| Some(()),
        );
        assert_eq!(never_fits, None);
        assert_eq!(
            sizes.into_inner(),
            [1024, 2048, 4096, 8192, 16_384, 32_768, 65_536]
        );
    }

    #[test]
    fn a_record_that_is_not_there_is_none() {
        assert_eq!(lookup_uid_by_name("definitely_no_such_user_998877"), None);
        assert_eq!(lookup_uid_by_name("bad\0name"), None);
        assert_eq!(user_by_uid(3_999_999_999, 1), None);
        assert_eq!(gid_by_name("definitely_no_such_group_998877", 1), None);
    }
}
