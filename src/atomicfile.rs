//! The one writer for the daemon's small state files (Go's `atomicfile` package).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Write `bytes` to `path` so that a crash, a power loss or a full disk never leaves a cut or empty
/// file there (Go `atomicfile.WriteFile`).
///
/// The bytes go to a new file in the same directory and are synced to the disk, and only then does a
/// rename put that file in place of `path`. Without the sync the rename could reach the disk before
/// the bytes, and a power loss would leave an empty file. On an error the new file is removed and the
/// old one stays.
///
/// As in Go, the directory is not synced, so a power loss can undo renames that have returned. `path`
/// then holds the bytes of an earlier write, or is missing.
///
/// The mode comes from the umask, and a symlink at `path` is replaced and not followed. Go takes a
/// mode from the caller; here the state directory (`0700`) keeps other users out.
pub(crate) async fn write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_with(path, bytes, std::fs::File::sync_all).await
}

/// [`write()`] with the sync passed in, so that a test can see when it runs and make it fail.
async fn write_with(
    path: &Path,
    bytes: &[u8],
    sync: impl FnOnce(&std::fs::File) -> std::io::Result<()> + Send + 'static,
) -> std::io::Result<()> {
    // Two steps: a caller that gave up during the sync must not replace the file later on.
    prepare_with(path, bytes, sync).await?.commit().await
}

/// A write that is ready: the bytes are on the disk beside `path`, and only the rename is left. For
/// several files that belong together, because a full disk or a directory without write permission
/// fails here, before the first file has changed. Without [`commit`](Self::commit) nothing changes.
pub(crate) struct Prepared {
    staged: Staged,
    path: PathBuf,
}

impl Prepared {
    /// Put the new file in place of the old one.
    pub(crate) async fn commit(self) -> std::io::Result<()> {
        tokio::fs::rename(&self.staged.0, &self.path).await
    }
}

/// The first step of [`write()`].
pub(crate) async fn prepare(path: &Path, bytes: &[u8]) -> std::io::Result<Prepared> {
    prepare_with(path, bytes, std::fs::File::sync_all).await
}

async fn prepare_with(
    path: &Path,
    bytes: &[u8],
    sync: impl FnOnce(&std::fs::File) -> std::io::Result<()> + Send + 'static,
) -> std::io::Result<Prepared> {
    let target = path.to_path_buf();
    let bytes = bytes.to_vec();
    let staged = tokio::task::spawn_blocking(move || {
        let (staged, mut file) = create_beside(&target)?;
        file.write_all(&bytes)?;
        sync(&file)?;
        Ok::<_, std::io::Error>(staged)
    });
    let staged = staged.await.map_err(std::io::Error::other)??;
    let path = path.to_path_buf();
    Ok(Prepared { staged, path })
}

/// A new file that is removed when this value goes away. After the rename its name is free and there
/// is nothing to remove.
struct Staged(PathBuf);

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Create a new file in the directory of `path`. No two writes get the same one, so a write that was
/// given up cannot change the bytes of the next. A name that a crash left behind is skipped.
fn create_beside(path: &Path) -> std::io::Result<(Staged, std::fs::File)> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    loop {
        let mut tmp_name = name.to_os_string();
        tmp_name.push(format!(
            ".tmp.{}.{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let tmp = path.with_file_name(tmp_name);
        match std::fs::File::create_new(&tmp) {
            Ok(file) => return Ok((Staged(tmp), file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
}

/// Remove the temporary files that a crash left beside `path`. `is_temp` gets what a name has after
/// the name of `path`, and says whether the writer of `path` makes such names. Other files stay.
pub(crate) async fn remove_leftovers(path: &Path, is_temp: fn(&str) -> bool) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return Ok(());
    };
    let reading = || format!("reading {}", dir.display());
    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(reading),
    };
    while let Some(entry) = entries.next_entry().await.with_context(reading)? {
        let entry_name = entry.file_name();
        let suffix = entry_name.to_str().and_then(|n| n.strip_prefix(name));
        if !suffix.is_some_and(is_temp) {
            continue;
        }
        let temp = entry.path();
        match tokio::fs::remove_file(&temp).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("removing {}", temp.display())),
        }
    }
    Ok(())
}

/// Whether [`write()`] makes names that end in `suffix`: `.tmp.<pid>.<n>`, or `.tmp.<pid>` as in
/// older releases.
pub(crate) fn is_own_temp(suffix: &str) -> bool {
    let Some(rest) = suffix.strip_prefix(".tmp.") else {
        return false;
    };
    match rest.split_once('.') {
        Some((pid, n)) => is_number::<u32>(pid) && is_number::<u64>(n),
        None => is_number::<u32>(rest),
    }
}

/// Whether the engine's writer of the node key makes names that end in `suffix`: `.tmp<random>`.
pub(crate) fn is_engine_temp(suffix: &str) -> bool {
    suffix.strip_prefix(".tmp").is_some_and(is_number::<u32>)
}

/// Whether `s` is a `T` as `format!` writes it: no sign, no zero in front.
fn is_number<T: std::str::FromStr + ToString>(s: &str) -> bool {
    s.parse::<T>().is_ok_and(|n| n.to_string() == s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("tailnetd-atomicfile-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn the_new_bytes_are_synced_before_they_replace_the_old_file() {
        let dir = temp_dir("order");
        let path = dir.join("state.json");
        std::fs::write(&path, b"old").unwrap();
        let (seen_tx, seen) = std::sync::mpsc::channel();
        let (d, p) = (dir.clone(), path.clone());
        write_with(&path, b"new", move |file| {
            // Before the sync, the old file is still in place and the new one has all its bytes.
            assert_eq!(std::fs::read(&p).unwrap(), b"old");
            let staged = names(&d).into_iter().find(|n| n != "state.json").unwrap();
            assert_eq!(std::fs::read(d.join(staged)).unwrap(), b"new");
            seen_tx.send(()).unwrap();
            file.sync_all()
        })
        .await
        .unwrap();
        seen.try_recv().expect("the write must sync");
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(names(&dir), ["state.json"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_failed_step_keeps_the_old_file_and_leaves_nothing_behind() {
        let dir = temp_dir("fail");
        let path = dir.join("state.json");
        std::fs::write(&path, b"old").unwrap();
        // A full disk can show up as late as the sync.
        let err = write_with(&path, b"new", |_| {
            Err(std::io::ErrorKind::StorageFull.into())
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::StorageFull);
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert_eq!(names(&dir), ["state.json"]);

        // The rename fails: a file cannot replace a directory.
        let taken = dir.join("taken");
        std::fs::create_dir(&taken).unwrap();
        write(&taken, b"new").await.unwrap_err();
        assert_eq!(names(&dir), ["state.json", "taken"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_write_that_was_given_up_changes_nothing_later() {
        let dir = temp_dir("cancel");
        let path = dir.join("state.json");
        std::fs::write(&path, b"old").unwrap();
        let (in_sync, mut entered) = tokio::sync::mpsc::unbounded_channel();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let given_up = tokio::spawn({
            let path = path.clone();
            async move {
                write_with(&path, b"given up", move |_| {
                    in_sync.send(()).unwrap();
                    let _ = held.recv();
                    Ok(())
                })
                .await
            }
        });
        entered.recv().await.unwrap();
        given_up.abort();
        assert!(given_up.await.unwrap_err().is_cancelled());

        let d = dir.clone();
        write_with(&path, b"new", move |_| {
            assert_eq!(names(&d).len(), 3, "the old file and one file per write");
            drop(release);
            Ok(())
        })
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while names(&dir) != ["state.json"] {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the file of the given-up write must go away");
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_the_names_of_a_writer_are_leftovers() {
        let dir = temp_dir("names");
        let (staged, _file) = create_beside(&dir.join("prefs.json")).unwrap();
        let name = staged.0.file_name().unwrap().to_str().unwrap();
        assert!(is_own_temp(name.strip_prefix("prefs.json").unwrap()));
        drop(staged);
        std::fs::remove_dir_all(dir).unwrap();

        for own in [
            ".tmp.1.0",
            ".tmp.4294967295.18446744073709551615",
            ".tmp.77",
        ] {
            assert!(is_own_temp(own) && !is_engine_temp(own), "{own}");
        }
        for engine in [".tmp0", ".tmp4294967295"] {
            assert!(is_engine_temp(engine) && !is_own_temp(engine), "{engine}");
        }
        for other in [
            "",
            ".tmp",
            ".tmp.",
            ".tmp.backup",
            ".tmpbackup",
            ".tmp.1.",
            ".tmp..1",
            ".tmp.1.2.3",
            ".tmp.1.old",
            ".tmp.+1",
            ".tmp.01",
            ".tmp+1",
            ".tmp01",
            ".tmp4294967296",
            ".tmp.4294967296",
            ".tmp 1",
            ".bak.tmp.1",
        ] {
            assert!(!is_own_temp(other) && !is_engine_temp(other), "{other:?}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mode_follows_the_umask_and_a_symlink_is_replaced() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = temp_dir("mode");
        // What the umask of this process gives a plain new file.
        let plain = dir.join("plain");
        std::fs::write(&plain, b"").unwrap();
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, b"untouched").unwrap();
        let path = dir.join("state.json");
        symlink(&elsewhere, &path).unwrap();

        write(&path, b"new").await.unwrap();
        assert!(std::fs::symlink_metadata(&path).unwrap().is_file());
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"untouched");
        assert_eq!(mode(&path), mode(&plain));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
