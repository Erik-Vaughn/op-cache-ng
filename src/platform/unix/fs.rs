//! Files on Unix: the directory the config is in, and for the daemon, a
//! directory no other user can use and the private files in it.

use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions, TryLockError};
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};

use super::{effective_uid, os};
use crate::platform::DirError;

/// The directory the config is in, or `None` when the user has no home
/// directory to keep one in.
pub fn config_dir() -> Option<PathBuf> {
    os::config_dir()
}

/// Create `dir`, and any missing parents, with mode 0700, then check that it's
/// private. A directory that's already there is checked as it is.
pub fn ensure_private_dir(dir: &Path) -> Result<(), DirError> {
    match DirBuilder::new().recursive(true).mode(0o700).create(dir) {
        Ok(()) => {}
        // Whatever is there is checked next.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(DirError::io(dir)(error)),
    }
    check_private_dir(dir)
}

/// Check that `dir` is a directory, not a symlink, that belongs to the current
/// user and gives no one else any permission. One that can't be read, for
/// example because it doesn't exist, is an `Io` error.
pub fn check_private_dir(dir: &Path) -> Result<(), DirError> {
    let meta = fs::symlink_metadata(dir).map_err(DirError::io(dir))?;
    let problem = dir_problem(
        meta.file_type().is_symlink(),
        meta.is_dir(),
        meta.uid(),
        meta.mode(),
        effective_uid(),
    );
    match problem {
        None => Ok(()),
        Some(reason) => Err(DirError::Insecure {
            dir: dir.to_path_buf(),
            reason,
        }),
    }
}

/// What makes a directory with these attributes unsafe, if anything.
fn dir_problem(
    is_symlink: bool,
    is_dir: bool,
    owner: u32,
    mode: u32,
    euid: u32,
) -> Option<&'static str> {
    if is_symlink {
        Some("it's a symlink")
    } else if !is_dir {
        Some("it isn't a directory")
    } else if owner != euid {
        Some("it belongs to another user")
    } else if mode & 0o077 != 0 {
        Some("other users have permissions on it")
    } else {
        None
    }
}

/// Give `new` the owner, group, ACL and permissions of `old`, which it's to
/// replace. `meta` is the metadata of `old`.
pub fn keep_access(new: &File, old: &File, meta: &Metadata) -> io::Result<()> {
    let new_meta = new.metadata()?;
    if (new_meta.uid(), new_meta.gid()) != (meta.uid(), meta.gid()) {
        fchown(new, Some(meta.uid()), Some(meta.gid())).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("can't keep its owner and group: {error}"),
            )
        })?;
    }
    keep_acl(new, old)?;
    new.set_permissions(Permissions::from_mode(meta.mode() & 0o777))
}

/// Whether `file` is a pipe or a device.
pub fn is_device(file: &File) -> bool {
    file.metadata().is_ok_and(|meta| !meta.is_file())
}

/// Nothing to check on Unix: replacing a file takes write access to its
/// folder, which making the temporary file there takes too.
pub fn check_replaceable(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Creating a file that's to replace another takes nothing special on Unix:
/// `keep_access` does all there is to do.
pub fn prepare_replacement(_options: &mut OpenOptions, _old: Option<&Metadata>) {}

/// Remove `file`, which is at `path`.
pub fn remove_open(_file: &File, path: &Path) -> io::Result<()> {
    fs::remove_file(path)
}

/// Give `new` the access ACL of `old`, or none if `old` has none.
fn keep_acl(new: &File, old: &File) -> io::Result<()> {
    let name = c"system.posix_acl_access".as_ptr();
    let done = |status: libc::c_int| match status {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    };
    // The largest value an attribute can have.
    let mut acl = vec![0_u8; 65536];
    // SAFETY: the file is open, `name` is NUL-terminated and `acl` is writable
    // for its length.
    let len = unsafe { libc::fgetxattr(old.as_raw_fd(), name, acl.as_mut_ptr().cast(), acl.len()) };
    let kept = match usize::try_from(len) {
        // SAFETY: as above, and `len` bytes of `acl` were filled in.
        Ok(len) => {
            done(unsafe { libc::fsetxattr(new.as_raw_fd(), name, acl.as_ptr().cast(), len, 0) })
        }
        Err(_) => match io::Error::last_os_error() {
            // SAFETY: the file is open and `name` is NUL-terminated.
            error if error.raw_os_error() == Some(libc::ENODATA) => {
                done(unsafe { libc::fremovexattr(new.as_raw_fd(), name) })
            }
            error => Err(error),
        },
    };
    match kept {
        // There's no ACL to remove, or the filesystem has none.
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENODATA | libc::ENOTSUP)) => Ok(()),
        kept => kept
            .map_err(|error| io::Error::new(error.kind(), format!("can't keep its ACL: {error}"))),
    }
}

/// A file only the current user can read or write, such as the pid file or
/// the log. Writes always go to the end, so after `truncate` they start at the
/// beginning instead of after a run of zero bytes.
#[derive(Debug)]
pub struct PrivateFile {
    file: File,
}

impl PrivateFile {
    /// Open `path`, creating it with mode 0600 if it's missing, and refusing a
    /// symlink. An existing file keeps its contents, so the caller can take the
    /// lock before emptying it, and gets mode 0600.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        // A file that was already there may have a looser mode.
        file.set_permissions(Permissions::from_mode(0o600))?;
        Ok(Self { file })
    }

    /// Take the file's exclusive lock without waiting. Returns `false` if
    /// another open of the file holds it. The lock is released when this is
    /// dropped or the process exits.
    pub fn try_lock(&self) -> io::Result<bool> {
        match self.file.try_lock() {
            Ok(()) => Ok(true),
            Err(TryLockError::WouldBlock) => Ok(false),
            Err(TryLockError::Error(error)) => Err(error),
        }
    }

    /// Empty the file.
    pub fn truncate(&self) -> io::Result<()> {
        self.file.set_len(0)
    }
}

impl Write for PrivateFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// The open file, so a launched process can write its output to the log.
impl AsFd for PrivateFile {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use super::{PrivateFile, check_private_dir, config_dir, dir_problem, ensure_private_dir};
    use crate::platform::tests::assert_refused;

    fn dir_with_mode(mode: u32) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(mode)).unwrap();
        dir
    }

    fn mode_of(path: &std::path::Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o777
    }

    #[test]
    fn config_dir_is_named_after_op_cache() {
        let dir = config_dir().unwrap();
        assert!(dir.is_absolute() && dir.ends_with("op-cache"), "{dir:?}");
    }

    #[test]
    fn directory_of_another_user_is_refused() {
        let problem = dir_problem(false, true, 0, 0o40700, 1000);
        assert_eq!(problem, Some("it belongs to another user"));
    }

    #[test]
    fn any_group_or_other_permission_is_refused() {
        for mode in [0o40750, 0o40710, 0o40701, 0o40770, 0o40707, 0o41777] {
            let problem = dir_problem(false, true, 1000, mode, 1000);
            assert_eq!(
                problem,
                Some("other users have permissions on it"),
                "mode {mode:o}"
            );
        }
    }

    #[test]
    fn owner_only_directory_is_accepted() {
        assert_eq!(dir_problem(false, true, 1000, 0o40700, 1000), None);
    }

    #[test]
    fn created_directories_have_mode_0700() {
        let temp = dir_with_mode(0o700);
        let parent = temp.path().join("a");
        let dir = parent.join("b");

        ensure_private_dir(&dir).unwrap();

        assert_eq!(mode_of(&parent), 0o700);
        assert_eq!(mode_of(&dir), 0o700);
    }

    #[test]
    fn existing_directory_open_to_the_group_is_refused() {
        let dir = dir_with_mode(0o750);
        assert_refused(
            ensure_private_dir(dir.path()),
            "other users have permissions on it",
        );
        // The directory is refused as it is, not tightened.
        assert_eq!(mode_of(dir.path()), 0o750);
    }

    #[test]
    fn symlink_to_a_private_directory_is_refused() {
        let real = dir_with_mode(0o700);
        let holder = dir_with_mode(0o700);
        let link = holder.path().join("link");
        symlink(real.path(), &link).unwrap();

        assert_refused(check_private_dir(&link), "it's a symlink");
        assert_refused(ensure_private_dir(&link), "it's a symlink");
    }

    #[test]
    fn new_file_has_mode_0600() {
        let dir = dir_with_mode(0o700);
        let path = dir.path().join("f");

        PrivateFile::open(&path).unwrap();

        assert_eq!(mode_of(&path), 0o600);
    }

    #[test]
    fn existing_file_gets_mode_0600() {
        let dir = dir_with_mode(0o700);
        let path = dir.path().join("f");
        fs::write(&path, "x").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();

        PrivateFile::open(&path).unwrap();

        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(fs::read_to_string(&path).unwrap(), "x");
    }

    /// Needs `setfacl` and `getfacl`, from the `acl` package.
    #[cfg(target_os = "linux")]
    #[test]
    fn replacement_has_the_old_acl_or_none() {
        use std::path::Path;
        use std::process::Command;

        use super::keep_access;

        let run = |program: &str, args: &[&str], path: &Path| {
            let output = Command::new(program).args(args).arg(path).output().unwrap();
            assert!(output.status.success(), "{output:?}");
            String::from_utf8(output.stdout).unwrap()
        };
        let acl = |path: &Path| run("getfacl", &["--omit-header", "--absolute-names"], path);
        let temp = dir_with_mode(0o700);
        let (plain, listed) = (temp.path().join("plain"), temp.path().join("listed"));
        for path in [&plain, &listed] {
            fs::write(path, "old").unwrap();
            fs::set_permissions(path, Permissions::from_mode(0o640)).unwrap();
        }
        run("setfacl", &["-m", "u:65534:rw,g::-"], &listed);
        // Files made from here on get an ACL from the folder.
        run("setfacl", &["-d", "-m", "u:65534:rw"], temp.path());

        for old_path in [&plain, &listed] {
            let new_path = old_path.with_extension("new");
            let new = fs::File::create_new(&new_path).unwrap();
            let old = fs::File::open(old_path).unwrap();

            keep_access(&new, &old, &old.metadata().unwrap()).unwrap();

            assert_eq!(acl(&new_path), acl(old_path));
        }
    }

    #[test]
    fn symlink_file_is_refused() {
        let dir = dir_with_mode(0o700);
        let target = dir.path().join("target");
        fs::write(&target, "keep").unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();

        assert!(PrivateFile::open(&link).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        assert_eq!(mode_of(&target), 0o644);
    }
}
