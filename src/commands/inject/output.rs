//! The `--out-file` of `inject`, written so that a write that fails neither
//! destroys what was there nor leaves some of the secrets behind.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::process;

use crate::cli::FileMode;
use crate::commands::Error;
use crate::platform::fs::{
    check_replaceable, is_device, keep_access, prepare_replacement, remove_open,
};

/// How many names are tried for a temporary file before giving up.
const TEMP_ATTEMPTS: u32 = 100;

/// How many links are followed to where a new file would be made.
const MAX_LINKS: u32 = 40;

/// Fail if [`write`] is bound to: without `force`, when something is at
/// `path`, a symlink that leads nowhere included, and otherwise when `path` is
/// a folder or a file that can't be written to or replaced, or a temporary
/// file or a new one can't be made where it's needed. No file's contents
/// change. `write` can still fail after this passes.
pub fn check(path: &Path, force: bool) -> Result<(), Error> {
    if !force && (path.exists() || path.is_symlink()) {
        return Err(Error::OutputExists(path.to_owned()));
    }
    if names_a_descriptor(path) {
        return Ok(());
    }
    try_write(path).map_err(|error| Error::OutputFile {
        path: path.to_owned(),
        error,
    })
}

/// Try what writing `path` takes, as far as that can be done without changing
/// what's there.
fn try_write(path: &Path) -> io::Result<()> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => Err(io::ErrorKind::IsADirectory.into()),
        Ok(metadata) if metadata.is_file() => {
            OpenOptions::new().write(true).open(path)?;
            let target = fs::canonicalize(path)?;
            check_replaceable(&target)?;
            try_temp(&target, Some(&metadata)).map_err(temp_error)
        }
        // Opening a pipe waits for a reader, so it's left to `write`.
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => try_create(path),
        // Some Windows devices have no metadata but can be written to.
        Err(_) => OpenOptions::new().write(true).open(path).map(drop),
    }
}

/// Try to make a file where `path`, at which there's none, would have one.
fn try_create(path: &Path) -> io::Result<()> {
    // A link that leads nowhere has the file made where it points.
    let mut target = path.to_owned();
    for _ in 0..MAX_LINKS {
        let Ok(next) = fs::read_link(&target) else {
            break;
        };
        target = target.parent().unwrap_or(Path::new("")).join(next);
    }
    // A separator at the end names a folder. `parent` and `file_name` leave it
    // out, so a temporary file could be made all the same.
    let last = target.as_os_str().as_encoded_bytes().last();
    if last.is_some_and(|&byte| std::path::is_separator(byte.into())) {
        return Err(io::ErrorKind::IsADirectory.into());
    }
    let Some(parent) = target.parent() else {
        return Ok(());
    };
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    if !fs::metadata(parent)?.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    try_temp(&target, None)
}

/// Make a temporary file next to `target`, as [`create_temp`] does, and remove
/// it again. Asking for the folder's permissions wouldn't say as surely whether
/// a file can be made.
fn try_temp(target: &Path, old: Option<&Metadata>) -> io::Result<()> {
    let (temp, file) = create_temp(target, old)?;
    remove_open(&file, &temp)
}

/// Write the file at `path` with what `fill` puts in it.
///
/// Without `force` the file must be new, which is checked as it's created, so
/// a file made in the meantime isn't overwritten. A new file has permissions
/// `mode` on Unix, and is removed if it can't be written.
///
/// With `force`, a file that's there is replaced by one written next to it,
/// so it stays as it was unless the whole of the new one was written. The new
/// one keeps the old one's permissions, and a symlink to it stays a link.
/// Anything that isn't a file, such as a pipe or a device, is written to as
/// it is. On Windows, a device is written to without `force` too.
pub fn write(
    path: &Path,
    force: bool,
    mode: FileMode,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), Error> {
    let written = if !force {
        create(path, mode, false, fill)
    } else if names_a_descriptor(path) {
        overwrite(path, mode, fill)
    } else {
        // Opening it, without emptying it, refuses a file that can't be
        // written to, which a new file could otherwise take the place of.
        match OpenOptions::new().write(true).open(path) {
            Ok(file) => replace_contents(path, file, fill),
            Err(error) if error.kind() == io::ErrorKind::NotFound => create(path, mode, true, fill),
            Err(error) => Err(error),
        }
    };
    written.map_err(|error| {
        if !force && error.kind() == io::ErrorKind::AlreadyExists {
            Error::OutputExists(path.to_owned())
        } else {
            Error::OutputFile {
                path: path.to_owned(),
                error,
            }
        }
    })
}

/// A new file that's removed when this is dropped, unless it's kept. Its
/// options have to be set up by [`prepare_replacement`].
struct Unfinished<'a> {
    file: &'a mut File,
    /// Where it is, if that's known and it isn't kept.
    path: Option<&'a Path>,
}

impl Unfinished<'_> {
    fn keep(mut self) {
        self.path = None;
    }
}

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.path {
            // The error that stopped the write is the one to report.
            let _ = remove_open(self.file, path);
        }
    }
}

/// Options that open a file for writing, with `mode` if it's created.
fn options(mode: FileMode) -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode.0);
    #[cfg(not(unix))]
    let _ = mode;
    options
}

/// Write a file that isn't there yet, or a Windows device, which opens as if
/// it weren't there. With `follow`, `path` may be a symlink to where the file
/// is to be made.
fn create(
    path: &Path,
    mode: FileMode,
    follow: bool,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let mut options = options(mode);
    prepare_replacement(&mut options, None);
    if follow {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let mut file = match options.open(path) {
        // A Windows device may refuse the delete access this asks for.
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            open_device(path).ok_or(error)?
        }
        opened => opened?,
    };
    // It can't be removed if it isn't written, and has nothing to sync.
    if is_device(&file) {
        return fill(&mut file);
    }
    // What a link leads to is removed, not the link.
    let made = if follow {
        fs::canonicalize(path).ok()
    } else {
        Some(path.to_owned())
    };
    let unfinished = Unfinished {
        file: &mut file,
        path: made.as_deref(),
    };
    // Before the secrets are written, so none are if this fails.
    #[cfg(unix)]
    add_mode(unfinished.file, mode)?;
    fill(unfinished.file)?;
    unfinished.file.sync_all()?;
    unfinished.keep();
    Ok(())
}

/// Open the pipe or device at `path` for writing, or return `None` if there's
/// something else or nothing there, or it can't be opened.
fn open_device(path: &Path) -> Option<File> {
    let file = OpenOptions::new().write(true).open(path).ok()?;
    is_device(&file).then_some(file)
}

/// Give `file` the permissions in `mode` that the umask took from it.
#[cfg(unix)]
fn add_mode(file: &File, mode: FileMode) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    // Only if some are missing, as a filesystem without permissions of its
    // own may refuse the change.
    let current = file.metadata()?.permissions().mode() & 0o7777;
    if mode.0 & !current != 0 {
        file.set_permissions(fs::Permissions::from_mode(mode.0))?;
    }
    Ok(())
}

/// Replace what `path`, open as `file`, holds.
fn replace_contents(
    path: &Path,
    mut file: File,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    // A pipe or a device can't be replaced, and has nothing to sync.
    if is_device(&file) {
        return fill(&mut file);
    }
    let old = file.metadata()?;
    // The file a link leads to is the one replaced, so the link stays.
    let target = fs::canonicalize(path)?;
    // Before the temporary file is made, as it might not be removable either.
    check_replaceable(&target)?;
    let (temp, mut new) = create_temp(&target, Some(&old)).map_err(temp_error)?;
    let unfinished = Unfinished {
        file: &mut new,
        path: Some(&temp),
    };
    // Before the secrets are written, so they're never more exposed than in
    // the file they're going to.
    keep_access(unfinished.file, &file, &old)?;
    drop(file);
    fill(unfinished.file)?;
    unfinished.file.sync_all()?;
    unfinished.keep();
    drop(new);
    // It's closed, so it's removed by its path if it can't be moved. Its access
    // list allows that, as it's the old file's.
    fs::rename(&temp, &target).inspect_err(|_| {
        let _ = fs::remove_file(&temp);
    })
}

/// A new file next to `target`, which only the current user can read on Unix.
/// `old` is the metadata of the file it's to replace, if there is one.
fn create_temp(target: &Path, old: Option<&Metadata>) -> io::Result<(PathBuf, File)> {
    let mut attempt = 0;
    loop {
        let temp = target.with_file_name(format!(".op-cache-{}-{attempt}.tmp", process::id()));
        let mut options = options(FileMode(0o600));
        prepare_replacement(&mut options, old);
        match options.create_new(true).open(&temp) {
            Ok(file) => return Ok((temp, file)),
            Err(error)
                if error.kind() == io::ErrorKind::AlreadyExists && attempt < TEMP_ATTEMPTS =>
            {
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

/// `error` from [`create_temp`], saying what couldn't be done.
fn temp_error(error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("can't make a temporary file next to it: {error}"),
    )
}

/// Whether `path` stands for a file that's already open, such as
/// `/dev/stdout`. What it leads to is written to as it is, because whoever has
/// it open wouldn't see a file that took its place.
fn names_a_descriptor(path: &Path) -> bool {
    cfg!(unix)
        && [
            "/dev/stdin",
            "/dev/stdout",
            "/dev/stderr",
            "/dev/fd",
            "/proc",
        ]
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

/// Empty the file at `path` and write it in place.
fn overwrite(
    path: &Path,
    mode: FileMode,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let mut file = options(mode).create(true).truncate(true).open(path)?;
    fill(&mut file)?;
    if file.metadata()?.is_file() {
        file.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{self, Write};
    use std::path::Path;

    use super::write;
    use crate::cli::FileMode;
    use crate::commands::Error;

    const MODE: FileMode = FileMode(0o600);

    fn new_contents(file: &mut fs::File) -> io::Result<()> {
        file.write_all(b"new")
    }

    /// Write part of the output, then fail as a full disk would.
    fn failing(file: &mut fs::File) -> io::Result<()> {
        file.write_all(b"part")?;
        Err(io::Error::from(io::ErrorKind::StorageFull))
    }

    /// The names of what `dir` holds, in order.
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Run `icacls` on `target`.
    #[cfg(windows)]
    fn icacls(target: &Path, args: &[&str]) {
        let output = std::process::Command::new("icacls")
            .arg(target)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    /// Give the current user `rights` to `target`, and no one else any.
    #[cfg(windows)]
    fn allow_only(target: &Path, rights: &[&str]) {
        let user = format!(
            "{}\\{}",
            std::env::var("USERDOMAIN").unwrap(),
            std::env::var("USERNAME").unwrap()
        );
        let entries: Vec<String> = rights
            .iter()
            .map(|rights| format!("{user}:{rights}"))
            .collect();
        let mut args = vec!["/inheritance:r", "/grant:r"];
        args.extend(entries.iter().map(String::as_str));
        icacls(target, &args);
    }

    /// Make a folder in `parent` for `allow_only` to be used on.
    #[cfg(windows)]
    fn folder_in(parent: &Path) -> std::path::PathBuf {
        let dir = parent.join("folder");
        fs::create_dir(&dir).unwrap();
        // `/inheritance:r` keeps the entries a folder inherited if its access
        // list isn't marked as auto-inherited, as in the temporary folder of
        // GitHub's Windows runners. This marks it.
        icacls(&dir, &["/reset"]);
        dir
    }

    #[test]
    fn forced_write_replaces_a_file_and_leaves_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        fs::write(&path, "a longer old value").unwrap();

        write(&path, true, MODE, new_contents).unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
        assert_eq!(names(dir.path()), ["out"]);
    }

    #[test]
    fn failed_forced_write_keeps_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        fs::write(&path, "old").unwrap();

        let result = write(&path, true, MODE, failing);

        assert!(
            matches!(result, Err(Error::OutputFile { .. })),
            "{result:?}"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "old");
        assert_eq!(names(dir.path()), ["out"]);
    }

    #[test]
    fn failed_write_of_a_new_file_leaves_none() {
        for force in [false, true] {
            let dir = tempfile::tempdir().unwrap();

            let result = write(&dir.path().join("out"), force, MODE, failing);

            assert!(result.is_err(), "{result:?}");
            assert!(names(dir.path()).is_empty(), "force: {force}");
        }
    }

    #[test]
    fn unforced_write_keeps_a_file_that_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        fs::write(&path, "old").unwrap();

        let result = write(&path, false, MODE, new_contents);

        assert!(matches!(result, Err(Error::OutputExists(_))), "{result:?}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "old");
    }

    #[test]
    fn read_only_file_is_refused() {
        // Root can write to it anyway.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        fs::write(&path, "old").unwrap();
        let writable = fs::metadata(&path).unwrap().permissions();
        let mut read_only = writable.clone();
        read_only.set_readonly(true);
        fs::set_permissions(&path, read_only).unwrap();
        if fs::OpenOptions::new().write(true).open(&path).is_ok() {
            return;
        }

        let result = write(&path, true, MODE, new_contents);

        assert!(result.is_err(), "{result:?}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "old");
        assert_eq!(names(dir.path()), ["out"]);
        // Windows can't remove it otherwise.
        fs::set_permissions(&path, writable).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn replaced_file_keeps_its_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o664)).unwrap();

        write(&path, true, MODE, new_contents).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o664);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_stays_a_link_to_the_replaced_file() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let (target, link) = (dir.path().join("target"), dir.path().join("link"));
        symlink(&target, &link).unwrap();

        // First to make what the link leads to, then to replace it.
        assert!(write(&link, true, MODE, failing).is_err());
        assert_eq!(names(dir.path()), ["link"]);
        write(&link, true, MODE, new_contents).unwrap();
        fs::write(&target, "old").unwrap();
        write(&link, true, MODE, new_contents).unwrap();

        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(fs::read_to_string(&target).unwrap(), "new");
        assert_eq!(names(dir.path()), ["link", "target"]);
    }

    #[cfg(unix)]
    #[test]
    fn device_is_written_to_and_not_replaced() {
        use std::os::unix::fs::FileTypeExt;

        let path = Path::new("/dev/null");

        write(path, true, MODE, new_contents).unwrap();

        assert!(fs::metadata(path).unwrap().file_type().is_char_device());
    }

    /// Windows may refuse delete access to a device, or refuse to flush it.
    #[cfg(windows)]
    #[test]
    fn device_is_written_to_with_or_without_force() {
        let path = Path::new("NUL");
        for force in [false, true] {
            super::check(path, force).unwrap();
            write(path, force, MODE, |file| {
                // It isn't a file that's named `NUL`.
                assert!(super::is_device(file));
                new_contents(file)
            })
            .unwrap();
        }
    }

    /// A file the user can write but not delete, in a folder that doesn't let
    /// them delete what's in it, can't be replaced. No file with the new
    /// contents may be left behind.
    #[cfg(windows)]
    #[test]
    fn file_that_cant_be_deleted_leaves_no_temporary_file() {
        let temp = tempfile::tempdir().unwrap();
        let dir = folder_in(temp.path());
        let path = dir.join("out");
        fs::write(&path, "old").unwrap();

        // The folder gives no right to delete what's in it. New files get that
        // right from an entry they inherit, so only `out` can't be deleted.
        allow_only(&dir, &["(RX,W)", "(OI)(IO)F"]);
        allow_only(&path, &["(R,W)"]);

        let checked = super::check(&path, true);
        let written = write(&path, true, MODE, new_contents);
        let left = names(&dir);
        let contents = fs::read_to_string(&path);
        // So that the folder can be removed, whatever the test finds.
        icacls(&dir, &["/reset", "/T"]);

        for result in [checked, written] {
            assert!(result.is_err(), "{result:?}");
        }
        assert_eq!(contents.unwrap(), "old");
        assert_eq!(left, ["out"]);
    }

    /// A folder that lets the user make files but not delete them can be
    /// written to, and a write that fails leaves nothing behind.
    #[cfg(windows)]
    #[test]
    fn folder_that_allows_no_deleting_can_be_written_to() {
        let temp = tempfile::tempdir().unwrap();
        let dir = folder_in(temp.path());
        // Replacing a file takes the right to delete it, so this one gives it.
        let replaced = dir.join("replaced");
        fs::write(&replaced, "old").unwrap();
        allow_only(&replaced, &["F"]);
        allow_only(&dir, &["(RX,W)", "(OI)(IO)(R,W)"]);

        let mut problems = Vec::new();
        for (name, force) in [("unforced", false), ("forced", true), ("replaced", true)] {
            let path = dir.join(name);
            let before = names(&dir);
            let checked = super::check(&path, force);
            let failed = write(&path, force, MODE, failing);
            let left = names(&dir);
            let written = write(&path, force, MODE, new_contents);
            let contents = fs::read_to_string(&path);
            if checked.is_err()
                || failed.is_ok()
                || left != before
                || written.is_err()
                || !matches!(contents.as_deref(), Ok("new"))
            {
                problems.push(format!(
                    "{name}: checked {checked:?}, failed {failed:?}, left {left:?}, \
                     written {written:?}, contents {contents:?}"
                ));
            }
        }
        // This shows that the folder is as described.
        let removed = fs::remove_file(dir.join("unforced"));
        let left = names(&dir);
        // So that the folder can be removed, whatever the test finds.
        icacls(&dir, &["/reset", "/T"]);

        assert!(problems.is_empty(), "{problems:#?}");
        assert!(removed.is_err(), "the folder lets files be deleted");
        assert_eq!(left, ["forced", "replaced", "unforced"]);
    }

    #[cfg(windows)]
    #[test]
    fn replaced_file_keeps_its_access_list() {
        use std::process::Command;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        fs::write(&path, "old").unwrap();
        let icacls = |args: &[&str]| {
            let output = Command::new("icacls").arg(&path).args(args).output();
            let output = output.unwrap();
            assert!(output.status.success(), "{output:?}");
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        // This makes the entries the file inherited its own, where a new file
        // has inherited ones, which `icacls` marks with (I).
        icacls(&["/inheritance:d"]);
        let list = icacls(&[]);
        assert!(!list.contains("(I)"), "{list}");

        write(&path, true, MODE, new_contents).unwrap();

        assert_eq!(icacls(&[]), list);
    }

    #[cfg(windows)]
    #[test]
    fn replaced_file_stays_hidden_or_encrypted() {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_HIDDEN,
        };

        let mut attributes = vec![FILE_ATTRIBUTE_HIDDEN];
        // The first file a user encrypts leaves a certificate in their
        // profile, so this is only tried on GitHub's machines.
        if std::env::var_os("GITHUB_ACTIONS").is_some() {
            attributes.push(FILE_ATTRIBUTE_ENCRYPTED);
        }
        for attribute in attributes {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("out");
            let has_it = || fs::metadata(&path).unwrap().file_attributes() & attribute != 0;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .attributes(attribute)
                .open(&path)
                .unwrap();
            assert!(has_it(), "attribute {attribute:#x} before");

            write(&path, true, MODE, new_contents).unwrap();

            assert!(has_it(), "attribute {attribute:#x} after");
            assert_eq!(fs::read_to_string(&path).unwrap(), "new");
            assert_eq!(names(dir.path()), ["out"]);
        }
    }
}
