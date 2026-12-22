//! Files on Windows: the folder the config is in, and for the daemon, a folder
//! only the current user can use and the files in it, which take their access
//! list from it.

use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle};
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, GENERIC_WRITE};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, ReplaceFileW, WRITE_DAC,
};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::UI::Shell::FOLDERID_RoamingAppData;

use super::{
    SecurityDescriptor, check, current_user_sid, known_folder, owner_sid, security_info,
    sid_to_string, wide,
};
use crate::platform::DirError;

/// The folder the config is in: `op-cache\config` in the current user's
/// roaming app data folder, or `None` when Windows can't say where that is.
pub fn config_dir() -> Option<PathBuf> {
    let app_data = known_folder(&FOLDERID_RoamingAppData).ok()?;
    Some(app_data.join("op-cache").join("config"))
}

/// Who may have access to the private folder besides the current user: SYSTEM
/// and Administrators, which can take access to any file anyway, and CREATOR
/// OWNER and OWNER RIGHTS, which stand for whoever creates or owns a file.
const TRUSTED_SIDS: [&str; 4] = ["S-1-5-18", "S-1-5-32-544", "S-1-3-0", "S-1-3-4"];

/// Create `dir`, giving the current user alone access to it and to what's
/// created in it, then check that it's private. Any missing parents are
/// created with the access they inherit, not made private. A folder that's
/// already there is checked as it is.
pub fn ensure_private_dir(dir: &Path) -> Result<(), DirError> {
    create_private_dir(dir).map_err(DirError::io(dir))?;
    check_private_dir(dir)
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    let sid = current_user_sid()?;
    match create_dir_with_sddl(dir, &format!("O:{sid}D:P(A;OICI;FA;;;{sid})")) {
        // Whatever is there is checked next.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        result => result,
    }
}

/// Create the folder `path` with the security descriptor written in SDDL as
/// `sddl`.
fn create_dir_with_sddl(path: &Path, sddl: &str) -> io::Result<()> {
    let descriptor = SecurityDescriptor::from_sddl(sddl)?;
    let attributes = descriptor.attributes();
    let path = wide(path.as_os_str())?;
    // SAFETY: `path` is NUL-terminated, and `attributes` and the descriptor it
    // points to live for the call.
    check(unsafe { CreateDirectoryW(path.as_ptr(), &attributes) })
}

/// Check that `dir` is a folder, not a link or junction, that belongs to the
/// current user and gives access to no one but that user and `TRUSTED_SIDS`.
/// One that can't be read, for example because it doesn't exist, is an `Io`
/// error.
pub fn check_private_dir(dir: &Path) -> Result<(), DirError> {
    let meta = fs::symlink_metadata(dir).map_err(DirError::io(dir))?;
    let user = current_user_sid().map_err(DirError::io(dir))?;
    match dir_problem(dir, &meta, &user) {
        None => Ok(()),
        Some(reason) => Err(DirError::Insecure {
            dir: dir.to_path_buf(),
            reason,
        }),
    }
}

/// What makes `dir`, whose metadata is `meta`, unsafe for `user`, if anything.
fn dir_problem(dir: &Path, meta: &fs::Metadata, user: &str) -> Option<&'static str> {
    if is_reparse_point(meta) {
        return Some("it's a link or junction");
    }
    if !meta.is_dir() {
        return Some("it isn't a directory");
    }
    match path_owner(dir) {
        Ok(owner) if owner == user => {}
        Ok(_) => return Some("it belongs to another user"),
        Err(_) => return Some("its owner couldn't be read"),
    }
    match grants_only(dir, user) {
        Ok(true) => None,
        Ok(false) => Some("it gives other users access"),
        Err(_) => Some("its access list couldn't be read"),
    }
}

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn path_owner(path: &Path) -> io::Result<String> {
    let path = wide(path.as_os_str())?;
    owner_sid(|owner, descriptor| {
        // SAFETY: `path` is NUL-terminated and the out-pointers are writable.
        unsafe {
            GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                owner,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                descriptor,
            )
        }
    })
}

/// Whether the access list of `path` grants access to `user` and
/// `TRUSTED_SIDS` only. Entries that deny access are ignored, and any other
/// kind of entry counts as granting access to someone else.
fn grants_only(path: &Path, user: &str) -> io::Result<bool> {
    let path = wide(path.as_os_str())?;
    let mut dacl: *mut ACL = ptr::null_mut();
    // `dacl` points into the descriptor, so it's kept until this returns.
    let _descriptor = security_info(|descriptor| {
        // SAFETY: `path` is NUL-terminated and the out-pointers are writable.
        unsafe {
            GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                descriptor,
            )
        }
    })?;

    // Without an access list, everyone has full access.
    if dacl.is_null() {
        return Ok(false);
    }
    // SAFETY: a non-null `dacl` is a valid access list.
    let count = unsafe { (*dacl).AceCount };
    for index in 0..u32::from(count) {
        let mut ace: *mut c_void = ptr::null_mut();
        // SAFETY: `dacl` is valid and `ace` is writable.
        check(unsafe { GetAce(dacl, index, &mut ace) })?;
        // SAFETY: every entry starts with a header.
        let kind = u32::from(unsafe { (*ace.cast::<ACE_HEADER>()).AceType });
        if kind == ACCESS_DENIED_ACE_TYPE {
            continue;
        }
        if kind != ACCESS_ALLOWED_ACE_TYPE {
            return Ok(false);
        }
        // SAFETY: an entry of this type is an `ACCESS_ALLOWED_ACE`, whose SID
        // starts at `SidStart`.
        let sid = unsafe {
            let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
            sid_to_string((&raw mut (*allowed).SidStart).cast())?
        };
        if sid != user && !TRUSTED_SIDS.contains(&sid.as_str()) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Let `keep_access` change the access list of a file opened with `options`.
pub fn allow_keep_access(options: &mut OpenOptions) {
    options.access_mode(GENERIC_WRITE | WRITE_DAC);
}

/// Give `new` the access list of `old`, which it's to replace. `replace` does
/// so too, but only once `new` has been written.
pub fn keep_access(new: &File, old: &File, _meta: &fs::Metadata) -> io::Result<()> {
    let failed = |error: io::Error| {
        io::Error::new(error.kind(), format!("can't keep its access list: {error}"))
    };
    let mut dacl: *mut ACL = ptr::null_mut();
    // `dacl` points into the descriptor, so it's kept until this returns.
    let _descriptor = security_info(|descriptor| {
        // SAFETY: the handle is open and the out-pointers are writable.
        unsafe {
            GetSecurityInfo(
                old.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                descriptor,
            )
        }
    })
    .map_err(failed)?;
    // Without an access list everyone has full access, so there's nothing to
    // restrict.
    if dacl.is_null() {
        return Ok(());
    }
    // SAFETY: the handle is open, and `dacl` is valid while `_descriptor` lives.
    let status = unsafe {
        SetSecurityInfo(
            new.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(failed(io::Error::from_raw_os_error(status.cast_signed())))
    }
}

/// Move the closed file at `new` to `target`, in place of the file there,
/// whose access list and attributes it takes. When that works but the copy of
/// the old file can't be removed, returns the copy's path and why.
pub fn replace(new: &Path, target: &Path) -> io::Result<Option<(PathBuf, io::Error)>> {
    // Without a backup, a failure partway can leave no file at `target`.
    let backup = new.with_extension("old");
    let [wide_target, wide_new, wide_backup] = [target, new, &backup].map(|p| wide(p.as_os_str()));
    let (wide_target, wide_new, wide_backup) = (wide_target?, wide_new?, wide_backup?);
    // SAFETY: the paths are NUL-terminated, and the reserved pointers null.
    let replaced = check(unsafe {
        ReplaceFileW(
            wide_target.as_ptr(),
            wide_new.as_ptr(),
            wide_backup.as_ptr(),
            0,
            ptr::null(),
            ptr::null(),
        )
    });
    match replaced {
        // The old contents, which there's no more use for.
        Ok(()) => Ok(fs::remove_file(&backup).err().map(|error| (backup, error))),
        // The old file may have been left under the backup's name.
        Err(error) if !target.exists() && backup.exists() => match fs::rename(&backup, target) {
            Ok(()) => Err(error),
            Err(restore) => Err(io::Error::new(
                error.kind(),
                format!(
                    "{error}; its old contents are in {}, which couldn't be moved back: {restore}",
                    backup.display()
                ),
            )),
        },
        Err(error) => Err(error),
    }
}

/// A file in the private folder, such as the pid file or the log. Writes always
/// go to the end, so after `truncate` they start at the beginning instead of
/// after a run of zero bytes.
#[derive(Debug)]
pub struct PrivateFile {
    file: File,
    path: PathBuf,
}

impl PrivateFile {
    /// Open `path`, creating it if it's missing, and refusing a link. A new
    /// file takes its access list from the private folder. An existing file
    /// keeps its contents, so the caller can take the lock before emptying it.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            // `LockFileEx` needs read or write access, and append access isn't
            // write access.
            .read(true)
            .append(true)
            .create(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        if is_reparse_point(&file.metadata()?) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to open a link",
            ));
        }
        Ok(Self {
            file,
            path: path.to_path_buf(),
        })
    }

    /// Take the file's exclusive lock without waiting. Returns `false` if
    /// another open of the file holds it. The lock is released when this is
    /// dropped or the process exits.
    pub fn try_lock(&self) -> io::Result<bool> {
        let mut overlapped = OVERLAPPED::default();
        // Other handles can't read locked bytes, so the lock covers one byte
        // far past the end, and the pid stays readable.
        overlapped.Anonymous.Anonymous.OffsetHigh = 0x7fff_ffff;
        // SAFETY: the handle is open while `self` is borrowed, and
        // `overlapped` lives for the call, which completes before returning.
        if unsafe {
            LockFileEx(
                self.file.as_raw_handle(),
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut overlapped,
            )
        } != 0
        {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_LOCK_VIOLATION.cast_signed()) {
            Ok(false)
        } else {
            Err(error)
        }
    }

    /// Empty the file. A handle that appends can't change the file's length,
    /// so this opens a second one.
    pub fn truncate(&self) -> io::Result<()> {
        OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&self.path)?
            .set_len(0)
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
impl AsHandle for PrivateFile {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.file.as_handle()
    }
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs::OpenOptions;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use super::{
        allow_keep_access, check_private_dir, config_dir, create_dir_with_sddl, grants_only,
        keep_access, replace,
    };
    use crate::platform::tests::assert_refused;
    use crate::platform::windows::current_user_sid;

    /// Create a folder that belongs to the current user and has the access
    /// list `dacl`, written in SDDL.
    fn create_dir_with_dacl(path: &Path, dacl: &str) {
        let sid = current_user_sid().unwrap();
        create_dir_with_sddl(path, &format!("O:{sid}D:{dacl}")).unwrap();
    }

    #[test]
    fn directory_open_to_other_users_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let shared = temp.path().join("shared");
        let sid = current_user_sid().unwrap();
        // BU is the Users group.
        create_dir_with_dacl(&shared, &format!("P(A;OICI;FA;;;{sid})(A;OICI;FR;;;BU)"));

        assert_refused(check_private_dir(&shared), "it gives other users access");
    }

    #[test]
    fn directory_without_an_access_list_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let open = temp.path().join("open");
        create_dir_with_dacl(&open, "NO_ACCESS_CONTROL");

        assert_refused(check_private_dir(&open), "it gives other users access");
    }

    #[test]
    fn directory_shared_with_system_and_administrators_is_accepted() {
        let temp = tempfile::tempdir().unwrap();
        let usual = temp.path().join("usual");
        let sid = current_user_sid().unwrap();
        // What a folder made under `%LOCALAPPDATA%` usually inherits: SY is
        // SYSTEM and BA is Administrators.
        create_dir_with_dacl(
            &usual,
            &format!("P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
        );

        check_private_dir(&usual).unwrap();
    }

    #[test]
    fn config_dir_is_in_roaming_app_data() {
        let roaming = PathBuf::from(env::var_os("APPDATA").unwrap());
        assert_eq!(config_dir().unwrap(), roaming.join(r"op-cache\config"));
    }

    #[test]
    fn junction_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        let link = temp.path().join("link");
        std::fs::create_dir(&target).unwrap();
        // Unlike a symlink, a junction needs no privilege to create.
        let output = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");

        assert_refused(check_private_dir(&link), "it's a link or junction");
    }

    #[test]
    fn replacement_has_the_old_access_list_before_it_is_written() {
        let temp = tempfile::tempdir().unwrap();
        let sid = current_user_sid().unwrap();
        let (private, shared) = (temp.path().join("private"), temp.path().join("shared"));
        create_dir_with_dacl(&private, &format!("P(A;OICI;FA;;;{sid})"));
        create_dir_with_dacl(&shared, &format!("P(A;OICI;FA;;;{sid})(A;OICI;FR;;;BU)"));
        // A file moved into a folder keeps the access list it had.
        let target = shared.join("out");
        std::fs::write(private.join("out"), "old").unwrap();
        std::fs::rename(private.join("out"), &target).unwrap();
        let old = OpenOptions::new().write(true).open(&target).unwrap();
        let path = shared.join("new.tmp");
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        allow_keep_access(&mut options);
        let new = options.open(&path).unwrap();
        assert!(!grants_only(&path, &sid).unwrap());

        keep_access(&new, &old, &old.metadata().unwrap()).unwrap();

        assert!(grants_only(&path, &sid).unwrap());
        drop((new, old));
        replace(&path, &target).unwrap();
        assert!(
            grants_only(&target, &sid).unwrap(),
            "{}",
            String::from_utf8_lossy(&Command::new("icacls").arg(&target).output().unwrap().stdout)
        );
    }

    #[test]
    fn directory_of_another_user_is_refused() {
        // The Windows folder belongs to TrustedInstaller.
        let windows = std::env::var_os("SystemRoot").unwrap();
        assert_refused(
            check_private_dir(Path::new(&windows)),
            "it belongs to another user",
        );
    }
}
