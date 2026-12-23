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
    GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
    OWNER_SECURITY_INFORMATION, SE_DACL_AUTO_INHERIT_REQ, SetKernelObjectSecurity,
    SetSecurityDescriptorControl,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, DELETE, FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_INFO_BY_HANDLE_CLASS, FILE_TYPE_DISK, FileDispositionInfo,
    FileDispositionInfoEx, GetFileType, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    LockFileEx, SetFileInformationByHandle, WRITE_DAC,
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

/// Whether `file` is a pipe or a device, whose metadata Windows may not give.
pub fn is_device(file: &File) -> bool {
    // SAFETY: the handle is open.
    unsafe { GetFileType(file.as_raw_handle()) != FILE_TYPE_DISK }
}

/// Fail if the file at `path` can't be replaced, which takes delete access to
/// it. The file that takes its place has the same access list, so without that
/// access it might not be possible to remove it if it can't be moved there.
pub fn check_replaceable(path: &Path) -> io::Result<()> {
    OpenOptions::new()
        .access_mode(DELETE)
        .open(path)
        .map(drop)
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("can't replace it, which takes delete access: {error}"),
            )
        })
}

/// Set `options` up to create a file that's to replace another, whose metadata
/// is `old`, or a new one if there's none: open so that `remove_open` can
/// remove it, and if it's to replace a file, so that `keep_access` can change
/// its access list, and hidden or encrypted if the old file is.
pub fn prepare_replacement(options: &mut OpenOptions, old: Option<&fs::Metadata>) {
    let mut access = GENERIC_WRITE | DELETE;
    if let Some(old) = old {
        access |= WRITE_DAC;
        // Encrypted from the start, so no secret reaches the disk unencrypted.
        let kept = FILE_ATTRIBUTE_ENCRYPTED | FILE_ATTRIBUTE_HIDDEN;
        options.attributes(old.file_attributes() & kept);
    }
    options.access_mode(access);
}

/// Remove `file`, which `prepare_replacement` set up the options for, once
/// it's closed. Removing it by its path would take delete access again, which
/// neither its access list nor its folder may give.
pub fn remove_open(file: &File, _path: &Path) -> io::Result<()> {
    // With these semantics the name is free as soon as `file` is closed, even
    // if another program, such as a virus scanner, has the file open too.
    let posix = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    // Some filesystems don't have them.
    let plain = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    set_info(file, FileDispositionInfoEx, &posix)
        .or_else(|_| set_info(file, FileDispositionInfo, &plain))
}

/// Set the information of `file` that `class` stands for, whose type is `T`.
fn set_info<T>(file: &File, class: FILE_INFO_BY_HANDLE_CLASS, info: &T) -> io::Result<()> {
    // SAFETY: the handle is open, and `info` is readable for its size.
    check(unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            class,
            ptr::from_ref(info).cast(),
            size_of::<T>() as u32,
        )
    })
}

/// Give `new` the access list of `old`, which it's to replace.
pub fn keep_access(new: &File, old: &File, _meta: &fs::Metadata) -> io::Result<()> {
    access_list(old)
        .and_then(|list| set_access_list(new, &list))
        .map_err(|error| {
            io::Error::new(error.kind(), format!("can't keep its access list: {error}"))
        })
}

/// A descriptor holding the access list of `file`.
fn access_list(file: &File) -> io::Result<SecurityDescriptor> {
    security_info(|descriptor| {
        // SAFETY: the handle is open and `descriptor` is writable.
        unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                descriptor,
            )
        }
    })
}

/// Give `file`, open with `WRITE_DAC` access, the access list in `list` as it
/// is, including which of its entries are inherited. `SetSecurityInfo` would
/// take the inherited entries from the folder instead, and a file that was
/// moved there may have had others.
fn set_access_list(file: &File, list: &SecurityDescriptor) -> io::Result<()> {
    // Without this, Windows drops the mark of a list that's set up to take
    // changes from its folder's.
    // SAFETY: the descriptor is valid while `list` is borrowed.
    check(unsafe {
        SetSecurityDescriptorControl(list.0, SE_DACL_AUTO_INHERIT_REQ, SE_DACL_AUTO_INHERIT_REQ)
    })?;
    // SAFETY: the handle is open, and the descriptor is valid as above.
    check(unsafe {
        SetKernelObjectSecurity(file.as_raw_handle(), DACL_SECURITY_INFORMATION, list.0)
    })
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
    use std::fs::{File, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::ptr;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
    use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;

    use super::{
        access_list, check_private_dir, config_dir, create_dir_with_sddl, grants_only, keep_access,
        prepare_replacement, set_access_list,
    };
    use crate::platform::tests::assert_refused;
    use crate::platform::windows::{SecurityDescriptor, check, current_user_sid, wide_until_nul};

    /// Create a folder that belongs to the current user and has the access
    /// list `dacl`, written in SDDL.
    fn create_dir_with_dacl(path: &Path, dacl: &str) {
        let sid = current_user_sid().unwrap();
        create_dir_with_sddl(path, &format!("O:{sid}D:{dacl}")).unwrap();
    }

    /// The access list of the file at `path`, written in SDDL.
    fn access_list_sddl(path: &Path) -> String {
        let list = access_list(&File::open(path).unwrap()).unwrap();
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: the descriptor is valid while `list` lives, and `text` is
        // writable.
        check(unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                list.0,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                ptr::null_mut(),
            )
        })
        .unwrap();
        // SAFETY: on success `text` is a NUL-terminated string. It is freed
        // once, after the copy.
        unsafe {
            let sddl = String::from_utf16(wide_until_nul(text));
            LocalFree(text.cast());
            sddl.unwrap()
        }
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
    fn replacement_has_exactly_the_old_access_list() {
        let temp = tempfile::tempdir().unwrap();
        let sid = current_user_sid().unwrap();
        let shared = temp.path().join("shared");
        create_dir_with_dacl(&shared, &format!("P(A;OICI;FA;;;{sid})(A;OICI;FR;;;BU)"));
        std::fs::write(shared.join("usual"), "old").unwrap();
        for (name, sddl) in [
            // Inherited entries other than the folder's, as a file moved from
            // another folder can have.
            ("foreign", format!("D:(A;ID;FA;;;{sid})")),
            ("marked", format!("D:AI(A;ID;FA;;;{sid})")),
            ("protected", format!("D:P(A;;FA;;;{sid})")),
            ("open", "D:NO_ACCESS_CONTROL".to_owned()),
        ] {
            std::fs::write(shared.join(name), "old").unwrap();
            let file = OpenOptions::new()
                .access_mode(WRITE_DAC)
                .open(shared.join(name))
                .unwrap();
            set_access_list(&file, &SecurityDescriptor::from_sddl(&sddl).unwrap()).unwrap();
        }
        // So the foreign list isn't what the folder would give the file.
        assert!(!grants_only(&shared.join("usual"), &sid).unwrap());
        assert!(grants_only(&shared.join("foreign"), &sid).unwrap());

        // ID marks an inherited entry, AI a list that's set up to take changes
        // from its folder's, and P one that takes none.
        for (name, start) in [
            ("usual", "D:(A;ID;"),
            ("foreign", "D:(A;ID;"),
            ("marked", "D:AI(A;ID;"),
            ("protected", "D:P(A;;"),
            ("open", "D:NO_ACCESS_CONTROL"),
        ] {
            let target = shared.join(name);
            let list = access_list_sddl(&target);
            assert!(list.starts_with(start), "{name}: {list}");
            let old = OpenOptions::new().write(true).open(&target).unwrap();
            let meta = old.metadata().unwrap();
            let path = shared.join("new.tmp");
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            prepare_replacement(&mut options, Some(&meta));
            let new = options.open(&path).unwrap();

            keep_access(&new, &old, &meta).unwrap();

            assert_eq!(access_list_sddl(&path), list, "{name}, before the move");
            drop((new, old));
            std::fs::rename(&path, &target).unwrap();
            assert_eq!(access_list_sddl(&target), list, "{name}, after the move");
        }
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
