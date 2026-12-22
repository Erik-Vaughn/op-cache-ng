//! What the Windows parts of the platform module share: text for Windows
//! calls, the current user's known folders, the user a process runs as and
//! whether it's elevated, and security descriptors.

pub mod fs;
mod heap;
pub mod ipc;
pub mod process;

use std::ffi::{OsStr, OsString, c_void};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr;

use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_ELEVATION,
    TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Shell::{KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows_sys::core::{GUID, PWSTR};

/// `text` as the NUL-terminated UTF-16 that Windows calls take. Text holding a
/// NUL is refused, because Windows would silently stop reading at it.
fn wide(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut units: Vec<u16> = text.encode_wide().collect();
    if units.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "text contains a NUL character",
        ));
    }
    units.push(0);
    Ok(units)
}

/// Turn the result of a Windows call that returns zero on failure into the
/// thread's last OS error.
fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// The user a process runs as, and whether it runs elevated. Client and
/// daemon trust each other only when both match.
#[derive(Debug)]
struct Identity {
    sid: String,
    elevated: bool,
}

/// The identity of the current process.
fn current_identity() -> io::Result<Identity> {
    identity_of(current_process())
}

/// The identity of the process with the id `pid`.
fn process_identity(pid: u32) -> io::Result<Identity> {
    let process = open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid)?;
    identity_of(process.as_handle())
}

/// Open the process with the id `pid` with the given access rights.
fn open_process(access: u32, pid: u32) -> io::Result<OwnedHandle> {
    // SAFETY: OpenProcess takes only plain values.
    let process = unsafe { OpenProcess(access, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcess succeeded, so `process` is a new handle that nothing
    // else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(process) })
}

/// The identity of a process opened with limited query access.
fn identity_of(process: BorrowedHandle<'_>) -> io::Result<Identity> {
    let token = process_token(process)?;
    Ok(Identity {
        sid: token_user_sid(token.as_handle())?,
        elevated: token_elevated(token.as_handle())?,
    })
}

/// The SID of the user the current process runs as.
fn current_user_sid() -> io::Result<String> {
    token_user_sid(process_token(current_process())?.as_handle())
}

/// The current process, as a handle that needs no closing.
fn current_process() -> BorrowedHandle<'static> {
    // SAFETY: GetCurrentProcess returns a pseudo handle that is always valid
    // and that a borrowed handle may hold.
    unsafe { BorrowedHandle::borrow_raw(GetCurrentProcess()) }
}

/// The access token of a process opened with limited query access. The token
/// is opened with query access.
fn process_token(process: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the process handle is open while it's borrowed, and `token` is
    // writable.
    check(unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) })?;
    // SAFETY: OpenProcessToken succeeded, so `token` is a new handle that
    // nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// Whether an access token opened with query access is elevated.
fn token_elevated(token: BorrowedHandle<'_>) -> io::Result<bool> {
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len = 0;
    // SAFETY: the token is open while it's borrowed, `elevation` is writable,
    // and its size is passed.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            ptr::from_mut(&mut elevation).cast::<c_void>(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    })?;
    Ok(elevation.TokenIsElevated != 0)
}

/// The SID of the user in an access token opened with query access.
fn token_user_sid(token: BorrowedHandle<'_>) -> io::Result<String> {
    let token = token.as_raw_handle();
    let mut len = 0;
    // SAFETY: with no buffer, the call only writes the size it needs.
    unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut len) };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    // `u64` elements keep the buffer aligned for `TOKEN_USER`.
    let mut user = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: `user` is writable and holds at least `len` bytes.
    check(unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            user.as_mut_ptr().cast::<c_void>(),
            len,
            &mut len,
        )
    })?;
    // SAFETY: the call filled `user` with a `TOKEN_USER` whose SID points into
    // the same buffer, which is alive here.
    unsafe { sid_to_string((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
}

/// `sid` in its `S-1-5-...` form.
///
/// # Safety
///
/// `sid` must point to a valid SID.
unsafe fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: the caller guarantees `sid`, and `text` is writable.
    check(unsafe { ConvertSidToStringSidW(sid, &mut text) })?;
    // SAFETY: on success `text` is a NUL-terminated string. It is freed once,
    // after the copy.
    unsafe {
        let result = String::from_utf16(wide_until_nul(text));
        LocalFree(text.cast());
        result.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// The UTF-16 text at `text`, up to its terminating NUL.
///
/// # Safety
///
/// `text` must point to a NUL-terminated string that stays valid and
/// unchanged while the result is in use.
unsafe fn wide_until_nul<'a>(text: *const u16) -> &'a [u16] {
    // SAFETY: the caller guarantees that every unit up to the NUL is readable.
    unsafe {
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        std::slice::from_raw_parts(text, len)
    }
}

/// The path of the current user's known folder `id`, such as their local app
/// data folder.
fn known_folder(id: &GUID) -> io::Result<PathBuf> {
    let mut path: PWSTR = ptr::null_mut();
    // SAFETY: `id` points to a GUID, a null token means the current user, and
    // `path` is writable.
    let result = unsafe {
        SHGetKnownFolderPath(
            id,
            KF_FLAG_DEFAULT.cast_unsigned(),
            ptr::null_mut(),
            &mut path,
        )
    };
    // SAFETY: on success `path` is a NUL-terminated string. Whatever the
    // result, it's freed once, after the copy.
    let folder = unsafe {
        let folder = (result >= 0).then(|| OsString::from_wide(wide_until_nul(path)));
        CoTaskMemFree(path.cast());
        folder
    };
    folder
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::from_raw_os_error(result))
}

/// The SID of an object's owner. `get` calls `GetSecurityInfo` or
/// `GetNamedSecurityInfoW` asking for the owner only, passing it the two
/// out-pointers, and returns its result.
fn owner_sid(get: impl FnOnce(*mut PSID, *mut PSECURITY_DESCRIPTOR) -> u32) -> io::Result<String> {
    let mut owner: PSID = ptr::null_mut();
    // The owner points into the descriptor, which is freed after the copy.
    let _descriptor = security_info(|descriptor| get(&mut owner, descriptor))?;
    // SAFETY: on success `owner` points to a valid SID in the descriptor.
    unsafe { sid_to_string(owner) }
}

/// Read security information with `get`, which calls `GetSecurityInfo` or
/// `GetNamedSecurityInfoW`, passing it the out-pointer for the descriptor, and
/// returns its result. Return the descriptor that the call allocated. Pointers
/// that the call returns point into it.
fn security_info(
    get: impl FnOnce(*mut PSECURITY_DESCRIPTOR) -> u32,
) -> io::Result<SecurityDescriptor> {
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let status = get(&mut descriptor);
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    Ok(SecurityDescriptor(descriptor))
}

/// A security descriptor that Windows allocated, freed on drop.
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl = wide(OsStr::new(sddl))?;
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated and `descriptor` is writable.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        })?;
        Ok(Self(descriptor))
    }

    /// Attributes that create an object with this descriptor and a handle that
    /// child processes don't inherit. They are valid while `self` is.
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: Windows allocated the descriptor, `self` alone owns it, and
        // it's freed once.
        unsafe { LocalFree(self.0) };
    }
}
