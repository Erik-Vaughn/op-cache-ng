//! Whether this process can open any process whatever its access list says.
//! The unit tests and `tests/cli.rs` both include this file.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{HANDLE, LUID};
use windows_sys::Win32::Security::{
    GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_DEBUG_NAME,
    SE_PRIVILEGE_ENABLED, TOKEN_PRIVILEGES, TOKEN_QUERY, TokenPrivileges,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Whether the debug privilege is enabled in this process's token. It lets the
/// process open any process or thread whatever its access list says, as on the
/// GitHub Actions Windows runners, so a test of an access list can't see it
/// work there.
pub fn debug_privilege_enabled() -> bool {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the pseudo handle is always valid, and `token` is writable.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    assert_ne!(opened, 0, "{}", io::Error::last_os_error());
    // SAFETY: OpenProcessToken succeeded, so `token` is a new handle that
    // nothing else owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };

    let mut debug = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: SE_DEBUG_NAME is NUL-terminated, and `debug` is writable.
    let found = unsafe { LookupPrivilegeValueW(ptr::null(), SE_DEBUG_NAME, &mut debug) };
    assert_ne!(found, 0, "{}", io::Error::last_os_error());

    let mut len = 0;
    // SAFETY: with no buffer, the call only writes the size it needs.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenPrivileges,
            ptr::null_mut(),
            0,
            &mut len,
        )
    };
    assert_ne!(len, 0, "{}", io::Error::last_os_error());
    // `u64` elements keep the buffer aligned for `TOKEN_PRIVILEGES`.
    let mut buffer = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: `buffer` is writable and holds at least `len` bytes.
    let result = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenPrivileges,
            buffer.as_mut_ptr().cast(),
            len,
            &mut len,
        )
    };
    assert_ne!(result, 0, "{}", io::Error::last_os_error());

    let privileges = buffer.as_ptr().cast::<TOKEN_PRIVILEGES>();
    // SAFETY: the call filled `buffer` with a `TOKEN_PRIVILEGES`, whose array
    // holds `PrivilegeCount` entries within the buffer.
    let list = unsafe {
        std::slice::from_raw_parts(
            ptr::addr_of!((*privileges).Privileges).cast::<LUID_AND_ATTRIBUTES>(),
            (*privileges).PrivilegeCount as usize,
        )
    };
    list.iter().any(|privilege| {
        privilege.Luid.LowPart == debug.LowPart
            && privilege.Luid.HighPart == debug.HighPart
            && privilege.Attributes & SE_PRIVILEGE_ENABLED != 0
    })
}
