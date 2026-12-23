//! Starting and hardening the daemon on Windows, waiting for the request to
//! stop it, and running commands.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::marker::PhantomData;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command, ExitStatus};
use std::ptr;

use tokio::signal::windows::{CtrlC, CtrlClose, ctrl_c, ctrl_close};
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_SUCCESS, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{SE_KERNEL_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows_sys::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentThread,
    GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
    THREAD_QUERY_LIMITED_INFORMATION, THREAD_SYNCHRONIZE, UpdateProcThreadAttribute,
    WaitForSingleObject,
};
use windows_sys::core::BOOL;

use super::fs::PrivateFile;
use super::{SecurityDescriptor, check, current_process, current_user_sid, wide};
use crate::platform::Detached;

/// What other processes of the same user may do with the daemon's process:
/// see who it runs as, wait for it to exit, and end it. Reading or writing its
/// memory, starting threads in it and debugging it are left out.
const USER_PROCESS_ACCESS: u32 =
    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE;

/// What other processes of the same user may do with the daemon's main
/// thread: query it and wait for it. Suspending it or changing what it runs
/// are left out.
const USER_THREAD_ACCESS: u32 = THREAD_QUERY_LIMITED_INFORMATION | THREAD_SYNCHRONIZE;

/// A security descriptor whose access list gives the current user only
/// `rights`. OWNER RIGHTS gets the same, which takes away the owner's implicit
/// right to change the list, so no process of the user can widen it later.
fn access_list(rights: u32) -> io::Result<SecurityDescriptor> {
    let sid = current_user_sid()?;
    SecurityDescriptor::from_sddl(&format!("D:P(A;;{rights:#x};;;{sid})(A;;{rights:#x};;;OW)"))
}

/// Start `program` with `args` to run the daemon. It gets exactly the
/// variables in `env`, starts in `dir`, reads nothing, and writes its output
/// and errors to `log`. Of this process's open handles, only those reach it.
///
/// The daemon starts detached, with no console, in a process group of its
/// own, and with the narrow access lists above on its process and main
/// thread.
pub fn launch(
    program: &Path,
    args: &[&OsStr],
    env: &[(OsString, OsString)],
    dir: &Path,
    log: &PrivateFile,
) -> io::Result<Launched> {
    let application = wide(program.as_os_str())?;
    let mut line = command_line(program.as_os_str(), args)?;
    let environment = environment_block(env)?;
    let dir = wide(dir.as_os_str())?;

    // Only inheritable handles can be passed on, so these are inheritable
    // copies. A process another thread started at the same moment with
    // inheritance on could get them too, but the client starts no other.
    let null = File::open("NUL")?;
    let input = inheritable(null.as_handle())?;
    let output = inheritable(log.as_handle())?;
    let handles = [input.as_raw_handle(), output.as_raw_handle()];
    // The list limits inheritance to these two, whatever else is inheritable.
    let mut attributes = AttributeList::inherit_only(&handles)?;
    let startup = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOEXW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: handles[0],
            hStdOutput: handles[1],
            hStdError: handles[1],
            ..Default::default()
        },
        lpAttributeList: attributes.as_mut_ptr(),
    };

    let process_access = access_list(USER_PROCESS_ACCESS)?;
    let thread_access = access_list(USER_THREAD_ACCESS)?;
    let process_attributes = process_access.attributes();
    let thread_attributes = thread_access.attributes();
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: the strings are NUL-terminated and the command line writable,
    // the environment block is double-NUL-terminated UTF-16 as the flag says,
    // the attributes and the descriptors they point to are alive, `startup`
    // is a full `STARTUPINFOEXW` as the flag says, its handles and attribute
    // list are alive, and `info` is writable.
    check(unsafe {
        CreateProcessW(
            application.as_ptr(),
            line.as_mut_ptr(),
            &process_attributes,
            &thread_attributes,
            1,
            DETACHED_PROCESS
                | CREATE_NEW_PROCESS_GROUP
                | CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            dir.as_ptr(),
            ptr::from_ref(&startup).cast::<STARTUPINFOW>(),
            &mut info,
        )
    })?;
    // SAFETY: CreateProcessW succeeded, so both are new handles that nothing
    // else owns.
    let (process, _thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(info.hProcess),
            OwnedHandle::from_raw_handle(info.hThread),
        )
    };
    Ok(Launched { process })
}

/// An inheritable copy of `handle`, with the same access.
fn inheritable(handle: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let process = current_process().as_raw_handle();
    let mut copy: HANDLE = ptr::null_mut();
    // SAFETY: both process handles are the current process, `handle` is open
    // while it's borrowed, and `copy` is writable.
    check(unsafe {
        DuplicateHandle(
            process,
            handle.as_raw_handle(),
            process,
            &mut copy,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    })?;
    // SAFETY: DuplicateHandle succeeded, so `copy` is a new handle that
    // nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(copy) })
}

/// A list of attributes for `CreateProcessW` that limits which handles the
/// new process inherits. It points to the handles, so they must outlive it.
struct AttributeList<'a> {
    /// `usize` elements keep the list aligned for the pointers it holds.
    buffer: Vec<usize>,
    handles: PhantomData<&'a [HANDLE]>,
}

impl<'a> AttributeList<'a> {
    fn inherit_only(handles: &'a [HANDLE]) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: with no list, the call only writes the size it needs.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: `buffer` is writable and holds at least `size` bytes.
        check(unsafe {
            InitializeProcThreadAttributeList(buffer.as_mut_ptr().cast(), 1, 0, &mut size)
        })?;
        // From here, dropping the list deletes it. Moving the buffer doesn't
        // move what it holds.
        let mut list = Self {
            buffer,
            handles: PhantomData,
        };
        // SAFETY: the list is initialized, and `handles` outlives it, as its
        // lifetime ensures.
        check(unsafe {
            UpdateProcThreadAttribute(
                list.as_mut_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast(),
                size_of_val(handles),
                ptr::null_mut(),
                ptr::null(),
            )
        })?;
        Ok(list)
    }

    fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buffer.as_mut_ptr().cast()
    }
}

impl Drop for AttributeList<'_> {
    fn drop(&mut self) {
        // SAFETY: the list was initialized and is deleted once.
        unsafe { DeleteProcThreadAttributeList(self.as_mut_ptr()) };
    }
}

/// A command line that the program's argument parsing, and Rust's, turns back
/// into `program` and `args`. The program is always quoted, and can't hold a
/// quote. An argument is quoted if it's empty or holds a space or tab, and
/// backslashes are doubled only where they come before a quote.
fn command_line(program: &OsStr, args: &[&OsStr]) -> io::Result<Vec<u16>> {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;

    let program: Vec<u16> = program.encode_wide().collect();
    if program.contains(&QUOTE) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the program's path contains a quote",
        ));
    }
    let mut line = vec![QUOTE];
    line.extend(program);
    line.push(QUOTE);
    for arg in args {
        line.push(u16::from(b' '));
        let quote = arg.is_empty()
            || arg
                .as_encoded_bytes()
                .iter()
                .any(|byte| matches!(byte, b' ' | b'\t'));
        if quote {
            line.push(QUOTE);
        }
        let mut backslashes = 0;
        for unit in arg.encode_wide() {
            if unit == BACKSLASH {
                backslashes += 1;
            } else {
                if unit == QUOTE {
                    // With the one added for the quote itself, 2n + 1.
                    line.extend(std::iter::repeat_n(BACKSLASH, backslashes + 1));
                }
                backslashes = 0;
            }
            line.push(unit);
        }
        if quote {
            // 2n before the closing quote, so none of them escapes it.
            line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
            line.push(QUOTE);
        }
    }
    if line.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the command line contains a NUL character",
        ));
    }
    line.push(0);
    Ok(line)
}

/// `env` as the block of `name=value` strings that `CreateProcessW` takes,
/// sorted by name without regard to case as Windows expects. Errors name the
/// variable but never show its value, which may be a secret.
fn environment_block(env: &[(OsString, OsString)]) -> io::Result<Vec<u16>> {
    let mut sorted: Vec<&(OsString, OsString)> = env.iter().collect();
    sorted.sort_by_cached_key(|(name, _)| name.to_string_lossy().to_uppercase());
    let mut block = Vec::new();
    for (name, value) in sorted {
        let invalid = |problem: &str| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the environment variable {name:?} {problem}"),
            )
        };
        let name_units: Vec<u16> = name.encode_wide().collect();
        // A leading `=` is allowed, for the variables that hold the working
        // directory of each drive, such as `=C:`.
        match name_units.split_first() {
            None => return Err(invalid("has an empty name")),
            Some((_, rest)) if rest.contains(&u16::from(b'=')) => {
                return Err(invalid("has an '=' in its name"));
            }
            _ => {}
        }
        if name_units.contains(&0) {
            return Err(invalid("has a NUL character in its name"));
        }
        let value_units: Vec<u16> = value.encode_wide().collect();
        if value_units.contains(&0) {
            return Err(invalid("has a NUL character in its value"));
        }
        block.extend(name_units);
        block.push(u16::from(b'='));
        block.extend(value_units);
        block.push(0);
    }
    // The block ends with an empty string. An empty block still needs a
    // string before it.
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// A daemon that `launch` started.
#[derive(Debug)]
pub struct Launched {
    process: OwnedHandle,
}

impl Launched {
    /// How the daemon exited, if it already has, for example because another
    /// daemon was already running.
    pub fn exit_status(&mut self) -> io::Result<Option<ExitStatus>> {
        let process = self.process.as_raw_handle();
        // SAFETY: the handle is open while `self` is.
        match unsafe { WaitForSingleObject(process, 0) } {
            WAIT_OBJECT_0 => {
                let mut code = 0;
                // SAFETY: the handle is open and `code` is writable.
                check(unsafe { GetExitCodeProcess(process, &mut code) })?;
                Ok(Some(ExitStatus::from_raw(code)))
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// Which process this is after detaching: always the daemon, because `launch`
/// already started it detached.
///
/// # Safety
///
/// Nothing on Windows. It's unsafe because on Unix the process must have only
/// one thread.
pub unsafe fn detach() -> io::Result<Detached> {
    Ok(Detached::Daemon)
}

/// Nothing on Windows: the client watches the daemon's own exit code, since
/// `launch` started the daemon itself. On Unix the daemon reports through
/// here to its launcher.
pub fn report(_code: u8) {}

/// Keep the daemon's memory, and the secrets in it, out of crash reports and
/// away from other processes of the same user, such as a debugger. The narrow
/// access lists go on the process and on the calling thread, but not on
/// threads started later, which each need `harden_thread`. Returns a warning
/// for each step that failed, since the daemon can run without them.
pub fn harden() -> Vec<String> {
    let mut warnings = Vec::new();
    // SAFETY: WerSetFlags takes a plain value.
    let result = unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) };
    if result < 0 {
        warnings.push(format!(
            "couldn't keep the daemon's memory out of crash reports: error {result:#010x}"
        ));
    }
    if let Err(error) = restrict(current_process().as_raw_handle(), USER_PROCESS_ACCESS) {
        warnings.push(format!(
            "couldn't keep other processes from reading the daemon's memory: {error}"
        ));
    }
    if let Err(error) = harden_thread() {
        warnings.push(format!(
            "couldn't keep other processes from taking over the daemon's main thread: {error}"
        ));
    }
    warnings
}

/// Keep other processes of the same user from suspending the calling thread
/// or changing what it runs, by putting the narrow access list on it.
pub fn harden_thread() -> io::Result<()> {
    // SAFETY: GetCurrentThread returns a pseudo handle that needs no closing.
    let thread = unsafe { GetCurrentThread() };
    restrict(thread, USER_THREAD_ACCESS)
}

/// Replace the access list of a process or thread with one that gives the
/// current user only `rights`. `object` needs the right to change it.
fn restrict(object: HANDLE, rights: u32) -> io::Result<()> {
    let descriptor = access_list(rights)?;
    let mut present: BOOL = 0;
    let mut defaulted: BOOL = 0;
    let mut list: *mut ACL = ptr::null_mut();
    // SAFETY: the descriptor is valid while `descriptor` is, and the
    // out-pointers are writable.
    check(unsafe {
        GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut list, &mut defaulted)
    })?;
    // SAFETY: `object` is open, and the list points into the descriptor,
    // which lives past the call.
    let status = unsafe {
        SetSecurityInfo(
            object,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            list,
            ptr::null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    Ok(())
}

/// Memory can't be kept out of the page file on Windows, so this always
/// fails.
pub fn lock_memory() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "locking all memory isn't supported on Windows",
    ))
}

/// The request to stop the daemon, for a daemon started by hand, which stays
/// attached to the console it was started from: Ctrl+C, or closing that
/// console.
#[derive(Debug)]
pub struct StopSignal {
    interrupt: CtrlC,
    close: CtrlClose,
}

impl StopSignal {
    /// Start catching the request, so Ctrl+C no longer ends the process at
    /// once. Must be called within a Tokio runtime.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            interrupt: ctrl_c()?,
            close: ctrl_close()?,
        })
    }

    /// Wait until the request arrives.
    pub async fn wait(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.close.recv() => {}
        }
    }
}

/// Where the program `name` is, found as `cmd` finds it, so a batch file can
/// be run by its name: `name` with `.com`, `.exe`, `.bat` or `.cmd` added, in
/// the order `pathext` lists them. A name without a folder is looked for in
/// each folder of `path` in turn, and one with a folder only there. `None`
/// when `name` ends in one of those four already or no such file is found,
/// which leaves the lookup to `Command`.
pub fn find_program(name: &OsStr, path: &OsStr, pathext: &OsStr) -> Option<PathBuf> {
    const RUNNABLE: [&str; 4] = [".com", ".exe", ".bat", ".cmd"];
    let name = Path::new(name);
    // Any other dot is part of the name, as in `tool.v2`.
    let has_runnable_extension = name.extension().is_some_and(|extension| {
        RUNNABLE
            .iter()
            .any(|runnable| extension.eq_ignore_ascii_case(&runnable[1..]))
    });
    if name.file_name().is_none() || has_runnable_extension {
        return None;
    }
    let listed = pathext.to_string_lossy().to_ascii_lowercase();
    let mut extensions: Vec<&str> = listed
        .split(';')
        .filter(|extension| RUNNABLE.contains(extension))
        .collect();
    if extensions.is_empty() {
        extensions = RUNNABLE.to_vec();
    }
    let find = |base: PathBuf| {
        extensions.iter().find_map(|extension| {
            let mut file = base.clone().into_os_string();
            file.push(extension);
            let file = PathBuf::from(file);
            file.is_file().then_some(file)
        })
    };
    if name.file_name() == Some(name.as_os_str()) {
        env::split_paths(path)
            .filter(|folder| !folder.as_os_str().is_empty())
            .find_map(|folder| find(folder.join(name)))
    } else {
        find(name.to_owned())
    }
}

/// Run `command` and exit with its exit code. Returns only if it couldn't
/// start.
///
/// The command shares the console, so Ctrl+C and Ctrl+Break reach it too.
/// This process ignores them while it waits, leaving the command to decide
/// what they do, so its exit code is still the one that's reported. A handler
/// does the ignoring because the command would inherit the other way of
/// ignoring them.
pub fn run_command(mut command: Command) -> io::Error {
    // SAFETY: the handler is a function that lives as long as the process.
    if unsafe { SetConsoleCtrlHandler(Some(ignore_interrupts), 1) } == 0 {
        return io::Error::last_os_error();
    }
    match command.status() {
        Ok(status) => process::exit(status.code().unwrap_or(1)),
        Err(error) => {
            // SAFETY: as above, and the handler is the one added.
            unsafe { SetConsoleCtrlHandler(Some(ignore_interrupts), 0) };
            error
        }
    }
}

/// Handle Ctrl+C and Ctrl+Break by doing nothing. Other events go on to the
/// next handler.
unsafe extern "system" fn ignore_interrupts(event: u32) -> BOOL {
    BOOL::from(event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT)
}

#[cfg(test)]
#[path = "../../../tests/support/privilege.rs"]
mod privilege;

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::io::{self, Read};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::ErrorReporting::{
        WER_FAULT_REPORTING_FLAG_NOHEAP, WerGetFlags,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, GetProcessId, OpenThread,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, THREAD_QUERY_LIMITED_INFORMATION,
        THREAD_SUSPEND_RESUME, TerminateProcess, WaitForSingleObject,
    };

    use super::super::open_process;
    use super::{
        Launched, StopSignal, command_line, detach, environment_block, find_program, harden,
        harden_thread, launch, lock_memory,
    };
    use crate::platform::Detached;
    use crate::platform::fs::PrivateFile;
    use crate::platform::tests::{system32, wait_for_exit};

    /// Launch a program from System32 in `dir`, logging to a file there.
    fn start(dir: &Path, program: &str, args: &[&str]) -> Launched {
        let log = PrivateFile::open(&dir.join("daemon.log")).unwrap();
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        let env = [(
            OsString::from("SystemRoot"),
            std::env::var_os("SystemRoot").unwrap(),
        )];
        launch(&system32(program), &args, &env, dir, &log).unwrap()
    }

    /// Start a process that runs for about four seconds.
    fn start_ping(dir: &Path) -> Launched {
        start(dir, "PING.EXE", &["-n", "5", "127.0.0.1"])
    }

    /// End a launched process and wait until it's gone, so its handles to
    /// the test's files are closed.
    fn terminate(launched: &Launched) {
        let process = launched.process.as_raw_handle();
        // SAFETY: the handle is open and has every right.
        unsafe {
            assert_ne!(TerminateProcess(process, 1), 0);
            assert_eq!(WaitForSingleObject(process, 10_000), WAIT_OBJECT_0);
        }
    }

    fn open_thread(access: u32, tid: u32) -> io::Result<OwnedHandle> {
        // SAFETY: OpenThread takes only plain values.
        let thread = unsafe { OpenThread(access, 0, tid) };
        if thread.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: OpenThread succeeded, so `thread` is a new handle that
        // nothing else owns.
        Ok(unsafe { OwnedHandle::from_raw_handle(thread) })
    }

    /// Whether to leave out a test of an access list, saying so.
    fn skip_when_access_checks_are_bypassed() -> bool {
        let skip = super::privilege::debug_privilege_enabled();
        if skip {
            eprintln!("skipped: the debug privilege is enabled, so access lists don't apply");
        }
        skip
    }

    fn assert_access_denied(result: io::Result<OwnedHandle>) {
        let error = result.unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(ERROR_ACCESS_DENIED.cast_signed()),
            "{error}"
        );
    }

    #[test]
    fn exit_code_is_reported() {
        let temp = tempfile::tempdir().unwrap();
        let mut launched = start(temp.path(), "cmd.exe", &["/C", "exit 7"]);

        let status = wait_for_exit(&mut launched);

        assert_eq!(status.and_then(|status| status.code()), Some(7));
    }

    #[test]
    fn launched_process_inherits_no_other_handles() {
        let temp = tempfile::tempdir().unwrap();
        let (mut reader, writer) = io::pipe().unwrap();
        // SAFETY: the writer is open, and only its inherit flag changes.
        let result = unsafe {
            SetHandleInformation(
                writer.as_raw_handle(),
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            )
        };
        assert_ne!(result, 0, "{}", io::Error::last_os_error());

        let mut launched = start_ping(temp.path());
        drop(writer);

        // A launched process holding a copy of the writer would keep this
        // waiting until it exits.
        let mut read = Vec::new();
        reader.read_to_end(&mut read).unwrap();
        let status = launched.exit_status().unwrap();
        terminate(&launched);
        assert!(read.is_empty());
        assert_eq!(status, None, "the read waited for the process to exit");
    }

    #[test]
    fn launched_process_can_be_queried_but_not_read() {
        if skip_when_access_checks_are_bypassed() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let launched = start_ping(temp.path());
        // SAFETY: the handle is open.
        let pid = unsafe { GetProcessId(launched.process.as_raw_handle()) };

        let query = open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid);
        let read = open_process(PROCESS_VM_READ, pid);
        terminate(&launched);

        assert_ne!(pid, 0);
        query.unwrap();
        assert_access_denied(read);
    }

    #[test]
    fn hardening_keeps_the_heap_out_of_crash_reports_and_memory_unreadable() {
        assert_eq!(harden(), Vec::<String>::new());

        let mut flags = 0;
        // SAFETY: the pseudo handle is always valid, and `flags` is writable.
        assert_eq!(unsafe { WerGetFlags(GetCurrentProcess(), &mut flags) }, 0);
        assert_ne!(flags & WER_FAULT_REPORTING_FLAG_NOHEAP, 0);
        // SAFETY: GetCurrentProcessId takes nothing.
        let pid = unsafe { GetCurrentProcessId() };
        open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid).unwrap();
        if !skip_when_access_checks_are_bypassed() {
            assert_access_denied(open_process(PROCESS_VM_READ, pid));
        }
    }

    #[test]
    fn hardened_thread_can_be_queried_but_not_suspended() {
        if skip_when_access_checks_are_bypassed() {
            return;
        }
        // A thread of its own, so the test harness's threads keep their
        // access lists.
        let (query, suspend) = std::thread::spawn(|| {
            harden_thread().unwrap();
            // SAFETY: GetCurrentThreadId takes nothing.
            let tid = unsafe { GetCurrentThreadId() };
            (
                open_thread(THREAD_QUERY_LIMITED_INFORMATION, tid),
                open_thread(THREAD_SUSPEND_RESUME, tid),
            )
        })
        .join()
        .unwrap();

        query.unwrap();
        assert_access_denied(suspend);
    }

    #[test]
    fn environment_block_is_sorted_and_terminated() {
        let env = [("b", "2"), ("A", "1"), ("=C:", "C:\\")]
            .map(|(name, value)| (OsString::from(name), OsString::from(value)));

        let block = environment_block(&env).unwrap();

        let expected: Vec<u16> = "=C:=C:\\\0A=1\0b=2\0\0".encode_utf16().collect();
        assert_eq!(block, expected);
        assert_eq!(environment_block(&[]).unwrap(), [0, 0]);
    }

    #[test]
    fn environment_block_refuses_bad_variables() {
        let cases = [
            ("", "hidden"),
            ("A=B", "hidden"),
            ("A\0B", "hidden"),
            ("A", "hid\0den"),
        ];
        for (name, value) in cases {
            let env = [(OsString::from(name), OsString::from(value))];
            let error = environment_block(&env).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name:?}");
            assert!(!error.to_string().contains("hid"), "{error}");
        }
    }

    #[test]
    fn arguments_are_quoted_the_way_windows_parses_them() {
        let args = [
            "daemon",
            "",
            "a b",
            r#"say "hi""#,
            r"dir\",
            r"a b\",
            r#"x\"y"#,
        ];
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();

        let line = command_line(OsStr::new(r"C:\Program Files\op-cache.exe"), &args).unwrap();

        let expected = concat!(
            r#""C:\Program Files\op-cache.exe" daemon "" "a b" "say \"hi\"" dir\ "a b\\" x\\\"y"#,
            "\0"
        );
        assert_eq!(String::from_utf16(&line).unwrap(), expected);
    }

    #[test]
    fn program_with_a_quote_is_refused() {
        let error = command_line(OsStr::new(r#"C:\a"b.exe"#), &[]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn stop_signal_waits_for_the_console_to_close() {
        let mut stop = StopSignal::new().unwrap();

        let waited = tokio::time::timeout(Duration::from_millis(100), stop.wait()).await;

        assert!(waited.is_err());
    }

    #[test]
    fn locking_memory_is_unsupported() {
        let error = lock_memory().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn detaching_returns_the_daemon() {
        // SAFETY: nothing on Windows.
        assert_eq!(unsafe { detach() }.unwrap(), Detached::Daemon);
    }

    #[test]
    fn a_program_is_found_by_its_name_as_cmd_does() {
        let temp = tempfile::tempdir().unwrap();
        let (first, second) = (temp.path().join("first"), temp.path().join("second"));
        std::fs::create_dir(&first).unwrap();
        std::fs::create_dir(&second).unwrap();
        for file in [
            first.join("tool.cmd"),
            second.join("tool.exe"),
            second.join("other.bat"),
            second.join("other.exe"),
            second.join("tool.v2.cmd"),
            second.join("tool.cmd.bat"),
        ] {
            std::fs::write(file, "").unwrap();
        }
        let path = std::env::join_paths([&first, &second]).unwrap();
        let find = |name: &str| find_program(OsStr::new(name), &path, OsStr::new(".EXE;.BAT;.CMD"));

        assert_eq!(find("tool"), Some(first.join("tool.cmd")));
        assert_eq!(find("other"), Some(second.join("other.exe")));
        assert_eq!(find("tool.v2"), Some(second.join("tool.v2.cmd")));
        assert_eq!(find("tool.cmd"), None);
        assert_eq!(find("tool.CMD"), None);
        assert_eq!(find("missing"), None);
        let with_folder = second.join("other");
        assert_eq!(
            find_program(with_folder.as_os_str(), OsStr::new(""), OsStr::new(".BAT")),
            Some(second.join("other.bat"))
        );
    }
}
