//! The connection between client and daemon on Windows: a named pipe that
//! only the current user can open, with checks that the process at the other
//! end runs as the same user at the same elevation level.

use std::fs::OpenOptions;
use std::io;
use std::mem;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Duration;

use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, HANDLE};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};
use windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData;
use windows_sys::core::BOOL;

use super::{
    Identity, SecurityDescriptor, check, current_identity, current_user_sid, known_folder,
    owner_sid, process_identity,
};
use crate::platform::{EndpointError, Untrusted};

/// The client's end of a connection.
pub type ClientStream = NamedPipeClient;
/// The daemon's end of a connection.
pub type ServerStream = NamedPipeServer;

/// What every local pipe path starts with.
const PIPE_PREFIX: &str = r"\\.\pipe\";

/// The longest pipe path Windows accepts, in UTF-16 units.
const MAX_PIPE_PATH_LEN: usize = 256;

/// How long `connect` waits before trying again when every instance of the
/// pipe is busy, and how many times it tries again.
const BUSY_RETRY_DELAY: Duration = Duration::from_millis(10);
const BUSY_RETRIES: u32 = 100;

/// Where the daemon listens, and the pid file and log that go with it.
#[derive(Debug)]
pub struct Endpoint {
    pipe: PathBuf,
    name: String,
    dir: PathBuf,
}

impl Endpoint {
    /// The endpoint to use when the config names none.
    pub fn default_for_user() -> io::Result<Self> {
        Self::new(default_pipe(&current_identity()?)).map_err(io::Error::other)
    }

    /// The endpoint at `pipe`, the path the config names.
    pub fn new(pipe: PathBuf) -> Result<Self, EndpointError> {
        let name = match pipe_name(&pipe) {
            Ok(name) => name.to_owned(),
            Err(reason) => return Err(EndpointError { path: pipe, reason }),
        };
        match app_dir() {
            Ok(dir) => Ok(Self { pipe, name, dir }),
            Err(error) => Err(EndpointError {
                path: pipe,
                reason: format!("the folder for the daemon's files couldn't be found: {error}"),
            }),
        }
    }

    /// The pipe's path.
    pub fn path(&self) -> &Path {
        &self.pipe
    }

    /// The folder that holds the pid file and the log, which has to be
    /// private before the daemon creates the pipe.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The pid file: the pipe's name with the extension `.pid`, in `dir`.
    pub fn pid_path(&self) -> PathBuf {
        self.dir.join(format!("{}.pid", self.name))
    }

    /// The log: the pipe's name with the extension `.log`, in `dir`.
    pub fn log_path(&self) -> PathBuf {
        self.dir.join(format!("{}.log", self.name))
    }
}

/// The name in `pipe` after `\\.\pipe\`, or what makes `pipe` unusable as the
/// daemon's pipe.
fn pipe_name(pipe: &Path) -> Result<&str, String> {
    let Some(text) = pipe.to_str() else {
        return Err("it isn't valid Unicode".into());
    };
    // Only a local pipe: a remote one would be another machine's daemon.
    let Some(name) = text.strip_prefix(PIPE_PREFIX) else {
        return Err(format!("it doesn't start with {PIPE_PREFIX}"));
    };
    if name.is_empty() {
        return Err(format!("it has no pipe name after {PIPE_PREFIX}"));
    }
    // The pid file and the log are named after the pipe.
    if name
        .chars()
        .any(|c| c.is_control() || r#"\/:*?"<>|"#.contains(c))
    {
        return Err("its pipe name can't be used in a file name".into());
    }
    let len = text.encode_utf16().count();
    if len > MAX_PIPE_PATH_LEN {
        return Err(format!(
            "it's {len} UTF-16 units long, and a pipe path can be at most {MAX_PIPE_PATH_LEN}"
        ));
    }
    Ok(name)
}

/// The pipe a user's daemon listens on. An elevated process gets its own
/// daemon, so a secret read while elevated isn't served to a process that
/// isn't, or the other way round.
fn default_pipe(identity: &Identity) -> PathBuf {
    let suffix = if identity.elevated { "-elevated" } else { "" };
    format!("{PIPE_PREFIX}op-cache-daemon-{}{suffix}", identity.sid).into()
}

/// The `op-cache` folder in the current user's local app data folder.
fn app_dir() -> io::Result<PathBuf> {
    Ok(known_folder(&FOLDERID_LocalAppData)?.join("op-cache"))
}

/// Create an instance of `pipe` that only the current user can open. With
/// `first`, this fails if any instance of the pipe exists already, so the
/// daemon can't end up behind a pipe that another process created.
fn create_instance(pipe: &Path, first: bool) -> io::Result<NamedPipeServer> {
    let sid = current_user_sid()?;
    // Owned by the current user, who alone has access, and protected from
    // inheriting other access.
    let descriptor = SecurityDescriptor::from_sddl(&format!("O:{sid}D:P(A;;GA;;;{sid})"))?;
    let mut attributes = descriptor.attributes();
    // SAFETY: `attributes` is a valid `SECURITY_ATTRIBUTES` whose descriptor
    // lives until after the call.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(pipe, ptr::from_mut(&mut attributes).cast())
    }
}

/// The daemon's pipe. It exists while there's an instance of it, and the
/// listener always holds one waiting for the next client.
#[derive(Debug)]
pub struct Listener {
    pipe: PathBuf,
    next: NamedPipeServer,
}

impl Listener {
    /// Create the pipe. This fails if it exists already, which means another
    /// daemon or another process holds it. This must run on a Tokio runtime.
    pub fn bind(endpoint: &Endpoint) -> io::Result<Self> {
        Ok(Self {
            pipe: endpoint.pipe.clone(),
            next: create_instance(&endpoint.pipe, true)?,
        })
    }

    /// Whether clients can still reach this listener. A pipe can't be deleted
    /// while the listener holds an instance of it, so this is always true.
    #[expect(
        clippy::unused_self,
        reason = "the daemon calls this on every platform, and only Unix's can be false"
    )]
    pub fn is_still_bound(&self) -> bool {
        true
    }

    /// Wait for the next client.
    pub async fn accept(&mut self) -> io::Result<ServerStream> {
        self.next.connect().await?;
        // The next instance is created before the connected one is handed
        // out, so the pipe never stops existing and no other process can
        // create it in the meantime.
        let following = create_instance(&self.pipe, false)?;
        Ok(mem::replace(&mut self.next, following))
    }
}

/// Connect to the daemon. When every instance of the pipe is busy, this
/// waits a moment for the daemon to create another and tries again.
pub async fn connect(endpoint: &Endpoint) -> io::Result<ClientStream> {
    let mut retries = BUSY_RETRIES;
    loop {
        // The default options let the daemon identify the client but not act
        // as it.
        match ClientOptions::new().open(&endpoint.pipe) {
            Err(error) if is_busy(&error) && retries > 0 => retries -= 1,
            result => return result,
        }
        tokio::time::sleep(BUSY_RETRY_DELAY).await;
    }
}

fn is_busy(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_PIPE_BUSY.cast_signed())
}

/// Whether a daemon is accepting connections at `endpoint`. The daemon sees a
/// connection that closes before the handshake.
pub fn is_listening(endpoint: &Endpoint) -> bool {
    OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(&endpoint.pipe)
        .map_or_else(|error| is_busy(&error), |_| true)
}

/// Check that the pipe belongs to the current user and that the daemon at
/// the other end of `stream` runs as the current user at the same elevation
/// level. Call this before sending a secret or trusting one received.
pub fn verify_server(stream: &ClientStream) -> Result<(), Untrusted> {
    let us = current_identity().map_err(Untrusted::Unknown)?;
    // The owner check covers the pipe itself, which the process check can't
    // if the daemon has exited and its process id has been reused.
    let owner = pipe_owner(stream.as_handle()).map_err(Untrusted::Unknown)?;
    if owner != us.sid {
        return Err(Untrusted::Mismatch("the pipe belongs to another user"));
    }
    verify_peer(&us, stream.as_handle(), GetNamedPipeServerProcessId)
}

/// Check that the client at the other end of `stream` runs as the current
/// user at the same elevation level. Call this before sending a secret or
/// trusting one received.
pub fn verify_client(stream: &ServerStream) -> Result<(), Untrusted> {
    let us = current_identity().map_err(Untrusted::Unknown)?;
    verify_peer(&us, stream.as_handle(), GetNamedPipeClientProcessId)
}

/// Check that the process at the other end of the pipe, whose id `get` reads
/// (see `pipe_process_id`), runs as `us` at the same elevation level.
fn verify_peer(
    us: &Identity,
    pipe: BorrowedHandle<'_>,
    get: unsafe extern "system" fn(HANDLE, *mut u32) -> BOOL,
) -> Result<(), Untrusted> {
    let peer = pipe_process_id(pipe, get)
        .and_then(process_identity)
        .map_err(Untrusted::Unknown)?;
    match peer_problem(us, &peer) {
        None => Ok(()),
        Some(reason) => Err(Untrusted::Mismatch(reason)),
    }
}

/// What makes a peer running as `peer` untrusted by a process running as
/// `us`, if anything.
fn peer_problem(us: &Identity, peer: &Identity) -> Option<&'static str> {
    if peer.sid != us.sid {
        Some("it runs as another user")
    } else if peer.elevated != us.elevated {
        Some("it runs at a different elevation level")
    } else {
        None
    }
}

/// The SID of the pipe's owner.
fn pipe_owner(pipe: BorrowedHandle<'_>) -> io::Result<String> {
    owner_sid(|owner, descriptor| {
        // SAFETY: the pipe is open while it's borrowed, and the out-pointers
        // are writable.
        unsafe {
            GetSecurityInfo(
                pipe.as_raw_handle(),
                SE_KERNEL_OBJECT,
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

/// The id of the process at the other end of the pipe, which `get` reads:
/// `GetNamedPipeServerProcessId` or `GetNamedPipeClientProcessId`.
fn pipe_process_id(
    pipe: BorrowedHandle<'_>,
    get: unsafe extern "system" fn(HANDLE, *mut u32) -> BOOL,
) -> io::Result<u32> {
    let mut pid = 0;
    // SAFETY: the pipe is open while it's borrowed, and `pid` is writable.
    check(unsafe { get(pipe.as_raw_handle(), &mut pid) })?;
    Ok(pid)
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::ffi::OsString;
    use std::io;
    use std::os::windows::ffi::OsStringExt;
    use std::path::{Path, PathBuf};

    use super::{
        Endpoint, Identity, Listener, MAX_PIPE_PATH_LEN, PIPE_PREFIX, app_dir, current_identity,
        default_pipe, peer_problem, process_identity,
    };
    use crate::platform::tests::test_endpoint;

    /// Why `Endpoint::new` refuses `pipe`.
    fn refusal(pipe: impl Into<PathBuf>) -> String {
        Endpoint::new(pipe.into()).unwrap_err().reason
    }

    #[test]
    fn pid_file_and_log_are_named_after_the_pipe() {
        let endpoint = Endpoint::new(r"\\.\pipe\op-cache.test".into()).unwrap();
        let dir = app_dir().unwrap();

        assert_eq!(endpoint.path(), Path::new(r"\\.\pipe\op-cache.test"));
        assert_eq!(endpoint.dir(), dir);
        assert_eq!(endpoint.pid_path(), dir.join("op-cache.test.pid"));
        assert_eq!(endpoint.log_path(), dir.join("op-cache.test.log"));
    }

    #[test]
    fn app_dir_is_in_local_app_data() {
        let local = PathBuf::from(env::var_os("LOCALAPPDATA").unwrap());
        assert_eq!(app_dir().unwrap(), local.join("op-cache"));
    }

    #[test]
    fn default_pipe_names_the_user_and_elevation() {
        let sid = "S-1-5-21-1-2-3-1001".to_owned();
        assert_eq!(
            default_pipe(&Identity {
                sid: sid.clone(),
                elevated: false
            }),
            Path::new(r"\\.\pipe\op-cache-daemon-S-1-5-21-1-2-3-1001")
        );
        assert_eq!(
            default_pipe(&Identity {
                sid,
                elevated: true
            }),
            Path::new(r"\\.\pipe\op-cache-daemon-S-1-5-21-1-2-3-1001-elevated")
        );
    }

    #[test]
    fn default_endpoint_is_for_the_current_identity() {
        let endpoint = Endpoint::default_for_user().unwrap();
        assert_eq!(endpoint.path(), default_pipe(&current_identity().unwrap()));
    }

    #[test]
    fn own_process_has_the_current_identity() {
        let us = current_identity().unwrap();
        let own = process_identity(std::process::id()).unwrap();

        assert_eq!(own.sid, us.sid);
        assert_eq!(own.elevated, us.elevated);
    }

    #[test]
    fn unusable_pipe_paths_are_refused() {
        for (pipe, expected) in [
            (r"C:\op-cache\daemon", r"it doesn't start with \\.\pipe\"),
            (
                r"\\server\pipe\op-cache",
                r"it doesn't start with \\.\pipe\",
            ),
            (r"\\.\pipe\", r"it has no pipe name after \\.\pipe\"),
            (
                r"\\.\pipe\op-cache\daemon",
                "its pipe name can't be used in a file name",
            ),
            (
                r"\\.\pipe\op:cache",
                "its pipe name can't be used in a file name",
            ),
            (
                "\\\\.\\pipe\\op-cache\u{1}",
                "its pipe name can't be used in a file name",
            ),
        ] {
            assert_eq!(refusal(pipe), expected, "{pipe}");
        }
    }

    #[test]
    fn pipe_path_that_isnt_unicode_is_refused() {
        let mut pipe = OsString::from(PIPE_PREFIX);
        pipe.push(OsString::from_wide(&[0xD800]));
        assert_eq!(refusal(pipe), "it isn't valid Unicode");
    }

    #[test]
    fn pipe_path_length_is_limited() {
        let longest = format!(
            "{PIPE_PREFIX}{}",
            "a".repeat(MAX_PIPE_PATH_LEN - PIPE_PREFIX.len())
        );
        Endpoint::new(longest.clone().into()).unwrap();

        assert_eq!(
            refusal(format!("{longest}a")),
            format!(
                "it's {} UTF-16 units long, and a pipe path can be at most {MAX_PIPE_PATH_LEN}",
                MAX_PIPE_PATH_LEN + 1
            )
        );
    }

    #[tokio::test]
    async fn pipe_held_by_another_listener_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        let _listener = Listener::bind(&endpoint).unwrap();

        let error = Listener::bind(&endpoint).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn peer_of_another_user_or_elevation_is_refused() {
        let identity = |sid: &str, elevated| Identity {
            sid: sid.into(),
            elevated,
        };
        let us = identity("S-1-5-21-1-2-3-1001", false);

        assert_eq!(
            peer_problem(&us, &identity("S-1-5-21-1-2-3-1002", false)),
            Some("it runs as another user")
        );
        assert_eq!(
            peer_problem(&us, &identity("S-1-5-21-1-2-3-1001", true)),
            Some("it runs at a different elevation level")
        );
        assert_eq!(
            peer_problem(&us, &identity("S-1-5-21-1-2-3-1001", false)),
            None
        );
    }
}
