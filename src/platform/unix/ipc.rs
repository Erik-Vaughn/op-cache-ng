//! The connection between client and daemon on Unix: a socket in the private
//! directory, with a check that the process at the other end runs as the same
//! user.

use std::fs::{self, Permissions};
use std::io;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use tokio::net::{UnixListener, UnixStream};

use super::{effective_uid, os};
use crate::platform::{EndpointError, Untrusted};

/// The client's end of a connection.
pub type ClientStream = UnixStream;
/// The daemon's end of a connection.
pub type ServerStream = UnixStream;

/// The longest path a socket can be bound to: the size of
/// `sockaddr_un.sun_path`, less its terminating NUL.
pub(super) const MAX_SOCKET_PATH_LEN: usize =
    size_of::<libc::sockaddr_un>() - std::mem::offset_of!(libc::sockaddr_un, sun_path) - 1;

/// Where the daemon listens, and the pid file and log that go with it.
#[derive(Debug)]
pub struct Endpoint {
    socket: PathBuf,
}

impl Endpoint {
    /// The endpoint to use when the config names none.
    pub fn default_for_user() -> io::Result<Self> {
        Self::new(os::default_socket_path()).map_err(io::Error::other)
    }

    /// The endpoint at `socket`, the path the config names.
    pub fn new(socket: PathBuf) -> Result<Self, EndpointError> {
        match socket_problem(&socket) {
            None => Ok(Self { socket }),
            Some(reason) => Err(EndpointError {
                path: socket,
                reason,
            }),
        }
    }

    /// The socket's path.
    pub fn path(&self) -> &Path {
        &self.socket
    }

    /// The directory that holds the socket, the pid file and the log, which
    /// has to be private before the daemon binds the socket in it.
    pub fn dir(&self) -> &Path {
        // `new` accepts only a path that ends in a file name, so there's
        // always a parent.
        self.socket.parent().unwrap_or(Path::new("/"))
    }

    /// The pid file: the socket's path with `.pid` added.
    pub fn pid_path(&self) -> PathBuf {
        self.with_suffix(".pid")
    }

    /// The log: the socket's path with `.log` added.
    pub fn log_path(&self) -> PathBuf {
        self.with_suffix(".log")
    }

    /// The socket's path with `suffix` added to the end.
    fn with_suffix(&self, suffix: &str) -> PathBuf {
        let mut path = self.socket.clone().into_os_string();
        path.push(suffix);
        PathBuf::from(path)
    }
}

/// What makes `socket` unusable as the daemon's socket, if anything.
fn socket_problem(socket: &Path) -> Option<String> {
    // The client and the daemon may run from different directories, so a
    // relative path could name a different file in each.
    if !socket.is_absolute() {
        return Some("it isn't an absolute path".into());
    }
    // The pid file and the log are named after the last part of the path, so
    // it has to be a name, not `..` or `.`, with no `/` after it.
    match socket.file_name() {
        Some(name) if socket.as_os_str().as_bytes().ends_with(name.as_bytes()) => {}
        _ => return Some("it doesn't end in a file name".into()),
    }
    // A socket named like one of the daemon's own files would be easy to
    // mistake for it.
    if socket.extension().is_some_and(|e| e == "pid" || e == "log") {
        return Some("it ends in .pid or .log, which name the daemon's own files".into());
    }
    let len = socket.as_os_str().len();
    if len > MAX_SOCKET_PATH_LEN {
        return Some(format!(
            "it's {len} bytes long, and a socket path can be at most {MAX_SOCKET_PATH_LEN}"
        ));
    }
    None
}

/// The daemon's socket. Dropping it removes the socket file if it's still the
/// one this listener bound, so another daemon's socket at the same path is
/// left alone.
#[derive(Debug)]
pub struct Listener {
    listener: UnixListener,
    socket: PathBuf,
    /// The device and inode of the file this listener bound.
    identity: (u64, u64),
}

/// The device and inode of the file at `path`, without following a symlink.
fn identity_at(path: &Path) -> io::Result<(u64, u64)> {
    let meta = fs::symlink_metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

impl Listener {
    /// Bind the socket with mode 0600. A socket left at the path is replaced,
    /// but anything else there is refused and kept, so a mistyped path can't
    /// delete a file.
    ///
    /// The endpoint's directory must already be private: that keeps other
    /// users away from the socket before its mode is set, and stops them from
    /// changing what's at the path between the check and the removal. This
    /// must run on a Tokio runtime.
    pub fn bind(endpoint: &Endpoint) -> io::Result<Self> {
        let socket = &endpoint.socket;
        remove_leftover_socket(socket)?;
        let listener = UnixListener::bind(socket)?;
        let identity = fs::set_permissions(socket, Permissions::from_mode(0o600))
            .and_then(|()| identity_at(socket));
        match identity {
            Ok(identity) => Ok(Self {
                listener,
                socket: socket.clone(),
                identity,
            }),
            Err(error) => {
                let _ = fs::remove_file(socket);
                Err(error)
            }
        }
    }

    /// Whether the socket path still names the file this listener bound. It's
    /// false once the file is deleted or replaced, such as when the runtime
    /// directory is removed at logout, because no client can reach the daemon
    /// then. An error other than the file's being gone counts as still bound,
    /// so a passing failure can't stop a working daemon.
    pub fn is_still_bound(&self) -> bool {
        match identity_at(&self.socket) {
            Ok(identity) => identity == self.identity,
            Err(error) => error.kind() != io::ErrorKind::NotFound,
        }
    }

    /// Wait for the next client.
    pub async fn accept(&mut self) -> io::Result<ServerStream> {
        self.listener.accept().await.map(|(stream, _)| stream)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // A socket that's no longer ours belongs to another daemon. The next
        // daemon replaces a socket that's left behind, so a failure here does
        // no harm.
        if self.is_still_bound() {
            let _ = fs::remove_file(&self.socket);
        }
    }
}

/// Remove a socket left at `socket` by a daemon that didn't stop cleanly.
fn remove_leftover_socket(socket: &Path) -> io::Result<()> {
    match fs::symlink_metadata(socket) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(meta) if meta.file_type().is_socket() => fs::remove_file(socket),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "something other than a socket is at {}, so it was left in place",
                socket.display()
            ),
        )),
    }
}

/// Connect to the daemon.
pub async fn connect(endpoint: &Endpoint) -> io::Result<ClientStream> {
    UnixStream::connect(&endpoint.socket).await
}

/// Whether a daemon is accepting connections at `endpoint`. A socket left
/// behind with nothing serving it doesn't count. The daemon sees a connection
/// that closes before the handshake.
pub fn is_listening(endpoint: &Endpoint) -> bool {
    std::os::unix::net::UnixStream::connect(&endpoint.socket).is_ok()
}

/// Check that the daemon at the other end of `stream` runs as the current
/// user. Call this before sending a secret or trusting one received.
pub fn verify_server(stream: &ClientStream) -> Result<(), Untrusted> {
    verify_peer(stream)
}

/// Check that the client at the other end of `stream` runs as the current
/// user. Call this before sending a secret or trusting one received.
pub fn verify_client(stream: &ServerStream) -> Result<(), Untrusted> {
    verify_peer(stream)
}

fn verify_peer(stream: &UnixStream) -> Result<(), Untrusted> {
    let peer = os::peer_uid(stream.as_fd()).map_err(Untrusted::Unknown)?;
    match peer_problem(peer, effective_uid()) {
        None => Ok(()),
        Some(reason) => Err(Untrusted::Mismatch(reason)),
    }
}

/// What makes a peer running as `peer` untrusted by a process running as
/// `euid`, if anything.
fn peer_problem(peer: u32, euid: u32) -> Option<&'static str> {
    (peer != euid).then_some("it runs as another user")
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};

    use super::{Endpoint, Listener, MAX_SOCKET_PATH_LEN, is_listening, os, peer_problem};
    use crate::platform::tests::test_endpoint;

    /// Why `Endpoint::new` refuses `path`.
    fn refusal(path: &str) -> String {
        Endpoint::new(PathBuf::from(path)).unwrap_err().reason
    }

    #[test]
    fn pid_file_and_log_sit_beside_the_socket() {
        let endpoint = Endpoint::new("/run/user/1000/op-cache/daemon.sock".into()).unwrap();

        assert_eq!(
            endpoint.path(),
            Path::new("/run/user/1000/op-cache/daemon.sock")
        );
        assert_eq!(endpoint.dir(), Path::new("/run/user/1000/op-cache"));
        assert_eq!(
            endpoint.pid_path(),
            Path::new("/run/user/1000/op-cache/daemon.sock.pid")
        );
        assert_eq!(
            endpoint.log_path(),
            Path::new("/run/user/1000/op-cache/daemon.sock.log")
        );
    }

    #[test]
    fn socket_without_an_extension_still_gets_its_files() {
        let endpoint = Endpoint::new("/run/op-cache/socket".into()).unwrap();

        assert_eq!(endpoint.pid_path(), Path::new("/run/op-cache/socket.pid"));
        assert_eq!(endpoint.log_path(), Path::new("/run/op-cache/socket.log"));
    }

    #[test]
    fn default_endpoint_uses_the_default_socket_path() {
        let endpoint = Endpoint::default_for_user().unwrap();
        assert_eq!(endpoint.path(), os::default_socket_path());
    }

    #[test]
    fn unusable_socket_paths_are_refused() {
        for (path, expected) in [
            ("op-cache/daemon.sock", "it isn't an absolute path"),
            ("/", "it doesn't end in a file name"),
            ("/run/..", "it doesn't end in a file name"),
            ("/run/op-cache/.", "it doesn't end in a file name"),
            ("/run/op-cache/", "it doesn't end in a file name"),
            (
                "/run/op-cache/daemon.pid",
                "it ends in .pid or .log, which name the daemon's own files",
            ),
            (
                "/run/op-cache/daemon.log",
                "it ends in .pid or .log, which name the daemon's own files",
            ),
        ] {
            assert_eq!(refusal(path), expected, "{path}");
        }
    }

    #[test]
    fn socket_path_length_is_limited() {
        let longest = format!("/{}", "a".repeat(MAX_SOCKET_PATH_LEN - 1));
        Endpoint::new(longest.clone().into()).unwrap();

        assert_eq!(
            refusal(&format!("{longest}a")),
            format!(
                "it's {} bytes long, and a socket path can be at most {MAX_SOCKET_PATH_LEN}",
                MAX_SOCKET_PATH_LEN + 1
            )
        );
    }

    #[tokio::test]
    async fn socket_has_mode_0600() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());

        let _listener = Listener::bind(&endpoint).unwrap();

        let mode = fs::metadata(endpoint.path()).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn leftover_socket_is_replaced() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        drop(UnixListener::bind(endpoint.path()).unwrap());
        assert!(!is_listening(&endpoint));

        let _listener = Listener::bind(&endpoint).unwrap();

        assert!(is_listening(&endpoint));
    }

    #[tokio::test]
    async fn regular_file_is_refused_and_kept() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        fs::write(endpoint.path(), "keep").unwrap();

        let error = Listener::bind(&endpoint).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(endpoint.path()).unwrap(), "keep");
    }

    #[tokio::test]
    async fn symlink_to_a_socket_is_refused_and_kept() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        let target = temp.path().join("target.sock");
        let _target = UnixListener::bind(&target).unwrap();
        symlink(&target, endpoint.path()).unwrap();

        let error = Listener::bind(&endpoint).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        let link = fs::symlink_metadata(endpoint.path()).unwrap();
        assert!(link.file_type().is_symlink());
        assert!(target.exists());
    }

    #[tokio::test]
    async fn dropping_the_listener_removes_the_socket() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        let listener = Listener::bind(&endpoint).unwrap();

        drop(listener);

        let error = fs::symlink_metadata(endpoint.path()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[tokio::test]
    async fn listener_is_bound_until_its_socket_is_deleted() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        let listener = Listener::bind(&endpoint).unwrap();
        assert!(listener.is_still_bound());

        fs::remove_file(endpoint.path()).unwrap();

        assert!(!listener.is_still_bound());
    }

    #[tokio::test]
    async fn listener_is_not_bound_once_another_socket_replaces_its_own() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        let listener = Listener::bind(&endpoint).unwrap();
        fs::remove_file(endpoint.path()).unwrap();
        let _other = UnixListener::bind(endpoint.path()).unwrap();

        assert!(!listener.is_still_bound());
    }

    #[tokio::test]
    async fn listener_is_not_bound_once_its_directory_is_gone() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("run");
        fs::create_dir(&dir).unwrap();
        let endpoint = test_endpoint(&dir);
        let listener = Listener::bind(&endpoint).unwrap();

        fs::remove_dir_all(&dir).unwrap();

        assert!(!listener.is_still_bound());
    }

    #[tokio::test]
    async fn dropping_a_listener_leaves_a_replacement_socket_alone() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        let listener = Listener::bind(&endpoint).unwrap();
        fs::remove_file(endpoint.path()).unwrap();
        let _other = Listener::bind(&endpoint).unwrap();

        drop(listener);

        assert!(is_listening(&endpoint));
    }

    #[test]
    fn peer_of_another_user_is_refused() {
        assert_eq!(peer_problem(0, 1000), Some("it runs as another user"));
        assert_eq!(peer_problem(1000, 1000), None);
    }
}
