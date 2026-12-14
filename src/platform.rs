//! The parts of op-cache that depend on the operating system. The rest of the
//! code reaches them through `fs` and `ipc`, which are the same on every
//! system.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

// Nothing outside the tests uses `fs` or `ipc` until the daemon does.
#[cfg(target_os = "linux")]
mod unix;
#[cfg(target_os = "linux")]
#[allow(unused_imports)]
pub use unix::{fs, ipc};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
#[allow(unused_imports)]
pub use windows::{fs, ipc};

#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("op-cache supports only Linux and Windows");

/// Why a directory can't hold the daemon's files.
#[derive(Debug)]
pub enum DirError {
    /// The directory couldn't be created or read, for example because it
    /// doesn't exist yet, so there's no daemon behind it.
    Io { dir: PathBuf, error: io::Error },
    /// The directory is there, but another user could reach what it holds, so
    /// nothing in it can be trusted.
    Insecure { dir: PathBuf, reason: &'static str },
}

impl DirError {
    /// Build the `Io` error for `dir` from the error that stopped it being
    /// created or read.
    pub fn io(dir: &Path) -> impl Fn(io::Error) -> Self + '_ {
        move |error| Self::Io {
            dir: dir.to_path_buf(),
            error,
        }
    }
}

impl fmt::Display for DirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { dir, error } => write!(f, "can't use {}: {error}", dir.display()),
            Self::Insecure { dir, reason } => write!(
                f,
                "{} isn't safe for the daemon's files because {reason}",
                dir.display()
            ),
        }
    }
}

impl std::error::Error for DirError {}

/// Why a path can't be the daemon's socket or pipe.
#[derive(Debug)]
pub struct EndpointError {
    path: PathBuf,
    reason: String,
}

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "can't use {} for the daemon's connections because {}",
            self.path.display(),
            self.reason
        )
    }
}

impl std::error::Error for EndpointError {}

/// Why the process at the other end of a connection isn't trusted with
/// secrets. Either way, nothing is sent to it or accepted from it.
#[derive(Debug)]
pub enum Untrusted {
    /// Who the process runs as couldn't be read.
    Unknown(io::Error),
    /// The process runs as someone other than the current process.
    Mismatch(&'static str),
}

impl fmt::Display for Untrusted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(error) => write!(
                f,
                "can't tell who the process at the other end of the connection runs as, so it isn't trusted: {error}"
            ),
            Self::Mismatch(reason) => write!(
                f,
                "the process at the other end of the connection isn't trusted because {reason}"
            ),
        }
    }
}

impl std::error::Error for Untrusted {}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{self, Write};
    use std::path::Path;
    use std::process::Command;

    use super::DirError;
    use super::fs::{PrivateFile, check_private_dir, ensure_private_dir};
    use super::ipc::{self, Endpoint, Listener};

    /// Assert that `result` refuses a directory because of `expected`.
    pub(super) fn assert_refused(result: Result<(), DirError>, expected: &str) {
        match result {
            Err(DirError::Insecure { reason, .. }) => assert_eq!(reason, expected),
            other => panic!("expected a refusal because {expected}, got {other:?}"),
        }
    }

    /// An endpoint that no other test uses: a socket in `temp`, or on Windows
    /// a pipe named after it. `temp` is a new temporary directory.
    pub(crate) fn test_endpoint(temp: &Path) -> Endpoint {
        #[cfg(unix)]
        let path = temp.join("daemon.sock");
        #[cfg(windows)]
        let path = format!(
            r"\\.\pipe\op-cache-test-{}",
            temp.file_name().unwrap().display()
        )
        .into();
        Endpoint::new(path).unwrap()
    }

    /// Whether the calling test, named `name`, should run its checks in this
    /// process. In the normal test run, this runs the test again in a process
    /// of its own, asserts that it passed, and returns `false`. In that
    /// process, it returns `true`.
    ///
    /// A test that checks that dropping a file frees its lock needs this. On
    /// Unix, a test on another thread that starts a process forks this one,
    /// and the child keeps a copy of every open descriptor, and so any lock
    /// held through one, until it runs its program or exits. In a process of
    /// its own, the test has no other tests beside it to fork.
    pub(crate) fn run_alone(name: &str) -> bool {
        const MARKER: &str = "OP_CACHE_TEST_ALONE";
        if std::env::var_os(MARKER).is_some_and(|test| test == name) {
            return true;
        }

        let output = Command::new(std::env::current_exe().unwrap())
            .args([name, "--exact", "--test-threads=1"])
            .env(MARKER, name)
            .output()
            .unwrap();

        // A name that matches no test would pass with none run.
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed;"),
            "{}\n{stdout}{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    #[tokio::test]
    async fn both_ends_of_a_connection_trust_each_other() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        let mut listener = Listener::bind(&endpoint).unwrap();

        let (server, client) = tokio::join!(listener.accept(), ipc::connect(&endpoint));
        let (server, client) = (server.unwrap(), client.unwrap());

        ipc::verify_client(&server).unwrap();
        ipc::verify_server(&client).unwrap();
    }

    #[tokio::test]
    async fn endpoint_is_listening_only_while_bound() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        assert!(!ipc::is_listening(&endpoint));

        let listener = Listener::bind(&endpoint).unwrap();
        assert!(ipc::is_listening(&endpoint));

        drop(listener);
        assert!(!ipc::is_listening(&endpoint));
    }

    #[tokio::test]
    async fn connecting_with_nothing_listening_is_not_found() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());

        let error = ipc::connect(&endpoint).await.unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn created_directory_passes_the_check() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("a").join("b");

        ensure_private_dir(&dir).unwrap();
        // One that's already there passes too.
        ensure_private_dir(&dir).unwrap();
        check_private_dir(&dir).unwrap();
    }

    #[test]
    fn missing_directory_is_an_io_error() {
        let temp = tempfile::tempdir().unwrap();
        let result = check_private_dir(&temp.path().join("missing"));
        assert!(
            matches!(&result, Err(DirError::Io { error, .. }) if error.kind() == io::ErrorKind::NotFound),
            "{result:?}"
        );
    }

    #[test]
    fn file_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("file");
        std::fs::write(&file, "").unwrap();

        assert_refused(check_private_dir(&file), "it isn't a directory");
        assert_refused(ensure_private_dir(&file), "it isn't a directory");
    }

    #[test]
    fn lock_is_exclusive_until_the_holder_is_dropped() {
        if !run_alone("platform::tests::lock_is_exclusive_until_the_holder_is_dropped") {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("daemon.pid");

        let first = PrivateFile::open(&path).unwrap();
        assert!(first.try_lock().unwrap());
        let second = PrivateFile::open(&path).unwrap();
        assert!(!second.try_lock().unwrap());

        drop(first);
        assert!(second.try_lock().unwrap());
    }

    #[test]
    fn locked_file_stays_readable() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("daemon.pid");

        let mut file = PrivateFile::open(&path).unwrap();
        assert!(file.try_lock().unwrap());
        file.write_all(b"1234").unwrap();

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1234");
    }

    #[test]
    fn writes_start_over_after_truncation() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("daemon.log");
        let mut file = PrivateFile::open(&path).unwrap();
        file.write_all(b"first run\n").unwrap();

        // The daemon empties its files while it holds the lock.
        assert!(file.try_lock().unwrap());
        file.truncate().unwrap();
        file.write_all(b"second\n").unwrap();

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second\n");
    }
}
