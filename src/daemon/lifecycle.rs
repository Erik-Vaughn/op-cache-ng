//! Starting and stopping the daemon: it detaches, takes the pid lock so only
//! one daemon runs per endpoint, hardens itself, and serves until it
//! stops.

use std::fmt;
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use tokio::runtime::{Builder, Runtime};

use super::cache::Cache;
use super::log::log;
use super::server::serve;
use crate::platform::fs::{PrivateFile, ensure_private_dir};
use crate::platform::ipc::{self, Endpoint, Listener};
use crate::platform::process::{self, StopSignal};
use crate::platform::{Detached, DirError};
use crate::protocol::DaemonSettings;

/// How long to keep trying for the pid lock while its holder isn't
/// listening, which means it's starting or stopping.
const LOCK_TIMEOUT: Duration = Duration::from_secs(1);

/// How long to wait between tries for the pid lock.
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(10);

/// The exit code of a daemon that finds another one already running. The
/// client watches the process it starts, and on this code it keeps waiting for
/// the one that's running instead of reporting that the start failed. On Unix
/// the process the client starts is the launcher, which exits with the code the
/// detached daemon reports.
pub const ALREADY_RUNNING_EXIT_CODE: u8 = 3;

/// What the daemon runs with.
#[derive(Debug)]
pub struct Settings {
    /// Where it listens, which also names its pid file and log.
    pub endpoint: Endpoint,
    /// How long a secret stays in the cache.
    pub ttl: Duration,
    /// How many secrets the cache holds at most.
    pub max_entries: usize,
    /// Whether to keep all of its memory out of swap.
    pub lock_memory: bool,
}

impl Settings {
    /// What a daemon started with these settings reports, and what a client
    /// compares a running daemon's report with. The endpoint isn't part of
    /// it, since it's how the client reached the daemon.
    pub fn reported(&self) -> DaemonSettings {
        DaemonSettings {
            ttl_seconds: self.ttl.as_secs(),
            max_entries: u64::try_from(self.max_entries).unwrap_or(u64::MAX),
            lock_memory: self.lock_memory,
        }
    }
}

/// Why the daemon couldn't start.
#[derive(Debug)]
pub enum Error {
    /// Another daemon holds the pid lock for the endpoint.
    AlreadyRunning,
    /// The folder for the daemon's files can't be used.
    Dir(DirError),
    /// A step failed. `what` says which.
    Io {
        what: &'static str,
        error: io::Error,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyRunning => f.write_str("another daemon is already running"),
            Self::Dir(error) => error.fmt(f),
            Self::Io { what, error } => write!(f, "couldn't {what}: {error}"),
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    /// The exit code for a process that stops with this error.
    fn exit_code(&self) -> u8 {
        match self {
            Self::AlreadyRunning => ALREADY_RUNNING_EXIT_CODE,
            Self::Dir(_) | Self::Io { .. } => 1,
        }
    }
}

/// An `Error::Io` for the step `what`.
fn failed(what: &'static str) -> impl FnOnce(io::Error) -> Error {
    move |error| Error::Io { what, error }
}

/// Run the daemon at `settings.endpoint` until it stops, and return
/// the exit code the process ends with. An error is logged, since the
/// process's stderr is the log.
///
/// On Unix this detaches first. The process that called it waits until the
/// daemon is listening or has failed, and returns the code the daemon reported:
/// 0, or the code for its error. If the daemon reports nothing within
/// `START_TIMEOUT`, it returns `LAUNCHER_TIMED_OUT_EXIT_CODE`. The daemon
/// takes the pid lock, empties the log, hardens itself and serves. Once it
/// stops, it empties the pid file and returns.
///
/// # Safety
///
/// The process must have only one thread, because on Unix this forks to
/// detach.
pub unsafe fn run(settings: Settings) -> u8 {
    // SAFETY: the caller guarantees one thread.
    match unsafe { start(settings) } {
        Ok(code) => code,
        Err(error) => {
            // Logged before the report, so a client that sees the launcher
            // fail finds the reason in the log.
            log!("error: {error}");
            process::report(error.exit_code());
            error.exit_code()
        }
    }
}

/// What `run` does, except for logging its error.
///
/// # Safety
///
/// The process must have only one thread, because on Unix this forks to
/// detach.
unsafe fn start(settings: Settings) -> Result<u8, Error> {
    let endpoint = &settings.endpoint;
    ensure_private_dir(endpoint.dir()).map_err(Error::Dir)?;
    // SAFETY: the caller guarantees one thread.
    match unsafe { process::detach() }.map_err(failed("detach from the terminal"))? {
        Detached::Launcher { exit_code } => return Ok(exit_code),
        Detached::Daemon => {}
    }

    let _pid_lock = PidLock::take(&endpoint.pid_path(), endpoint)?;
    // Only the daemon holding the lock empties the log, so one that loses
    // adds its error to the running daemon's log instead of wiping it.
    PrivateFile::open(&endpoint.log_path())
        .and_then(|log| log.truncate())
        .map_err(failed("empty the log"))?;

    for warning in process::harden() {
        log!("warning: {warning}");
    }
    if settings.lock_memory
        && let Err(error) = process::lock_memory()
    {
        log!("warning: couldn't keep the daemon's memory out of swap: {error}");
    }
    log!("starting with pid {}", std::process::id());

    let runtime = runtime().map_err(failed("start the async runtime"))?;
    runtime.block_on(listen_and_serve(settings))?;
    Ok(0)
}

/// The daemon's runtime, which runs everything on the thread that calls it.
/// Each thread it starts for itself, such as for blocking work, is hardened
/// like the main thread.
fn runtime() -> io::Result<Runtime> {
    Builder::new_current_thread()
        .enable_all()
        .on_thread_start(|| {
            if let Err(error) = process::harden_thread() {
                log!(
                    "warning: couldn't keep other processes from taking over one of the daemon's threads: {error}"
                );
            }
        })
        .build()
}

/// Listen at the endpoint and serve from a new cache until it stops.
async fn listen_and_serve(settings: Settings) -> Result<(), Error> {
    // Caught before the endpoint exists, so a stop signal sent by a client
    // that found the daemon listening always lets it clean up.
    let mut stop = StopSignal::new().map_err(failed("catch the stop signal"))?;
    let listener = Listener::bind(&settings.endpoint).map_err(failed("listen for connections"))?;
    log!("listening on {}", settings.endpoint.path().display());
    // Told only now, so the launcher's client finds a daemon to connect to.
    process::report(0);

    serve(
        listener,
        Cache::new(settings.ttl, settings.max_entries),
        settings.reported(),
        stop.wait(),
    )
    .await;
    // Logged while the pid lock is still held: once it's freed, the next
    // daemon may empty the log.
    log!("stopped");
    Ok(())
}

/// The lock on the pid file, which only one daemon per endpoint can hold.
/// While it's held, the file holds the daemon's pid.
///
/// Dropping it empties the file and then frees the lock. The file stays, so
/// every daemon locks the same one.
#[derive(Debug)]
struct PidLock {
    file: PrivateFile,
}

impl PidLock {
    /// Take the lock on the pid file at `path`, for the daemon at `endpoint`.
    /// While another daemon is listening there, this fails at once. A holder
    /// that isn't listening is starting or stopping, so this keeps trying
    /// until `LOCK_TIMEOUT` passes.
    fn take(path: &Path, endpoint: &Endpoint) -> Result<Self, Error> {
        let deadline = Instant::now() + LOCK_TIMEOUT;
        let file = PrivateFile::open(path).map_err(failed("open the pid file"))?;
        while !file.try_lock().map_err(failed("lock the pid file"))? {
            if ipc::is_listening(endpoint) || Instant::now() >= deadline {
                return Err(Error::AlreadyRunning);
            }
            std::thread::sleep(LOCK_RETRY_INTERVAL);
        }
        // From here, dropping the lock empties the file, even if writing the
        // pid fails.
        let mut lock = Self { file };
        lock.file.truncate().map_err(failed("empty the pid file"))?;
        writeln!(lock.file, "{}", std::process::id()).map_err(failed("write the pid file"))?;
        Ok(lock)
    }
}

impl Drop for PidLock {
    fn drop(&mut self) {
        // Emptied while the lock is still held, so this can't wipe the pid of
        // the daemon that takes the lock next.
        if let Err(error) = self.file.truncate() {
            log!("warning: couldn't empty the pid file: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use std::io;

    use super::{ALREADY_RUNNING_EXIT_CODE, Error, LOCK_TIMEOUT, PidLock, failed};
    use crate::platform::DirError;
    use crate::platform::fs::PrivateFile;
    use crate::platform::ipc::Listener;
    use crate::platform::tests::{run_alone, test_endpoint};

    #[test]
    fn errors_say_what_failed() {
        assert_eq!(
            Error::AlreadyRunning.to_string(),
            "another daemon is already running"
        );

        let io_error = failed("empty the log")(io::Error::other("disk full"));
        assert_eq!(io_error.to_string(), "couldn't empty the log: disk full");

        let dir = DirError::Insecure {
            dir: PathBuf::from("/tmp/x"),
            reason: "anyone can write to it",
        };
        let expected = dir.to_string();
        assert_eq!(Error::Dir(dir).to_string(), expected);
    }

    #[test]
    fn only_an_already_running_daemon_has_its_own_exit_code() {
        assert_eq!(Error::AlreadyRunning.exit_code(), ALREADY_RUNNING_EXIT_CODE);
        let dir = DirError::Insecure {
            dir: PathBuf::from("/tmp/x"),
            reason: "anyone can write to it",
        };
        assert_eq!(Error::Dir(dir).exit_code(), 1);
        let io_error = failed("lock the pid file")(io::Error::other("nope"));
        assert_eq!(io_error.exit_code(), 1);
    }

    fn pid_path(temp: &Path) -> PathBuf {
        temp.join("daemon.pid")
    }

    fn this_pid() -> String {
        format!("{}\n", std::process::id())
    }

    /// Lock the pid file at `path` as another daemon would.
    fn hold(path: &Path) -> PrivateFile {
        let holder = PrivateFile::open(path).unwrap();
        assert!(holder.try_lock().unwrap());
        holder
    }

    #[test]
    fn lock_replaces_the_file_with_the_pid_and_is_exclusive() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        let path = pid_path(temp.path());
        fs::write(&path, "1\n").unwrap();

        let _lock = PidLock::take(&path, &endpoint).unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), this_pid());
        assert!(!PrivateFile::open(&path).unwrap().try_lock().unwrap());
    }

    #[tokio::test]
    async fn lock_held_by_a_listening_daemon_is_refused_at_once() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        let path = pid_path(temp.path());
        let _holder = hold(&path);
        let _listener = Listener::bind(&endpoint).unwrap();

        let start = Instant::now();
        let result = PidLock::take(&path, &endpoint);

        assert!(matches!(result, Err(Error::AlreadyRunning)), "{result:?}");
        assert!(start.elapsed() < LOCK_TIMEOUT / 2, "{:?}", start.elapsed());
    }

    #[test]
    fn lock_held_while_nothing_listens_is_refused_after_the_timeout() {
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        let path = pid_path(temp.path());
        let _holder = hold(&path);

        let start = Instant::now();
        let result = PidLock::take(&path, &endpoint);

        assert!(matches!(result, Err(Error::AlreadyRunning)), "{result:?}");
        assert!(start.elapsed() >= LOCK_TIMEOUT, "{:?}", start.elapsed());
    }

    #[test]
    fn lock_is_taken_once_the_holder_lets_go() {
        if !run_alone("daemon::lifecycle::tests::lock_is_taken_once_the_holder_lets_go") {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        let path = pid_path(temp.path());
        let holder = hold(&path);
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(holder);
        });

        let result = PidLock::take(&path, &endpoint);
        releaser.join().unwrap();

        let _lock = result.unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), this_pid());
    }

    #[test]
    fn dropping_the_lock_empties_the_file_and_frees_it() {
        if !run_alone("daemon::lifecycle::tests::dropping_the_lock_empties_the_file_and_frees_it") {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(temp.path());
        let path = pid_path(temp.path());
        let lock = PidLock::take(&path, &endpoint).unwrap();

        drop(lock);

        assert_eq!(fs::read_to_string(&path).unwrap(), "");
        assert!(PrivateFile::open(&path).unwrap().try_lock().unwrap());
    }
}
