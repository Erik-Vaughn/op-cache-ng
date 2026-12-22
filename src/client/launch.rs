//! Opening the session of a command that reads secrets. When no daemon is
//! listening, this starts one, and a daemon of another version, or one
//! started with other settings, is stopped and replaced. Commands that only look at or stop the daemon open a
//! [`Session`] directly instead, so they never start one.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::time::{Duration, Instant};

use super::session::{self, Session};
use crate::cli::DaemonArgs;
use crate::config::Config;
use crate::daemon::ALREADY_RUNNING_EXIT_CODE;
use crate::platform::fs::{PrivateFile, ensure_private_dir};
use crate::platform::ipc::{self, Endpoint};
use crate::platform::process::{self, Launched};
use crate::platform::{DirError, LAUNCHER_TIMED_OUT_EXIT_CODE, START_TIMEOUT};

/// How long a daemon that was asked to stop has to stop listening.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(2);

/// How long to wait between checks on a daemon that's starting or stopping.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// How long to wait before trying again when the daemon closes the connection.
const RETRY_PAUSE: Duration = Duration::from_millis(100);

/// Open a session with the daemon at the config's endpoint. When none is
/// listening, this starts one by running `exe`, the op-cache program, with
/// the config's settings, and waits for it to listen. A daemon of another
/// version, or one whose settings differ from the config's, is asked to stop
/// first, and then replaced the same way. A daemon that another client
/// started at the same moment may win the race, and it's used whatever its
/// version and settings.
///
/// `exe` is the result of looking the program up. It's needed only to start a
/// daemon, so a failed lookup is returned only then.
///
/// A connection that closes or breaks is tried once more, since another
/// client may have stopped that daemon to replace it. Any other error, such
/// as a daemon that isn't trusted, is returned as it is, and no daemon is
/// started.
///
/// Call this before starting any other process. On Windows, the daemon's log
/// is inheritable while the daemon starts, so a process started at the same
/// moment could get it too.
pub async fn open(exe: io::Result<PathBuf>, config: &Config) -> Result<Session, Error> {
    let found = match running(config).await {
        Err(Error::Session(session::Error::Closed | session::Error::Io(_))) => {
            tokio::time::sleep(RETRY_PAUSE).await;
            running(config).await?
        }
        result => result?,
    };
    match found {
        Some(session) => Ok(session),
        None => start(exe, config).await,
    }
}

/// A session with the daemon that's listening, if it can be used. One that
/// can't is stopped, and then, as when none is listening, this gives `None`.
async fn running(config: &Config) -> Result<Option<Session>, Error> {
    let endpoint = &config.daemon.endpoint;
    let Some(mut session) = Session::try_open(endpoint).await.map_err(Error::Session)? else {
        return Ok(None);
    };
    // Only a daemon of this version is sure to answer `Settings`.
    if session.daemon().is_this_version()
        && session.settings().await.map_err(Error::Session)? == config.daemon.reported()
    {
        return Ok(Some(session));
    }
    stop(session, endpoint, STOP_TIMEOUT).await?;
    Ok(None)
}

/// Ask the daemon at the other end of `session`, at `endpoint`, to stop,
/// and wait up to `timeout` for it to stop listening, or for a daemon with
/// another process ID to be listening in its place.
pub async fn stop(session: Session, endpoint: &Endpoint, timeout: Duration) -> Result<(), Error> {
    let pid = session.daemon().pid;
    session.shutdown().await.map_err(Error::Session)?;
    let deadline = Instant::now() + timeout;
    while ipc::is_listening(endpoint) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if let Ok(Ok(Some(next))) =
            tokio::time::timeout(remaining, Session::try_open(endpoint)).await
            && next.daemon().pid != pid
        {
            break;
        }
        if Instant::now() >= deadline {
            return Err(Error::NotStopped {
                pid,
                waited: timeout,
            });
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
    Ok(())
}

/// Start a daemon with the config's settings, and open a session with it
/// once it's listening. The log is opened for appending, so what a daemon
/// that finds another running writes is added to that one's log instead of
/// replacing it.
async fn start(exe: io::Result<PathBuf>, config: &Config) -> Result<Session, Error> {
    let exe = exe.map_err(Error::Exe)?;
    let endpoint = &config.daemon.endpoint;
    ensure_private_dir(endpoint.dir()).map_err(Error::Dir)?;
    let log = endpoint.log_path();
    let file = PrivateFile::open(&log).map_err(|error| Error::Log {
        log: log.clone(),
        error,
    })?;
    let args = DaemonArgs::to_args(&config.daemon);
    let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    let mut launched =
        process::launch(&exe, &args, &daemon_env(), endpoint.dir(), &file).map_err(|error| {
            Error::Launch {
                log: log.clone(),
                error,
            }
        })?;
    drop(file);
    wait_for_daemon(endpoint, &mut launched, &log, START_TIMEOUT).await
}

/// The environment the daemon gets. None of the client's, which may hold
/// secrets, reaches it, but on Windows `SystemRoot`, which Windows needs:
/// without it, system libraries such as Winsock can fail to load.
fn daemon_env() -> Vec<(OsString, OsString)> {
    const KEPT: &[&str] = if cfg!(windows) { &["SystemRoot"] } else { &[] };
    KEPT.iter()
        .filter_map(|&name| env::var_os(name).map(|value| (name.into(), value)))
        .collect()
}

/// Wait up to `timeout` for a daemon to listen at `endpoint`, and open a
/// session with it. `launched` is the daemon this client started, and `log`
/// its log, which the errors point to.
///
/// The session is returned whatever the daemon's version and settings.
/// Another client may
/// have started a daemon at the same moment, and if that one won the race,
/// replacing it would only start the race again.
async fn wait_for_daemon(
    endpoint: &Endpoint,
    launched: &mut Launched,
    log: &Path,
    timeout: Duration,
) -> Result<Session, Error> {
    let deadline = Instant::now() + timeout;
    let timed_out = || Error::TimedOut {
        log: log.to_owned(),
        waited: timeout,
    };
    loop {
        if let Some(session) = Session::try_open(endpoint).await.map_err(Error::Session)? {
            return Ok(session);
        }
        match launched.exit_status() {
            // The launcher gave up waiting for its daemon to report: a daemon
            // that didn't start in time, not one that failed.
            Ok(Some(status)) if exited_with(status, LAUNCHER_TIMED_OUT_EXIT_CODE) => {
                return Err(timed_out());
            }
            // A daemon that found another already running lost a race, and the
            // other one is the daemon to wait for.
            Ok(Some(status)) if !exited_with(status, ALREADY_RUNNING_EXIT_CODE) => {
                return Err(Error::Exited {
                    log: log.to_owned(),
                    status,
                });
            }
            Ok(_) => {}
            Err(error) => {
                return Err(Error::Launch {
                    log: log.to_owned(),
                    error,
                });
            }
        }
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Whether the process that exited with `status` exited with `code`.
///
/// On Unix, `status` is the launcher's, which exits with the code the detached
/// daemon reported.
fn exited_with(status: ExitStatus, code: u8) -> bool {
    status.code() == Some(i32::from(code))
}

/// Why no session could be opened. No error's message shows any text the
/// daemon sent, so no error can show a secret.
#[derive(Debug)]
pub enum Error {
    /// Talking to a daemon failed, or it isn't trusted.
    Session(session::Error),
    /// The op-cache program, which starts the daemon, couldn't be found.
    Exe(io::Error),
    /// The folder for the daemon's files can't be used.
    Dir(DirError),
    /// The daemon's log couldn't be opened, so no daemon was started.
    Log { log: PathBuf, error: io::Error },
    /// The daemon couldn't be started, or how it's doing couldn't be read.
    Launch { log: PathBuf, error: io::Error },
    /// The daemon exited with `status` before it was listening. On Unix,
    /// that's the status of the launcher, which exits with the code the
    /// daemon reported.
    Exited { log: PathBuf, status: ExitStatus },
    /// No daemon was listening after `waited`.
    TimedOut { log: PathBuf, waited: Duration },
    /// The daemon with the process ID `pid` was still listening `waited`
    /// after it was asked to stop.
    NotStopped { pid: u32, waited: Duration },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session(error) => write!(f, "{error}"),
            Self::Exe(error) => write!(
                f,
                "can't find the op-cache program to start the daemon from: {error}"
            ),
            Self::Dir(error) => write!(f, "{error}"),
            Self::Log { log, error } => write!(
                f,
                "couldn't open the daemon's log {}: {error}",
                log.display()
            ),
            Self::Launch { log, error } => write!(
                f,
                "couldn't start the daemon: {error}; see {}",
                log.display()
            ),
            Self::Exited { log, status } => write!(
                f,
                "the daemon exited before it was listening ({status}); see {}",
                log.display()
            ),
            Self::TimedOut { log, waited } => write!(
                f,
                "the daemon wasn't listening after {} s; see {}",
                waited.as_secs_f64(),
                log.display()
            ),
            Self::NotStopped { pid, waited } => write!(
                f,
                "the daemon (pid {pid}) didn't stop within {} s",
                waited.as_secs_f64()
            ),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::future;
    use std::path::PathBuf;
    use std::time::Duration;

    use clap::Parser;
    use tempfile::TempDir;

    use super::{Error, START_TIMEOUT, STOP_TIMEOUT, daemon_env, open, stop, wait_for_daemon};
    use crate::cli::{Cli, Command, DaemonArgs};
    use crate::client::session::{self, Session};
    use crate::config::Config;
    use crate::platform::fs::PrivateFile;
    use crate::platform::ipc::{self, Endpoint, Listener};
    use crate::platform::process::{self, Launched};
    use crate::platform::tests::{shell, test_endpoint, wait_for_exit};
    #[cfg(unix)]
    use crate::protocol::DaemonSettings;
    use crate::protocol::{BUILD, PROTOCOL, Response, read_frame, write_frame};
    use crate::testing::{
        answer, fake_daemon, other_version, real_daemon, same_settings, test_config, welcome,
        within,
    };

    /// A wait short enough to run out within a test.
    const SHORT: Duration = Duration::from_millis(100);

    /// Run the daemon's server on the listener that `bind` gives until a
    /// client asks it to stop, while `client` runs, and return what `client`
    /// does once both are done.
    async fn run_daemon<T>(
        bind: impl Future<Output = Listener>,
        client: impl Future<Output = T>,
    ) -> T {
        real_daemon(bind, future::pending(), client).await
    }

    /// The script of a stand-in for a daemon that another daemon beat to
    /// starting, which exits as that daemon does.
    fn lost_race_script() -> String {
        format!("exit {}", crate::daemon::ALREADY_RUNNING_EXIT_CODE)
    }

    /// A config whose endpoint no other test uses.
    ///
    /// On Unix, the endpoint's directory, which holds the daemon's log, is
    /// the temporary directory. On Windows, it's always the user's
    /// `%LOCALAPPDATA%\op-cache`, so no test there starts a daemon with
    /// `start`.
    struct Test {
        config: Config,
        temp: TempDir,
    }

    impl Test {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            Self {
                config: test_config(test_endpoint(temp.path()), "op".into()),
                temp,
            }
        }

        fn endpoint(&self) -> &Endpoint {
            &self.config.daemon.endpoint
        }

        /// A program that isn't there, so a test that gives it to `open`
        /// fails if a daemon is started.
        fn missing_exe(&self) -> PathBuf {
            self.temp.path().join("missing")
        }

        /// The log of a stand-in for the daemon.
        fn log(&self) -> PathBuf {
            self.temp.path().join("stand-in.log")
        }

        /// Launch a shell that runs `script` as a stand-in for the daemon,
        /// and returns once it has exited, so a wait that follows sees how.
        /// On Unix, `launch` has waited for it already, so this returns at
        /// once.
        fn launch_stand_in(&self, script: &str) -> Launched {
            let (program, args) = shell(script);
            let log = PrivateFile::open(&self.log()).unwrap();
            let mut launched = process::launch(
                &program,
                &args.map(OsStr::new),
                &daemon_env(),
                self.temp.path(),
                &log,
            )
            .unwrap();
            assert!(
                wait_for_exit(&mut launched).is_some(),
                "the stand-in didn't exit"
            );
            launched
        }

        /// Open a session as `open` does, with a stand-in for op-cache in
        /// the daemon's directory: a script named `daemon` that writes the
        /// arguments it gets to its output, which is the log, and fail.
        /// With `/bin/sh` as the program, `start` runs it, since the first
        /// argument it passes is `daemon` and the daemon starts in that
        /// directory. The directory is made owner-only first, since `start`
        /// refuses one other users have permissions on.
        #[cfg(unix)]
        async fn open_with_stand_in(&self) -> Result<Session, Error> {
            use std::fs::{self, Permissions};
            use std::os::unix::fs::PermissionsExt;

            fs::set_permissions(self.temp.path(), Permissions::from_mode(0o700)).unwrap();
            fs::write(self.temp.path().join("daemon"), "echo \"$@\" >&2\nexit 1\n").unwrap();
            open(Ok("/bin/sh".into()), &self.config).await
        }

        /// Assert that `error` is the stand-in's failure, and that it got
        /// the config's settings.
        #[cfg(unix)]
        fn assert_stand_in_ran(&self, error: &Error) {
            let log = self.endpoint().log_path();
            assert!(matches!(error, Error::Exited { .. }), "{error:?}");
            assert_eq!(
                error.to_string(),
                format!(
                    "the daemon exited before it was listening (exit status: 1); see {}",
                    log.display()
                )
            );
            let args = format!(
                "--socket-path {} --ttl-seconds 60 --max-entries 100\n",
                self.endpoint().path().display()
            );
            assert_eq!(std::fs::read_to_string(&log).unwrap(), args);
        }
    }

    #[test]
    fn daemon_args_give_the_daemon_the_configs_settings() {
        let temp = tempfile::tempdir().unwrap();
        for lock_memory in [false, true] {
            let mut config = test_config(test_endpoint(temp.path()), "op".into());
            config.daemon.lock_memory = lock_memory;
            let args = [OsString::from("op-cache")]
                .into_iter()
                .chain(DaemonArgs::to_args(&config.daemon));

            let Command::Daemon(args) = Cli::try_parse_from(args).unwrap().command else {
                panic!("the daemon's arguments don't run the daemon");
            };
            let settings = args.into_settings().unwrap();

            let expected = &config.daemon;
            assert_eq!(settings.endpoint.path(), expected.endpoint.path());
            assert_eq!(settings.ttl, expected.ttl);
            assert_eq!(settings.max_entries, expected.max_entries);
            assert_eq!(settings.lock_memory, lock_memory);
        }
    }

    #[test]
    fn daemon_gets_only_what_windows_needs_from_the_environment() {
        let env = daemon_env();

        let names: Vec<&OsStr> = env.iter().map(|(name, _)| name.as_os_str()).collect();
        if cfg!(windows) {
            assert_eq!(names, [OsStr::new("SystemRoot")]);
            assert_eq!(Some(&env[0].1), std::env::var_os("SystemRoot").as_ref());
        } else {
            assert!(names.is_empty(), "{names:?}");
        }
    }

    #[tokio::test]
    async fn open_uses_a_daemon_of_this_version() {
        let test = Test::new();
        let listener = Listener::bind(test.endpoint()).unwrap();

        run_daemon(future::ready(listener), async {
            let session = open(Ok(test.missing_exe()), &test.config).await.unwrap();
            assert_eq!(session.daemon().pid, std::process::id());
            session.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn open_returns_why_a_daemon_cant_be_used_and_starts_none() {
        let test = Test::new();

        let (result, received) = fake_daemon(
            test.endpoint(),
            vec![answer(Response::Stored)],
            false,
            open(Ok(test.missing_exe()), &test.config),
        )
        .await;

        let error = result.unwrap_err();
        assert!(
            matches!(error, Error::Session(session::Error::Unexpected { .. })),
            "{error:?}"
        );
        assert_eq!(error.to_string(), "the daemon answered Hello with Stored");
        assert_eq!(received, ["Hello"]);
    }

    #[tokio::test]
    async fn open_tries_again_when_the_daemon_closes_the_connection() {
        let test = Test::new();
        let mut listener = Listener::bind(test.endpoint()).unwrap();
        let daemon = async {
            let mut first = listener.accept().await.unwrap();
            read_frame(&mut first).await.unwrap();
            drop(first);
            let mut second = listener.accept().await.unwrap();
            for frame in [welcome(), same_settings()] {
                read_frame(&mut second).await.unwrap();
                write_frame(&mut second, &frame.unwrap()).await.unwrap();
            }
            second
        };

        let (session, _second) =
            within(async { tokio::join!(open(Ok(test.missing_exe()), &test.config), daemon) })
                .await;

        assert_eq!(session.unwrap().daemon().pid, 1);
    }

    #[tokio::test]
    async fn stop_is_done_once_another_daemon_listens() {
        let test = Test::new();
        let mut listener = Listener::bind(test.endpoint()).unwrap();
        let daemon = async {
            let mut old = listener.accept().await.unwrap();
            for frame in [other_version(), answer(Response::ShuttingDown)] {
                read_frame(&mut old).await.unwrap();
                write_frame(&mut old, &frame.unwrap()).await.unwrap();
            }
            drop(old);
            let welcome = answer(Response::Welcome {
                protocol: PROTOCOL,
                build: BUILD,
                pid: 2,
            });
            // A connection that closes without a handshake only checks that
            // something is listening.
            loop {
                let mut new = listener.accept().await.unwrap();
                if let Ok(Some(_)) = read_frame(&mut new).await {
                    write_frame(&mut new, &welcome.unwrap()).await.unwrap();
                    break new;
                }
            }
        };
        let client = async {
            let session = Session::open(test.endpoint()).await.unwrap();
            stop(session, test.endpoint(), STOP_TIMEOUT).await
        };

        let (result, _new) = within(async { tokio::join!(client, daemon) }).await;

        result.unwrap();
    }

    #[tokio::test]
    async fn stop_waits_until_the_daemon_stops_listening() {
        let test = Test::new();
        let answers = vec![other_version(), answer(Response::ShuttingDown)];

        let (result, received) = fake_daemon(test.endpoint(), answers, false, async {
            let session = Session::open(test.endpoint()).await.unwrap();
            stop(session, test.endpoint(), STOP_TIMEOUT).await
        })
        .await;

        result.unwrap();
        assert_eq!(received, ["Hello", "Shutdown"]);
        assert!(!ipc::is_listening(test.endpoint()));
    }

    #[tokio::test]
    async fn stop_reports_a_daemon_that_keeps_listening() {
        let test = Test::new();
        let answers = vec![other_version(), answer(Response::ShuttingDown)];

        let (result, received) = fake_daemon(test.endpoint(), answers, true, async {
            let session = Session::open(test.endpoint()).await.unwrap();
            stop(session, test.endpoint(), SHORT).await
        })
        .await;

        let error = result.unwrap_err();
        assert!(
            matches!(error, Error::NotStopped { pid: 1, waited } if waited == SHORT),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "the daemon (pid 1) didn't stop within 0.1 s"
        );
        assert_eq!(received, ["Hello", "Shutdown"]);
    }

    #[tokio::test]
    async fn waiting_returns_a_session_once_a_daemon_listens() {
        let test = Test::new();
        let mut launched = test.launch_stand_in(&lost_race_script());
        let log = test.log();
        let bind = async {
            tokio::time::sleep(SHORT).await;
            Listener::bind(test.endpoint()).unwrap()
        };

        run_daemon(bind, async {
            let session = wait_for_daemon(test.endpoint(), &mut launched, &log, START_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(session.daemon().pid, std::process::id());
            session.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn waiting_for_a_daemon_that_exits_is_an_error() {
        let test = Test::new();
        let mut launched = test.launch_stand_in("exit 1");
        let log = test.log();

        let error = within(wait_for_daemon(
            test.endpoint(),
            &mut launched,
            &log,
            START_TIMEOUT,
        ))
        .await
        .unwrap_err();

        assert!(
            matches!(&error, Error::Exited { status, .. } if status.code() == Some(1)),
            "{error:?}"
        );
        let status = if cfg!(windows) {
            "exit code: 1"
        } else {
            "exit status: 1"
        };
        assert_eq!(
            error.to_string(),
            format!(
                "the daemon exited before it was listening ({status}); see {}",
                log.display()
            )
        );
    }

    #[tokio::test]
    async fn waiting_for_a_daemon_that_never_listens_times_out() {
        let test = Test::new();
        let mut launched = test.launch_stand_in(&lost_race_script());
        let log = test.log();

        let error = within(wait_for_daemon(test.endpoint(), &mut launched, &log, SHORT))
            .await
            .unwrap_err();

        assert!(
            matches!(error, Error::TimedOut { waited, .. } if waited == SHORT),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            format!(
                "the daemon wasn't listening after 0.1 s; see {}",
                log.display()
            )
        );
    }

    #[tokio::test]
    async fn waiting_for_a_launcher_that_timed_out_is_a_timeout() {
        let test = Test::new();
        let mut launched = test.launch_stand_in(&format!(
            "exit {}",
            crate::platform::LAUNCHER_TIMED_OUT_EXIT_CODE
        ));
        let log = test.log();

        let error = within(wait_for_daemon(
            test.endpoint(),
            &mut launched,
            &log,
            START_TIMEOUT,
        ))
        .await
        .unwrap_err();

        assert!(
            matches!(error, Error::TimedOut { waited, .. } if waited == START_TIMEOUT),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            format!(
                "the daemon wasn't listening after 5 s; see {}",
                log.display()
            )
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_starts_a_daemon_when_none_is_listening() {
        let test = Test::new();

        let error = within(test.open_with_stand_in()).await.unwrap_err();

        test.assert_stand_in_ran(&error);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_replaces_a_daemon_of_another_version() {
        let test = Test::new();
        let answers = vec![other_version(), answer(Response::ShuttingDown)];

        let (result, received) =
            fake_daemon(test.endpoint(), answers, false, test.open_with_stand_in()).await;

        assert_eq!(received, ["Hello", "Shutdown"]);
        test.assert_stand_in_ran(&result.unwrap_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_replaces_a_daemon_with_other_settings() {
        let others: [fn(&mut DaemonSettings); 3] = [
            |settings| settings.ttl_seconds += 1,
            |settings| settings.max_entries += 1,
            |settings| settings.lock_memory = true,
        ];
        for change in others {
            let test = Test::new();
            let mut settings = test.config.daemon.reported();
            change(&mut settings);
            let answers = vec![
                welcome(),
                answer(Response::Settings(settings)),
                answer(Response::ShuttingDown),
            ];

            let (result, received) =
                fake_daemon(test.endpoint(), answers, false, test.open_with_stand_in()).await;

            assert_eq!(received, ["Hello", "Settings", "Shutdown"], "{settings:?}");
            test.assert_stand_in_ran(&result.unwrap_err());
        }
    }
}
