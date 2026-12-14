//! Starting and hardening the daemon on Unix, waiting for the request to stop
//! it, and running commands.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use tokio::signal::unix::{Signal, SignalKind, signal};

use super::fs::PrivateFile;
use super::os;
use crate::platform::{Detached, LAUNCHER_TIMED_OUT_EXIT_CODE, START_TIMEOUT};

/// Start `program` with `args` to launch the daemon. It gets exactly the
/// variables in `env`, starts in `dir`, reads nothing, and writes its output
/// and errors to `log`. Of this process's open files, only those reach it.
///
/// On Unix the program is the launcher, which detaches the daemon, waits for
/// it to say whether it's listening, and exits with that result. This waits
/// for the launcher, and `Launched::exit_status` gives its exit status.
pub fn launch(
    program: &Path,
    args: &[&OsStr],
    env: &[(OsString, OsString)],
    dir: &Path,
    log: &PrivateFile,
) -> io::Result<Launched> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .envs(env.iter().map(|(name, value)| (name, value)))
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(log.as_fd().try_clone_to_owned()?)
        .stderr(log.as_fd().try_clone_to_owned()?);
    // SAFETY: the hook makes one system call and touches no memory, so it's
    // safe to run between fork and exec.
    unsafe { command.pre_exec(os::close_on_exec_from_3) };
    Ok(Launched {
        status: command.status()?,
    })
}

/// A daemon that `launch` started.
#[derive(Debug)]
pub struct Launched {
    status: ExitStatus,
}

impl Launched {
    /// How the launched process exited. On Unix the launcher has exited by the
    /// time `launch` returns, so this is always `Some`. It exits once the
    /// daemon it detached is listening or has failed, or when `START_TIMEOUT`
    /// has passed without a report, which the status says: the daemon isn't a
    /// child of this process, so only the launcher can.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "Windows returns None while the daemon runs"
    )]
    pub fn exit_status(&mut self) -> io::Result<Option<ExitStatus>> {
        Ok(Some(self.status))
    }
}

/// The exit code of a launcher whose daemon died without reporting.
const NO_REPORT_EXIT_CODE: u8 = 1;

/// The write end of the pipe through which the daemon reports to the
/// launcher, or -1 once it has reported, or in a process that isn't a
/// detached daemon.
static REPORT_FD: AtomicI32 = AtomicI32::new(-1);

/// Tell the launcher how the daemon is doing, so it exits with `code` for the
/// client to see: 0 once the daemon is listening, or the exit code for the
/// error that stops it. Only the first report counts, and without a launcher
/// this does nothing.
pub fn report(code: u8) {
    let fd = REPORT_FD.swap(-1, Ordering::AcqRel);
    if fd < 0 {
        return;
    }
    // SAFETY: `detach` stored a descriptor it owned and nothing else uses,
    // and the swap gives it to this call alone.
    let mut pipe = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    // If the launcher is gone, nobody is left to tell.
    let _ = pipe.write_all(&[code]);
}

/// Wait up to `timeout` for the daemon's report on `reader`, which is its exit
/// code for the launcher, or `LAUNCHER_TIMED_OUT_EXIT_CODE` if none comes. A
/// signal doesn't restart the wait.
fn read_report(reader: OwnedFd, timeout: Duration) -> u8 {
    let mut poll = libc::pollfd {
        fd: reader.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        // Round up, so a wait never ends before the deadline.
        let millis = i32::try_from(left.as_millis() + 1).unwrap_or(i32::MAX);
        // SAFETY: `poll` is one valid descriptor entry.
        match unsafe { libc::poll(&raw mut poll, 1, millis) } {
            0 => return LAUNCHER_TIMED_OUT_EXIT_CODE,
            -1 if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            -1 => return NO_REPORT_EXIT_CODE,
            _ => break,
        }
    }
    // Once the daemon is gone, the pipe is closed and the read gets no byte.
    let mut byte = [0];
    match File::from(reader).read(&mut byte) {
        Ok(1) => byte[0],
        _ => NO_REPORT_EXIT_CODE,
    }
}

/// Move the daemon into a session of its own, away from the terminal and
/// process group of whoever launched it. The process forks, the child starts
/// a new session and forks again, and the grandchild returns `Daemon`. It
/// doesn't lead the session, so it can never get a terminal. The child exits
/// at once, and the original process returns `Launcher` once the daemon has
/// called `report`, with the exit code it reported. If the daemon exits
/// without reporting, the code is a failure code, and if `START_TIMEOUT`
/// passes first, it's `LAUNCHER_TIMED_OUT_EXIT_CODE`.
///
/// # Safety
///
/// The process must have only one thread, because the children run code that
/// isn't safe after forking a process that has more.
pub unsafe fn detach() -> io::Result<Detached> {
    let (reader, writer) = io::pipe()?;
    let (reader, writer) = (OwnedFd::from(reader), OwnedFd::from(writer));
    // SAFETY: the caller guarantees one thread, so the child is a full copy
    // of this process.
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        // In the child, a failure can only reach the parent as the exit code.
        // `_exit` ends the child without running exit handlers, which belong
        // to the parent.
        //
        // SAFETY: setsid and fork have no preconditions here, the caller's
        // guarantee covers the second fork, and `_exit` takes a plain value.
        0 => unsafe {
            if libc::setsid() == -1 {
                libc::_exit(errno_exit_code());
            }
            match libc::fork() {
                -1 => libc::_exit(errno_exit_code()),
                0 => {
                    drop(reader);
                    REPORT_FD.store(writer.into_raw_fd(), Ordering::Release);
                    Ok(Detached::Daemon)
                }
                _ => libc::_exit(0),
            }
        },
        child => {
            // So the pipe closes when the daemon does, if it never reports.
            drop(writer);
            let status = wait_for(child)?;
            match status.code() {
                Some(0) => Ok(Detached::Launcher {
                    exit_code: read_report(reader, START_TIMEOUT),
                }),
                Some(code) => {
                    let error = io::Error::from_raw_os_error(code);
                    Err(io::Error::new(
                        error.kind(),
                        format!("couldn't detach the daemon: {error}"),
                    ))
                }
                None => Err(io::Error::other(format!(
                    "the process detaching the daemon exited with {status}"
                ))),
            }
        }
    }
}

/// The error from the last failed call, as an exit code that `detach` turns
/// back into it.
fn errno_exit_code() -> i32 {
    match io::Error::last_os_error().raw_os_error() {
        Some(code @ 1..=255) => code,
        _ => libc::EIO,
    }
}

/// Wait for the child with the id `pid` to exit.
fn wait_for(pid: libc::pid_t) -> io::Result<ExitStatus> {
    let mut status = 0;
    loop {
        // SAFETY: `status` is writable.
        if unsafe { libc::waitpid(pid, &mut status, 0) } != -1 {
            return Ok(ExitStatus::from_raw(status));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Keep the daemon's memory, and the secrets in it, out of core dumps and
/// away from other processes of the same user, such as a debugger. Returns a
/// warning for each step that failed, since the daemon can run without them.
pub fn harden() -> Vec<String> {
    let mut warnings = Vec::new();
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `no_core` is a valid limit that outlives the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) } != 0 {
        warnings.push(format!(
            "couldn't turn off core dumps: {}",
            io::Error::last_os_error()
        ));
    }
    if let Err(error) = os::make_undumpable() {
        warnings.push(format!(
            "couldn't keep other processes from reading the daemon's memory: {error}"
        ));
    }
    warnings
}

/// Nothing on Unix: what `harden` does covers every thread, including those
/// started later.
pub fn harden_thread() -> io::Result<()> {
    Ok(())
}

/// Keep all of the daemon's memory, now and later, out of swap, so no secret
/// is ever written to disk.
pub fn lock_memory() -> io::Result<()> {
    os::lock_all_memory()
}

/// The request to stop the daemon: `SIGTERM` or `SIGINT`.
#[derive(Debug)]
pub struct StopSignal {
    terminate: Signal,
    interrupt: Signal,
}

impl StopSignal {
    /// Start catching the signals, so they no longer end the process at once.
    /// Must be called within a Tokio runtime.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
        })
    }

    /// Wait until either signal arrives.
    pub async fn wait(&mut self) {
        tokio::select! {
            _ = self.terminate.recv() => {}
            _ = self.interrupt.recv() => {}
        }
    }
}

/// Run `command` in place of this process, so it gets the terminal and its
/// exit code is the one that's reported. Returns only if it couldn't start.
pub fn run_command(mut command: Command) -> io::Error {
    command.exec()
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use super::{
        NO_REPORT_EXIT_CODE, StopSignal, detach, errno_exit_code, harden, harden_thread, launch,
        lock_memory, read_report, report, wait_for,
    };
    use crate::platform::fs::PrivateFile;
    use crate::platform::tests::run_alone;
    use crate::platform::{Detached, LAUNCHER_TIMED_OUT_EXIT_CODE};

    fn sh_args(script: &str) -> [&OsStr; 2] {
        [OsStr::new("-c"), OsStr::new(script)]
    }

    #[test]
    fn launcher_that_fails_is_reported_by_its_exit_status() {
        let temp = tempfile::tempdir().unwrap();
        let log = PrivateFile::open(&temp.path().join("daemon.log")).unwrap();

        let mut launched = launch(
            Path::new("/bin/sh"),
            &sh_args("exit 3"),
            &[],
            temp.path(),
            &log,
        )
        .unwrap();

        let status = launched.exit_status().unwrap();
        assert_eq!(status.and_then(|status| status.code()), Some(3));
    }

    #[test]
    fn descriptors_without_close_on_exec_stay_out_of_the_launcher() {
        let temp = tempfile::tempdir().unwrap();
        let null = File::open("/dev/null").unwrap();
        // SAFETY: dup takes a descriptor that's open.
        let fd = unsafe { libc::dup(null.as_raw_fd()) };
        assert!(fd >= 0, "{}", io::Error::last_os_error());
        // SAFETY: dup succeeded, so `fd` is a new descriptor that nothing else
        // owns.
        let leaky = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: F_GETFD takes no argument and only reads the flags.
        let flags = unsafe { libc::fcntl(leaky.as_raw_fd(), libc::F_GETFD) };
        assert_eq!(flags & libc::FD_CLOEXEC, 0, "dup set close-on-exec");
        let script = format!("if [ -e /proc/self/fd/{fd} ]; then echo open; else echo closed; fi");

        // Without the launcher's hook, the shell gets the descriptor.
        let output = Command::new("/bin/sh").args(sh_args(&script)).output();
        assert_eq!(output.unwrap().stdout, b"open\n");

        let path = temp.path().join("daemon.log");
        let log = PrivateFile::open(&path).unwrap();
        launch(
            Path::new("/bin/sh"),
            &sh_args(&script),
            &[],
            temp.path(),
            &log,
        )
        .unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "closed\n");
    }

    #[test]
    fn detached_daemon_is_in_a_new_session_that_it_does_not_lead() {
        let (mut reader, writer) = io::pipe().unwrap();

        // SAFETY: the test harness has other threads, but after forking, the
        // children make only async-signal-safe calls, which are safe anyway.
        match unsafe { detach() }.unwrap() {
            // SAFETY: getpid, getsid and write take plain values or `ids`,
            // which is readable, and `_exit` ends the daemon before it can
            // return into the test harness.
            Detached::Daemon => unsafe {
                let ids = [libc::getpid(), libc::getsid(0)];
                libc::write(writer.as_raw_fd(), ids.as_ptr().cast(), size_of_val(&ids));
                libc::_exit(0);
            },
            Detached::Launcher { .. } => {
                // The read fails instead of waiting forever if the daemon
                // exits without writing.
                drop(writer);
                let mut ids = [0u8; 8];
                reader.read_exact(&mut ids).unwrap();
                let pid = libc::pid_t::from_ne_bytes(ids[..4].try_into().unwrap());
                let sid = libc::pid_t::from_ne_bytes(ids[4..].try_into().unwrap());

                // SAFETY: getpid and getsid take plain values.
                let (our_pid, our_sid) = unsafe { (libc::getpid(), libc::getsid(0)) };
                assert_ne!(pid, our_pid);
                assert_ne!(sid, our_sid, "the daemon is in the launcher's session");
                assert_ne!(sid, pid, "the daemon leads its session");
            }
        }
    }

    #[test]
    fn launcher_gets_the_code_the_daemon_reports() {
        // SAFETY: as in the test above, the children make only
        // async-signal-safe calls, except `report`, which only writes one
        // byte to a descriptor.
        match unsafe { detach() }.unwrap() {
            // SAFETY: `_exit` ends the daemon before it can return into the
            // test harness.
            Detached::Daemon => unsafe {
                report(3);
                libc::_exit(0);
            },
            Detached::Launcher { exit_code } => assert_eq!(exit_code, 3),
        }
    }

    #[test]
    fn launcher_gets_a_failure_code_from_a_daemon_that_exits_without_reporting() {
        // SAFETY: as in the test above.
        match unsafe { detach() }.unwrap() {
            // SAFETY: `_exit` ends the daemon before it can return into the
            // test harness.
            Detached::Daemon => unsafe { libc::_exit(0) },
            Detached::Launcher { exit_code } => assert_eq!(exit_code, NO_REPORT_EXIT_CODE),
        }
    }

    #[test]
    fn report_without_a_launcher_does_nothing() {
        // This process isn't a detached daemon, so there's no pipe to write to.
        report(5);
        report(0);
    }

    #[test]
    fn harden_thread_has_nothing_to_do_on_unix() {
        assert!(harden_thread().is_ok());
    }

    #[test]
    fn exit_code_for_an_error_keeps_the_errno() {
        // SAFETY: `__errno_location` returns this thread's errno, which is
        // writable.
        unsafe { *libc::__errno_location() = libc::ENOENT };
        assert_eq!(errno_exit_code(), libc::ENOENT);

        // SAFETY: as above.
        unsafe { *libc::__errno_location() = 0 };
        assert_eq!(errno_exit_code(), libc::EIO);

        // SAFETY: as above.
        unsafe { *libc::__errno_location() = 1000 };
        assert_eq!(errno_exit_code(), libc::EIO);
    }

    #[test]
    fn waiting_for_a_process_that_isnt_a_child_fails() {
        // SAFETY: getpid takes no arguments.
        let not_a_child = unsafe { libc::getpid() };

        let error = wait_for(not_a_child).unwrap_err();

        assert_eq!(error.raw_os_error(), Some(libc::ECHILD));
    }

    #[test]
    #[expect(
        clippy::zombie_processes,
        reason = "`wait_for` is what reaps the child"
    )]
    fn waiting_for_a_child_gives_its_status() {
        let child = Command::new("/bin/sh")
            .args(sh_args("exit 7"))
            .spawn()
            .unwrap();
        let pid = libc::pid_t::try_from(child.id()).unwrap();

        let status = wait_for(pid).unwrap();

        assert_eq!(status.code(), Some(7));
    }

    #[test]
    fn launcher_without_a_report_from_a_closed_pipe_gets_a_failure_code() {
        let (reader, writer) = io::pipe().unwrap();
        drop(writer);

        let code = read_report(OwnedFd::from(reader), Duration::from_secs(10));

        assert_eq!(code, NO_REPORT_EXIT_CODE);
    }

    #[test]
    fn launcher_gets_the_byte_the_daemon_wrote() {
        let (reader, mut writer) = io::pipe().unwrap();
        writer.write_all(&[42]).unwrap();

        let code = read_report(OwnedFd::from(reader), Duration::from_secs(10));

        assert_eq!(code, 42);
    }

    #[test]
    fn launcher_times_out_when_the_daemon_neither_reports_nor_exits() {
        let (reader, _writer) = io::pipe().unwrap();
        let wait = Duration::from_millis(200);

        let start = Instant::now();
        let code = read_report(OwnedFd::from(reader), wait);

        assert_eq!(code, LAUNCHER_TIMED_OUT_EXIT_CODE);
        assert!(start.elapsed() >= wait);
    }

    #[test]
    fn hardening_turns_off_core_dumps() {
        assert_eq!(harden(), Vec::<String>::new());

        let mut limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: `limit` is writable.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
        assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));
    }

    #[test]
    fn locking_memory_is_refused_under_a_finite_hard_limit() {
        // Lowering the hard limit can't be undone, but nothing else in the
        // tests locks memory. It also keeps this test from locking any.
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is writable.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) },
            0
        );
        let finite = limit.rlim_max.min(64 * 1024);
        let lowered = libc::rlimit {
            rlim_cur: limit.rlim_cur.min(finite),
            rlim_max: finite,
        };
        // SAFETY: `lowered` is a valid limit that outlives the call.
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &lowered) },
            0
        );

        assert!(lock_memory().is_err());
    }

    #[tokio::test]
    async fn stop_signal_catches_sigterm() {
        let mut stop = StopSignal::new().unwrap();

        // SAFETY: kill takes plain values, and the signal is caught now.
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGTERM) }, 0);

        tokio::time::timeout(Duration::from_secs(10), stop.wait())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn stop_signal_catches_sigint() {
        if !run_alone("platform::unix::process::tests::stop_signal_catches_sigint") {
            return;
        }
        let mut stop = StopSignal::new().unwrap();

        // SAFETY: kill takes plain values, and the signal is caught now.
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGINT) }, 0);

        tokio::time::timeout(Duration::from_secs(10), stop.wait())
            .await
            .unwrap();
    }
}
