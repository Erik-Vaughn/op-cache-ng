//! End-to-end tests that run op-cache with a fake `op` and a daemon of the
//! test's own, which listens where a temporary config says.

#[cfg(windows)]
#[path = "support/privilege.rs"]
mod privilege;
#[path = "support/script.rs"]
mod script;

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
#[cfg(any(windows, target_os = "linux"))]
use std::io;
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use script::write_script;

/// A reference whose value can be cached.
const REFERENCE: &str = "op://vault/item/field";

/// A reference whose value is never cached.
const OTP_REFERENCE: &str = "op://vault/item/totp?attribute=otp";

/// What the fake `op` prints.
const SECRET: &str = "s3cret-value";

/// How long one run of op-cache may take. A run that takes longer is most
/// likely waiting on a daemon that holds its output open.
const RUN_TIMEOUT: Duration = Duration::from_secs(20);

/// How long the daemon may take to finish stopping.
const WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long to wait between checks on the daemon.
const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// A temporary folder with a fake `op` and a config that has op-cache read
/// secrets with it and run its daemon on an endpoint of its own. Dropping it
/// stops the daemon if one is still running.
struct Sandbox {
    dir: tempfile::TempDir,
    /// The daemon's log.
    log: PathBuf,
    /// The daemon's pid file.
    pid: PathBuf,
}

impl Sandbox {
    /// A sandbox whose `op` prints `SECRET` and counts how often it runs.
    fn new() -> Self {
        Self::with_op(&counting_op())
    }

    /// A sandbox whose `op` runs `script`.
    fn with_op(script: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let op = write_script(dir.path(), "op", script);
        let (endpoint, log, pid) = endpoint(dir.path());
        #[cfg(windows)]
        for path in [&log, &pid] {
            remove(path);
        }
        // Literal strings, so a Windows path's backslashes aren't escapes.
        fs::write(
            dir.path().join("config.toml"),
            format!(
                "socket_path = '{}'\nop_path = '{}'\n",
                endpoint.display(),
                op.display()
            ),
        )
        .unwrap();
        Self { dir, log, pid }
    }

    /// The config file.
    fn config(&self) -> PathBuf {
        self.dir.path().join("config.toml")
    }

    /// op-cache with `args`, set to use this sandbox's config. The user's own
    /// `OP_` settings and `op://` references are left out of its environment.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_op-cache"));
        command.args(args).stdin(Stdio::null());
        for (name, value) in env::vars_os() {
            // Windows ignores case in variable names.
            let is_op_var = name
                .to_ascii_uppercase()
                .as_encoded_bytes()
                .starts_with(b"OP_");
            if is_op_var || value.as_encoded_bytes().starts_with(b"op://") {
                command.env_remove(name);
            }
        }
        command.env("OP_CACHE_CONFIG", self.config());
        // op's own config, which the cache's keys depend on, is looked for
        // here.
        #[cfg(unix)]
        command
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"));
        command
    }

    /// Run op-cache with `args`, and return what it printed and how it
    /// exited.
    fn run(&self, args: &[&str]) -> Output {
        finish(self.command(args), args)
    }

    /// Run op-cache with `args` and `vars` added to its environment, and
    /// return what it printed and how it exited.
    fn run_with<V: AsRef<OsStr>>(&self, args: &[&str], vars: &[(&str, V)]) -> Output {
        let mut command = self.command(args);
        for (name, value) in vars {
            command.env(name, value);
        }
        finish(command, args)
    }

    /// Run op-cache with `args`, with `input` on its stdin.
    fn run_with_stdin(&self, args: &[&str], input: &[u8]) -> Output {
        use std::io::Write;

        let mut command = self.command(args);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let input = input.to_vec();
        // Written on another thread, so a run that doesn't read it can't
        // block the test.
        thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || sender.send(child.wait_with_output()));
        receiver
            .recv_timeout(RUN_TIMEOUT)
            .unwrap_or_else(|_| panic!("op-cache {args:?} didn't finish in time"))
            .unwrap()
    }

    /// Run op-cache with `args`, check that it succeeded without a word on
    /// stderr, and return what it printed.
    fn stdout(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(output.status.success(), "op-cache {args:?}: {output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stderr), "", "{args:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Check that no daemon was started, which leaves no log or pid file.
    /// `what` names the case in a failure message.
    fn assert_no_daemon(&self, what: &str) {
        assert!(!self.log.exists(), "{what}");
        assert!(!self.pid.exists(), "{what}");
    }

    /// How many times `op` has run.
    fn op_calls(&self) -> usize {
        fs::read_to_string(self.dir.path().join("op-calls"))
            .map_or(0, |calls| calls.lines().count())
    }

    /// Put a folder where the daemon's log goes, which keeps a daemon from
    /// starting.
    fn block_daemon(&self) {
        #[cfg(unix)]
        fs::DirBuilder::new()
            .mode(0o700)
            .create(self.log.parent().unwrap())
            .unwrap();
        fs::create_dir(&self.log).unwrap();
    }

    /// Write `secret` as what `file_op` prints.
    fn set_secret(&self, secret: &[u8]) {
        fs::write(self.dir.path().join("secret"), secret).unwrap();
    }

    /// Write `show_script` in the sandbox, and return its path.
    fn show(&self) -> String {
        write_script(self.dir.path(), "show", &show_script())
            .into_os_string()
            .into_string()
            .unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // A test that failed may have left its daemon running.
        let _ = self
            .command(&["stop"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        // The daemon's files are in the user's own app data folder, so
        // they're removed with it.
        #[cfg(windows)]
        for path in [&self.log, &self.pid] {
            // A panic while another unwinds aborts the whole test run, so a
            // test that has already failed doesn't wait for the file.
            if thread::panicking() {
                let _ = fs::remove_file(path).or_else(|_| fs::remove_dir(path));
            } else {
                remove(path);
            }
        }
    }
}

/// The endpoint for a sandbox in `dir`, with the daemon's log and pid file.
/// The socket is in a folder of its own, which the client creates private.
#[cfg(unix)]
fn endpoint(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let socket = dir.join("run").join("daemon.sock");
    let log = PathBuf::from(format!("{}.log", socket.display()));
    let pid = PathBuf::from(format!("{}.pid", socket.display()));
    (socket, log, pid)
}

/// The endpoint for a sandbox, with the daemon's log and pid file. Pipe names
/// are shared by the whole machine, so each sandbox gets its own.
#[cfg(windows)]
fn endpoint(_dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let name = format!(
        "op-cache-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let app_dir = Path::new(&env::var_os("LOCALAPPDATA").unwrap()).join("op-cache");
    (
        PathBuf::from(format!(r"\\.\pipe\{name}")),
        app_dir.join(format!("{name}.log")),
        app_dir.join(format!("{name}.pid")),
    )
}

/// Remove the file or empty folder at `path`, if there's one. A daemon that
/// has just stopped listening may still hold its pid file for a moment, so a
/// failure is retried for a while.
#[cfg(windows)]
fn remove(path: &Path) {
    wait_until("the daemon to release its file", || {
        let removed = if path.is_dir() {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        };
        match removed {
            Ok(()) => true,
            Err(error) => error.kind() == io::ErrorKind::NotFound,
        }
    });
}

/// A fake `op` that prints `SECRET` with no newline, and adds a line to
/// `op-calls` beside it each time it runs.
#[cfg(unix)]
fn counting_op() -> String {
    format!("#!/bin/sh\necho call >> \"$(dirname \"$0\")/op-calls\"\nprintf %s '{SECRET}'\n")
}

#[cfg(windows)]
fn counting_op() -> String {
    // `set /p` prints without a newline, but fails for lack of input, hence
    // the explicit exit code.
    format!("echo call>>\"%~dp0op-calls\"\r\n<nul set /p ={SECRET}\r\nexit /b 0")
}

/// A fake `op` that counts how often it runs and prints the reference it's
/// given, or fails for one that contains `missing`.
#[cfg(unix)]
fn echo_op() -> String {
    "#!/bin/sh\n\
     echo call >> \"$(dirname \"$0\")/op-calls\"\n\
     for last; do :; done\n\
     case \"$last\" in\n\
     *missing*) echo '[ERROR] no such item' >&2; exit 1;;\n\
     esac\n\
     printf %s \"$last\"\n"
        .to_owned()
}

#[cfg(windows)]
fn echo_op() -> String {
    // Several of these can run at once, and `cmd` can't add to `op-calls`
    // while another is writing to it, so a line that fails is written again.
    [
        ":count",
        "(echo call>>\"%~dp0op-calls\") 2>nul || goto count",
        ":next",
        "if \"%~2\"==\"\" goto last",
        "shift",
        "goto next",
        ":last",
        "echo %~1| findstr missing >nul && goto missing",
        "<nul set /p =%~1",
        "exit /b 0",
        ":missing",
        ">&2 echo [ERROR] no such item",
        "exit /b 1",
    ]
    .join("\r\n")
}

/// A fake `op` that prints part of a value, then fails with a message.
#[cfg(unix)]
fn failing_op() -> String {
    "#!/bin/sh\nprintf %s partial\necho '[ERROR] no such item' >&2\nexit 1\n".to_owned()
}

#[cfg(windows)]
fn failing_op() -> String {
    "<nul set /p =partial\r\n>&2 echo [ERROR] no such item\r\nexit /b 1".to_owned()
}

/// A fake `op` that prints the file `secret` beside it, byte for byte.
#[cfg(unix)]
fn file_op() -> String {
    "#!/bin/sh\ncat \"$(dirname \"$0\")/secret\"\n".to_owned()
}

#[cfg(windows)]
fn file_op() -> String {
    // `type` copies the file's bytes to a pipe as they are, NULs included.
    "type \"%~dp0secret\"".to_owned()
}

/// A program that prints `arg ` and the argument on a line for each of its
/// arguments, then `OPC_A`, `OPC_B` and `OPC_PLAIN` as `NAME=value` lines.
#[cfg(unix)]
fn show_script() -> String {
    r#"#!/bin/sh
for arg in "$@"; do printf 'arg %s\n' "$arg"; done
printf 'OPC_A=%s\nOPC_B=%s\nOPC_PLAIN=%s\n' "$OPC_A" "$OPC_B" "$OPC_PLAIN"
"#
    .to_owned()
}

#[cfg(windows)]
fn show_script() -> String {
    [
        ":args",
        "if \"%~1\"==\"\" goto vars",
        "echo arg %~1",
        "shift",
        "goto args",
        ":vars",
        "echo OPC_A=%OPC_A%",
        "echo OPC_B=%OPC_B%",
        "echo OPC_PLAIN=%OPC_PLAIN%",
    ]
    .join("\r\n")
}

/// Run `command`, and return what it printed and how it exited. `args` are
/// op-cache's, which name the run when it doesn't finish in time.
fn finish(mut command: Command, args: &[&str]) -> Output {
    let child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The output is read on another thread, so a run that never finishes
    // fails the test instead of hanging it.
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || sender.send(child.wait_with_output()));
    let output = receiver.recv_timeout(RUN_TIMEOUT).unwrap_or_else(|_| {
        panic!(
            "op-cache {args:?} didn't finish within {} s",
            RUN_TIMEOUT.as_secs()
        )
    });
    output.unwrap()
}

/// `stdout`'s lines, without their line endings.
fn lines(stdout: &[u8]) -> Vec<&str> {
    std::str::from_utf8(stdout).unwrap().lines().collect()
}

/// Check that `stderr` is the one-line warning that a read couldn't use the
/// cache.
fn assert_fell_back(stderr: Vec<u8>) {
    assert_one_line(
        stderr,
        "op-cache: couldn't use the cache, so op was asked for the secrets directly: ",
    );
}

/// Check that a successful `read` printed `SECRET` and nothing on stderr.
fn assert_read_secret(output: &Output) {
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, SECRET.as_bytes());
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
}

/// Check that `stderr` is one line that starts with `prefix`.
fn assert_one_line(stderr: Vec<u8>, prefix: &str) {
    let stderr = String::from_utf8(stderr).unwrap();
    assert!(stderr.starts_with(prefix), "{stderr}");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
}

/// Poll `done` until it holds, failing the test if it doesn't soon.
fn wait_until(what: &str, done: impl FnMut() -> bool) {
    wait_until_within(WAIT_TIMEOUT, what, done);
}

/// Poll `done` until it holds, failing the test if it doesn't within
/// `timeout`.
fn wait_until_within(timeout: Duration, what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(POLL_INTERVAL);
    }
}

/// The pid of the daemon in `sandbox`, from its log.
fn daemon_pid(sandbox: &Sandbox) -> u32 {
    let log = fs::read_to_string(&sandbox.log).unwrap();
    log.lines()
        .find_map(|line| line.split_once(" starting with pid ").map(|(_, pid)| pid))
        .and_then(|pid| pid.parse().ok())
        .unwrap_or_else(|| panic!("no pid in the log: {log}"))
}

#[test]
fn daemon_is_restarted_when_the_configs_settings_change() {
    let sandbox = Sandbox::new();
    sandbox.stdout(&["read", "op://vault/item/field"]);
    let old = daemon_pid(&sandbox);
    let mut config = fs::read_to_string(sandbox.config()).unwrap();
    config.push_str("ttl_seconds = 60\n");
    fs::write(sandbox.config(), config).unwrap();

    let status = sandbox.stdout(&["status"]);
    assert!(
        status.contains("restarted with the config's settings"),
        "{status}"
    );
    assert_eq!(daemon_pid(&sandbox), old);

    // The restart empties the cache, so op reads the secret again, and only
    // once: the new daemon has the settings, so it's used as it is.
    for _ in 0..2 {
        sandbox.stdout(&["read", "op://vault/item/field"]);
    }
    assert_ne!(daemon_pid(&sandbox), old);
    assert_eq!(sandbox.op_calls(), 2);
    let status = sandbox.stdout(&["status"]);
    assert!(!status.contains("restarted"), "{status}");
}

#[test]
fn read_prints_the_secret_and_caches_it() {
    let sandbox = Sandbox::new();

    for _ in 0..2 {
        let output = sandbox.run(&["read", REFERENCE]);
        // A read that couldn't use the cache would warn on stderr.
        assert_read_secret(&output);
    }
    assert_eq!(sandbox.op_calls(), 1);
    let log = fs::read_to_string(&sandbox.log).unwrap();
    assert!(log.contains("listening on"), "{log}");

    assert_eq!(sandbox.stdout(&["stop"]), "daemon stopped\n");

    wait_until("the daemon to log that it stopped", || {
        fs::read_to_string(&sandbox.log).is_ok_and(|log| log.trim_end().ends_with(" stopped"))
    });
    let log = fs::read_to_string(&sandbox.log).unwrap();
    assert!(!log.contains(SECRET), "{log}");
}

#[test]
fn read_prints_the_secret_byte_for_byte() {
    // Spaces and line endings at either end, a NUL and a byte that isn't
    // valid UTF-8, then an empty field. Ctrl-Z is left out, as Windows'
    // `type` may stop at it.
    let secrets: [&[u8]; 2] = [b" lead\r\nmid\0dle\xff tail\n", b""];
    for secret in secrets {
        let sandbox = Sandbox::with_op(&file_op());
        sandbox.set_secret(secret);
        let first = sandbox.run(&["read", REFERENCE]);
        // op now prints something else, so the second read shows that the
        // cache gives back the bytes it was given.
        sandbox.set_secret(b"changed");
        let second = sandbox.run(&["read", REFERENCE]);

        for output in [first, second] {
            assert!(output.status.success(), "{output:?}");
            assert_eq!(output.stdout, secret);
            assert_eq!(String::from_utf8_lossy(&output.stderr), "");
        }
    }
}

#[test]
fn value_thats_never_cached_is_read_by_op_each_time() {
    let sandbox = Sandbox::new();

    for _ in 0..2 {
        let output = sandbox.run(&["read", OTP_REFERENCE]);
        assert_read_secret(&output);
    }

    assert_eq!(sandbox.op_calls(), 2);
    sandbox.assert_no_daemon("");
}

#[test]
fn read_prints_several_secrets_in_order_with_a_newline_between() {
    let sandbox = Sandbox::with_op(&echo_op());
    let (a, b, c) = ("op://v/i/a", "op://v/i/b", "op://v/i/c");

    // b is cached first, so the read has a hit between two misses.
    assert_eq!(sandbox.stdout(&["read", b]), b);
    let output = sandbox.run(&["read", a, b, c]);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{a}\n{b}\n{c}")
    );
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    assert_eq!(sandbox.op_calls(), 3, "b was read once");
}

#[test]
fn read_runs_op_once_for_a_reference_given_twice() {
    let sandbox = Sandbox::with_op(&echo_op());
    let (a, b) = ("op://v/i/a", "op://v/i/b");

    let stdout = sandbox.stdout(&["read", "--no-cache", a, b, a]);

    assert_eq!(stdout, format!("{a}\n{b}\n{a}"));
    assert_eq!(sandbox.op_calls(), 2);
}

#[test]
fn read_separator_goes_between_secrets_only() {
    let sandbox = Sandbox::with_op(&echo_op());
    let (a, b) = ("op://v/i/a", "op://v/i/b");

    assert_eq!(
        sandbox.stdout(&["read", "--separator", r"\0", a, b]),
        format!("{a}\0{b}")
    );
    assert_eq!(
        sandbox.stdout(&["read", "--separator=", a, b]),
        format!("{a}{b}")
    );
    assert_eq!(sandbox.stdout(&["read", "--separator", ", ", a]), a);
}

#[test]
fn read_prints_nothing_when_one_of_several_secrets_cant_be_read() {
    let sandbox = Sandbox::with_op(&echo_op());
    let (a, c) = ("op://v/i/a", "op://v/i/c");

    let output = sandbox.run(&["read", a, "op://v/i/missing", c]);

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no such item"), "{stderr}");
    // What was read is cached, so reading again doesn't run op for it.
    let calls = sandbox.op_calls();
    assert_eq!(sandbox.stdout(&["read", a]), a);
    assert_eq!(sandbox.op_calls(), calls);
}

#[test]
fn read_with_no_cache_has_op_read_each_time_and_uses_no_daemon() {
    let sandbox = Sandbox::new();

    for _ in 0..2 {
        let output = sandbox.run(&["read", "--no-cache", REFERENCE]);
        assert_read_secret(&output);
    }

    assert_eq!(sandbox.op_calls(), 2);
    sandbox.assert_no_daemon("");
}

#[test]
fn read_with_no_cache_ignores_and_leaves_what_is_cached() {
    let sandbox = Sandbox::with_op(&file_op());
    sandbox.set_secret(b"old");
    assert_eq!(sandbox.run(&["read", REFERENCE]).stdout, b"old");
    sandbox.set_secret(b"new");

    let fresh = sandbox.run(&["read", "--no-cache", REFERENCE]);
    let cached = sandbox.run(&["read", REFERENCE]);

    assert!(fresh.status.success(), "{fresh:?}");
    assert_eq!(fresh.stdout, b"new");
    assert_eq!(String::from_utf8_lossy(&fresh.stderr), "");
    assert_eq!(cached.stdout, b"old");
    let stats = sandbox.stdout(&["stats"]);
    assert!(stats.contains("Entries:  1\n"), "{stats}");
}

#[test]
fn read_with_refresh_has_op_read_again_and_caches_the_new_value() {
    let sandbox = Sandbox::with_op(&file_op());
    sandbox.set_secret(b"old");
    assert_eq!(sandbox.run(&["read", REFERENCE]).stdout, b"old");
    sandbox.set_secret(b"new");
    assert_eq!(sandbox.run(&["read", REFERENCE]).stdout, b"old");

    let refreshed = sandbox.run(&["read", "--refresh", REFERENCE]);
    let cached = sandbox.run(&["read", REFERENCE]);

    assert!(refreshed.status.success(), "{refreshed:?}");
    assert_eq!(refreshed.stdout, b"new");
    assert_eq!(String::from_utf8_lossy(&refreshed.stderr), "");
    assert_eq!(cached.stdout, b"new");
    let stats = sandbox.stdout(&["stats"]);
    assert!(stats.contains("Entries:  1\n"), "{stats}");
}

/// A value too large for one message can't be stored, and the value it was
/// to replace must not be served afterwards.
#[test]
fn refresh_that_cant_store_leaves_no_old_value() {
    let sandbox = Sandbox::with_op(&file_op());
    sandbox.set_secret(b"old");
    assert_eq!(sandbox.run(&["read", REFERENCE]).stdout, b"old");
    let large = vec![b'x'; 11 * 1024 * 1024];
    sandbox.set_secret(&large);

    let refreshed = sandbox.run(&["read", "--refresh", REFERENCE]);
    sandbox.set_secret(b"new");

    assert!(refreshed.status.success(), "{:?}", refreshed.status);
    assert!(refreshed.stdout == large);
    let stderr = String::from_utf8_lossy(&refreshed.stderr);
    assert!(stderr.contains("couldn't cache"), "{stderr}");
    assert_eq!(sandbox.stdout(&["read", REFERENCE]), "new");
}

#[test]
fn refresh_that_op_fails_leaves_no_old_value() {
    let sandbox = Sandbox::with_op(&file_op());
    sandbox.set_secret(b"old");
    assert_eq!(sandbox.run(&["read", REFERENCE]).stdout, b"old");
    // `op` fails while there's no file to print.
    fs::remove_file(sandbox.dir.path().join("secret")).unwrap();

    let refreshed = sandbox.run(&["read", "--refresh", REFERENCE]);
    sandbox.set_secret(b"new");

    assert!(!refreshed.status.success(), "{refreshed:?}");
    assert_eq!(sandbox.stdout(&["read", REFERENCE]), "new");
}

#[test]
fn refresh_and_no_cache_are_refused_together() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&["read", "--refresh", "--no-cache", REFERENCE]);

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"");
    assert_eq!(sandbox.op_calls(), 0);
}

#[test]
fn read_falls_back_to_op_when_the_cache_cant_be_used() {
    let sandbox = Sandbox::new();
    sandbox.block_daemon();

    let output = sandbox.run(&["read", REFERENCE]);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, SECRET.as_bytes());
    assert_fell_back(output.stderr);
    assert_eq!(sandbox.op_calls(), 1);
}

#[test]
fn refresh_that_cant_use_the_cache_says_old_values_may_remain() {
    let sandbox = Sandbox::new();
    sandbox.block_daemon();

    let output = sandbox.run(&["read", "--refresh", REFERENCE]);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, SECRET.as_bytes());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("op-cache clear"), "{stderr}");
}

#[test]
fn op_failure_is_reported_and_nothing_is_printed() {
    let sandbox = Sandbox::with_op(&failing_op());

    let output = sandbox.run(&["read", REFERENCE]);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(output.stdout, b"");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "op-cache: [ERROR] no such item\n"
    );
}

#[test]
fn op_failure_keeps_the_warning_that_the_cache_couldnt_be_used() {
    let sandbox = Sandbox::with_op(&failing_op());
    sandbox.block_daemon();

    let output = sandbox.run(&["read", REFERENCE]);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(output.stdout, b"");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let [warning, error] = stderr.lines().collect::<Vec<_>>()[..] else {
        panic!("{stderr}");
    };
    assert!(
        warning.starts_with("op-cache: couldn't use the cache"),
        "{stderr}"
    );
    assert_eq!(error, "op-cache: [ERROR] no such item");
}

/// op's config file lists the accounts signed in and the one used last, so
/// a change to it has op read the secret again. This checks the order of the
/// folders op searches, which needs the sandbox to be the home folder, as it
/// is only on Unix.
#[cfg(unix)]
#[test]
fn secret_is_read_again_when_ops_config_changes() {
    let sandbox = Sandbox::new();
    let home = sandbox.dir.path();
    let write_config = |dir: &Path, contents: &str| {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("config"), contents).unwrap();
    };
    // Read the secret, and return how many times op has run.
    let read = |vars: &[(&str, &Path)]| {
        let output = sandbox.run_with(&["read", REFERENCE], vars);
        assert_read_secret(&output);
        sandbox.op_calls()
    };

    assert_eq!(read(&[]), 1);

    // `$XDG_CONFIG_HOME/op` is the last place op looks.
    let xdg = home.join("config").join("op");
    write_config(&xdg, "first");
    assert_eq!(read(&[]), 2);
    assert_eq!(read(&[]), 2);
    write_config(&xdg, "second");
    assert_eq!(read(&[]), 3);

    // `~/.config/op` comes before it, so its file is the one that counts.
    let home_config = home.join(".config").join("op");
    write_config(&home_config, "third");
    assert_eq!(read(&[]), 4);
    write_config(&xdg, "fourth");
    assert_eq!(read(&[]), 4);
}

/// `OP_CONFIG_DIR` is the only place op looks for its config when it's set,
/// so a change to the file there has op read the secret again.
#[test]
fn secret_is_read_again_when_the_config_in_op_config_dir_changes() {
    let sandbox = Sandbox::new();
    let own = sandbox.dir.path().join("own");
    fs::create_dir(&own).unwrap();
    let read = || {
        let output = sandbox.run_with(&["read", REFERENCE], &[("OP_CONFIG_DIR", &own)]);
        assert_read_secret(&output);
        sandbox.op_calls()
    };

    fs::write(own.join("config"), "first").unwrap();
    assert_eq!(read(), 1);
    assert_eq!(read(), 1);
    fs::write(own.join("config"), "second").unwrap();
    assert_eq!(read(), 2);
}

/// When `op` signs in to another account while it reads, which changes its
/// config file, what it read isn't cached under the key made before it ran.
/// Otherwise a switch back to the first account would be given the value read
/// for the second.
#[cfg(unix)]
#[test]
fn secret_read_while_the_account_changes_is_not_cached() {
    // This `op` switches accounts as it reads, then prints `SECRET`.
    let script = format!(
        "#!/bin/sh\n\
         echo call >> \"$(dirname \"$0\")/op-calls\"\n\
         echo second > \"$(dirname \"$0\")/config/op/config\"\n\
         printf %s '{SECRET}'\n"
    );
    let sandbox = Sandbox::with_op(&script);
    // `$XDG_CONFIG_HOME/op` is where op-cache looks for op's config here.
    let op_config = sandbox.dir.path().join("config").join("op");
    fs::create_dir_all(&op_config).unwrap();
    let read = || {
        let output = sandbox.run(&["read", REFERENCE]);
        assert_read_secret(&output);
        sandbox.op_calls()
    };

    fs::write(op_config.join("config"), "first").unwrap();
    assert_eq!(read(), 1);

    // Back to the first account: nothing was cached for it.
    fs::write(op_config.join("config"), "first").unwrap();
    assert_eq!(read(), 2);

    // The config now names the second account and op leaves it unchanged, so
    // this read is cached and the next one is a hit.
    assert_eq!(read(), 3);
    assert_eq!(read(), 3);
}

/// A secret cached for one identity is never given to another, so changing
/// the account, a token or which accounts have sessions has op read it again.
#[test]
fn secret_is_read_again_for_another_identity() {
    let sandbox = Sandbox::new();
    let show = sandbox.show();
    // Read the secret with `args` after the reference and `vars` added, and
    // return how many times op has run.
    let read = |args: &[&str], vars: &[(&str, &str)]| {
        let output = sandbox.run_with(&[&["read", REFERENCE][..], args].concat(), vars);
        assert_read_secret(&output);
        sandbox.op_calls()
    };

    assert_eq!(read(&[], &[]), 1);
    assert_eq!(read(&[], &[]), 1);

    // The account counts whether it comes from `--account` or `OP_ACCOUNT`,
    // and `--account` wins.
    assert_eq!(read(&["--account", "team"], &[]), 2);
    assert_eq!(read(&[], &[("OP_ACCOUNT", "team")]), 2);
    assert_eq!(read(&["--account", "team"], &[("OP_ACCOUNT", "other")]), 2);
    assert_eq!(read(&[], &[("OP_ACCOUNT", "other")]), 3);

    // `run` reads with its own `--account` too.
    let output = sandbox.run_with(
        &["run", "--account", "fresh", &show],
        &[("OPC_A", REFERENCE)],
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(sandbox.op_calls(), 4);
    assert_eq!(read(&["--account", "fresh"], &[]), 4);

    // Each token is an identity of its own.
    assert_eq!(read(&[], &[("OP_SERVICE_ACCOUNT_TOKEN", "token-1")]), 5);
    assert_eq!(read(&[], &[("OP_SERVICE_ACCOUNT_TOKEN", "token-2")]), 6);
    assert_eq!(read(&[], &[("OP_SERVICE_ACCOUNT_TOKEN", "token-1")]), 6);

    // An `OP_SESSION_*` name says which account is signed in, but its token
    // changes with each sign-in, so only the name counts.
    assert_eq!(read(&[], &[("OP_SESSION_team", "token-1")]), 7);
    assert_eq!(read(&[], &[("OP_SESSION_team", "token-2")]), 7);
    assert_eq!(read(&[], &[("OP_SESSION_other", "token-1")]), 8);
}

/// Check that the daemon in `sandbox` stopped for `reason` and cleaned up:
/// its pid file is kept but emptied, its log ends with its stopping, nothing
/// is listening, and the next read starts a new daemon with an empty cache.
fn assert_stopped_cleanly(sandbox: &Sandbox, reason: &str) {
    wait_until("the daemon to empty its pid file", || {
        fs::read(&sandbox.pid).is_ok_and(|pid| pid.is_empty())
    });
    let log = fs::read_to_string(&sandbox.log).unwrap();
    let stopping = format!(" stopping because {reason}");
    assert!(log.lines().any(|line| line.ends_with(&stopping)), "{log}");
    assert!(log.trim_end().ends_with(" stopped"), "{log}");
    // Dropping the listener removes the socket.
    #[cfg(unix)]
    assert!(!sandbox.dir.path().join("run").join("daemon.sock").exists());
    assert_eq!(sandbox.stdout(&["status"]), "daemon not running\n");

    let op_calls = sandbox.op_calls();
    assert_eq!(sandbox.stdout(&["read", REFERENCE]), SECRET);
    assert_eq!(sandbox.op_calls(), op_calls + 1);
}

#[test]
fn stop_cleans_up() {
    let sandbox = Sandbox::new();
    assert_eq!(sandbox.stdout(&["read", REFERENCE]), SECRET);

    assert_eq!(sandbox.stdout(&["stop"]), "daemon stopped\n");

    assert_stopped_cleanly(&sandbox, "a client asked");
}

#[cfg(unix)]
#[test]
fn sigterm_cleans_up() {
    let sandbox = Sandbox::new();
    assert_eq!(sandbox.stdout(&["read", REFERENCE]), SECRET);
    let pid = fs::read_to_string(&sandbox.pid).unwrap();
    let pid: libc::pid_t = pid
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("no pid in the pid file: {pid:?}"));

    // SAFETY: `kill` only sends a signal. The daemon has just served a read
    // and nothing has stopped it, so the pid is still its own.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);

    assert_stopped_cleanly(&sandbox, "the daemon was told to");
}

/// The daemon checks its socket on its 30-second maintenance tick, so this
/// waits a little longer than that.
#[cfg(unix)]
#[test]
fn daemon_stops_when_its_socket_is_deleted() {
    let sandbox = Sandbox::new();
    assert_eq!(sandbox.stdout(&["read", REFERENCE]), SECRET);

    fs::remove_file(sandbox.dir.path().join("run").join("daemon.sock")).unwrap();
    assert_eq!(sandbox.stdout(&["status"]), "daemon not running\n");

    wait_until_within(
        Duration::from_secs(40),
        "the orphaned daemon to empty its pid file",
        || fs::read(&sandbox.pid).is_ok_and(|pid| pid.is_empty()),
    );
    assert_stopped_cleanly(&sandbox, "its socket was deleted or replaced");
}

#[test]
fn commands_that_read_no_secret_start_no_daemon() {
    let sandbox = Sandbox::new();

    for command in ["status", "stats", "clear", "stop"] {
        assert_eq!(
            sandbox.stdout(&[command]),
            "daemon not running\n",
            "{command}"
        );
        sandbox.assert_no_daemon(command);
    }
}

#[test]
fn status_names_the_running_daemon() {
    let sandbox = Sandbox::new();
    assert_eq!(sandbox.stdout(&["read", REFERENCE]), SECRET);

    let status = sandbox.stdout(&["status"]);

    assert_eq!(
        status,
        format!(
            "daemon running (pid {}, version {})\n",
            daemon_pid(&sandbox),
            env!("CARGO_PKG_VERSION")
        )
    );
}

/// The daemon keeps other processes of the user's out of its memory, and
/// keeps its memory out of crash dumps. This checks it from outside, as such
/// a process would see it.
#[test]
fn daemon_hardens_itself() {
    let sandbox = Sandbox::new();
    assert_eq!(sandbox.stdout(&["read", REFERENCE]), SECRET);
    let pid = daemon_pid(&sandbox);

    // Each step the daemon couldn't take would be a warning here.
    let log = fs::read_to_string(&sandbox.log).unwrap();
    assert!(!log.contains("warning:"), "{log}");

    // An undumpable process's memory can't be read through `/proc` by a
    // process of the same user, unless it runs as root.
    #[cfg(target_os = "linux")]
    {
        let error = fs::read(format!("/proc/{pid}/environ")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        let limits = fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
        let core = limits
            .lines()
            .find(|line| line.starts_with("Max core file size"))
            .unwrap_or_else(|| panic!("no core file size in the limits: {limits}"));
        // The soft and hard limits follow the limit's four-word name.
        let core_limits: Vec<_> = core.split_whitespace().skip(4).take(2).collect();
        assert_eq!(core_limits, ["0", "0"], "{core}");
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::{FromRawHandle, OwnedHandle};
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
        };

        let open = |access| {
            // SAFETY: OpenProcess takes only plain values.
            let process = unsafe { OpenProcess(access, 0, pid) };
            if process.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: OpenProcess succeeded, so `process` is a new handle
            // that nothing else owns.
            Ok(unsafe { OwnedHandle::from_raw_handle(process) })
        };
        // The daemon lets the user's processes see that it's running, which
        // also shows that the pid is its own.
        open(PROCESS_QUERY_LIMITED_INFORMATION).unwrap();
        // With the debug privilege, as on the GitHub Actions runners, any
        // process can be opened whatever its access list says.
        if privilege::debug_privilege_enabled() {
            eprintln!("skipped: the debug privilege is enabled, so access lists don't apply");
            return;
        }
        let error = open(PROCESS_VM_READ).unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(ERROR_ACCESS_DENIED.cast_signed()),
            "{error}"
        );
    }
}

#[test]
fn stats_count_lookups_and_clear_empties_the_cache() {
    let sandbox = Sandbox::new();
    for _ in 0..2 {
        assert_eq!(sandbox.stdout(&["read", REFERENCE]), SECRET);
    }

    assert_eq!(
        sandbox.stdout(&["stats"]),
        format!(
            "Cache Statistics:\n  \
             Entries:  1\n  \
             Size:     {} bytes\n  \
             Hits:     1\n  \
             Misses:   1\n  \
             Hit Rate: 50.0%\n",
            SECRET.len()
        )
    );

    assert_eq!(sandbox.stdout(&["clear"]), "cache cleared\n");
    assert_eq!(
        sandbox.stdout(&["stats"]),
        "Cache Statistics:\n  \
         Entries:  0\n  \
         Size:     0 bytes\n  \
         Hits:     0\n  \
         Misses:   0\n  \
         Hit Rate: n/a\n"
    );

    // The cache is empty, so op reads the secret again.
    assert_eq!(sandbox.stdout(&["read", REFERENCE]), SECRET);
    assert_eq!(sandbox.op_calls(), 2);
}

#[test]
fn config_that_cant_be_used_is_reported_on_one_line() {
    let sandbox = Sandbox::new();
    let config = sandbox.config();
    // The sandbox's own endpoint stays in the config, so nothing here can
    // reach the user's daemon.
    let text = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("{text}ttl_seconds = 0\n")).unwrap();

    let output = sandbox.run(&["read", REFERENCE]);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(output.stdout, b"");
    assert_one_line(output.stderr, &format!("op-cache: {}: ", config.display()));
    assert_eq!(sandbox.op_calls(), 0);
}

#[test]
fn run_gives_the_command_its_secrets_and_caches_them() {
    let sandbox = Sandbox::new();
    let show = sandbox.show();
    let vars = [
        ("OPC_A", REFERENCE),
        ("OPC_B", REFERENCE),
        ("OPC_PLAIN", "see op://vault/item/field"),
    ];

    for _ in 0..2 {
        let output = sandbox.run_with(&["run", &show], &vars);
        assert!(output.status.success(), "{output:?}");
        // A run that couldn't use the cache would warn here.
        assert_eq!(String::from_utf8_lossy(&output.stderr), "");
        assert_eq!(
            lines(&output.stdout),
            [
                format!("OPC_A={SECRET}"),
                format!("OPC_B={SECRET}"),
                "OPC_PLAIN=see op://vault/item/field".to_owned(),
            ]
        );
    }
    // Both variables hold the same reference, so it's read once, and then
    // it's in the cache.
    assert_eq!(sandbox.op_calls(), 1);
}

#[test]
fn run_passes_the_commands_arguments_as_they_are() {
    let sandbox = Sandbox::new();
    let show = sandbox.show();

    let output = sandbox.run_with(
        &[
            "run",
            "--account",
            "team",
            &show,
            "--account",
            "two words",
            "-x",
        ],
        &[("OPC_A", REFERENCE)],
    );

    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    assert_eq!(
        lines(&output.stdout),
        [
            "arg --account".to_owned(),
            "arg two words".to_owned(),
            "arg -x".to_owned(),
            format!("OPC_A={SECRET}"),
            "OPC_B=".to_owned(),
            "OPC_PLAIN=".to_owned(),
        ]
    );
}

#[test]
fn run_exits_as_the_command_does() {
    let sandbox = Sandbox::new();
    #[cfg(unix)]
    let args = ["run", "sh", "-c", "exit 7"];
    #[cfg(windows)]
    let args = ["run", "cmd", "/C", "exit", "7"];

    let output = sandbox.run(&args);

    assert_eq!(output.status.code(), Some(7), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
}

#[test]
fn run_with_no_references_reads_nothing() {
    let sandbox = Sandbox::new();
    let show = sandbox.show();

    let output = sandbox.run_with(&["run", &show], &[("OPC_PLAIN", "plain")]);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    assert_eq!(
        lines(&output.stdout),
        ["OPC_A=", "OPC_B=", "OPC_PLAIN=plain"]
    );
    assert_eq!(sandbox.op_calls(), 0);
    sandbox.assert_no_daemon("");
}

#[test]
fn run_has_op_read_a_value_thats_never_cached_each_time() {
    let sandbox = Sandbox::new();
    let show = sandbox.show();

    for _ in 0..2 {
        let output = sandbox.run_with(&["run", &show], &[("OPC_A", OTP_REFERENCE)]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stderr), "");
        assert_eq!(lines(&output.stdout)[0], format!("OPC_A={SECRET}"));
    }

    assert_eq!(sandbox.op_calls(), 2);
    sandbox.assert_no_daemon("");
}

#[test]
fn run_with_no_cache_has_op_read_each_time_and_uses_no_daemon() {
    let sandbox = Sandbox::new();
    let show = sandbox.show();

    for _ in 0..2 {
        let output = sandbox.run_with(&["run", "--no-cache", &show], &[("OPC_A", REFERENCE)]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stderr), "");
        assert_eq!(lines(&output.stdout)[0], format!("OPC_A={SECRET}"));
    }

    assert_eq!(sandbox.op_calls(), 2);
    sandbox.assert_no_daemon("");
}

#[test]
fn run_env_file_sets_variables_over_the_environment_and_reads_its_references() {
    let sandbox = Sandbox::new();
    let show = sandbox.show();
    let file = sandbox.dir.path().join("first.env");
    let later = sandbox.dir.path().join("later.env");
    fs::write(
        &file,
        format!("# a comment\nexport OPC_A = {REFERENCE}\nOPC_B=ignored\nOPC_PLAIN=\"x-$OPC_B\"\n"),
    )
    .unwrap();
    fs::write(&later, "OPC_B=from the later file # not this\n").unwrap();
    let (file, later) = (file.to_str().unwrap(), later.to_str().unwrap());
    // The environment's `OPC_A` is a reference too, which the file hides, so
    // it's never read. `$OPC_B` is the value the file set above it.
    let vars = [("OPC_A", OTP_REFERENCE), ("OPC_B", "from-env")];

    for _ in 0..2 {
        let output = sandbox.run_with(
            &["run", "--env-file", file, "--env-file", later, &show],
            &vars,
        );
        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stderr), "");
        assert_eq!(
            lines(&output.stdout),
            [
                format!("OPC_A={SECRET}"),
                "OPC_B=from the later file".to_owned(),
                "OPC_PLAIN=x-ignored".to_owned(),
            ]
        );
    }
    // The reference is read once, and then it's in the cache.
    assert_eq!(sandbox.op_calls(), 1);
}

#[test]
fn run_env_file_without_references_reads_nothing() {
    let sandbox = Sandbox::new();
    let show = sandbox.show();
    let file = sandbox.dir.path().join("plain.env");
    fs::write(&file, "OPC_PLAIN=plain\n").unwrap();

    let output = sandbox.run(&["run", "--env-file", file.to_str().unwrap(), &show]);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    assert_eq!(
        lines(&output.stdout),
        ["OPC_A=", "OPC_B=", "OPC_PLAIN=plain"]
    );
    assert_eq!(sandbox.op_calls(), 0);
    sandbox.assert_no_daemon("");
}

#[test]
fn run_stops_when_an_env_file_cant_be_used() {
    let sandbox = Sandbox::new();
    let show = sandbox.show();
    let bad = sandbox.dir.path().join("bad.env");
    fs::write(&bad, format!("OPC_A={REFERENCE}\nBAD LINE\n")).unwrap();
    let missing = sandbox.dir.path().join("missing.env");

    for (file, expected) in [
        (&bad, ": line 2, column 5: expected '='"),
        (&missing, "can't read "),
    ] {
        let output = sandbox.run(&["run", "--env-file", file.to_str().unwrap(), &show]);

        assert_eq!(output.status.code(), Some(1), "{output:?}");
        // The command never ran, and no secret was read.
        assert_eq!(output.stdout, b"");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.starts_with("op-cache: "), "{stderr}");
        assert!(stderr.contains(file.to_str().unwrap()), "{stderr}");
        assert!(stderr.contains(expected), "{stderr}");
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
    }
    assert_eq!(sandbox.op_calls(), 0);
}

#[test]
fn run_falls_back_to_op_when_the_cache_cant_be_used() {
    let sandbox = Sandbox::new();
    sandbox.block_daemon();
    let show = sandbox.show();

    let output = sandbox.run_with(&["run", &show], &[("OPC_A", REFERENCE)]);

    assert!(output.status.success(), "{output:?}");
    assert_fell_back(output.stderr);
    assert_eq!(lines(&output.stdout)[0], format!("OPC_A={SECRET}"));
    assert_eq!(sandbox.op_calls(), 1);
}

#[test]
fn run_stops_when_op_fails() {
    let sandbox = Sandbox::with_op(&failing_op());
    let show = sandbox.show();

    let output = sandbox.run_with(&["run", &show], &[("OPC_A", REFERENCE)]);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    // The command never ran.
    assert_eq!(output.stdout, b"");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "op-cache: [ERROR] no such item\n"
    );
}

#[test]
fn program_that_cant_be_started_is_reported() {
    let sandbox = Sandbox::new();
    let missing = sandbox.dir.path().join("no-such-program");
    let missing = missing.to_str().unwrap();

    let output = sandbox.run(&["run", missing]);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_one_line(
        output.stderr,
        &format!("op-cache: couldn't run {missing}: "),
    );
}

#[test]
fn reference_that_isnt_utf8_is_refused() {
    let sandbox = Sandbox::new();
    let show = sandbox.show();
    // A lone surrogate on Windows, where a value is UTF-16, and a byte that
    // can't start a character on Unix.
    #[cfg(windows)]
    let reference = {
        use std::os::windows::ffi::OsStringExt;
        let mut wide: Vec<u16> = REFERENCE.encode_utf16().collect();
        wide.push(0xD800);
        OsString::from_wide(&wide)
    };
    #[cfg(unix)]
    let reference = {
        use std::os::unix::ffi::OsStringExt;
        let mut bytes = REFERENCE.as_bytes().to_vec();
        bytes.push(0xFF);
        OsString::from_vec(bytes)
    };

    let output = sandbox.run_with(&["run", &show], &[("OPC_A", &reference)]);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(output.stdout, b"");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "op-cache: OPC_A holds a secret reference that isn't valid UTF-8\n"
    );
    assert_eq!(sandbox.op_calls(), 0);
}

#[test]
fn secret_a_variable_cant_hold_is_refused() {
    let cases: &[(&[u8], &str)] = &[
        (
            b"hunter\0two",
            "contains a NUL byte, which an environment variable can't hold",
        ),
        #[cfg(windows)]
        (
            b"caf\xe9",
            "isn't valid UTF-8, which an environment variable on Windows has to be",
        ),
    ];

    for (secret, problem) in cases {
        // A sandbox each, so the second secret isn't the first from the
        // cache.
        let sandbox = Sandbox::with_op(&file_op());
        sandbox.set_secret(secret);
        let show = sandbox.show();

        let output = sandbox.run_with(&["run", &show], &[("OPC_A", REFERENCE)]);

        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(output.stdout, b"", "{problem}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!("op-cache: the secret for OPC_A {problem}\n")
        );
    }
}

#[cfg(unix)]
#[test]
fn run_passes_bytes_that_arent_utf8_through_on_unix() {
    use std::os::unix::ffi::OsStrExt;

    let sandbox = Sandbox::with_op(&file_op());
    sandbox.set_secret(b"caf\xe9\xff");
    let show = sandbox.show();

    let output = sandbox.run_with(
        &["run", &show],
        &[
            ("OPC_A", OsStr::new(REFERENCE)),
            ("OPC_PLAIN", OsStr::from_bytes(b"\xffplain")),
        ],
    );

    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    assert_eq!(
        output.stdout,
        b"OPC_A=caf\xe9\xff\nOPC_B=\nOPC_PLAIN=\xffplain\n"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn run_leaves_the_command_no_child_process() {
    // `run` starts the daemon's launcher and op, then becomes the command.
    // Either one it didn't wait for would stay the command's child, defunct
    // once it exits, for as long as the command runs. The shell lists its
    // children with builtins only, so it starts none of its own.
    let script = r#"children=/proc/$$/task/$$/children
[ -r "$children" ] || exit 3
read -r pids < "$children"
printf 'children=[%s]\n' "$pids""#;
    let sandbox = Sandbox::new();

    let output = sandbox.run_with(&["run", "sh", "-c", script], &[("OPC_A", REFERENCE)]);

    assert!(output.status.success(), "{output:?}");
    // A run that couldn't use the cache would warn here, so the daemon was
    // started.
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    assert_eq!(lines(&output.stdout), ["children=[]"]);
    assert_eq!(sandbox.op_calls(), 1);
}

#[test]
fn inject_fills_in_a_template_from_stdin_and_caches_the_secrets() {
    let sandbox = Sandbox::with_op(&echo_op());
    let template =
        "a: {{ op://v/i/a }}\nb: {{op://v/i/b}}\na again: {{ op://v/i/a }}\nbare: op://v/i/c\n";

    for _ in 0..2 {
        let output = sandbox.run_with_stdin(&["inject"], template.as_bytes());
        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stderr), "");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "a: op://v/i/a\nb: op://v/i/b\na again: op://v/i/a\nbare: op://v/i/c\n"
        );
    }
    // a is read once however often it's used, and both are cached after that.
    assert_eq!(sandbox.op_calls(), 2);
}

#[cfg(unix)]
#[test]
fn inject_reads_a_template_file_and_writes_a_private_output_file() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = Sandbox::with_op(&echo_op());
    let input = sandbox.dir.path().join("in.tpl");
    let out = sandbox.dir.path().join("out.txt");
    fs::write(&input, "x={{ op://v/i/a }}\n").unwrap();
    let (input_arg, out_arg) = (input.to_str().unwrap(), out.to_str().unwrap());

    let output = sandbox.run(&["inject", "-i", input_arg, "-o", out_arg]);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"");
    assert_eq!(fs::read_to_string(&out).unwrap(), "x=op://v/i/a\n");
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // A file that's there is kept unless --force says otherwise.
    fs::write(&out, "old").unwrap();
    let output = sandbox.run(&["inject", "-i", input_arg, "-o", out_arg]);
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("already exists"), "{stderr}");
    assert_eq!(fs::read_to_string(&out).unwrap(), "old");

    let output = sandbox.run(&[
        "inject",
        "-f",
        "--file-mode",
        "640",
        "-i",
        input_arg,
        "-o",
        out_arg,
    ]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read_to_string(&out).unwrap(), "x=op://v/i/a\n");

    // The mode is for a file that's created.
    fs::remove_file(&out).unwrap();
    let output = sandbox.run(&[
        "inject",
        "--file-mode",
        "640",
        "-i",
        input_arg,
        "-o",
        out_arg,
    ]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

#[cfg(windows)]
#[test]
fn inject_writes_an_output_file_and_replaces_it_only_with_force() {
    let sandbox = Sandbox::with_op(&echo_op());
    let input = sandbox.dir.path().join("in.tpl");
    let out = sandbox.dir.path().join("out.txt");
    fs::write(&input, "x={{ op://v/i/a }}\n").unwrap();
    let (input_arg, out_arg) = (input.to_str().unwrap(), out.to_str().unwrap());

    let output = sandbox.run(&["inject", "-i", input_arg, "-o", out_arg]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"");
    assert_eq!(fs::read_to_string(&out).unwrap(), "x=op://v/i/a\n");

    fs::write(&out, "old").unwrap();
    let output = sandbox.run(&["inject", "-i", input_arg, "-o", out_arg]);
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("already exists"), "{stderr}");
    assert_eq!(fs::read_to_string(&out).unwrap(), "old");

    let output = sandbox.run(&["inject", "-f", "-i", input_arg, "-o", out_arg]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read_to_string(&out).unwrap(), "x=op://v/i/a\n");
}

#[cfg(unix)]
#[test]
fn inject_gives_a_new_file_its_mode_whatever_the_umask() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = Sandbox::new();
    let out = sandbox.dir.path().join("out.txt");
    let args = ["inject", "--file-mode", "640", "-o", out.to_str().unwrap()];
    // A shell sets the umask, which in this process would be every test's.
    let inject = sandbox.command(&args);
    let mut shell = Command::new("sh");
    shell
        .args(["-c", r#"umask 077 && exec "$@""#, "sh"])
        .arg(inject.get_program())
        .args(inject.get_args())
        .stdin(Stdio::null());
    for (name, value) in inject.get_envs() {
        match value {
            Some(value) => shell.env(name, value),
            None => shell.env_remove(name),
        };
    }

    let output = finish(shell, &args);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

#[cfg(unix)]
#[test]
fn inject_writes_nothing_when_a_secret_cant_be_read() {
    let sandbox = Sandbox::with_op(&echo_op());
    let out = sandbox.dir.path().join("out.txt");
    let template = "{{ op://v/i/a }} {{ op://v/i/missing }}";

    let output = sandbox.run_with_stdin(&["inject"], template.as_bytes());
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no such item"), "{stderr}");

    let output = sandbox.run_with_stdin(
        &["inject", "-o", out.to_str().unwrap()],
        template.as_bytes(),
    );
    assert!(!output.status.success(), "{output:?}");
    assert!(!out.exists(), "a failed read leaves no file");
}

#[cfg(unix)]
#[test]
fn inject_reports_a_missing_output_folder_before_reading_anything() {
    let sandbox = Sandbox::new();
    let out = sandbox.dir.path().join("missing").join("out.txt");
    let out = out.to_str().unwrap();
    let template = format!("{{{{ {REFERENCE} }}}}");

    for args in [
        &["inject", "-o", out][..],
        &["inject", "--force", "-o", out],
    ] {
        let output = sandbox.run_with_stdin(args, template.as_bytes());
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_one_line(output.stderr, "op-cache: can't write ");
    }

    assert_eq!(sandbox.op_calls(), 0);
}

#[cfg(unix)]
#[test]
fn inject_checks_where_a_dangling_output_link_leads_before_reading() {
    use std::os::unix::fs::symlink;

    let sandbox = Sandbox::new();
    let link = sandbox.dir.path().join("link");
    let link_arg = link.to_str().unwrap();
    let template = format!("{{{{ {REFERENCE} }}}}");
    symlink("missing/out.txt", &link).unwrap();

    for args in [
        &["inject", "-o", link_arg][..],
        &["inject", "--force", "-o", link_arg],
    ] {
        let output = sandbox.run_with_stdin(args, template.as_bytes());
        assert_eq!(output.status.code(), Some(1), "{output:?}");
    }
    assert_eq!(sandbox.op_calls(), 0);

    // With the folder there, `--force` makes the file the link leads to.
    fs::create_dir(sandbox.dir.path().join("missing")).unwrap();
    let args = ["inject", "--force", "-o", link_arg];
    let output = sandbox.run_with_stdin(&args, template.as_bytes());
    assert!(output.status.success(), "{output:?}");
    let target = sandbox.dir.path().join("missing/out.txt");
    assert_eq!(fs::read_to_string(target).unwrap(), SECRET);
}

#[test]
fn inject_forced_onto_a_folder_fails_before_reading_anything() {
    let sandbox = Sandbox::new();
    let out = sandbox.dir.path().join("folder");
    fs::create_dir(&out).unwrap();
    let args = ["inject", "--force", "-o", out.to_str().unwrap()];
    let template = format!("{{{{ {REFERENCE} }}}}");

    let output = sandbox.run_with_stdin(&args, template.as_bytes());

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_one_line(output.stderr, "op-cache: can't write ");
    assert_eq!(sandbox.op_calls(), 0);
}

#[test]
fn inject_to_a_missing_folder_named_with_a_separator_fails_before_reading_anything() {
    let sandbox = Sandbox::new();
    let out = format!("{}/", sandbox.dir.path().join("missing").display());
    let template = format!("{{{{ {REFERENCE} }}}}");

    for args in [
        &["inject", "-o", &out][..],
        &["inject", "--force", "-o", &out],
    ] {
        let output = sandbox.run_with_stdin(args, template.as_bytes());
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert_one_line(output.stderr, "op-cache: can't write ");
    }

    assert_eq!(sandbox.op_calls(), 0);
}

#[cfg(unix)]
#[test]
fn inject_finds_an_output_it_cant_write_before_reading_anything() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = Sandbox::new();
    let folder = sandbox.dir.path().join("read-only");
    fs::create_dir(&folder).unwrap();
    let file = sandbox.dir.path().join("read-only.txt");
    fs::write(&file, "old").unwrap();
    let in_folder = folder.join("there.txt");
    fs::write(&in_folder, "old").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
    // Root can write to them anyway.
    if fs::OpenOptions::new().write(true).open(&file).is_ok() {
        return;
    }
    let new = folder.join("new.txt");
    let (new, file_arg) = (new.to_str().unwrap(), file.to_str().unwrap());
    let template = format!("{{{{ {REFERENCE} }}}}");

    for args in [
        &["inject", "-o", new][..],
        &["inject", "--force", "-o", new],
        &["inject", "--force", "-o", in_folder.to_str().unwrap()],
        &["inject", "--force", "-o", file_arg],
    ] {
        let output = sandbox.run_with_stdin(args, template.as_bytes());
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert_one_line(output.stderr, "op-cache: can't write ");
    }

    assert_eq!(sandbox.op_calls(), 0);
    assert_eq!(fs::read_to_string(&file).unwrap(), "old");
    // So the sandbox can be removed.
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn inject_with_no_references_reads_nothing_and_copies_the_template() {
    let sandbox = Sandbox::with_op(&echo_op());
    let template = b"plain \xff text with op://v/i/f and a stray }}\n";

    let output = sandbox.run_with_stdin(&["inject"], template);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, template);
    assert_eq!(sandbox.op_calls(), 0);
    sandbox.assert_no_daemon("no references");
}

#[cfg(unix)]
#[test]
fn inject_forced_to_a_stdout_pipe_succeeds() {
    let sandbox = Sandbox::with_op(&echo_op());

    let output = sandbox.run_with_stdin(&["inject", "-f", "-o", "/dev/stdout"], b"plain text\n");

    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"plain text\n");
}

#[cfg(unix)]
#[test]
fn inject_refuses_a_template_it_cant_fill_in_before_reading_anything() {
    let sandbox = Sandbox::with_op(&echo_op());

    let output = sandbox.run_with_stdin(&["inject"], b"ok {{ op://v/i/a }}\n  {{ hunter2 }}\n");

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"");
    assert_one_line(output.stderr, "op-cache: the template: line 2, column 3: ");
    assert_eq!(sandbox.op_calls(), 0);
}

#[test]
fn inject_with_no_cache_has_op_read_each_time_and_uses_no_daemon() {
    let sandbox = Sandbox::with_op(&echo_op());

    for _ in 0..2 {
        let output = sandbox.run_with_stdin(&["inject", "--no-cache"], b"{{ op://v/i/a }}");
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"op://v/i/a");
    }
    assert_eq!(sandbox.op_calls(), 2);
    sandbox.assert_no_daemon("--no-cache");
}
