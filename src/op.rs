//! Reading a secret with `op read`. The client runs `op` itself, so the
//! daemon never holds a 1Password token.

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use zeroize::Zeroizing;

use crate::reference::Reference;
use crate::secret::Secret;

/// How many bytes the buffer for `op`'s output starts with. That holds most
/// secrets, including an RSA private key, without growing.
const INITIAL_CAPACITY: usize = 4096;

/// How long `op`'s stdout and stderr get to reach their end after `op` has
/// exited. Without a helper holding them that's immediate.
const DRAIN_GRACE: Duration = Duration::from_millis(250);

/// Why `op read` didn't return a secret. No variant holds anything `op`
/// wrote to stdout, so no error can show part of a secret.
#[derive(Debug)]
pub enum Error {
    /// `op` couldn't be started, e.g. because nothing is at `path`.
    Start { path: PathBuf, error: io::Error },
    /// Reading `op`'s output, or waiting for it to exit, failed.
    Output(io::Error),
    /// `op` exited with `status`. `stderr` is what it wrote there, decoded
    /// lossily and trimmed.
    Failed { status: ExitStatus, stderr: String },
    /// `op` was still running after `timeout`, so it was killed.
    TimedOut {
        reference: String,
        timeout: Duration,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Start { path, error } => write!(f, "couldn't run {}: {error}", path.display()),
            Self::Output(error) => write!(f, "couldn't read op's output: {error}"),
            Self::Failed { status, stderr } if stderr.is_empty() => {
                write!(f, "op read failed with {status}")
            }
            Self::Failed { stderr, .. } => f.write_str(stderr),
            Self::TimedOut { reference, timeout } => write!(
                f,
                "op read timed out after {} s for {reference}",
                timeout.as_secs_f64()
            ),
        }
    }
}

impl std::error::Error for Error {}

/// Run `op read --no-newline <reference>` with the `op` at `op_path`, adding
/// `--account <account>` when one is given, and return what it writes to
/// stdout byte for byte.
///
/// `op` inherits the environment, so `OP_ACCOUNT` and any session or service
/// account token reach it unchanged. Its stdin is null, so it can't take
/// input meant for something else; the 1Password app does any prompting. If
/// it's still running after `timeout`, it's killed.
pub async fn read(
    op_path: &Path,
    reference: &Reference,
    account: Option<&OsStr>,
    timeout: Duration,
) -> Result<Secret, Error> {
    let mut command = Command::new(op_path);
    command.args(["read", "--no-newline", reference.as_str()]);
    if let Some(account) = account {
        command.arg("--account").arg(account);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|error| Error::Start {
        path: op_path.to_owned(),
        error,
    })?;

    // On a timeout, `child` is dropped on the way out, which kills `op`.
    tokio::time::timeout(timeout, output(&mut child))
        .await
        .unwrap_or_else(|_| {
            Err(Error::TimedOut {
                reference: reference.as_str().to_owned(),
                timeout,
            })
        })
}

/// Read all of `child`'s stdout and stderr while waiting for it to exit, so
/// neither pipe can fill up and stall it, and return its stdout if it
/// succeeded.
///
/// A helper that `op` leaves running can hold the pipes open after `op` has
/// exited. Once `op` has exited, the pipes get `DRAIN_GRACE` to reach their
/// end, and what was read by then is used, so the helper can't stall the read
/// or add to the value.
async fn output(child: &mut Child) -> Result<Secret, Error> {
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut stderr = child.stderr.take().expect("stderr is piped");
    let mut value = SecretBuffer::new();
    let mut errors = Vec::new();

    let (status, pipes_read) = {
        let mut pipes = pin!(async {
            let (value_read, errors_read) =
                tokio::join!(value.fill(&mut stdout), stderr.read_to_end(&mut errors));
            value_read.and(errors_read.map(drop))
        });
        let mut exit = pin!(child.wait());
        tokio::select! {
            status = &mut exit => {
                (status, tokio::time::timeout(DRAIN_GRACE, &mut pipes).await.ok())
            }
            pipes_read = &mut pipes => (exit.await, Some(pipes_read)),
        }
    };

    let status = status.map_err(Error::Output)?;
    pipes_read.transpose().map_err(Error::Output)?;
    if !status.success() {
        return Err(Error::Failed {
            status,
            stderr: String::from_utf8_lossy(&errors).trim().to_owned(),
        });
    }
    Ok(value.into_secret())
}

/// What's been read of a secret so far. The buffer grows by moving to one
/// twice its size, and each one is wiped once it's replaced or dropped, so no
/// copy of the bytes is left behind, even when reading fails or stops partway.
struct SecretBuffer {
    buffer: Zeroizing<Vec<u8>>,
    len: usize,
}

impl SecretBuffer {
    fn new() -> Self {
        Self {
            buffer: Zeroizing::new(vec![0; INITIAL_CAPACITY]),
            len: 0,
        }
    }

    /// Append what `reader` returns until its end. What was read stays in
    /// `self` if this is dropped before it finishes.
    async fn fill(&mut self, reader: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
        loop {
            if self.len == self.buffer.len() {
                let mut larger = Zeroizing::new(vec![0; 2 * self.len]);
                larger[..self.len].copy_from_slice(&self.buffer[..self.len]);
                self.buffer = larger;
            }
            match reader.read(&mut self.buffer[self.len..]).await? {
                0 => return Ok(()),
                read => self.len += read,
            }
        }
    }

    fn into_secret(mut self) -> Secret {
        let mut bytes = std::mem::take(&mut *self.buffer);
        bytes.truncate(self.len);
        Secret::new(bytes)
    }
}

#[cfg(test)]
#[path = "../tests/support/script.rs"]
mod script;

#[cfg(test)]
pub(crate) mod tests {
    use std::ffi::OsStr;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::script::write_script;
    use super::{Error, INITIAL_CAPACITY, read};
    use crate::reference::Reference;
    use crate::secret::Secret;
    use crate::testing::REFERENCE;

    /// Long enough that a working `op` never hits it.
    const TIMEOUT: Duration = Duration::from_secs(30);

    /// A fake `op` script that writes its arguments to stdout on one line.
    #[cfg(unix)]
    const ECHO: &str = r#"echo "$@""#;
    #[cfg(windows)]
    const ECHO: &str = "echo %*";

    /// What `ECHO` ends its line with.
    #[cfg(unix)]
    pub(crate) const NEWLINE: &str = "\n";
    #[cfg(windows)]
    pub(crate) const NEWLINE: &str = "\r\n";

    /// A fake `op` script that copies the file `value` beside it to stdout.
    #[cfg(unix)]
    const CAT_VALUE: &str = r#"exec cat "$(dirname "$0")/value""#;
    #[cfg(windows)]
    const CAT_VALUE: &str = r#"type "%~dp0value""#;

    /// A fake `op` script that writes a value to stdout and a message padded
    /// with spaces to stderr, then fails.
    #[cfg(unix)]
    pub(crate) const FAIL_WITH_MESSAGE: &str =
        "echo partial-value\necho '  [ERROR] no such item  ' >&2\nexit 1";
    #[cfg(windows)]
    pub(crate) const FAIL_WITH_MESSAGE: &str =
        "echo partial-value\r\necho   [ERROR] no such item  1>&2\r\nexit /b 1";

    /// A fake `op` script that fails without writing anything.
    #[cfg(unix)]
    const FAIL_SILENTLY: &str = "exit 3";
    #[cfg(windows)]
    const FAIL_SILENTLY: &str = "exit /b 3";

    /// A fake `op` script that writes a value and exits, leaving a helper
    /// that holds its stdout for a few seconds and then writes to it.
    #[cfg(unix)]
    const LEAVE_HELPER: &str = "echo value\n(sleep 3; echo late) &";
    #[cfg(windows)]
    const LEAVE_HELPER: &str =
        "echo value\r\nstart /b cmd /c \"ping -n 5 127.0.0.1 >nul & echo late\"";

    /// Write a fake `op` that runs `script` into `dir` and return its path.
    #[cfg(unix)]
    pub(crate) fn fake_op(dir: &Path, script: &str) -> PathBuf {
        write_script(dir, "op", &format!("#!/bin/sh\n{script}\n"))
    }

    /// Write a fake `op` that runs `script` into `dir` and return its path.
    #[cfg(windows)]
    pub(crate) fn fake_op(dir: &Path, script: &str) -> PathBuf {
        write_script(dir, "op", script)
    }

    /// Run `read` for `REFERENCE` with the `op` at `op`.
    async fn read_with(op: &Path, account: Option<&OsStr>) -> Result<Secret, Error> {
        let reference = Reference::parse(REFERENCE).unwrap();
        read(op, &reference, account, TIMEOUT).await
    }

    /// `len` bytes that run through every value from 0 to 255 in turn.
    fn every_byte(len: usize) -> Vec<u8> {
        (0..=u8::MAX).cycle().take(len).collect()
    }

    #[tokio::test]
    async fn passes_the_reference_and_account() {
        let dir = tempfile::tempdir().unwrap();
        let op = fake_op(dir.path(), ECHO);

        let value = read_with(&op, None).await.unwrap();
        let expected = format!("read --no-newline {REFERENCE}{NEWLINE}");
        assert_eq!(value.expose(), expected.as_bytes());

        let value = read_with(&op, Some(OsStr::new("team"))).await.unwrap();
        let expected = format!("read --no-newline {REFERENCE} --account team{NEWLINE}");
        assert_eq!(value.expose(), expected.as_bytes());
    }

    #[tokio::test]
    async fn returns_the_output_byte_for_byte() {
        let samples = [
            Vec::new(),
            b"a\0b\xff\r\nend\n".to_vec(),
            every_byte(INITIAL_CAPACITY),
            every_byte(3 * INITIAL_CAPACITY + 1),
        ];
        for sample in samples {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("value"), &sample).unwrap();
            let op = fake_op(dir.path(), CAT_VALUE);

            let value = read_with(&op, None).await.unwrap();
            assert!(value.expose() == sample, "{} bytes", sample.len());
        }
    }

    #[tokio::test]
    async fn failing_op_reports_its_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let op = fake_op(dir.path(), FAIL_WITH_MESSAGE);

        let error = read_with(&op, None).await.unwrap_err();
        assert!(
            matches!(&error, Error::Failed { status, .. } if status.code() == Some(1)),
            "{error:?}"
        );
        assert_eq!(error.to_string(), "[ERROR] no such item");
        assert!(!format!("{error:?}").contains("partial-value"));
    }

    #[tokio::test]
    async fn failing_op_without_stderr_reports_its_status() {
        let dir = tempfile::tempdir().unwrap();
        let op = fake_op(dir.path(), FAIL_SILENTLY);

        let error = read_with(&op, None).await.unwrap_err();
        let Error::Failed { status, .. } = &error else {
            panic!("{error:?}");
        };
        assert_eq!(status.code(), Some(3));
        assert_eq!(error.to_string(), format!("op read failed with {status}"));
    }

    #[tokio::test]
    async fn helper_holding_the_pipes_doesnt_stall_the_read_or_change_the_value() {
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let op = fake_op(dir.path(), LEAVE_HELPER);

        let start = Instant::now();
        let value = read_with(&op, None).await.unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(value.expose(), format!("value{NEWLINE}").as_bytes());
    }

    #[tokio::test]
    async fn missing_op_is_a_start_error() {
        let dir = tempfile::tempdir().unwrap();
        let op = dir.path().join("missing-op");

        let error = read_with(&op, None).await.unwrap_err();
        let Error::Start { path, error: cause } = &error else {
            panic!("{error:?}");
        };
        assert_eq!(path, &op);
        assert_eq!(cause.kind(), io::ErrorKind::NotFound);
        let prefix = format!("couldn't run {}: ", op.display());
        assert!(error.to_string().starts_with(&prefix), "{error}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn non_utf8_account_passes_through_unchanged() {
        use std::os::unix::ffi::OsStrExt;

        let dir = tempfile::tempdir().unwrap();
        let op = fake_op(dir.path(), ECHO);

        let account = OsStr::from_bytes(b"te\xffam");
        let value = read_with(&op, Some(account)).await.unwrap();
        let expected = b"read --no-newline op://vault/item/field --account te\xffam\n";
        assert_eq!(value.expose(), expected);
    }

    /// The state letter in `/proc/<pid>/stat`, or `None` once the process is
    /// gone.
    #[cfg(target_os = "linux")]
    fn process_state(pid: u32) -> Option<char> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The command name is in parentheses and may contain spaces, so the
        // state is the first field after the last ')'.
        stat[stat.rfind(')')? + 1..].trim_start().chars().next()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn timed_out_op_is_killed() {
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let op = fake_op(
            dir.path(),
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 60",
        );
        let reference = Reference::parse(REFERENCE).unwrap();

        let timeout = Duration::from_secs(1);
        let error = read(&op, &reference, None, timeout).await.unwrap_err();
        assert!(matches!(error, Error::TimedOut { .. }), "{error:?}");
        assert_eq!(
            error.to_string(),
            format!("op read timed out after 1 s for {REFERENCE}")
        );

        // `op` is sent the kill as the timeout drops it. Give the kernel a
        // moment to carry it out.
        let pid: u32 = std::fs::read_to_string(dir.path().join("pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while let Some(state) = process_state(pid).filter(|&state| state != 'Z') {
            assert!(
                Instant::now() < deadline,
                "op is still running (state {state})"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
