//! The commands a user runs. Each loads the config and runs on a runtime of
//! its own. What went wrong is reported on stderr as one line that starts
//! with `op-cache: `, and the command exits with 1. A warning is reported the
//! same way, but the command still succeeds. `run` ends by running a program
//! in op-cache's place, and exits as that program does.

pub mod clear;
pub mod inject;
pub mod read;
pub mod run;
pub mod stats;
pub mod status;
pub mod stop;

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::future::Future;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode};

use crate::client::resolve::Cache;
use crate::client::session::{self, Session};
use crate::client::{launch, resolve};
use crate::config::{self, Config};
use crate::dotenv;
use crate::platform::process;
use crate::reference::Reference;
use crate::secret::Secret;
use crate::template;

/// What a command says when no daemon is running.
const NOT_RUNNING: &str = "daemon not running";

/// Run `command` with the config, and report how it went.
pub fn run<F, Fut>(command: F) -> ExitCode
where
    F: FnOnce(Config) -> Fut,
    Fut: Future<Output = Result<(), Error>>,
{
    let result = match load_and_run(command) {
        Err(Error::NotRunning) => print_not_running(),
        result => result,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            report(&error);
            ExitCode::FAILURE
        }
    }
}

/// Run `command` with the config, then run the program it gives in
/// op-cache's place, which this returns from only when that program can't be
/// started. The runtime is gone by then, so nothing of op-cache's is left
/// running beside the program.
pub fn exec<F, Fut>(command: F) -> ExitCode
where
    F: FnOnce(Config) -> Fut,
    Fut: Future<Output = Result<Command, Error>>,
{
    let error = match load_and_run(command) {
        Ok(command) => {
            let program = command.get_program().to_owned();
            let error = process::run_command(command);
            Error::Start { program, error }
        }
        Err(error) => error,
    };
    report(&error);
    ExitCode::FAILURE
}

/// Load the config, reporting its warning if it has one, and run `command`
/// with it on a runtime that's dropped before this returns.
fn load_and_run<F, Fut, T>(command: F) -> Result<T, Error>
where
    F: FnOnce(Config) -> Fut,
    Fut: Future<Output = Result<T, Error>>,
{
    let (config, warning) = config::load().map_err(Error::Config)?;
    if let Some(warning) = warning {
        report(&warning);
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(Error::Runtime)?;
    runtime.block_on(command(config))
}

/// A session with the daemon, or `None` when nothing is listening where it
/// should be. This never starts a daemon, since a command that reads no
/// secret has nothing for one to do.
async fn running_daemon(config: &Config) -> Result<Option<Session>, Error> {
    Session::try_open(&config.daemon.endpoint)
        .await
        .map_err(Error::Session)
}

/// A session with the daemon, for a command that has nothing to do without
/// one. When nothing is listening this fails with `Error::NotRunning`, which
/// `run` answers by printing that the daemon isn't running and succeeding.
async fn require_daemon(config: &Config) -> Result<Session, Error> {
    running_daemon(config).await?.ok_or(Error::NotRunning)
}

/// Return the secret for each of `references`, in the same order, from the
/// cache when it's there. When the cache can't be used, the reason is
/// reported as a warning. With [`Cache::Refresh`], `op` reads every value and
/// the cache keeps the new ones. With [`Cache::Bypass`], `op` reads every
/// value, and no daemon is contacted or started.
async fn resolve_references(
    config: &Config,
    references: &[Reference],
    account: Option<&OsStr>,
    cache: Cache,
) -> Result<Vec<Secret>, Error> {
    // Not `?`: the path is needed only to start a daemon.
    let exe = env::current_exe();
    let resolved = resolve::resolve(exe, config, references, account, cache)
        .await
        .map_err(|error| {
            // The warning came before the failure, and may explain it.
            if let resolve::Error::Op(_, Some(warning)) = &error {
                report(warning);
            }
            Error::Resolve(error)
        })?;
    if let Some(warning) = &resolved.warning {
        report(warning);
    }
    Ok(resolved.secrets)
}

/// Report `message` on stderr. A stderr that can't be written to leaves
/// nowhere to report it, so that's ignored.
fn report(message: &dyn fmt::Display) {
    let line = one_line(&message.to_string());
    let _ = writeln!(io::stderr(), "op-cache: {line}");
}

/// `text` with its lines joined by spaces, since a message such as one from
/// `op` can have several.
fn one_line(text: &str) -> String {
    text.split(['\n', '\r'])
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Write `bytes` to stdout as they are, and flush them.
fn print(bytes: &[u8]) -> Result<(), Error> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(Error::Output)
}

/// Print `NOT_RUNNING` as a line, as a command that reads no secret does when
/// no daemon is running.
fn print_not_running() -> Result<(), Error> {
    print(format!("{NOT_RUNNING}\n").as_bytes())
}

/// Why a command failed.
#[derive(Debug)]
pub enum Error {
    /// The config can't be used.
    Config(config::Error),
    /// The runtime the command runs on couldn't be built.
    Runtime(io::Error),
    /// The secrets couldn't be read.
    Resolve(resolve::Error),
    /// The daemon couldn't be reached, or didn't answer as it should.
    Session(session::Error),
    /// No daemon is running. This isn't a failure: `run` prints that and
    /// succeeds.
    NotRunning,
    /// A variable couldn't be given its secret.
    Variable(run::VariableError),
    /// A `--env-file` couldn't be used.
    EnvFile(dotenv::LoadError),
    /// The template couldn't be read.
    TemplateRead {
        /// The file, or `None` for stdin.
        path: Option<PathBuf>,
        error: io::Error,
    },
    /// The template is larger than `inject` takes.
    TemplateTooLarge,
    /// The template isn't one `inject` can fill in.
    Template(template::ParseError),
    /// The output file exists, and `--force` wasn't given.
    OutputExists(PathBuf),
    /// The output file couldn't be written.
    OutputFile { path: PathBuf, error: io::Error },
    /// The program couldn't be started.
    Start {
        /// The program, as it was given.
        program: OsString,
        /// Why it couldn't be started.
        error: io::Error,
    },
    /// The daemon couldn't be stopped.
    Stop(launch::Error),
    /// What the command prints couldn't be written to stdout.
    Output(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => write!(f, "{error}"),
            Self::Runtime(error) => write!(f, "couldn't start the runtime: {error}"),
            Self::Resolve(error) => write!(f, "{error}"),
            Self::Session(error) => write!(f, "{error}"),
            Self::NotRunning => write!(f, "{NOT_RUNNING}"),
            Self::Variable(error) => write!(f, "{error}"),
            Self::EnvFile(error) => write!(f, "{error}"),
            Self::TemplateRead { path, error } => match path {
                Some(path) => write!(f, "can't read {}: {error}", path.display()),
                None => write!(f, "can't read the template from stdin: {error}"),
            },
            Self::TemplateTooLarge => {
                write!(f, "the template is larger than {} bytes", inject::MAX_LEN)
            }
            Self::Template(error) => write!(f, "the template: {error}"),
            Self::OutputExists(path) => write!(
                f,
                "{} already exists; use --force to replace it",
                path.display()
            ),
            Self::OutputFile { path, error } => {
                write!(f, "can't write {}: {error}", path.display())
            }
            Self::Start { program, error } => {
                write!(f, "couldn't run {}: {error}", program.display())
            }
            Self::Stop(error) => write!(f, "{error}"),
            Self::Output(error) => write!(f, "couldn't write to stdout: {error}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::one_line;

    #[test]
    fn a_message_of_several_lines_is_joined_into_one() {
        assert_eq!(
            one_line("[ERROR] one\r\n  two\n\nthree\r"),
            "[ERROR] one two three"
        );
        assert_eq!(one_line("can't read a  b: no"), "can't read a  b: no");
    }
}
