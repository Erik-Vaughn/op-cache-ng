//! The command line.

use std::ffi::OsString;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::PathBuf;
use std::time::Duration;

use clap::builder::{OsStringValueParser, TypedValueParser};
use clap::{Args, Parser, Subcommand};

use crate::daemon::Settings;
use crate::platform::EndpointError;
use crate::platform::ipc::Endpoint;
use crate::reference::Reference;

/// The command line. Its description is the one in Cargo.toml.
#[derive(Debug, Parser)]
#[command(name = "op-cache", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// What op-cache is asked to do.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Print a secret, from the cache when it's there
    Read(ReadArgs),
    /// Run a command with each secret reference in its environment replaced
    /// by the secret
    Run(RunArgs),
    /// Print a template with each secret reference in {{ }} replaced by the
    /// secret
    Inject(InjectArgs),
    /// Show whether the daemon is running, with its process ID and version
    Status,
    /// Show how many secrets are cached and how often reads found them
    Stats,
    /// Forget every cached secret, leaving the daemon running
    Clear,
    /// Stop the daemon, which forgets every cached secret
    Stop,
    /// Run the daemon
    // Only the client starts the daemon, so it's left out of the help.
    #[command(hide = true)]
    Daemon(DaemonArgs),
}

/// The secrets to read.
#[derive(Debug, Args)]
pub struct ReadArgs {
    /// The secret references, such as op://vault/item/field
    #[arg(required = true, value_parser = Reference::parse)]
    pub references: Vec<Reference>,
    /// The account to read it from, by sign-in address, ID or email
    #[arg(long, value_parser = account_parser())]
    pub account: Option<OsString>,
    /// Read the secrets with op, without the cache or the daemon
    #[arg(long)]
    pub no_cache: bool,
    /// Read the secrets with op, and keep them in the cache in place of what
    /// it had
    #[arg(long, conflicts_with = "no_cache")]
    pub refresh: bool,
    /// What to print between several secrets, where \n, \r, \t, \0 and \\
    /// stand for a newline, a carriage return, a tab, a NUL and a backslash.
    /// The default is a newline. One secret is printed as it is.
    #[arg(
        long,
        value_name = "TEXT",
        value_parser = parse_separator,
        allow_hyphen_values = true
    )]
    pub separator: Option<Separator>,
}

/// What `read` prints between secrets. It's a type of its own because clap
/// takes a `Vec` to be several values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Separator(pub Vec<u8>);

/// The separator `text` stands for, with its backslash escapes replaced.
fn parse_separator(text: &str) -> Result<Separator, String> {
    let mut bytes = Vec::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            let mut buffer = [0; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
            continue;
        }
        bytes.push(match chars.next() {
            Some('n') => b'\n',
            Some('r') => b'\r',
            Some('t') => b'\t',
            Some('0') => 0,
            Some('\\') => b'\\',
            Some(other) => return Err(format!("\\{other} isn't an escape")),
            None => return Err("a backslash must be followed by n, r, t, 0 or \\".to_owned()),
        });
    }
    Ok(Separator(bytes))
}

/// The command to run, and the account to read its secrets from.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// The account to read the secrets from, by sign-in address, ID or email
    #[arg(long, value_parser = account_parser())]
    pub account: Option<OsString>,
    /// Read the secrets with op, without the cache or the daemon
    #[arg(long)]
    pub no_cache: bool,
    /// Read the secrets with op, and keep them in the cache in place of what
    /// it had
    #[arg(long, conflicts_with = "no_cache")]
    pub refresh: bool,
    /// A .env file whose variables are set for the command, with secret
    /// references replaced. Later files win, and all win over the environment.
    #[arg(long, value_name = "FILE")]
    pub env_file: Vec<PathBuf>,
    /// The command to run, followed by its arguments
    // Everything from the program on is the command's, options included, so
    // no `--` is needed before it.
    #[arg(required = true, trailing_var_arg = true)]
    pub command: Vec<OsString>,
}

/// The template to fill in, and where to put the result.
#[derive(Debug, Args)]
pub struct InjectArgs {
    /// The template file, which is read from stdin when it's left out
    #[arg(short, long, value_name = "FILE")]
    pub in_file: Option<PathBuf>,
    /// The file to write, which is stdout when it's left out. An existing
    /// file is only replaced with --force.
    #[arg(short, long, value_name = "FILE")]
    pub out_file: Option<PathBuf>,
    /// Replace the output file if it exists
    #[arg(short, long)]
    pub force: bool,
    /// The permissions of a new output file, in octal. Ignored on Windows
    /// and without --out-file.
    #[arg(long, value_name = "MODE", default_value = "0600", value_parser = parse_file_mode)]
    pub file_mode: FileMode,
    /// The account to read the secrets from, by sign-in address, ID or email
    #[arg(long, value_parser = account_parser())]
    pub account: Option<OsString>,
    /// Read the secrets with op, without the cache or the daemon
    #[arg(long)]
    pub no_cache: bool,
    /// Read the secrets with op, and keep them in the cache in place of what
    /// it had
    #[arg(long, conflicts_with = "no_cache")]
    pub refresh: bool,
}

/// The permissions of a file `inject` creates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileMode(pub u32);

/// The mode `text` gives in octal, such as `0600` or `640`.
fn parse_file_mode(text: &str) -> Result<FileMode, String> {
    match u32::from_str_radix(text, 8) {
        Ok(mode) if mode <= 0o7777 => Ok(FileMode(mode)),
        _ => Err("expected an octal mode such as 0600".to_owned()),
    }
}

/// Parse an account name, which can't be empty and needn't be UTF-8.
// A name that isn't UTF-8 is passed to op as it's given.
fn account_parser() -> impl TypedValueParser<Value = OsString> {
    OsStringValueParser::new().try_map(non_empty)
}

/// `value`, unless it's empty, since an empty account names no account.
fn non_empty(value: OsString) -> Result<OsString, &'static str> {
    if value.is_empty() {
        Err("the account can't be empty")
    } else {
        Ok(value)
    }
}

/// The settings the daemon runs with.
// The client always passes the settings from its config, `--lock-memory` only
// when it's on, so none has a default here and the daemon never reads the
// config.
#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// Where the daemon listens
    #[arg(long)]
    socket_path: PathBuf,
    /// How long the daemon keeps a secret, in seconds
    #[arg(long)]
    ttl_seconds: NonZeroU64,
    /// How many secrets the daemon keeps at most
    #[arg(long)]
    max_entries: NonZeroUsize,
    /// Keep all of the daemon's memory out of swap
    #[arg(long)]
    lock_memory: bool,
}

impl DaemonArgs {
    /// The settings these arguments give the daemon, or why it can't use the
    /// socket path.
    pub fn into_settings(self) -> Result<Settings, EndpointError> {
        Ok(Settings {
            endpoint: Endpoint::new(self.socket_path)?,
            ttl: Duration::from_secs(self.ttl_seconds.get()),
            max_entries: self.max_entries.get(),
            lock_memory: self.lock_memory,
        })
    }

    /// The arguments of the hidden `daemon` command that start the daemon with
    /// `settings`. The TTL is whole seconds.
    pub fn to_args(settings: &Settings) -> Vec<OsString> {
        let mut args = vec![
            OsString::from("daemon"),
            "--socket-path".into(),
            settings.endpoint.path().into(),
            "--ttl-seconds".into(),
            settings.ttl.as_secs().to_string().into(),
            "--max-entries".into(),
            settings.max_entries.to_string().into(),
        ];
        if settings.lock_memory {
            args.push("--lock-memory".into());
        }
        args
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;
    use std::time::Duration;

    use clap::error::ErrorKind;
    use clap::{CommandFactory, Parser};

    use super::{Cli, Command, DaemonArgs, FileMode, InjectArgs, ReadArgs, RunArgs};
    use crate::platform::ipc::Endpoint;
    use crate::testing::{REFERENCE, SOCKET, unusable_socket};

    /// Arguments for `op-cache daemon` that set every setting but
    /// `--lock-memory`, each followed by its value.
    const DAEMON_ARGS: [&str; 6] = [
        "--socket-path",
        SOCKET,
        "--ttl-seconds",
        "60",
        "--max-entries",
        "5",
    ];

    /// What `op-cache <subcommand>` makes of `args`.
    fn parse<S: Into<OsString> + Clone>(
        subcommand: &str,
        args: &[S],
    ) -> Result<Command, clap::Error> {
        let args = [OsString::from("op-cache"), OsString::from(subcommand)]
            .into_iter()
            .chain(args.iter().cloned().map(Into::into));
        Ok(Cli::try_parse_from(args)?.command)
    }

    /// What `op-cache daemon` makes of `args`.
    fn parse_daemon<S: Into<OsString> + Clone>(args: &[S]) -> Result<DaemonArgs, clap::Error> {
        match parse("daemon", args)? {
            Command::Daemon(args) => Ok(args),
            command => panic!("not the daemon: {command:?}"),
        }
    }

    /// What `op-cache read` makes of `args`.
    fn parse_read<S: Into<OsString> + Clone>(args: &[S]) -> Result<ReadArgs, clap::Error> {
        match parse("read", args)? {
            Command::Read(args) => Ok(args),
            command => panic!("not read: {command:?}"),
        }
    }

    /// What `op-cache run` makes of `args`.
    fn parse_run<S: Into<OsString> + Clone>(args: &[S]) -> Result<RunArgs, clap::Error> {
        match parse("run", args)? {
            Command::Run(args) => Ok(args),
            command => panic!("not run: {command:?}"),
        }
    }

    /// What `op-cache inject` makes of `args`.
    fn parse_inject<S: Into<OsString> + Clone>(args: &[S]) -> Result<InjectArgs, clap::Error> {
        match parse("inject", args)? {
            Command::Inject(args) => Ok(args),
            command => panic!("not inject: {command:?}"),
        }
    }

    /// `DAEMON_ARGS` without `name` and its value.
    fn without(name: &str) -> Vec<String> {
        DAEMON_ARGS
            .chunks(2)
            .filter(|pair| pair[0] != name)
            .flatten()
            .map(|arg| (*arg).to_owned())
            .collect()
    }

    /// `DAEMON_ARGS` with `name` set to `value` instead. The value follows an
    /// `=`, so one that starts with `-` isn't taken for an option.
    fn with(name: &str, value: &str) -> Vec<String> {
        let mut args = without(name);
        args.push(format!("{name}={value}"));
        args
    }

    #[test]
    fn inject_takes_files_a_mode_and_flags() {
        let args = parse_inject(&["-i", "in", "-o", "out", "-f", "--file-mode", "640"]).unwrap();
        assert_eq!(args.in_file.as_deref(), Some(Path::new("in")));
        assert_eq!(args.out_file.as_deref(), Some(Path::new("out")));
        assert!(args.force);
        assert_eq!(args.file_mode, FileMode(0o640));

        let args = parse_inject::<&str>(&[]).unwrap();
        assert_eq!(
            (args.in_file, args.out_file, args.force),
            (None, None, false)
        );
        assert_eq!(args.file_mode, FileMode(0o600));
    }

    #[test]
    fn inject_refuses_a_mode_that_isnt_octal() {
        for mode in ["", "rw", "9", "-1", "17777"] {
            assert!(parse_inject(&["--file-mode", mode]).is_err(), "{mode:?}");
        }
    }

    #[test]
    fn command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn every_daemon_setting_is_read() {
        let args = [&DAEMON_ARGS[..], &["--lock-memory"]].concat();

        let settings = parse_daemon(&args).unwrap().into_settings().unwrap();

        assert_eq!(settings.endpoint.path(), Path::new(SOCKET));
        assert_eq!(settings.ttl, Duration::from_secs(60));
        assert_eq!(settings.max_entries, 5);
        assert!(settings.lock_memory);
    }

    #[test]
    fn daemon_locks_memory_only_when_asked() {
        let settings = parse_daemon(&DAEMON_ARGS).unwrap().into_settings().unwrap();

        assert!(!settings.lock_memory);
    }

    #[test]
    fn every_other_daemon_setting_is_required() {
        for name in ["--socket-path", "--ttl-seconds", "--max-entries"] {
            let error = parse_daemon(&without(name)).unwrap_err();

            assert_eq!(
                error.kind(),
                ErrorKind::MissingRequiredArgument,
                "{name}: {error}"
            );
        }
    }

    #[test]
    fn daemon_limits_must_be_at_least_1() {
        for name in ["--ttl-seconds", "--max-entries"] {
            for value in ["0", "-1"] {
                let error = parse_daemon(&with(name, value)).unwrap_err();

                assert_eq!(
                    error.kind(),
                    ErrorKind::ValueValidation,
                    "{name}={value}: {error}"
                );
            }
            parse_daemon(&with(name, "1")).unwrap();
        }
    }

    #[test]
    fn socket_path_the_daemon_cant_use_is_refused() {
        let path = unusable_socket();

        let error = parse_daemon(&with("--socket-path", path))
            .unwrap()
            .into_settings()
            .unwrap_err();

        assert_eq!(
            error.to_string(),
            Endpoint::new(path.into()).unwrap_err().to_string()
        );
    }

    #[test]
    fn daemon_is_left_out_of_the_help() {
        let help = Cli::command().render_help().to_string();

        assert!(
            !help
                .lines()
                .any(|line| line.trim_start().starts_with("daemon")),
            "{help}"
        );
    }

    #[test]
    fn reference_and_account_are_read() {
        let args = parse_read(&[REFERENCE, "--account", "team"]).unwrap();
        assert_eq!(args.references.len(), 1);
        assert_eq!(args.references[0].as_str(), REFERENCE);
        assert_eq!(args.account, Some("team".into()));

        let args = parse_read(&[REFERENCE]).unwrap();
        assert_eq!(args.account, None);
    }

    #[test]
    fn several_references_are_read_in_order() {
        let other = "op://vault/item/other";
        let args = parse_read(&[REFERENCE, "--no-cache", other]).unwrap();

        let texts: Vec<&str> = args.references.iter().map(|r| r.as_str()).collect();
        assert_eq!(texts, [REFERENCE, other]);
    }

    #[test]
    fn read_needs_a_reference() {
        let error = parse_read::<&str>(&[]).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument, "{error}");
    }

    #[test]
    fn separator_escapes_are_replaced() {
        let args = parse_read(&[REFERENCE, "--separator", r"\0, \n\t\r\\é"]).unwrap();
        assert_eq!(args.separator.unwrap().0, "\0, \n\t\r\\é".as_bytes());

        assert_eq!(parse_read(&[REFERENCE]).unwrap().separator, None);
        for dashes in ["-", "--", "---"] {
            let args = parse_read(&["--separator", dashes, REFERENCE]).unwrap();
            assert_eq!(args.separator.unwrap().0, dashes.as_bytes());
        }
        for bad in [r"\x", r"a\"] {
            let error = parse_read(&[REFERENCE, "--separator", bad]).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ValueValidation, "{error}");
        }
    }

    #[test]
    fn reference_that_isnt_one_is_refused() {
        let error = parse_read(&["vault/item/field"]).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::ValueValidation, "{error}");
        assert!(
            error.to_string().contains(r#"must start with "op://""#),
            "{error}"
        );
    }

    #[test]
    fn no_cache_is_off_unless_asked_for() {
        assert!(!parse_read(&[REFERENCE]).unwrap().no_cache);
        assert!(parse_read(&[REFERENCE, "--no-cache"]).unwrap().no_cache);
        assert!(!parse_run(&["env"]).unwrap().no_cache);
        assert!(parse_run(&["--no-cache", "env"]).unwrap().no_cache);
    }

    #[test]
    fn refresh_is_off_unless_asked_for_and_excludes_no_cache() {
        assert!(!parse_read(&[REFERENCE]).unwrap().refresh);
        assert!(parse_read(&[REFERENCE, "--refresh"]).unwrap().refresh);
        assert!(parse_run(&["--refresh", "env"]).unwrap().refresh);
        assert!(parse_read(&[REFERENCE, "--refresh", "--no-cache"]).is_err());
        assert!(parse_run(&["--refresh", "--no-cache", "env"]).is_err());
    }

    #[test]
    fn no_cache_after_the_program_is_the_commands() {
        let args = parse_run(&["env", "--no-cache"]).unwrap();

        assert!(!args.no_cache);
        assert_eq!(args.command, ["env", "--no-cache"]);
    }

    #[test]
    fn empty_account_is_refused() {
        let errors = [
            parse_read(&[REFERENCE, "--account="]).unwrap_err(),
            parse_run(&["--account=", "env"]).unwrap_err(),
        ];

        for error in errors {
            assert_eq!(error.kind(), ErrorKind::ValueValidation, "{error}");
            assert!(
                error.to_string().contains("the account can't be empty"),
                "{error}"
            );
        }
    }

    #[test]
    fn options_after_the_program_are_the_commands() {
        let args = parse_run(&["--account", "team", "env", "--account", "x", "-v"]).unwrap();

        assert_eq!(args.account, Some("team".into()));
        assert_eq!(args.command, ["env", "--account", "x", "-v"]);
    }

    #[test]
    fn double_dash_before_the_command_is_optional() {
        let args = parse_run(&["--", "env", "-v"]).unwrap();

        assert_eq!(args.account, None);
        assert_eq!(args.command, ["env", "-v"]);
    }

    #[test]
    fn run_needs_a_command() {
        for args in [&[][..], &["--account", "team"], &["--"]] {
            let error = parse_run(args).unwrap_err();

            assert_eq!(
                error.kind(),
                ErrorKind::MissingRequiredArgument,
                "{args:?}: {error}"
            );
        }
    }

    #[test]
    fn option_op_cache_doesnt_have_is_refused_before_the_program() {
        let error = parse_run(&["--verbose", "env"]).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::UnknownArgument, "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_account_is_kept_as_given() {
        use std::os::unix::ffi::OsStringExt;

        let account = OsString::from_vec(b"te\xffam".to_vec());
        let args = [
            OsString::from(REFERENCE),
            "--account".into(),
            account.clone(),
        ];

        assert_eq!(parse_read(&args).unwrap().account, Some(account));
    }
}
