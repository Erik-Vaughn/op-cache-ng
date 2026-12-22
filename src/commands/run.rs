//! `op-cache run`, which runs a command with each secret reference in its
//! environment replaced by the secret.

use std::cell::RefCell;
use std::env::{self, VarError};
use std::ffi::{OsStr, OsString};
use std::fmt;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::Command;

use super::{Error, resolve_references};
use crate::cli::RunArgs;
use crate::client::resolve::Cache;
use crate::config::Config;
use crate::dotenv;
#[cfg(windows)]
use crate::platform::process;
use crate::reference::{Reference, SCHEME};
use crate::secret::Secret;

/// The command `args` names, with each variable in its environment that
/// holds a secret reference given the secret instead, read from the cache
/// when it's there. The environment is op-cache's own, with the variables of
/// the `--env-file`s set over it, as with `op run`. Every other variable is
/// passed on as it is. When the cache can't be used, `op` reads the secrets
/// and the reason is reported as a warning. With no references, nothing is
/// read and no daemon is started.
pub async fn run(config: Config, args: RunArgs) -> Result<Command, Error> {
    let file_vars =
        load_env_files(&args.env_file, |name| env::var(name)).map_err(Error::EnvFile)?;
    // A variable a file sets hides the environment's, and isn't looked at for
    // a reference.
    let environment =
        env::vars_os().filter(|(name, _)| !file_vars.iter().any(|(set, _)| same_name(set, name)));
    let variables =
        Variables::find(environment.chain(file_vars.iter().cloned())).map_err(Error::Variable)?;
    let (program, program_args) = args.command.split_first().expect("clap requires a command");
    #[cfg(windows)]
    let program = &find_program(program, &file_vars);
    let mut command = Command::new(program);
    command.args(program_args);
    command.envs(file_vars.iter().map(|(name, value)| (name, value)));
    if variables.references().is_empty() {
        return Ok(command);
    }
    let secrets = resolve_references(
        &config,
        variables.references(),
        args.account.as_deref(),
        Cache::from_flags(args.no_cache, args.refresh),
    )
    .await?;
    let replacements = variables.replacements(&secrets).map_err(Error::Variable)?;
    command.envs(replacements);
    Ok(command)
}

/// The program `name` names, looked for in the `PATH` the command gets, or
/// `name` as it is when it isn't found there.
#[cfg(windows)]
fn find_program(name: &OsStr, file_vars: &[(OsString, OsString)]) -> OsString {
    let path = file_vars
        .iter()
        .find(|(set, _)| same_name(set, OsStr::new("PATH")))
        .map(|(_, value)| value.clone())
        .or_else(|| env::var_os("PATH"))
        .unwrap_or_default();
    let pathext = env::var_os("PATHEXT").unwrap_or_default();
    process::find_program(name, &path, &pathext)
        .map_or_else(|| name.to_owned(), PathBuf::into_os_string)
}

/// The variables the `--env-file`s at `paths` set. A name set by more than one
/// file has the value from the last, as with `op run`. A file's `$NAME`s are
/// expanded from `environment`, not from the files before it, and one whose
/// value there isn't valid Unicode is an error.
fn load_env_files(
    paths: &[PathBuf],
    environment: impl Fn(&str) -> Result<String, VarError>,
) -> Result<Vec<(OsString, OsString)>, dotenv::LoadError> {
    let mut vars: Vec<(OsString, OsString)> = Vec::new();
    for path in paths {
        let not_unicode = RefCell::new(None);
        let file = dotenv::load(path, |name| match environment(name) {
            Ok(value) => Some(value),
            Err(VarError::NotPresent) => None,
            Err(VarError::NotUnicode(_)) => {
                not_unicode
                    .borrow_mut()
                    .get_or_insert_with(|| name.to_owned());
                None
            }
        });
        if let Some(name) = not_unicode.into_inner() {
            return Err(dotenv::LoadError::variable_not_unicode(path, name));
        }
        let file = file?;
        for (name, value) in file {
            let (name, value) = (OsString::from(name), OsString::from(value));
            match vars.iter_mut().find(|(set, _)| same_name(set, &name)) {
                Some((_, old)) => *old = value,
                None => vars.push((name, value)),
            }
        }
    }
    Ok(vars)
}

/// Whether `a` and `b` name the same variable, which on Windows doesn't
/// depend on case.
fn same_name(a: &OsStr, b: &OsStr) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// The variables in an environment that hold secret references, and the
/// references they hold.
#[derive(Debug)]
pub struct Variables {
    /// Each reference once, in the order the variables first hold it.
    references: Vec<Reference>,
    /// The name of each variable that holds a reference, and where its
    /// reference is in `references`.
    variables: Vec<(OsString, usize)>,
}

impl Variables {
    /// Find the variables in `vars` that hold secret references. As with
    /// `op run`, a variable holds one when its value starts with `op://`, so
    /// a value with `op://` further on isn't one. A value that starts with
    /// `op://` but isn't valid UTF-8 is an error, since running the command
    /// without that secret would hide the problem.
    pub fn find(
        vars: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Result<Self, VariableError> {
        let mut references: Vec<Reference> = Vec::new();
        let mut variables = Vec::new();
        for (name, value) in vars {
            // Bytes are compared rather than text, so a value that isn't valid
            // UTF-8 is still recognized, and refused.
            if !value.as_encoded_bytes().starts_with(SCHEME.as_bytes()) {
                continue;
            }
            let Some(text) = value.to_str() else {
                return Err(VariableError::ReferenceNotUtf8(name));
            };
            // An environment holds only a few references, so searching them
            // is quick.
            let index = match references.iter().position(|seen| seen.as_str() == text) {
                Some(index) => index,
                None => {
                    references.push(Reference::parse(text).expect("it starts with op://"));
                    references.len() - 1
                }
            };
            variables.push((name, index));
        }
        Ok(Self {
            references,
            variables,
        })
    }

    /// Each reference the variables hold, once, in the order they first hold
    /// it.
    pub fn references(&self) -> &[Reference] {
        &self.references
    }

    /// The name of each variable that holds a reference, with the value to
    /// give it in place of the reference. `secrets` holds the secret for each
    /// of [`references`](Self::references), in the same order, as
    /// [`resolve_references`] returns them.
    ///
    /// The values borrow `secrets`, so the only copies made are the ones
    /// `Command` keeps when they're set. A secret containing a NUL is an
    /// error, since no variable can hold one, and so is a secret that isn't
    /// valid UTF-8 on Windows, where a variable's value is text. On Unix a
    /// secret is passed byte for byte.
    pub fn replacements<'a>(
        &'a self,
        secrets: &'a [Secret],
    ) -> Result<Vec<(&'a OsStr, &'a OsStr)>, VariableError> {
        self.variables
            .iter()
            .map(|(name, index)| {
                value(name, &secrets[*index]).map(|value| (name.as_os_str(), value))
            })
            .collect()
    }
}

/// `secret` as the value of the variable `name`, or why it can't be.
fn value<'a>(name: &OsStr, secret: &'a Secret) -> Result<&'a OsStr, VariableError> {
    let bytes = secret.expose();
    if bytes.contains(&0) {
        return Err(VariableError::Nul(name.to_owned()));
    }
    #[cfg(unix)]
    let value = OsStr::from_bytes(bytes);
    #[cfg(windows)]
    let value = OsStr::new(
        std::str::from_utf8(bytes).map_err(|_| VariableError::SecretNotUtf8(name.to_owned()))?,
    );
    Ok(value)
}

/// Why a variable can't be given its secret. Each variant names the
/// variable, and none holds a value, so no error can show a secret.
#[derive(Debug)]
pub enum VariableError {
    /// The variable's value starts with `op://` but isn't valid UTF-8, so it
    /// can't be read as a reference.
    ReferenceNotUtf8(OsString),
    /// The variable's secret contains a NUL, which no variable can hold.
    Nul(OsString),
    /// The variable's secret isn't valid UTF-8, which a variable's value on
    /// Windows has to be.
    #[cfg(windows)]
    SecretNotUtf8(OsString),
}

impl fmt::Display for VariableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReferenceNotUtf8(name) => write!(
                f,
                "{} holds a secret reference that isn't valid UTF-8",
                name.display()
            ),
            Self::Nul(name) => write!(
                f,
                "the secret for {} contains a NUL byte, which an environment variable can't hold",
                name.display()
            ),
            #[cfg(windows)]
            Self::SecretNotUtf8(name) => write!(
                f,
                "the secret for {} isn't valid UTF-8, which an environment variable on Windows has to be",
                name.display()
            ),
        }
    }
}

impl std::error::Error for VariableError {}

#[cfg(test)]
mod tests {
    use std::env::VarError;
    use std::ffi::OsStr;

    use super::{VariableError, Variables, load_env_files};
    use crate::reference::Reference;
    use crate::secret::Secret;
    use crate::testing::{FIRST, SECOND, not_utf8, vars};

    /// A secret for each of `values`.
    fn secrets(values: &[&[u8]]) -> Vec<Secret> {
        values
            .iter()
            .map(|value| Secret::copy_from_slice(value))
            .collect()
    }

    /// The text of each reference `variables` holds.
    fn texts(variables: &Variables) -> Vec<&str> {
        variables
            .references()
            .iter()
            .map(Reference::as_str)
            .collect()
    }

    #[test]
    fn only_values_that_start_with_op_are_references() {
        let variables = Variables::find(vars(&[
            ("SECRET", FIRST),
            ("PLAIN", "value"),
            ("EMPTY", ""),
            ("URL", "https://example.com/?next=op://vault/item/first"),
            ("SPACED", " op://vault/item/first"),
            ("UPPER", "OP://vault/item/first"),
            ("ANOTHER", SECOND),
        ]))
        .unwrap();

        assert_eq!(texts(&variables), [FIRST, SECOND]);
        let secrets = secrets(&[b"one", b"two"]);
        assert_eq!(
            variables.replacements(&secrets).unwrap(),
            [
                (OsStr::new("SECRET"), OsStr::new("one")),
                (OsStr::new("ANOTHER"), OsStr::new("two")),
            ]
        );
    }

    #[test]
    fn each_reference_is_read_once_in_the_order_it_first_appears() {
        let variables =
            Variables::find(vars(&[("A", SECOND), ("B", FIRST), ("C", SECOND)])).unwrap();

        assert_eq!(texts(&variables), [SECOND, FIRST]);
        let secrets = secrets(&[b"two", b"one"]);
        assert_eq!(
            variables.replacements(&secrets).unwrap(),
            [
                (OsStr::new("A"), OsStr::new("two")),
                (OsStr::new("B"), OsStr::new("one")),
                (OsStr::new("C"), OsStr::new("two")),
            ]
        );
    }

    #[test]
    fn an_environment_without_references_needs_no_secrets() {
        for vars in [Vec::new(), vars(&[("PLAIN", "value")])] {
            let variables = Variables::find(vars).unwrap();

            assert!(variables.references().is_empty());
            assert!(variables.replacements(&[]).unwrap().is_empty());
        }
    }

    #[test]
    fn a_reference_that_isnt_utf8_is_refused() {
        let error = Variables::find([
            ("PLAIN".into(), "value".into()),
            ("SECRET".into(), not_utf8(FIRST)),
        ])
        .unwrap_err();

        assert!(
            matches!(&error, VariableError::ReferenceNotUtf8(name) if name == "SECRET"),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "SECRET holds a secret reference that isn't valid UTF-8"
        );
    }

    #[test]
    fn names_and_other_values_that_arent_utf8_are_kept() {
        let name = not_utf8("SECRET");
        let variables = Variables::find([
            (not_utf8("PLAIN"), not_utf8("value")),
            (name.clone(), FIRST.into()),
        ])
        .unwrap();

        assert_eq!(texts(&variables), [FIRST]);
        let secrets = secrets(&[b"one"]);
        assert_eq!(
            variables.replacements(&secrets).unwrap(),
            [(name.as_os_str(), OsStr::new("one"))]
        );
    }

    /// The empty value, a trailing newline, surrounding spaces and a
    /// character outside ASCII.
    #[test]
    fn secrets_keep_their_exact_text() {
        let variables = Variables::find(vars(&[("SECRET", FIRST)])).unwrap();
        for sample in ["", "line\n", " padded ", "caf\u{e9}"] {
            let secrets = secrets(&[sample.as_bytes()]);

            assert_eq!(
                variables.replacements(&secrets).unwrap(),
                [(OsStr::new("SECRET"), OsStr::new(sample))]
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_binary_secret_is_passed_byte_for_byte_on_unix() {
        use std::os::unix::ffi::OsStrExt;

        let variables = Variables::find(vars(&[("SECRET", FIRST)])).unwrap();
        let sample = b"\xff\xfe\x01a";
        let secrets = secrets(&[sample]);

        let replacements = variables.replacements(&secrets).unwrap();
        assert_eq!(replacements[0].1.as_bytes(), sample);
    }

    #[cfg(windows)]
    #[test]
    fn a_secret_that_isnt_utf8_is_refused_on_windows() {
        let variables = Variables::find(vars(&[("SECRET", FIRST)])).unwrap();
        let secrets = secrets(&[b"\xff\xfe\x01a"]);

        let error = variables.replacements(&secrets).unwrap_err();
        assert!(
            matches!(&error, VariableError::SecretNotUtf8(name) if name == "SECRET"),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "the secret for SECRET isn't valid UTF-8, which an environment variable on Windows has to be"
        );
    }

    /// The error names the variable whose secret can't be used, and doesn't
    /// show the secret.
    #[test]
    fn a_secret_with_a_nul_is_refused() {
        let variables = Variables::find(vars(&[("FINE", FIRST), ("SECRET", SECOND)])).unwrap();
        let secrets = secrets(&[b"one", b"hunter\0two"]);

        let error = variables.replacements(&secrets).unwrap_err();
        assert!(
            matches!(&error, VariableError::Nul(name) if name == "SECRET"),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "the secret for SECRET contains a NUL byte, which an environment variable can't hold"
        );
    }

    #[test]
    fn a_file_that_expands_a_variable_that_isnt_unicode_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(".env");
        std::fs::write(&path, "A=${BAD:-default}\n").unwrap();

        let error = load_env_files(std::slice::from_ref(&path), |_| {
            Err(VarError::NotUnicode(not_utf8("value")))
        })
        .unwrap_err();

        assert_eq!(
            error.to_string(),
            format!(
                "{}: the environment variable BAD isn't valid Unicode",
                path.display()
            )
        );
    }
}
