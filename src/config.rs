//! The settings in `config.toml`, in the user's config folder, or in the file
//! that `OP_CACHE_CONFIG` names. A setting the file leaves out takes its
//! default, and one that op-cache can't use is an error, so a misspelled or
//! impossible setting is reported instead of silently ignored.

use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::daemon::Settings;
use crate::platform;
use crate::platform::ipc::Endpoint;

/// The environment variable that names a config file to read in place of the
/// one in the config folder, so a test or a second setup can have its own
/// settings. When it's empty, the config folder is used.
const PATH_VAR: &str = "OP_CACHE_CONFIG";

/// The config file, in the config folder.
const FILE_NAME: &str = "config.toml";

/// A YAML config file, which op-cache doesn't read. Finding one with no
/// `config.toml` beside it gets a warning, since its settings would otherwise
/// be ignored without a word.
const YAML_FILE_NAME: &str = "config.yaml";

const DEFAULT_TTL: Duration = Duration::from_secs(900);
const DEFAULT_MAX_ENTRIES: usize = 1000;
const DEFAULT_OP_PATH: &str = "op";
const DEFAULT_OP_TIMEOUT: Duration = Duration::from_secs(30);

/// The settings op-cache runs with.
#[derive(Debug)]
pub struct Config {
    /// What the daemon runs with, which the client passes to it when it starts
    /// one.
    pub daemon: Settings,
    /// The 1Password CLI, which reads the secrets the daemon doesn't have.
    pub op_path: PathBuf,
    /// How long `op` gets to answer before it's stopped.
    pub op_timeout: Duration,
}

/// The settings as the file writes them. Each is optional, and an unknown key
/// is an error, so a misspelled setting isn't silently left at its default. A
/// limit of 0 is refused, since the daemon would keep nothing or `op` would
/// have no time to answer.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSettings {
    socket_path: Option<PathBuf>,
    ttl_seconds: Option<NonZeroU64>,
    max_entries: Option<NonZeroUsize>,
    op_path: Option<PathBuf>,
    op_timeout_seconds: Option<NonZeroU64>,
    lock_memory: Option<bool>,
}

impl FileSettings {
    /// The config these settings make, or why they can't be used.
    fn into_config(self) -> Result<Config, String> {
        let endpoint = match self.socket_path {
            Some(path) => Endpoint::new(path).map_err(|error| error.to_string())?,
            None => Endpoint::default_for_user()
                .map_err(|error| format!("can't tell where the daemon listens: {error}"))?,
        };
        let op_path = self.op_path.unwrap_or_else(|| DEFAULT_OP_PATH.into());
        if op_path.as_os_str().is_empty() {
            return Err("op_path can't be empty".into());
        }
        let seconds = |seconds: NonZeroU64| Duration::from_secs(seconds.get());
        Ok(Config {
            daemon: Settings {
                endpoint,
                ttl: self.ttl_seconds.map_or(DEFAULT_TTL, seconds),
                max_entries: self
                    .max_entries
                    .map_or(DEFAULT_MAX_ENTRIES, NonZeroUsize::get),
                lock_memory: self.lock_memory.unwrap_or(false),
            },
            op_path,
            op_timeout: self.op_timeout_seconds.map_or(DEFAULT_OP_TIMEOUT, seconds),
        })
    }
}

/// Why the config can't be used. The message is one line, and names the
/// config file when the problem is in it.
#[derive(Debug)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// The config op-cache runs with, and a warning to show about it, if any.
pub fn load() -> Result<(Config, Option<String>), Error> {
    load_with(
        env::var_os(PATH_VAR).as_deref(),
        platform::fs::config_dir().as_deref(),
    )
}

/// The config in the file `named` names, when it names one, or else the
/// config in `dir`, the config folder, with a warning when that folder holds
/// a config op-cache doesn't read.
fn load_with(named: Option<&OsStr>, dir: Option<&Path>) -> Result<(Config, Option<String>), Error> {
    match named.filter(|named| !named.is_empty()) {
        Some(path) => load_file(Path::new(path), true).map(|config| (config, None)),
        None => {
            let warning = dir.and_then(yaml_warning);
            load_from(dir).map(|config| (config, warning))
        }
    }
}

/// The config op-cache runs with when no file sets anything.
fn default_config() -> Result<Config, Error> {
    FileSettings::default().into_config().map_err(Error)
}

/// The config in `dir`, the config folder, or the defaults when there's no
/// config folder or no config file in it. Any other problem reading the file,
/// such as a folder in its place, is an error, so a config is never silently
/// skipped.
fn load_from(dir: Option<&Path>) -> Result<Config, Error> {
    match dir {
        Some(dir) => load_file(&dir.join(FILE_NAME), false),
        None => default_config(),
    }
}

/// The config in the file at `path`. A missing file means the defaults unless
/// the file is `required`, as one that's named explicitly is, so a mistyped
/// name isn't silently ignored.
fn load_file(path: &Path, required: bool) -> Result<Config, Error> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound && !required => {
            return default_config();
        }
        Err(error) => return Err(Error(format!("can't read {}: {error}", path.display()))),
    };
    parse(&text)
        .and_then(FileSettings::into_config)
        .map_err(|reason| Error(format!("{}: {reason}", path.display())))
}

/// The settings in `text`, or why it can't be read and where. toml's own
/// rendering of the error isn't used, because it spans several lines.
fn parse(text: &str) -> Result<FileSettings, String> {
    toml::from_str(text).map_err(|error: toml::de::Error| match error.span() {
        Some(span) => {
            let (line, column) = line_and_column(text, span.start);
            format!("{}, at line {line}, column {column}", error.message())
        }
        None => error.message().to_owned(),
    })
}

/// The line and column, both from 1, of the byte at `offset` in `text`.
/// Columns count characters, not bytes.
fn line_and_column(text: &str, offset: usize) -> (usize, usize) {
    let before = text.get(..offset).unwrap_or(text);
    let line_start = before.rfind('\n').map_or(0, |newline| newline + 1);
    let line = before.matches('\n').count() + 1;
    let column = before[line_start..].chars().count() + 1;
    (line, column)
}

/// A warning for when `dir`, the config folder, has a `config.yaml` and no
/// `config.toml`.
fn yaml_warning(dir: &Path) -> Option<String> {
    let yaml = dir.join(YAML_FILE_NAME);
    let toml = dir.join(FILE_NAME);
    (yaml.exists() && !toml.exists()).then(|| {
        format!(
            "{} isn't read, so its settings have no effect; op-cache reads its settings from {}",
            yaml.display(),
            toml.display()
        )
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::path::Path;
    use std::time::Duration;

    use super::{
        Config, FILE_NAME, YAML_FILE_NAME, line_and_column, load_from, load_with, yaml_warning,
    };
    use crate::platform::ipc::Endpoint;
    use crate::testing::{SOCKET, unusable_socket};

    /// A config folder whose config file holds `text`.
    fn dir_with(text: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(FILE_NAME), text).unwrap();
        dir
    }

    /// The config that a config file holding `text` makes.
    fn load(text: &str) -> Config {
        let dir = dir_with(text);
        load_from(Some(dir.path())).unwrap()
    }

    /// `error` without its leading `prefix`, after checking that it starts with
    /// `prefix` and is one line.
    fn strip_one_line<'a>(error: &'a str, prefix: &str) -> &'a str {
        assert!(error.starts_with(prefix), "{error}");
        assert!(!error.contains('\n'), "{error}");
        &error[prefix.len()..]
    }

    /// Why a config file holding `text` is refused, after checking that the
    /// error is one line that starts with the file's path.
    fn refusal(text: &str) -> String {
        let dir = dir_with(text);
        let error = load_from(Some(dir.path())).unwrap_err().to_string();
        let prefix = format!("{}: ", dir.path().join(FILE_NAME).display());
        strip_one_line(&error, &prefix).to_owned()
    }

    fn assert_defaults(config: &Config) {
        let endpoint = Endpoint::default_for_user().unwrap();
        assert_eq!(config.daemon.endpoint.path(), endpoint.path());
        assert_eq!(config.daemon.ttl, Duration::from_secs(900));
        assert_eq!(config.daemon.max_entries, 1000);
        assert_eq!(config.op_path, Path::new("op"));
        assert_eq!(config.op_timeout, Duration::from_secs(30));
        assert!(!config.daemon.lock_memory);
    }

    #[test]
    fn every_setting_is_read() {
        let config = load(&format!(
            "socket_path = '{SOCKET}'\n\
             ttl_seconds = 60\n\
             max_entries = 5\n\
             op_path = 'tools/op'\n\
             op_timeout_seconds = 10\n\
             lock_memory = true\n"
        ));

        assert_eq!(config.daemon.endpoint.path(), Path::new(SOCKET));
        assert_eq!(config.daemon.ttl, Duration::from_secs(60));
        assert_eq!(config.daemon.max_entries, 5);
        assert_eq!(config.op_path, Path::new("tools/op"));
        assert_eq!(config.op_timeout, Duration::from_secs(10));
        assert!(config.daemon.lock_memory);
    }

    #[test]
    fn settings_the_file_leaves_out_take_their_defaults() {
        assert_defaults(&load(""));

        let config = load("ttl_seconds = 60\n");
        assert_eq!(config.daemon.ttl, Duration::from_secs(60));
        assert_eq!(config.daemon.max_entries, 1000);
    }

    #[test]
    fn no_config_folder_means_the_defaults() {
        assert_defaults(&load_from(None).unwrap());
    }

    #[test]
    fn missing_file_or_folder_means_the_defaults() {
        let dir = tempfile::tempdir().unwrap();

        assert_defaults(&load_from(Some(dir.path())).unwrap());
        assert_defaults(&load_from(Some(&dir.path().join("missing"))).unwrap());
    }

    #[test]
    fn file_that_cant_be_read_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        fs::create_dir(&path).unwrap();

        let error = load_from(Some(dir.path())).unwrap_err().to_string();

        let prefix = format!("can't read {}: ", path.display());
        strip_one_line(&error, &prefix);
    }

    #[test]
    fn unknown_key_is_refused_where_it_is() {
        let error = refusal("ttl_seconds = 60\nttl_second = 60\n");

        assert!(error.starts_with("unknown field `ttl_second`"), "{error}");
        assert!(error.ends_with(", at line 2, column 1"), "{error}");
    }

    #[test]
    fn wrong_type_is_refused_where_it_is() {
        let error = refusal("lock_memory = 'yes'\n");

        assert_eq!(
            error,
            r#"invalid type: string "yes", expected a boolean, at line 1, column 15"#
        );
    }

    #[test]
    fn syntax_error_is_refused_where_it_is() {
        let error = refusal("ttl_seconds = 60\nmax_entries =\n");

        assert!(error.contains(", at line 2, column "), "{error}");
    }

    #[test]
    fn limits_must_be_at_least_1() {
        for key in ["ttl_seconds", "max_entries", "op_timeout_seconds"] {
            for value in [0, -1] {
                let error = refusal(&format!("{key} = {value}\n"));
                assert!(
                    error.starts_with(&format!("invalid value: integer `{value}`")),
                    "{key}: {error}"
                );
            }
            load(&format!("{key} = 1\n"));
        }
    }

    #[test]
    fn empty_op_path_is_refused() {
        assert_eq!(refusal("op_path = ''\n"), "op_path can't be empty");
    }

    #[test]
    fn socket_path_the_daemon_cant_use_is_refused() {
        let path = unusable_socket();

        let error = refusal(&format!("socket_path = '{path}'\n"));

        assert_eq!(error, Endpoint::new(path.into()).unwrap_err().to_string());
    }

    #[test]
    fn columns_count_characters() {
        let text = "a = 'é'\nb";

        assert_eq!(line_and_column(text, 0), (1, 1));
        assert_eq!(line_and_column(text, "a = 'é".len()), (1, 7));
        assert_eq!(line_and_column(text, text.len() - 1), (2, 1));
    }

    #[test]
    fn yaml_config_alone_gets_a_warning() {
        let dir = tempfile::tempdir().unwrap();
        let yaml = dir.path().join(YAML_FILE_NAME);
        let toml = dir.path().join(FILE_NAME);
        fs::write(&yaml, "ttl_seconds: 60\n").unwrap();

        let warning = yaml_warning(dir.path()).unwrap();
        assert!(
            warning.starts_with(&format!("{} isn't read", yaml.display())),
            "{warning}"
        );
        assert!(
            warning.ends_with(&format!("from {}", toml.display())),
            "{warning}"
        );

        fs::write(&toml, "").unwrap();
        assert_eq!(yaml_warning(dir.path()), None);
    }

    #[test]
    fn no_yaml_config_means_no_warning() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(yaml_warning(dir.path()), None);
    }

    #[test]
    fn named_file_is_read_in_place_of_the_config_folder() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(YAML_FILE_NAME), "ttl_seconds: 30\n").unwrap();
        let named = dir.path().join("other.toml");
        fs::write(&named, "ttl_seconds = 60\n").unwrap();

        let (config, warning) = load_with(Some(named.as_os_str()), Some(dir.path())).unwrap();

        assert_eq!(config.daemon.ttl, Duration::from_secs(60));
        assert_eq!(warning, None);
    }

    #[test]
    fn missing_named_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let named = dir.path().join("missing.toml");

        let error = load_with(Some(named.as_os_str()), None)
            .unwrap_err()
            .to_string();

        let prefix = format!("can't read {}: ", named.display());
        strip_one_line(&error, &prefix);
    }

    #[test]
    fn empty_name_means_the_config_folder() {
        let dir = dir_with("ttl_seconds = 60\n");
        let (config, warning) = load_with(Some(OsStr::new("")), Some(dir.path())).unwrap();
        assert_eq!(config.daemon.ttl, Duration::from_secs(60));
        assert_eq!(warning, None);

        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(YAML_FILE_NAME), "ttl_seconds: 60\n").unwrap();
        let (config, warning) = load_with(None, Some(dir.path())).unwrap();
        assert_defaults(&config);
        assert!(warning.is_some());
    }
}
