//! The settings that decide which 1Password identity `op read` uses.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::{env, fs};

use crate::secret::Secret;

/// The start of the name of each variable that holds a session token from
/// `op signin`. The rest of the name says which account the token is for.
const SESSION_PREFIX: &str = "OP_SESSION_";

/// Every setting that decides which 1Password identity `op read` uses, so a
/// value cached for one identity is never served to another. Values are kept
/// exactly as given: an empty value counts as unset, but one that isn't valid
/// UTF-8 counts as set. Tokens and the config file are held as [`Secret`]s.
/// There's no `Debug` or `Clone`, so they can't be printed or copied by
/// accident.
pub struct Identity {
    /// `--account`, else `OP_ACCOUNT`.
    account: Option<OsString>,
    /// `OP_SERVICE_ACCOUNT_TOKEN`.
    service_account_token: Option<Secret>,
    /// `OP_CONNECT_HOST`.
    connect_host: Option<OsString>,
    /// `OP_CONNECT_TOKEN`.
    connect_token: Option<Secret>,
    /// `OP_SESSION`, a session token from a manual sign-in. Its name doesn't
    /// say which account it's for, so its value is kept.
    session_token: Option<Secret>,
    /// `OP_BIOMETRIC_UNLOCK_ENABLED`, which switches `op` between the desktop
    /// app and manual sign-in.
    biometric_unlock: Option<OsString>,
    /// `OP_CONFIG_DIR`.
    config_dir: Option<OsString>,
    /// The contents of `op`'s config file, which lists the accounts signed in
    /// and the one used last.
    config_file: Option<Secret>,
    /// The names of the `OP_SESSION_*` variables, sorted. Each name says
    /// which account its token is for, so the tokens are left out and signing
    /// in again to the same account keeps the cache.
    session_names: Vec<OsString>,
}

impl Identity {
    /// How many settings [`Identity::fields`] returns.
    pub const FIELD_COUNT: usize = 8;

    /// Read the identity from this process's environment and `op`'s config
    /// file. `account` is the `--account` option, if given.
    pub fn from_env(account: Option<&OsStr>) -> Self {
        let mut identity = Self::from_vars(account, env::vars_os());
        // `op` uses the same folders on every platform. On Windows `home_dir`
        // is the user profile, where `op` keeps `.config\op\config`.
        let dirs = op_config_dirs(
            identity.config_dir.as_deref(),
            env::var_os("XDG_CONFIG_HOME").as_deref(),
            env::home_dir().as_deref(),
        );
        identity.config_file = read_op_config(&dirs);
        identity
    }

    /// Every setting except the session names, each as bytes or `None` if
    /// unset, always in the same order so the cache key can take them in
    /// turn. A value that isn't valid UTF-8 comes out in the encoding Rust
    /// uses for it on this platform, which still tells any two values apart.
    pub fn fields(&self) -> [Option<&[u8]>; Self::FIELD_COUNT] {
        [
            self.account.as_deref().map(OsStr::as_encoded_bytes),
            self.service_account_token.as_ref().map(Secret::expose),
            self.connect_host.as_deref().map(OsStr::as_encoded_bytes),
            self.connect_token.as_ref().map(Secret::expose),
            self.session_token.as_ref().map(Secret::expose),
            self.biometric_unlock
                .as_deref()
                .map(OsStr::as_encoded_bytes),
            self.config_dir.as_deref().map(OsStr::as_encoded_bytes),
            self.config_file.as_ref().map(Secret::expose),
        ]
    }

    /// The names of the `OP_SESSION_*` variables as bytes, sorted.
    pub fn session_names(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.session_names
            .iter()
            .map(|name| name.as_encoded_bytes())
    }

    /// Pick the settings out of `vars`, the environment's names and values.
    /// `account` is the `--account` option, if given.
    fn from_vars(
        account: Option<&OsStr>,
        vars: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Self {
        let mut identity = Self {
            account: None,
            service_account_token: None,
            connect_host: None,
            connect_token: None,
            session_token: None,
            biometric_unlock: None,
            config_dir: None,
            config_file: None,
            session_names: Vec::new(),
        };
        for (name, value) in vars {
            if value.is_empty() {
                continue;
            }
            if is_session_var(&name) {
                identity.session_names.push(name);
                continue;
            }
            let is = |expected: &str| name_matches(name.as_encoded_bytes(), expected);
            if is("OP_ACCOUNT") {
                identity.account = Some(value);
            } else if is("OP_SERVICE_ACCOUNT_TOKEN") {
                identity.service_account_token = Some(to_secret(value));
            } else if is("OP_CONNECT_HOST") {
                identity.connect_host = Some(value);
            } else if is("OP_CONNECT_TOKEN") {
                identity.connect_token = Some(to_secret(value));
            } else if is("OP_SESSION") {
                identity.session_token = Some(to_secret(value));
            } else if is("OP_BIOMETRIC_UNLOCK_ENABLED") {
                identity.biometric_unlock = Some(value);
            } else if is("OP_CONFIG_DIR") {
                identity.config_dir = Some(value);
            }
        }
        if let Some(account) = account.filter(|account| !account.is_empty()) {
            identity.account = Some(account.to_owned());
        }
        identity.session_names.sort();
        identity
    }
}

/// Whether `name` is an `OP_SESSION_*` variable.
fn is_session_var(name: &OsStr) -> bool {
    name.as_encoded_bytes()
        .get(..SESSION_PREFIX.len())
        .is_some_and(|start| name_matches(start, SESSION_PREFIX))
}

/// Whether the variable name `name` is `expected`. Windows ignores case in
/// variable names, so case is ignored there too.
fn name_matches(name: &[u8], expected: &str) -> bool {
    if cfg!(windows) {
        name.eq_ignore_ascii_case(expected.as_bytes())
    } else {
        name == expected.as_bytes()
    }
}

fn to_secret(value: OsString) -> Secret {
    Secret::new(value.into_encoded_bytes())
}

/// The directories where `op` looks for its config, in the order it tries
/// them: `OP_CONFIG_DIR` alone if set, else `~/.op`, `$XDG_CONFIG_HOME/.op`,
/// `~/.config/op` and `$XDG_CONFIG_HOME/op`. An entry whose base is unset or
/// empty is skipped.
fn op_config_dirs(
    config_dir: Option<&OsStr>,
    xdg_config_home: Option<&OsStr>,
    home: Option<&Path>,
) -> Vec<PathBuf> {
    if let Some(dir) = config_dir.filter(|dir| !dir.is_empty()) {
        return vec![PathBuf::from(dir)];
    }
    let xdg = xdg_config_home.filter(|xdg| !xdg.is_empty()).map(Path::new);
    let home = home.filter(|home| !home.as_os_str().is_empty());
    [
        home.map(|home| home.join(".op")),
        xdg.map(|xdg| xdg.join(".op")),
        home.map(|home| home.join(".config").join("op")),
        xdg.map(|xdg| xdg.join("op")),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Read `config` in the first of `dirs` that exists, as `op` does. Return
/// `None` if none of them exists or the file can't be read.
fn read_op_config(dirs: &[PathBuf]) -> Option<Secret> {
    let dir = dirs.iter().find(|dir| dir.is_dir())?;
    fs::read(dir.join("config")).ok().map(Secret::new)
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::path::{Path, PathBuf};

    use super::{Identity, is_session_var, op_config_dirs, read_op_config};
    use crate::testing::{not_utf8, vars};

    fn from_vars(pairs: &[(&str, &str)]) -> Identity {
        Identity::from_vars(None, vars(pairs))
    }

    #[test]
    fn reads_each_variable() {
        let identity = from_vars(&[
            ("OP_ACCOUNT", "account"),
            ("OP_SERVICE_ACCOUNT_TOKEN", "service"),
            ("OP_CONNECT_HOST", "host"),
            ("OP_CONNECT_TOKEN", "connect"),
            ("OP_SESSION", "session"),
            ("OP_BIOMETRIC_UNLOCK_ENABLED", "true"),
            ("OP_CONFIG_DIR", "/cfg"),
            ("OTHER", "other"),
        ]);
        assert_eq!(
            identity.fields(),
            [
                Some("account".as_bytes()),
                Some("service".as_bytes()),
                Some("host".as_bytes()),
                Some("connect".as_bytes()),
                Some("session".as_bytes()),
                Some("true".as_bytes()),
                Some("/cfg".as_bytes()),
                None,
            ]
        );
        assert_eq!(identity.session_names().len(), 0);
    }

    #[test]
    fn explicit_account_wins() {
        let env = vars(&[("OP_ACCOUNT", "from-env")]);
        let explicit = Identity::from_vars(Some(OsStr::new("explicit")), env.clone());
        assert_eq!(explicit.fields()[0], Some("explicit".as_bytes()));

        let empty = Identity::from_vars(Some(OsStr::new("")), env);
        assert_eq!(empty.fields()[0], Some("from-env".as_bytes()));

        let alone = Identity::from_vars(Some(OsStr::new("explicit")), vars(&[]));
        assert_eq!(alone.fields()[0], Some("explicit".as_bytes()));
    }

    #[test]
    fn empty_counts_as_unset() {
        let identity = from_vars(&[
            ("OP_ACCOUNT", ""),
            ("OP_SERVICE_ACCOUNT_TOKEN", ""),
            ("OP_CONNECT_HOST", ""),
            ("OP_CONNECT_TOKEN", ""),
            ("OP_SESSION", ""),
            ("OP_BIOMETRIC_UNLOCK_ENABLED", ""),
            ("OP_CONFIG_DIR", ""),
            ("OP_SESSION_abc", ""),
        ]);
        assert_eq!(identity.fields(), [None; Identity::FIELD_COUNT]);
        assert_eq!(identity.session_names().len(), 0);
    }

    #[test]
    fn non_utf8_counts_as_set() {
        let value = not_utf8("/cfg");
        assert!(value.to_str().is_none());
        let identity = Identity::from_vars(
            Some(value.as_os_str()),
            [
                (OsString::from("OP_CONNECT_TOKEN"), value.clone()),
                (OsString::from("OP_CONFIG_DIR"), value.clone()),
            ],
        );
        let fields = identity.fields();
        let expected = Some(value.as_encoded_bytes());
        assert_eq!(fields[0], expected);
        assert_eq!(fields[3], expected);
        assert_eq!(fields[6], expected);
    }

    #[test]
    fn lists_session_names_sorted_without_tokens() {
        let first = from_vars(&[
            ("OP_SESSION_b", "token-1"),
            ("OP_SESSION_a", "token-2"),
            ("OP_SESSION", "bare"),
            ("OTHER", "other"),
        ]);
        let names: Vec<&[u8]> = first.session_names().collect();
        assert_eq!(
            names,
            ["OP_SESSION_a".as_bytes(), "OP_SESSION_b".as_bytes()]
        );
        assert_eq!(first.fields()[4], Some("bare".as_bytes()));

        let second = from_vars(&[
            ("OP_SESSION_a", "token-3"),
            ("OP_SESSION_b", "token-4"),
            ("OP_SESSION", "bare"),
        ]);
        assert!(first.session_names().eq(second.session_names()));
        assert_eq!(first.fields(), second.fields());
    }

    #[test]
    fn variable_names_ignore_case_only_on_windows() {
        assert!(is_session_var(OsStr::new("OP_SESSION_a")));
        assert!(!is_session_var(OsStr::new("OP_SESSION")));
        assert!(!is_session_var(OsStr::new("OP_SESSIONS")));
        assert_eq!(is_session_var(OsStr::new("op_session_a")), cfg!(windows));

        let identity = from_vars(&[("op_account", "account")]);
        assert_eq!(identity.fields()[0].is_some(), cfg!(windows));
    }

    #[test]
    fn the_config_is_read_from_the_first_folder_that_exists() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("missing");
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        for dir in [&first, &second] {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(
                dir.join("config"),
                dir.file_name().unwrap().as_encoded_bytes(),
            )
            .unwrap();
        }
        let config = read_op_config(&[missing.clone(), first, second]).unwrap();
        assert_eq!(config.expose(), b"first");
        assert!(read_op_config(&[missing]).is_none());
    }

    #[test]
    fn config_dirs_follow_op_order() {
        let home = Path::new("home");
        let xdg = Path::new("xdg");
        assert_eq!(
            op_config_dirs(None, Some(xdg.as_os_str()), Some(home)),
            [
                home.join(".op"),
                xdg.join(".op"),
                home.join(".config").join("op"),
                xdg.join("op"),
            ]
        );
    }

    #[test]
    fn config_dir_replaces_the_search() {
        assert_eq!(
            op_config_dirs(
                Some(OsStr::new("cfg")),
                Some(OsStr::new("xdg")),
                Some(Path::new("home")),
            ),
            [PathBuf::from("cfg")]
        );
    }

    #[test]
    fn unset_bases_are_skipped() {
        let home = Path::new("home");
        let home_only = [home.join(".op"), home.join(".config").join("op")];
        assert_eq!(op_config_dirs(None, None, Some(home)), home_only);
        assert_eq!(
            op_config_dirs(Some(OsStr::new("")), Some(OsStr::new("")), Some(home)),
            home_only
        );

        let xdg = Path::new("xdg");
        assert_eq!(
            op_config_dirs(None, Some(xdg.as_os_str()), None),
            [xdg.join(".op"), xdg.join("op")]
        );
        assert!(op_config_dirs(None, None, None).is_empty());
    }

    #[test]
    fn from_env_keeps_the_explicit_account() {
        let identity = Identity::from_env(Some(OsStr::new("explicit")));
        assert_eq!(identity.fields()[0], Some("explicit".as_bytes()));
    }
}
