//! What the Unix parts of the platform module do the Linux way: where the
//! config goes.

use std::env;
use std::ffi::OsString;
use std::path::PathBuf;

/// The directory the config is in: `$XDG_CONFIG_HOME/op-cache`, or
/// `$HOME/.config/op-cache` when that variable isn't set or isn't an absolute
/// path. `None` when `HOME` isn't an absolute path either, since a relative
/// one would read a config from whatever directory op-cache runs in.
pub(super) fn config_dir() -> Option<PathBuf> {
    config_dir_for(env::var_os("XDG_CONFIG_HOME"), env::var_os("HOME"))
}

fn config_dir_for(config_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let absolute = |dir: Option<OsString>| dir.map(PathBuf::from).filter(|dir| dir.is_absolute());
    let config_home = absolute(config_home).or_else(|| Some(absolute(home)?.join(".config")))?;
    Some(config_home.join("op-cache"))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::config_dir_for;

    #[test]
    fn config_goes_in_the_config_home() {
        assert_eq!(
            config_dir_for(Some("/home/u/.cfg".into()), Some("/home/u".into())),
            Some(PathBuf::from("/home/u/.cfg/op-cache"))
        );
    }

    #[test]
    fn missing_relative_or_empty_config_home_falls_back_to_home() {
        for config_home in [None, Some("home/u/.cfg"), Some("")] {
            assert_eq!(
                config_dir_for(config_home.map(Into::into), Some("/home/u".into())),
                Some(PathBuf::from("/home/u/.config/op-cache")),
                "{config_home:?}"
            );
        }
    }

    #[test]
    fn missing_relative_or_empty_home_means_no_config_dir() {
        for home in [None, Some("home/u"), Some("")] {
            assert_eq!(config_dir_for(None, home.map(Into::into)), None, "{home:?}");
        }
    }
}
