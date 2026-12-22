//! `op-cache status`, which shows whether the daemon is running.

use super::{Error, print, print_not_running, running_daemon};
use crate::client::session::Daemon;
use crate::config::Config;
use crate::protocol::BUILD;

/// Show whether the daemon is running and, if it is, its process ID and
/// version, and whether its settings differ from the config's. This never
/// starts a daemon.
pub async fn run(config: Config) -> Result<(), Error> {
    match running_daemon(&config).await? {
        Some(mut session) => {
            // A daemon of another version is replaced whatever its settings,
            // and may not answer `Settings`.
            let other_settings = session.daemon().is_this_version()
                && session.settings().await.map_err(Error::Session)? != config.daemon.reported();
            print(describe(session.daemon(), other_settings).as_bytes())
        }
        None => print_not_running(),
    }
}

/// The line that describes `daemon`. Its process ID and version come from
/// its `Welcome`, so they're those of the daemon that answered. A daemon of
/// another version is replaced the next time a read, run or inject uses the
/// cache, which the line says, since until then the version shown isn't this one.
/// So is a daemon with `other_settings` than the config's, which until then
/// don't apply.
fn describe(daemon: &Daemon, other_settings: bool) -> String {
    let Daemon { build, pid, .. } = daemon;
    if other_settings {
        format!(
            "daemon running (pid {pid}, version {build}, restarted with the config's settings the next time a read, run or inject uses the cache)\n"
        )
    } else if daemon.is_this_version() {
        format!("daemon running (pid {pid}, version {build})\n")
    } else {
        format!(
            "daemon running (pid {pid}, version {build}, replaced by {BUILD} the next time a read, run or inject uses the cache)\n"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::describe;
    use crate::client::session::Daemon;
    use crate::protocol::{BUILD, PROTOCOL};

    #[test]
    fn daemon_of_this_version_is_described() {
        let daemon = Daemon {
            protocol: PROTOCOL,
            build: BUILD.to_owned(),
            pid: 1234,
        };

        assert_eq!(
            describe(&daemon, false),
            format!("daemon running (pid 1234, version {BUILD})\n")
        );
    }

    #[test]
    fn daemon_with_other_settings_is_described_as_one_to_restart() {
        let daemon = Daemon {
            protocol: PROTOCOL,
            build: BUILD.to_owned(),
            pid: 1234,
        };

        assert_eq!(
            describe(&daemon, true),
            format!(
                "daemon running (pid 1234, version {BUILD}, restarted with the config's settings the next time a read, run or inject uses the cache)\n"
            )
        );
    }

    #[test]
    fn daemon_of_another_version_is_described_as_one_to_replace() {
        let daemons = [
            Daemon {
                protocol: PROTOCOL,
                build: "0.0.9".to_owned(),
                pid: 1234,
            },
            Daemon {
                protocol: PROTOCOL + 1,
                build: "0.0.9".to_owned(),
                pid: 1234,
            },
        ];

        for daemon in daemons {
            assert_eq!(
                describe(&daemon, false),
                format!(
                    "daemon running (pid 1234, version 0.0.9, replaced by {BUILD} the next time a read, run or inject uses the cache)\n"
                ),
                "{daemon:?}"
            );
        }
    }
}
