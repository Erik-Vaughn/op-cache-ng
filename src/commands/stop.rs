//! `op-cache stop`, which stops the daemon.

use super::{Error, print, require_daemon};
use crate::client::launch;
use crate::config::Config;

/// Stop the daemon, if one is running, and wait for it to stop listening.
/// This never starts a daemon.
pub async fn run(config: Config) -> Result<(), Error> {
    let session = require_daemon(&config).await?;
    launch::stop(session, &config.daemon.endpoint, launch::STOP_TIMEOUT)
        .await
        .map_err(Error::Stop)?;
    print(b"daemon stopped\n")
}
