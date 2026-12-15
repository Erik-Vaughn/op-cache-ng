//! `op-cache clear`, which forgets every cached secret.

use super::{Error, print, require_daemon};
use crate::config::Config;

/// Have the daemon drop every cached secret and reset its statistics, leaving
/// it running. This never starts a daemon.
pub async fn run(config: Config) -> Result<(), Error> {
    let mut session = require_daemon(&config).await?;
    session.clear().await.map_err(Error::Session)?;
    print(b"cache cleared\n")
}
