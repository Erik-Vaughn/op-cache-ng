//! `op-cache read`, which prints a secret.

use std::slice;

use super::{Error, print, resolve_references};
use crate::cli::ReadArgs;
use crate::config::Config;

/// Print the secret `args` names, from the cache when it's there, exactly as
/// `op` gives it: no newline is added. When the cache can't be used, `op`
/// reads the secret and the reason is reported as a warning.
pub async fn run(config: Config, args: ReadArgs) -> Result<(), Error> {
    let references = slice::from_ref(&args.reference);
    let secrets =
        resolve_references(&config, references, args.account.as_deref(), !args.no_cache).await?;
    for secret in &secrets {
        print(secret.expose())?;
    }
    Ok(())
}
