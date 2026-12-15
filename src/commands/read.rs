//! `op-cache read`, which prints secrets.

use super::{Error, print, resolve_references};
use crate::cli::ReadArgs;
use crate::client::resolve::Cache;
use crate::config::Config;

/// What goes between secrets unless `--separator` says otherwise.
const DEFAULT_SEPARATOR: &[u8] = b"\n";

/// Print the secrets `args` names, from the cache when they're there, exactly
/// as `op` gives them: one secret has nothing added, and several have the
/// separator between them. Nothing is printed unless every secret was read,
/// so what's printed can't be taken for all of them when it isn't. When the
/// cache can't be used, `op` reads the secrets and the reason is reported as
/// a warning.
pub async fn run(config: Config, args: ReadArgs) -> Result<(), Error> {
    let secrets = resolve_references(
        &config,
        &args.references,
        args.account.as_deref(),
        Cache::from_flags(args.no_cache, args.refresh),
    )
    .await?;
    let separator = args
        .separator
        .as_ref()
        .map_or(DEFAULT_SEPARATOR, |separator| separator.0.as_slice());
    // Each piece is written as it is, rather than joined into one buffer,
    // which would be a copy of the secrets that nothing wipes.
    for (index, secret) in secrets.iter().enumerate() {
        if index > 0 {
            print(separator)?;
        }
        print(secret.expose())?;
    }
    Ok(())
}
