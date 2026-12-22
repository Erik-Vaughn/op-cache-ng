//! `op-cache inject`, which fills in a template with secrets.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use super::{Error, print, resolve_references};
use crate::cli::InjectArgs;
use crate::client::resolve::Cache;
use crate::config::Config;
use crate::template::Template;

mod output;

/// The most a template may hold, as a `--env-file` is limited, so a mistaken
/// path to a huge file or device isn't read to the end.
pub const MAX_LEN: u64 = 16 * 1024 * 1024;

/// Print the template `args` names, or write it to the output file, with
/// each `{{ reference }}` replaced by its secret, read from the cache when
/// it's there. Nothing is written unless every secret was read, and a
/// template with no references reads nothing and starts no daemon. When the
/// cache can't be used, `op` reads the secrets and the reason is reported as
/// a warning.
pub async fn run(config: Config, args: InjectArgs) -> Result<(), Error> {
    let bytes = read_template(args.in_file.as_deref())?;
    let template = Template::parse(&bytes).map_err(Error::Template)?;
    // Refuse before anything is read, so a file that's in the way isn't found
    // out after the secrets are. It's checked again as it's created.
    if let Some(path) = args.out_file.as_deref()
        && !args.force
        && path.exists()
    {
        return Err(Error::OutputExists(path.to_owned()));
    }
    let secrets = if template.references().is_empty() {
        Vec::new()
    } else {
        resolve_references(
            &config,
            template.references(),
            args.account.as_deref(),
            Cache::from_flags(args.no_cache, args.refresh),
        )
        .await?
    };
    match args.out_file.as_deref() {
        // Made only now, so a failed read leaves no empty file behind.
        Some(path) => output::write(path, args.force, args.file_mode, |file| {
            template.write(&secrets, file)
        }),
        None => template.write(&secrets, &mut Stdout).map_err(Error::Output),
    }
}

/// Stdout, written through [`print`] so each piece is flushed as it goes.
struct Stdout;

impl Write for Stdout {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        print(bytes).map_err(|error| match error {
            Error::Output(error) => error,
            other => io::Error::other(other.to_string()),
        })?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The template in the file at `path`, or on stdin.
fn read_template(path: Option<&Path>) -> Result<Vec<u8>, Error> {
    let fail = |error| Error::TemplateRead {
        path: path.map(Path::to_owned),
        error,
    };
    let mut bytes = Vec::new();
    match path {
        Some(path) => {
            File::open(path).and_then(|file| file.take(MAX_LEN + 1).read_to_end(&mut bytes))
        }
        None => io::stdin().lock().take(MAX_LEN + 1).read_to_end(&mut bytes),
    }
    .map_err(fail)?;
    if bytes.len() as u64 > MAX_LEN {
        return Err(Error::TemplateTooLarge);
    }
    Ok(bytes)
}
