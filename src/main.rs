mod cli;
mod client;
mod commands;
mod config;
mod daemon;
mod dotenv;
mod identity;
mod key;
mod op;
mod platform;
mod protocol;
mod reference;
mod secret;
mod template;
#[cfg(test)]
mod testing;

use std::process::ExitCode;

use clap::Parser;

use cli::{Cli, Command, DaemonArgs};
use daemon::log::log;

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Read(args) => commands::run(|config| commands::read::run(config, args)),
        Command::Run(args) => commands::exec(|config| commands::run::run(config, args)),
        Command::Inject(args) => commands::run(|config| commands::inject::run(config, args)),
        Command::Status => commands::run(commands::status::run),
        Command::Stats => commands::run(commands::stats::run),
        Command::Clear => commands::run(commands::clear::run),
        Command::Stop => commands::run(commands::stop::run),
        Command::Daemon(args) => run_daemon(args),
    }
}

/// Run the daemon with the settings on the command line.
fn run_daemon(args: DaemonArgs) -> ExitCode {
    let settings = match args.into_settings() {
        Ok(settings) => settings,
        Err(error) => {
            log!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    // SAFETY: the process has one thread. Nothing before this starts another,
    // and clap doesn't.
    ExitCode::from(unsafe { daemon::run(settings) })
}
