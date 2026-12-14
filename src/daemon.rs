//! The daemon, which keeps the secrets `op-cache` reads cached in memory.

mod cache;
mod lifecycle;
// Visible to the crate, since the `log!` macro calls into it from wherever
// it's used.
pub(crate) mod log;
mod server;

pub use lifecycle::ALREADY_RUNNING_EXIT_CODE;
pub use lifecycle::{Settings, run};

// The tests of other modules use the real server.
#[cfg(test)]
pub(crate) use cache::Cache;
#[cfg(test)]
pub(crate) use server::serve;
