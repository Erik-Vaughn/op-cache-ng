//! The daemon, which keeps the secrets `op-cache` reads cached in memory.

mod cache;
// Visible to the crate, since the `log!` macro calls into it from wherever
// it's used.
pub(crate) mod log;
mod server;

// The tests of other modules use the real server.
#[cfg(test)]
pub(crate) use cache::Cache;
#[cfg(test)]
pub(crate) use server::serve;
