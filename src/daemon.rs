//! The daemon, which keeps the secrets `op-cache` reads cached in memory.

// Visible to the crate, since the `log!` macro calls into it from wherever
// it's used.
pub(crate) mod log;
