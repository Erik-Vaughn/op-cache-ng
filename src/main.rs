// `config`, `daemon`, `identity`, `key`, `platform`, `protocol`, `reference`, `secret` and `testing` have no callers until later modules use them.
#[allow(dead_code)]
mod config;
#[allow(dead_code)]
mod daemon;
#[allow(dead_code)]
mod identity;
#[allow(dead_code)]
mod key;
#[allow(dead_code)]
mod platform;
#[allow(dead_code)]
mod protocol;
#[allow(dead_code)]
mod reference;
#[allow(dead_code)]
mod secret;
#[cfg(test)]
#[allow(dead_code)]
mod testing;

fn main() {}
