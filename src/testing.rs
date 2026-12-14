//! What tests of more than one module share.

/// The empty value, a trailing newline, an embedded NUL and invalid UTF-8.
pub const SAMPLES: [&[u8]; 4] = [b"", b"line\n", b"a\0b", b"\xff\xfe"];
