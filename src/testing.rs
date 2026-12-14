//! What tests of more than one module share.

use std::ffi::OsString;

use crate::key::Key;

/// A reference whose value can be cached.
pub const REFERENCE: &str = "op://vault/item/field";

/// The empty value, a trailing newline, an embedded NUL and invalid UTF-8.
pub const SAMPLES: [&[u8]; 4] = [b"", b"line\n", b"a\0b", b"\xff\xfe"];

/// An environment of the variables `pairs`.
pub fn vars(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
    pairs
        .iter()
        .map(|&(name, value)| (name.into(), value.into()))
        .collect()
}

/// `text` followed by a byte that can't start a character, so it isn't
/// valid UTF-8.
#[cfg(unix)]
pub fn not_utf8(text: &str) -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec([text.as_bytes(), b"\xff"].concat())
}

/// `text` followed by a lone surrogate, so it isn't valid UTF-16, and
/// isn't valid UTF-8 either.
#[cfg(windows)]
pub fn not_utf8(text: &str) -> OsString {
    use std::os::windows::ffi::OsStringExt;
    let wide: Vec<u16> = text.encode_utf16().chain([0xD800]).collect();
    OsString::from_wide(&wide)
}

/// A key whose bytes are all `n`, so a test can name keys by number.
pub fn key(n: u8) -> Key {
    Key::from_bytes([n; Key::LEN])
}

/// A lookup result that found `value`, as a test compares it.
pub fn hit(value: &[u8]) -> Option<Vec<u8>> {
    Some(value.to_vec())
}
