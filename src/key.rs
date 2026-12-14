//! The cache key: a hash of a reference and the identity it's read with.

use zeroize::Zeroize;

use crate::identity::Identity;
use crate::reference::Reference;

/// The BLAKE3 key-derivation context for cache keys, in the format BLAKE3
/// recommends: application, date and purpose. It keeps these hashes apart
/// from any other use of BLAKE3. Its version changes whenever the encoding in
/// [`Key::from_parts`] does, so a key made one way never matches a key made
/// another way.
const CONTEXT: &str = "op-cache-ng 2026-12-08 cache key v1";

/// Identify one cached value: a BLAKE3 hash of the reference and of every
/// setting that decides which identity reads it. The daemon sees only this
/// hash, never the reference or the tokens behind it. `Debug` is derived
/// because the hash can't be turned back into the tokens, and `Copy` and
/// `Hash` let the cache use it in a map.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key([u8; Key::LEN]);

impl Key {
    /// The size of a key in bytes, which is also its size on the wire.
    pub const LEN: usize = 32;

    /// The key for reading `reference` as `identity`, or `None` if the value
    /// must never be cached, such as a one-time password. With no key, such a
    /// value can't be looked up or stored.
    pub fn new(reference: &Reference, identity: &Identity) -> Option<Self> {
        if !reference.is_cacheable() {
            return None;
        }
        Some(Self::from_parts(
            reference.as_str(),
            identity.fields(),
            identity.session_names(),
        ))
    }

    /// The key with these bytes, as read from the wire.
    pub const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// The key's bytes, as written to the wire.
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// Hash the reference, then each field as a `0` byte if unset or a `1`
    /// byte and the value if set, then the number of session names and each
    /// name. Every value is preceded by its length, and the lengths and the
    /// count are u64 big-endian, so two different inputs never give the same
    /// bytes. The input goes straight to the hasher, so the tokens aren't
    /// copied anywhere first.
    fn from_parts<'a>(
        reference: &str,
        fields: [Option<&[u8]>; Identity::FIELD_COUNT],
        session_names: impl ExactSizeIterator<Item = &'a [u8]>,
    ) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key(CONTEXT);
        update_with_length(&mut hasher, reference.as_bytes());
        for field in fields {
            match field {
                None => {
                    hasher.update(&[0]);
                }
                Some(value) => {
                    hasher.update(&[1]);
                    update_with_length(&mut hasher, value);
                }
            }
        }
        hasher.update(&(session_names.len() as u64).to_be_bytes());
        for name in session_names {
            update_with_length(&mut hasher, name);
        }
        let key = Self(*hasher.finalize().as_bytes());
        // The hasher still holds up to the last 64 bytes of input, which may
        // be part of a token.
        hasher.zeroize();
        key
    }
}

/// Feed `bytes` to `hasher`, preceded by its length as a u64 big-endian.
fn update_with_length(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{CONTEXT, Key};
    use crate::identity::Identity;
    use crate::reference::Reference;
    use crate::testing::REFERENCE;

    /// Every field set, each to a different value.
    const FIELDS: [Option<&[u8]>; Identity::FIELD_COUNT] = [
        Some(b"account"),
        Some(b"service"),
        Some(b"host"),
        Some(b"connect"),
        Some(b"session"),
        Some(b"true"),
        Some(b"/cfg"),
        Some(b"config"),
    ];

    const NAMES: &[&[u8]] = &[b"OP_SESSION_a", b"OP_SESSION_b"];

    const UNSET: [Option<&[u8]>; Identity::FIELD_COUNT] = [None; Identity::FIELD_COUNT];

    fn key(
        reference: &str,
        fields: [Option<&[u8]>; Identity::FIELD_COUNT],
        names: &[&[u8]],
    ) -> Key {
        Key::from_parts(reference, fields, names.iter().copied())
    }

    fn assert_all_differ(keys: &[Key]) {
        let distinct: HashSet<&Key> = keys.iter().collect();
        assert_eq!(distinct.len(), keys.len());
    }

    #[test]
    fn encodes_the_documented_bytes() {
        let mut fields = UNSET;
        fields[1] = Some(b"token");
        let parts: [&[u8]; 9] = [
            &10u64.to_be_bytes(),
            b"op://v/i/f",
            &[0, 1],
            &5u64.to_be_bytes(),
            b"token",
            &[0; 6],
            &1u64.to_be_bytes(),
            &12u64.to_be_bytes(),
            b"OP_SESSION_a",
        ];
        assert_eq!(
            key("op://v/i/f", fields, &[b"OP_SESSION_a"]),
            Key(blake3::derive_key(CONTEXT, &parts.concat()))
        );
    }

    #[test]
    fn every_part_changes_the_key() {
        let mut keys = vec![
            key(REFERENCE, FIELDS, NAMES),
            key("op://vault/item/other", FIELDS, NAMES),
            key(REFERENCE, FIELDS, &[b"OP_SESSION_a", b"OP_SESSION_c"]),
        ];
        for index in 0..FIELDS.len() {
            let mut fields = FIELDS;
            fields[index] = Some(b"changed");
            keys.push(key(REFERENCE, fields, NAMES));
        }
        assert_all_differ(&keys);
    }

    #[test]
    fn no_two_layouts_share_a_key() {
        let mut ab_c = UNSET;
        ab_c[0] = Some(b"ab");
        ab_c[1] = Some(b"c");
        let mut a_bc = UNSET;
        a_bc[0] = Some(b"a");
        a_bc[1] = Some(b"bc");
        let mut first = UNSET;
        first[0] = Some(b"x");
        let mut second = UNSET;
        second[1] = Some(b"x");
        let mut empty = UNSET;
        empty[0] = Some(b"");
        assert_all_differ(&[
            key(REFERENCE, UNSET, &[]),
            key(REFERENCE, ab_c, &[]),
            key(REFERENCE, a_bc, &[]),
            key(REFERENCE, first, &[]),
            key(REFERENCE, second, &[]),
            key(REFERENCE, empty, &[]),
            key(REFERENCE, UNSET, &[b"ab", b"c"]),
            key(REFERENCE, UNSET, &[b"a", b"bc"]),
            key(REFERENCE, UNSET, &[b"abc"]),
            key(REFERENCE, UNSET, &[b""]),
        ]);
    }

    #[test]
    fn one_time_passwords_have_no_key() {
        let identity = Identity::from_env(None);
        let otp = Reference::parse("op://vault/item/one-time password?attribute=otp").unwrap();
        assert_eq!(Key::new(&otp, &identity), None);

        let plain = Reference::parse(REFERENCE).unwrap();
        assert_eq!(
            Key::new(&plain, &identity),
            Some(Key::from_parts(
                REFERENCE,
                identity.fields(),
                identity.session_names(),
            ))
        );
    }
}
