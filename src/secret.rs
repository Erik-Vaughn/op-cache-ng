//! Secret values from `op read`, wiped from memory when dropped.

use std::fmt;

use zeroize::Zeroize;

/// A secret value from `op read`. It's bytes rather than text because `op`
/// can return binary data, such as a file attachment. It sits in an
/// allocation of exactly its length, so wiping its bytes wipes the whole
/// allocation. It's wiped when dropped. It has no `Clone`, so it can't be
/// copied by accident. Its Debug form shows neither the value nor its length.
pub struct Secret(Box<[u8]>);

impl Secret {
    /// Take `bytes`. A vector with spare capacity is copied into an
    /// exact-size allocation, and the vector's whole buffer is then wiped.
    pub fn new(mut bytes: Vec<u8>) -> Self {
        if bytes.len() == bytes.capacity() {
            return Self(bytes.into_boxed_slice());
        }
        let secret = Self::copy_from_slice(&bytes);
        bytes.zeroize();
        secret
    }

    /// Copy `bytes`, e.g. out of a received frame that's wiped on its own.
    pub fn copy_from_slice(bytes: &[u8]) -> Self {
        Self(Box::from(bytes))
    }

    /// Return the secret's bytes.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Overwrite every byte with zero and keep the length.
    fn wipe(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::Secret;
    use crate::testing::SAMPLES;

    #[test]
    fn debug_hides_the_value() {
        let secret = Secret::copy_from_slice(b"sample");
        assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
        assert_eq!(format!("{secret:#?}"), "Secret(<redacted>)");

        let nested = Some(Secret::copy_from_slice(b"sample"));
        assert_eq!(format!("{nested:?}"), "Some(Secret(<redacted>))");
        assert!(!format!("{nested:#?}").contains("sample"));
    }

    #[test]
    fn keeps_exact_bytes() {
        for sample in SAMPLES {
            assert_eq!(Secret::new(sample.to_vec()).expose(), sample);
            assert_eq!(Secret::copy_from_slice(sample).expose(), sample);
        }
    }

    #[test]
    fn keeps_exact_bytes_from_a_vector_with_spare_capacity() {
        for sample in SAMPLES {
            let mut bytes = Vec::with_capacity(64);
            bytes.extend_from_slice(sample);
            assert!(bytes.capacity() > bytes.len());
            assert_eq!(Secret::new(bytes).expose(), sample);
        }
    }

    #[test]
    fn wipe_zeroes_every_byte() {
        let mut secret = Secret::copy_from_slice(b"sample");
        secret.wipe();
        assert_eq!(secret.expose(), [0; 6]);
    }
}
