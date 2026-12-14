//! 1Password secret references, and whether their values may be cached.

use std::error::Error;
use std::fmt;

/// The scheme every secret reference starts with.
pub const SCHEME: &str = "op://";

/// Values of `attribute` (short form `attr`) that 1Password documents and
/// that stay the same between reads. `otp` is left out because a one-time
/// password changes every 30 seconds, and so is `totp`, which `op` accepts
/// in its place.
const STABLE_ATTRIBUTES: [&str; 7] = ["type", "value", "id", "purpose", "content", "size", "name"];

/// A 1Password secret reference such as `op://vault/item/field`, kept exactly
/// as given. Only the scheme is checked, so `op` decides what the rest means
/// and IDs, file attachments and any newer forms still work. The text isn't
/// normalized: references that differ only in case get separate cache
/// entries, which costs an extra read but never mixes up two values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference(String);

impl Reference {
    /// Accept `text` if it starts with `op://` in lowercase.
    pub fn parse(text: &str) -> Result<Self, InvalidReference> {
        if text.starts_with(SCHEME) {
            Ok(Self(text.to_owned()))
        } else {
            Err(InvalidReference(text.to_owned()))
        }
    }

    /// Return the reference exactly as given.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the value may be served from the cache. Only queries made up
    /// entirely of parameters known to return a stable value qualify, so a
    /// one-time password stays uncached even if it's requested in a form not
    /// recognized here, such as stray whitespace. `$` and `%` can't appear in a
    /// name, so any reference containing one is refused: a `$` marks a variable
    /// such as `op://$APP_ENV/item/field`, whose value the cache key can't
    /// cover, and a `%` marks a percent-escape, which `op` might decode into a
    /// query such as `?attribute=otp` that this check never saw.
    pub fn is_cacheable(&self) -> bool {
        if self.0.contains(['$', '%']) {
            return false;
        }
        match self.0.split_once('?') {
            None => true,
            Some((_, query)) => query.split('&').all(is_stable_parameter),
        }
    }
}

/// Whether a query parameter is one that 1Password documents and that
/// doesn't make the value change between reads. Case is ignored, as `op`
/// ignores it.
fn is_stable_parameter(parameter: &str) -> bool {
    let Some((key, value)) = parameter.split_once('=') else {
        return false;
    };
    let is_attribute =
        is_one_of(key, &["attribute", "attr"]) && is_one_of(value, &STABLE_ATTRIBUTES);
    let is_ssh_format =
        key.eq_ignore_ascii_case("ssh-format") && value.eq_ignore_ascii_case("openssh");
    is_attribute || is_ssh_format
}

fn is_one_of(text: &str, options: &[&str]) -> bool {
    options
        .iter()
        .any(|option| text.eq_ignore_ascii_case(option))
}

/// Text given as a secret reference that doesn't start with `op://`.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidReference(String);

impl fmt::Display for InvalidReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "secret reference must start with {SCHEME:?}, got {:?}",
            self.0
        )
    }
}

impl Error for InvalidReference {}

#[cfg(test)]
mod tests {
    use super::Reference;

    fn is_cacheable(text: &str) -> bool {
        Reference::parse(text).unwrap().is_cacheable()
    }

    #[test]
    fn keeps_the_exact_text() {
        for text in [
            "op://My Vault/Item/one-time password",
            "op://Vault/Item/Field?Attribute=Type",
        ] {
            assert_eq!(Reference::parse(text).unwrap().as_str(), text);
        }
    }

    #[test]
    fn rejects_text_without_the_scheme() {
        for text in ["", "vault/item/field", "https://x/op://v/i/f", "OP://v/i/f"] {
            let error = Reference::parse(text).unwrap_err();
            assert!(error.to_string().contains(&format!("{text:?}")), "{text}");
        }
        assert_eq!(
            Reference::parse("vault/item/field")
                .unwrap_err()
                .to_string(),
            r#"secret reference must start with "op://", got "vault/item/field""#
        );
    }

    #[test]
    fn plain_references_are_cacheable() {
        for text in [
            "op://vault/item/field",
            "op://vault/item/section/field",
            "op://vault/item/key?ssh-format=openssh",
            "op://vault/item/field?attr=Purpose",
            "op://vault/item/field?attribute=type&ssh-format=openssh",
        ] {
            assert!(is_cacheable(text), "{text}");
        }
    }

    #[test]
    fn otp_references_are_not_cacheable() {
        for text in [
            "op://vault/item/one-time password?attribute=otp",
            "op://vault/item/one-time password?Attribute=OTP",
            "op://vault/item/one-time password?attr=otp",
            "op://vault/item/one-time password?ATTR=Otp",
            "op://vault/item/one-time password?attribute=totp",
            "op://vault/item/one-time password?attr=TOTP",
            "op://vault/item/one-time password?ssh-format=openssh&attribute=otp",
        ] {
            assert!(!is_cacheable(text), "{text}");
        }
    }

    #[test]
    fn unrecognized_queries_are_not_cacheable() {
        for text in [
            "op://vault/item/field?attribute= otp",
            "op://vault/item/field?attribute =otp",
            "op://vault/item/field?other=value",
            "op://vault/item/field?other=attribute=otp",
            "op://vault/item/field?attribute",
            "op://vault/item/field?attribute=type&",
            "op://vault/item/field?",
            "op://vault/item/field?x=1?attribute=otp",
        ] {
            assert!(!is_cacheable(text), "{text}");
        }
    }

    #[test]
    fn references_with_variables_are_not_cacheable() {
        for text in ["op://$APP_ENV/mysql/database", "op://vault/${ITEM}/field"] {
            assert!(!is_cacheable(text), "{text}");
        }
    }

    #[test]
    fn references_with_percent_escapes_are_not_cacheable() {
        for text in [
            "op://vault/item/field%3Fattribute%3Dotp",
            "op://vault/item/one-time%20password?attribute=type",
        ] {
            assert!(!is_cacheable(text), "{text}");
        }
    }
}
