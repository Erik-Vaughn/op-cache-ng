//! Templates for `op-cache inject`: text with secret references in `{{ }}`.

use std::fmt;
use std::io::{self, Write};

use crate::reference::{Reference, SCHEME};
use crate::secret::Secret;

const OPEN: &[u8] = b"{{";
const CLOSE: &[u8] = b"}}";

/// A template split into the text to copy and the places for secrets.
///
/// As with `op inject`, only `{{ reference }}` is replaced, with any spaces or
/// tabs around the reference, and a bare `op://` in the text is left as it
/// is. Anything else inside `{{ }}` is an error, so a template that's
/// mistyped can't be written out with a hole in it.
#[derive(Debug, PartialEq, Eq)]
pub struct Template {
    /// The template's text and where its references are.
    parts: Vec<Part>,
    /// Each reference once, in the order the template first holds it.
    references: Vec<Reference>,
}

#[derive(Debug, PartialEq, Eq)]
enum Part {
    /// Text that's copied as it is.
    Text(Vec<u8>),
    /// The place of a secret, by its index in `references`.
    Secret(usize),
}

impl Template {
    /// Split `bytes` into text and references. The text can be anything, but
    /// a reference has to be valid UTF-8.
    pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        let mut parts = Vec::new();
        let mut references: Vec<Reference> = Vec::new();
        let mut rest = 0;
        while let Some(open) = find(bytes, OPEN, rest) {
            let fail = |kind| ParseError::at(bytes, open, kind);
            let inner_start = open + OPEN.len();
            let close = find(bytes, CLOSE, inner_start).ok_or_else(|| fail(ErrorKind::Unclosed))?;
            let inner = &bytes[inner_start..close];
            let text =
                std::str::from_utf8(trim(inner)).map_err(|_| fail(ErrorKind::NotAReference))?;
            // A `{{` before the `}}` means the first one isn't closed.
            let is_reference = text.starts_with(SCHEME) && find(inner, OPEN, 0).is_none();
            if !is_reference || text.contains(['\r', '\n']) {
                return Err(fail(ErrorKind::NotAReference));
            }
            let reference = Reference::parse(text).expect("it starts with op://");
            let index = match references.iter().position(|seen| *seen == reference) {
                Some(index) => index,
                None => {
                    references.push(reference);
                    references.len() - 1
                }
            };
            if open > rest {
                parts.push(Part::Text(bytes[rest..open].to_vec()));
            }
            parts.push(Part::Secret(index));
            rest = close + CLOSE.len();
        }
        if rest < bytes.len() {
            parts.push(Part::Text(bytes[rest..].to_vec()));
        }
        Ok(Self { parts, references })
    }

    /// Each reference the template holds, once, in the order it first holds
    /// it.
    pub fn references(&self) -> &[Reference] {
        &self.references
    }

    /// Write the template to `out` with each reference replaced by its secret.
    /// `secrets` holds the secret for each of
    /// [`references`](Self::references), in the same order. Each piece is
    /// written as it is, not joined into a buffer that nothing wipes.
    pub fn write(&self, secrets: &[Secret], out: &mut impl Write) -> io::Result<()> {
        assert_eq!(secrets.len(), self.references.len());
        for part in &self.parts {
            match part {
                Part::Text(text) => out.write_all(text)?,
                Part::Secret(index) => out.write_all(secrets[*index].expose())?,
            }
        }
        out.flush()
    }
}

/// `bytes` without the spaces and tabs at either end.
fn trim(bytes: &[u8]) -> &[u8] {
    let is_space = |byte: &u8| matches!(byte, b' ' | b'\t');
    let start = bytes
        .iter()
        .position(|b| !is_space(b))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !is_space(b))
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

/// Where `needle` is in `haystack` at or after `from`.
fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack[from..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|position| position + from)
}

/// What's wrong with a template, and where.
#[derive(Debug, PartialEq, Eq)]
pub struct ParseError {
    /// The line of the `{{`, counting from 1.
    pub line: usize,
    /// The column of the `{{`, counting bytes from 1.
    pub column: usize,
    pub kind: ErrorKind,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// A `{{` has no `}}` after it.
    Unclosed,
    /// What's inside `{{ }}` isn't one secret reference.
    NotAReference,
}

impl ParseError {
    fn at(bytes: &[u8], offset: usize, kind: ErrorKind) -> Self {
        let before = &bytes[..offset];
        let line_start = before
            .iter()
            .rposition(|&byte| byte == b'\n')
            .map_or(0, |newline| newline + 1);
        Self {
            line: before.iter().filter(|&&byte| byte == b'\n').count() + 1,
            column: offset - line_start + 1,
            kind,
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            ErrorKind::Unclosed => "this {{ has no matching }}".to_owned(),
            ErrorKind::NotAReference => {
                format!("only a secret reference, starting with {SCHEME}, can go in {{{{ }}}}")
            }
        };
        write!(f, "line {}, column {}: {what}", self.line, self.column)
    }
}

impl std::error::Error for ParseError {}

#[cfg(test)]
mod tests {
    use super::{ErrorKind, ParseError, Template};
    use crate::secret::Secret;

    fn render(template: &str, values: &[&str]) -> String {
        let template = Template::parse(template.as_bytes()).unwrap();
        let secrets: Vec<Secret> = values
            .iter()
            .map(|value| Secret::copy_from_slice(value.as_bytes()))
            .collect();
        let mut out = Vec::new();
        template.write(&secrets, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn refs(template: &str) -> Vec<String> {
        Template::parse(template.as_bytes())
            .unwrap()
            .references()
            .iter()
            .map(|reference| reference.as_str().to_owned())
            .collect()
    }

    fn error(template: &str) -> (usize, usize, ErrorKind) {
        let ParseError { line, column, kind } = Template::parse(template.as_bytes()).unwrap_err();
        (line, column, kind)
    }

    #[test]
    fn text_without_references_is_copied() {
        assert_eq!(render("", &[]), "");
        assert_eq!(render("plain } { text\n", &[]), "plain } { text\n");
        assert_eq!(render("op://v/i/f is bare", &[]), "op://v/i/f is bare");
        assert!(refs("op://v/i/f is bare").is_empty());
    }

    #[test]
    fn references_are_replaced() {
        assert_eq!(
            render("a: {{ op://v/i/f }}\nb: {{op://v/i/g}}!", &["one", "two"]),
            "a: one\nb: two!"
        );
        assert_eq!(render("{{ op://v/i/f }}", &["x"]), "x");
        assert_eq!(render("{{\top://v/i/f  }}", &["x"]), "x");
    }

    #[test]
    fn references_can_hold_spaces_and_queries() {
        assert_eq!(
            refs("{{ op://My Vault/One-time password/code?attribute=otp }}"),
            ["op://My Vault/One-time password/code?attribute=otp"]
        );
    }

    #[test]
    fn a_reference_that_comes_twice_is_read_once() {
        let text = "{{ op://v/i/f }} {{ op://v/i/g }} {{op://v/i/f}}";
        assert_eq!(refs(text), ["op://v/i/f", "op://v/i/g"]);
        assert_eq!(render(text, &["one", "two"]), "one two one");
    }

    #[test]
    fn a_value_that_looks_like_a_template_isnt_expanded_again() {
        assert_eq!(
            render("{{ op://v/i/f }}", &["{{ op://v/i/g }}"]),
            "{{ op://v/i/g }}"
        );
    }

    #[test]
    fn text_that_isnt_utf8_is_copied() {
        let mut text = b"\xff\xfe {{ op://v/i/f }} \x80".to_vec();
        let template = Template::parse(&text).unwrap();
        let mut out = Vec::new();
        template
            .write(&[Secret::copy_from_slice(b"\0\xff")], &mut out)
            .unwrap();
        text = b"\xff\xfe \0\xff \x80".to_vec();
        assert_eq!(out, text);
    }

    #[test]
    fn other_things_in_braces_are_errors() {
        for text in [
            "{{ }}",
            "{{}}",
            "{{ foo }}",
            "{{ \"quoted\" }}",
            "{{ $VAR }}",
            "{{ OP://v/i/f }}",
            "{{ op://v/i/f\n}}",
            "{{ {{ op://v/i/f }}",
            "{{ \u{ff} }}",
        ] {
            let (_, _, kind) = error(text);
            assert_eq!(kind, ErrorKind::NotAReference, "{text:?}");
        }
        assert_eq!(
            Template::parse(b"{{ \xff op://v/i/f }}").unwrap_err().kind,
            ErrorKind::NotAReference
        );
    }

    #[test]
    fn a_brace_pair_that_never_closes_is_an_error() {
        assert_eq!(error("x {{ op://v/i/f"), (1, 3, ErrorKind::Unclosed));
        assert_eq!(error("{{"), (1, 1, ErrorKind::Unclosed));
        assert_eq!(
            error("{{ op://v/i/f }}\n  {{ op://v/i/g }"),
            (2, 3, ErrorKind::Unclosed)
        );
    }

    #[test]
    fn errors_say_where_without_showing_the_text() {
        let (line, column, kind) = error("ok\n{{ op://v/i/f }} and\n   {{ hunter2 }}");
        assert_eq!((line, column, kind), (3, 4, ErrorKind::NotAReference));
        let message = Template::parse(b"{{ hunter2 }}").unwrap_err().to_string();
        assert!(!message.contains("hunter2"), "{message}");
        assert!(message.starts_with("line 1, column 1: "), "{message}");
    }

    #[test]
    fn a_stray_closing_pair_is_text() {
        assert_eq!(render("a }} b {{ op://v/i/f }}", &["x"]), "a }} b x");
    }
}
