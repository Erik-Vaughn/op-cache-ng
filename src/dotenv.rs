//! Reading the `.env` files `run --env-file` takes, the way `op run` does.
//!
//! A file is a list of `NAME=value` lines, each with these rules, which are
//! the ones `op run --env-file` follows (checked against `op` 2.43):
//!
//! - Blank lines and lines that start with `#` are skipped, and so is
//!   whitespace before a name and around the `=`. A name may follow `export`.
//!   A name is letters, digits and `_`, and doesn't start with a digit.
//! - A value in single quotes is taken as it is.
//! - A value in double quotes can span lines, and `\n`, `\"`, `\\`, `\$` and
//!   `\uXXXX` stand for a newline, `"`, `\`, `$` and the character. Any other
//!   backslash is kept.
//! - An unquoted value ends at the first `#` or at the end of the line, minus
//!   the whitespace before it. In it `\\`, `\$` and `\#` stand for `\`, `$`
//!   and `#`, and any other backslash is kept.
//! - Outside single quotes `$NAME`, `${NAME}` and `${NAME:-default}` stand
//!   for a variable. It is the last one set above it in the same file, else
//!   one in the environment, else nothing (or the default, which has no
//!   spaces and isn't expanded in turn). Unlike a name being set, a name
//!   after `$` may start with a digit, so `$5w` is the variable `5w`.
//! - After a quoted value only whitespace and a comment may follow.
//! - A name set twice has the last value.
//!
//! An error names the line and column and what was expected, but never shows
//! any text from the file, since a value may be a secret.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// The most a file can hold. No real `.env` file comes near it.
const MAX_LEN: u64 = 1 << 20;

/// The variables in `text`, each name once, with its last value. `environment`
/// gives the value of an environment variable by name, for the expansions of
/// names that no earlier line in `text` sets.
pub fn parse(
    text: &str,
    environment: impl Fn(&str) -> Option<String>,
) -> Result<Vec<(String, String)>, ParseError> {
    let mut parser = Parser {
        chars: text.chars().collect(),
        pos: 0,
        entries: Vec::new(),
        environment,
    };
    // No variable can hold a NUL, and `Command` refuses one only when it
    // starts the program, so it's refused here instead.
    if let Some(pos) = parser.chars.iter().position(|&c| c == '\0') {
        return Err(parser.error_at(pos, ErrorKind::Unexpected));
    }
    loop {
        parser.skip_blank();
        if parser.peek().is_none() {
            return Ok(parser.entries);
        }
        parser.entry()?;
    }
}

/// Read the file at `path` and parse it with [`parse`].
pub fn load(
    path: &Path,
    environment: impl Fn(&str) -> Option<String>,
) -> Result<Vec<(String, String)>, LoadError> {
    let fail = |error| LoadError {
        path: path.to_owned(),
        error,
    };
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_LEN + 1).read_to_end(&mut bytes))
        .map_err(|error| fail(LoadErrorKind::Read(error)))?;
    if bytes.len() as u64 > MAX_LEN {
        return Err(fail(LoadErrorKind::TooLarge));
    }
    let text = String::from_utf8(bytes).map_err(|_| fail(LoadErrorKind::NotUtf8))?;
    parse(&text, environment).map_err(|error| fail(LoadErrorKind::Parse(error)))
}

/// A `.env` file that couldn't be used.
#[derive(Debug)]
pub struct LoadError {
    path: PathBuf,
    error: LoadErrorKind,
}

#[derive(Debug)]
enum LoadErrorKind {
    Read(io::Error),
    TooLarge,
    NotUtf8,
    VariableNotUnicode(String),
    Parse(ParseError),
}

impl LoadError {
    /// The file at `path` expands the environment variable `name`, whose value
    /// isn't valid Unicode.
    pub fn variable_not_unicode(path: &Path, name: String) -> Self {
        Self {
            path: path.to_owned(),
            error: LoadErrorKind::VariableNotUnicode(name),
        }
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.path.display();
        match &self.error {
            LoadErrorKind::Read(error) => write!(f, "can't read {path}: {error}"),
            LoadErrorKind::TooLarge => write!(f, "{path} is larger than {MAX_LEN} bytes"),
            LoadErrorKind::NotUtf8 => write!(f, "{path} isn't valid UTF-8"),
            LoadErrorKind::VariableNotUnicode(name) => {
                write!(
                    f,
                    "{path}: the environment variable {name} isn't valid Unicode"
                )
            }
            LoadErrorKind::Parse(error) => write!(f, "{path}: {error}"),
        }
    }
}

impl std::error::Error for LoadError {}

/// Why text isn't a `.env` file, and where.
#[derive(Debug, PartialEq, Eq)]
pub struct ParseError {
    /// The line, counting from 1.
    pub line: usize,
    /// The column, counting characters from 1.
    pub column: usize,
    pub kind: ErrorKind,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// A line starts with something that isn't a name.
    ExpectedName,
    /// A name isn't followed by `=`.
    ExpectedEquals,
    /// A quote is never closed. The position is the opening quote's.
    MissingQuote,
    /// A `${` isn't closed by a `}`.
    ExpectedBrace,
    /// A character that can't be where it is.
    Unexpected,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            ErrorKind::ExpectedName => "expected a variable name",
            ErrorKind::ExpectedEquals => "expected '='",
            ErrorKind::MissingQuote => "this quote is never closed",
            ErrorKind::ExpectedBrace => "expected '}'",
            ErrorKind::Unexpected => "unexpected character",
        };
        write!(f, "line {}, column {}: {what}", self.line, self.column)
    }
}

impl std::error::Error for ParseError {}

struct Parser<F> {
    chars: Vec<char>,
    pos: usize,
    entries: Vec<(String, String)>,
    environment: F,
}

impl<F: Fn(&str) -> Option<String>> Parser<F> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn error_at(&self, pos: usize, kind: ErrorKind) -> ParseError {
        let before = &self.chars[..pos.min(self.chars.len())];
        let line = before.iter().filter(|&&c| c == '\n').count() + 1;
        let start = before.iter().rposition(|&c| c == '\n').map_or(0, |i| i + 1);
        ParseError {
            line,
            column: pos - start + 1,
            kind,
        }
    }

    fn error(&self, kind: ErrorKind) -> ParseError {
        self.error_at(self.pos, kind)
    }

    /// Skip whitespace, including line ends, and comments.
    fn skip_blank(&mut self) {
        while let Some(c) = self.peek() {
            match c {
                '#' => self.skip_line(),
                c if c.is_whitespace() => self.pos += 1,
                _ => break,
            }
        }
    }

    /// Skip to the end of the line, leaving the line end.
    fn skip_line(&mut self) {
        while self.peek().is_some_and(|c| c != '\n') {
            self.pos += 1;
        }
    }

    /// Skip spaces and tabs.
    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.pos += 1;
        }
    }

    fn name(&mut self) -> String {
        let start = self.pos;
        while self.peek().is_some_and(is_name_char) {
            self.pos += 1;
        }
        self.chars[start..self.pos].iter().collect()
    }

    /// One `NAME=value` line, or the lines a quoted value spans.
    fn entry(&mut self) -> Result<(), ParseError> {
        // A name may follow `export`, unless `export` is the name.
        if self.chars[self.pos..].starts_with(&['e', 'x', 'p', 'o', 'r', 't'])
            && matches!(self.peek_at(6), Some(' ' | '\t'))
        {
            let start = self.pos;
            self.pos += 6;
            self.skip_space();
            if self.peek() == Some('=') {
                self.pos = start;
            }
        }
        if !self
            .peek()
            .is_some_and(|c| is_name_char(c) && !c.is_ascii_digit())
        {
            // Past the end of the line, a name that isn't there is a missing
            // `=`, as `op` reports it.
            return Err(self.error(ErrorKind::ExpectedName));
        }
        let name = self.name();
        self.skip_space();
        if self.peek() != Some('=') {
            return Err(self.error(ErrorKind::ExpectedEquals));
        }
        self.pos += 1;
        self.skip_space();
        let value = match self.peek() {
            Some('"') => self.double_quoted()?,
            Some('\'') => self.single_quoted()?,
            _ => self.unquoted()?,
        };
        // Only whitespace and a comment may follow a value.
        self.skip_space();
        if self.peek() == Some('\r') && matches!(self.peek_at(1), Some('\n') | None) {
            self.pos += 1;
        }
        match self.peek() {
            None | Some('\n') => {}
            Some('#') => self.skip_line(),
            Some(_) => return Err(self.error(ErrorKind::Unexpected)),
        }
        match self.entries.iter_mut().find(|(seen, _)| *seen == name) {
            Some((_, old)) => *old = value,
            None => self.entries.push((name, value)),
        }
        Ok(())
    }

    fn single_quoted(&mut self) -> Result<String, ParseError> {
        let open = self.pos;
        self.pos += 1;
        let start = self.pos;
        while self.peek().is_some_and(|c| c != '\'') {
            self.pos += 1;
        }
        if self.peek().is_none() {
            return Err(self.error_at(open, ErrorKind::MissingQuote));
        }
        let value = self.chars[start..self.pos].iter().collect();
        self.pos += 1;
        Ok(value)
    }

    fn double_quoted(&mut self) -> Result<String, ParseError> {
        let open = self.pos;
        self.pos += 1;
        let mut value = String::new();
        loop {
            let Some(c) = self.peek() else {
                return Err(self.error_at(open, ErrorKind::MissingQuote));
            };
            self.pos += 1;
            match c {
                '"' => return Ok(value),
                '\\' => match self.peek() {
                    Some('n') => self.escape(&mut value, '\n'),
                    Some(c @ ('"' | '\\' | '$')) => self.escape(&mut value, c),
                    Some('u') => match self.unicode() {
                        Some(c) => value.push(c),
                        None => value.push('\\'),
                    },
                    // Any other backslash is kept, and so is what follows it.
                    _ => value.push('\\'),
                },
                '$' => self.expand(&mut value)?,
                c => value.push(c),
            }
        }
    }

    /// Push `c`, which an escape stands for, and skip the escaped character.
    fn escape(&mut self, value: &mut String, c: char) {
        value.push(c);
        self.pos += 1;
    }

    /// The character `\uXXXX` stands for, when `u` is at the cursor. If four
    /// hexadecimal digits don't follow, nothing is skipped.
    fn unicode(&mut self) -> Option<char> {
        let digits: String = (1..=4).filter_map(|i| self.peek_at(i)).collect();
        if digits.len() != 4 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let c = char::from_u32(u32::from_str_radix(&digits, 16).ok()?)?;
        self.pos += 5;
        Some(c)
    }

    fn unquoted(&mut self) -> Result<String, ParseError> {
        let mut value = String::new();
        // How much of `value` stays when the whitespace at its end is trimmed.
        let mut keep = 0;
        while let Some(c) = self.peek() {
            if c == '#' || c == '\n' {
                break;
            }
            self.pos += 1;
            match c {
                '\\' => match self.peek() {
                    Some(c @ ('\\' | '$' | '#')) => {
                        self.escape(&mut value, c);
                        keep = value.len();
                    }
                    _ => {
                        value.push('\\');
                        keep = value.len();
                    }
                },
                '$' => {
                    self.expand(&mut value)?;
                    keep = value.len();
                }
                c if c.is_whitespace() => value.push(c),
                c => {
                    value.push(c);
                    keep = value.len();
                }
            }
        }
        value.truncate(keep);
        Ok(value)
    }

    /// Push what the `$` just before the cursor stands for.
    fn expand(&mut self, value: &mut String) -> Result<(), ParseError> {
        match self.peek() {
            Some('{') => {
                self.pos += 1;
                let name = self.name();
                let found = self.variable(&name);
                if self.peek() == Some(':') && self.peek_at(1) == Some('-') {
                    self.pos += 2;
                    let start = self.pos;
                    while self.peek().is_some_and(|c| c != '}' && !c.is_whitespace()) {
                        self.pos += 1;
                    }
                    let default: String = self.chars[start..self.pos].iter().collect();
                    if self.peek() != Some('}') {
                        return Err(self.error(ErrorKind::ExpectedBrace));
                    }
                    value.push_str(&found.unwrap_or(default));
                } else if self.peek() == Some('}') {
                    value.push_str(&found.unwrap_or_default());
                } else {
                    return Err(self.error(ErrorKind::ExpectedBrace));
                }
                self.pos += 1;
            }
            Some(c) if is_name_char(c) => {
                let name = self.name();
                value.push_str(&self.variable(&name).unwrap_or_default());
            }
            // A `$` that doesn't start a name is just a `$`.
            _ => value.push('$'),
        }
        Ok(())
    }

    /// The value of the variable `name`: the last one set so far in the file,
    /// else the environment's.
    fn variable(&self, name: &str) -> Option<String> {
        self.entries
            .iter()
            .find(|(set, _)| set == name)
            .map(|(_, value)| value.clone())
            .or_else(|| (self.environment)(name))
    }
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

#[cfg(test)]
mod tests {
    use super::{ErrorKind, ParseError, load, parse};

    /// The variables in `text` when the environment holds `HOME=/home/me` and
    /// `EMPTY=`.
    fn vars(text: &str) -> Vec<(&'static str, &'static str)> {
        leak(parse(text, environment).unwrap_or_else(|error| panic!("{text:?}: {error}")))
    }

    /// `pairs` as text a test can compare with an array of pairs of `&str`.
    fn leak(pairs: Vec<(String, String)>) -> Vec<(&'static str, &'static str)> {
        let leak = |text: String| &*Box::leak(text.into_boxed_str());
        pairs
            .into_iter()
            .map(|(name, value)| (leak(name), leak(value)))
            .collect()
    }

    fn environment(name: &str) -> Option<String> {
        match name {
            "HOME" => Some("/home/me".into()),
            "EMPTY" => Some(String::new()),
            _ => None,
        }
    }

    /// The value `NAME=` followed by `value` sets.
    fn value(value: &str) -> &'static str {
        let vars = vars(&format!("NAME={value}\n"));
        assert_eq!(vars.len(), 1, "{value:?}");
        vars[0].1
    }

    fn error(text: &str) -> (usize, usize, &'static str) {
        let ParseError { line, column, kind } = parse(text, environment).unwrap_err();
        let kind = match kind {
            ErrorKind::ExpectedName => "name",
            ErrorKind::ExpectedEquals => "equals",
            ErrorKind::MissingQuote => "quote",
            ErrorKind::ExpectedBrace => "brace",
            ErrorKind::Unexpected => "unexpected",
        };
        (line, column, kind)
    }

    #[test]
    fn lines_set_variables_in_order() {
        assert_eq!(
            vars("# a comment\n\nA=1\n  # indented\n\t B = 2 \r\nexport C=3\nexport  D\t=4\n"),
            [("A", "1"), ("B", "2"), ("C", "3"), ("D", "4")]
        );
        assert!(vars("").is_empty());
        assert!(vars("# only a comment").is_empty());
    }

    #[test]
    fn a_name_set_twice_has_the_last_value() {
        assert_eq!(vars("A=1\nB=2\nA=3\n"), [("A", "3"), ("B", "2")]);
    }

    #[test]
    fn export_can_be_a_name() {
        assert_eq!(vars("export=1\nexport =2\n"), [("export", "2")]);
        assert_eq!(vars("exported=1"), [("exported", "1")]);
    }

    #[test]
    fn unquoted_values_end_at_a_hash_or_the_line_end() {
        assert_eq!(value("hello world"), "hello world");
        assert_eq!(value("  padded   "), "padded");
        assert_eq!(value("abc # comment"), "abc");
        assert_eq!(value("abc#comment"), "abc");
        assert_eq!(value(""), "");
        assert_eq!(value("# all comment"), "");
        assert_eq!(value("op://vault/item/field"), "op://vault/item/field");
        assert_eq!(value("a=b=c"), "a=b=c");
        assert_eq!(value("caf\u{e9}"), "caf\u{e9}");
    }

    #[test]
    fn unquoted_values_unescape_only_backslash_dollar_and_hash() {
        assert_eq!(value(r"a\\b"), r"a\b");
        assert_eq!(value(r"a\$HOME"), "a$HOME");
        assert_eq!(value(r"a\#b"), "a#b");
        assert_eq!(value(r"a\nb"), r"a\nb");
        assert_eq!(value(r"a\u0041"), r"a\u0041");
        assert_eq!(value(r"end\"), r"end\");
    }

    #[test]
    fn single_quoted_values_are_taken_as_they_are() {
        assert_eq!(value(r"'single $HOME \n #x'"), r"single $HOME \n #x");
        assert_eq!(value("''"), "");
        assert_eq!(value("'  kept  '  # c"), "  kept  ");
        assert_eq!(value("'two\nlines'"), "two\nlines");
    }

    #[test]
    fn double_quoted_values_unescape_and_expand() {
        assert_eq!(
            value(r#""double $HOME \n \"q\" \\ #x""#),
            "double /home/me \n \"q\" \\ #x"
        );
        assert_eq!(value(r#""a\$HOME""#), "a$HOME");
        assert_eq!(value(r#""\u0041\u00e9""#), "A\u{e9}");
        assert_eq!(value("\"  kept  \""), "  kept  ");
        assert_eq!(value("\"two\nlines\""), "two\nlines");
        assert_eq!(value("\"a\" # comment"), "a");
        assert_eq!(value("\"a\"#comment"), "a");
    }

    #[test]
    fn other_backslashes_in_double_quotes_are_kept() {
        assert_eq!(
            value(r#""a\tb \x \' \u12 \uZZZZ""#),
            r"a\tb \x \' \u12 \uZZZZ"
        );
        // A quote after a kept backslash still closes the value.
        assert_eq!(value(r#""a\q""#), r"a\q");
    }

    #[test]
    fn variables_are_expanded_from_the_file_then_the_environment() {
        assert_eq!(value("$HOME/x"), "/home/me/x");
        assert_eq!(value("${HOME}/y"), "/home/me/y");
        assert_eq!(value("a${NOPE}b"), "ab");
        assert_eq!(value("a$NOPE"), "a");
        assert_eq!(value("op://$HOME/db/password"), "op:///home/me/db/password");
        assert_eq!(
            vars("HOME=/file\nA=$HOME\n"),
            [("HOME", "/file"), ("A", "/file")]
        );
        assert_eq!(
            vars("A=$B\nB=late\n"),
            [("A", ""), ("B", "late")],
            "a name set later in the file isn't set yet"
        );
        assert_eq!(vars("A=1\nA=2\nB=$A\n")[1], ("B", "2"));
    }

    #[test]
    fn a_default_is_used_only_when_the_variable_isnt_set() {
        assert_eq!(value("${NOPE:-dflt}"), "dflt");
        assert_eq!(value("${HOME:-dflt}"), "/home/me");
        assert_eq!(value("${EMPTY:-dflt}"), "");
        assert_eq!(value("${NOPE:-}x"), "x");
        assert_eq!(value("${NOPE:-$HOME}"), "$HOME");
        assert_eq!(value(r#""${NOPE:-q}""#), "q");
    }

    #[test]
    fn a_dollar_that_doesnt_start_a_name_is_kept() {
        assert_eq!(value("cost $ 5"), "cost $ 5");
        assert_eq!(value("a$"), "a$");
        assert_eq!(value("a$$b"), "a$");
        assert_eq!(value("$-x"), "$-x");
    }

    #[test]
    fn a_name_after_a_dollar_can_start_with_a_digit() {
        assert_eq!(value("pa$5w0rd"), "pa");
        assert_eq!(value(r#""pa$5w0rd""#), "pa");
        assert_eq!(value("'pa$5w0rd'"), "pa$5w0rd");
        assert_eq!(value(r"pa\$5w0rd"), "pa$5w0rd");
        assert_eq!(
            parse("A=a${1}b", |name| (name == "1").then(|| "one".into())).unwrap()[0].1,
            "aoneb"
        );
    }

    #[test]
    fn whitespace_from_an_expansion_isnt_trimmed() {
        assert_eq!(parse("A=$B", |_| Some(" x ".into())).unwrap()[0].1, " x ");
    }

    #[test]
    fn carriage_returns_end_lines() {
        assert_eq!(
            vars("A=1\r\nB=\"two\"\r\nC='3' \r\nD=4 \r\n"),
            [("A", "1"), ("B", "two"), ("C", "3"), ("D", "4")]
        );
    }

    #[test]
    fn errors_name_the_line_and_column() {
        assert_eq!(error("A=1\nBAD LINE\n"), (2, 5, "equals"));
        assert_eq!(error("JUSTNAME\n"), (1, 9, "equals"));
        assert_eq!(error("JUSTNAME"), (1, 9, "equals"));
        assert_eq!(error("-A=1"), (1, 1, "name"));
        assert_eq!(error("1A=1"), (1, 1, "name"));
        assert_eq!(error("A.B=1"), (1, 2, "equals"));
        assert_eq!(error("=1"), (1, 1, "name"));
        assert_eq!(error("\u{feff}A=1"), (1, 1, "name"));
        assert_eq!(error("A=1\n\n  $X=1"), (3, 3, "name"));
    }

    #[test]
    fn a_quote_that_isnt_closed_is_reported_at_its_start() {
        assert_eq!(error("A=1\nB=\"abc\nC=2\n"), (2, 3, "quote"));
        assert_eq!(error("A='abc"), (1, 3, "quote"));
        assert_eq!(error("A=\"abc\\\""), (1, 3, "quote"));
    }

    #[test]
    fn only_whitespace_and_a_comment_may_follow_a_quoted_value() {
        assert_eq!(error("A=\"x\" junk"), (1, 7, "unexpected"));
        assert_eq!(error("A='x'y"), (1, 6, "unexpected"));
        assert_eq!(error("A='it''s'"), (1, 7, "unexpected"));
        assert_eq!(error("A=\"x\"\r junk"), (1, 6, "unexpected"));
    }

    #[test]
    fn a_brace_must_be_closed() {
        assert_eq!(error("A=${NOPE"), (1, 9, "brace"));
        assert_eq!(error("A=${NOPE-x}"), (1, 9, "brace"));
        assert_eq!(error("A=${NOPE:-a b}"), (1, 12, "brace"));
        assert_eq!(error("A=${NOPE:-ab"), (1, 13, "brace"));
        assert_eq!(value("${}"), "");
    }

    #[test]
    fn a_nul_is_refused() {
        assert_eq!(error("A=1\nB=a\0b\n"), (2, 4, "unexpected"));
    }

    #[test]
    fn errors_never_show_the_text() {
        let error = parse("A=\"secret-value\" secret-junk\n", environment).unwrap_err();
        assert!(!error.to_string().contains("secret"), "{error}");
    }

    #[test]
    fn a_file_is_read_and_parsed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env");
        std::fs::write(&path, "A=op://v/i/f\nB=$HOME\n").unwrap();

        assert_eq!(
            leak(load(&path, environment).unwrap()),
            [("A", "op://v/i/f"), ("B", "/home/me")]
        );
    }

    #[test]
    fn a_file_that_cant_be_used_is_an_error_naming_it() {
        let dir = tempfile::tempdir().unwrap();
        let name = |file: &str| dir.path().join(file);
        std::fs::write(name("bad.env"), "A=1\nBAD LINE\n").unwrap();
        std::fs::write(name("binary.env"), b"A=\xff\n").unwrap();
        std::fs::write(name("huge.env"), vec![b'#'; (super::MAX_LEN + 1) as usize]).unwrap();

        for (file, expected) in [
            ("missing.env", "can't read "),
            ("bad.env", "line 2, column 5: expected '='"),
            ("binary.env", "isn't valid UTF-8"),
            ("huge.env", "is larger than"),
        ] {
            let message = load(&name(file), environment).unwrap_err().to_string();
            assert!(message.contains(file), "{message}");
            assert!(message.contains(expected), "{message}");
        }
    }
}
