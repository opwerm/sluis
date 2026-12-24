//! The `acr_values` of the `@step_up` annotations in the text of a Policy document, for the one rule of the set that
//! needs them: a step-up rule asks a client for an acr that the Boundary lists in `acr_values_supported`, or the
//! challenge it sends back would not be enforced (policy.md "Step-up", REQ-AUTHN-009).
//!
//! store@ does not parse Cedar: `policy` does, and refuses a text that is not Cedar or an annotation that is not
//! `acr_values=<value> max_age=<seconds>`. This is a lexer for the three things that matter to find an annotation: a
//! comment (`//` to the end of the line), a string (with its escapes) and `@name("value")`. A `@step_up` in a comment or a
//! string is not one. The lexer is held to the parser by shared vectors: `kits/conformance/policy/step-up-vectors.json` is checked
//! against `cedar-policy` by the policy actor's tests and read with this lexer by the tests below, so the two cannot differ on a text
//! Cedar accepts. What the lexer cannot read it skips, because the rule is a check of the set and `policy` is the
//! reader that decides; the enforcement in `session` does not depend on it.

/// The `acr_values` of every `@step_up("…")` annotation in `cedar`, in the order they are written. An annotation with no
/// `acr_values` (a `max_age` alone is well-formed) gives none.
pub fn acr_values(cedar: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut s = Lexer::new(cedar);
    while let Some((_, c)) = s.b.next() {
        match c {
            '/' if s.b.peek().is_some_and(|&(_, n)| n == '/') => s.line(),
            '"' => {
                s.string();
            }
            '@' => {
                // Cedar's lexer allows white space and comments between the `@` and the name.
                s.space();
                let name = s.ident();
                if name == "step_up"
                    && let Some(v) = s.annotation_value()
                {
                    out.extend(
                        v.split(' ')
                            .filter_map(|p| p.strip_prefix("acr_values="))
                            .filter(|a| !a.is_empty())
                            .map(str::to_owned),
                    );
                }
            }
            _ => {}
        }
    }
    out
}

/// The lexer of this module and of [`super::kvnames`].
pub(super) struct Lexer<'a> {
    b: std::iter::Peekable<std::str::CharIndices<'a>>,
    text: &'a str,
}

impl<'a> Lexer<'a> {
    pub(super) fn new(text: &'a str) -> Self {
        Self {
            b: text.char_indices().peekable(),
            text,
        }
    }

    /// The character at the cursor.
    pub(super) fn peek(&mut self) -> Option<char> {
        self.b.peek().map(|&(_, c)| c)
    }

    /// Steps over the character at the cursor.
    pub(super) fn step(&mut self) {
        self.b.next();
    }

    /// Reads the name at the cursor, `A` or `A::B`, with the string after it when it is an entity, `A::B::"id"`: the type and
    /// the id. White space and comments may stand around the `::`. A name that is no entity is stepped over.
    pub(super) fn entity(&mut self) -> Option<(String, String)> {
        let mut ty = self.ident().to_owned();
        loop {
            self.space();
            if self.peek() != Some(':') {
                return None;
            }
            self.step();
            if self.peek() != Some(':') {
                return None;
            }
            self.step();
            self.space();
            if self.peek() == Some('"') {
                self.step();
                return self.string().map(|id| (ty, id));
            }
            let next = self.ident();
            if next.is_empty() {
                return None;
            }
            ty = format!("{ty}::{next}");
        }
    }

    /// Skips the rest of a `//` comment: it ends at a line feed or at a carriage return, alone or before a line feed.
    pub(super) fn line(&mut self) {
        for (_, c) in self.b.by_ref() {
            if c == '\n' || c == '\r' {
                return;
            }
        }
    }

    /// Skips white space and comments.
    pub(super) fn space(&mut self) {
        while let Some(&(_, c)) = self.b.peek() {
            if c.is_whitespace() {
                self.b.next();
            } else if c == '/' {
                let mut ahead = self.b.clone();
                ahead.next();
                if ahead.peek().is_some_and(|&(_, n)| n == '/') {
                    self.line();
                } else {
                    return;
                }
            } else {
                return;
            }
        }
    }

    /// Reads an identifier at the cursor (possibly empty).
    pub(super) fn ident(&mut self) -> &'a str {
        let start = self.b.peek().map_or(self.text.len(), |&(i, _)| i);
        let mut end = start;
        while let Some(&(i, c)) = self.b.peek() {
            if c.is_ascii_alphanumeric() || c == '_' {
                end = i + c.len_utf8();
                self.b.next();
            } else {
                break;
            }
        }
        &self.text[start..end]
    }

    /// Reads the rest of a string whose opening quote was read; `None` when it does not end or has an escape Cedar does
    /// not have.
    pub(super) fn string(&mut self) -> Option<String> {
        let mut out = String::new();
        while let Some((_, c)) = self.b.next() {
            match c {
                '"' => return Some(out),
                '\\' => match self.b.next()?.1 {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    '\'' => out.push('\''),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '0' => out.push('\0'),
                    // The star of a `like` pattern that is meant as a star. Elsewhere `policy` refuses it.
                    '*' => out.push('*'),
                    'x' => {
                        // Two hexadecimal digits, at most 7f (Cedar's \x escape is an ASCII character).
                        let hi = self.b.next()?.1.to_digit(16)?;
                        let lo = self.b.next()?.1.to_digit(16)?;
                        let n = hi * 16 + lo;
                        if n > 0x7f {
                            return None;
                        }
                        out.push(char::from_u32(n)?);
                    }
                    'u' => {
                        if self.b.next()?.1 != '{' {
                            return None;
                        }
                        let mut hex = String::new();
                        loop {
                            match self.b.next()?.1 {
                                '}' => break,
                                h if h.is_ascii_hexdigit() && hex.len() < 6 => hex.push(h),
                                _ => return None,
                            }
                        }
                        out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                    }
                    _ => return None,
                },
                c => out.push(c),
            }
        }
        None
    }

    /// `("value")` after an annotation name: the value, or `None` for an annotation with no value or one that is not a
    /// string in parentheses.
    pub(super) fn annotation_value(&mut self) -> Option<String> {
        self.space();
        if self.b.peek()?.1 != '(' {
            return None;
        }
        self.b.next();
        self.space();
        if self.b.next()?.1 != '"' {
            return None;
        }
        let v = self.string()?;
        self.space();
        (self.b.next()?.1 == ')').then_some(v)
    }
}

#[cfg(test)]
mod tests {
    use super::acr_values;

    #[test]
    fn the_annotation_of_the_local_policy_is_read() {
        let text = include_str!("../../../../tests/installations/local/config/policy.cedar");
        assert_eq!(acr_values(text), ["urn:example:acr:mfa"]);
    }

    #[test]
    fn every_way_to_write_an_annotation_is_read() {
        for (cedar, want) in [
            (
                r#"@step_up("acr_values=a max_age=900") forbid (principal, action, resource);"#,
                vec!["a"],
            ),
            (
                r#"@step_up("max_age=900 acr_values=a") forbid (principal, action, resource);"#,
                vec!["a"],
            ),
            (
                r#"@step_up ( "acr_values=a" ) forbid (principal, action, resource);"#,
                vec!["a"],
            ),
            (
                "@step_up\n(\n\"acr_values=a\"\n)\nforbid (principal, action, resource);",
                vec!["a"],
            ),
            (r#"@step_up("acr_values=\u{61}")"#, vec!["a"]),
            (r#"@step_up("acr_values=-x")"#, vec!["-x"]),
            (
                r#"@step_up("acr_values=a") @step_up("acr_values=b")"#,
                vec!["a", "b"],
            ),
            (
                r#"@id("x") @step_up("acr_values=urn:a:b")"#,
                vec!["urn:a:b"],
            ),
            // No acr: a max_age alone, no value, a value that is not a string.
            (r#"@step_up("max_age=900")"#, vec![]),
            (r"@step_up forbid (principal, action, resource);", vec![]),
            (r"@step_up(5)", vec![]),
            (r#"@step_up("acr_values=")"#, vec![]),
            // Other annotations and other names.
            (r#"@step_up2("acr_values=a")"#, vec![]),
            (r#"@other("acr_values=a")"#, vec![]),
        ] {
            assert_eq!(acr_values(cedar), want, "{cedar}");
        }
    }

    /// A `@step_up` in a comment or in a string is not an annotation, and the text after either is still read.
    #[test]
    fn a_comment_or_a_string_hides_what_it_holds_and_not_what_follows() {
        for (cedar, want) in [
            (
                "// @step_up(\"acr_values=a\")\n@step_up(\"acr_values=b\")",
                vec!["b"],
            ),
            (
                r#"@id("@step_up(\"acr_values=a\")") @step_up("acr_values=b")"#,
                vec!["b"],
            ),
            ("@step_up(// c\n\"acr_values=a\")", vec!["a"]),
            (
                r#"permit (principal, action, resource) when { context.x == "//" }; @step_up("acr_values=a")"#,
                vec!["a"],
            ),
            (r#"@id("a\\") @step_up("acr_values=a")"#, vec!["a"]),
            // The escaped star of a `like` pattern does not end the string early.
            (
                r#"permit (principal, action, resource) when { context.x like "a\*" }; @step_up("acr_values=a")"#,
                vec!["a"],
            ),
            ("/ @step_up(\"acr_values=a\")", vec!["a"]),
            // A string that does not end hides the rest, and a bad escape ends the annotation: what is not read is `policy`'s to
            // refuse.
            (r#"@id("never ends @step_up("acr_values=a")"#, vec![]),
            (r#"@step_up("acr_values=a\q")"#, vec![]),
            // Cedar's \x is an ASCII character: above 7f it is not an escape, and the text is not Cedar.
            (r#"@step_up("acr_values=a\x80")"#, vec![]),
            (r#"@step_up("acr_values=a\x7f")"#, vec!["a\u{7f}"]),
            (r#"@step_up("acr_values=a\x4")"#, vec![]),
        ] {
            assert_eq!(acr_values(cedar), want, "{cedar}");
        }
    }

    /// Every row of the vectors that `cedar-policy` confirms (actors/policy/tests/step_up_vectors.rs): the lexer reads the
    /// same `acr_values`, so it cannot differ from the parser on a text the parser accepts.
    #[test]
    fn the_lexer_reads_what_cedar_reads() {
        const VECTORS: &str =
            include_str!("../../../../kits/conformance/policy/step-up-vectors.json");
        let v: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        let cases = v["cases"].as_array().unwrap();
        assert!(
            cases.len() >= 32,
            "{} rows: the vectors lost a case",
            cases.len()
        );
        for c in cases {
            let mut got = acr_values(c["cedar"].as_str().unwrap());
            got.sort();
            let mut want: Vec<String> = c["acr_values"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_owned())
                .collect();
            want.sort();
            assert_eq!(got, want, "{}", c["name"]);
        }
    }

    #[test]
    fn text_that_is_not_cedar_does_not_panic() {
        for cedar in [
            "",
            "@",
            "@step_up(",
            "@step_up(\"",
            "\"",
            "\\",
            "é@step_up(\"acr_values=é\")",
            "@é",
            "//",
        ] {
            let _ = acr_values(cedar);
        }
        assert_eq!(acr_values("é@step_up(\"acr_values=é\")"), ["é"]);
    }
}
