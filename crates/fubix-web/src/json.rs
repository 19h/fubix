//! A minimal JSON writer.
//!
//! The boundary to the browser needs a structured output format and nothing
//! else: the host never constructs JSON, it only reads it. A writer is a hundred
//! lines and has no parser attack surface, which is a better trade at this
//! boundary than a general-purpose serialization dependency.
//!
//! Everything written here is escaped conservatively — every control character,
//! quote, backslash, and both line separators — so that a title or a file name
//! chosen by a hostile author cannot terminate a string early or inject a
//! structure. `U+2028` and `U+2029` are escaped because they are valid JSON but
//! terminate a JavaScript string literal, and the host may be tempted to `eval`.

use core::fmt::Write as _;

/// A JSON document under construction.
#[derive(Debug, Default)]
pub struct Json {
    buffer: String,
    needs_comma: bool,
}

impl Json {
    /// Starts an empty document.
    pub fn new() -> Self {
        Self {
            buffer: String::with_capacity(256),
            needs_comma: false,
        }
    }

    /// Finishes the document.
    pub fn finish(self) -> String {
        self.buffer
    }

    /// Opens an object.
    pub fn object(&mut self) -> &mut Self {
        self.separate();
        self.buffer.push('{');
        self.needs_comma = false;
        self
    }

    /// Closes an object.
    pub fn end_object(&mut self) -> &mut Self {
        self.buffer.push('}');
        self.needs_comma = true;
        self
    }

    /// Opens an array.
    pub fn array(&mut self) -> &mut Self {
        self.separate();
        self.buffer.push('[');
        self.needs_comma = false;
        self
    }

    /// Closes an array.
    pub fn end_array(&mut self) -> &mut Self {
        self.buffer.push(']');
        self.needs_comma = true;
        self
    }

    /// Writes an object key.
    pub fn key(&mut self, key: &str) -> &mut Self {
        self.separate();
        escape_into(&mut self.buffer, key);
        self.buffer.push(':');
        self.needs_comma = false;
        self
    }

    /// Writes a string value.
    pub fn string(&mut self, value: &str) -> &mut Self {
        self.separate();
        escape_into(&mut self.buffer, value);
        self.needs_comma = true;
        self
    }

    /// Writes an integer value.
    pub fn number(&mut self, value: u64) -> &mut Self {
        self.separate();
        let _ = write!(self.buffer, "{value}");
        self.needs_comma = true;
        self
    }

    /// Writes a boolean value.
    pub fn boolean(&mut self, value: bool) -> &mut Self {
        self.separate();
        self.buffer.push_str(if value { "true" } else { "false" });
        self.needs_comma = true;
        self
    }

    /// Writes `null`.
    pub fn null(&mut self) -> &mut Self {
        self.separate();
        self.buffer.push_str("null");
        self.needs_comma = true;
        self
    }

    /// Writes a key and a string value.
    pub fn field(&mut self, key: &str, value: &str) -> &mut Self {
        self.key(key).string(value)
    }

    /// Writes a key and an integer value.
    pub fn field_number(&mut self, key: &str, value: u64) -> &mut Self {
        self.key(key).number(value)
    }

    /// Writes a key and a boolean value.
    pub fn field_bool(&mut self, key: &str, value: bool) -> &mut Self {
        self.key(key).boolean(value)
    }

    /// Writes a key and an optional string value.
    pub fn field_option(&mut self, key: &str, value: Option<&str>) -> &mut Self {
        match value {
            Some(text) => self.field(key, text),
            None => self.key(key).null(),
        }
    }

    /// Writes a key and a byte string as base64url.
    pub fn field_bytes(&mut self, key: &str, value: &[u8]) -> &mut Self {
        self.field(key, &data_encoding::BASE64URL_NOPAD.encode(value))
    }

    fn separate(&mut self) {
        if self.needs_comma {
            self.buffer.push(',');
        }
    }
}

/// Escapes `value` as a JSON string, including the delimiting quotes.
fn escape_into(out: &mut String, value: &str) {
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            // Valid in JSON, and a string terminator in JavaScript source.
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            control if control < '\u{20}' => {
                let _ = write!(out, "\\u{:04x}", control as u32);
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

/// A single JSON string value, for one-line replies.
pub fn string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    escape_into(&mut out, value);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objects_and_arrays_nest() {
        let mut json = Json::new();
        json.object()
            .field("state", "done")
            .key("items")
            .array()
            .object()
            .field("name", "a.txt")
            .field_number("len", 3)
            .end_object()
            .end_array()
            .field_bool("forked", false)
            .end_object();
        assert_eq!(
            json.finish(),
            r#"{"state":"done","items":[{"name":"a.txt","len":3}],"forked":false}"#
        );
    }

    #[test]
    fn hostile_strings_cannot_escape_their_quotes() {
        for input in [
            "quote\" injection",
            "back\\slash",
            "line\nbreak",
            "tab\there",
            "\u{0}\u{1}\u{1f}",
            "js\u{2028}terminator",
            "js\u{2029}terminator",
            "</script>",
        ] {
            let encoded = string(input);
            assert!(encoded.starts_with('"') && encoded.ends_with('"'));
            // No raw quote, backslash-escape aside, and no control characters.
            let inner = &encoded[1..encoded.len() - 1];
            let mut characters = inner.chars().peekable();
            while let Some(character) = characters.next() {
                if character == '\\' {
                    characters.next();
                    continue;
                }
                assert_ne!(character, '"', "unescaped quote in {encoded}");
                assert!(character >= '\u{20}', "raw control character in {encoded}");
                assert_ne!(character, '\u{2028}');
                assert_ne!(character, '\u{2029}');
            }
        }
    }

    #[test]
    fn optional_and_binary_fields_are_written() {
        let mut json = Json::new();
        json.object()
            .field_option("title", None)
            .field_option("name", Some("x"))
            .field_bytes("blob", &[0xFF, 0x00])
            .end_object();
        assert_eq!(json.finish(), r#"{"title":null,"name":"x","blob":"_wA"}"#);
    }

    #[test]
    fn unicode_passes_through_unchanged() {
        assert_eq!(string("naïve — ✓"), "\"naïve — ✓\"");
    }
}
