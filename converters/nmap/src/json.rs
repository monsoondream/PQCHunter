//! The JSON writer. It writes as it goes, two spaces per level, and every string through one
//! escape function, so the output is pure ASCII with LF line ends on every system.

use std::io::{self, Write};

/// Writes one JSON string, quoted. `"` and `\` are escaped, and every character outside
/// printable ASCII is written as `\uXXXX` in lower-case hex (a surrogate pair above U+FFFF).
pub(crate) fn write_string<W: Write>(out: &mut W, s: &str) -> io::Result<()> {
    out.write_all(b"\"")?;
    let mut plain = 0;
    for (at, c) in s.char_indices() {
        if is_plain(c) {
            continue;
        }
        out.write_all(&s.as_bytes()[plain..at])?;
        escape(out, c)?;
        plain = at + c.len_utf8();
    }
    out.write_all(&s.as_bytes()[plain..])?;
    out.write_all(b"\"")
}

/// True for the characters written as they are: printable ASCII but `"` and `\`.
fn is_plain(c: char) -> bool {
    matches!(c, ' '..='~') && c != '"' && c != '\\'
}

/// Writes one character that is not plain.
fn escape<W: Write>(out: &mut W, c: char) -> io::Result<()> {
    match c {
        '"' => out.write_all(b"\\\""),
        '\\' => out.write_all(b"\\\\"),
        _ => c.encode_utf16(&mut [0; 2]).iter().try_for_each(|u| write!(out, "\\u{u:04x}")),
    }
}

/// A writer that counts the bytes it passes on.
struct Counted<W> {
    inner: W,
    n: u64,
}

impl<W: Write> Write for Counted<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.n += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Spaces for the deepest indent the CBOM needs; deeper levels repeat them.
const SPACES: &[u8; 32] = b"                                ";

/// A JSON writer that sends each piece to `out` at once and keeps only its nesting state. The
/// first write error is kept, nothing more is written after it, and `finish` (or `status`)
/// returns it; so the many small writes need no error check each.
pub(crate) struct Json<W: Write> {
    out: Counted<W>,
    /// How many objects and arrays are open.
    depth: usize,
    /// One bit per open level: set once that level has its first entry.
    filled: u64,
    /// True right after a key, when the value follows on the same line.
    after_key: bool,
    /// The first write error.
    error: Option<io::Error>,
}

impl<W: Write> Json<W> {
    pub(crate) fn new(out: W) -> Self {
        Self::nested(out, 0, false)
    }

    /// A writer for the entries of an array that stands `depth` levels deep; its text is put in
    /// place later with `splice`. `filled` tells whether entries were written there before.
    pub(crate) fn nested(out: W, depth: usize, filled: bool) -> Self {
        Self { out: Counted { inner: out, n: 0 }, depth, filled: u64::from(filled) << (depth % 64), after_key: false, error: None }
    }

    /// Writes entries made by a `nested` writer of the same depth into the open array.
    pub(crate) fn splice(&mut self, entries: &[u8]) {
        if !entries.is_empty() {
            self.put(entries);
            self.filled |= 1u64 << (self.depth % 64);
        }
    }

    /// Writes a key and its string value.
    pub(crate) fn pair(&mut self, k: &str, v: &str) {
        self.key(k);
        self.string(v);
    }

    /// Writes a key and its string value when there is one.
    pub(crate) fn pair_if(&mut self, k: &str, v: Option<&str>) {
        if let Some(v) = v {
            self.pair(k, v);
        }
    }

    /// Opens an object, as a value or an array entry.
    pub(crate) fn begin_object(&mut self) {
        self.open(b"{");
    }

    /// Closes the open object; an empty one is written as `{}`.
    pub(crate) fn end_object(&mut self) {
        self.close(b"}");
    }

    /// Opens an array, as a value or an array entry.
    pub(crate) fn begin_array(&mut self) {
        self.open(b"[");
    }

    /// Closes the open array; an empty one is written as `[]`.
    pub(crate) fn end_array(&mut self) {
        self.close(b"]");
    }

    /// Writes the key of the next value in the open object.
    pub(crate) fn key(&mut self, k: &str) {
        self.string(k);
        self.put(b": ");
        self.after_key = true;
    }

    /// Writes a string value.
    pub(crate) fn string(&mut self, s: &str) {
        self.entry();
        if self.error.is_none() {
            self.error = write_string(&mut self.out, s).err();
        }
    }

    /// Writes a whole number.
    pub(crate) fn number(&mut self, n: u64) {
        self.entry();
        self.put(n.to_string().as_bytes());
    }

    /// How many bytes have been written so far.
    pub(crate) fn bytes(&self) -> u64 {
        self.out.n
    }

    /// The first write error, if any; taken, so it is returned once.
    pub(crate) fn status(&mut self) -> io::Result<()> {
        self.error.take().map_or(Ok(()), Err)
    }

    /// The writer underneath, to see what has been sent.
    #[cfg(test)]
    pub(crate) fn get_ref(&self) -> &W {
        &self.out.inner
    }

    /// Ends the document with a line feed and gives the writer back, or the first write error.
    pub(crate) fn finish(mut self) -> io::Result<W> {
        self.put(b"\n");
        self.status()?;
        Ok(self.out.inner)
    }

    /// Writes bytes unless an earlier write failed.
    fn put(&mut self, bytes: &[u8]) {
        if self.error.is_none() {
            self.error = self.out.write_all(bytes).err();
        }
    }

    /// Starts a value: after a key it follows on the same line; otherwise it is a new entry of
    /// the open array, on its own line after a comma when it is not the first.
    fn entry(&mut self) {
        if std::mem::take(&mut self.after_key) || self.depth == 0 {
            return;
        }
        let bit = 1u64 << (self.depth % 64);
        let sep: &[u8] = if self.filled & bit != 0 { b",\n" } else { b"\n" };
        self.filled |= bit;
        self.put(sep);
        self.indent(self.depth);
    }

    /// Writes the opening bracket and goes one level in.
    fn open(&mut self, bracket: &[u8]) {
        self.entry();
        self.put(bracket);
        self.depth += 1;
        self.filled &= !(1u64 << (self.depth % 64));
    }

    /// Goes one level out and writes the closing bracket, on its own line unless the level is empty.
    fn close(&mut self, bracket: &[u8]) {
        let filled = self.filled & (1u64 << (self.depth % 64)) != 0;
        self.depth -= 1;
        if filled {
            self.put(b"\n");
            self.indent(self.depth);
        }
        self.put(bracket);
    }

    /// Two spaces per level.
    fn indent(&mut self, depth: usize) {
        let mut left = depth * 2;
        while left > 0 {
            let n = left.min(SPACES.len());
            self.put(&SPACES[..n]);
            left -= n;
        }
    }
}

// Each assert counts towards the complexity limit, so the limit is for the code, not its tests.
#[cfg(test)]
#[allow(clippy::cognitive_complexity)]
mod tests {
    use super::*;

    fn quoted(s: &str) -> String {
        let mut out = Vec::new();
        write_string(&mut out, s).unwrap();
        String::from_utf8(out).expect("always ASCII")
    }

    #[test]
    fn printable_ascii_is_written_as_it_is() {
        assert_eq!(quoted("TLS_AES_256_GCM_SHA384"), r#""TLS_AES_256_GCM_SHA384""#);
        assert_eq!(quoted("a/b <c> & 'd' ~"), r#""a/b <c> & 'd' ~""#);
        assert_eq!(quoted(""), r#""""#);
    }

    #[test]
    fn quote_and_backslash_are_escaped() {
        assert_eq!(quoted(r#"a"b\c"#), r#""a\"b\\c""#);
    }

    #[test]
    fn control_characters_are_escaped() {
        assert_eq!(quoted("\n\r\t\0\u{1f}\u{7f}"), r#""\u000a\u000d\u0009\u0000\u001f\u007f""#);
        assert_eq!(quoted("\u{80}\u{9f}"), r#""\u0080\u009f""#);
    }

    #[test]
    fn bidi_controls_are_escaped() {
        assert_eq!(quoted("a\u{202e}b\u{2066}c\u{200f}"), r#""a\u202eb\u2066c\u200f""#);
    }

    #[test]
    fn non_ascii_is_escaped() {
        assert_eq!(quoted("é"), r#""\u00e9""#);
        assert_eq!(quoted("\u{feff}"), r#""\ufeff""#);
        assert_eq!(quoted("\u{ffff}"), r#""\uffff""#);
    }

    #[test]
    fn characters_above_u_ffff_are_surrogate_pairs() {
        assert_eq!(quoted("\u{1f600}"), r#""\ud83d\ude00""#);
        assert_eq!(quoted("\u{10000}"), r#""\ud800\udc00""#);
        assert_eq!(quoted("\u{10ffff}"), r#""\udbff\udfff""#);
    }

    #[test]
    fn every_char_gives_ascii() {
        let all: String = (0..=0x10ffffu32).filter_map(char::from_u32).collect();
        let out = quoted(&all);
        assert!(out.is_ascii());
        assert!(!out.contains('\n'));
    }

    /// The document shape the converter writes, through every kind of call.
    fn sample(out: Vec<u8>) -> Json<Vec<u8>> {
        let mut j = Json::new(out);
        j.begin_object();
        j.key("bomFormat");
        j.string("CycloneDX");
        j.key("version");
        j.number(1);
        j.key("empty");
        j.begin_array();
        j.end_array();
        j.key("none");
        j.begin_object();
        j.end_object();
        j.key("list");
        j.begin_array();
        j.begin_object();
        j.key("name");
        j.string("x\u{1}");
        j.end_object();
        j.string("y");
        j.number(18446744073709551615);
        j.end_array();
        j.end_object();
        j
    }

    const SAMPLE: &str = r#"{
  "bomFormat": "CycloneDX",
  "version": 1,
  "empty": [],
  "none": {},
  "list": [
    {
      "name": "x\u0001"
    },
    "y",
    18446744073709551615
  ]
}
"#;

    #[test]
    fn the_writer_indents_two_spaces_and_ends_with_lf() {
        let j = sample(Vec::new());
        let out = j.finish().unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), SAMPLE);
    }

    #[test]
    fn the_byte_count_is_what_was_sent() {
        let j = sample(Vec::new());
        assert_eq!(j.bytes(), (SAMPLE.len() - 1) as u64, "all but the last line feed");
        assert_eq!(j.bytes(), j.get_ref().len() as u64);
    }

    #[test]
    fn keys_are_escaped_too() {
        let mut j = Json::new(Vec::new());
        j.begin_object();
        j.key("a\"\u{202e}");
        j.number(0);
        j.end_object();
        let out = j.finish().unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "{\n  \"a\\\"\\u202e\": 0\n}\n");
    }

    #[test]
    fn the_first_key_reaches_the_writer_before_the_document_ends() {
        let mut j = Json::new(Vec::new());
        j.begin_object();
        j.key("bomFormat");
        j.string("CycloneDX");
        assert_eq!(j.get_ref().as_slice(), b"{\n  \"bomFormat\": \"CycloneDX\"", "written at once, not kept");
        j.key("components");
        j.begin_array();
        j.begin_object();
        assert!(j.get_ref().ends_with(b"\"components\": [\n    {"), "{}", String::from_utf8_lossy(j.get_ref()));
    }

    #[test]
    fn a_write_error_is_returned() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("disk full"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut j = Json::new(Full);
        j.begin_object();
        j.key("a");
        assert_eq!(j.finish().err().map(|e| e.to_string()).as_deref(), Some("disk full"), "the first error is kept");
        assert!(write_string(&mut Full, "x").is_err());
    }

    #[test]
    fn a_write_error_inside_a_string_is_returned() {
        // A one-byte buffer takes the opening quote, then is full. The write fails on the plain
        // text before an escaped character, on the escape itself, and on the plain text at the end.
        for s in ["a\"", "\"", "plain"] {
            let mut room = [0u8; 1];
            let mut w: &mut [u8] = &mut room;
            assert!(write_string(&mut w, s).is_err(), "{s:?}");
        }
    }
}
