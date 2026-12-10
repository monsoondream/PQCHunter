//! A reader that caps one XML event. It counts the bytes handed out since the last `reset` and
//! fails past the limit, so the parser's buffer can never grow past it, whatever the file holds.
//!
//! `Input` puts quick-xml on top of it and adds every other check a scan and the facts file
//! share: the text encoding, entities, nesting depth, attributes, the root element and the end
//! of the file.

use std::borrow::Cow;
use std::io::{self, BufRead, Read};

use quick_xml::Reader;
use quick_xml::errors::Error;
use quick_xml::escape::{EscapeError, resolve_predefined_entity};
use quick_xml::events::{BytesRef, BytesStart, Event};
use quick_xml::XmlVersion;

use crate::Limits;

/// The text of the error past the limit.
pub(crate) const TOO_LARGE: &str = "an XML element is larger than 16 MiB; this is not nmap output";
/// The text for input that is not UTF-8.
pub(crate) const NOT_UTF8: &str = "this XML is not UTF-8 (probably saved with PowerShell's `>`); let nmap write the file itself with -oX FILE";
/// The text for entities, which nmap never writes.
pub(crate) const ENTITIES: &str = "this XML declares or uses entities, which nmap never writes; refused";
/// The text for a file that stops before its root element closes.
pub(crate) const ENDS_EARLY: &str = "the XML ends early; the scan did not finish";
/// The text for anything but whitespace and comments after the root element.
pub(crate) const GOES_ON: &str = "the XML goes on after </nmaprun>; refused";

/// The text for an element name over `MAX_NAME` bytes.
pub(crate) const LONG_NAME: &str = "an XML element name is longer than 256 bytes; this is not nmap output";
/// The text for an input that cannot be read; the caller may put the file's name in its place.
pub const CANNOT_READ: &str = "cannot read the input: ";

/// The longest element name, in bytes. nmap's longest is a few letters; quick-xml keeps the name
/// of every open element until it closes, so long names nested deep would add up.
const MAX_NAME: usize = 256;

/// How far into the file a NUL byte means the file is not UTF-8 (UTF-16 or UTF-32 without a mark).
const HEAD: usize = 4096;

/// Wraps a buffered reader and hands out at most `max` bytes between two `reset` calls.
pub(crate) struct EventLimit<R> {
    inner: R,
    max: usize,
    used: usize,
}

impl<R: BufRead> EventLimit<R> {
    pub(crate) fn new(inner: R, max: usize) -> Self {
        Self { inner, max, used: 0 }
    }

    /// Starts the count again; called after each event.
    pub(crate) fn reset(&mut self) {
        self.used = 0;
    }
}

impl<R: BufRead> Read for EventLimit<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = {
            let have = self.fill_buf()?;
            let n = have.len().min(buf.len());
            buf[..n].copy_from_slice(&have[..n]);
            n
        };
        self.consume(n);
        Ok(n)
    }
}

impl<R: BufRead> BufRead for EventLimit<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        let left = self.max - self.used;
        let have = self.inner.fill_buf()?;
        if left == 0 && !have.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, TOO_LARGE));
        }
        Ok(&have[..have.len().min(left)])
    }

    fn consume(&mut self, amt: usize) {
        self.used += amt;
        self.inner.consume(amt);
    }
}

/// One piece of the document, after every check.
pub(crate) enum Item<'a> {
    /// An element opens, at this depth (the root is 1). An empty element gives `Start` and `End`.
    Start(BytesStart<'a>, usize),
    /// An element closes; the depth left after it.
    End(usize),
    /// Text inside the root, with entities and line ends already resolved.
    Text(Cow<'a, str>),
    /// The root element closed and the file ended, with only whitespace and comments after it.
    Eof,
    /// Something that carries nothing for the caller (a comment, the declaration, whitespace
    /// before the root); read the next item.
    Skip,
}

/// The XML reader with every limit and check on.
pub(crate) struct Input<'l, R> {
    reader: Reader<EventLimit<R>>,
    buf: Vec<u8>,
    rules: Rules<'l>,
    depth: usize,
    ended: bool,
}

impl<'l, R: BufRead> Input<'l, R> {
    /// Checks the first bytes for UTF-16, UTF-32 and NUL bytes, then sets up the reader. `root`
    /// is the only name the first element may have; `not_root` is the error when it is another.
    pub(crate) fn new(mut inner: R, limits: &'l Limits, root: &'static str, not_root: &'static str) -> Result<Self, String> {
        check_head(inner.fill_buf().map_err(|e| read_error(&e))?)?;
        let mut reader = Reader::from_reader(EventLimit::new(inner, limits.event));
        reader.config_mut().expand_empty_elements = true;
        let rules = Rules { limits, root, not_root, at: 0 };
        Ok(Self { reader, buf: Vec::new(), rules, depth: 0, ended: false })
    }

    /// The next piece of the document, or the reason the file is refused.
    pub(crate) fn next(&mut self) -> Result<Item<'_>, String> {
        self.buf.clear();
        let event = self.reader.read_event_into(&mut self.buf);
        self.reader.get_mut().reset();
        let event = event.map_err(|e| xml_error(&e, self.reader.error_position()))?;
        self.rules.at = self.reader.buffer_position();
        on_event(event, &mut self.depth, &mut self.ended, self.rules)
    }
}

/// What `on_event` needs to know besides the event: the fixed rules of the input, and where the
/// event ends.
#[derive(Clone, Copy)]
struct Rules<'l> {
    limits: &'l Limits,
    root: &'static str,
    not_root: &'static str,
    at: u64,
}

/// Checks one event and turns it into an item.
fn on_event<'a>(event: Event<'a>, depth: &mut usize, ended: &mut bool, rules: Rules<'_>) -> Result<Item<'a>, String> {
    if *ended {
        return after_end(&event);
    }
    match event {
        Event::Start(e) => on_start(e, depth, rules),
        Event::End(_) => Ok(on_end(depth, ended)),
        Event::Text(t) => on_text(t.xml10_content(), *depth, rules),
        Event::GeneralRef(r) => on_ref(&r, *depth, rules),
        Event::Eof => Err(String::from(ENDS_EARLY)),
        other => on_other(&other).map(|()| Item::Skip),
    }
}

/// Text inside the root is handed on; before the root it may only be whitespace.
fn on_text<'a>(text: Cow<'a, str>, depth: usize, rules: Rules<'_>) -> Result<Item<'a>, String> {
    match depth {
        0 if is_blank(&text) => Ok(Item::Skip),
        0 => Err(String::from(rules.not_root)),
        _ => Ok(Item::Text(text)),
    }
}

/// After the root closed: only whitespace, comments and the end of the file.
fn after_end<'a>(event: &Event<'_>) -> Result<Item<'a>, String> {
    match event {
        Event::Comment(_) => Ok(Item::Skip),
        Event::Text(t) if is_blank(t) => Ok(Item::Skip),
        Event::Eof => Ok(Item::Eof),
        _ => Err(String::from(GOES_ON)),
    }
}

/// An element opens: depth, attributes and the root name are checked.
fn on_start<'a>(e: BytesStart<'a>, depth: &mut usize, rules: Rules<'_>) -> Result<Item<'a>, String> {
    *depth += 1;
    if *depth > rules.limits.depth {
        return Err(format!("the XML nests deeper than {} levels; this is not nmap output", rules.limits.depth));
    }
    check_name(&e, *depth, rules)?;
    check_attributes(&e, rules)?;
    Ok(Item::Start(e, *depth))
}

/// The name of an element: at most `MAX_NAME` bytes, and the root's must be `rules.root`.
fn check_name(e: &BytesStart<'_>, depth: usize, rules: Rules<'_>) -> Result<(), String> {
    let name = e.name();
    if name.as_ref().len() > MAX_NAME {
        return Err(String::from(LONG_NAME));
    }
    if depth == 1 && name.as_ref() != rules.root {
        return Err(String::from(rules.not_root));
    }
    Ok(())
}

/// An element closes; at depth 0 the root is done.
fn on_end<'a>(depth: &mut usize, ended: &mut bool) -> Item<'a> {
    *depth -= 1;
    *ended = *depth == 0;
    Item::End(*depth)
}

/// Counts the attributes and reads every value once, so an unknown entity anywhere is refused.
/// quick-xml's duplicate check is off: it is quadratic in the number of attributes.
fn check_attributes(e: &BytesStart<'_>, rules: Rules<'_>) -> Result<(), String> {
    for (n, a) in e.attributes().with_checks(false).enumerate() {
        if n >= rules.limits.attributes {
            return Err(format!("an XML element has more than {} attributes; this is not nmap output", rules.limits.attributes));
        }
        let a = a.map_err(|_| not_valid(rules.at))?;
        a.normalized_value(XmlVersion::Implicit1_0).map_err(|e| xml_error(&e, rules.at))?;
    }
    Ok(())
}

/// A reference in text: a character reference or one of the five XML entities; any other name
/// is an entity nmap never writes.
fn on_ref<'a>(r: &BytesRef<'_>, depth: usize, rules: Rules<'_>) -> Result<Item<'a>, String> {
    let text: Cow<'a, str> = match r.resolve_char_ref().map_err(|e| xml_error(&e, rules.at))? {
        Some(c) => Cow::Owned(c.to_string()),
        None => Cow::Borrowed(resolve_predefined_entity(r).ok_or_else(|| String::from(ENTITIES))?),
    };
    on_text(text, depth, rules)
}

/// The XML declaration, a DOCTYPE, comments, CDATA and processing instructions.
fn on_other(event: &Event<'_>) -> Result<(), String> {
    match event {
        // nmap writes only `<!DOCTYPE nmaprun>`; `[` starts an internal subset, where entities live.
        Event::DocType(d) if d.contains('[') => Err(String::from(ENTITIES)),
        Event::Decl(d) => match d.encoding() {
            Some(Ok(enc)) if !is_utf8_name(&enc) => Err(String::from(NOT_UTF8)),
            _ => Ok(()),
        },
        _ => Ok(()),
    }
}

/// True for the encoding names that mean UTF-8 bytes.
fn is_utf8_name(enc: &str) -> bool {
    enc.eq_ignore_ascii_case("UTF-8") || enc.eq_ignore_ascii_case("US-ASCII")
}

/// True when the text is only XML whitespace.
fn is_blank(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

/// Refuses a file that starts with a UTF-16 or UTF-32 mark, or holds a NUL byte near the start.
fn check_head(head: &[u8]) -> Result<(), String> {
    let head = &head[..head.len().min(HEAD)];
    let marked = head.starts_with(b"\xff\xfe") || head.starts_with(b"\xfe\xff");
    if marked || head.contains(&0) {
        return Err(String::from(NOT_UTF8));
    }
    Ok(())
}

/// The text for a file that cannot be read; the event limit keeps its own text.
fn read_error(e: &io::Error) -> String {
    if e.kind() == io::ErrorKind::InvalidData {
        return e.to_string();
    }
    format!("{CANNOT_READ}{e}")
}

/// The text for a parse error. No text from the file is ever shown, only the byte position.
fn xml_error(e: &Error, at: u64) -> String {
    match e {
        Error::Io(e) => read_error(e),
        Error::Encoding(_) => String::from(NOT_UTF8),
        Error::Escape(EscapeError::UnrecognizedEntity(..)) => String::from(ENTITIES),
        _ => not_valid(at),
    }
}

/// The text for broken XML.
fn not_valid(at: u64) -> String {
    format!("not valid nmap XML at byte {at}")
}

// Each assert counts towards the complexity limit, so the limit is for the code, not its tests.
#[cfg(test)]
#[allow(clippy::cognitive_complexity)]
mod tests {
    use super::*;

    /// Reads everything through `fill_buf` and `consume`, as the parser does.
    fn drain<R: BufRead>(r: &mut R) -> io::Result<Vec<u8>> {
        let mut got = Vec::new();
        loop {
            let n = {
                let b = r.fill_buf()?;
                got.extend_from_slice(b);
                b.len()
            };
            if n == 0 {
                return Ok(got);
            }
            r.consume(n);
        }
    }

    #[test]
    fn input_up_to_the_limit_reads_whole() {
        let mut r = EventLimit::new(&b"0123456789"[..], 10);
        assert_eq!(drain(&mut r).unwrap(), b"0123456789");
    }

    #[test]
    fn input_past_the_limit_is_an_error_with_its_text() {
        let mut r = EventLimit::new(&b"0123456789A"[..], 10);
        let err = drain(&mut r).unwrap_err();
        assert_eq!(err.to_string(), TOO_LARGE);
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn fill_buf_never_hands_out_more_than_is_left() {
        let mut r = EventLimit::new(&b"0123456789"[..], 4);
        assert_eq!(r.fill_buf().unwrap(), b"0123");
        r.consume(3);
        assert_eq!(r.fill_buf().unwrap(), b"3");
        r.consume(1);
        assert!(r.fill_buf().is_err(), "the limit is used up and more input waits");
    }

    #[test]
    fn reset_starts_the_count_again() {
        let mut r = EventLimit::new(&b"0123456789"[..], 4);
        let n = r.fill_buf().unwrap().len();
        r.consume(n);
        r.reset();
        assert_eq!(r.fill_buf().unwrap(), b"4567");
        r.consume(4);
        r.reset();
        assert_eq!(drain(&mut r).unwrap(), b"89");
    }

    #[test]
    fn read_counts_too() {
        let mut r = EventLimit::new(&b"0123456789"[..], 6);
        let mut buf = [0u8; 4];
        assert_eq!(r.read(&mut buf).unwrap(), 4);
        assert_eq!(r.read(&mut buf).unwrap(), 2);
        assert!(r.read(&mut buf).is_err());
        r.reset();
        assert_eq!(r.read(&mut buf).unwrap(), 4);
        assert_eq!(&buf, b"6789");
        assert_eq!(r.read(&mut buf).unwrap(), 0, "the end of the input is not an error");
    }

    #[test]
    fn an_empty_input_is_fine() {
        let mut r = EventLimit::new(&b""[..], 0);
        assert_eq!(drain(&mut r).unwrap(), b"");
    }
}
