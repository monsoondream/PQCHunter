//! Telling what program a file belongs to from its content, whatever the file is called.
//!
//! Each reader checks the whole text against its program's grammar. A file is that program's
//! only if every live line is valid for it and it holds at least one thing only that program
//! uses. The programs themselves refuse a file with a line they do not accept, so a file with
//! such lines is not a working configuration of that program. It is never rated as one.

/// How well a text fits one program's grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fit {
    No,
    /// Some lines are this program's, others are not (a mixed or broken file): not scanned.
    Partly(&'static str),
    /// Every live line fits: the program's name.
    Yes(&'static str),
}

impl Fit {
    pub fn is_yes(self) -> bool {
        matches!(self, Fit::Yes(..))
    }
}

/// Counts of a text's live lines: valid for the program, invalid, lines only this program uses, and
/// lines that hold a setting the scanner rates.
#[derive(Debug, Default, Clone, Copy)]
pub struct Tally {
    pub good: usize,
    pub bad: usize,
    pub signs: usize,
    pub rated: usize,
}

impl Tally {
    /// The fit these counts give, named `what`.
    pub fn fit(self, what: &'static str) -> Fit {
        match (self.signs, self.bad) {
            (0, _) => Fit::No,
            (_, 0) => Fit::Yes(what),
            // Worth telling the user the file was not scanned when nearly all lines (4 in 5) are
            // this program's and more than one setting only it uses is present, or when it holds a
            // setting the scanner rates and at least half its lines are valid: such a file is never
            // skipped without a word. Program source code and prose, where a few lines look like
            // settings by chance, stay unmentioned.
            _ if self.signs >= 2 && self.good >= 4 * self.bad => Fit::Partly(what),
            _ if self.rated >= 1 && self.good >= self.bad => Fit::Partly(what),
            _ => Fit::No,
        }
    }
}

/// Text before a comment sign that is not inside quotes, trimmed.
pub fn live_part<'a>(line: &'a str, signs: &[char]) -> &'a str {
    let mut quote: Option<char> = None;
    for (i, c) in line.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if signs.contains(&c) => return line[..i].trim(),
            None => {}
        }
    }
    line.trim()
}

/// True for a name made of ASCII letters, digits and the given extra characters, starting with a letter.
pub fn is_word(s: &str, extra: &[u8]) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b[0].is_ascii_alphabetic() && b.iter().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// Case-insensitive membership in a sorted list of lower-case names.
pub fn in_sorted<S: AsRef<str>>(list: &[S], name: &str) -> bool {
    let mut buf = [0u8; 64];
    let Some(dst) = buf.get_mut(..name.len()) else { return false };
    for (d, s) in dst.iter_mut().zip(name.bytes()) {
        *d = s.to_ascii_lowercase();
    }
    let Ok(lower) = core::str::from_utf8(dst) else { return false };
    list.binary_search_by(|k| k.as_ref().cmp(lower)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tally_gives_the_fit() {
        let t = |good, bad, signs| Tally { good, bad, signs, rated: 0 }.fit("X");
        assert_eq!(t(3, 0, 0), Fit::No);
        assert_eq!(t(3, 0, 1), Fit::Yes("X"));
        assert_eq!(t(4, 1, 2), Fit::Partly("X"));
        assert_eq!(t(4, 1, 1), Fit::No);
        assert_eq!(t(3, 1, 2), Fit::No);
        // A rated setting in a file at least half valid is always reported.
        assert_eq!(Tally { good: 2, bad: 2, signs: 1, rated: 1 }.fit("X"), Fit::Partly("X"));
        assert_eq!(Tally { good: 1, bad: 2, signs: 1, rated: 1 }.fit("X"), Fit::No);
        assert_eq!(t(1, 3, 1), Fit::No);
        assert!(t(1, 0, 1).is_yes() && !Fit::No.is_yes());
    }

    #[test]
    fn helpers() {
        assert_eq!(live_part("a = 'x#y' # note", &['#']), "a = 'x#y'");
        assert_eq!(live_part("  plain  ", &['#', ';']), "plain");
        assert_eq!(live_part("k \"unterminated # x", &['#']), "k \"unterminated # x");
        assert!(is_word("ssl_ciphers", b"_") && !is_word("_x", b"_") && !is_word("", b"") && !is_word("a-b", b"_"));
        let list = ["ciphers", "kexalgorithms", "macs"];
        assert!(in_sorted(&list, "KexAlgorithms") && !in_sorted(&list, "port"));
        assert!(!in_sorted(&list, &"x".repeat(80)));
    }
}
