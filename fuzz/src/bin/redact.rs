//! Secret masking. Fuzzed text is placed around known secrets, written the ways the masker
//! promises to catch (`name=value`, `name: value`, `scheme://user:password@host`, a PEM private
//! key); the secret must never be in the result. Masking must not panic on any input.
use pqchunter_core::{redact_text, redact_value};

const SECRET: &str = "Zq9xSECRETx9qZ";

fn main() {
    afl::fuzz!(|data: &[u8]| {
        let text = String::from_utf8_lossy(data);
        let _ = redact_text(&text);
        let (name, value) = text.split_once('=').unwrap_or(("x", &text));
        let _ = redact_value(name, value);
        // The fuzzer can copy the marker into plain text, where it is not a secret: only planted copies count.
        if text.contains(SECRET) {
            return;
        }
        let (head, tail) = text.split_at(text.char_indices().nth(text.chars().count() / 2).map_or(0, |(i, _)| i));
        for form in [
            format!("\npassword={SECRET}\n"),
            format!("\n token: {SECRET}\n"),
            format!(" https://user:{SECRET}@host/x "),
            format!("\n-----BEGIN PRIVATE KEY-----\n{SECRET}\n-----END PRIVATE KEY-----\n"),
        ] {
            let joined = format!("{head}{form}{tail}");
            let out = redact_text(&joined);
            assert!(!out.contains(SECRET), "secret survived: {joined:?} -> {out:?}");
        }
    });
}
