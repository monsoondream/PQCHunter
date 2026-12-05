//! Removes secrets (passwords, tokens, private keys) from text before it is written to a report.
//! The scanner may read them; the report must never contain them.
//! `no_std` + `alloc` compatible; one pass over the text, no regex.

use crate::policy::contains_ignore_case;
use alloc::borrow::Cow;
use alloc::string::String;

/// Text that replaces a removed secret.
pub const REDACTED: &str = "[REDACTED]";

/// Setting names whose value is a secret.
const SECRET_NAMES: [&str; 11] = [
    "password", "passwd", "pwd", "secret", "token", "passphrase", "credential",
    "apikey", "api_key", "api-key", "private_key",
];

/// Setting names that contain a secret word but hold a crypto choice, not a secret.
/// They must stay visible: they are findings (e.g. `password_encryption = md5`).
const NOT_SECRET_NAMES: [&str; 3] = ["password_encryption", "passwordauthentication", "pg_hba:"];

/// Marker of PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----`).
const PEM_PRIVATE_KEY: &str = "PRIVATE KEY-----";

/// Characters that end an unquoted secret value inside a longer text.
const VALUE_END: [char; 8] = [' ', '\t', '\n', '\'', '"', ';', '&', ','];

/// True when a setting name says its value is a secret (e.g. `password`, `ssl_passphrase_command`).
pub fn is_secret_name(name: &str) -> bool {
    SECRET_NAMES.iter().any(|s| contains_ignore_case(name, s))
        && !NOT_SECRET_NAMES.iter().any(|s| contains_ignore_case(name, s))
}

/// Returns `value` safe to write to a report for the setting `name`:
/// the whole value is removed for secret settings or private key material,
/// otherwise inline secrets (`password=...`, `https://user:pass@host`) are masked.
pub fn redact_value<'a>(name: &str, value: &'a str) -> Cow<'a, str> {
    if is_secret_name(name) {
        return Cow::Borrowed(REDACTED);
    }
    redact_text(value)
}

/// Masks secrets inside free text: `name=value` / `name: value` pairs with a secret name,
/// the password part of URLs (`scheme://user:password@host`), and PEM private keys.
pub fn redact_text(text: &str) -> Cow<'_, str> {
    if contains_ignore_case(text, PEM_PRIVATE_KEY) {
        return Cow::Borrowed(REDACTED);
    }
    let masked = mask_url_passwords(&mask_secret_pairs(text));
    if masked == text {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(masked)
    }
}

fn is_key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Secret key name that ends just before the separator at `sep` (spaces allowed before it).
fn secret_key_before(text: &str, sep: usize) -> bool {
    let head = text[..sep].trim_end();
    let start = head
        .char_indices()
        .rev()
        .find(|&(_, c)| !is_key_char(c))
        .map_or(0, |(i, c)| i + c.len_utf8());
    !head[start..].is_empty() && is_secret_name(&head[start..])
}

/// Byte range of the value that follows the separator at `sep`.
/// A quoted value ends at its closing quote; an unquoted one at `VALUE_END`.
fn value_range(text: &str, sep: usize) -> (usize, usize) {
    let after = sep + 1;
    let start = after + (text[after..].len() - text[after..].trim_start_matches([' ', '\t']).len());
    match text[start..].chars().next() {
        Some(q @ ('\'' | '"')) => {
            let inner = start + 1;
            let end = text[inner..].find(q).map_or(text.len(), |i| inner + i);
            (inner, end)
        }
        _ => {
            let end = text[start..].find(VALUE_END).map_or(text.len(), |i| start + i);
            (start, end)
        }
    }
}

fn mask_secret_pairs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut search = 0;
    while let Some(rel) = text[search..].find(['=', ':']) {
        let sep = search + rel;
        search = sep + 1;
        if !secret_key_before(text, sep) {
            continue;
        }
        let (start, end) = value_range(text, sep);
        if end > start {
            out.push_str(&text[copied..start]);
            out.push_str(REDACTED);
            copied = end;
            search = end;
        }
    }
    out.push_str(&text[copied..]);
    out
}

fn mask_url_passwords(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out.push_str(head);
        let authority_end = tail.find(['/', ' ', '\t', '\'', '"']).unwrap_or(tail.len());
        let authority = &tail[..authority_end];
        match (authority.rfind('@'), authority.find(':')) {
            (Some(at), Some(colon)) if colon < at => {
                out.push_str(&authority[..=colon]);
                out.push_str(REDACTED);
                out.push_str(&authority[at..]);
            }
            _ => out.push_str(authority),
        }
        rest = &tail[authority_end..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_settings_are_removed() {
        assert_eq!(redact_value("password", "hunter2"), REDACTED);
        assert_eq!(redact_value("ssl_passphrase_command", "echo pw"), REDACTED);
        assert_eq!(redact_value("daemon:Token", "abc"), REDACTED);
    }

    #[test]
    fn crypto_settings_are_kept() {
        assert_eq!(redact_value("ssl_ecdh_curve", "X25519MLKEM768:X25519"), "X25519MLKEM768:X25519");
        assert_eq!(redact_value("ssl_certificate_key", "/etc/ssl/k.pem"), "/etc/ssl/k.pem");
        assert_eq!(redact_value("password_encryption", "md5"), "md5");
        assert_eq!(redact_value("PasswordAuthentication", "yes"), "yes");
        assert_eq!(redact_value("pg_hba:host:password", "host all all 0.0.0.0/0 password"), "host all all 0.0.0.0/0 password");
        assert_eq!(redact_text("password_encryption = md5"), "password_encryption = md5");
        assert!(matches!(redact_value("ssl_ciphers", "HIGH:!aNULL"), Cow::Borrowed(_)));
    }

    #[test]
    fn private_key_material_is_removed() {
        assert_eq!(redact_value("key", "-----BEGIN PRIVATE KEY-----\nMII"), REDACTED);
        assert_eq!(redact_text("x -----BEGIN EC PRIVATE KEY----- y"), REDACTED);
    }

    #[test]
    fn messages_that_mention_private_keys_are_kept() {
        let msg = "Never record private keys. Use a private key file path.";
        assert_eq!(redact_text(msg), msg);
    }

    #[test]
    fn inline_pairs_are_masked() {
        assert_eq!(
            redact_text("host=db user=app password=s3cr3t sslmode=verify-full"),
            "host=db user=app password=[REDACTED] sslmode=verify-full"
        );
        assert_eq!(redact_text("'host=db password=x'"), "'host=db password=[REDACTED]'");
        assert_eq!(redact_text("api_key: \"abc\", tls: on"), "api_key: \"[REDACTED]\", tls: on");
        assert_eq!(redact_text("password = s3cr3t"), "password = [REDACTED]");
        assert_eq!(redact_text("password='my secret' x=1"), "password='[REDACTED]' x=1");
    }

    #[test]
    fn non_ascii_text_does_not_panic() {
        assert_eq!(redact_text("é password=x"), "é password=[REDACTED]");
        assert_eq!(redact_text("ключ: значение, пароль=1"), "ключ: значение, пароль=1");
        assert_eq!(redact_text("€password:x"), "€password:[REDACTED]");
    }

    #[test]
    fn url_passwords_are_masked() {
        assert_eq!(
            redact_text("postgres://app:s3cr3t@db:5432/x"),
            "postgres://app:[REDACTED]@db:5432/x"
        );
        assert_eq!(redact_text("https://host:443/path"), "https://host:443/path");
    }

    #[test]
    fn empty_secret_values_are_left_as_they_are() {
        assert!(matches!(redact_text("password= ;x"), Cow::Borrowed("password= ;x")));
        assert_eq!(redact_text("password='' token=abc"), "password='' token=[REDACTED]");
    }

    #[test]
    fn plain_text_is_borrowed() {
        assert!(matches!(redact_text("TLSv1.3 only"), Cow::Borrowed(_)));
    }
}
