//! Web Key Directory (draft-koch-openpgp-webkey-service): the URLs a key is looked up at.
//!
//! The core does no I/O. The app fetches the URLs over HTTPS when the user asks for it.

use sha1::{Digest, Sha1};

use crate::{CoreError, InvalidReason};

/// The URLs for a WKD lookup. The advanced method is tried first, then the direct one.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WkdUrls {
    pub advanced: String,
    pub direct: String,
}

/// z-base-32 (RFC 6189, section 5.1.6) without padding.
fn zbase32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}

/// The WKD hash of the local part of an email address: z-base-32 of SHA-1 of the local part with
/// ASCII letters lowercased.
#[uniffi::export]
pub fn wkd_hash(local_part: String) -> String {
    let lowered = local_part.to_ascii_lowercase();
    zbase32(&Sha1::digest(lowered.as_bytes()))
}

fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Builds the WKD URLs for `email`. Fails when the text does not look like an email address.
#[uniffi::export]
pub fn wkd_urls(email: String) -> Result<WkdUrls, CoreError> {
    let email = email.trim();
    let invalid = || CoreError::invalid_code(InvalidReason::Malformed, "not an email address");
    let (local, domain) = email.rsplit_once('@').ok_or_else(invalid)?;
    let domain = domain.to_ascii_lowercase();
    let domain_ok = !domain.is_empty()
        && domain.contains('.')
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    if local.is_empty() || !domain_ok || local.chars().any(char::is_whitespace) {
        return Err(invalid());
    }
    let hash = wkd_hash(local.to_string());
    let local = percent_encode(local);
    Ok(WkdUrls {
        advanced: format!(
            "https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{hash}?l={local}"
        ),
        direct: format!("https://{domain}/.well-known/openpgpkey/hu/{hash}?l={local}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example in the draft (section 3.1): "Joe.Doe@Example.ORG".
    #[test]
    fn draft_example() {
        assert_eq!(
            wkd_hash("Joe.Doe".into()),
            "iy9q119eutrkn8s1mk4r39qejnbu3n5q"
        );
        let urls = wkd_urls("Joe.Doe@Example.ORG".into()).unwrap();
        assert_eq!(
            urls.advanced,
            "https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe"
        );
        assert_eq!(
            urls.direct,
            "https://example.org/.well-known/openpgpkey/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe"
        );
    }

    #[test]
    fn zbase32_vectors() {
        assert_eq!(zbase32(&[]), "");
        // From the RFC 6189 description: 0x00 gives "yy", 0xF0 gives "6y".
        assert_eq!(zbase32(&[0x00]), "yy");
        assert_eq!(zbase32(&[0xF0]), "6y");
        // SHA-1 always gives 32 characters.
        assert_eq!(wkd_hash("x".into()).len(), 32);
    }

    #[test]
    fn rejects_non_addresses() {
        for text in ["", "joe", "@example.org", "joe@", "joe@localhost", "jo e@example.org", "joe@exa/mple.org"] {
            assert!(wkd_urls(text.into()).is_err(), "{text}");
        }
        // Special characters in the local part are percent-encoded in the l parameter.
        let urls = wkd_urls("a+b@example.org".into()).unwrap();
        assert!(urls.direct.ends_with("?l=a%2Bb"));
    }
}
