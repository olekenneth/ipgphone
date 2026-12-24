//! Signature verification, and reading message content with a size limit and file name.

use std::io::Read;

use pgp::{
    composed::{CleartextSignedMessage, Deserializable, DetachedSignature, Message, SignedPublicKey},
    crypto::hash::HashAlgorithm,
    packet::{Signature, SignatureType},
    ser::Serialize,
    packet::{PublicKey, PublicSubkey},
    types::{KeyDetails, VerifyingKey},
};

/// A key that may have made a signature.
#[derive(Clone, Copy)]
enum KeyRef<'a> {
    Primary(&'a PublicKey),
    Sub(&'a PublicSubkey),
}

impl<'a> KeyRef<'a> {
    fn as_dyn(self) -> &'a dyn VerifyingKey {
        match self {
            Self::Primary(k) => k,
            Self::Sub(k) => k,
        }
    }
}

use crate::{
    card::hex_upper,
    cert::{describe_subkey, now_secs, read_cert, valid_signer_at},
    sign::MAX_DATA,
    CoreError,
};

/// The signature on a message.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SignatureStatus {
    /// The message is not signed.
    NotSigned,
    /// The signature is valid. `signer_fingerprint` is the primary fingerprint of the stored
    /// key, `key_fingerprint` the key (possibly a subkey) that signed.
    Valid {
        signer_fingerprint: String,
        key_fingerprint: String,
        created: u64,
    },
    /// Signed by a key that is not stored. `issuer` is the fingerprint when the signature
    /// includes it, otherwise the key ID (16 hexadecimal characters). Can be looked up on the keyserver.
    UnknownSigner { issuer: String },
    /// The signature does not match the key it claims to be from. The message may have been altered.
    Invalid {
        signer_fingerprint: Option<String>,
        issuer: String,
    },
}

/// The plaintext and what belongs to it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DecryptedMessage {
    pub plaintext: Vec<u8>,
    /// The file name in the literal data packet, sanitised (last path component only, without
    /// control characters). `None` when the message has no usable name.
    pub file_name: Option<String>,
    pub signature: SignatureStatus,
    /// The signature packets in the message, so the signature can be verified again with
    /// `verify_detached` (for example after the signer's key has been fetched) without a new card
    /// session. Empty when the message is not signed.
    pub signatures: Vec<u8>,
}

/// A cleartext-signed message after verification.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VerifiedText {
    pub text: String,
    pub signature: SignatureStatus,
    pub signatures: Vec<u8>,
}

/// Invisible format characters (Unicode Cf) that can hide the file extension, for example
/// "invoice\u{202E}fdp.exe", which is displayed as "invoiceexe.pdf".
fn is_invisible_format(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}')
}

/// Sanitises the file name from a message: only the last component after `/` or `\`, without
/// control characters or invisible format characters, and never `.` or `..`.
pub(crate) fn sanitize_file_name(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let last = text.rsplit(['/', '\\']).next().unwrap_or_default();
    let clean: String = last
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_format(*c))
        .collect();
    let clean = clean.trim();
    if clean.is_empty() || clean == "." || clean == ".." || clean == "_CONSOLE" {
        return None;
    }
    // Very long names are truncated (file systems rarely allow more than 255 bytes).
    let mut out = String::new();
    for c in clean.chars() {
        if out.len() + c.len_utf8() > 200 {
            break;
        }
        out.push(c);
    }
    Some(out)
}

fn too_large(size: u64) -> CoreError {
    CoreError::TooLarge {
        size,
        limit: MAX_DATA,
    }
}

pub(crate) fn check_input(len: usize) -> Result<(), CoreError> {
    // Armored text is about a third larger than the content.
    let limit = MAX_DATA + MAX_DATA / 2;
    if len as u64 > limit {
        return Err(too_large(len as u64));
    }
    Ok(())
}

/// Reads a message, armored or binary.
pub(crate) fn parse_message(data: &[u8]) -> Result<Message<'_>, CoreError> {
    check_input(data.len())?;
    let invalid = |e: pgp::errors::Error| CoreError::invalid(format!("message: {e}"));
    let start = data
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(data.len());
    let rest = &data[start..];
    let rest = rest.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(rest);
    if rest.starts_with(b"-----BEGIN PGP") {
        Message::from_armor(rest).map(|(m, _)| m).map_err(invalid)
    } else {
        Message::from_bytes(data).map_err(invalid)
    }
}

/// Stored keys. Keys that cannot be read are skipped.
pub(crate) fn read_known(certs: &[String]) -> Vec<SignedPublicKey> {
    certs
        .iter()
        .filter_map(|armored| read_cert(armored.as_bytes()).ok())
        .collect()
}

fn issuer_of(sig: &Signature) -> String {
    if let Some(fp) = sig.issuer_fingerprint().first() {
        return hex_upper(fp.as_bytes());
    }
    sig.issuer_key_id()
        .first()
        .map(|id| hex_upper(id.as_ref()))
        .unwrap_or_default()
}

/// How many signatures of one message are judged. Every signature costs public-key operations
/// on the stored keys, so a message with thousands of signature packets could keep the app busy
/// for minutes. The rest are ignored, which can never make a signature valid.
const MAX_SIGNATURES: usize = 16;

/// How far into the future a signature may be dated (clock skew between machines).
const CLOCK_SKEW_SECS: u64 = 10 * 60;

/// The keys in the stored certificates that may have made the signature: the primary key and
/// bound subkeys with the fingerprint or key ID the signature names. The last field tells
/// whether the key was valid for signing when the signature was made (`at`).
fn candidates<'a>(
    sig: &Signature,
    certs: &'a [SignedPublicKey],
    at: Option<u64>,
) -> Vec<(&'a SignedPublicKey, KeyRef<'a>, bool)> {
    let fingerprints = sig.issuer_fingerprint();
    let ids = sig.issuer_key_id();
    let matches = |key: &dyn KeyDetails| {
        fingerprints.iter().any(|fp| **fp == key.fingerprint())
            || ids.iter().any(|id| **id == key.legacy_key_id())
    };
    let now = now_secs();
    let mut out: Vec<(&SignedPublicKey, KeyRef<'a>, bool)> = Vec::new();
    for cert in certs {
        if matches(&cert.primary_key) {
            let valid = at.is_some_and(|at| valid_signer_at(cert, None, at));
            out.push((cert, KeyRef::Primary(&cert.primary_key), valid));
        }
        for sub in &cert.public_subkeys {
            if matches(&sub.key) && describe_subkey(cert, sub, now).bound {
                let valid = at.is_some_and(|at| valid_signer_at(cert, Some(sub), at));
                out.push((cert, KeyRef::Sub(&sub.key), valid));
            }
        }
    }
    out
}

/// The time the signature was made, when it is acceptable: the signature has a timestamp, is not
/// dated in the future (beyond clock skew) and has not expired.
fn signature_time(sig: &Signature, now: u64) -> Option<u64> {
    let created = u64::from(sig.created()?.as_secs());
    if created > now.saturating_add(CLOCK_SKEW_SECS) {
        return None;
    }
    let lifetime = sig.signature_expiration_time().and_then(|d| d.as_secs());
    if lifetime.is_some_and(|secs| created + u64::from(secs) <= now) {
        return None;
    }
    Some(created)
}

/// Tells whether the signature uses a hash where someone can make two messages with the same
/// signature (MD5, SHA-1, RIPEMD-160). Such a signature says nothing about which message was signed.
fn weak_hash(sig: &Signature) -> bool {
    matches!(
        sig.hash_alg(),
        None | Some(HashAlgorithm::Md5 | HashAlgorithm::Sha1 | HashAlgorithm::Ripemd160)
    )
}

/// Judges one signature. `verify` checks the signature against a key. Valid only when the
/// signature matches, uses a strong hash, and the key was valid for signing when it was made;
/// otherwise invalid (weak hash, revoked, expired, dated in the future or not flagged for signing).
fn judge(
    sig: &Signature,
    certs: &[SignedPublicKey],
    verify: impl Fn(KeyRef<'_>) -> bool,
) -> SignatureStatus {
    let issuer = issuer_of(sig);
    let at = signature_time(sig, now_secs());
    let candidates = candidates(sig, certs, at);
    if candidates.is_empty() {
        return SignatureStatus::UnknownSigner { issuer };
    }
    let strong = !weak_hash(sig);
    for (cert, key, valid) in &candidates {
        if strong && *valid && verify(*key) {
            return SignatureStatus::Valid {
                signer_fingerprint: hex_upper(cert.primary_key.fingerprint().as_bytes()),
                key_fingerprint: hex_upper(key.as_dyn().fingerprint().as_bytes()),
                created: at.unwrap_or(0),
            };
        }
    }
    SignatureStatus::Invalid {
        signer_fingerprint: candidates
            .first()
            .map(|(cert, _, _)| hex_upper(cert.primary_key.fingerprint().as_bytes())),
        issuer,
    }
}

/// The best of several verdicts: valid before invalid before unknown.
fn best(statuses: Vec<SignatureStatus>) -> SignatureStatus {
    let rank = |s: &SignatureStatus| match s {
        SignatureStatus::Valid { .. } => 0,
        SignatureStatus::Invalid { .. } => 1,
        SignatureStatus::UnknownSigner { .. } => 2,
        SignatureStatus::NotSigned => 3,
    };
    statuses
        .into_iter()
        .min_by_key(rank)
        .unwrap_or(SignatureStatus::NotSigned)
}

fn serialize(signatures: &[Signature]) -> Vec<u8> {
    let mut out = Vec::new();
    for sig in signatures {
        // If serialisation fails, the signature simply cannot be re-verified later.
        let _ = DetachedSignature::new(sig.clone()).to_writer(&mut out);
    }
    out
}

/// Reads a decrypted (or only signed) message to the end and verifies the signatures.
pub(crate) fn read_message(
    mut message: Message<'_>,
    certs: &[SignedPublicKey],
) -> Result<DecryptedMessage, CoreError> {
    let failed = |e: &dyn std::fmt::Display| CoreError::decrypt(e.to_string());
    if message.is_compressed() {
        message = message.decompress().map_err(|e| failed(&e))?;
    }
    // The file name is read before the content: once everything is read, the header is not always available.
    let name_before = message
        .literal_data_header()
        .ok()
        .flatten()
        .map(|header| header.file_name().clone());
    // Reads one byte past the limit to see whether the message is too large (also after decompression).
    let mut plaintext = Vec::new();
    (&mut message)
        .take(MAX_DATA + 1)
        .read_to_end(&mut plaintext)
        .map_err(|e| failed(&e))?;
    if plaintext.len() as u64 > MAX_DATA {
        return Err(too_large(plaintext.len() as u64));
    }
    let name_after = message
        .literal_data_header()
        .ok()
        .flatten()
        .map(|header| header.file_name().clone());
    let file_name = name_before
        .or(name_after)
        .and_then(|name| sanitize_file_name(&name));

    let (signature, signatures) = match &message {
        Message::Signed { reader, .. } => {
            let count = reader.num_signatures().map_err(|e| failed(&e))?;
            let mut statuses = Vec::new();
            let mut sigs = Vec::new();
            for index in 0..count.min(MAX_SIGNATURES) {
                let Some(sig) = reader.signature(index).map_err(|e| failed(&e))? else {
                    continue;
                };
                statuses.push(judge(sig, certs, |key| {
                    message.verify_nested_explicit(index, key.as_dyn()).is_ok()
                }));
                sigs.push(sig.clone());
            }
            (best(statuses), serialize(&sigs))
        }
        _ => (SignatureStatus::NotSigned, Vec::new()),
    };
    Ok(DecryptedMessage {
        plaintext,
        file_name,
        signature,
        signatures,
    })
}

/// Line endings as CRLF, the way text signatures are hashed.
fn crlf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 32);
    let mut i = 0;
    while i < data.len() {
        match data[i] {
            b'\r' if data.get(i + 1) == Some(&b'\n') => {
                out.extend_from_slice(b"\r\n");
                i += 2;
                continue;
            }
            b'\r' | b'\n' => out.extend_from_slice(b"\r\n"),
            b => out.push(b),
        }
        i += 1;
    }
    out
}

/// Verifies the signatures from `DecryptedMessage::signatures` against the plaintext again, for
/// example after the signer's key has been fetched. Does not need the card.
#[uniffi::export]
pub fn verify_detached(
    data: Vec<u8>,
    signatures: Vec<u8>,
    known_certs: Vec<String>,
) -> Result<SignatureStatus, CoreError> {
    if signatures.is_empty() {
        return Ok(SignatureStatus::NotSigned);
    }
    let certs = read_known(&known_certs);
    let sigs = DetachedSignature::from_bytes_many(&signatures[..])
        .map_err(|e| CoreError::invalid(format!("signature: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CoreError::invalid(format!("signature: {e}")))?;
    let normalized = crlf(&data);
    let statuses = sigs
        .iter()
        .take(MAX_SIGNATURES)
        .map(|detached| {
            let sig = &detached.signature;
            let content: &[u8] = if sig.typ() == Some(SignatureType::Text) {
                &normalized
            } else {
                &data
            };
            judge(sig, &certs, |key| match key {
                KeyRef::Primary(k) => sig.verify(k, content).is_ok(),
                KeyRef::Sub(k) => sig.verify(k, content).is_ok(),
            })
        })
        .collect();
    Ok(best(statuses))
}

/// Verifies a cleartext-signed message (`-----BEGIN PGP SIGNED MESSAGE-----`) without a card.
/// `known_certs` are the stored public keys.
#[uniffi::export]
pub fn verify_cleartext(text: String, known_certs: Vec<String>) -> Result<VerifiedText, CoreError> {
    check_input(text.len())?;
    let start = text
        .find("-----BEGIN PGP SIGNED MESSAGE-----")
        .ok_or_else(|| CoreError::invalid("not a cleartext-signed message"))?;
    // Text after the signature block (greeting, quote) is not included.
    const END: &str = "-----END PGP SIGNATURE-----";
    let block = &text[start..];
    let block = match block.find(END) {
        Some(end) => &block[..end + END.len()],
        None => block,
    };
    let (message, _) = CleartextSignedMessage::from_string(block)
        .map_err(|e| CoreError::invalid(format!("cleartext signature: {e}")))?;
    let certs = read_known(&known_certs);
    let statuses = message
        .signatures()
        .iter()
        .take(MAX_SIGNATURES)
        .map(|sig| {
            judge(sig, &certs, |key| {
                // rPGP tries all signatures; the match must be this signature.
                let found = match key {
                    KeyRef::Primary(k) => message.verify(k),
                    KeyRef::Sub(k) => message.verify(k),
                };
                found.is_ok_and(|found| found == sig)
            })
        })
        .collect();
    Ok(VerifiedText {
        text: message.signed_text(),
        signature: best(statuses),
        signatures: serialize(
            &message.signatures()[..message.signatures().len().min(MAX_SIGNATURES)],
        ),
    })
}

/// Reads a message that is signed but not encrypted (armored or binary), and verifies it.
#[uniffi::export]
pub fn verify_signed_message(
    message: Vec<u8>,
    known_certs: Vec<String>,
) -> Result<DecryptedMessage, CoreError> {
    let parsed = parse_message(&message)?;
    if matches!(parsed, Message::Encrypted { .. }) {
        return Err(CoreError::invalid("the message is encrypted"));
    }
    read_message(parsed, &read_known(&known_certs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_are_sanitized() {
        assert_eq!(sanitize_file_name(b"report.pdf").as_deref(), Some("report.pdf"));
        assert_eq!(sanitize_file_name(b"../../etc/passwd").as_deref(), Some("passwd"));
        assert_eq!(sanitize_file_name(b"C:\\Users\\x\\photo.jpg").as_deref(), Some("photo.jpg"));
        assert_eq!(sanitize_file_name(b"a\x00b\nc.txt").as_deref(), Some("abc.txt"));
        assert_eq!(sanitize_file_name(b"/tmp/"), None);
        assert_eq!(sanitize_file_name(b".."), None);
        assert_eq!(sanitize_file_name(b""), None);
        assert_eq!(sanitize_file_name(b"_CONSOLE"), None);
        assert_eq!(
            sanitize_file_name("invoice\u{202E}fdp.exe".as_bytes()).as_deref(),
            Some("invoicefdp.exe")
        );
        assert_eq!(sanitize_file_name("\u{200B}\u{FEFF}".as_bytes()), None);
        assert_eq!(sanitize_file_name(&[0xFF, b'x']).as_deref(), Some("\u{FFFD}x"));
        assert_eq!(sanitize_file_name("æ".repeat(300).as_bytes()).unwrap().len(), 200);
    }

    #[test]
    fn crlf_normalization() {
        assert_eq!(crlf(b"a\nb\r\nc\rd"), b"a\r\nb\r\nc\r\nd");
        assert_eq!(crlf(b""), b"");
    }
}
