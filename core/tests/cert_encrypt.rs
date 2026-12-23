//! Public key import and encryption, against keys made by GnuPG.

use pgp::composed::{Deserializable, Message, SignedSecretKey};
use pgp::types::Password;
use ipgphone_core::*;

/// The tests below were written for text in and plaintext out; the API now takes bytes and
/// returns `DecryptedMessage`.
fn inspect_message(message: String, cert: String) -> Result<DecryptionRequest, CoreError> {
    ipgphone_core::inspect_message(message.into_bytes(), cert)
}

#[allow(dead_code)]
fn finish_decrypt(message: String, cert: String, card: Vec<u8>) -> Result<Vec<u8>, CoreError> {
    ipgphone_core::finish_decrypt(message.into_bytes(), cert, card, vec![]).map(|m| m.plaintext)
}

const DAY: u64 = 24 * 60 * 60;

fn fixture(name: &str, file: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/gnupg/{name}/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn cert(name: &str) -> CertificateInfo {
    parse_certificate(fixture(name, "cert.asc").into_bytes()).unwrap()
}

fn decrypt_with(secret: &str, message: &str) -> Vec<u8> {
    let (key, _) = SignedSecretKey::from_string(secret).unwrap();
    let (message, _) = Message::from_string(message).unwrap();
    let mut message = message.decrypt(&Password::empty(), &key).unwrap();
    message.as_data_vec().unwrap()
}

#[test]
fn describes_gnupg_keys() {
    let rsa = cert("rsa2048");
    assert_eq!(rsa.algorithm, "RSA 2048");
    assert_eq!(rsa.user_ids, ["PGPhone test rsa2048 <rsa2048@example.org>"]);
    assert_eq!(rsa.encryption_algorithm.as_deref(), Some("RSA 2048"));
    assert!(!rsa.revoked && !rsa.expired && rsa.expires.is_none());
    assert_eq!(rsa.subkey_fingerprints.len(), 1);
    assert_eq!(
        rsa.encryption_fingerprint.as_ref(),
        rsa.subkey_fingerprints.first()
    );

    let cv = cert("cv25519");
    assert_eq!(cv.algorithm, "Ed25519");
    assert_eq!(cv.encryption_algorithm.as_deref(), Some("cv25519"));
    assert_eq!(
        cert("nistp384").encryption_algorithm.as_deref(),
        Some("NIST P-384")
    );

    // The fingerprint the message is encrypted to is the encryption key we found.
    let request = inspect_message(
        fixture("cv25519", "message.asc"),
        fixture("cv25519", "cert.asc"),
    )
    .unwrap();
    assert_eq!(Some(request.key_fingerprint), cv.encryption_fingerprint);
}

/// The fingerprints are compared with what `gpg --list-keys` printed when the fixture was made.
#[test]
fn certified_key_matches_gpg_listing() {
    let info = cert("certified");
    let listing = fixture("certified", "fingerprints.txt");
    let expected: Vec<&str> = listing.lines().collect();
    assert_eq!(info.fingerprint, expected[0]);
    assert_eq!(info.subkey_fingerprints, expected[1..]);
    // The newest encryption key is chosen, and the signature from another key breaks nothing.
    assert_eq!(info.encryption_fingerprint.as_deref(), Some(expected[2]));
    let mut ids = info.user_ids.clone();
    ids.sort();
    assert_eq!(
        ids,
        [
            "Andre navn <andre@example.org>",
            "PGPhone test certified <certified@example.org>"
        ]
    );
}

#[test]
fn armored_form_roundtrips_and_binary_is_accepted() {
    let info = cert("certified");
    let again = parse_certificate(info.armored.clone().into_bytes()).unwrap();
    assert_eq!(again, info);

    // Blank lines and surrounding whitespace, as often happens when pasting.
    let padded = format!("\n\n  {}\n\n", fixture("cv25519", "cert.asc"));
    assert_eq!(
        parse_certificate(padded.into_bytes()).unwrap(),
        cert("cv25519")
    );

    // Binary form (without armor).
    let (key, _) =
        pgp::composed::SignedPublicKey::from_string(&fixture("cv25519", "cert.asc")).unwrap();
    let binary = pgp::ser::Serialize::to_bytes(&key).unwrap();
    assert_eq!(parse_certificate(binary).unwrap(), cert("cv25519"));
}

#[test]
fn rejects_private_keys_and_garbage() {
    let err = parse_certificate(fixture("cv25519", "secret.asc").into_bytes()).unwrap_err();
    assert!(
        matches!(
            err,
            CoreError::InvalidInput {
                code: InvalidReason::PrivateKey,
                ..
            }
        ),
        "{err}"
    );
    assert!(parse_certificate(b"not a key".to_vec()).is_err());
    assert!(parse_certificate(fixture("cv25519", "message.asc").into_bytes()).is_err());
    assert!(parse_certificate(vec![]).is_err());
}

#[test]
fn revoked_key_cannot_be_encrypted_to() {
    let info = cert("revoked");
    assert!(info.revoked);
    assert_eq!(info.encryption_fingerprint, None);
    let err = encrypt_message(b"hello".to_vec(), vec![fixture("revoked", "cert.asc")]).unwrap_err();
    assert!(
        matches!(
            err,
            CoreError::UnusableKey {
                code: UnusableReason::Revoked
            }
        ),
        "{err}"
    );

    // One unusable recipient stops the whole encryption.
    let err = encrypt_message(
        b"hello".to_vec(),
        vec![
            fixture("cv25519", "cert.asc"),
            fixture("revoked", "cert.asc"),
        ],
    )
    .unwrap_err();
    assert!(matches!(err, CoreError::UnusableKey { .. }), "{err}");
}

#[test]
fn expiry_follows_the_clock() {
    let data = || fixture("expiring", "cert.asc").into_bytes();
    let fresh = parse_certificate_at(data(), 0).unwrap();
    let created = fresh.created;
    let expires = fresh.expires.expect("the primary key has an expiry time");
    assert!((729 * DAY..=731 * DAY).contains(&(expires - created)));

    let now = parse_certificate_at(data(), created + DAY).unwrap();
    assert!(!now.expired && now.encryption_fingerprint.is_some());

    // After one year the encryption key has expired, but not the primary key.
    let later = parse_certificate_at(data(), created + 400 * DAY).unwrap();
    assert!(!later.expired);
    assert_eq!(later.encryption_fingerprint, None);

    let much_later = parse_certificate_at(data(), created + 800 * DAY).unwrap();
    assert!(much_later.expired);
    assert_eq!(much_later.encryption_fingerprint, None);
}

#[test]
fn encrypts_to_several_recipients() {
    let plain = "Hello to several: æøå 🔐\n";
    let message = encrypt_message(
        plain.as_bytes().to_vec(),
        vec![
            fixture("rsa2048", "cert.asc"),
            fixture("cv25519", "cert.asc"),
            fixture("nistp384", "cert.asc"),
            fixture("certified", "cert.asc"),
        ],
    )
    .unwrap();
    assert!(message.starts_with("-----BEGIN PGP MESSAGE-----"));

    for name in ["rsa2048", "cv25519", "nistp384", "certified"] {
        assert_eq!(
            decrypt_with(&fixture(name, "secret.asc"), &message),
            plain.as_bytes(),
            "{name}"
        );
        // The card flow also finds the right key.
        let request = inspect_message(message.clone(), fixture(name, "cert.asc")).unwrap();
        assert_eq!(
            Some(request.key_fingerprint),
            cert(name).encryption_fingerprint
        );
    }
    // Someone who is not a recipient finds nothing.
    assert!(matches!(
        inspect_message(message, fixture("expiring", "cert.asc")),
        Err(CoreError::NoMatchingRecipient)
    ));
    assert!(encrypt_message(b"x".to_vec(), vec![]).is_err());
}

#[test]
fn subkeys_and_usage() {
    let rsa = cert("rsa2048");
    assert_eq!(
        rsa.primary_usage,
        KeyUsage {
            certify: true,
            ..Default::default()
        }
    );
    assert_eq!(rsa.subkeys.len(), 1);
    let sub = &rsa.subkeys[0];
    assert_eq!(Some(&sub.fingerprint), rsa.encryption_fingerprint.as_ref());
    assert_eq!(sub.algorithm, "RSA 2048");
    assert!(sub.bound && !sub.revoked && !sub.expired && sub.expires.is_none());
    assert!(sub.usage.encrypt && !sub.usage.sign);
    assert!(sub.created >= rsa.created);

    // The encryption key expires after one year, the primary key after two.
    let expiring = parse_certificate_at(fixture("expiring", "cert.asc").into_bytes(), 0).unwrap();
    let sub = &expiring.subkeys[0];
    assert_eq!(sub.algorithm, "cv25519");
    let lifetime = sub.expires.unwrap() - sub.created;
    assert!((364 * DAY..=366 * DAY).contains(&lifetime));
    let later = parse_certificate_at(
        fixture("expiring", "cert.asc").into_bytes(),
        sub.created + 400 * DAY,
    )
    .unwrap();
    assert!(later.subkeys[0].expired);

    let certified = cert("certified");
    assert_eq!(certified.subkeys.len(), 2);
    assert_eq!(
        certified.subkeys.iter().map(|s| s.fingerprint.clone()).collect::<Vec<_>>(),
        certified.subkey_fingerprints
    );
}

#[test]
fn several_keys_in_one_file() {
    // Two consecutive armored blocks, with text around them.
    let two = format!(
        "Here are the keys:\n{}\n{}\nregards",
        fixture("rsa2048", "cert.asc"),
        fixture("cv25519", "cert.asc")
    );
    let keys = parse_certificates(two.clone().into_bytes()).unwrap();
    assert_eq!(
        keys.iter().map(|k| k.fingerprint.clone()).collect::<Vec<_>>(),
        [cert("rsa2048").fingerprint, cert("cv25519").fingerprint]
    );
    // parse_certificate takes the first.
    assert_eq!(parse_certificate(two.into_bytes()).unwrap(), cert("rsa2048"));

    // Binary keyring with three keys.
    let mut ring = Vec::new();
    for name in ["rsa2048", "cv25519", "nistp384"] {
        let (key, _) =
            pgp::composed::SignedPublicKey::from_string(&fixture(name, "cert.asc")).unwrap();
        ring.extend(pgp::ser::Serialize::to_bytes(&key).unwrap());
    }
    assert_eq!(parse_certificates(ring).unwrap().len(), 3);

    // A private block next to a public one is skipped.
    let mixed = format!(
        "{}\n{}",
        fixture("cv25519", "secret.asc"),
        fixture("rsa2048", "cert.asc")
    );
    assert_eq!(parse_certificates(mixed.into_bytes()).unwrap().len(), 1);
    assert!(parse_certificates(b"nothing".to_vec()).is_err());
}
