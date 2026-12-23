//! Signature validity beyond the maths checking out: revoked and expired subkeys, signatures
//! dated in the future, and signing subkeys without a back signature.

use pgp::{
    composed::{
        ArmorOptions, Deserializable, DetachedSignature, SignedPublicKey, SignedPublicSubKey,
        SignedSecretKey,
    },
    crypto::hash::HashAlgorithm,
    packet::KeyFlags,
    ser::Serialize,
    types::{KeyDetails, Password},
};
use ipgphone_core::*;

fn fixture(name: &str, file: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/gnupg/{name}/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn lifecycle(file: &str, cert: &str) -> SignatureStatus {
    verify_cleartext(
        fixture("sign-lifecycle", file),
        vec![fixture("sign-lifecycle", cert)],
    )
    .unwrap()
    .signature
}

fn primary_fingerprint() -> String {
    fixture("sign-lifecycle", "fingerprints.txt")
        .lines()
        .next()
        .unwrap()
        .to_string()
}

#[test]
fn signature_made_before_subkey_expired_is_valid() {
    match lifecycle("old-sig-expired-subkey.asc", "cert.asc") {
        SignatureStatus::Valid { signer_fingerprint, .. } => {
            assert_eq!(signer_fingerprint, primary_fingerprint())
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn signature_from_revoked_subkey_is_not_valid() {
    // Control: before the revocation it is valid.
    assert!(matches!(
        lifecycle("revoked-subkey.asc", "cert-before-revoke.asc"),
        SignatureStatus::Valid { .. }
    ));
    match lifecycle("revoked-subkey.asc", "cert.asc") {
        SignatureStatus::Invalid { signer_fingerprint, .. } => {
            assert_eq!(signer_fingerprint, Some(primary_fingerprint()))
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn signature_dated_in_the_future_is_not_valid() {
    assert!(matches!(
        lifecycle("future.asc", "cert-before-revoke.asc"),
        SignatureStatus::Invalid { .. }
    ));
}

/// Mallory binds Bob's public signing subkey to their own primary key, with the signing flag but
/// without Bob's back signature. Bob's signatures must not be attributed to Mallory.
#[test]
fn signing_subkey_without_back_signature_is_ignored() {
    let (bob, _) = SignedPublicKey::from_string(&fixture("sign-ed25519", "cert.asc")).unwrap();
    let bob_signing = bob
        .public_subkeys
        .iter()
        .find(|sub| matches!(sub.key.public_params(), pgp::types::PublicParams::EdDSALegacy(_)))
        .expect("Bob has an Ed25519 signing subkey")
        .key
        .clone();

    let (mallory_secret, _) =
        SignedSecretKey::from_string(&fixture("sign-nistp256", "secret.asc")).unwrap();
    let (mut mallory, _) =
        SignedPublicKey::from_string(&fixture("sign-nistp256", "cert.asc")).unwrap();
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let binding = bob_signing
        .sign(
            &mut rand::rng(),
            &mallory_secret.primary_key,
            &mallory.primary_key,
            &Password::empty(),
            flags,
            None,
        )
        .unwrap();
    mallory
        .public_subkeys
        .push(SignedPublicSubKey::new(bob_signing, vec![binding]));
    let mallory_armored = mallory.to_armored_string(ArmorOptions::default()).unwrap();
    let mallory_fpr = format!("{:X}", mallory.primary_key.fingerprint());
    let bob_fpr = format!("{:X}", bob.primary_key.fingerprint());

    let signed = fixture("sign-ed25519", "clearsigned.asc");
    // Only Mallory's key is stored: the signature is from an unknown key, not from Mallory.
    let only_mallory = verify_cleartext(signed.clone(), vec![mallory_armored.clone()]).unwrap();
    assert!(
        matches!(only_mallory.signature, SignatureStatus::UnknownSigner { .. }),
        "{:?}",
        only_mallory.signature
    );
    // Both stored, Mallory first: the signature is attributed to Bob.
    let both = verify_cleartext(signed, vec![mallory_armored, fixture("sign-ed25519", "cert.asc")])
        .unwrap();
    match both.signature {
        SignatureStatus::Valid { signer_fingerprint, .. } => {
            assert_eq!(signer_fingerprint, bob_fpr);
            assert_ne!(signer_fingerprint, mallory_fpr);
        }
        other => panic!("{other:?}"),
    }
}

/// With MD5 and SHA-1 two messages can be made to share one signature, so they are not valid.
#[test]
fn weak_hashes_are_not_valid() {
    let cert = fixture("sign-weak", "cert.asc");
    for (hash, ok) in [("SHA256", true), ("SHA1", false), ("MD5", false)] {
        let clear = verify_cleartext(
            fixture("sign-weak", &format!("clearsigned-{hash}.asc")),
            vec![cert.clone()],
        )
        .unwrap();
        let signed = verify_signed_message(
            fixture("sign-weak", &format!("signed-{hash}.asc")).into_bytes(),
            vec![cert.clone()],
        )
        .unwrap();
        let again =
            verify_detached(signed.plaintext, signed.signatures, vec![cert.clone()]).unwrap();
        for status in [clear.signature, signed.signature, again] {
            match status {
                SignatureStatus::Valid { .. } => assert!(ok, "{hash}"),
                SignatureStatus::Invalid { .. } => assert!(!ok, "{hash}"),
                other => panic!("{hash}: {other:?}"),
            }
        }
    }
}

/// A detached signature over `data` made with the primary key of a fixture, as bytes.
fn primary_signature(name: &str, data: &[u8]) -> Vec<u8> {
    let (secret, _) = SignedSecretKey::from_string(&fixture(name, "secret.asc")).unwrap();
    let signature = DetachedSignature::sign_binary_data(
        &mut rand::rng(),
        &secret.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha256,
        data,
    )
    .unwrap();
    let mut out = Vec::new();
    signature.to_writer(&mut out).unwrap();
    out
}

/// The primary key of this fixture is flagged for certifying only; signing is the subkey's job.
/// A message signature from the primary key is therefore not valid, as for a subkey without
/// the signing flag.
#[test]
fn primary_key_without_the_signing_flag_is_not_valid() {
    let data = b"signed with a key that may only certify";
    let signature = primary_signature("sign-ed25519", data);
    let status =
        verify_detached(data.to_vec(), signature, vec![fixture("sign-ed25519", "cert.asc")])
            .unwrap();
    assert!(matches!(status, SignatureStatus::Invalid { .. }), "{status:?}");

    // Control: a primary key that is flagged for signing.
    let signature = primary_signature("sign-rsa2048", data);
    let status =
        verify_detached(data.to_vec(), signature, vec![fixture("sign-rsa2048", "cert.asc")])
            .unwrap();
    assert!(matches!(status, SignatureStatus::Valid { .. }), "{status:?}");
}

/// Only the first signatures of a message are judged, so a message with thousands of signature
/// packets cannot keep the app busy. A signature beyond the limit is ignored, never accepted.
#[test]
fn signatures_beyond_the_limit_are_ignored() {
    let data = b"many signatures".to_vec();
    let known = vec![fixture("sign-rsa2048", "cert.asc")];
    let valid = primary_signature("sign-rsa2048", &data);
    let unknown = primary_signature("sign-nistp256", &data);

    let mut valid_first = valid.clone();
    let mut valid_last = Vec::new();
    for _ in 0..16 {
        valid_first.extend_from_slice(&unknown);
        valid_last.extend_from_slice(&unknown);
    }
    valid_last.extend_from_slice(&valid);

    let status = verify_detached(data.clone(), valid_first, known.clone()).unwrap();
    assert!(matches!(status, SignatureStatus::Valid { .. }), "{status:?}");
    let status = verify_detached(data, valid_last, known).unwrap();
    assert!(matches!(status, SignatureStatus::UnknownSigner { .. }), "{status:?}");
}
