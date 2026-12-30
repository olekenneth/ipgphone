//! Verification of signatures made by GnuPG, binary messages, file names and the size limit.

use ipgphone_core::*;

fn fixture(name: &str, file: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/gnupg/{name}/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn fingerprints(name: &str) -> Vec<String> {
    fixture(name, "fingerprints.txt")
        .lines()
        .map(String::from)
        .collect()
}

/// The card response for an RSA message: "algorithm || session key || checksum" from the
/// session key GnuPG reported.
fn rsa_card_response(session_key: &str) -> Vec<u8> {
    let (alg, hex) = session_key.trim().split_once(':').unwrap();
    let key: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let sum = key.iter().fold(0u16, |acc, b| acc.wrapping_add(u16::from(*b)));
    let mut out = vec![alg.parse::<u8>().unwrap()];
    out.extend_from_slice(&key);
    out.extend_from_slice(&sum.to_be_bytes());
    out
}

fn decrypt(file: &str, session: &str, known: Vec<String>) -> DecryptedMessage {
    let message = fixture("sign-rsa2048", file).into_bytes();
    let cert = fixture("sign-rsa2048", "cert.asc");
    let response = rsa_card_response(&fixture("sign-rsa2048", session));
    finish_decrypt(message, cert, response, known).unwrap()
}

#[test]
fn signed_by_self_is_valid() {
    let cert = fixture("sign-rsa2048", "cert.asc");
    let fpr = fingerprints("sign-rsa2048")[0].clone();
    let result = decrypt("signed.asc", "session_key.txt", vec![cert]);
    assert_eq!(result.plaintext, fixture("sign-rsa2048", "plain.txt").as_bytes());
    match &result.signature {
        SignatureStatus::Valid {
            signer_fingerprint,
            key_fingerprint,
            created,
        } => {
            assert_eq!(signer_fingerprint, &fpr);
            assert_eq!(key_fingerprint, &fpr);
            assert!(*created > 1_700_000_000);
        }
        other => panic!("{other:?}"),
    }
    // GnuPG puts the file name in the literal data packet.
    assert_eq!(result.file_name.as_deref(), Some("plain.txt"));
    assert!(!result.signatures.is_empty());
}

#[test]
fn unknown_signer_then_verified_after_import() {
    // Signed by sign-ed25519 (subkey), encrypted to sign-rsa2048.
    let own = fixture("sign-rsa2048", "cert.asc");
    let result = decrypt("other-signed.asc", "other-session_key.txt", vec![own.clone()]);
    let ed = fingerprints("sign-ed25519");
    let SignatureStatus::UnknownSigner { issuer } = &result.signature else {
        panic!("{:?}", result.signature);
    };
    // The issuer is the signing subkey. The keyserver finds the whole key from it.
    assert_eq!(issuer, &ed[1]);

    // The signer's key is fetched, and the signature is verified again without the card.
    let status = verify_detached(
        result.plaintext.clone(),
        result.signatures.clone(),
        vec![own.clone(), fixture("sign-ed25519", "cert.asc")],
    )
    .unwrap();
    assert_eq!(
        status,
        SignatureStatus::Valid {
            signer_fingerprint: ed[0].clone(),
            key_fingerprint: ed[1].clone(),
            created: match status {
                SignatureStatus::Valid { created, .. } => created,
                _ => 0,
            },
        }
    );

    // Altered plaintext gives an invalid signature.
    let mut changed = result.plaintext.clone();
    changed[0] ^= 0x20;
    let status = verify_detached(
        changed,
        result.signatures,
        vec![fixture("sign-ed25519", "cert.asc")],
    )
    .unwrap();
    assert!(
        matches!(status, SignatureStatus::Invalid { signer_fingerprint: Some(ref f), .. } if f == &ed[0]),
        "{status:?}"
    );
}

#[test]
fn unsigned_message_has_no_signature() {
    let result = finish_decrypt(
        fixture("rsa2048", "message.asc").into_bytes(),
        fixture("rsa2048", "cert.asc"),
        rsa_card_response(&fixture("rsa2048", "session_key.txt")),
        vec![fixture("rsa2048", "cert.asc")],
    )
    .unwrap();
    assert_eq!(result.signature, SignatureStatus::NotSigned);
    assert!(result.signatures.is_empty());
    assert_eq!(
        verify_detached(result.plaintext, vec![], vec![]).unwrap(),
        SignatureStatus::NotSigned
    );
}

#[test]
fn cleartext_from_gnupg_for_every_algorithm() {
    for name in [
        "sign-rsa2048",
        "sign-rsa4096",
        "sign-ed25519",
        "sign-nistp256",
        "sign-nistp384",
    ] {
        let fpr = fingerprints(name);
        let signed = format!("Hi!\n\n{}\nRegards", fixture(name, "clearsigned.asc"));
        let result = verify_cleartext(signed.clone(), vec![fixture(name, "cert.asc")]).unwrap();
        assert_eq!(
            result.text.replace("\r\n", "\n").trim_end(),
            fixture(name, "plain.txt").trim_end(),
            "{name}"
        );
        match &result.signature {
            SignatureStatus::Valid {
                signer_fingerprint, ..
            } => assert_eq!(signer_fingerprint, &fpr[0], "{name}"),
            other => panic!("{name}: {other:?}"),
        }
        // Without the key the signer is unknown.
        let unknown = verify_cleartext(signed.clone(), vec![]).unwrap();
        assert!(
            matches!(unknown.signature, SignatureStatus::UnknownSigner { .. }),
            "{name}"
        );
        // Altered text is invalid. ("linje to" is a line in the fixture.)
        let tampered = signed.replacen("linje to", "linje 2", 1);
        let bad = verify_cleartext(tampered, vec![fixture(name, "cert.asc")]).unwrap();
        assert!(
            matches!(bad.signature, SignatureStatus::Invalid { .. }),
            "{name}: {:?}",
            bad.signature
        );
        // The same signature verified again from the packets.
        let again = verify_detached(
            result.text.into_bytes(),
            result.signatures,
            vec![fixture(name, "cert.asc")],
        )
        .unwrap();
        assert!(matches!(again, SignatureStatus::Valid { .. }), "{name}: {again:?}");
    }
    assert!(verify_cleartext("no signature".into(), vec![]).is_err());
}

#[test]
fn binary_messages_and_file_names() {
    let cert = fixture("cv25519", "cert.asc");
    let data: Vec<u8> = (0..=255u8).cycle().take(5000).collect();
    let binary = encrypt_data(data.clone(), "../secret/photo.jpg".into(), vec![cert.clone()], false)
        .unwrap();
    assert_ne!(binary.first(), Some(&b'-'));
    // inspect_message accepts a binary message.
    let request = inspect_message(binary.clone(), cert.clone()).unwrap();
    let info = parse_certificate(cert.clone().into_bytes()).unwrap();
    assert_eq!(Some(request.key_fingerprint), info.encryption_fingerprint);

    // Armored with a file name.
    let armored = encrypt_data(b"text".to_vec(), "note.txt".into(), vec![cert.clone()], true)
        .unwrap();
    assert!(armored.starts_with(b"-----BEGIN PGP MESSAGE-----"));
    assert!(inspect_message(armored, cert.clone()).is_ok());

    // Signed, not encrypted (GnuPG): read without a card, the file name is sanitised.
    let signed = std::fs::read(format!(
        "{}/tests/fixtures/gnupg/sign-rsa2048/signed-only-name.gpg",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let result = verify_signed_message(signed, vec![fixture("sign-rsa2048", "cert.asc")]).unwrap();
    assert_eq!(result.plaintext, b"innhold");
    assert_eq!(result.file_name.as_deref(), Some("passwd"));
    assert!(matches!(result.signature, SignatureStatus::Valid { .. }));

    // Over 50 MB is rejected before anything is encrypted.
    let err = encrypt_data(vec![0; 50 * 1024 * 1024 + 1], String::new(), vec![cert.clone()], false)
        .unwrap_err();
    assert!(matches!(err, CoreError::TooLarge { .. }), "{err}");
    let err = inspect_message(vec![0; 80 * 1024 * 1024], cert).unwrap_err();
    assert!(matches!(err, CoreError::TooLarge { .. }), "{err}");
}
