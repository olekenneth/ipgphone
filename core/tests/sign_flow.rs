//! Two-phase signing against a simulated card, checked by rPGP and GnuPG.
//!
//! `card_sign` does what PSO:COMPUTE DIGITAL SIGNATURE does, with the key material from the
//! fixtures and without rPGP: RSA applies PKCS#1 v1.5 padding to DigestInfo, EdDSA and ECDSA sign
//! the hash and return r‖s.

use std::io::Write;
use std::process::{Command, Stdio};

use pgp::{
    composed::{CleartextSignedMessage, Deserializable, Message, SignedSecretKey},
    types::{KeyDetails, Password, PlainSecretParams, PublicParams},
};
use pgphone_core::*;

fn fixture(name: &str, file: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/gnupg/{name}/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

const SIGNERS: [&str; 5] = [
    "sign-rsa2048",
    "sign-rsa4096",
    "sign-ed25519",
    "sign-nistp256",
    "sign-nistp384",
];

/// What the card answers to PSO:CDS with the key in the signing slot.
fn card_sign(name: &str, key_fingerprint: &str, cds_data: &[u8]) -> Vec<u8> {
    let (secret, _) = SignedSecretKey::from_string(&fixture(name, "secret.asc")).unwrap();
    let hex = |k: &dyn KeyDetails| {
        k.fingerprint()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>()
    };
    let mut out = None;
    let mut sign = |public: &PublicParams, plain: &PlainSecretParams| {
        out = Some(match (public, plain) {
            (PublicParams::RSA(public), PlainSecretParams::RSA(key)) => {
                use rsa::traits::PublicKeyParts;
                let (d, p, q, _u) = key.to_bytes().unwrap();
                let n = public.key.n().clone().get();
                let bits = n.bits_precision();
                let private = rsa::PrivateKey::from_components(
                    n,
                    public.key.e().clone(),
                    rsa::BoxedUint::from_be_slice(&d, bits).unwrap(),
                    vec![
                        rsa::BoxedUint::from_be_slice_vartime(&p),
                        rsa::BoxedUint::from_be_slice_vartime(&q),
                    ],
                )
                .unwrap();
                private
                    .sign(rsa::Pkcs1v15Sign::new_unprefixed(), cds_data)
                    .unwrap()
            }
            (_, PlainSecretParams::EdDSALegacy(pgp::crypto::eddsa_legacy::SecretKey::Ed25519(key))) => {
                use ed25519_dalek::Signer;
                let seed: [u8; 32] = *key.as_bytes();
                ed25519_dalek::SigningKey::from_bytes(&seed)
                    .sign(cds_data)
                    .to_bytes()
                    .to_vec()
            }
            (_, PlainSecretParams::ECDSA(pgp::crypto::ecdsa::SecretKey::P256(key))) => {
                use p256::ecdsa::signature::hazmat::PrehashSigner;
                let sig: p256::ecdsa::Signature = p256::ecdsa::SigningKey::from(key)
                    .sign_prehash(cds_data)
                    .unwrap();
                sig.to_bytes().to_vec()
            }
            (_, PlainSecretParams::ECDSA(pgp::crypto::ecdsa::SecretKey::P384(key))) => {
                use p384::ecdsa::signature::hazmat::PrehashSigner;
                let sig: p384::ecdsa::Signature = p384::ecdsa::SigningKey::from(key)
                    .sign_prehash(cds_data)
                    .unwrap();
                sig.to_bytes().to_vec()
            }
            _ => panic!("the key type is not supported by the simulated card"),
        });
        Ok(())
    };
    if hex(&secret.primary_key) == key_fingerprint {
        secret.primary_key.unlock(&Password::empty(), |p, s| sign(p, s)).unwrap().unwrap();
    } else {
        let sub = secret
            .secret_subkeys
            .iter()
            .find(|sub| hex(&sub.key) == key_fingerprint)
            .expect("the signing key is in the fixture");
        sub.key.unlock(&Password::empty(), |p, s| sign(p, s)).unwrap().unwrap();
    }
    out.unwrap()
}

/// GnuPG with the fixture's private key. `None` when gpg is not available.
struct Gpg {
    home: std::path::PathBuf,
}

impl Gpg {
    fn new(name: &str) -> Option<Self> {
        if Command::new("gpg").arg("--version").output().is_err() {
            eprintln!("gpg not found, skipping the GnuPG check");
            return None;
        }
        let home = std::env::temp_dir().join(format!(
            "pgphone-gpg-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let gpg = Self { home };
        let (ok, _) = gpg.run(&["--import"], fixture(name, "secret.asc").as_bytes());
        assert!(ok, "gpg --import");
        Some(gpg)
    }

    /// Runs gpg with `input` on stdin. Returns whether it succeeded, and the status lines.
    fn run(&self, args: &[&str], input: &[u8]) -> (bool, String) {
        let mut child = Command::new("gpg")
            .arg("--homedir")
            .arg(&self.home)
            .args([
                "--batch",
                "--quiet",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--trust-model",
                "always",
                "--status-fd",
                "2",
            ])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

impl Drop for Gpg {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .arg("--homedir")
            .arg(&self.home)
            .args(["--kill", "all"])
            .status();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn assert_gpg_good(status: &str, signer_fpr: &str, what: &str) {
    assert!(status.contains("[GNUPG:] GOODSIG"), "{what}: {status}");
    assert!(
        status.contains(&format!("[GNUPG:] VALIDSIG {signer_fpr}")),
        "{what}: {status}"
    );
}

/// The spike from the plan: the hash is made in the core, signed outside rPGP and assembled
/// again. rPGP and GnuPG must accept the result for every algorithm.
#[test]
fn signed_and_encrypted_message_for_every_algorithm() {
    for name in SIGNERS {
        let cert = fixture(name, "cert.asc");
        let plain = format!("Signed from iPGPhone with {name}: æøå 🔏\nline two\n");
        let request = prepare_signature(
            plain.as_bytes().to_vec(),
            SignatureKind::Message,
            cert.clone(),
            None,
        )
        .unwrap();
        let info = parse_certificate(cert.clone().into_bytes()).unwrap();
        assert_eq!(Some(&request.key_fingerprint), info.signing_fingerprint.as_ref(), "{name}");

        let card = card_sign(name, &request.key_fingerprint, &request.cds_data);
        let message = finish_signed_message(
            plain.as_bytes().to_vec(),
            String::new(),
            cert.clone(),
            request.clone(),
            card.clone(),
            vec![cert.clone()],
            true,
        )
        .unwrap();
        let message = String::from_utf8(message).unwrap();
        assert!(message.starts_with("-----BEGIN PGP MESSAGE-----"), "{name}");

        // rPGP: decrypt with the private key and verify against the public one.
        let (secret, _) = SignedSecretKey::from_string(&fixture(name, "secret.asc")).unwrap();
        let (parsed, _) = Message::from_string(&message).unwrap();
        let mut decrypted = parsed.decrypt(&Password::empty(), &secret).unwrap();
        if decrypted.is_compressed() {
            decrypted = decrypted.decompress().unwrap();
        }
        assert_eq!(decrypted.as_data_vec().unwrap(), plain.as_bytes(), "{name}");
        let public = secret.to_public_key();
        let verified = public
            .public_subkeys
            .iter()
            .any(|sub| decrypted.verify(&sub.key).is_ok())
            || decrypted.verify(&public.primary_key).is_ok();
        assert!(verified, "{name}: rPGP did not accept the signature");

        // GnuPG.
        if let Some(gpg) = Gpg::new(name) {
            let (ok, status) = gpg.run(&["--decrypt"], message.as_bytes());
            assert!(ok, "{name}: {status}");
            assert_gpg_good(&status, &request.key_fingerprint, name);
        }

        // Text altered after preparation is rejected before anything is assembled.
        let err = finish_signed_message(
            b"something else".to_vec(),
            String::new(),
            cert.clone(),
            request.clone(),
            card.clone(),
            vec![cert.clone()],
            true,
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput { .. }), "{name}: {err}");

        // A signature that does not match is rejected.
        let mut bad = card.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(
            finish_signed_message(
                plain.as_bytes().to_vec(),
                String::new(),
                cert.clone(),
                request,
                bad,
                vec![],
                true
            )
            .is_err(),
            "{name}"
        );
    }
}

#[test]
fn signed_only_and_cleartext() {
    for name in ["sign-rsa2048", "sign-ed25519", "sign-nistp384"] {
        let cert = fixture(name, "cert.asc");
        let text = "Cleartext with æøå\n- line starting with a dash\nFrom here\n";

        // Signed only, binary.
        let request = prepare_signature(
            text.as_bytes().to_vec(),
            SignatureKind::Message,
            cert.clone(),
            None,
        )
        .unwrap();
        let card = card_sign(name, &request.key_fingerprint, &request.cds_data);
        let binary = finish_signed_message(
            text.as_bytes().to_vec(),
            "note.txt".into(),
            cert.clone(),
            request.clone(),
            card,
            vec![],
            false,
        )
        .unwrap();
        assert_ne!(binary.first(), Some(&b'-'), "{name}: should be binary");
        let read = verify_signed_message(binary.clone(), vec![cert.clone()]).unwrap();
        assert_eq!(read.plaintext, text.as_bytes(), "{name}");
        assert_eq!(read.file_name.as_deref(), Some("note.txt"), "{name}");
        assert!(matches!(read.signature, SignatureStatus::Valid { ref key_fingerprint, .. } if key_fingerprint == &request.key_fingerprint), "{name}: {:?}", read.signature);
        if let Some(gpg) = Gpg::new(name) {
            let (ok, status) = gpg.run(&["--decrypt"], &binary);
            assert!(ok, "{name}: {status}");
            assert_gpg_good(&status, &request.key_fingerprint, name);
            assert!(status.contains("PLAINTEXT 62"), "{name}: binary literal data packet: {status}");
        }

        // Cleartext signature.
        let request = prepare_signature(
            text.as_bytes().to_vec(),
            SignatureKind::Cleartext,
            cert.clone(),
            None,
        )
        .unwrap();
        let card = card_sign(name, &request.key_fingerprint, &request.cds_data);
        let signed =
            finish_cleartext_signature(text.into(), cert.clone(), request.clone(), card.clone())
                .unwrap();
        assert!(signed.starts_with("-----BEGIN PGP SIGNED MESSAGE-----"), "{name}");
        let verified = verify_cleartext(signed.clone(), vec![cert.clone()]).unwrap();
        assert!(matches!(verified.signature, SignatureStatus::Valid { .. }), "{name}: {:?}", verified.signature);
        let (parsed, _) = CleartextSignedMessage::from_string(&signed).unwrap();
        let public = SignedSecretKey::from_string(&fixture(name, "secret.asc"))
            .unwrap()
            .0
            .to_public_key();
        assert!(
            parsed.verify(&public.primary_key).is_ok()
                || public.public_subkeys.iter().any(|s| parsed.verify(&s.key).is_ok()),
            "{name}"
        );
        if let Some(gpg) = Gpg::new(name) {
            let (ok, status) = gpg.run(&["--verify"], signed.as_bytes());
            assert!(ok, "{name}: {status}");
            assert_gpg_good(&status, &request.key_fingerprint, name);
        }
        // The cleartext request cannot be used for a message, and vice versa.
        assert!(finish_signed_message(
            text.as_bytes().to_vec(),
            String::new(),
            cert.clone(),
            request,
            card,
            vec![],
            true
        )
        .is_err());
    }
}

#[test]
fn signing_key_selection() {
    // sign-ed25519 has a separate signing subkey; the primary key can only certify.
    let info = parse_certificate(fixture("sign-ed25519", "cert.asc").into_bytes()).unwrap();
    let fprs: Vec<String> = fixture("sign-ed25519", "fingerprints.txt")
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(info.signing_fingerprint.as_deref(), Some(fprs[1].as_str()));
    let sign_sub = info.subkeys.iter().find(|s| s.usage.sign).unwrap();
    assert_eq!(sign_sub.fingerprint, fprs[1]);

    let cert = fixture("sign-ed25519", "cert.asc");
    // The card's signing slot names the subkey: it is used.
    let request = prepare_signature(
        b"x".to_vec(),
        SignatureKind::Message,
        cert.clone(),
        Some(fprs[1].to_lowercase()),
    )
    .unwrap();
    assert_eq!(request.key_fingerprint, fprs[1]);
    assert_eq!(request.algorithm, SignAlgorithm::Ed25519);
    assert_eq!(request.cds_data.len(), 32);
    // The primary key cannot sign, and an unknown key does not exist.
    for wanted in [fprs[0].clone(), "AB".repeat(20)] {
        let err = prepare_signature(
            b"x".to_vec(),
            SignatureKind::Message,
            cert.clone(),
            Some(wanted),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                CoreError::UnusableKey {
                    code: UnusableReason::NoSigningKey
                }
            ),
            "{err}"
        );
    }
    // Keys without a signing key (the old fixtures only have certification and encryption).
    let err = prepare_signature(
        b"x".to_vec(),
        SignatureKind::Message,
        fixture("cv25519", "cert.asc"),
        None,
    )
    .unwrap_err();
    assert!(matches!(err, CoreError::UnusableKey { .. }), "{err}");

    // RSA gets DigestInfo for SHA-256, P-384 raw SHA-384.
    let rsa = prepare_signature(
        b"x".to_vec(),
        SignatureKind::Message,
        fixture("sign-rsa2048", "cert.asc"),
        None,
    )
    .unwrap();
    assert_eq!(rsa.algorithm, SignAlgorithm::Rsa);
    assert_eq!(rsa.cds_data.len(), 19 + 32);
    assert_eq!(rsa.cds_data[..2], [0x30, 0x31]);
    let p384 = prepare_signature(
        b"x".to_vec(),
        SignatureKind::Message,
        fixture("sign-nistp384", "cert.asc"),
        None,
    )
    .unwrap();
    assert_eq!(p384.algorithm, SignAlgorithm::EcdsaNistP384);
    assert_eq!(p384.cds_data.len(), 48);
}

/// The signing flow the app follows, over APDUs against a simulated card: SELECT, VERIFY 81 and
/// PSO:CDS. The card parses the APDUs itself and only signs after the correct PIN in mode 81.
#[test]
fn apdu_flow_against_simulated_card() {
    const PIN: &[u8] = b"123456";
    for name in ["sign-rsa2048", "sign-ed25519", "sign-nistp256"] {
        let cert = fixture(name, "cert.asc");
        let text = b"via the card".to_vec();
        let request =
            prepare_signature(text.clone(), SignatureKind::Message, cert.clone(), None).unwrap();

        let mut verified_81 = false;
        let mut transmit = |apdu: &[u8]| -> Vec<u8> {
            let data = if apdu.len() > 5 { &apdu[5..5 + usize::from(apdu[4])] } else { &[][..] };
            match (apdu[1], apdu[2], apdu[3]) {
                (0xA4, 0x04, 0x00) => vec![0x90, 0x00],
                (0x20, 0x00, 0x81) => {
                    verified_81 = data == PIN;
                    if verified_81 { vec![0x90, 0x00] } else { vec![0x69, 0x82] }
                }
                // A PIN in mode 82 does not grant the right to sign.
                (0x20, 0x00, 0x82) => vec![0x90, 0x00],
                (0x2A, 0x9E, 0x9A) if !verified_81 => vec![0x69, 0x82],
                (0x2A, 0x9E, 0x9A) => {
                    let mut out = card_sign(name, &request.key_fingerprint, data);
                    out.extend_from_slice(&[0x90, 0x00]);
                    out
                }
                _ => vec![0x6D, 0x00],
            }
        };
        let ok = |raw: Vec<u8>| {
            let r = parse_response(raw).unwrap();
            assert_eq!(r.status, CardStatus::Ok, "{name}");
            r.data
        };
        ok(transmit(&select_openpgp_apdu()));
        // Without VERIFY 81 the card refuses to sign.
        let refused = parse_response(transmit(&compute_signature_apdu(request.cds_data.clone()).unwrap())).unwrap();
        assert_eq!(refused.status, CardStatus::SecurityStatusNotSatisfied, "{name}");
        ok(transmit(&verify_pw1_sign_apdu_for_card(PIN.to_vec(), vec![]).unwrap()));
        let signature = ok(transmit(&compute_signature_apdu(request.cds_data.clone()).unwrap()));

        let signed = finish_signed_message(
            text.clone(),
            String::new(),
            cert.clone(),
            request,
            signature,
            vec![cert.clone()],
            true,
        )
        .unwrap();
        assert!(signed.starts_with(b"-----BEGIN PGP MESSAGE-----"), "{name}");
    }
}
