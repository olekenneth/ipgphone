//! A new key with the private keys outside the core, as the Secure Enclave holds them.
//!
//! `Enclave` does what the Secure Enclave does with two P-256 keys: returns the public points,
//! signs a precomputed SHA-256 hash (r‖s) and computes the shared secret for ECDH.
//! The core never sees the private keys.

use std::io::Write;
use std::process::{Command, Stdio};

use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::elliptic_curve::Generate;
use ipgphone_core::*;

struct Enclave {
    signing: p256::SecretKey,
    encryption: p256::SecretKey,
}

impl Enclave {
    fn new() -> Self {
        Self {
            signing: p256::SecretKey::generate_from_rng(&mut rand::rng()),
            encryption: p256::SecretKey::generate_from_rng(&mut rand::rng()),
        }
    }

    fn point(key: &p256::SecretKey) -> Vec<u8> {
        use p256::elliptic_curve::sec1::ToSec1Point;
        key.public_key().to_sec1_point(false).as_bytes().to_vec()
    }

    fn signing_point(&self) -> Vec<u8> {
        Self::point(&self.signing)
    }

    fn encryption_point(&self) -> Vec<u8> {
        Self::point(&self.encryption)
    }

    fn sign(&self, digest: &[u8]) -> Vec<u8> {
        assert_eq!(digest.len(), 32, "the Secure Enclave signs a SHA-256 hash");
        let signature: p256::ecdsa::Signature = p256::ecdsa::SigningKey::from(&self.signing)
            .sign_prehash(digest)
            .unwrap();
        signature.to_bytes().to_vec()
    }

    fn ecdh(&self, point: &[u8]) -> Vec<u8> {
        let public = p256::PublicKey::from_sec1_bytes(point).unwrap();
        p256::ecdh::diffie_hellman(self.encryption.to_nonzero_scalar(), public.as_affine())
            .raw_secret_bytes()
            .to_vec()
    }

    fn create(&self, user_id: &str) -> CertificateInfo {
        let request = prepare_device_key(
            user_id.into(),
            self.signing_point(),
            self.encryption_point(),
        )
        .unwrap();
        finish_device_key(
            request.clone(),
            self.sign(&request.user_id_digest),
            self.sign(&request.binding_digest),
        )
        .unwrap()
    }
}

const USER: &str = "Kari Nordmann <kari@example.org>";

#[test]
fn new_key_has_signing_primary_and_encryption_subkey() {
    let enclave = Enclave::new();
    let request =
        prepare_device_key(USER.into(), enclave.signing_point(), enclave.encryption_point())
            .unwrap();
    assert_eq!(request.user_id_digest.len(), 32);
    assert_eq!(request.binding_digest.len(), 32);
    assert_ne!(request.user_id_digest, request.binding_digest);

    let info = finish_device_key(
        request.clone(),
        enclave.sign(&request.user_id_digest),
        enclave.sign(&request.binding_digest),
    )
    .unwrap();
    assert_eq!(info.fingerprint, request.fingerprint);
    assert_eq!(info.user_ids, vec![USER.to_string()]);
    assert_eq!(info.algorithm, "NIST P-256");
    assert_eq!(info.created, request.created);
    assert_eq!(info.expires, None);
    assert!(!info.revoked && !info.expired);
    assert!(info.primary_usage.certify && info.primary_usage.sign);
    assert!(!info.primary_usage.encrypt);
    assert_eq!(info.signing_fingerprint.as_deref(), Some(request.fingerprint.as_str()));
    assert_eq!(
        info.encryption_fingerprint.as_deref(),
        Some(request.encryption_fingerprint.as_str())
    );
    assert_eq!(info.encryption_algorithm.as_deref(), Some("NIST P-256"));
    assert_eq!(info.subkeys.len(), 1);
    let sub = &info.subkeys[0];
    assert!(sub.bound && sub.usage.encrypt && !sub.usage.sign);

    // The stored (armored) certificate gives the same key when read again.
    let again = parse_certificate(info.armored.clone().into_bytes()).unwrap();
    assert_eq!(again.fingerprint, info.fingerprint);
    assert_eq!(again.armored, info.armored);
}

#[test]
fn same_input_gives_same_request() {
    let enclave = Enclave::new();
    let make = || {
        prepare_device_key_at(
            USER.into(),
            enclave.signing_point(),
            enclave.encryption_point(),
            1_800_000_000,
        )
        .unwrap()
    };
    assert_eq!(make(), make());
    assert_eq!(make().created, 1_800_000_000);
}

#[test]
fn encrypt_to_new_key_and_decrypt_with_shared_secret() {
    let enclave = Enclave::new();
    let info = enclave.create(USER);
    let message = encrypt_message(b"to the enclave".to_vec(), vec![info.armored.clone()]).unwrap();

    let request = inspect_message(message.clone().into_bytes(), info.armored.clone()).unwrap();
    assert_eq!(request.algorithm, DecryptAlgorithm::EcdhNistP256);
    assert_eq!(Some(&request.key_fingerprint), info.encryption_fingerprint.as_ref());
    assert_eq!(request.ephemeral_point.len(), 65);
    assert_eq!(request.ephemeral_point[0], 0x04);
    // The card would get the same point wrapped in A6 { 7F49 { 86 } }.
    assert!(request.decipher_data.ends_with(&request.ephemeral_point));

    let shared = enclave.ecdh(&request.ephemeral_point);
    assert_eq!(shared.len(), 32);
    let decrypted =
        finish_decrypt(message.clone().into_bytes(), info.armored.clone(), shared, vec![])
            .unwrap();
    assert_eq!(decrypted.plaintext, b"to the enclave");

    // A wrong secret gives an error, not garbage.
    let wrong = Enclave::new().ecdh(&request.ephemeral_point);
    assert!(matches!(
        finish_decrypt(message.into_bytes(), info.armored, wrong, vec![]),
        Err(CoreError::DecryptionFailed { .. })
    ));
}

#[test]
fn rsa_request_has_no_ephemeral_point() {
    let path = |file: &str| {
        format!("{}/tests/fixtures/gnupg/rsa2048/{file}", env!("CARGO_MANIFEST_DIR"))
    };
    let request = inspect_message(
        std::fs::read(path("message.asc")).unwrap(),
        std::fs::read_to_string(path("cert.asc")).unwrap(),
    )
    .unwrap();
    assert!(request.ephemeral_point.is_empty());
}

#[test]
fn sign_with_new_key() {
    let enclave = Enclave::new();
    let info = enclave.create(USER);
    let data = b"signed by the enclave".to_vec();

    // Signed and encrypted to itself.
    let request =
        prepare_signature(data.clone(), SignatureKind::Message, info.armored.clone(), None)
            .unwrap();
    assert_eq!(request.algorithm, SignAlgorithm::EcdsaNistP256);
    assert_eq!(request.key_fingerprint, info.fingerprint);
    let message = finish_signed_message(
        data.clone(),
        String::new(),
        info.armored.clone(),
        request.clone(),
        enclave.sign(&request.cds_data),
        vec![info.armored.clone()],
        true,
    )
    .unwrap();
    let decryption = inspect_message(message.clone(), info.armored.clone()).unwrap();
    let decrypted = finish_decrypt(
        message,
        info.armored.clone(),
        enclave.ecdh(&decryption.ephemeral_point),
        vec![info.armored.clone()],
    )
    .unwrap();
    assert_eq!(decrypted.plaintext, data);
    assert!(matches!(
        decrypted.signature,
        SignatureStatus::Valid { ref signer_fingerprint, .. } if *signer_fingerprint == info.fingerprint
    ));

    // Cleartext signature.
    let text = "Hello\nfrom the enclave\n".to_string();
    let request = prepare_signature(
        text.clone().into_bytes(),
        SignatureKind::Cleartext,
        info.armored.clone(),
        None,
    )
    .unwrap();
    let signed = finish_cleartext_signature(
        text,
        info.armored.clone(),
        request.clone(),
        enclave.sign(&request.cds_data),
    )
    .unwrap();
    let verified = verify_cleartext(signed.clone(), vec![info.armored.clone()]).unwrap();
    assert!(matches!(verified.signature, SignatureStatus::Valid { .. }));

    // Another enclave cannot sign for the key.
    let other = Enclave::new();
    assert!(finish_cleartext_signature(
        "Hello\nfrom the enclave\n".into(),
        info.armored,
        request.clone(),
        other.sign(&request.cds_data),
    )
    .is_err());
}

#[test]
fn bad_input_is_rejected() {
    let enclave = Enclave::new();
    let (sign, encrypt) = (enclave.signing_point(), enclave.encryption_point());
    let prepare = |user: &str, a: &[u8], b: &[u8]| {
        prepare_device_key(user.into(), a.to_vec(), b.to_vec())
    };

    for user in ["", "   ", " Kari", "Kari\nNordmann", &"x".repeat(256)] {
        assert!(prepare(user, &sign, &encrypt).is_err(), "{user:?}");
    }
    // The same key for both, a compressed point, wrong length and a point off the curve.
    assert!(prepare(USER, &sign, &sign).is_err());
    let mut compressed = sign[..33].to_vec();
    compressed[0] = 0x02;
    assert!(prepare(USER, &compressed, &encrypt).is_err());
    assert!(prepare(USER, &sign[..64], &encrypt).is_err());
    let mut off_curve = sign.clone();
    off_curve[64] ^= 1;
    assert!(prepare(USER, &off_curve, &encrypt).is_err());

    let request = prepare(USER, &sign, &encrypt).unwrap();
    let user_sig = enclave.sign(&request.user_id_digest);
    let binding_sig = enclave.sign(&request.binding_digest);
    let finish = |request: &DeviceKeyRequest, a: &[u8], b: &[u8]| {
        finish_device_key(request.clone(), a.to_vec(), b.to_vec())
    };
    assert!(finish(&request, &user_sig, &binding_sig).is_ok());

    // Swapped signatures, wrong length, and signatures from another key.
    assert!(finish(&request, &binding_sig, &user_sig).is_err());
    assert!(finish(&request, &user_sig[..63], &binding_sig).is_err());
    let other = Enclave::new();
    assert!(finish(&request, &other.sign(&request.user_id_digest), &binding_sig).is_err());
    assert!(finish(&request, &user_sig, &other.sign(&request.binding_digest)).is_err());

    // A request altered after it was created.
    let mut renamed = request.clone();
    renamed.user_id = "Ola Nordmann <ola@example.org>".into();
    assert!(finish(&renamed, &user_sig, &binding_sig).is_err());
    let mut later = request.clone();
    later.created += 1;
    assert!(finish(&later, &user_sig, &binding_sig).is_err());
    let mut swapped = request.clone();
    swapped.encryption_point = other.encryption_point();
    assert!(finish(&swapped, &user_sig, &binding_sig).is_err());
}

/// GnuPG in its own empty home directory. `None` when gpg is not available.
struct Gpg {
    home: std::path::PathBuf,
}

impl Gpg {
    fn new(name: &str) -> Option<Self> {
        if Command::new("gpg").arg("--version").output().is_err() {
            eprintln!("gpg not found, skipping the GnuPG check");
            return None;
        }
        let home = std::env::temp_dir().join(format!("ipgphone-gpg-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Some(Self { home })
    }

    /// Runs gpg with `input` on stdin. Returns whether it succeeded, stdout and the status lines.
    fn run(&self, args: &[&str], input: &[u8]) -> (bool, Vec<u8>, String) {
        let mut child = Command::new("gpg")
            .arg("--homedir")
            .arg(&self.home)
            .args(["--batch", "--quiet", "--trust-model", "always", "--status-fd", "2"])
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
            out.stdout,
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

/// GnuPG imports the key, encrypts to it and accepts its signatures.
#[test]
fn gnupg_accepts_the_new_key() {
    let Some(gpg) = Gpg::new("device-key") else {
        return;
    };
    let enclave = Enclave::new();
    let info = enclave.create(USER);

    let (ok, _, status) = gpg.run(&["--import"], info.armored.as_bytes());
    assert!(ok, "gpg --import: {status}");
    assert!(
        status.contains(&format!("[GNUPG:] IMPORT_OK 1 {}", info.fingerprint)),
        "{status}"
    );
    let (ok, listing, status) =
        gpg.run(&["--with-colons", "--list-keys", &info.fingerprint], b"");
    assert!(ok, "{status}");
    let listing = String::from_utf8_lossy(&listing).into_owned();
    // Primary key: ECDSA (19) with certification and signing. Subkey: ECDH (18), encryption.
    let field = |prefix: &str, index: usize| {
        listing
            .lines()
            .find(|line| line.starts_with(prefix))
            .and_then(|line| line.split(':').nth(index))
            .unwrap_or_else(|| panic!("{prefix} missing in {listing}"))
            .to_string()
    };
    assert_eq!(field("pub:", 3), "19", "{listing}");
    assert_eq!(field("sub:", 3), "18", "{listing}");
    assert!(field("pub:", 11).contains('s') && field("pub:", 11).contains('c'), "{listing}");
    assert!(field("sub:", 11).contains('e'), "{listing}");
    assert!(listing.contains(USER), "{listing}");

    // GnuPG encrypts, the enclave decrypts.
    let (ok, message, status) = gpg.run(
        &["--armor", "--encrypt", "--recipient", &info.fingerprint],
        b"from GnuPG",
    );
    assert!(ok, "gpg --encrypt: {status}");
    let request = inspect_message(message.clone(), info.armored.clone()).unwrap();
    let decrypted = finish_decrypt(
        message,
        info.armored.clone(),
        enclave.ecdh(&request.ephemeral_point),
        vec![],
    )
    .unwrap();
    assert_eq!(decrypted.plaintext, b"from GnuPG");

    // The enclave signs, GnuPG verifies.
    let text = "Signed on the phone\n".to_string();
    let request = prepare_signature(
        text.clone().into_bytes(),
        SignatureKind::Cleartext,
        info.armored.clone(),
        None,
    )
    .unwrap();
    let signed = finish_cleartext_signature(
        text,
        info.armored.clone(),
        request.clone(),
        enclave.sign(&request.cds_data),
    )
    .unwrap();
    let (ok, _, status) = gpg.run(&["--verify"], signed.as_bytes());
    assert!(ok, "gpg --verify: {status}");
    assert!(status.contains("[GNUPG:] GOODSIG"), "{status}");
    assert!(
        status.contains(&format!("[GNUPG:] VALIDSIG {}", info.fingerprint)),
        "{status}"
    );
}

/// Prints the fixture for the Swift tests (`ios/iPGPhoneTests/DeviceKeyFixture.swift`): an enclave
/// with fixed keys, the signatures it would give (ECDSA is deterministic here, RFC 6979), and a
/// message with the shared secret. The Swift tests expect the message text "til enklaven", so it
/// stays as is. Run by hand:
/// `cargo test --test device_key print_swift_fixture -- --ignored --nocapture`
#[test]
#[ignore]
fn print_swift_fixture() {
    let enclave = Enclave {
        signing: p256::SecretKey::from_slice(&[0x11; 32]).unwrap(),
        encryption: p256::SecretKey::from_slice(&[0x22; 32]).unwrap(),
    };
    let created = 1_800_000_000;
    let request = prepare_device_key_at(
        USER.into(),
        enclave.signing_point(),
        enclave.encryption_point(),
        created,
    )
    .unwrap();
    let der = |digest: &[u8]| {
        let signature: p256::ecdsa::Signature = p256::ecdsa::SigningKey::from(&enclave.signing)
            .sign_prehash(digest)
            .unwrap();
        signature.to_der().as_bytes().to_vec()
    };
    let info = finish_device_key(
        request.clone(),
        enclave.sign(&request.user_id_digest),
        enclave.sign(&request.binding_digest),
    )
    .unwrap();
    let message = encrypt_message(b"til enklaven".to_vec(), vec![info.armored.clone()]).unwrap();
    let decryption = inspect_message(message.clone().into_bytes(), info.armored.clone()).unwrap();
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();

    println!("// Generated by `cargo test --test device_key print_swift_fixture -- --ignored --nocapture`.");
    println!("// The keys are fixed test keys (0x11… and 0x22…) and must never be used for anything else.");
    println!("enum DeviceKeyFixture {{");
    println!("    static let userID = {USER:?}");
    println!("    static let created: UInt64 = {created}");
    println!("    static let signingPoint = {:?}", hex(&enclave.signing_point()));
    println!("    static let encryptionPoint = {:?}", hex(&enclave.encryption_point()));
    println!("    static let fingerprint = {:?}", request.fingerprint);
    println!("    static let encryptionFingerprint = {:?}", request.encryption_fingerprint);
    println!("    /// Hash (hex) → DER signature (hex) from the signing key.");
    println!("    static let signatures = [");
    for digest in [&request.user_id_digest, &request.binding_digest] {
        println!("        {:?}: {:?},", hex(digest), hex(&der(digest)));
    }
    println!("    ]");
    println!("    /// A message to the key (\"til enklaven\"), its ephemeral point and the shared secret.");
    println!("    static let message = \"\"\"");
    for line in message.trim_end().lines() {
        println!("{}", format!("        {line}").trim_end());
    }
    println!("        \"\"\"");
    println!("    static let ephemeralPoint = {:?}", hex(&decryption.ephemeral_point));
    println!("    static let sharedSecret = {:?}", hex(&enclave.ecdh(&decryption.ephemeral_point)));
    println!("}}");
}
