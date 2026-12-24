//! The full decryption flow against a "fake card".
//!
//! `FakeCard` parses the APDUs independently of the core's builders and does exactly what an
//! OpenPGP card does in PSO:DECIPHER: RSA returns the unpadded plaintext, ECDH the shared secret.
//! `run_decrypt` is the flow the Swift side must follow.

use pgp::{
    composed::{
        ArmorOptions, Deserializable, EncryptionCaps, KeyType, MessageBuilder,
        SecretKeyParamsBuilder, SignedSecretKey, SubkeyParamsBuilder,
    },
    crypto::{
        aead::{AeadAlgorithm, ChunkSize},
        ecc_curve::ECCCurve,
        ecdh,
        sym::SymmetricKeyAlgorithm,
        Decryptor,
    },
    types::{CompressionAlgorithm, KeyDetails, Mpi, Password, PlainSecretParams},
};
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
use rand::rng;

const PIN: &[u8] = b"123456";
const PLAIN: &str = "Secret message with æøå 🔐\nline two\n";

struct FakeCard {
    key: SignedSecretKey,
    selected: bool,
    verified: bool,
    chain: Vec<u8>,
    /// Response data waiting for GET RESPONSE.
    pending: Vec<u8>,
    /// How many bytes the card returns per response (to force 61xx).
    max_response: usize,
    log: Vec<Vec<u8>>,
}

impl FakeCard {
    fn new(key: SignedSecretKey) -> Self {
        Self {
            key,
            selected: false,
            verified: false,
            chain: Vec::new(),
            pending: Vec::new(),
            max_response: 256,
            log: Vec::new(),
        }
    }

    fn transmit(&mut self, apdu: &[u8]) -> Vec<u8> {
        self.log.push(apdu.to_vec());
        let (cla, ins, p1, p2) = (apdu[0], apdu[1], apdu[2], apdu[3]);
        // The data field, for short and extended encoding.
        let data: &[u8] = match apdu.len() {
            4 | 5 => &[],
            _ if apdu[4] != 0 => &apdu[5..5 + usize::from(apdu[4])],
            _ => {
                let len = usize::from(apdu[5]) << 8 | usize::from(apdu[6]);
                &apdu[7..7 + len]
            }
        };

        if cla & 0x10 != 0 {
            self.chain.extend_from_slice(data);
            return vec![0x90, 0x00];
        }
        let mut full = std::mem::take(&mut self.chain);
        full.extend_from_slice(data);

        match (ins, p1, p2) {
            (0xA4, 0x04, 0x00) if full == [0xD2, 0x76, 0x00, 0x01, 0x24, 0x01] => {
                self.selected = true;
                vec![0x90, 0x00]
            }
            (0xA4, ..) => vec![0x6A, 0x82],
            _ if !self.selected => vec![0x6D, 0x00],
            (0x20, 0x00, 0x82) => {
                self.verified = full == PIN;
                if self.verified {
                    vec![0x90, 0x00]
                } else {
                    vec![0x69, 0x82]
                }
            }
            (0x2A, 0x80, 0x86) if !self.verified => vec![0x69, 0x82],
            (0x2A, 0x80, 0x86) => {
                self.pending = self.decipher(&full);
                self.next_chunk()
            }
            (0xC0, 0x00, 0x00) => self.next_chunk(),
            _ => vec![0x6D, 0x00],
        }
    }

    fn next_chunk(&mut self) -> Vec<u8> {
        let n = self.pending.len().min(self.max_response);
        let mut out: Vec<u8> = self.pending.drain(..n).collect();
        match self.pending.len() {
            0 => out.extend_from_slice(&[0x90, 0x00]),
            rest => out.extend_from_slice(&[0x61, rest.min(255) as u8]),
        }
        out
    }

    /// PSO:DECIPHER as the specification (3.4, section 7.2.11) describes it.
    fn decipher(&self, data: &[u8]) -> Vec<u8> {
        let subkey = &self.key.secret_subkeys[0].key;
        subkey
            .unlock(&Password::empty(), |_public, secret| {
                Ok(match (secret, data[0]) {
                    // 00 || ciphertext -> plaintext without PKCS#1 padding.
                    (PlainSecretParams::RSA(key), 0x00) => {
                        key.decrypt(&Mpi::from_slice(&data[1..]))?.to_vec()
                    }
                    // A6 { 7F49 { 86 <point> } } -> shared secret.
                    (PlainSecretParams::ECDH(key), 0xA6) => {
                        let point = strip_cipher_do(data);
                        match key {
                            ecdh::SecretKey::Curve25519Legacy(secret) => {
                                let secret = x25519_dalek::StaticSecret::from(*secret.as_bytes());
                                let point: [u8; 32] = point.try_into().expect("32-byte point");
                                secret
                                    .diffie_hellman(&x25519_dalek::PublicKey::from(point))
                                    .to_bytes()
                                    .to_vec()
                            }
                            ecdh::SecretKey::P256 { secret, .. } => {
                                let public = p256::PublicKey::from_sec1_bytes(point).unwrap();
                                p256::ecdh::diffie_hellman(
                                    secret.to_nonzero_scalar(),
                                    public.as_affine(),
                                )
                                .raw_secret_bytes()
                                .to_vec()
                            }
                            ecdh::SecretKey::P384 { secret, .. } => {
                                let public = p384::PublicKey::from_sec1_bytes(point).unwrap();
                                p384::ecdh::diffie_hellman(
                                    secret.to_nonzero_scalar(),
                                    public.as_affine(),
                                )
                                .raw_secret_bytes()
                                .to_vec()
                            }
                            other => panic!("the fake card does not support the curve: {other:?}"),
                        }
                    }
                    _ => panic!("unexpected DECIPHER data"),
                })
            })
            .unwrap()
            .unwrap()
    }
}

/// Unpacks A6 { 7F49 { 86 <point> } } by hand (without the core's TLV code).
fn strip_cipher_do(data: &[u8]) -> &[u8] {
    fn len(d: &[u8]) -> (usize, &[u8]) {
        match d[0] {
            0x81 => (usize::from(d[1]), &d[2..]),
            n if n < 0x80 => (usize::from(n), &d[1..]),
            _ => panic!("unexpected length encoding"),
        }
    }
    assert_eq!(data[0], 0xA6);
    let (n, rest) = len(&data[1..]);
    assert_eq!(rest.len(), n);
    assert_eq!(rest[..2], [0x7F, 0x49]);
    let (n, rest) = len(&rest[2..]);
    assert_eq!(rest.len(), n);
    assert_eq!(rest[0], 0x86);
    let (n, rest) = len(&rest[1..]);
    assert_eq!(rest.len(), n);
    rest
}

/// Sends one APDU and joins the response across 61xx / GET RESPONSE.
fn exchange(card: &mut FakeCard, apdu: Vec<u8>) -> CardResponse {
    let mut resp = parse_response(card.transmit(&apdu)).unwrap();
    let mut data = std::mem::take(&mut resp.data);
    while let CardStatus::MoreData { remaining } = resp.status {
        resp = parse_response(card.transmit(&get_response_apdu(remaining))).unwrap();
        data.append(&mut resp.data);
    }
    resp.data = data;
    resp
}

/// The flow the app must follow. Returns the plaintext or the status that stopped it.
fn run_decrypt(
    card: &mut FakeCard,
    message: &str,
    cert: &str,
    pin: &[u8],
    framing: ApduFraming,
) -> Result<Vec<u8>, CardStatus> {
    // Before the card is brought out.
    let request = inspect_message(message.into(), cert.into()).unwrap();

    // In the session.
    let ok = |r: CardResponse| match r.status {
        CardStatus::Ok => Ok(r.data),
        other => Err(other),
    };
    ok(exchange(card, select_openpgp_apdu()))?;
    ok(exchange(card, verify_pw1_apdu(pin.to_vec()).unwrap()))?;
    let mut apdus = decipher_apdus(request.decipher_data, framing).unwrap();
    let last = apdus.pop().unwrap();
    for apdu in apdus {
        assert!(ok(exchange(card, apdu))?.is_empty());
    }
    let card_response = ok(exchange(card, last))?;

    // After the session.
    Ok(finish_decrypt(message.into(), cert.into(), card_response).unwrap())
}

fn generate(primary: KeyType, encryption: KeyType) -> SignedSecretKey {
    let mut sub = SubkeyParamsBuilder::default();
    sub.key_type(encryption)
        .can_sign(false)
        .can_encrypt(EncryptionCaps::All)
        .can_authenticate(false);
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(primary)
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id("Test <test@example.org>".into())
        .subkeys(vec![sub.build().unwrap()]);
    params.build().unwrap().generate(&mut rng()).unwrap()
}

fn cert_of(key: &SignedSecretKey) -> String {
    key.to_public_key()
        .to_armored_string(ArmorOptions::default())
        .unwrap()
}

fn encrypt_v1(key: &SignedSecretKey, compress: bool) -> String {
    let mut builder = MessageBuilder::from_bytes("", PLAIN.as_bytes().to_vec())
        .seipd_v1(&mut rng(), SymmetricKeyAlgorithm::AES256);
    if compress {
        builder.compression(CompressionAlgorithm::ZLIB);
    }
    builder
        .encrypt_to_key(&mut rng(), &key.to_public_key().public_subkeys[0])
        .unwrap();
    builder
        .to_armored_string(&mut rng(), ArmorOptions::default())
        .unwrap()
}

fn roundtrip(key: SignedSecretKey, expected: DecryptAlgorithm) {
    let cert = cert_of(&key);
    let message = encrypt_v1(&key, true);

    let request = inspect_message(message.clone(), cert.clone()).unwrap();
    assert_eq!(request.algorithm, expected);
    let subkey_fp = key.to_public_key().public_subkeys[0].key.fingerprint();
    assert_eq!(request.key_fingerprint, hex_upper(subkey_fp.as_bytes()));

    for framing in [ApduFraming::Chained, ApduFraming::Extended] {
        let mut card = FakeCard::new(key.clone());
        let plain = run_decrypt(&mut card, &message, &cert, PIN, framing).unwrap();
        assert_eq!(String::from_utf8(plain).unwrap(), PLAIN);
    }

    // Responses in small chunks (61xx) must give the same result.
    let mut card = FakeCard::new(key.clone());
    card.max_response = 7;
    let plain = run_decrypt(&mut card, &message, &cert, PIN, ApduFraming::Chained).unwrap();
    assert_eq!(plain, PLAIN.as_bytes());
    assert!(
        card.log.iter().any(|a| a[1] == 0xC0),
        "GET RESPONSE was used"
    );

    // A wrong PIN stops before DECIPHER, and no new attempt is made.
    let mut card = FakeCard::new(key);
    let err = run_decrypt(&mut card, &message, &cert, b"654321", ApduFraming::Chained);
    assert_eq!(err, Err(CardStatus::SecurityStatusNotSatisfied));
    assert_eq!(card.log.iter().filter(|a| a[1] == 0x20).count(), 1);
    assert!(card.log.iter().all(|a| a[1] != 0x2A));
}

#[test]
fn rsa2048() {
    let key = generate(KeyType::Rsa(2048), KeyType::Rsa(2048));
    let cert = cert_of(&key);
    let message = encrypt_v1(&key, false);

    // 00 + 256-byte ciphertext: two links with chaining, one with extended length.
    let request = inspect_message(message, cert).unwrap();
    assert_eq!(request.decipher_data.len(), 257);
    assert_eq!(request.decipher_data[0], 0x00);
    let chained = decipher_apdus(request.decipher_data.clone(), ApduFraming::Chained).unwrap();
    assert_eq!(chained.len(), 2);

    roundtrip(key, DecryptAlgorithm::Rsa);
}

#[test]
fn rsa4096() {
    let key = generate(KeyType::Rsa(2048), KeyType::Rsa(4096));
    let request = inspect_message(encrypt_v1(&key, false), cert_of(&key)).unwrap();
    assert_eq!(request.decipher_data.len(), 513);
    roundtrip(key, DecryptAlgorithm::Rsa);
}

#[test]
fn cv25519() {
    let key = generate(
        KeyType::Ed25519Legacy,
        KeyType::ECDH(ECCCurve::Curve25519Legacy),
    );
    // A6 { 7F49 { 86 <32 bytes> } }, byte for byte per the specification.
    let request = inspect_message(encrypt_v1(&key, false), cert_of(&key)).unwrap();
    assert_eq!(request.decipher_data.len(), 39);
    assert_eq!(
        request.decipher_data[..7],
        [0xA6, 0x25, 0x7F, 0x49, 0x22, 0x86, 0x20]
    );
    roundtrip(key, DecryptAlgorithm::EcdhCurve25519);
}

#[test]
fn nist_p256() {
    let key = generate(
        KeyType::ECDSA(ECCCurve::P256),
        KeyType::ECDH(ECCCurve::P256),
    );
    // 65-byte uncompressed point: A6 46 7F49 43 86 41 04...
    let request = inspect_message(encrypt_v1(&key, false), cert_of(&key)).unwrap();
    assert_eq!(
        request.decipher_data[..8],
        [0xA6, 0x46, 0x7F, 0x49, 0x43, 0x86, 0x41, 0x04]
    );
    roundtrip(key, DecryptAlgorithm::EcdhNistP256);
}

#[test]
fn seipd_v2() {
    // RFC 9580 message (SEIPD v2 with AEAD) to a v4 key on the card.
    let key = generate(
        KeyType::Ed25519Legacy,
        KeyType::ECDH(ECCCurve::Curve25519Legacy),
    );
    let cert = cert_of(&key);
    let mut builder = MessageBuilder::from_bytes("", PLAIN.as_bytes().to_vec()).seipd_v2(
        &mut rng(),
        SymmetricKeyAlgorithm::AES256,
        AeadAlgorithm::Ocb,
        ChunkSize::default(),
    );
    builder
        .encrypt_to_key(&mut rng(), &key.to_public_key().public_subkeys[0])
        .unwrap();
    let message = builder
        .to_armored_string(&mut rng(), ArmorOptions::default())
        .unwrap();

    let mut card = FakeCard::new(key);
    let plain = run_decrypt(&mut card, &message, &cert, PIN, ApduFraming::Chained).unwrap();
    assert_eq!(plain, PLAIN.as_bytes());
}

#[test]
fn wrong_recipient_and_bad_input() {
    let alice = generate(
        KeyType::Ed25519Legacy,
        KeyType::ECDH(ECCCurve::Curve25519Legacy),
    );
    let bob = generate(
        KeyType::Ed25519Legacy,
        KeyType::ECDH(ECCCurve::Curve25519Legacy),
    );
    let message = encrypt_v1(&alice, false);

    assert!(matches!(
        inspect_message(message.clone(), cert_of(&bob)),
        Err(CoreError::NoMatchingRecipient)
    ));
    assert!(matches!(
        inspect_message("not pgp".into(), cert_of(&alice)),
        Err(CoreError::InvalidInput { .. })
    ));
    assert!(matches!(
        inspect_message(message.clone(), "not a key".into()),
        Err(CoreError::InvalidInput { .. })
    ));
    // A wrong shared secret from the card gives a clean error, not a panic.
    assert!(matches!(
        finish_decrypt(message.clone(), cert_of(&alice), vec![0x42; 32]),
        Err(CoreError::DecryptionFailed { .. })
    ));
    assert!(matches!(
        finish_decrypt(message, cert_of(&alice), vec![]),
        Err(CoreError::DecryptionFailed { .. })
    ));
}

/// A binary message to the key with ID `key_id`: an RSA-encrypted session key of `len` bytes
/// followed by an encrypted data packet. Only the outer structure is real.
fn rsa_message(key_id: &[u8], len: usize) -> Vec<u8> {
    let mut pkesk = vec![3];
    pkesk.extend_from_slice(key_id);
    pkesk.push(1); // RSA
    pkesk.extend_from_slice(&((len * 8) as u16).to_be_bytes());
    pkesk.push(0x80);
    pkesk.extend(std::iter::repeat_n(0x42, len - 1));

    let mut out = vec![0xC1]; // new format, tag 1
    let rest = pkesk.len() - 192;
    out.extend_from_slice(&[(rest >> 8) as u8 + 192, rest as u8]);
    out.extend_from_slice(&pkesk);
    out.extend_from_slice(&[0xD2, 41, 1]); // tag 18, version 1
    out.extend_from_slice(&[0x42; 40]);
    out
}

/// A session key longer than the RSA key cannot be for that key. It is refused before the PIN
/// is asked for, not sent to the card.
#[test]
fn oversized_rsa_session_key_is_refused() {
    let key = generate(KeyType::Rsa(2048), KeyType::Rsa(2048));
    let id = key.to_public_key().public_subkeys[0].legacy_key_id();
    let cert = cert_of(&key);

    // Control: the same message with a session key of the key's own length is accepted.
    let request = ipgphone_core::inspect_message(rsa_message(id.as_ref(), 256), cert.clone());
    assert_eq!(request.unwrap().decipher_data.len(), 257);

    assert!(matches!(
        ipgphone_core::inspect_message(rsa_message(id.as_ref(), 257), cert),
        Err(CoreError::InvalidInput { .. })
    ));
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Reads a fixture made by `scripts/make-fixtures.sh`.
fn fixture(name: &str, file: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/gnupg/{name}/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Messages and keys made by GnuPG 2.2, decrypted through the full APDU flow.
#[test]
fn gnupg_interop() {
    for (name, algorithm) in [
        ("rsa2048", DecryptAlgorithm::Rsa),
        ("cv25519", DecryptAlgorithm::EcdhCurve25519),
        ("nistp384", DecryptAlgorithm::EcdhNistP384),
    ] {
        let cert = fixture(name, "cert.asc");
        let message = fixture(name, "message.asc");
        let (secret, _) = SignedSecretKey::from_string(&fixture(name, "secret.asc")).unwrap();

        let request = inspect_message(message.clone(), cert.clone()).unwrap();
        assert_eq!(request.algorithm, algorithm, "{name}");

        let mut card = FakeCard::new(secret);
        let plain = run_decrypt(&mut card, &message, &cert, PIN, ApduFraming::Chained).unwrap();
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            fixture(name, "plain.txt"),
            "{name}"
        );
    }
}

/// The RSA response from the fake card must be exactly "algorithm || session key || checksum",
/// with the session key as `gpg --show-session-key` reported it.
#[test]
fn gnupg_rsa_card_response_matches_gpg_session_key() {
    let (secret, _) = SignedSecretKey::from_string(&fixture("rsa2048", "secret.asc")).unwrap();
    let request = inspect_message(
        fixture("rsa2048", "message.asc"),
        fixture("rsa2048", "cert.asc"),
    )
    .unwrap();

    let session_key = fixture("rsa2048", "session_key.txt");
    let (alg, key_hex) = session_key.trim().split_once(':').unwrap();
    let key: Vec<u8> = (0..key_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&key_hex[i..i + 2], 16).unwrap())
        .collect();
    let checksum = key.iter().map(|&b| u32::from(b)).sum::<u32>() as u16;
    let mut expected = vec![alg.parse::<u8>().unwrap()];
    expected.extend_from_slice(&key);
    expected.extend_from_slice(&checksum.to_be_bytes());

    let card = FakeCard::new(secret);
    assert_eq!(card.decipher(&request.decipher_data), expected);
}
