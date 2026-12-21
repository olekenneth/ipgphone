//! Signing with the card in two phases (option A), without I/O.
//!
//! 1. [`prepare_signature`] computes the hash rPGP would sign and builds the data field for
//!    PSO:COMPUTE DIGITAL SIGNATURE (DigestInfo for RSA, raw hash for EdDSA and ECDSA).
//! 2. The app sends it to the card after VERIFY in mode 81.
//! 3. [`finish_signed_message`] or [`finish_cleartext_signature`] computes the same hash again,
//!    checks that the card's signature matches, and assembles the message.
//!
//! Both phases let rPGP create the signature with a "card signer" instead of a private key.
//! In the first phase it captures the hash. In the second phase it returns the card's signature.
//! The signature timestamp is fixed (from the first phase), and only v4 signatures are made (v6
//! has a random salt), so the hash is the same in both phases.

use std::cell::RefCell;

use pgp::{
    composed::{ArmorOptions, CleartextSignedMessage, SignedPublicKey},
    crypto::{hash::HashAlgorithm, public_key::PublicKeyAlgorithm},
    packet::{OnePassSignature, SignatureConfig, SignatureType, Subpacket, SubpacketData},
    types::{
        EcdsaPublicParams, Fingerprint, KeyDetails, KeyId, KeyVersion, Mpi, Password,
        PublicParams, SignatureBytes, SigningKey, Timestamp, VerifyingKey,
    },
};

use crate::{
    card::hex_upper,
    cert::{encryption_keys, now_secs, read_cert, signing_key, SigningTarget},
    CoreError, UnsupportedReason,
};

/// Largest amount of data the core signs or encrypts (50 MB).
pub const MAX_DATA: u64 = 50 * 1024 * 1024;

/// The algorithm in the signing slot, which decides how the card gets the data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SignAlgorithm {
    /// The card gets DigestInfo and applies PKCS#1 padding itself.
    Rsa,
    /// EdDSA (Ed25519, OpenPGP v4): the card gets the hash and returns r‖s.
    Ed25519,
    /// ECDSA: the card gets the hash and returns r‖s.
    EcdsaNistP256,
    EcdsaNistP384,
    EcdsaNistP521,
}

/// What is signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SignatureKind {
    /// A signature inside an OpenPGP message (optionally encrypted). Binary signature over the data.
    Message,
    /// Cleartext signature (`-----BEGIN PGP SIGNED MESSAGE-----`). Text signature.
    Cleartext,
}

/// The result of `prepare_signature`: what the card must sign. Pass it unchanged to
/// `finish_signed_message` or `finish_cleartext_signature`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SignatureRequest {
    /// The signing key's fingerprint. Compare with `CardInfo::signature_fingerprint` before
    /// sending the PIN.
    pub key_fingerprint: String,
    pub algorithm: SignAlgorithm,
    pub kind: SignatureKind,
    /// The signature timestamp in seconds since 1970.
    pub created: u64,
    /// The data field for PSO:COMPUTE DIGITAL SIGNATURE. Pass it to `compute_signature_apdu`.
    pub cds_data: Vec<u8>,
}

fn sign_algorithm(params: &PublicParams) -> Result<(SignAlgorithm, HashAlgorithm), CoreError> {
    Ok(match params {
        PublicParams::RSA(_) => (SignAlgorithm::Rsa, HashAlgorithm::Sha256),
        PublicParams::EdDSALegacy(_) => (SignAlgorithm::Ed25519, HashAlgorithm::Sha256),
        PublicParams::ECDSA(EcdsaPublicParams::P256 { .. }) => {
            (SignAlgorithm::EcdsaNistP256, HashAlgorithm::Sha256)
        }
        PublicParams::ECDSA(EcdsaPublicParams::P384 { .. }) => {
            (SignAlgorithm::EcdsaNistP384, HashAlgorithm::Sha384)
        }
        PublicParams::ECDSA(EcdsaPublicParams::P521 { .. }) => {
            (SignAlgorithm::EcdsaNistP521, HashAlgorithm::Sha512)
        }
        PublicParams::ECDSA(other) => {
            return Err(CoreError::unsupported(
                UnsupportedReason::Curve,
                format!("{:?}", other.curve()),
            ))
        }
        other => {
            return Err(CoreError::unsupported(
                UnsupportedReason::KeyType,
                format!("{other:?}").split('(').next().unwrap_or_default().to_string(),
            ))
        }
    })
}

/// DigestInfo prefix (RFC 8017, section 9.2) for the hashes the core uses.
fn digest_info_prefix(hash: HashAlgorithm) -> Result<&'static [u8], CoreError> {
    Ok(match hash {
        HashAlgorithm::Sha256 => &[
            0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        HashAlgorithm::Sha384 => &[
            0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        HashAlgorithm::Sha512 => &[
            0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
        other => {
            return Err(CoreError::unsupported(
                UnsupportedReason::HashAlgorithm,
                format!("{other:?}"),
            ))
        }
    })
}

fn cds_data(algorithm: SignAlgorithm, hash: HashAlgorithm, digest: &[u8]) -> Result<Vec<u8>, CoreError> {
    Ok(match algorithm {
        SignAlgorithm::Rsa => [digest_info_prefix(hash)?, digest].concat(),
        _ => digest.to_vec(),
    })
}

/// Turns the card's response to PSO:CDS into the signature values in the OpenPGP packet.
pub(crate) fn signature_bytes(
    algorithm: SignAlgorithm,
    key: &dyn KeyDetails,
    card_signature: &[u8],
) -> Result<SignatureBytes, CoreError> {
    let bad = || CoreError::invalid("the card signature has the wrong length");
    let half = |field: usize| -> Result<SignatureBytes, CoreError> {
        if card_signature.len() != 2 * field {
            return Err(bad());
        }
        let (r, s) = card_signature.split_at(field);
        Ok(SignatureBytes::Mpis(vec![Mpi::from_slice(r), Mpi::from_slice(s)]))
    };
    match algorithm {
        SignAlgorithm::Rsa => {
            let PublicParams::RSA(params) = key.public_params() else {
                return Err(bad());
            };
            let size = rsa::traits::PublicKeyParts::size(&params.key);
            if card_signature.is_empty() || card_signature.len() > size {
                return Err(bad());
            }
            Ok(SignatureBytes::Mpis(vec![Mpi::from_slice(card_signature)]))
        }
        SignAlgorithm::Ed25519 | SignAlgorithm::EcdsaNistP256 => half(32),
        SignAlgorithm::EcdsaNistP384 => half(48),
        SignAlgorithm::EcdsaNistP521 => half(66),
    }
}

pub(crate) enum Mode {
    /// First phase: the hash is captured and signing is aborted.
    Capture(RefCell<Option<Vec<u8>>>),
    /// Second phase: the hash must equal the one the card signed, and the card's signature is returned.
    Replay {
        expected: Vec<u8>,
        signature: SignatureBytes,
    },
}

/// A `SigningKey` that does not hold the private key. See the module documentation.
pub(crate) struct CardSigner<'a> {
    pub(crate) key: &'a dyn VerifyingKey,
    pub(crate) hash: HashAlgorithm,
    pub(crate) mode: Mode,
}

impl<'a> CardSigner<'a> {
    /// First phase: captures the hash.
    pub(crate) fn capturing(key: &'a dyn VerifyingKey, hash: HashAlgorithm) -> Self {
        Self {
            key,
            hash,
            mode: Mode::Capture(RefCell::new(None)),
        }
    }

    /// Second phase: returns `signature` when the hash is `expected`.
    pub(crate) fn replaying(
        key: &'a dyn VerifyingKey,
        hash: HashAlgorithm,
        expected: Vec<u8>,
        signature: SignatureBytes,
    ) -> Self {
        Self {
            key,
            hash,
            mode: Mode::Replay {
                expected,
                signature,
            },
        }
    }

    /// The hash captured in the first phase. Empties the slot.
    pub(crate) fn captured(&self) -> Option<Vec<u8>> {
        match &self.mode {
            Mode::Capture(slot) => slot.take(),
            Mode::Replay { .. } => None,
        }
    }
}

impl std::fmt::Debug for CardSigner<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CardSigner")
            .field("fingerprint", &self.key.fingerprint())
            .finish()
    }
}

impl KeyDetails for CardSigner<'_> {
    fn version(&self) -> KeyVersion {
        self.key.version()
    }
    fn legacy_key_id(&self) -> KeyId {
        self.key.legacy_key_id()
    }
    fn fingerprint(&self) -> Fingerprint {
        self.key.fingerprint()
    }
    fn algorithm(&self) -> PublicKeyAlgorithm {
        self.key.algorithm()
    }
    fn created_at(&self) -> Timestamp {
        self.key.created_at()
    }
    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.key.legacy_v3_expiration_days()
    }
    fn public_params(&self) -> &PublicParams {
        self.key.public_params()
    }
}

impl SigningKey for CardSigner<'_> {
    fn sign(
        &self,
        _key_pw: &Password,
        hash: HashAlgorithm,
        data: &[u8],
    ) -> pgp::errors::Result<SignatureBytes> {
        if hash != self.hash {
            return Err(String::from("unexpected hash algorithm").into());
        }
        match &self.mode {
            Mode::Capture(slot) => {
                slot.replace(Some(data.to_vec()));
                Err(String::from("hash captured").into())
            }
            Mode::Replay {
                expected,
                signature,
            } => {
                if data != expected.as_slice() {
                    return Err(String::from("the hash is not the one the card signed").into());
                }
                // The signature is checked against the public key before it is used.
                self.key.verify(hash, data, signature)?;
                Ok(signature.clone())
            }
        }
    }

    fn hash_alg(&self) -> HashAlgorithm {
        self.hash
    }
}

/// The signature configuration: v4, fixed timestamp, issuer fingerprint (hashed) and key ID.
fn signature_config(
    signer: &CardSigner<'_>,
    typ: SignatureType,
    created: u64,
) -> Result<SignatureConfig, CoreError> {
    let failed =
        |e: pgp::errors::Error| CoreError::unsupported(UnsupportedReason::Signing, e.to_string());
    let created = u32::try_from(created).map_err(|_| CoreError::invalid("invalid timestamp"))?;
    let mut config = SignatureConfig::v4(typ, signer.algorithm(), signer.hash);
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(created)))
            .map_err(failed)?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(signer.fingerprint()))
            .map_err(failed)?,
    ];
    config.unhashed_subpackets =
        vec![Subpacket::regular(SubpacketData::IssuerKeyId(signer.legacy_key_id())).map_err(failed)?];
    Ok(config)
}

fn cleartext_config(signer: &CardSigner<'_>, created: u64) -> Result<SignatureConfig, CoreError> {
    signature_config(signer, SignatureType::Text, created)
}

fn check_size(len: usize) -> Result<(), CoreError> {
    let size = len as u64;
    if size > MAX_DATA {
        return Err(CoreError::TooLarge {
            size,
            limit: MAX_DATA,
        });
    }
    Ok(())
}

/// Which key in the certificate signs.
fn signer_key<'a>(
    cert: &'a SignedPublicKey,
    wanted: Option<&str>,
    now: u64,
) -> Result<&'a dyn VerifyingKey, CoreError> {
    Ok(match signing_key(cert, wanted, now)? {
        SigningTarget::Primary => &cert.primary_key,
        SigningTarget::Subkey(sub) => &sub.key,
    })
}

/// Runs the builder with a card signer in capture mode and returns the hash.
fn capture_digest(
    signer: &CardSigner<'_>,
    data: &[u8],
    kind: SignatureKind,
    created: u64,
) -> Result<Vec<u8>, CoreError> {
    let result = match kind {
        SignatureKind::Message => signature_config(signer, SignatureType::Binary, created)?
            .sign(signer, &Password::empty(), data)
            .map(|_| ()),
        SignatureKind::Cleartext => {
            let text = std::str::from_utf8(data)
                .map_err(|_| CoreError::invalid("cleartext signature requires UTF-8"))?;
            CleartextSignedMessage::new(
                text,
                cleartext_config(signer, created)?,
                signer,
                &Password::empty(),
            )
            .map(|_| ())
        }
    };
    let Mode::Capture(slot) = &signer.mode else {
        unreachable!("capture mode");
    };
    match (slot.take(), result) {
        (Some(digest), _) => Ok(digest),
        (None, Err(e)) => Err(CoreError::unsupported(UnsupportedReason::Signing, e.to_string())),
        (None, Ok(())) => Err(CoreError::unsupported(
            UnsupportedReason::Signing,
            "no hash found",
        )),
    }
}

/// Builds what the card must sign.
///
/// `data` is what to sign. `signer_cert` is the user's public key. If `signing_key_fingerprint`
/// is given (from the card's signing slot), that key is used, otherwise the newest valid signing
/// key. Does no I/O and does not need the card.
#[uniffi::export]
pub fn prepare_signature(
    data: Vec<u8>,
    kind: SignatureKind,
    signer_cert: String,
    signing_key_fingerprint: Option<String>,
) -> Result<SignatureRequest, CoreError> {
    prepare_signature_at(
        &data,
        kind,
        &signer_cert,
        signing_key_fingerprint.as_deref(),
        now_secs(),
    )
}

pub(crate) fn prepare_signature_at(
    data: &[u8],
    kind: SignatureKind,
    signer_cert: &str,
    wanted: Option<&str>,
    now: u64,
) -> Result<SignatureRequest, CoreError> {
    check_size(data.len())?;
    let cert = read_cert(signer_cert.as_bytes())?;
    let key = signer_key(&cert, wanted, now)?;
    let (algorithm, hash) = sign_algorithm(key.public_params())?;
    let signer = CardSigner {
        key,
        hash,
        mode: Mode::Capture(RefCell::new(None)),
    };
    let digest = capture_digest(&signer, data, kind, now)?;
    Ok(SignatureRequest {
        key_fingerprint: hex_upper(key.fingerprint().as_bytes()),
        algorithm,
        kind,
        created: now,
        cds_data: cds_data(algorithm, hash, &digest)?,
    })
}

/// Sets up the card signer for the second phase and checks that the request belongs to the key.
fn replay_signer<'a>(
    cert: &'a SignedPublicKey,
    data: &[u8],
    request: &SignatureRequest,
    card_signature: &[u8],
) -> Result<CardSigner<'a>, CoreError> {
    check_size(data.len())?;
    // The key is chosen by the fingerprint from the first phase, regardless of the current time.
    let key = signer_key(cert, Some(&request.key_fingerprint), request.created)?;
    let (algorithm, hash) = sign_algorithm(key.public_params())?;
    if algorithm != request.algorithm {
        return Err(CoreError::invalid("the request does not belong to this key"));
    }
    // Same hash as in the first phase, otherwise the card signed something else.
    let capture = CardSigner {
        key,
        hash,
        mode: Mode::Capture(RefCell::new(None)),
    };
    let digest = capture_digest(&capture, data, request.kind, request.created)?;
    if cds_data(algorithm, hash, &digest)? != request.cds_data {
        return Err(CoreError::invalid("the data has changed since the signature was prepared"));
    }
    let signature = signature_bytes(algorithm, key, card_signature)?;
    key.verify(hash, &digest, &signature).map_err(|_| {
        CoreError::invalid("the card signature does not match the key")
    })?;
    Ok(CardSigner {
        key,
        hash,
        mode: Mode::Replay {
            expected: digest,
            signature,
        },
    })
}

/// Assembles a signed message with the card's response to PSO:CDS (without status word).
///
/// The same `data` and `signer_cert` as for `prepare_signature`. `file_name` goes into the
/// literal data packet (empty for text). With recipients the
/// message is also encrypted (SEIPD v1, AES-256), otherwise only signed. `armored` gives armored
/// text (UTF-8) instead of binary OpenPGP.
#[uniffi::export]
pub fn finish_signed_message(
    data: Vec<u8>,
    file_name: String,
    signer_cert: String,
    request: SignatureRequest,
    card_signature: Vec<u8>,
    recipient_certs: Vec<String>,
    armored: bool,
) -> Result<Vec<u8>, CoreError> {
    finish_signed_message_at(
        data,
        &file_name,
        &signer_cert,
        &request,
        &card_signature,
        &recipient_certs,
        armored,
        now_secs(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_signed_message_at(
    data: Vec<u8>,
    file_name: &str,
    signer_cert: &str,
    request: &SignatureRequest,
    card_signature: &[u8],
    recipient_certs: &[String],
    armored: bool,
    now: u64,
) -> Result<Vec<u8>, CoreError> {
    if request.kind != SignatureKind::Message {
        return Err(CoreError::invalid("the request is not for a message"));
    }
    let failed = |e: pgp::errors::Error| CoreError::unsupported(UnsupportedReason::Signing, e.to_string());
    let cert = read_cert(signer_cert.as_bytes())?;
    let signer = replay_signer(&cert, &data, request, card_signature)?;
    let signature = signature_config(&signer, SignatureType::Binary, request.created)?
        .sign(&signer, &Password::empty(), &data[..])
        .map_err(failed)?;
    let ops = OnePassSignature::v3(
        SignatureType::Binary,
        signer.hash,
        signer.algorithm(),
        signer.legacy_key_id(),
    );

    let certs = recipient_certs
        .iter()
        .map(|armored| read_cert(armored.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    let keys = if certs.is_empty() {
        Vec::new()
    } else {
        encryption_keys(&certs, now)?
    };
    crate::compose::compose(data, file_name, Some((ops, signature)), &keys, armored)
}

/// Assembles a cleartext-signed message with the card's response to PSO:CDS.
///
/// The same `text` and `signer_cert` as for `prepare_signature` with `SignatureKind::Cleartext`.
#[uniffi::export]
pub fn finish_cleartext_signature(
    text: String,
    signer_cert: String,
    request: SignatureRequest,
    card_signature: Vec<u8>,
) -> Result<String, CoreError> {
    if request.kind != SignatureKind::Cleartext {
        return Err(CoreError::invalid("the request is not for a cleartext signature"));
    }
    let failed = |e: pgp::errors::Error| CoreError::unsupported(UnsupportedReason::Signing, e.to_string());
    let cert = read_cert(signer_cert.as_bytes())?;
    let signer = replay_signer(&cert, text.as_bytes(), &request, &card_signature)?;
    let config = cleartext_config(&signer, request.created)?;
    CleartextSignedMessage::new(&text, config, &signer, &Password::empty())
        .and_then(|msg| msg.to_armored_string(ArmorOptions::default()))
        .map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_info_prefixes_have_the_right_lengths() {
        // The last prefix byte is the hash length, and the outer length covers the rest.
        for (hash, len) in [
            (HashAlgorithm::Sha256, 32),
            (HashAlgorithm::Sha384, 48),
            (HashAlgorithm::Sha512, 64),
        ] {
            let prefix = digest_info_prefix(hash).unwrap();
            assert_eq!(*prefix.last().unwrap() as usize, len);
            assert_eq!(prefix[1] as usize, prefix.len() - 2 + len);
        }
        assert!(digest_info_prefix(HashAlgorithm::Sha1).is_err());
    }

    #[test]
    fn too_large_is_rejected() {
        let err = check_size(MAX_DATA as usize + 1).unwrap_err();
        assert!(matches!(err, CoreError::TooLarge { .. }));
    }
}
