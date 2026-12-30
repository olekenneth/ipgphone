//! OpenPGP messages: find what the card must decipher, and complete the decryption afterwards.

use pgp::{
    composed::{Esk, Message, PlainSessionKey, SignedPublicKey},
    crypto::{
        checksum, ecc_curve::ECCCurve, ecdh, hash::HashAlgorithm, sym::SymmetricKeyAlgorithm,
    },
    packet::PublicKeyEncryptedSessionKey,
    types::{EcdhPublicParamsCurve, KeyDetails, PkeskBytes, PkeskVersion, PublicParams},
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    card::hex_upper,
    tlv,
    verify::{parse_message, read_known, read_message, DecryptedMessage},
    CoreError, InvalidReason, UnsupportedReason,
};

/// Which operation the card must perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DecryptAlgorithm {
    Rsa,
    EcdhCurve25519,
    EcdhNistP256,
    EcdhNistP384,
    EcdhNistP521,
}

/// The result of `inspect_message`: everything the app needs before the card is brought out.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DecryptionRequest {
    /// The fingerprint (hexadecimal, uppercase) of the key the message is encrypted to.
    /// Compare with `CardInfo::decryption_fingerprint` before sending the PIN.
    pub key_fingerprint: String,
    pub algorithm: DecryptAlgorithm,
    /// The data field for PSO:DECIPHER. Pass it to `decipher_apdus`.
    pub decipher_data: Vec<u8>,
    /// The sender's ephemeral ECDH point, as it appears in the message (04 ‖ X ‖ Y for the NIST
    /// curves). Empty for RSA. The Secure Enclave gets this instead of `decipher_data`, and the
    /// shared secret (the X coordinate) is passed to `finish_decrypt` as the card response.
    pub ephemeral_point: Vec<u8>,
}

/// Which kind of session key packet was used (decides the session key format).
#[derive(Clone, Copy)]
enum EskKind {
    V3,
    V6,
}

enum KeyMaterial {
    Rsa {
        modulus_len: usize,
        ciphertext: Vec<u8>,
    },
    Ecdh {
        curve: ECCCurve,
        hash: HashAlgorithm,
        alg_sym: SymmetricKeyAlgorithm,
        /// The point as it appears in the message (with the 0x40 prefix for Curve25519).
        public_point: Vec<u8>,
        wrapped_key: Vec<u8>,
    },
}

/// A PKESK packet matched to the key in the certificate it is encrypted to.
struct Target {
    fingerprint: Vec<u8>,
    kind: EskKind,
    material: KeyMaterial,
}

impl Target {
    fn algorithm(&self) -> Result<DecryptAlgorithm, CoreError> {
        Ok(match &self.material {
            KeyMaterial::Rsa { .. } => DecryptAlgorithm::Rsa,
            KeyMaterial::Ecdh { curve, .. } => match curve {
                ECCCurve::Curve25519Legacy => DecryptAlgorithm::EcdhCurve25519,
                ECCCurve::P256 => DecryptAlgorithm::EcdhNistP256,
                ECCCurve::P384 => DecryptAlgorithm::EcdhNistP384,
                ECCCurve::P521 => DecryptAlgorithm::EcdhNistP521,
                other => return Err(CoreError::unsupported(UnsupportedReason::Curve, format!("{other:?}"))),
            },
        })
    }

    /// The data field for PSO:DECIPHER (OpenPGP Card 3.4, section 7.2.11).
    fn decipher_data(&self) -> Vec<u8> {
        match &self.material {
            // Padding indicator 00 before the ciphertext, which is padded to the modulus length
            // because OpenPGP MPIs drop leading zero bytes.
            KeyMaterial::Rsa {
                modulus_len,
                ciphertext,
            } => {
                let pad = modulus_len.saturating_sub(ciphertext.len());
                let mut data = vec![0u8; 1 + pad];
                data.extend_from_slice(ciphertext);
                data
            }
            // A6 { 7F49 { 86 <ephemeral point> } }. Curve25519 is sent without the 0x40 prefix.
            KeyMaterial::Ecdh {
                curve,
                public_point,
                ..
            } => {
                let point = match curve {
                    ECCCurve::Curve25519Legacy => &public_point[1..],
                    _ => &public_point[..],
                };
                tlv::encode(0xA6, &tlv::encode(0x7F49, &tlv::encode(0x86, point)))
            }
        }
    }

    /// Turns the card's response into a session key.
    fn session_key(&self, card_response: &[u8]) -> Result<PlainSessionKey, CoreError> {
        let failed = |e: &dyn std::fmt::Display| CoreError::decrypt(e.to_string());

        // Both RSA and ECDH end up in the same form: [algorithm] || key || checksum.
        let encoded: Zeroizing<Vec<u8>> = match &self.material {
            // The card has already removed the PKCS#1 padding.
            KeyMaterial::Rsa { .. } => Zeroizing::new(card_response.to_vec()),
            // The card returns the shared secret. KDF and AES key unwrapping are done here.
            KeyMaterial::Ecdh {
                curve,
                hash,
                alg_sym,
                wrapped_key,
                ..
            } => ecdh::derive_session_key(
                card_response,
                wrapped_key,
                wrapped_key.len(),
                curve.clone(),
                *hash,
                *alg_sym,
                &self.fingerprint,
            )
            .map_err(|e| failed(&e))?,
        };

        match self.kind {
            EskKind::V3 => {
                let (&alg, rest) = encoded
                    .split_first()
                    .ok_or_else(|| CoreError::decrypt("empty response from the card"))?;
                let sym_alg = SymmetricKeyAlgorithm::from(alg);
                if sym_alg == SymmetricKeyAlgorithm::Plaintext
                    || rest.len() != sym_alg.key_size() + 2
                {
                    return Err(CoreError::decrypt("unexpected session key format"));
                }
                let (key, sum) = rest.split_last_chunk::<2>().expect("length is checked");
                checksum::simple(*sum, key).map_err(|e| failed(&e))?;
                Ok(PlainSessionKey::V3_4 {
                    sym_alg,
                    key: key.into(),
                })
            }
            EskKind::V6 => {
                let (key, sum) = encoded
                    .split_last_chunk::<2>()
                    .ok_or_else(|| CoreError::decrypt("response from the card is too short"))?;
                checksum::simple(*sum, key).map_err(|e| failed(&e))?;
                Ok(PlainSessionKey::V6 { key: key.into() })
            }
        }
    }
}

/// Tries to match one PKESK to one key. `Ok(None)` means they do not belong together.
fn match_key<K: KeyDetails>(
    pkesk: &PublicKeyEncryptedSessionKey,
    key: &K,
) -> Result<Option<Target>, CoreError> {
    if !pkesk.match_identity(key) {
        return Ok(None);
    }
    let kind = match pkesk.version() {
        PkeskVersion::V3 => EskKind::V3,
        PkeskVersion::V6 => EskKind::V6,
        PkeskVersion::Other(v) => {
            return Err(CoreError::unsupported(UnsupportedReason::PacketVersion, format!("PKESK v{v}")));
        }
    };
    let values = pkesk
        .values()
        .map_err(|e| CoreError::invalid(e.to_string()))?;

    let material = match (key.public_params(), values) {
        (PublicParams::RSA(public), PkeskBytes::Rsa { mpi }) => {
            let modulus_len = rsa::traits::PublicKeyParts::size(&public.key);
            // Shorter is fine (leading zero bytes are dropped); longer cannot be for this key,
            // and would only cost the user a session with the card.
            if mpi.as_ref().len() > modulus_len {
                return Err(CoreError::invalid(
                    "the encrypted session key is longer than the RSA key",
                ));
            }
            KeyMaterial::Rsa {
                modulus_len,
                ciphertext: mpi.as_ref().to_vec(),
            }
        }
        (
            PublicParams::ECDH(params),
            PkeskBytes::Ecdh {
                public_point,
                encrypted_session_key,
            },
        ) => {
            let (hash, alg_sym) = (&params.hash, &params.alg_sym);
            let point_len = match &params.curve_params {
                EcdhPublicParamsCurve::Curve25519Legacy { .. } => 33,
                EcdhPublicParamsCurve::P256 { .. } => 65,
                EcdhPublicParamsCurve::P384 { .. } => 97,
                EcdhPublicParamsCurve::P521 { .. } => 133,
                other => {
                    return Err(CoreError::unsupported(UnsupportedReason::Curve, format!("{:?}", other.curve())));
                }
            };
            if public_point.len() != point_len {
                return Err(CoreError::invalid("ephemeral point has the wrong length"));
            }
            KeyMaterial::Ecdh {
                curve: params.curve_params.curve(),
                hash: *hash,
                alg_sym: *alg_sym,
                public_point: public_point.as_ref().to_vec(),
                wrapped_key: encrypted_session_key.to_vec(),
            }
        }
        // An anonymous recipient (wildcard) may hit a key with a different algorithm.
        (PublicParams::RSA(_) | PublicParams::ECDH(_), _) => return Ok(None),
        // Key types the OpenPGP card does not have (X25519/X448 per RFC 9580, Elgamal, PQC),
        // and signing-only keys.
        (other, _) => {
            if pkesk.algorithm().ok() == Some(key.algorithm()) {
                return Err(CoreError::unsupported(
                    UnsupportedReason::KeyType,
                    format!("{:?}", key.algorithm()),
                ));
            }
            let _ = other;
            return Ok(None);
        }
    };

    Ok(Some(Target {
        fingerprint: key.fingerprint().as_bytes().to_vec(),
        kind,
        material,
    }))
}

fn parse_cert(armored: &str) -> Result<SignedPublicKey, CoreError> {
    crate::cert::read_cert(armored.as_bytes())
}

fn find_target(message: &Message<'_>, cert: &SignedPublicKey) -> Result<Target, CoreError> {
    let Message::Encrypted { esk, .. } = message else {
        return Err(CoreError::invalid_code(InvalidReason::NotEncrypted, "the message is not encrypted"));
    };
    // The first error is kept, so "not supported" is not hidden behind "no recipient".
    let mut first_error = None;
    for pkesk in esk.iter().filter_map(|e| match e {
        Esk::PublicKeyEncryptedSessionKey(p) => Some(p),
        _ => None,
    }) {
        // Subkeys first: the encryption key is almost always a subkey.
        let candidates = cert
            .public_subkeys
            .iter()
            .map(|sub| match_key(pkesk, &sub.key))
            .chain(std::iter::once_with(|| match_key(pkesk, &cert.primary_key)));
        for candidate in candidates {
            match candidate {
                Ok(Some(target)) => return Ok(target),
                Ok(None) => {}
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
    }
    Err(first_error.unwrap_or(CoreError::NoMatchingRecipient))
}

/// Finds what the card must decipher to open `message` (armored or binary OpenPGP).
///
/// `recipient_cert` is the public key (armored) that belongs to the card. It is needed because
/// the card does not store key IDs, and because ECDH uses its fingerprint and KDF parameters.
/// Does no I/O and does not need the card, so it can be called before the NFC session opens.
#[uniffi::export]
pub fn inspect_message(
    message: Vec<u8>,
    recipient_cert: String,
) -> Result<DecryptionRequest, CoreError> {
    let message = parse_message(&message)?;
    let cert = parse_cert(&recipient_cert)?;
    let target = find_target(&message, &cert)?;
    Ok(DecryptionRequest {
        key_fingerprint: hex_upper(&target.fingerprint),
        algorithm: target.algorithm()?,
        decipher_data: target.decipher_data(),
        ephemeral_point: match &target.material {
            KeyMaterial::Rsa { .. } => Vec::new(),
            KeyMaterial::Ecdh { public_point, .. } => public_point.clone(),
        },
    })
}

/// Completes the decryption with the card's response to PSO:DECIPHER (the data field, without
/// status word).
///
/// The same `message` and `recipient_cert` as for `inspect_message`. `known_certs` are the stored
/// public keys the signature is verified against. The core's copy of `card_response` is zeroed.
/// The limit is 50 MB of plaintext.
#[uniffi::export]
pub fn finish_decrypt(
    message: Vec<u8>,
    recipient_cert: String,
    mut card_response: Vec<u8>,
    known_certs: Vec<String>,
) -> Result<DecryptedMessage, CoreError> {
    let result = finish_decrypt_inner(&message, &recipient_cert, &card_response, &known_certs);
    card_response.zeroize();
    result
}

fn finish_decrypt_inner(
    message: &[u8],
    recipient_cert: &str,
    card_response: &[u8],
    known_certs: &[String],
) -> Result<DecryptedMessage, CoreError> {
    let failed = |e: &dyn std::fmt::Display| CoreError::decrypt(e.to_string());

    let message = parse_message(message)?;
    let cert = parse_cert(recipient_cert)?;
    let session_key = find_target(&message, &cert)?.session_key(card_response)?;

    let decrypted = message
        .decrypt_with_session_key(session_key)
        .map_err(|e| failed(&e))?;
    // Reads the whole data stream, which also checks integrity (MDC/AEAD).
    read_message(decrypted, &read_known(known_certs))
}
