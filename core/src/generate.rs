//! A new OpenPGP key whose private keys live in the phone's Secure Enclave.
//!
//! The Secure Enclave only has NIST P-256, and the private key can never be read out. The key is
//! therefore a v4 key with ECDSA P-256 as the primary key (certification and signing) and ECDH
//! P-256 as the subkey (encryption). The core only gets the public points, and the two
//! self-signatures are made in two phases, as when signing with the card:
//!
//! 1. [`prepare_device_key`] builds the key packets and returns the two hashes the primary key
//!    must sign (the user ID and the subkey binding).
//! 2. The app has the Secure Enclave sign the hashes.
//! 3. [`finish_device_key`] builds the same again, checks the signatures and returns the public
//!    key.

use pgp::{
    composed::{ArmorOptions, SignedKeyDetails, SignedPublicKey, SignedPublicSubKey},
    crypto::{
        hash::HashAlgorithm, public_key::PublicKeyAlgorithm, sym::SymmetricKeyAlgorithm,
    },
    packet::{
        Features, KeyFlags, PublicKey, PublicSubkey, Signature, SignatureConfig, SignatureType,
        Subpacket, SubpacketData, UserId,
    },
    types::{
        CompressionAlgorithm, EcdhKdfType, EcdhPublicParams, EcdhPublicParamsCurve, EcdsaPublicParams, KeyDetails, KeyVersion,
        Password, PublicParams, SignedUser, Tag, Timestamp,
    },
};

use crate::{
    card::hex_upper,
    cert::{now_secs, parse_certificate_at, CertificateInfo},
    sign::{signature_bytes, CardSigner, SignAlgorithm},
    CoreError, UnsupportedReason,
};

/// The hash in both self-signatures. The Secure Enclave signs a precomputed SHA-256 hash.
const HASH: HashAlgorithm = HashAlgorithm::Sha256;

/// Longest user ID the core accepts (bytes).
const MAX_USER_ID: usize = 255;

/// The result of `prepare_device_key`: what the Secure Enclave must sign. Pass it unchanged to
/// `finish_device_key`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceKeyRequest {
    pub user_id: String,
    /// The public point of the signing key (04 ‖ X ‖ Y, 65 bytes).
    pub signing_point: Vec<u8>,
    /// The public point of the encryption key (04 ‖ X ‖ Y, 65 bytes).
    pub encryption_point: Vec<u8>,
    /// The timestamp given to the keys and signatures, in seconds since 1970.
    pub created: u64,
    /// The primary key's fingerprint (the signing key).
    pub fingerprint: String,
    /// The subkey's fingerprint (the encryption key).
    pub encryption_fingerprint: String,
    /// The SHA-256 hash the signing key must sign for the user ID.
    pub user_id_digest: Vec<u8>,
    /// The SHA-256 hash the signing key must sign for the subkey.
    pub binding_digest: Vec<u8>,
}

fn failed(e: pgp::errors::Error) -> CoreError {
    CoreError::unsupported(UnsupportedReason::Signing, e.to_string())
}

fn point(bytes: &[u8]) -> Result<p256::PublicKey, CoreError> {
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(CoreError::invalid("public point must be 04 ‖ X ‖ Y (65 bytes)"));
    }
    p256::PublicKey::from_sec1_bytes(bytes)
        .map_err(|_| CoreError::invalid("public point is not on P-256"))
}

fn check_user_id(user_id: &str) -> Result<(), CoreError> {
    if user_id.trim().is_empty() || user_id != user_id.trim() {
        return Err(CoreError::invalid("the user ID is empty or has surrounding whitespace"));
    }
    if user_id.len() > MAX_USER_ID || user_id.chars().any(char::is_control) {
        return Err(CoreError::invalid("the user ID is too long or contains control characters"));
    }
    Ok(())
}

/// The key packets and signature configurations. Built identically in both phases.
struct Parts {
    primary: PublicKey,
    subkey: PublicSubkey,
    user_id: UserId,
}

impl Parts {
    fn new(
        user_id: &str,
        signing_point: &[u8],
        encryption_point: &[u8],
        created: u64,
    ) -> Result<Self, CoreError> {
        check_user_id(user_id)?;
        if signing_point == encryption_point {
            return Err(CoreError::invalid("signing and encryption must use separate keys"));
        }
        let created = u32::try_from(created)
            .map(Timestamp::from_secs)
            .map_err(|_| CoreError::invalid("invalid timestamp"))?;
        let primary = PublicKey::new(
            KeyVersion::V4,
            PublicKeyAlgorithm::ECDSA,
            created,
            None,
            PublicParams::ECDSA(EcdsaPublicParams::P256 {
                key: point(signing_point)?,
            }),
        )
        .map_err(failed)?;
        // SHA-256 and AES-128 are the parameters GnuPG itself picks for P-256.
        let subkey = PublicSubkey::new(
            KeyVersion::V4,
            PublicKeyAlgorithm::ECDH,
            created,
            None,
            PublicParams::ECDH(EcdhPublicParams {
                curve_params: EcdhPublicParamsCurve::P256 {
                    p: point(encryption_point)?,
                },
                hash: HashAlgorithm::Sha256,
                alg_sym: SymmetricKeyAlgorithm::AES128,
                ecdh_kdf_type: EcdhKdfType::Native,
            }),
        )
        .map_err(failed)?;
        let user_id = UserId::from_str(Default::default(), user_id).map_err(failed)?;
        Ok(Self {
            primary,
            subkey,
            user_id,
        })
    }

    fn created(&self) -> Timestamp {
        self.primary.created_at()
    }

    fn base_config(&self, typ: SignatureType) -> Result<SignatureConfig, CoreError> {
        let mut config = SignatureConfig::v4(typ, PublicKeyAlgorithm::ECDSA, HASH);
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(self.created()))
                .map_err(failed)?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(self.primary.fingerprint()))
                .map_err(failed)?,
        ];
        config.unhashed_subpackets =
            vec![
                Subpacket::regular(SubpacketData::IssuerKeyId(self.primary.legacy_key_id()))
                    .map_err(failed)?,
            ];
        Ok(config)
    }

    /// The self-signature on the user ID: certification and signing, and only what the core
    /// itself can decrypt (SEIPD v1, AES).
    fn user_id_config(&self) -> Result<SignatureConfig, CoreError> {
        let mut config = self.base_config(SignatureType::CertPositive)?;
        let mut flags = KeyFlags::default();
        flags.set_certify(true);
        flags.set_sign(true);
        let mut features = Features::default();
        features.set_seipd_v1(true);
        for data in [
            SubpacketData::KeyFlags(flags),
            SubpacketData::Features(features),
            SubpacketData::PreferredSymmetricAlgorithms(
                [
                    SymmetricKeyAlgorithm::AES256,
                    SymmetricKeyAlgorithm::AES192,
                    SymmetricKeyAlgorithm::AES128,
                ]
                .into_iter()
                .collect(),
            ),
            SubpacketData::PreferredHashAlgorithms(
                [
                    HashAlgorithm::Sha256,
                    HashAlgorithm::Sha384,
                    HashAlgorithm::Sha512,
                ]
                .into_iter()
                .collect(),
            ),
            SubpacketData::PreferredCompressionAlgorithms(
                [
                    CompressionAlgorithm::Uncompressed,
                    CompressionAlgorithm::ZLIB,
                    CompressionAlgorithm::ZIP,
                ]
                .into_iter()
                .collect(),
            ),
            SubpacketData::IsPrimary(true),
        ] {
            config
                .hashed_subpackets
                .push(Subpacket::regular(data).map_err(failed)?);
        }
        Ok(config)
    }

    /// The binding of the encryption subkey.
    fn binding_config(&self) -> Result<SignatureConfig, CoreError> {
        let mut config = self.base_config(SignatureType::SubkeyBinding)?;
        let mut flags = KeyFlags::default();
        flags.set_encrypt_comms(true);
        flags.set_encrypt_storage(true);
        config
            .hashed_subpackets
            .push(Subpacket::regular(SubpacketData::KeyFlags(flags)).map_err(failed)?);
        Ok(config)
    }

    fn sign_user_id(&self, signer: &CardSigner<'_>) -> pgp::errors::Result<Signature> {
        let config = self.user_id_config().map_err(|e| e.to_string())?;
        config.sign_certification(
            signer,
            &self.primary,
            &Password::empty(),
            Tag::UserId,
            &self.user_id,
        )
    }

    fn sign_binding(&self, signer: &CardSigner<'_>) -> pgp::errors::Result<Signature> {
        let config = self.binding_config().map_err(|e| e.to_string())?;
        config.sign_subkey_binding(signer, &self.primary, &Password::empty(), &self.subkey)
    }

    /// The hashes the primary key must sign: (user ID, binding).
    fn digests(&self) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
        let capture = |sign: &dyn Fn(&CardSigner<'_>) -> pgp::errors::Result<Signature>| {
            let signer = CardSigner::capturing(&self.primary, HASH);
            let result = sign(&signer);
            match (signer.captured(), result) {
                (Some(digest), _) => Ok(digest),
                (None, Err(e)) => Err(failed(e)),
                (None, Ok(_)) => Err(CoreError::unsupported(
                    UnsupportedReason::Signing,
                    "no hash found",
                )),
            }
        };
        Ok((
            capture(&|signer| self.sign_user_id(signer))?,
            capture(&|signer| self.sign_binding(signer))?,
        ))
    }
}

/// Prepares a new key from two public P-256 points created in the Secure Enclave.
///
/// `user_id` is usually "Name <email>". The points are as `SecKeyCopyExternalRepresentation`
/// returns them (04 ‖ X ‖ Y). Does no I/O.
#[uniffi::export]
pub fn prepare_device_key(
    user_id: String,
    signing_point: Vec<u8>,
    encryption_point: Vec<u8>,
) -> Result<DeviceKeyRequest, CoreError> {
    prepare_device_key_at(user_id, signing_point, encryption_point, now_secs())
}

/// Same as `prepare_device_key`, but with a given time (seconds since 1970).
#[uniffi::export]
pub fn prepare_device_key_at(
    user_id: String,
    signing_point: Vec<u8>,
    encryption_point: Vec<u8>,
    created: u64,
) -> Result<DeviceKeyRequest, CoreError> {
    let parts = Parts::new(&user_id, &signing_point, &encryption_point, created)?;
    let (user_id_digest, binding_digest) = parts.digests()?;
    Ok(DeviceKeyRequest {
        fingerprint: hex_upper(parts.primary.fingerprint().as_bytes()),
        encryption_fingerprint: hex_upper(parts.subkey.fingerprint().as_bytes()),
        user_id,
        signing_point,
        encryption_point,
        created,
        user_id_digest,
        binding_digest,
    })
}

/// Assembles the public key with the two signatures from the Secure Enclave.
///
/// The signatures are r ‖ s (64 bytes), in the same order as the hashes in the request. Both are
/// checked against the signing key, and the result is parsed again before it is returned.
#[uniffi::export]
pub fn finish_device_key(
    request: DeviceKeyRequest,
    user_id_signature: Vec<u8>,
    binding_signature: Vec<u8>,
) -> Result<CertificateInfo, CoreError> {
    let parts = Parts::new(
        &request.user_id,
        &request.signing_point,
        &request.encryption_point,
        request.created,
    )?;
    let (user_id_digest, binding_digest) = parts.digests()?;
    if user_id_digest != request.user_id_digest || binding_digest != request.binding_digest {
        return Err(CoreError::invalid("the request has changed since it was created"));
    }

    let replay = |digest: Vec<u8>, raw: &[u8]| -> Result<CardSigner<'_>, CoreError> {
        let signature = signature_bytes(SignAlgorithm::EcdsaNistP256, &parts.primary, raw)?;
        pgp::types::VerifyingKey::verify(&parts.primary, HASH, &digest, &signature).map_err(
            |_| CoreError::invalid("the Secure Enclave signature does not match the key"),
        )?;
        Ok(CardSigner::replaying(&parts.primary, HASH, digest, signature))
    };
    let user_signature = parts
        .sign_user_id(&replay(user_id_digest, &user_id_signature)?)
        .map_err(failed)?;
    let binding = parts
        .sign_binding(&replay(binding_digest, &binding_signature)?)
        .map_err(failed)?;

    let cert = SignedPublicKey::new(
        parts.primary.clone(),
        SignedKeyDetails::new(
            Vec::new(),
            Vec::new(),
            vec![SignedUser::new(parts.user_id.clone(), vec![user_signature])],
            Vec::new(),
        ),
        vec![SignedPublicSubKey::new(parts.subkey.clone(), vec![binding])],
    );
    let armored = cert
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| CoreError::invalid(format!("public key: {e}")))?;

    // The key must be usable as is: the right fingerprint, and both signing and encryption
    // with the two keys from the Secure Enclave.
    let info = parse_certificate_at(armored.into_bytes(), request.created)?;
    if info.fingerprint != request.fingerprint
        || info.signing_fingerprint.as_deref() != Some(request.fingerprint.as_str())
        || info.encryption_fingerprint.as_deref() != Some(request.encryption_fingerprint.as_str())
    {
        return Err(CoreError::invalid("the new key cannot be used"));
    }
    Ok(info)
}
