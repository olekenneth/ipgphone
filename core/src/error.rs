/// Errors from the core.
///
/// The app shows text based on the reason codes (`code`), which it localises itself. `detail` is
/// meant for logs and debugging and is not shown to the user. None of the fields contain the PIN,
/// session key or plaintext.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CoreError {
    /// The input could not be parsed (armor, packets, TLV, APDU).
    #[error("invalid input ({code:?}): {detail}")]
    InvalidInput { code: InvalidReason, detail: String },
    /// The message is not encrypted to any key in the given certificate.
    #[error("the message is not encrypted to this key")]
    NoMatchingRecipient,
    /// An algorithm, curve or packet version the core does not support. `detail` is the technical
    /// name (for example the curve) and may be shown after the localised reason.
    #[error("not supported ({code:?}): {detail}")]
    Unsupported {
        code: UnsupportedReason,
        detail: String,
    },
    /// The card's response did not yield a valid session key, or the message could not be decrypted.
    #[error("decryption failed: {detail}")]
    DecryptionFailed { detail: String },
    /// The key cannot be used for what was requested.
    #[error("the key cannot be used: {code:?}")]
    UnusableKey { code: UnusableReason },
    /// Data over the size limit the core accepts.
    #[error("data too large: {size} bytes, the limit is {limit}")]
    TooLarge { size: u64, limit: u64 },
}

/// Why the input was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum InvalidReason {
    /// A private key was given where a public one was expected.
    PrivateKey,
    /// No public key was found in the data.
    NoCertificate,
    /// The data is not an encrypted message.
    NotEncrypted,
    /// The PIN has an invalid length.
    PinLength,
    /// No recipients were selected.
    NoRecipients,
    /// Everything else: broken packets, armor, TLV and card data.
    Malformed,
}

/// What is not supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UnsupportedReason {
    Curve,
    KeyType,
    PacketVersion,
    KdfAlgorithm,
    HashAlgorithm,
    /// rPGP could not create the message.
    Encryption,
    /// rPGP could not create the signature.
    Signing,
}

/// Why a key cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UnusableReason {
    Revoked,
    Expired,
    /// No valid self-signature.
    NoSelfSignature,
    /// No valid encryption key.
    NoEncryptionKey,
    /// No valid signing key.
    NoSigningKey,
}

impl CoreError {
    pub(crate) fn invalid(detail: impl Into<String>) -> Self {
        Self::InvalidInput {
            code: InvalidReason::Malformed,
            detail: detail.into(),
        }
    }

    pub(crate) fn invalid_code(code: InvalidReason, detail: impl Into<String>) -> Self {
        Self::InvalidInput {
            code,
            detail: detail.into(),
        }
    }

    pub(crate) fn unsupported(code: UnsupportedReason, detail: impl Into<String>) -> Self {
        Self::Unsupported {
            code,
            detail: detail.into(),
        }
    }

    pub(crate) fn unusable(code: UnusableReason) -> Self {
        Self::UnusableKey { code }
    }

    pub(crate) fn decrypt(detail: impl Into<String>) -> Self {
        Self::DecryptionFailed {
            detail: detail.into(),
        }
    }
}
