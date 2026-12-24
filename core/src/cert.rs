//! Public keys (certificates): import, validity assessment and encryption.
//!
//! rPGP does not check expiry, revocation or key flags itself, so that is done here. Only
//! self-signatures that verify count. Third-party signatures (as added by keyservers and
//! acquaintances) are skipped instead of rejecting the whole key.

use std::time::{SystemTime, UNIX_EPOCH};

use pgp::{
    composed::{ArmorOptions, Deserializable, SignedPublicKey, SignedPublicSubKey},
    crypto::{ecc_curve::ECCCurve, sym::SymmetricKeyAlgorithm},
    packet::{KeyFlags, Signature, SignatureType, SubpacketData},
    ser::Serialize,
    types::{EcdhPublicParamsCurve, KeyDetails, PublicParams, Tag},
};

use crate::{card::hex_upper, CoreError, InvalidReason, UnsupportedReason, UnusableReason};

/// What a key is flagged for, read from the newest valid self-signature or binding signature.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, uniffi::Record)]
pub struct KeyUsage {
    pub certify: bool,
    pub sign: bool,
    pub encrypt: bool,
    pub authenticate: bool,
}

impl From<&KeyFlags> for KeyUsage {
    fn from(flags: &KeyFlags) -> Self {
        Self {
            certify: flags.certify(),
            sign: flags.sign(),
            encrypt: flags.encrypt_comms() || flags.encrypt_storage(),
            authenticate: flags.authentication(),
        }
    }
}

/// A subkey as the key details show it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SubkeyInfo {
    pub fingerprint: String,
    pub algorithm: String,
    /// Creation time, in seconds since 1970.
    pub created: u64,
    /// Expiry time in seconds since 1970. `None` when it does not expire.
    pub expires: Option<u64>,
    pub revoked: bool,
    pub expired: bool,
    /// Has a binding signature from the primary key that verifies.
    pub bound: bool,
    /// Empty when the subkey is not bound.
    pub usage: KeyUsage,
}

/// What the app shows and stores about an imported public key.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CertificateInfo {
    /// The primary key's fingerprint (hexadecimal, uppercase). Identifies the key.
    pub fingerprint: String,
    /// User IDs with a valid self-signature, the primary one first.
    pub user_ids: Vec<String>,
    /// The primary key's algorithm, e.g. "RSA 4096" or "Ed25519".
    pub algorithm: String,
    /// Creation time, in seconds since 1970.
    pub created: u64,
    /// Expiry time of the primary key in seconds since 1970. `None` when it does not expire.
    pub expires: Option<u64>,
    pub revoked: bool,
    pub expired: bool,
    /// The key `encrypt_message` will use. `None` when the key cannot be encrypted to
    /// (revoked, expired or without an encryption key).
    pub encryption_fingerprint: Option<String>,
    pub encryption_algorithm: Option<String>,
    /// The key `prepare_signature` will use when the card does not report one. `None` when the
    /// key cannot sign.
    pub signing_fingerprint: Option<String>,
    /// Fingerprints of all subkeys, including invalid ones. Used to match the key to the slots
    /// on a card.
    pub subkey_fingerprints: Vec<String>,
    /// What the primary key is flagged for.
    pub primary_usage: KeyUsage,
    /// All subkeys with algorithm, usage and validity, in the order they appear in the key.
    pub subkeys: Vec<SubkeyInfo>,
    /// The key re-armored. This is the form to store and pass to the other functions.
    pub armored: String,
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn created_of(sig: &Signature) -> u32 {
    sig.created().map(|t| t.as_secs()).unwrap_or(0)
}

fn expiry(key_created: u64, sig: &Signature) -> Option<u64> {
    sig.key_expiration_time()
        .and_then(|d| d.as_secs())
        .map(|secs| key_created + u64::from(secs))
}

fn curve_name(curve: &ECCCurve) -> String {
    match curve {
        ECCCurve::Curve25519Legacy => "cv25519".into(),
        ECCCurve::Ed25519Legacy => "Ed25519".into(),
        ECCCurve::P256 => "NIST P-256".into(),
        ECCCurve::P384 => "NIST P-384".into(),
        ECCCurve::P521 => "NIST P-521".into(),
        ECCCurve::BrainpoolP256r1 => "brainpoolP256r1".into(),
        ECCCurve::BrainpoolP384r1 => "brainpoolP384r1".into(),
        ECCCurve::BrainpoolP512r1 => "brainpoolP512r1".into(),
        ECCCurve::Secp256k1 => "secp256k1".into(),
        other => format!("{other:?}"),
    }
}

fn algorithm_name<K: KeyDetails>(key: &K) -> String {
    match key.public_params() {
        PublicParams::RSA(p) => {
            format!("RSA {}", rsa::traits::PublicKeyParts::size(&p.key) * 8)
        }
        PublicParams::ECDH(p) => match &p.curve_params {
            EcdhPublicParamsCurve::Curve25519Legacy { .. } => "cv25519".into(),
            other => curve_name(&other.curve()),
        },
        PublicParams::ECDSA(p) => curve_name(&p.curve()),
        PublicParams::EdDSALegacy(_) | PublicParams::Ed25519(_) => "Ed25519".into(),
        PublicParams::X25519(_) => "X25519".into(),
        PublicParams::X448(_) => "X448".into(),
        PublicParams::Ed448(_) => "Ed448".into(),
        _ => format!("{:?}", key.algorithm()),
    }
}

/// The primary key's state, read from valid self-signatures.
struct Primary {
    user_ids: Vec<String>,
    expires: Option<u64>,
    revoked: bool,
    can_encrypt: bool,
    usage: KeyUsage,
    /// Whether the primary key may sign messages; see `may_sign`.
    can_sign: bool,
}

/// Tells whether a self-signature lets the primary key sign messages. A self-signature without
/// key flags does not restrict the key (old keys have none, and GnuPG reads them the same way);
/// one with key flags must have the signing flag.
fn may_sign(sig: &Signature) -> bool {
    let has_flags = sig.config().is_some_and(|config| {
        config
            .hashed_subpackets()
            .any(|p| matches!(p.data, SubpacketData::KeyFlags(_)))
    });
    !has_flags || sig.key_flags().sign()
}

fn evaluate_primary(cert: &SignedPublicKey) -> Primary {
    let key = &cert.primary_key;
    let key_created = u64::from(key.created_at().as_secs());

    let revoked =
        cert.details.revocation_signatures.iter().any(|sig| {
            sig.typ() == Some(SignatureType::KeyRevocation) && sig.verify_key(key).is_ok()
        });

    // The newest valid self-signature decides expiry and flags. Direct key signatures and the
    // signature on the primary user ID are weighed equally; the newest wins.
    let mut newest: Option<(&Signature, bool)> = None; // (signature, on primary user ID)
    fn consider<'a>(
        newest: &mut Option<(&'a Signature, bool)>,
        sig: &'a Signature,
        primary_uid: bool,
    ) {
        let better = match newest {
            None => true,
            Some((old, old_primary)) => {
                (primary_uid, created_of(sig)) > (*old_primary, created_of(old))
            }
        };
        if better {
            *newest = Some((sig, primary_uid));
        }
    }

    let mut users: Vec<(bool, String)> = Vec::new();
    for user in &cert.details.users {
        let valid: Vec<&Signature> = user
            .signatures
            .iter()
            .filter(|sig| sig.verify_certification(key, Tag::UserId, &user.id).is_ok())
            .collect();
        let Some(latest) = valid.iter().copied().max_by_key(|sig| created_of(sig)) else {
            continue; // no valid self-signature
        };
        if latest.typ() == Some(SignatureType::CertRevocation) {
            continue; // the user ID is revoked
        }
        let is_primary = latest.is_primary();
        consider(&mut newest, latest, is_primary);
        users.push((
            is_primary,
            String::from_utf8_lossy(user.id.id()).into_owned(),
        ));
    }
    for sig in &cert.details.direct_signatures {
        if sig.typ() == Some(SignatureType::Key) && sig.verify_key(key).is_ok() {
            consider(&mut newest, sig, false);
        }
    }

    // Stable sort: primary user ID first, otherwise the order in the key.
    users.sort_by_key(|(is_primary, _)| !is_primary);

    // Without a valid self-signature nothing says what the key may be used for.
    let (expires, usage, can_sign) = match newest {
        Some((sig, _)) => (
            expiry(key_created, sig),
            KeyUsage::from(&sig.key_flags()),
            may_sign(sig),
        ),
        None => (None, KeyUsage::default(), false),
    };

    Primary {
        user_ids: users.into_iter().map(|(_, id)| id).collect(),
        expires,
        revoked,
        can_encrypt: usage.encrypt,
        usage,
        can_sign,
    }
}

/// The newest valid binding signature for the subkey, and whether it is revoked.
fn subkey_binding<'a>(
    cert: &SignedPublicKey,
    sub: &'a SignedPublicSubKey,
) -> (Option<&'a Signature>, bool) {
    let primary = &cert.primary_key;
    let valid = |sig: &&Signature| sig.verify_subkey_binding(primary, &sub.key).is_ok();
    // A subkey flagged for signing must itself have accepted the primary key (back signature,
    // RFC 4880 5.2.1). Otherwise anyone could bind someone else's signing key to their own
    // primary key and have the other person's signatures attributed to them. rPGP's
    // `verify_subkey_binding` does not check this itself.
    let back_signed = |sig: &&Signature| {
        !sig.key_flags().sign()
            || sig
                .embedded_signature()
                .is_some_and(|back| back.verify_primary_key_binding(&sub.key, primary).is_ok())
    };
    let revoked = sub
        .signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::SubkeyRevocation))
        .any(|sig| valid(&sig));
    let binding = sub
        .signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::SubkeyBinding))
        .filter(valid)
        .filter(back_signed)
        .max_by_key(|sig| created_of(sig));
    (binding, revoked)
}

pub(crate) fn describe_subkey(cert: &SignedPublicKey, sub: &SignedPublicSubKey, now: u64) -> SubkeyInfo {
    let (binding, revoked) = subkey_binding(cert, sub);
    let created = u64::from(sub.key.created_at().as_secs());
    let expires = binding.and_then(|sig| expiry(created, sig));
    SubkeyInfo {
        fingerprint: hex_upper(sub.key.fingerprint().as_bytes()),
        algorithm: algorithm_name(&sub.key),
        created,
        expires,
        revoked,
        expired: expires.is_some_and(|at| at <= now),
        bound: binding.is_some(),
        usage: binding
            .map(|sig| KeyUsage::from(&sig.key_flags()))
            .unwrap_or_default(),
    }
}

/// Tells whether the key could make a valid signature at time `at` (the signature's creation
/// time): the primary key is not revoked, existed and had not expired then, and the key that
/// signed may sign messages: the primary key by its self-signature, a subkey by being bound
/// (with a back signature), flagged for signing, not revoked and not expired then. Any
/// revocation counts as invalid, also for older signatures, since the reason may be that the key
/// was compromised.
pub(crate) fn valid_signer_at(
    cert: &SignedPublicKey,
    sub: Option<&SignedPublicSubKey>,
    at: u64,
) -> bool {
    let primary = evaluate_primary(cert);
    let primary_created = u64::from(cert.primary_key.created_at().as_secs());
    if primary.revoked || at < primary_created || primary.expires.is_some_and(|e| e <= at) {
        return false;
    }
    let Some(sub) = sub else {
        return primary.can_sign;
    };
    let info = describe_subkey(cert, sub, at);
    info.bound && !info.revoked && !info.expired && info.usage.sign && at >= info.created
}

/// Tells whether the subkey can be encrypted to now. Returns its creation time when it can.
fn usable_encryption_subkey(
    cert: &SignedPublicKey,
    sub: &SignedPublicSubKey,
    now: u64,
) -> Option<u64> {
    let (binding, revoked) = subkey_binding(cert, sub);
    if revoked {
        return None;
    }
    let binding = binding?;

    let flags = binding.key_flags();
    if !(flags.encrypt_comms() || flags.encrypt_storage()) {
        return None;
    }
    let created = u64::from(sub.key.created_at().as_secs());
    if expiry(created, binding).is_some_and(|at| at <= now) {
        return None;
    }
    matches!(
        sub.key.public_params(),
        PublicParams::RSA(_)
            | PublicParams::ECDH(_)
            | PublicParams::X25519(_)
            | PublicParams::X448(_)
    )
    .then_some(created)
}

/// The key to encrypt to.
enum EncryptionTarget<'a> {
    Subkey(&'a SignedPublicSubKey),
    Primary,
}

/// Picks the encryption key: the newest usable subkey, otherwise the primary key if it is itself
/// flagged for encryption (old RSA keys without subkeys).
fn encryption_target<'a>(
    cert: &'a SignedPublicKey,
    primary: &Primary,
    now: u64,
) -> Result<EncryptionTarget<'a>, CoreError> {
    if primary.revoked {
        return Err(CoreError::unusable(UnusableReason::Revoked));
    }
    if primary.expires.is_some_and(|at| at <= now) {
        return Err(CoreError::unusable(UnusableReason::Expired));
    }
    if primary.user_ids.is_empty() && cert.details.direct_signatures.is_empty() {
        return Err(CoreError::unusable(UnusableReason::NoSelfSignature));
    }
    let newest = cert
        .public_subkeys
        .iter()
        .filter_map(|sub| usable_encryption_subkey(cert, sub, now).map(|created| (created, sub)))
        .max_by_key(|(created, _)| *created);
    if let Some((_, sub)) = newest {
        return Ok(EncryptionTarget::Subkey(sub));
    }
    if primary.can_encrypt && matches!(cert.primary_key.public_params(), PublicParams::RSA(_)) {
        return Ok(EncryptionTarget::Primary);
    }
    Err(CoreError::unusable(UnusableReason::NoEncryptionKey))
}

/// The key that signs.
pub(crate) enum SigningTarget<'a> {
    Subkey(&'a SignedPublicSubKey),
    Primary,
}

fn can_sign_params(params: &PublicParams) -> bool {
    matches!(
        params,
        PublicParams::RSA(_)
            | PublicParams::EdDSALegacy(_)
            | PublicParams::ECDSA(_)
            | PublicParams::Ed25519(_)
    )
}

/// Picks the signing key: `wanted` (the fingerprint in the card's signing slot) when it is a valid
/// signing key in the certificate, otherwise the newest valid signing subkey, otherwise the
/// primary key if it is flagged for signing.
pub(crate) fn signing_key<'a>(
    cert: &'a SignedPublicKey,
    wanted: Option<&str>,
    now: u64,
) -> Result<SigningTarget<'a>, CoreError> {
    let primary = evaluate_primary(cert);
    if primary.revoked {
        return Err(CoreError::unusable(UnusableReason::Revoked));
    }
    if primary.expires.is_some_and(|at| at <= now) {
        return Err(CoreError::unusable(UnusableReason::Expired));
    }
    if primary.user_ids.is_empty() && cert.details.direct_signatures.is_empty() {
        return Err(CoreError::unusable(UnusableReason::NoSelfSignature));
    }
    let mut subkeys: Vec<(u64, &SignedPublicSubKey)> = cert
        .public_subkeys
        .iter()
        .filter(|sub| {
            let info = describe_subkey(cert, sub, now);
            info.bound
                && !info.revoked
                && !info.expired
                && info.usage.sign
                && can_sign_params(sub.key.public_params())
        })
        .map(|sub| (u64::from(sub.key.created_at().as_secs()), sub))
        .collect();
    subkeys.sort_by_key(|(created, _)| std::cmp::Reverse(*created));
    let primary_ok = primary.usage.sign && can_sign_params(cert.primary_key.public_params());

    let fingerprint_of = |key: &dyn KeyDetails| hex_upper(key.fingerprint().as_bytes());
    if let Some(wanted) = wanted {
        if let Some((_, sub)) = subkeys
            .iter()
            .find(|(_, sub)| fingerprint_of(&sub.key).eq_ignore_ascii_case(wanted))
        {
            return Ok(SigningTarget::Subkey(sub));
        }
        if primary_ok && fingerprint_of(&cert.primary_key).eq_ignore_ascii_case(wanted) {
            return Ok(SigningTarget::Primary);
        }
        return Err(CoreError::unusable(UnusableReason::NoSigningKey));
    }
    if let Some((_, sub)) = subkeys.first() {
        return Ok(SigningTarget::Subkey(sub));
    }
    if primary_ok {
        return Ok(SigningTarget::Primary);
    }
    Err(CoreError::unusable(UnusableReason::NoSigningKey))
}

/// A recipient's encryption key, ready to be put in a message.
pub(crate) struct RecipientKey<'a>(EncryptionTarget<'a>, &'a SignedPublicKey);

impl RecipientKey<'_> {
    /// The session key encrypted to the recipient.
    pub(crate) fn pkesk(
        &self,
        rng: &mut rand::rngs::ThreadRng,
        session_key: &pgp::composed::RawSessionKey,
        alg: SymmetricKeyAlgorithm,
    ) -> Result<pgp::packet::PublicKeyEncryptedSessionKey, CoreError> {
        use pgp::packet::PublicKeyEncryptedSessionKey as Pkesk;
        let failed =
            |e: pgp::errors::Error| CoreError::unsupported(UnsupportedReason::Encryption, e.to_string());
        match self.0 {
            EncryptionTarget::Subkey(sub) => Pkesk::from_session_key_v3(rng, session_key, alg, sub, false),
            EncryptionTarget::Primary => {
                Pkesk::from_session_key_v3(rng, session_key, alg, &self.1.primary_key, false)
            }
        }
        .map_err(failed)
    }
}

/// The encryption keys for all recipients. One unusable recipient fails them all.
pub(crate) fn encryption_keys(
    certs: &[SignedPublicKey],
    now: u64,
) -> Result<Vec<RecipientKey<'_>>, CoreError> {
    if certs.is_empty() {
        return Err(CoreError::invalid_code(InvalidReason::NoRecipients, "no recipients"));
    }
    certs
        .iter()
        .map(|cert| {
            let primary = evaluate_primary(cert);
            encryption_target(cert, &primary, now).map(|target| RecipientKey(target, cert))
        })
        .collect()
}

/// Reads one or more public keys, armored (including several consecutive blocks) or binary.
/// Keys that cannot be read are skipped. Fails only when none could be read.
pub(crate) fn read_certs(data: &[u8]) -> Result<Vec<SignedPublicKey>, CoreError> {
    const PUBLIC: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
    const PRIVATE: &str = "-----BEGIN PGP PRIVATE KEY BLOCK-----";
    crate::verify::check_input(data.len())?;
    let err = |e: pgp::errors::Error| CoreError::invalid(format!("public key: {e}"));
    let none = || CoreError::invalid_code(InvalidReason::NoCertificate, "no public key found");

    // Skip whitespace and a BOM before an armored block.
    let text = std::str::from_utf8(data)
        .ok()
        .map(|t| t.trim_start_matches('\u{feff}').trim())
        .filter(|t| t.contains("-----BEGIN PGP"));
    let Some(text) = text else {
        let mut keys = Vec::new();
        let mut first_error = None;
        for key in SignedPublicKey::from_bytes_many(data).map_err(err)? {
            match key {
                Ok(key) => keys.push(key),
                Err(e) => {
                    first_error.get_or_insert(err(e));
                }
            }
        }
        return match (keys.is_empty(), first_error) {
            (false, _) => Ok(keys),
            (true, Some(e)) => Err(e),
            (true, None) => Err(none()),
        };
    };

    let mut keys = Vec::new();
    let mut first_error = None;
    let mut saw_private = false;
    // Each block is parsed on its own, so several exports pasted one after another work.
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN PGP") {
        let block = &rest[start..];
        let end = block[1..]
            .find("-----BEGIN PGP")
            .map_or(block.len(), |i| i + 1);
        let (current, next) = block.split_at(end);
        rest = next;
        if current.starts_with(PRIVATE) {
            saw_private = true;
            continue;
        }
        if !current.starts_with(PUBLIC) {
            continue;
        }
        match SignedPublicKey::from_string_many(current) {
            Ok((iter, _headers)) => {
                for key in iter {
                    match key {
                        Ok(key) => keys.push(key),
                        Err(e) => {
                            first_error.get_or_insert(err(e));
                        }
                    }
                }
            }
            Err(e) => {
                first_error.get_or_insert(err(e));
            }
        }
    }
    if !keys.is_empty() {
        return Ok(keys);
    }
    if saw_private {
        return Err(CoreError::invalid_code(
            InvalidReason::PrivateKey,
            "private key, not public",
        ));
    }
    Err(first_error.unwrap_or_else(none))
}

/// Reads the first public key in the data.
pub(crate) fn read_cert(data: &[u8]) -> Result<SignedPublicKey, CoreError> {
    read_certs(data)?
        .into_iter()
        .next()
        .ok_or_else(|| CoreError::invalid_code(InvalidReason::NoCertificate, "no public key found"))
}

fn describe(cert: &SignedPublicKey, now: u64) -> Result<CertificateInfo, CoreError> {
    let primary = evaluate_primary(cert);
    let (encryption_fingerprint, encryption_algorithm) =
        match encryption_target(cert, &primary, now) {
            Ok(EncryptionTarget::Subkey(sub)) => (
                Some(hex_upper(sub.key.fingerprint().as_bytes())),
                Some(algorithm_name(&sub.key)),
            ),
            Ok(EncryptionTarget::Primary) => (
                Some(hex_upper(cert.primary_key.fingerprint().as_bytes())),
                Some(algorithm_name(&cert.primary_key)),
            ),
            Err(_) => (None, None),
        };
    let armored = cert
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| CoreError::invalid(format!("public key: {e}")))?;

    let signing_fingerprint = match signing_key(cert, None, now) {
        Ok(SigningTarget::Subkey(sub)) => Some(hex_upper(sub.key.fingerprint().as_bytes())),
        Ok(SigningTarget::Primary) => Some(hex_upper(cert.primary_key.fingerprint().as_bytes())),
        Err(_) => None,
    };
    Ok(CertificateInfo {
        signing_fingerprint,
        fingerprint: hex_upper(cert.primary_key.fingerprint().as_bytes()),
        algorithm: algorithm_name(&cert.primary_key),
        created: u64::from(cert.primary_key.created_at().as_secs()),
        expired: primary.expires.is_some_and(|at| at <= now),
        expires: primary.expires,
        revoked: primary.revoked,
        user_ids: primary.user_ids,
        encryption_fingerprint,
        encryption_algorithm,
        subkey_fingerprints: cert
            .public_subkeys
            .iter()
            .map(|sub| hex_upper(sub.key.fingerprint().as_bytes()))
            .collect(),
        primary_usage: primary.usage,
        subkeys: cert
            .public_subkeys
            .iter()
            .map(|sub| describe_subkey(cert, sub, now))
            .collect(),
        armored,
    })
}

/// Parses a public key, armored text or binary (as a URL on the card may serve it).
///
/// Assesses expiry and revocation against the current time. Call it again when the key list is
/// shown, so a key that has expired since import gets flagged.
#[uniffi::export]
pub fn parse_certificate(data: Vec<u8>) -> Result<CertificateInfo, CoreError> {
    describe(&read_cert(&data)?, now_secs())
}

/// Parses all public keys in the data (a keyring, or several consecutive armored blocks). Keys
/// that cannot be read are skipped; fails only when none could be read.
#[uniffi::export]
pub fn parse_certificates(data: Vec<u8>) -> Result<Vec<CertificateInfo>, CoreError> {
    let now = now_secs();
    read_certs(&data)?
        .iter()
        .map(|cert| describe(cert, now))
        .collect()
}

/// Same as `parse_certificate`, but with a given time (seconds since 1970).
#[uniffi::export]
pub fn parse_certificate_at(data: Vec<u8>, now: u64) -> Result<CertificateInfo, CoreError> {
    describe(&read_cert(&data)?, now)
}

/// The valid signatures among `all`, without duplicates, oldest first. The order depends only on
/// the signatures themselves, so merging gives the same verdict whichever copy came first.
fn merged_signatures<'a>(
    all: impl Iterator<Item = &'a Signature>,
    valid: impl Fn(&Signature) -> bool,
) -> Result<Vec<Signature>, CoreError> {
    let mut out: Vec<(u32, Vec<u8>, Signature)> = Vec::new();
    for sig in all {
        let bytes = sig
            .to_bytes()
            .map_err(|e| CoreError::invalid(format!("signature: {e}")))?;
        if out.iter().any(|(_, seen, _)| *seen == bytes) || !valid(sig) {
            continue;
        }
        out.push((created_of(sig), bytes, sig.clone()));
    }
    out.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    Ok(out.into_iter().map(|(_, _, sig)| sig).collect())
}

/// The distinct values in both slices, those in `a` first.
fn union_by<'a, T, K: PartialEq>(a: &'a [T], b: &'a [T], key: impl Fn(&T) -> K) -> Vec<&'a T> {
    let mut out: Vec<&T> = Vec::new();
    for item in a.iter().chain(b) {
        if !out.iter().any(|seen| key(seen) == key(item)) {
            out.push(item);
        }
    }
    out
}

fn merge(a: &SignedPublicKey, b: &SignedPublicKey) -> Result<SignedPublicKey, CoreError> {
    let key = &a.primary_key;
    if key.fingerprint() != b.primary_key.fingerprint() {
        return Err(CoreError::invalid("cannot merge two different keys"));
    }
    let mut out = a.clone();
    let both = [a, b];

    // Revocations and direct key signatures are told apart by type, not by where they were found.
    let direct = |wanted: SignatureType| {
        merged_signatures(
            both.iter().flat_map(|c| {
                c.details
                    .revocation_signatures
                    .iter()
                    .chain(&c.details.direct_signatures)
            }),
            |sig| sig.typ() == Some(wanted) && sig.verify_key(key).is_ok(),
        )
    };
    out.details.revocation_signatures = direct(SignatureType::KeyRevocation)?;
    out.details.direct_signatures = direct(SignatureType::Key)?;

    out.details.users = Vec::new();
    for user in union_by(&a.details.users, &b.details.users, |u| u.id.id().to_vec()) {
        let mut merged = user.clone();
        merged.signatures = merged_signatures(
            both.iter()
                .flat_map(|c| &c.details.users)
                .filter(|other| other.id.id() == user.id.id())
                .flat_map(|other| &other.signatures),
            |sig| sig.verify_certification(key, Tag::UserId, &user.id).is_ok(),
        )?;
        if !merged.signatures.is_empty() {
            out.details.users.push(merged);
        }
    }
    // User attributes (photos) are neither shown nor used by the app.
    out.details.user_attributes = Vec::new();

    out.public_subkeys = Vec::new();
    for sub in union_by(&a.public_subkeys, &b.public_subkeys, |s| s.key.fingerprint()) {
        let mut merged = sub.clone();
        merged.signatures = merged_signatures(
            both.iter()
                .flat_map(|c| &c.public_subkeys)
                .filter(|other| other.key.fingerprint() == sub.key.fingerprint())
                .flat_map(|other| &other.signatures),
            |sig| {
                matches!(
                    sig.typ(),
                    Some(SignatureType::SubkeyBinding | SignatureType::SubkeyRevocation)
                ) && sig.verify_subkey_binding(key, &sub.key).is_ok()
            },
        )?;
        // A subkey the primary key has not signed for is not part of the key.
        if !merged.signatures.is_empty() {
            out.public_subkeys.push(merged);
        }
    }
    Ok(out)
}

/// Merges two copies of the same public key and returns the result armored.
///
/// The result has the user IDs, subkeys, self-signatures and revocations of both copies, so an
/// old copy can never undo a revocation or remove a subkey. Only signatures the primary key made
/// and that verify are kept; signatures from other people are dropped. Fails when the two have
/// different primary keys.
#[uniffi::export]
pub fn merge_certificates(saved: String, incoming: String) -> Result<String, CoreError> {
    merge(&read_cert(saved.as_bytes())?, &read_cert(incoming.as_bytes())?)?
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| CoreError::invalid(format!("public key: {e}")))
}

/// Encrypts `plaintext` to all recipients and returns an armored message.
///
/// `recipient_certs` are public keys (armored). Fails with `UnusableKey` if any of them is
/// revoked, expired or lacks an encryption key: then nothing is encrypted to anyone.
/// The message is not signed. The format is SEIPD v1 with AES-256, which GnuPG and others read.
#[uniffi::export]
pub fn encrypt_message(
    plaintext: Vec<u8>,
    recipient_certs: Vec<String>,
) -> Result<String, CoreError> {
    encrypt_at(plaintext, &recipient_certs, now_secs())
}

pub(crate) fn encrypt_at(
    plaintext: Vec<u8>,
    recipient_certs: &[String],
    now: u64,
) -> Result<String, CoreError> {
    let bytes = encrypt_data_at(plaintext, "", recipient_certs, true, now)?;
    String::from_utf8(bytes).map_err(|_| CoreError::invalid("armored message is not UTF-8"))
}

/// Encrypts `data` to all recipients. `file_name` goes into the literal data packet (empty for
/// text). `armored` gives armored text (UTF-8), otherwise binary OpenPGP (a `.gpg` file). The
/// message is not signed. The limit is 50 MB.
#[uniffi::export]
pub fn encrypt_data(
    data: Vec<u8>,
    file_name: String,
    recipient_certs: Vec<String>,
    armored: bool,
) -> Result<Vec<u8>, CoreError> {
    encrypt_data_at(data, &file_name, &recipient_certs, armored, now_secs())
}

pub(crate) fn encrypt_data_at(
    data: Vec<u8>,
    file_name: &str,
    recipient_certs: &[String],
    armored: bool,
    now: u64,
) -> Result<Vec<u8>, CoreError> {
    let limit = crate::sign::MAX_DATA;
    if data.len() as u64 > limit {
        return Err(CoreError::TooLarge {
            size: data.len() as u64,
            limit,
        });
    }
    let certs = recipient_certs
        .iter()
        .map(|armored| read_cert(armored.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    let keys = encryption_keys(&certs, now)?;

    crate::compose::compose(data, file_name, None, &keys, armored)
}
