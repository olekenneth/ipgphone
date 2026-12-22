//! Parsing of data objects from the card.

use crate::{tlv, CoreError, UnsupportedReason};

/// Identity from the AID (4F).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CardIdentity {
    /// Version of the OpenPGP card specification, e.g. 3 and 4.
    pub spec_major: u8,
    pub spec_minor: u8,
    /// Manufacturer ID. Yubico is 0x0006.
    pub manufacturer: u16,
    /// Serial number as eight hexadecimal characters, as `gpg --card-status` shows it.
    pub serial: String,
}

/// PIN status (C4).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PwStatus {
    /// Remaining attempts for the user PIN (PW1). 0 means blocked.
    pub pw1_retries: u8,
    /// Remaining attempts for the reset code.
    pub reset_code_retries: u8,
    /// Remaining attempts for the admin PIN (PW3).
    pub pw3_retries: u8,
    /// Maximum length the card accepts for PW1.
    pub pw1_max_len: u8,
    /// True when one VERIFY in mode 81 covers several signatures (C4 byte 0 = 01). False means
    /// the PIN must be sent before every signature.
    pub pw1_valid_for_multiple_signatures: bool,
}

/// What the app needs from the application related data (6E).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CardInfo {
    pub identity: CardIdentity,
    pub pw_status: PwStatus,
    /// Fingerprint (40 hexadecimal characters, uppercase) of the key in each slot.
    /// `None` when the slot is empty.
    pub signature_fingerprint: Option<String>,
    pub decryption_fingerprint: Option<String>,
    pub authentication_fingerprint: Option<String>,
    /// The algorithm in each slot (C1–C3), e.g. "RSA 2048" or "cv25519". `None` when the card
    /// does not report it.
    pub signature_algorithm: Option<String>,
    pub decryption_algorithm: Option<String>,
    pub authentication_algorithm: Option<String>,
}

/// Readable name for algorithm attributes (OpenPGP Card 3.4, section 4.4.3.9).
fn algorithm_attributes(attr: &[u8]) -> Option<String> {
    const CURVES: [(&[u8], &str); 11] = [
        (
            &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01],
            "cv25519",
        ),
        (
            &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01],
            "Ed25519",
        ),
        (
            &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07],
            "NIST P-256",
        ),
        (&[0x2B, 0x81, 0x04, 0x00, 0x22], "NIST P-384"),
        (&[0x2B, 0x81, 0x04, 0x00, 0x23], "NIST P-521"),
        (&[0x2B, 0x81, 0x04, 0x00, 0x0A], "secp256k1"),
        (
            &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07],
            "brainpoolP256r1",
        ),
        (
            &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B],
            "brainpoolP384r1",
        ),
        (
            &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D],
            "brainpoolP512r1",
        ),
        (&[0x2B, 0x65, 0x6E], "X25519"),
        (&[0x2B, 0x65, 0x70], "Ed25519"),
    ];
    let (&id, rest) = attr.split_first()?;
    match id {
        0x01 if rest.len() >= 2 => Some(format!("RSA {}", u16::from_be_bytes([rest[0], rest[1]]))),
        // ECDH, ECDSA, EdDSA: OID, optionally followed by a format byte.
        0x12 | 0x13 | 0x16 => Some(
            CURVES
                .iter()
                .find(|(oid, _)| rest.starts_with(oid))
                .map(|(_, name)| (*name).to_string())
                .unwrap_or_else(|| format!("unknown curve {}", hex_upper(rest))),
        ),
        _ => None,
    }
}

pub(crate) fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Parses the AID. Accepts both a raw AID (16 bytes) and the response to GET DATA 4F.
#[uniffi::export]
pub fn parse_application_id(data: Vec<u8>) -> Result<CardIdentity, CoreError> {
    identity_from_aid(&data)
}

fn identity_from_aid(aid: &[u8]) -> Result<CardIdentity, CoreError> {
    if aid.len() != 16 || aid[..6] != [0xD2, 0x76, 0x00, 0x01, 0x24, 0x01] {
        return Err(CoreError::invalid("not an OpenPGP AID"));
    }
    Ok(CardIdentity {
        spec_major: aid[6],
        spec_minor: aid[7],
        manufacturer: u16::from_be_bytes([aid[8], aid[9]]),
        serial: hex_upper(&aid[10..14]),
    })
}

/// Parses the PIN status. Accepts a raw C4 value (the response to GET DATA C4).
#[uniffi::export]
pub fn parse_pw_status(data: Vec<u8>) -> Result<PwStatus, CoreError> {
    pw_status_from(&data)
}

fn pw_status_from(c4: &[u8]) -> Result<PwStatus, CoreError> {
    if c4.len() < 7 {
        return Err(CoreError::invalid("PIN status is too short"));
    }
    Ok(PwStatus {
        pw1_valid_for_multiple_signatures: c4[0] == 0x01,
        pw1_max_len: c4[1],
        pw1_retries: c4[4],
        reset_code_retries: c4[5],
        pw3_retries: c4[6],
    })
}

/// The signature counter (93) from the response to GET DATA 7A (without status word): how many
/// signatures the card has made with the key in the signing slot.
#[uniffi::export]
pub fn parse_signature_counter(data: Vec<u8>) -> Result<u32, CoreError> {
    let body = match tlv::parse(&data)?.first() {
        Some(t) if t.tag == 0x7A => t.value,
        _ => &data[..],
    };
    let counter = tlv::find(body, 0x93)?
        .ok_or_else(|| CoreError::invalid("security support template lacks signature counter (93)"))?;
    if counter.is_empty() || counter.len() > 4 {
        return Err(CoreError::invalid("invalid signature counter"));
    }
    Ok(counter.iter().fold(0u32, |acc, b| acc << 8 | u32::from(*b)))
}

/// Tells whether the card requires the PIN to be hashed before VERIFY, based on the response to
/// GET DATA F9 (KDF-DO).
///
/// Pass the data field without the status word. An empty field, and cards that answer `NotFound`
/// to F9, mean KDF is not in use. If the result is `true`, the app must NOT send `verify_pw1_apdu`:
/// an unhashed PIN would fail and count down the retry counter. Use `verify_pw1_apdu_for_card`,
/// which hashes.
#[uniffi::export]
pub fn kdf_enabled(kdf_do: Vec<u8>) -> Result<bool, CoreError> {
    // Some cards return the content wrapped in the F9 frame.
    let body = kdf_body(&kdf_do)?;
    // 81: KDF algorithm. 00 is none, 03 is iterated and salted S2K.
    match tlv::find(body, 0x81)? {
        None => Ok(false),
        Some([0x00]) => Ok(false),
        Some([_]) => Ok(true),
        Some(_) => Err(CoreError::invalid("invalid KDF algorithm in KDF-DO")),
    }
}

/// The KDF-DO content without the F9 frame.
fn kdf_body(kdf_do: &[u8]) -> Result<&[u8], CoreError> {
    Ok(match tlv::parse(kdf_do)?.first() {
        Some(t) if t.tag == 0xF9 => t.value,
        _ => kdf_do,
    })
}

/// Maximum number of bytes KDF-DO may ask to hash (2²⁶).
const MAX_KDF_COUNT: usize = 1 << 26;

/// Turns the PIN into what VERIFY must contain for this card.
///
/// Without KDF it is the PIN itself. With KDF (algorithm 03, iterated and salted S2K per RFC 4880
/// section 3.7.1.3) it is the hash of salt and PIN, using the PW1 salt (84).
pub(crate) fn pw1_verify_data(pin: &[u8], kdf_do: &[u8]) -> Result<Vec<u8>, CoreError> {
    use sha2::{Digest, Sha256, Sha512};

    let body = kdf_body(kdf_do)?;
    match tlv::find(body, 0x81)? {
        None | Some([0x00]) => return Ok(pin.to_vec()),
        Some([0x03]) => {}
        Some(other) => {
            return Err(CoreError::unsupported(
                UnsupportedReason::KdfAlgorithm,
                hex_upper(other),
            ));
        }
    }
    let missing = |what: &str| CoreError::invalid(format!("KDF-DO lacks {what}"));
    let hash = tlv::find(body, 0x82)?.ok_or_else(|| missing("hash algorithm (82)"))?;
    let count = tlv::find(body, 0x83)?.ok_or_else(|| missing("count (83)"))?;
    let salt = tlv::find(body, 0x84)?.ok_or_else(|| missing("PW1 salt (84)"))?;
    let count: [u8; 4] = count
        .try_into()
        .map_err(|_| CoreError::invalid("invalid count in KDF-DO"))?;
    if salt.is_empty() {
        return Err(CoreError::invalid("empty salt in KDF-DO"));
    }

    // Salt and PIN are fed in repeatedly until `count` bytes are hashed, but always at least one full round.
    fn iterated<D: Digest>(salt: &[u8], pin: &[u8], count: usize) -> Vec<u8> {
        let block = zeroize::Zeroizing::new([salt, pin].concat());
        let mut hasher = D::new();
        let mut left = count.max(block.len());
        while left >= block.len() {
            hasher.update(&block[..]);
            left -= block.len();
        }
        hasher.update(&block[..left]);
        hasher.finalize().to_vec()
    }
    let count = u32::from_be_bytes(count) as usize;
    // GnuPG can set at most 65 011 712 (the largest S2K count). A card reporting more could make
    // the app hash up to 4 GiB.
    if count > MAX_KDF_COUNT {
        return Err(CoreError::invalid("count too large in KDF-DO"));
    }
    match hash {
        [0x08] => Ok(iterated::<Sha256>(salt, pin, count)),
        [0x0A] => Ok(iterated::<Sha512>(salt, pin, count)),
        other => Err(CoreError::unsupported(
            UnsupportedReason::HashAlgorithm,
            format!("KDF-DO {}", hex_upper(other)),
        )),
    }
}

/// Parses the response to GET DATA 6E (without status word).
#[uniffi::export]
pub fn parse_card_info(data: Vec<u8>) -> Result<CardInfo, CoreError> {
    // Some cards return the content without the outer 6E frame.
    let body = match tlv::parse(&data)?.first() {
        Some(t) if t.tag == 0x6E => t.value,
        _ => &data[..],
    };
    let missing = |what: &str| CoreError::invalid(format!("application related data lacks {what}"));

    let aid = tlv::find(body, 0x4F)?.ok_or_else(|| missing("AID (4F)"))?;
    let c4 = tlv::find(body, 0xC4)?.ok_or_else(|| missing("PIN status (C4)"))?;
    let c5 = tlv::find(body, 0xC5)?.ok_or_else(|| missing("fingerprints (C5)"))?;
    if c5.len() < 60 {
        return Err(CoreError::invalid("fingerprints (C5) too short"));
    }
    let slot = |i: usize| {
        let fp = &c5[i * 20..(i + 1) * 20];
        fp.iter().any(|&b| b != 0).then(|| hex_upper(fp))
    };

    let algorithm = |tag: u16| -> Result<Option<String>, CoreError> {
        Ok(tlv::find(body, tag)?.and_then(algorithm_attributes))
    };

    Ok(CardInfo {
        identity: identity_from_aid(aid)?,
        pw_status: pw_status_from(c4)?,
        signature_fingerprint: slot(0),
        decryption_fingerprint: slot(1),
        authentication_fingerprint: slot(2),
        signature_algorithm: algorithm(0xC1)?,
        decryption_algorithm: algorithm(0xC2)?,
        authentication_algorithm: algorithm(0xC3)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Application related data built by hand from the layout in the specification (section 4.4.3.x):
    /// 6E { 4F, 5F52, 73 { C0, C1, C2, C3, C4, C5, C6, CD } }.
    fn sample_6e() -> Vec<u8> {
        let mut d = vec![0x6E, 0x81, 0x9A];
        // 4F: AID, specification 3.4, manufacturer 0006 (Yubico), serial number 12345678.
        d.extend_from_slice(&[0x4F, 0x10]);
        d.extend_from_slice(&[
            0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0x00, 0x06, 0x12, 0x34, 0x56, 0x78,
            0x00, 0x00,
        ]);
        // 5F52: historical bytes.
        d.extend_from_slice(&[
            0x5F, 0x52, 0x08, 0x00, 0x73, 0x00, 0x00, 0xE0, 0x05, 0x90, 0x00,
        ]);
        d.extend_from_slice(&[0x73, 0x7B]);
        d.extend_from_slice(&[
            0xC0, 0x0A, 0x7D, 0x00, 0x0B, 0xFE, 0x08, 0x00, 0x00, 0xFF, 0x00, 0x00,
        ]);
        // C1–C3: algorithm attributes (RSA 2048).
        for tag in [0xC1, 0xC2, 0xC3] {
            d.extend_from_slice(&[tag, 0x06, 0x01, 0x08, 0x00, 0x00, 0x11, 0x00]);
        }
        // C4: PIN status. 2 attempts left on PW1, 0 on the reset code, 3 on PW3.
        d.extend_from_slice(&[0xC4, 0x07, 0x00, 0x7F, 0x7F, 0x7F, 0x02, 0x00, 0x03]);
        // C5: signature slot empty, decryption 0xBB.., authentication 0xCC..
        d.extend_from_slice(&[0xC5, 0x3C]);
        d.extend_from_slice(&[0x00; 20]);
        d.extend_from_slice(&[0xBB; 20]);
        d.extend_from_slice(&[0xCC; 20]);
        // C6: CA fingerprints, CD: timestamps.
        d.extend_from_slice(&[0xC6, 0x00]);
        d.extend_from_slice(&[0xCD, 0x0C]);
        d.extend_from_slice(&[0x00; 12]);
        assert_eq!(d.len(), 3 + 0x9A, "length fields in the test vector");
        d
    }

    #[test]
    fn card_info_from_6e() {
        let info = parse_card_info(sample_6e()).unwrap();
        assert_eq!(
            info.identity,
            CardIdentity {
                spec_major: 3,
                spec_minor: 4,
                manufacturer: 0x0006,
                serial: "12345678".into(),
            }
        );
        assert_eq!(info.pw_status.pw1_retries, 2);
        assert_eq!(info.pw_status.reset_code_retries, 0);
        assert_eq!(info.pw_status.pw3_retries, 3);
        assert_eq!(info.pw_status.pw1_max_len, 0x7F);
        assert_eq!(info.signature_fingerprint, None);
        assert_eq!(info.decryption_fingerprint, Some("BB".repeat(20)));
        assert_eq!(info.authentication_fingerprint, Some("CC".repeat(20)));
    }

    #[test]
    fn card_info_without_outer_frame() {
        let full = sample_6e();
        assert!(parse_card_info(full[3..].to_vec()).is_ok());
    }

    #[test]
    fn kdf_do() {
        assert!(!kdf_enabled(vec![]).unwrap());
        assert!(!kdf_enabled(vec![0x81, 0x01, 0x00]).unwrap());
        assert!(!kdf_enabled(vec![0xF9, 0x03, 0x81, 0x01, 0x00]).unwrap());
        // Iterated and salted S2K with SHA-256, 100 000 rounds and a PW1 salt.
        let mut on = vec![
            0x81, 0x01, 0x03, 0x82, 0x01, 0x08, 0x83, 0x04, 0x00, 0x01, 0x86, 0xA0,
        ];
        on.extend_from_slice(&[0x84, 0x08, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(kdf_enabled(on).unwrap());
        assert!(kdf_enabled(vec![0x81, 0x02, 0x03, 0x00]).is_err());
    }

    #[test]
    fn algorithms_from_6e() {
        let info = parse_card_info(sample_6e()).unwrap();
        assert_eq!(info.signature_algorithm.as_deref(), Some("RSA 2048"));
        assert_eq!(info.decryption_algorithm.as_deref(), Some("RSA 2048"));

        // How a YubiKey reports cv25519 and Ed25519.
        let cv = [
            0x12, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
        ];
        let ed = [0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
        let p384 = [0x13, 0x2B, 0x81, 0x04, 0x00, 0x22, 0xFF];
        assert_eq!(algorithm_attributes(&cv).as_deref(), Some("cv25519"));
        assert_eq!(algorithm_attributes(&ed).as_deref(), Some("Ed25519"));
        assert_eq!(algorithm_attributes(&p384).as_deref(), Some("NIST P-384"));
        assert_eq!(
            algorithm_attributes(&[0x01, 0x10, 0x00, 0x00, 0x20, 0x00]).as_deref(),
            Some("RSA 4096")
        );
        assert_eq!(algorithm_attributes(&[]), None);
    }

    fn kdf_do_on(hash: u8, count: u32, salt: &[u8]) -> Vec<u8> {
        let mut d = vec![0x81, 0x01, 0x03, 0x82, 0x01, hash, 0x83, 0x04];
        d.extend_from_slice(&count.to_be_bytes());
        d.extend_from_slice(&[0x84, salt.len() as u8]);
        d.extend_from_slice(salt);
        // Salts for the reset code and PW3 follow, and must not be used.
        d.extend_from_slice(&[0x85, 0x08, 9, 9, 9, 9, 9, 9, 9, 9]);
        d.extend_from_slice(&[0x86, 0x08, 7, 7, 7, 7, 7, 7, 7, 7]);
        d
    }

    #[test]
    fn kdf_count_is_capped() {
        let salt = [1u8; 8];
        // The largest count GnuPG can set is accepted.
        assert!(pw1_verify_data(b"123456", &kdf_do_on(0x08, 65_011_712, &salt)).is_ok());
        // A card asking for 4 GiB is rejected before hashing.
        assert!(pw1_verify_data(b"123456", &kdf_do_on(0x08, u32::MAX, &salt)).is_err());
    }

    /// The hash is compared with rPGP's S2K (an independent implementation) for counts that can be
    /// encoded as an S2K byte, and with a straightforward computation for a count that cannot.
    #[test]
    fn kdf_pin_hash() {
        use pgp::{crypto::hash::HashAlgorithm, types::StringToKey};
        use sha2::{Digest, Sha256};

        let salt = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let pin = b"123456";

        assert_eq!(pw1_verify_data(pin, &[]).unwrap(), pin);
        assert_eq!(pw1_verify_data(pin, &[0x81, 0x01, 0x00]).unwrap(), pin);

        // S2K byte 96 is 65536 bytes, 0xFF is 65011712.
        for (coded, count) in [(96u8, 65_536u32), (0xFF, 65_011_712)] {
            for (id, alg, len) in [
                (0x08, HashAlgorithm::Sha256, 32),
                (0x0A, HashAlgorithm::Sha512, 64),
            ] {
                let s2k = StringToKey::IteratedAndSalted {
                    hash_alg: alg,
                    salt,
                    count: coded,
                };
                let expected = s2k.derive_key(pin, len).unwrap();
                let got = pw1_verify_data(pin, &kdf_do_on(id, count, &salt)).unwrap();
                assert_eq!(got, expected.as_ref(), "{alg:?} {count}");
            }
        }

        // 100 000 is the default in GnuPG and ykman, and is not an S2K-encodable count.
        let block = [&salt[..], pin].concat();
        let stream: Vec<u8> = block.iter().copied().cycle().take(100_000).collect();
        let expected = Sha256::digest(&stream).to_vec();
        assert_eq!(
            pw1_verify_data(pin, &kdf_do_on(0x08, 100_000, &salt)).unwrap(),
            expected
        );
        // The same wrapped in the F9 frame.
        let mut framed = vec![0xF9, 0x00];
        framed.extend(kdf_do_on(0x08, 100_000, &salt));
        framed[1] = (framed.len() - 2) as u8;
        assert_eq!(pw1_verify_data(pin, &framed).unwrap(), expected);

        // Count below one round: the whole salt + PIN is hashed once.
        assert_eq!(
            pw1_verify_data(pin, &kdf_do_on(0x08, 3, &salt)).unwrap(),
            Sha256::digest(&block).to_vec()
        );

        // An unknown setup is an error instead of a guess that uses up a PIN attempt.
        assert!(pw1_verify_data(pin, &kdf_do_on(0x02, 100_000, &salt)).is_err());
        assert!(pw1_verify_data(pin, &[0x81, 0x01, 0x01]).is_err());
        assert!(pw1_verify_data(pin, &[0x81, 0x01, 0x03, 0x82, 0x01, 0x08]).is_err());
    }

    #[test]
    fn signature_counter_and_pw_status_byte() {
        // 7A { 93 03 00 01 2C }: 300 signatures.
        assert_eq!(
            parse_signature_counter(vec![0x7A, 0x05, 0x93, 0x03, 0x00, 0x01, 0x2C]).unwrap(),
            300
        );
        assert_eq!(parse_signature_counter(vec![0x93, 0x03, 0, 0, 7]).unwrap(), 7);
        assert!(parse_signature_counter(vec![0x7A, 0x00]).is_err());
        assert!(parse_signature_counter(vec![0x93, 0x05, 1, 2, 3, 4, 5]).is_err());

        // C4 byte 0: 00 = one signature per VERIFY, 01 = several.
        let once = parse_pw_status(vec![0x00, 0x7F, 0x7F, 0x7F, 3, 0, 3]).unwrap();
        assert!(!once.pw1_valid_for_multiple_signatures);
        let many = parse_pw_status(vec![0x01, 0x7F, 0x7F, 0x7F, 3, 0, 3]).unwrap();
        assert!(many.pw1_valid_for_multiple_signatures);
        // The 6E sample vector has byte 0 = 00.
        assert!(!parse_card_info(sample_6e()).unwrap().pw_status.pw1_valid_for_multiple_signatures);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_card_info(vec![0x6E, 0x02, 0x4F, 0x00]).is_err());
        assert!(parse_application_id(vec![0; 16]).is_err());
        assert!(parse_pw_status(vec![0, 0x7F, 0x7F]).is_err());
    }
}
