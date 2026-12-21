//! Building and parsing APDUs for the OpenPGP card (specification 3.4).
//!
//! Everything here is pure functions on bytes. The app handles the transport.

use zeroize::Zeroize;

use crate::{CoreError, InvalidReason};

/// The OpenPGP applet's AID (RID + PIX), as it must also appear in the NFC entitlement.
const OPENPGP_AID: [u8; 6] = [0xD2, 0x76, 0x00, 0x01, 0x24, 0x01];

/// Largest data field in a short APDU.
const SHORT_MAX: usize = 255;

/// How a data field over 255 bytes is sent (the RSA ciphertext always is).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ApduFraming {
    /// Several short APDUs with CLA 0x10 on all but the last. Works on every card that supports
    /// command chaining, including YubiKey. Recommended.
    Chained,
    /// One extended-length APDU. Requires both card and reader to support it.
    Extended,
}

/// Data objects read with GET DATA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CardDataObject {
    /// 6E: application related data (AID, PIN status, fingerprints, algorithms). See `parse_card_info`.
    ApplicationRelatedData,
    /// 4F: AID only.
    ApplicationId,
    /// C4: PIN status only. See `parse_pw_status`.
    PwStatus,
    /// 5F50: URL of the public key.
    Url,
    /// F9: KDF settings for the PIN.
    KdfDo,
    /// 7A: security support template with the signature counter (93). See `parse_signature_counter`.
    SecuritySupportTemplate,
}

impl CardDataObject {
    fn tag(self) -> u16 {
        match self {
            Self::ApplicationRelatedData => 0x006E,
            Self::ApplicationId => 0x004F,
            Self::PwStatus => 0x00C4,
            Self::Url => 0x5F50,
            Self::KdfDo => 0x00F9,
            Self::SecuritySupportTemplate => 0x007A,
        }
    }
}

/// Parsed status word (SW1 SW2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CardStatus {
    /// 9000.
    Ok,
    /// 61xx: more data is waiting. Send `get_response_apdu` and concatenate the data fields.
    /// `remaining` is 0 when the card has 256 bytes or more left.
    MoreData { remaining: u8 },
    /// 63Cx: wrong PIN, `retries_left` attempts left. (YubiKey usually answers 6982 instead;
    /// read the counter with `CardDataObject::PwStatus`.)
    WrongPin { retries_left: u8 },
    /// 6982: PIN not verified, or wrong PIN.
    SecurityStatusNotSatisfied,
    /// 6983: PIN is blocked.
    PinBlocked,
    /// 6985: conditions not satisfied, for example a touch that never came.
    ConditionsNotSatisfied,
    /// 6A82 / 6A88: applet or data object not found.
    NotFound,
    /// 6700: wrong length.
    WrongLength,
    /// Everything else.
    Other { sw: u16 },
}

/// A card response split into data and status.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CardResponse {
    pub data: Vec<u8>,
    pub sw: u16,
    pub status: CardStatus,
}

fn short_apdu(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8], le: Option<u8>) -> Vec<u8> {
    debug_assert!(data.len() <= SHORT_MAX);
    let mut out = Vec::with_capacity(6 + data.len());
    out.extend_from_slice(&[cla, ins, p1, p2]);
    if !data.is_empty() {
        out.push(data.len() as u8);
        out.extend_from_slice(data);
    }
    out.extend(le);
    out
}

/// SELECT for the OpenPGP applet. The first command in every session.
#[uniffi::export]
pub fn select_openpgp_apdu() -> Vec<u8> {
    short_apdu(0x00, 0xA4, 0x04, 0x00, &OPENPGP_AID, Some(0x00))
}

/// GET DATA for a data object.
#[uniffi::export]
pub fn get_data_apdu(object: CardDataObject) -> Vec<u8> {
    let tag = object.tag();
    short_apdu(0x00, 0xCA, (tag >> 8) as u8, tag as u8, &[], Some(0x00))
}

/// GET RESPONSE after status 61xx. `le` is `remaining` from `CardStatus::MoreData`.
#[uniffi::export]
pub fn get_response_apdu(le: u8) -> Vec<u8> {
    short_apdu(0x00, 0xC0, 0x00, 0x00, &[], Some(le))
}

/// VERIFY for PW1 in mode 82 (decryption).
///
/// `pin` is the PIN as UTF-8. The core's copy is zeroed, but the returned APDU contains the PIN
/// in plaintext and must be zeroed by the app after sending.
///
/// Must not be sent when `kdf_enabled` is true for the card: the PIN must then be hashed first,
/// which this function does not do, and the attempt would count down the retry counter.
#[uniffi::export]
pub fn verify_pw1_apdu(mut pin: Vec<u8>) -> Result<Vec<u8>, CoreError> {
    let result = if (6..=127).contains(&pin.len()) {
        Ok(short_apdu(0x00, 0x20, 0x00, 0x82, &pin, None))
    } else {
        Err(CoreError::invalid_code(InvalidReason::PinLength, "PIN must be 6–127 bytes"))
    };
    pin.zeroize();
    result
}

/// VERIFY for PW1 in mode 82, adapted to the card's KDF setting.
///
/// `kdf_do` is the response to GET DATA F9 without the status word (empty when the card answers
/// `NotFound`). Without KDF the result is the same as `verify_pw1_apdu`. With KDF the PIN is
/// hashed as the card requires. An unknown KDF setup is an error, so nothing that uses up an
/// attempt is ever sent.
///
/// The returned APDU is as secret as the PIN and must be zeroed by the app after sending.
#[uniffi::export]
pub fn verify_pw1_apdu_for_card(mut pin: Vec<u8>, kdf_do: Vec<u8>) -> Result<Vec<u8>, CoreError> {
    let result = if (6..=127).contains(&pin.len()) {
        crate::card::pw1_verify_data(&pin, &kdf_do).map(|mut data| {
            let apdu = short_apdu(0x00, 0x20, 0x00, 0x82, &data, None);
            data.zeroize();
            apdu
        })
    } else {
        Err(CoreError::invalid_code(InvalidReason::PinLength, "PIN must be 6–127 bytes"))
    };
    pin.zeroize();
    result
}

/// VERIFY for PW1 in mode 81 (signing), adapted to the card's KDF setting.
///
/// Like `verify_pw1_apdu_for_card`, but with P2 = 81. The card then accepts PSO:COMPUTE DIGITAL
/// SIGNATURE. If the PIN is valid for only one signature (`PwStatus::pw1_valid_for_multiple_signatures`
/// is false), VERIFY must be sent before every signature. The returned APDU must be zeroed by the app.
#[uniffi::export]
pub fn verify_pw1_sign_apdu_for_card(
    mut pin: Vec<u8>,
    kdf_do: Vec<u8>,
) -> Result<Vec<u8>, CoreError> {
    let result = if (6..=127).contains(&pin.len()) {
        crate::card::pw1_verify_data(&pin, &kdf_do).map(|mut data| {
            let apdu = short_apdu(0x00, 0x20, 0x00, 0x81, &data, None);
            data.zeroize();
            apdu
        })
    } else {
        Err(CoreError::invalid_code(InvalidReason::PinLength, "PIN must be 6–127 bytes"))
    };
    pin.zeroize();
    result
}

/// PSO:COMPUTE DIGITAL SIGNATURE (OpenPGP Card 3.4, section 7.2.10) for `cds_data` from
/// `prepare_signature`. The data field is always short enough for one APDU.
#[uniffi::export]
pub fn compute_signature_apdu(cds_data: Vec<u8>) -> Result<Vec<u8>, CoreError> {
    if cds_data.is_empty() || cds_data.len() > SHORT_MAX {
        return Err(CoreError::invalid("invalid signature data length"));
    }
    Ok(short_apdu(0x00, 0x2A, 0x9E, 0x9A, &cds_data, Some(0x00)))
}

/// PSO:DECIPHER for `decipher_data` from `inspect_message`.
///
/// Returns the APDUs in the order they must be sent. All but the last should give 9000 without
/// data. The response to the last one (concatenated via GET RESPONSE if needed) is what
/// `finish_decrypt` takes.
#[uniffi::export]
pub fn decipher_apdus(
    decipher_data: Vec<u8>,
    framing: ApduFraming,
) -> Result<Vec<Vec<u8>>, CoreError> {
    const INS: u8 = 0x2A;
    const P1: u8 = 0x80;
    const P2: u8 = 0x86;

    if decipher_data.is_empty() || decipher_data.len() > 0xFFFF {
        return Err(CoreError::invalid("invalid DECIPHER data length"));
    }
    if decipher_data.len() <= SHORT_MAX {
        return Ok(vec![short_apdu(
            0x00,
            INS,
            P1,
            P2,
            &decipher_data,
            Some(0x00),
        )]);
    }
    match framing {
        ApduFraming::Chained => {
            let mut chunks = decipher_data.chunks(SHORT_MAX).peekable();
            let mut out = Vec::new();
            while let Some(chunk) = chunks.next() {
                out.push(if chunks.peek().is_some() {
                    short_apdu(0x10, INS, P1, P2, chunk, None)
                } else {
                    short_apdu(0x00, INS, P1, P2, chunk, Some(0x00))
                });
            }
            Ok(out)
        }
        ApduFraming::Extended => {
            let len = decipher_data.len();
            let mut apdu = Vec::with_capacity(9 + len);
            apdu.extend_from_slice(&[0x00, INS, P1, P2, 0x00, (len >> 8) as u8, len as u8]);
            apdu.extend_from_slice(&decipher_data);
            apdu.extend_from_slice(&[0x00, 0x00]);
            Ok(vec![apdu])
        }
    }
}

/// Splits a raw response into data and status word.
#[uniffi::export]
pub fn parse_response(raw: Vec<u8>) -> Result<CardResponse, CoreError> {
    let Some((data, sw)) = raw.split_last_chunk::<2>() else {
        return Err(CoreError::invalid("response without status word"));
    };
    let sw = u16::from_be_bytes(*sw);
    let status = match sw {
        0x9000 => CardStatus::Ok,
        0x6100..=0x61FF => CardStatus::MoreData {
            remaining: sw as u8,
        },
        0x63C0..=0x63CF => CardStatus::WrongPin {
            retries_left: (sw & 0x0F) as u8,
        },
        0x6982 => CardStatus::SecurityStatusNotSatisfied,
        0x6983 => CardStatus::PinBlocked,
        0x6985 => CardStatus::ConditionsNotSatisfied,
        0x6A82 | 0x6A88 => CardStatus::NotFound,
        0x6700 => CardStatus::WrongLength,
        _ => CardStatus::Other { sw },
    };
    Ok(CardResponse {
        data: data.to_vec(),
        sw,
        status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vectors below are written by hand from the specification (OpenPGP Card 3.4,
    /// section 7.2), not generated by the code.
    #[test]
    fn select_matches_spec() {
        assert_eq!(
            select_openpgp_apdu(),
            [0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x00]
        );
    }

    #[test]
    fn get_data_matches_spec() {
        assert_eq!(
            get_data_apdu(CardDataObject::ApplicationRelatedData),
            [0x00, 0xCA, 0x00, 0x6E, 0x00]
        );
        assert_eq!(
            get_data_apdu(CardDataObject::PwStatus),
            [0x00, 0xCA, 0x00, 0xC4, 0x00]
        );
        assert_eq!(
            get_data_apdu(CardDataObject::Url),
            [0x00, 0xCA, 0x5F, 0x50, 0x00]
        );
        assert_eq!(get_response_apdu(0x2C), [0x00, 0xC0, 0x00, 0x00, 0x2C]);
    }

    #[test]
    fn verify_matches_spec() {
        assert_eq!(
            verify_pw1_apdu(b"123456".to_vec()).unwrap(),
            [0x00, 0x20, 0x00, 0x82, 0x06, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36]
        );
        assert!(verify_pw1_apdu(b"12345".to_vec()).is_err());
        assert!(verify_pw1_apdu(vec![b'1'; 128]).is_err());
    }

    #[test]
    fn verify_for_card() {
        // Without KDF: the same APDU as verify_pw1_apdu.
        assert_eq!(
            verify_pw1_apdu_for_card(b"123456".to_vec(), vec![]).unwrap(),
            verify_pw1_apdu(b"123456".to_vec()).unwrap()
        );
        // With KDF: 32-byte SHA-256 in the data field.
        let kdf = vec![
            0x81, 0x01, 0x03, 0x82, 0x01, 0x08, 0x83, 0x04, 0x00, 0x01, 0x86, 0xA0, 0x84, 0x08, 1,
            2, 3, 4, 5, 6, 7, 8,
        ];
        let apdu = verify_pw1_apdu_for_card(b"123456".to_vec(), kdf.clone()).unwrap();
        assert_eq!(apdu[..5], [0x00, 0x20, 0x00, 0x82, 0x20]);
        assert_eq!(apdu.len(), 5 + 32);
        assert!(verify_pw1_apdu_for_card(b"12345".to_vec(), kdf).is_err());
        assert!(verify_pw1_apdu_for_card(b"123456".to_vec(), vec![0x81, 0x01, 0x02]).is_err());
    }

    #[test]
    fn signing_apdus_match_spec() {
        // VERIFY in mode 81 with the PIN "123456".
        assert_eq!(
            verify_pw1_sign_apdu_for_card(b"123456".to_vec(), vec![]).unwrap(),
            [0x00, 0x20, 0x00, 0x81, 0x06, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36]
        );
        assert!(verify_pw1_sign_apdu_for_card(b"12345".to_vec(), vec![]).is_err());
        // With KDF: the same hash as for mode 82, only P2 differs.
        let kdf = vec![
            0x81, 0x01, 0x03, 0x82, 0x01, 0x08, 0x83, 0x04, 0x00, 0x01, 0x86, 0xA0, 0x84, 0x08, 1,
            2, 3, 4, 5, 6, 7, 8,
        ];
        let sign = verify_pw1_sign_apdu_for_card(b"123456".to_vec(), kdf.clone()).unwrap();
        let decrypt = verify_pw1_apdu_for_card(b"123456".to_vec(), kdf).unwrap();
        assert_eq!(sign[3], 0x81);
        assert_eq!(sign[4..], decrypt[4..]);

        // PSO:CDS with DigestInfo for SHA-256 (19 + 32 bytes).
        let mut digest_info = vec![
            0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        digest_info.extend([0xAB; 32]);
        let apdu = compute_signature_apdu(digest_info.clone()).unwrap();
        assert_eq!(apdu[..5], [0x00, 0x2A, 0x9E, 0x9A, 0x33]);
        assert_eq!(apdu[5..56], digest_info[..]);
        assert_eq!(apdu[56..], [0x00]);
        assert_eq!(apdu.len(), 57);
        // Raw hash for EdDSA and ECDSA.
        assert_eq!(
            compute_signature_apdu(vec![0x11; 32]).unwrap()[..5],
            [0x00, 0x2A, 0x9E, 0x9A, 0x20]
        );
        assert!(compute_signature_apdu(vec![]).is_err());
        assert!(compute_signature_apdu(vec![0; 256]).is_err());
        assert_eq!(
            get_data_apdu(CardDataObject::SecuritySupportTemplate),
            [0x00, 0xCA, 0x00, 0x7A, 0x00]
        );
    }

    #[test]
    fn decipher_short() {
        let data = vec![0xA6, 0x03, 0x01, 0x02, 0x03];
        assert_eq!(
            decipher_apdus(data, ApduFraming::Chained).unwrap(),
            [vec![
                0x00, 0x2A, 0x80, 0x86, 0x05, 0xA6, 0x03, 0x01, 0x02, 0x03, 0x00
            ]]
        );
    }

    #[test]
    fn decipher_rsa2048_chained() {
        // 00 + 256-byte ciphertext = 257 bytes: 255 in the first link, 2 in the last.
        let data: Vec<u8> = (0..257).map(|i| i as u8).collect();
        let apdus = decipher_apdus(data.clone(), ApduFraming::Chained).unwrap();
        assert_eq!(apdus.len(), 2);
        assert_eq!(apdus[0][..5], [0x10, 0x2A, 0x80, 0x86, 0xFF]);
        assert_eq!(apdus[0][5..], data[..255]);
        assert_eq!(apdus[1], [0x00, 0x2A, 0x80, 0x86, 0x02, 0xFF, 0x00, 0x00]);
    }

    #[test]
    fn decipher_rsa4096_chained_and_extended() {
        let data = vec![0x5A; 513];
        let apdus = decipher_apdus(data.clone(), ApduFraming::Chained).unwrap();
        assert_eq!(
            apdus.iter().map(|a| (a[0], a.len())).collect::<Vec<_>>(),
            [(0x10, 260), (0x10, 260), (0x00, 9)]
        );

        let ext = decipher_apdus(data.clone(), ApduFraming::Extended).unwrap();
        assert_eq!(ext.len(), 1);
        assert_eq!(ext[0][..7], [0x00, 0x2A, 0x80, 0x86, 0x00, 0x02, 0x01]);
        assert_eq!(ext[0][7..520], data[..]);
        assert_eq!(ext[0][520..], [0x00, 0x00]);
    }

    #[test]
    fn status_words() {
        let st = |sw: [u8; 2]| parse_response(sw.to_vec()).unwrap().status;
        assert_eq!(st([0x90, 0x00]), CardStatus::Ok);
        assert_eq!(st([0x61, 0x2C]), CardStatus::MoreData { remaining: 0x2C });
        assert_eq!(st([0x63, 0xC2]), CardStatus::WrongPin { retries_left: 2 });
        assert_eq!(st([0x69, 0x82]), CardStatus::SecurityStatusNotSatisfied);
        assert_eq!(st([0x69, 0x83]), CardStatus::PinBlocked);
        assert_eq!(st([0x69, 0x85]), CardStatus::ConditionsNotSatisfied);
        assert_eq!(st([0x6A, 0x82]), CardStatus::NotFound);
        assert_eq!(st([0x6D, 0x00]), CardStatus::Other { sw: 0x6D00 });

        let r = parse_response(vec![1, 2, 3, 0x90, 0x00]).unwrap();
        assert_eq!((r.data, r.sw), (vec![1, 2, 3], 0x9000));
        assert!(parse_response(vec![0x90]).is_err());
    }
}
