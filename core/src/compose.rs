//! Assembles OpenPGP messages packet by packet.
//!
//! rPGP 0.22.1's `MessageBuilder` never writes the file name into the literal data packet, so the
//! messages are built here from rPGP's packets: a literal data packet (with file name), optionally
//! a one-pass signature and signature around it, and optionally PKESKs and SEIPD v1 (AES-256) outside.

use bytes::Bytes;
use pgp::{
    armor::{self, BlockType},
    crypto::sym::SymmetricKeyAlgorithm,
    packet::{LiteralData, OnePassSignature, PacketTrait, Signature, SymEncryptedProtectedData},
    ser::Serialize,
};
use rand::rng;

use crate::{cert::RecipientKey, CoreError, UnsupportedReason};

/// Already serialised packets, in a form `armor::write` accepts.
struct Raw(Vec<u8>);

impl Serialize for Raw {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> pgp::errors::Result<()> {
        writer.write_all(&self.0)?;
        Ok(())
    }

    fn write_len(&self) -> usize {
        self.0.len()
    }
}

fn failed(e: pgp::errors::Error) -> CoreError {
    CoreError::unsupported(UnsupportedReason::Encryption, e.to_string())
}

/// Builds the message. `signature` is the one-pass signature and the signature over `data`.
pub(crate) fn compose(
    data: Vec<u8>,
    file_name: &str,
    signature: Option<(OnePassSignature, Signature)>,
    recipients: &[RecipientKey<'_>],
    armored: bool,
) -> Result<Vec<u8>, CoreError> {
    let literal = LiteralData::from_bytes(file_name.as_bytes().to_vec(), Bytes::from(data))
        .map_err(failed)?;
    let mut inner = Vec::new();
    match &signature {
        Some((ops, sig)) => {
            ops.to_writer_with_header(&mut inner).map_err(failed)?;
            literal.to_writer_with_header(&mut inner).map_err(failed)?;
            sig.to_writer_with_header(&mut inner).map_err(failed)?;
        }
        None => literal.to_writer_with_header(&mut inner).map_err(failed)?,
    }

    let packets = if recipients.is_empty() {
        inner
    } else {
        let mut rng = rng();
        let alg = SymmetricKeyAlgorithm::AES256;
        let session_key = alg.new_session_key(&mut rng);
        let mut out = Vec::new();
        for recipient in recipients {
            recipient
                .pkesk(&mut rng, &session_key, alg)?
                .to_writer_with_header(&mut out)
                .map_err(failed)?;
        }
        let edata = SymEncryptedProtectedData::encrypt_seipdv1(&mut rng, alg, session_key.as_ref(), &inner)
            .map_err(failed)?;
        // Vec does not zero the plaintext in `inner`; it is dropped here.
        drop(inner);
        edata.to_writer_with_header(&mut out).map_err(failed)?;
        out
    };

    if !armored {
        return Ok(packets);
    }
    let mut out = Vec::new();
    armor::write(&Raw(packets), BlockType::Message, &mut out, None, true).map_err(failed)?;
    Ok(out)
}
