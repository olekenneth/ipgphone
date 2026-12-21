//! The PGPhone core: OpenPGP messages and the OpenPGP card protocol without I/O.
//!
//! Option A from the plan: Rust never sends anything to the card itself. The app (Swift) gets
//! ready-made APDUs from here, sends them over NFC/USB-C with YubiKit, and passes the responses back.
//!
//! Decryption flow:
//! 1. [`inspect_message`] finds which key the message is encrypted to and what the card must
//!    decipher. This happens before the NFC session is opened.
//! 2. The app sends [`select_openpgp_apdu`], [`verify_pw1_apdu`] and [`decipher_apdus`].
//! 3. [`finish_decrypt`] does the rest with the card's response.

mod apdu;
mod card;
mod compose;
mod cert;
mod error;
mod generate;
mod message;
mod sign;
mod tlv;
mod verify;
mod wkd;

pub use apdu::*;
pub use card::*;
pub use cert::*;
pub use generate::*;
pub use error::{CoreError, InvalidReason, UnsupportedReason, UnusableReason};
pub use message::*;
pub use sign::*;
pub use verify::*;
pub use wkd::*;

uniffi::setup_scaffolding!();

/// The core version, for debugging and for checking that the bindings work.
#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
