# Design

## Building blocks

| Part | Choice |
|---|---|
| Transport (NFC, USB-C) | `Yubico/yubikit-swift` (raw APDUs, iOS 16+) |
| OpenPGP messages | Rust `pgp` (rPGP) |
| Rust ↔ Swift | UniFFI, packaged as an xcframework |
| Card protocol | Our own I/O-free code in `core/` |
| UI | SwiftUI, three tabs: Decrypt, Encrypt, Keys |

Two facts shape the design:

- **The private key cannot be read out.** The app sends the encrypted session key (or the hash to
  sign) to the card. Everything else happens in the app.
- **The card does not store the whole public key**, only fingerprints and an optional URL. The
  public key is imported separately, and encryption does not need the YubiKey.

## The card layer does no I/O

The core works out what the card must do and builds the APDUs, Swift sends them, and the core
finishes with the card's response. The alternative, `openpgp-card` with a backend calling back
into Swift, was rejected: its backend trait is synchronous, while YubiKit is async, and a blocking
callback across FFI risks deadlocks and timeouts in the NFC session.

### Decryption

1. Before the card comes out: `inspect_message(message, public key)` gives the fingerprint, the
   algorithm and the data for PSO:DECIPHER.
2. In the session:
   - `SELECT` the OpenPGP applet
   - `GET DATA 6E` → check that the decryption fingerprint matches and read the PIN attempts
   - `GET DATA F9` → hash the PIN if KDF is on; stop on an unknown KDF setup
   - `VERIFY` PW1 (mode 82)
   - `PSO:DECIPHER`, chained, with `GET RESPONSE` on `61xx`
3. After the session: `finish_decrypt(message, public key, card response)` gives the plaintext,
   the file name and the signature status.

`core/tests/decrypt_flow.rs` runs the same flow against a simulated card.

### Signing

Two phases with the same pattern. The core runs rPGP's signing with a signer that first captures
the hash and later returns the card's signature (`VERIFY` mode 81, `PSO:CDS`). The signature is
checked against the public key before the message is assembled. The core assembles messages
itself (`core/src/compose.rs`) so the file name ends up in the literal data packet.

### Keys in the Secure Enclave

The Secure Enclave only has NIST P-256, so a phone key is a v4 key with ECDSA P-256 as the primary
key and ECDH P-256 as an encryption subkey, two separate Secure Enclave keys. The Secure Enclave
plays the role of the card in the same two-phase flow, and each use is confirmed with Face ID,
Touch ID or the passcode. The keys cannot be exported or backed up, and the app says so before
creating one.

## Safety rules

- **Short NFC session:** the PIN is entered and the message parsed before the session opens.
- **PIN:** the retry counter is read before the PIN is sent, the PIN is sent at most once, never
  retried automatically and never stored. With one attempt left, the user must confirm. A YubiKey
  answers `6982` to a wrong PIN, so the counter comes from the PIN status (C4).
- **Plaintext:** copied as local-only with a 90-second expiry, cleared from the screen when the
  app goes to the background, and never written to disk. Decrypted files go to a protected
  temporary folder that is emptied in the background and at launch.
- **HTML:** shown with scripts off, a content blocker and a strict CSP. Nothing remote is loaded,
  and links open only after confirmation.
  Quick Look opens only images, video and PDF, under a name whose extension matches the content.
- **App switcher:** while decrypted content is open, the app is covered as soon as it is inactive.
- **Keyboards:** third-party keyboards are not allowed in the app.
- **Signatures** count as valid only when the key was valid at signing time and the hash is not
  MD5, SHA-1 or RIPEMD-160. Signing subkeys must have a back signature.
- **Importing keys:** nothing is stored before the user confirms a sheet that shows the fingerprint
  and what changes. A saved key is merged with the new copy, never replaced, so an old copy cannot
  undo a revocation. The own key is never changed by an import unless the user turns that on.
- **Fetching keys:** HTTPS only, also after redirects, and the download stops at 2 MB.
- **Links:** `ipgphone://encrypt?to=` cannot add a recipient to a draft without asking.
- **Share extension:** CoreNFC does not work in extensions, so the extension only encrypts. No
  recipients are selected in advance.
- **NFC and USB-C entitlements:** OpenPGP AID `D27600012401` in the ISO 7816 select identifiers,
  and `com.apple.security.smartcard` for USB-C.

## Support matrix

Decryption:

| Key on the card | Status |
|---|---|
| RSA 2048 / 4096 | Tested (simulated card and GnuPG messages) |
| ECDH Curve25519 | Tested |
| ECDH NIST P-256 / P-384 | Tested |
| ECDH NIST P-521 | Implemented, not tested |
| Brainpool, secp256k1, X25519/X448 (RFC 9580) | Not supported |

Signing and verification (GnuPG accepts what the core produces, and the other way round):

| Key | Hash | Status |
|---|---|---|
| RSA 2048 / 4096 | SHA-256 | Tested |
| Ed25519 | SHA-256 | Tested, also with a separate signing subkey |
| ECDSA NIST P-256 / P-384 | SHA-256 / SHA-384 | Tested |
| ECDSA NIST P-521 | SHA-512 | Implemented, not tested |
| Brainpool, secp256k1, Ed448 | – | Not supported |

## Known limitations

- KDF-DO hashing is verified against rPGP and Python, not against a real card with KDF on.
- Touch policy over NFC is untested; `6985` gives a "Touch the YubiKey" message.
- The PIN field and the plaintext are Swift strings and cannot be zeroed. The core zeroes its own
  copies.
- Phone keys have no revocation certificate and no expiry.
- MD5 and SHA-1 are rejected for signatures on messages, but self-signatures on keys are still
  accepted with whatever hashes rPGP allows, because old keys use SHA-1.
- A message signed with MD5 or SHA-1 shows the same "Invalid signature" text as an altered one.

Open security findings and launch work, with fixes and tests: [roadmap.md](roadmap.md).

## Releasing

- Version: `MARKETING_VERSION` in `ios/project.yml`.
- App Store metadata is in `appstore/metadata/` (fastlane deliver format), the public support and
  privacy pages in `appstore/public/`.
- Screenshots: the `Screenshots` scheme runs a UI test with demo data (DEBUG only). Extract the
  images from the `.xcresult` with `scripts/screenshots-from-xcresult.sh` (Mac) or
  `scripts/screenshots-from-xcresult-linux.py` (Linux).
- Upload: `scripts/appstore-push.sh` (dry run by default, `--upload`, `--submit`).
