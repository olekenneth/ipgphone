# Design

## Building blocks

| Part | Choice |
|---|---|
| Transport (NFC, USB-C) | `Yubico/yubikit-swift` (raw APDUs, iOS 16+, macOS 13+) |
| OpenPGP messages | Rust `pgp` (rPGP) |
| Rust ↔ Swift | UniFFI, packaged as an xcframework |
| Card protocol | Our own I/O-free code in `core/` |
| UI | SwiftUI, three tabs: Decrypt, Encrypt, Keys. The same views on the iPhone and the Mac |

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

### Text and attachments in one message

`Logic/OutgoingContent.swift` decides what is encrypted. Text alone is an armored message, and one
file alone is the file itself. Text with files, or several files, become one MIME message
(`multipart/mixed`, every part in base64), encrypted to `Message.eml.gpg`:

- One message has one signature, so the YubiKey asks for the PIN once, and the text and the files
  cannot be separated without breaking the signature.
- The app shows it with the same MIME parser as an encrypted email. GnuPG gives an `.eml` file that
  email apps open.
- The literal data packet has no name for such a message. A name is not covered by the signature,
  so Decrypt looks at the content: it must start with the header fields of a MIME message.
- The limit is 35 MB together, because base64 adds more than a third and the core takes 50 MB. A
  file on its own can still be 50 MB.

### Keys in the Secure Enclave

The Secure Enclave only has NIST P-256, so a phone key is a v4 key with ECDSA P-256 as the primary
key and ECDH P-256 as an encryption subkey, two separate Secure Enclave keys. The Secure Enclave
plays the role of the card in the same two-phase flow, and each use is confirmed with Face ID,
Touch ID or the passcode. The keys cannot be exported or backed up, and the app says so before
creating one.

## The Mac app

The Mac app (`iPGPhoneMac` in `ios/project.yml`, macOS 13+) is a native macOS target, not Mac
Catalyst: YubiKit's NFC code is compiled wherever `os(iOS)` holds, which includes Catalyst, while
its macOS side is the plain smart card path the Mac needs. It has the same bundle ID as the
iPhone app, so the App Store treats the two as one app with one purchase.

- **One UI.** The Mac compiles the same `Logic/` and the same SwiftUI views as the iPhone. The PIN
  sheet, the import confirmation, the decryption flow and the HTML policy therefore exist once.
  What differs is kept out of the views:
  - `UI/Platform.swift` has helpers for the modifiers that exist on iOS only;
  - `Logic/DeviceText.swift` has the texts that name the device or how the user confirms;
  - UIKit code is in files only the iPhone target compiles (listed as `excludes` for the Mac in
    `ios/project.yml`), and `ios/iPGPhoneMac/` has the Mac's counterparts with the same names:
    `CardConnection`, `Clipboard`, `PrivacyShield`, `HTMLView`.
- **Sizes and layout.** `UI/Platform.swift` also has the text sizes (the Mac's own styles are small,
  and it has no text size setting) and two containers: `GroupedList` (a list on the iPhone, a
  grouped form on the Mac, where a list would be a plain table across the window) and `ButtonRow`
  (one row for each button on the iPhone, side by side on the Mac). The Mac has its own first
  screen (`DecryptWelcome`), key rows and key header, and takes files by drag and drop.
- **YubiKey over USB only.** `CardConnection` uses `USBSmartCardConnection` (CryptoTokenKit). The
  Mac has no NFC reader.
- **Sandbox.** App Sandbox with three openings: smart card, outgoing network (key lookups) and
  files the user selects. Keys and settings are in the app's own container. There is no App
  Group, because there is no share extension.
- **Secure Enclave.** The same two-phase flow as on the iPhone, confirmed with Touch ID or the
  login password. The keys and their records are in the data protection keychain
  (`kSecUseDataProtectionKeychain`), which needs the `keychain-access-groups` entitlement. Intel
  Macs without a T2 chip have no Secure Enclave and get the "cannot be created here" message.
- **Left out of the first version:** the share extension, Shortcuts, scanning QR codes with the
  camera (the fingerprint can still be shown as a QR code), Save to Photos, and the Mail and
  Messages compose sheets (the share menu covers them). Keys are not synced between devices.

How the safety rules below apply on the Mac:

| Rule | On the Mac |
|---|---|
| PIN | The same code. There is no NFC session to keep short |
| Plaintext on the clipboard | Marked for this Mac only (`currentHostOnly`) and as concealed for clipboard managers. macOS has no expiry, so the app clears the clipboard after 90 seconds if nothing else was copied, and when it quits |
| Plaintext on screen | A Mac app is not sent to the background the way an iPhone app is, so the text stays until the user clears it or closes the window. Closing the window quits the app |
| Temporary files | Deleted at launch, when the message is cleared and when the app quits. macOS has no per-file data protection class; the files are in the sandbox container |
| HTML | The same web view configuration and navigation policy (`HTMLWebView`) |
| App switcher | No snapshot exists on the Mac. Instead the app's windows ask to be left out of screenshots, recordings and screen sharing while decrypted content is open (`NSWindow.sharingType`). This is best effort: newer capture paths in macOS can ignore it |
| Keyboards | Does not apply |
| Importing and fetching keys, signatures, links | The same code |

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
  MD5, SHA-1 or RIPEMD-160. The key that signed must be flagged for signing (a primary key that
  may only certify does not count), and signing subkeys must have a back signature. Only the
  first 16 signatures of a message are judged; the rest are ignored.
- **Importing keys:** nothing is stored before the user confirms a sheet that shows the fingerprint
  and what changes. A saved key is merged with the new copy, never replaced, so an old copy cannot
  undo a revocation. The own key is never changed by an import unless the user turns that on.
- **Fetching keys:** HTTPS only, also after redirects, and the download stops at 2 MB.
- **Links:** `ipgphone://encrypt?to=` cannot change who a message is encrypted to without asking.
  It selects the recipient only when nothing is written and nobody is selected; otherwise the
  user is asked, and nobody is ever removed.
- **Decryption uses only keys known as the user's:** a key in the Secure Enclave, the key chosen
  as the user's own, or a key seen on the user's YubiKey (read under Keys, or used for a
  decryption that succeeded). The app stores public keys only, so without this a message to a
  recipient and to the user could ask for the PIN of the recipient's key. When a message is
  encrypted only to stored keys that are not known as the user's, the user chooses the key
  first, and it is remembered once the YubiKey has decrypted with it.
- **Reply with quote** puts the decrypted text in the draft, where it can be read and edited
  before it is encrypted. It is offered for text only, and only as a separate button. The reply
  goes to the signer when the signature is valid; otherwise it starts with no recipients, so the
  quote cannot go to a selection remembered from another message.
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
- The PIN field and the plaintext are Swift strings and cannot be zeroed. The core zeroes the
  copies it works on, but UniFFI copies every argument and result on the way in and out, and
  those copies are freed without being zeroed.
- Decrypted text can be selected, and "Copy" in the system's own menu puts the selection on the
  ordinary clipboard: no expiry, and Universal Clipboard may pass it on. Only the app's Copy
  button keeps the text on this device and removes it after 90 seconds.
- The privacy shield covers decrypted content. A message being written in Encrypt stays visible
  in the app switcher.
- Phone keys have no revocation certificate and no expiry.
- MD5 and SHA-1 are rejected for signatures on messages, but self-signatures on keys are still
  accepted with whatever hashes rPGP allows, because old keys use SHA-1.
- A message signed with MD5 or SHA-1 shows the same "Invalid signature" text as an altered one.

## Releasing

- Version: `MARKETING_VERSION` in `ios/project.yml`, once for each of the iPhone targets and the
  Mac target. Keep them equal.
- App Store metadata is in `appstore/metadata/` (fastlane deliver format), the public support and
  privacy pages in `appstore/public/`.
- Screenshots: the `Screenshots` scheme runs a UI test with demo data (DEBUG only). Extract the
  images from the `.xcresult` with `scripts/screenshots-from-xcresult.sh` (Mac) or
  `scripts/screenshots-from-xcresult-linux.py` (Linux).
- Upload: `scripts/appstore-push.sh` (dry run by default, `--upload`, `--submit`).
- The Mac app is the macOS platform of the same app in App Store Connect. Its texts are in
  `appstore/metadata-mac/` and replace the iPhone texts of the same name; its screenshots are
  taken by hand on a Mac into `appstore/screenshots-mac/`. Upload with
  `scripts/appstore-push.sh --mac`. The binary comes from an archive of the `iPGPhoneMac` scheme.
