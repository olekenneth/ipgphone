<div align="center">

<img src="ios/iPGPhone/Assets.xcassets/AppIcon.appiconset/AppIcon.png" width="112" alt="iPGPhone icon">

# iPGPhone

**OpenPGP on iPhone and Mac, with the key on your YubiKey.**

Decrypt, sign and verify with the OpenPGP key on a YubiKey over NFC or USB-C, and encrypt text and
files to the people you write to. The private key never leaves the card.

<img src="docs/screenshots/01-decrypt.png" width="19%" alt="Decrypt">
<img src="docs/screenshots/02-encrypt.png" width="19%" alt="Encrypt">
<img src="docs/screenshots/03-encrypted.png" width="19%" alt="Encrypted message">
<img src="docs/screenshots/04-keys.png" width="19%" alt="Keys">
<img src="docs/screenshots/05-key-details.png" width="19%" alt="Key details">

</div>

## Features

- **Decrypt** pasted messages or `.asc`, `.gpg` and `.pgp` files. The message is checked before the
  PIN is asked for, so no PIN attempt is spent on a message the card cannot open.
- **Encrypt and sign** text, files and images to saved public keys, with signing on the YubiKey.
- **Verify** signatures, including cleartext-signed messages, without the card.
- **Readable results**: images, PDF, video, HTML in a locked-down web view, and encrypted emails
  (PGP/MIME) with subject, body and attachments.
- **Keys** from a file, keys.openpgp.org, WKD or the URL stored on the card. Compare fingerprints
  by hand or with a QR code.
- **No YubiKey?** Create a P-256 key in the Secure Enclave and use it with Face ID.
- **Fits into iOS**: share extension, Shortcuts, the `ipgphone://` URL scheme, and sending as email
  or message.
- **On the Mac too**: the same app for macOS, with the YubiKey in a USB port and Secure Enclave
  keys confirmed with Touch ID.
- **Private by design**: no account, no analytics, no network unless you ask for a key. Decrypted
  text is never written to disk. See the [privacy policy](appstore/public/privacy.md).
- Available in English, Norwegian, German, French, Spanish, Italian, Portuguese, Russian, Chinese,
  Japanese and Korean.

## How it works

The card cannot hand out the private key, and it does not store the full public key. iPGPhone
therefore splits the work: the Rust core reads the message and builds the APDUs, the app sends
them to the YubiKey, which deciphers the session key or makes the signature, and the core
finishes the job. The core does no I/O at all, so the whole flow is tested against a simulated
card. See [docs/design.md](docs/design.md) for details.

| Path | Contents |
|---|---|
| `core/` | `ipgphone-core`: OpenPGP messages (rPGP) and the OpenPGP card protocol, exported with UniFFI |
| `ios/iPGPhone/Logic/` | Card session, key store and messages, testable without Xcode |
| `ios/iPGPhone/UI/` | SwiftUI, YubiKit (NFC and USB-C) and the Secure Enclave |
| `ios/iPGPhone/Intents/` | Shortcuts (App Intents) |
| `ios/iPGPhoneShare/` | Share extension that encrypts shared text |
| `ios/iPGPhoneMac/` | The Mac app: the parts that differ from the iPhone (app entry, USB, clipboard, file panels) |
| `ios/iPGPhoneTests/` | Swift tests against a simulated card |
| `scripts/` | Build, bindings, fixtures, screenshots and App Store upload |

## Build

Requires Rust via rustup, which installs the version in `rust-toolchain.toml`. On Linux or macOS:

```bash
cargo test                          # core, and the whole flow against a simulated card
scripts/test-python-bindings.sh     # UniFFI end to end via Python
scripts/test-swift.sh               # Swift logic against a simulated card (requires swift)
scripts/check-localization.py       # every string is translated
```

On a Mac with Xcode:

```bash
scripts/build-xcframework.sh        # builds ios/iPGPhoneCoreFFI.xcframework and the Swift bindings
open ios/iPGPhone.xcodeproj
```

Run the build script after cloning and after changes to the Rust core. The app supports iOS 16+
and macOS 13+: the `iPGPhone` scheme builds the iPhone app and the `iPGPhoneMac` scheme the Mac app.
NFC needs a physical iPhone and an app ID with NFC Tag Reading. The Xcode project is generated
from `ios/project.yml` with XcodeGen (`scripts/xcodegen-linux.sh` on Linux). Xcode Cloud builds
the core with `ios/ci_scripts/ci_post_clone.sh`.

The keys in `core/tests/fixtures/` are throwaway test keys without a passphrase. Never use them
for anything else.

## Support

Questions and bugs: [support](appstore/public/support.md) or
[open an issue](https://github.com/olekenneth/ipgphone/issues). Report vulnerabilities privately, see
[SECURITY.md](SECURITY.md).

## License

GPL-3.0-or-later, with an additional permission under § 7 that allows distribution through the
App Store and TestFlight. See [LICENSE](LICENSE) and [COPYING](COPYING).
