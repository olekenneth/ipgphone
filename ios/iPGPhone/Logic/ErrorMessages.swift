import Foundation

/// The bundle with `Localizable.strings`. In the share extension it is the containing app
/// (`iPGPhone.app/PlugIns/iPGPhoneShare.appex`), so the translations live in one place only.
let stringsBundle: Bundle = {
    let main = Bundle.main
    if main.bundleURL.pathExtension == "appex",
        let app = Bundle(url: main.bundleURL.deletingLastPathComponent().deletingLastPathComponent())
    {
        return app
    }
    return main
}()

/// Looks up a text in `Localizable.strings`. The key is the English text.
func localized(_ key: String) -> String {
    NSLocalizedString(key, bundle: stringsBundle, comment: "")
}

func localized(_ key: String, _ arguments: CVarArg...) -> String {
    String(format: NSLocalizedString(key, bundle: stringsBundle, comment: ""), arguments: arguments)
}

/// Messages to the user. Technical details from the core are not shown, only what went wrong
/// and what can be done. None of the messages contain the PIN, key material or plaintext.
extension CardError: LocalizedError {
    var errorDescription: String? {
        switch self {
        case .rejected(let sw):
            return localized("The card rejected the request (status %@).", String(format: "%04X", sw))
        case .incomplete:
            return localized("The card did not finish its response. Try again.")
        case .wrongCard(let expected, let found):
            if found == nil {
                return localized("This YubiKey has no decryption key.")
            }
            return localized(
                "The message is for a different key than the one on this YubiKey (%@).",
                String(expected.suffix(16)))
        case .wrongSigningKey(_, let found):
            if found == nil {
                return localized("This YubiKey has no signing key.")
            }
            return localized(
                "The signing key on this YubiKey does not belong to the key you are signing with.")
        case .pinBlocked:
            return localized(
                "The PIN is blocked. Unblock it with the reset code or the admin PIN, for example with GnuPG or Yubico Authenticator."
            )
        case .lastAttempt:
            return localized("Only one PIN attempt is left.")
        case .wrongPin(let retriesLeft):
            guard let retriesLeft else {
                return localized("Wrong PIN.")
            }
            if retriesLeft == 0 {
                return localized("Wrong PIN. The PIN is now blocked.")
            }
            return localized("Wrong PIN. %ld attempts left.", Int(retriesLeft))
        case .conditionsNotSatisfied:
            return localized(
                "The YubiKey did not accept the operation. If the key requires touch, touch the YubiKey while it blinks and try again."
            )
        }
    }
}

extension MessageError: LocalizedError {
    var errorDescription: String? {
        switch self {
        case .notAMessage:
            return localized(
                "Found no valid OpenPGP message. The text must contain the whole block from “-----BEGIN PGP MESSAGE-----” to “-----END PGP MESSAGE-----”."
            )
        case .noKeys:
            return localized(
                "Import your public key under Keys first. It is needed to find out which key the message is for."
            )
        case .noMatchingKey:
            return localized("The message is not encrypted to any of your keys.")
        case .unsupported(let what):
            return localized("The message uses something that is not supported: %@.", what)
        }
    }
}

extension SigningError: LocalizedError {
    var errorDescription: String? {
        switch self {
        case .noOwnKey:
            return localized(
                "Choose your own key first: read the YubiKey under Keys, or choose it in the key details.")
        case .cannotSign:
            return localized("Your key has no valid signing key.")
        }
    }
}

extension OutgoingError: LocalizedError {
    var errorDescription: String? {
        switch self {
        case .tooLarge:
            return localized("The text and the attachments are larger than the 35 MB limit together.")
        case .tooManyAttachments:
            return localized("You can attach up to 100 files.")
        }
    }
}

extension DeviceKeyError: LocalizedError {
    var errorDescription: String? {
        switch self {
        case .unavailable:
            return localized("This device has no Secure Enclave, so the key cannot be created here.")
        case .noPasscode:
            return DeviceText.noPasscode
        case .cancelled:
            return localized("Cancelled.")
        case .missingKey:
            return DeviceText.missingKey
        case .notDeviceKey:
            return localized("The key was not created on this device.")
        case .unsupported:
            return localized("The Secure Enclave can only use P-256 keys.")
        case .invalidUserID:
            return localized("Enter a name, and optionally a valid email address.")
        case .badResponse:
            return localized("The Secure Enclave gave a response that could not be read.")
        case .system(let code):
            return localized("The Secure Enclave rejected the request (error %ld).", code)
        }
    }
}

extension KeyFetcher.FetchError: LocalizedError {
    var errorDescription: String? {
        switch self {
        case .invalidAddress:
            return localized("The address must start with https://.")
        case .notFound:
            return localized("No key found.")
        case .http(let status):
            return localized("The server responded with error %ld.", status)
        case .tooLarge:
            return localized("The response was too large to be a public key.")
        }
    }
}

enum ErrorText {
    /// The text shown for an arbitrary error.
    static func describe(_ error: Error) -> String {
        if let core = error as? CoreError {
            switch core {
            case .InvalidInput(let code, _):
                return invalid(code)
            case .NoMatchingRecipient:
                return localized("The message is not encrypted to any of your keys.")
            case .Unsupported(let code, let detail):
                return localized("Not supported: %@.", unsupported(code, detail))
            case .DecryptionFailed:
                return localized(
                    "Decryption failed. The message may be damaged or encrypted to a different key."
                )
            case .UnusableKey(let code):
                return localized("One of the keys cannot be used: %@.", unusable(code))
            case .TooLarge:
                return localized("The content is larger than the 50 MB limit.")
            }
        }
        if error is URLError {
            return localized("Could not reach the server. Check your network connection.")
        }
        return error.localizedDescription
    }

    static func invalid(_ code: InvalidReason) -> String {
        switch code {
        case .privateKey:
            return localized("This is a private key. Import only the public key.")
        case .noCertificate:
            return localized("No public key found.")
        case .notEncrypted:
            return localized("The message is not encrypted.")
        case .pinLength:
            return localized("The PIN must be 6–127 characters.")
        case .noRecipients:
            return localized("Choose at least one recipient.")
        case .malformed:
            return localized("The content could not be read as OpenPGP data.")
        }
    }

    /// What is not supported, with the technical name from the core.
    static func unsupported(_ code: UnsupportedReason, _ detail: String) -> String {
        let kind: String
        switch code {
        case .curve: kind = localized("Curve")
        case .keyType: kind = localized("Key type")
        case .packetVersion: kind = localized("Packet version")
        case .kdfAlgorithm: kind = localized("KDF algorithm on the card")
        case .hashAlgorithm: kind = localized("Hash algorithm")
        case .encryption: kind = localized("Encryption with these keys")
        case .signing: kind = localized("Signing with this key")
        }
        return detail.isEmpty ? kind : "\(kind) (\(detail))"
    }

    static func unusable(_ code: UnusableReason) -> String {
        switch code {
        case .revoked: return localized("the key is revoked")
        case .expired: return localized("the key has expired")
        case .noSelfSignature: return localized("the key has no valid self-signature")
        case .noEncryptionKey: return localized("the key has no valid encryption key")
        case .noSigningKey: return localized("the key has no valid signing key")
        }
    }
}

enum ImportSummary {
    /// The notice after an import: the name when one key came in, otherwise the count.
    static func text(for keys: [StoredKey]) -> String {
        if keys.count == 1, let key = keys.first {
            return localized("The key “%@” was imported.", key.title)
        }
        return localized("%ld keys were imported.", keys.count)
    }
}
