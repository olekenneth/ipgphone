import Foundation

/// Texts that name the device or how the user confirms on it, so they differ between the iPhone
/// and the Mac. Everything else is the same text on both.
enum DeviceText {
    /// Shown under the Decrypt button when keys are stored.
    static var decryptNote: String {
        #if os(macOS)
        return localized(
            "If the message is for the key on the YubiKey, you enter the PIN in the next step. The message is checked first, so no PIN attempt is spent on a message that cannot be opened. If it is for a key on this Mac, you confirm with Touch ID or your password."
        )
        #else
        return localized(
            "If the message is for the key on the YubiKey, you enter the PIN in the next step. The message is checked first, so no PIN attempt is spent on a message that cannot be opened. If it is for a key on this iPhone, you confirm with Face ID or the passcode."
        )
        #endif
    }

    /// The last line of the first-run guide.
    static var gettingStartedNote: String {
        #if os(macOS)
        return localized(
            "If you have no YubiKey, you can create a key on this Mac under Keys. The private key is then kept in the Secure Enclave."
        )
        #else
        return localized(
            "If you have no YubiKey, you can create a key on this iPhone under Keys. The private key is then kept in the Secure Enclave."
        )
        #endif
    }

    static var signedWithDeviceKey: String {
        #if os(macOS)
        return localized("Signed with the key on this Mac")
        #else
        return localized("Signed with the key on this iPhone")
        #endif
    }

    static var privateKeyOnDevice: String {
        #if os(macOS)
        return localized("Private key on this Mac")
        #else
        return localized("Private key on this iPhone")
        #endif
    }

    /// The SF Symbol shown next to a key whose private key is on this device.
    static var deviceSymbol: String {
        #if os(macOS)
        return "laptopcomputer"
        #else
        return "iphone"
        #endif
    }

    static var importNote: String {
        #if os(macOS)
        return localized(
            "Nothing is saved until you click Import. Compare the fingerprint with the owner before you trust the key."
        )
        #else
        return localized(
            "Nothing is saved until you tap Import. Compare the fingerprint with the owner before you trust the key."
        )
        #endif
    }

    /// Shown under "Read YubiKey".
    static var readCardNote: String {
        #if os(macOS)
        return localized(
            "Reads the serial number, PIN status and fingerprints without entering the PIN. Connect the YubiKey to the Mac first."
        )
        #else
        return localized(
            "Reads the serial number, PIN status and fingerprints without entering the PIN. Use USB-C, or hold the YubiKey against the top of the iPhone."
        )
        #endif
    }

    /// Shown under the PIN field when the number of attempts left is not known.
    static var pinNote: String {
        #if os(macOS)
        return localized("The PIN is sent only once and is not stored.")
        #else
        return localized(
            "The PIN is sent only once and is not stored. Enter it before you hold the YubiKey against the phone."
        )
        #endif
    }

    /// What it means that a private key is in the Secure Enclave.
    static var storageNote: String {
        #if os(macOS)
        return localized(
            "The private key is kept in the Secure Enclave and cannot be read out, backed up or moved. It does not move to a new Mac, and it is gone if the Mac is lost or erased. Every use is confirmed with Touch ID or your password."
        )
        #else
        return localized(
            "The private key is kept in the Secure Enclave and cannot be read out, backed up or moved. It does not move to a new phone, and it is gone if the phone is lost or erased. Every use is confirmed with Face ID, Touch ID or the passcode."
        )
        #endif
    }

    /// Shown under "Create key".
    static var createKeyNote: String {
        #if os(macOS)
        return localized(
            "You confirm with Touch ID or your password. Share the public key from the key details afterwards, so others can encrypt to you."
        )
        #else
        return localized(
            "You confirm with Face ID, Touch ID or the passcode. Share the public key from the key details afterwards, so others can encrypt to you."
        )
        #endif
    }

    static var noPasscode: String {
        #if os(macOS)
        return localized(
            "Set a login password on the Mac first. The key is protected with Touch ID or your password."
        )
        #else
        return localized(
            "Set a passcode on the phone first. The key is protected with Face ID or the passcode.")
        #endif
    }

    static var missingKey: String {
        #if os(macOS)
        return localized(
            "The private key is no longer on this device. Keys in the Secure Enclave do not move to a new Mac."
        )
        #else
        return localized(
            "The private key is no longer on this device. Keys in the Secure Enclave do not move to a new phone."
        )
        #endif
    }

    // MARK: Reasons in the confirmation prompt

    // iOS shows the reason as a sentence of its own. macOS puts it after "iPGPhone is trying to",
    // so there it is a phrase that completes that sentence.

    static var createKeyReason: String {
        #if os(macOS)
        return localized("create a new key on this Mac")
        #else
        return localized("Create a new key on this iPhone.")
        #endif
    }

    static func decryptReason(keyTitle: String) -> String {
        #if os(macOS)
        return localized("decrypt the message with the key “%@”", keyTitle)
        #else
        return localized("Decrypt the message with the key “%@”.", keyTitle)
        #endif
    }

    static func signReason(keyTitle: String) -> String {
        #if os(macOS)
        return localized("sign with the key “%@”", keyTitle)
        #else
        return localized("Sign with the key “%@”.", keyTitle)
        #endif
    }

    // MARK: Files

    static var saveFile: String {
        #if os(macOS)
        return localized("Save as…")
        #else
        return localized("Save to Files")
        #endif
    }

    static var savedFile: String {
        #if os(macOS)
        return localized("Saved.")
        #else
        return localized("Saved to Files.")
        #endif
    }

    /// Shown under decrypted content that is not plain text.
    static var temporaryContentNote: String {
        #if os(macOS)
        return localized(
            "The content is shown without being saved. When you preview, save or share, it is written temporarily to the app and deleted when you clear the message or quit the app."
        )
        #else
        return localized(
            "The content is shown without being saved. When you preview, save or share, it is written temporarily to the app and deleted when the app goes to the background."
        )
        #endif
    }

    /// Shown under an encrypted file.
    static var temporaryFileNote: String {
        #if os(macOS)
        return localized(
            "The file is kept only temporarily in the app and is deleted when you quit the app.")
        #else
        return localized(
            "The file is kept only temporarily in the app and is deleted when the app goes to the background."
        )
        #endif
    }

    /// Shown under an encrypted message that can be shared as a file.
    static var shareAsFileNote: String {
        #if os(macOS)
        return localized(
            "“Share as file” sends the message as an .asc file, which the recipient can open directly in iPGPhone."
        )
        #else
        return localized(
            "“Share as file” and “Send as message” send the message as an .asc file, which the recipient can open directly in iPGPhone."
        )
        #endif
    }
}
