import Foundation

/// Why a pasted text cannot be decrypted.
enum MessageError: Error, Equatable {
    /// The text contains no armored OpenPGP message.
    case notAMessage
    /// No public keys have been imported yet.
    case noKeys
    /// The message is not encrypted to any of the stored keys.
    case noMatchingKey
    /// The message uses something the core or the card does not support.
    case unsupported(String)
}

/// Everything that is ready before the card is brought out.
struct PreparedDecryption: Equatable, Identifiable {
    /// The message, armored or binary.
    let message: Data
    let key: StoredKey
    let request: DecryptionRequest

    var id: String { key.id + request.keyFingerprint }

    /// Finishes decryption with the card's response. The signature is verified against `knownKeys`.
    func finish(cardResponse: Data, knownKeys: [StoredKey] = []) throws -> DecryptedMessage {
        try finishDecrypt(
            message: message, recipientCert: key.info.armored, cardResponse: cardResponse,
            knownCerts: knownKeys.map(\.info.armored))
    }
}

/// The keys that count as the user's own when a message is decrypted. The app stores public keys
/// only, so it cannot tell from the keys themselves which ones the user holds.
struct OwnKeys: Equatable {
    /// Primary fingerprints of the keys in the Secure Enclave on this device.
    var device: Set<String> = []
    /// Primary fingerprint of the key chosen as the user's own.
    var ownKey: String?
    /// Fingerprints of decryption keys seen on the user's YubiKey: read under Keys, or used for
    /// a decryption that succeeded. These are the fingerprints of the keys themselves, not of
    /// the certificates they are in, because a certificate can list a subkey that belongs to
    /// someone else.
    var card: Set<String> = []

    func holds(_ prepared: PreparedDecryption) -> Bool {
        device.contains(prepared.key.id) || prepared.key.id == ownKey
            || card.contains(prepared.request.keyFingerprint)
    }
}

/// What a message can be decrypted with.
enum DecryptionCandidates: Equatable {
    /// A key known as the user's own.
    case mine(PreparedDecryption)
    /// Only stored keys that are not known as the user's: every one the message is encrypted
    /// to. None of them is used before the user has said that the key is theirs.
    case unconfirmed([PreparedDecryption])
}

enum Messages {
    private static let begin = "-----BEGIN PGP MESSAGE-----"
    private static let end = "-----END PGP MESSAGE-----"
    private static let signedBegin = "-----BEGIN PGP SIGNED MESSAGE-----"
    private static let signatureEnd = "-----END PGP SIGNATURE-----"

    /// Picks a cleartext-signed message out of the surrounding text, or `nil` when there is none.
    static func extractCleartextSigned(from text: String) -> String? {
        guard let start = text.range(of: signedBegin),
            let stop = text.range(of: signatureEnd, range: start.upperBound..<text.endIndex)
        else { return nil }
        return String(text[start.lowerBound..<stop.upperBound]) + "\n"
    }

    /// Verifies a cleartext-signed message without the card.
    static func verifySigned(_ text: String, keys: [StoredKey]) throws -> VerifiedText {
        try verifyCleartext(text: text, knownCerts: keys.map(\.info.armored))
    }

    /// Picks the armored message out of the surrounding text (greeting, signature, quote marks).
    static func extractArmored(from text: String) -> String? {
        guard let start = text.range(of: begin),
            let stop = text.range(of: end, range: start.upperBound..<text.endIndex)
        else { return nil }
        // Email clients often put "> " in front of every line of quoted text.
        // "\r\n" is one character in Swift, so split on every kind of line break.
        let lines = text[start.lowerBound..<stop.upperBound]
            .split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
            .map { line in
                line.drop { $0 == ">" || $0 == " " || $0 == "\t" }
            }
        return lines.joined(separator: "\n") + "\n"
    }

    /// Finds the key the message is for and what the card must decipher. Does not need the card.
    static func prepare(text: String, keys: [StoredKey]) throws -> PreparedDecryption {
        guard let message = extractArmored(from: text) else { throw MessageError.notAMessage }
        return try prepare(data: Data(message.utf8), keys: keys)
    }

    /// Like `prepare(text:keys:)`, for a message that is already extracted (armored or binary).
    static func prepare(data message: Data, keys: [StoredKey]) throws -> PreparedDecryption {
        guard !keys.isEmpty else { throw MessageError.noKeys }

        var unsupported: String?
        var invalid = 0
        for key in keys {
            do {
                let request = try inspectMessage(
                    message: message, recipientCert: key.info.armored)
                return PreparedDecryption(message: message, key: key, request: request)
            } catch CoreError.Unsupported(let code, let detail) {
                unsupported = unsupported ?? ErrorText.unsupported(code, detail)
            } catch CoreError.InvalidInput {
                invalid += 1
            } catch {
                continue
            }
        }
        if let unsupported { throw MessageError.unsupported(unsupported) }
        // If parsing fails for all keys, it is the message that is broken.
        throw invalid == keys.count ? MessageError.notAMessage : MessageError.noMatchingKey
    }

    /// Like `prepare(data:keys:)`, but takes only a key known as the user's own, as GnuPG takes
    /// only keys it has the private key for. A message to a recipient and to the user is then
    /// never opened with the recipient's key. When the message is encrypted to stored keys that
    /// are not known as the user's, all of them are returned for the user to choose from.
    static func candidates(data message: Data, keys: [StoredKey], own: OwnKeys) throws
        -> DecryptionCandidates
    {
        guard !keys.isEmpty else { throw MessageError.noKeys }

        var unsupported: String?
        var invalid = 0
        var others = [PreparedDecryption]()
        for key in keys {
            do {
                let request = try inspectMessage(
                    message: message, recipientCert: key.info.armored)
                let prepared = PreparedDecryption(message: message, key: key, request: request)
                if own.holds(prepared) { return .mine(prepared) }
                others.append(prepared)
            } catch CoreError.Unsupported(let code, let detail) {
                unsupported = unsupported ?? ErrorText.unsupported(code, detail)
            } catch CoreError.InvalidInput {
                invalid += 1
            } catch {
                continue
            }
        }
        if !others.isEmpty { return .unconfirmed(others) }
        if let unsupported { throw MessageError.unsupported(unsupported) }
        throw invalid == keys.count ? MessageError.notAMessage : MessageError.noMatchingKey
    }

    /// The plaintext as text. Invalid UTF-8 becomes replacement characters instead of failing.
    static func text(from plaintext: Data) -> String {
        String(decoding: plaintext, as: UTF8.self)
    }

    /// The plaintext as text when it should be shown as text: valid UTF-8 and no file name.
    /// Otherwise `nil`, and the content is offered as a file.
    static func displayText(of message: DecryptedMessage) -> String? {
        guard message.fileName == nil else { return nil }
        return String(data: message.plaintext, encoding: .utf8)
    }
}
