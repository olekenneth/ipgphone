import Foundation

/// Why signing is not possible.
enum SigningError: Error, Equatable {
    /// No own key is selected or stored.
    case noOwnKey
    /// The own key cannot sign (no valid signing key).
    case cannotSign
}

/// Everything that is ready before the card is brought out for signing.
struct PreparedSignature: Equatable, Identifiable {
    let data: Data
    /// The name in the literal data packet. Empty for text.
    let fileName: String
    let signer: StoredKey
    let request: SignatureRequest
    /// The recipients. Empty means signed only.
    let recipients: [StoredKey]
    /// Armored text instead of binary `.gpg`.
    let armored: Bool

    var id: String { request.keyFingerprint + String(request.created) }

    /// Assembles the result with the card's signature. Cleartext signatures give armored text.
    func finish(cardSignature: Data) throws -> Data {
        switch request.kind {
        case .cleartext:
            let text = String(decoding: data, as: UTF8.self)
            let signed = try finishCleartextSignature(
                text: text, signerCert: signer.info.armored, request: request,
                cardSignature: cardSignature)
            return Data(signed.utf8)
        case .message:
            return try finishSignedMessage(
                data: data, fileName: fileName, signerCert: signer.info.armored, request: request,
                cardSignature: cardSignature, recipientCerts: recipients.map(\.info.armored),
                armored: armored)
        }
    }
}

enum Signing {
    /// Prepares signing with the own key. Without recipients, text is cleartext-signed; with
    /// recipients it is signed and encrypted. `cardSigningKey` is the fingerprint in the card's
    /// signing slot at the last read, when known.
    static func prepare(
        data: Data,
        fileName: String = "",
        signer: StoredKey?,
        recipients: [StoredKey],
        armored: Bool = true,
        cardSigningKey: String? = nil
    ) throws -> PreparedSignature {
        guard let signer else { throw SigningError.noOwnKey }
        guard signer.info.signingFingerprint != nil else { throw SigningError.cannotSign }
        // The signing slot is only used when the key there belongs to the own key.
        let wanted = signer.contains(fingerprint: cardSigningKey) ? cardSigningKey : nil
        let kind: SignatureKind = recipients.isEmpty && fileName.isEmpty ? .cleartext : .message
        let request = try prepareSignature(
            data: data, kind: kind, signerCert: signer.info.armored,
            signingKeyFingerprint: wanted)
        return PreparedSignature(
            data: data, fileName: fileName, signer: signer, request: request,
            recipients: recipients, armored: armored)
    }
}

/// The signature status as Decrypt shows it.
enum SignatureSummary: Equatable {
    case notSigned
    /// Valid, from a stored key.
    case valid(key: StoredKey)
    /// Valid, but the key is no longer in the list (should not happen).
    case validUnknownKey(fingerprint: String)
    /// Signed by a key that is not stored.
    case unknownSigner(issuer: String)
    case invalid(key: StoredKey?)

    init(_ status: SignatureStatus, keys: [StoredKey]) {
        switch status {
        case .notSigned:
            self = .notSigned
        case .valid(let signer, _, _):
            if let key = keys.first(where: { $0.id == signer }) {
                self = .valid(key: key)
            } else {
                self = .validUnknownKey(fingerprint: signer)
            }
        case .unknownSigner(let issuer):
            self = .unknownSigner(issuer: issuer)
        case .invalid(let signer, _):
            self = .invalid(key: keys.first { $0.id == signer })
        }
    }

    /// The fingerprint "Reply" should encrypt to, when the signer is known and valid.
    var replyRecipient: String? {
        if case .valid(let key) = self { return key.id }
        return nil
    }
}
