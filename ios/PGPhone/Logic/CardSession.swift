import Foundation

/// Sends one APDU to the card and returns the raw response (data and status word).
typealias CardSend = (Data) async throws -> Data

/// What can stop a card session. None of the cases leads to a new PIN attempt.
enum CardError: Error, Equatable {
    /// The card answered with a status word we cannot continue from.
    case rejected(sw: UInt16)
    /// The card never finished its response.
    case incomplete
    /// The message is for a different key than the one in the decryption slot.
    case wrongCard(expected: String, found: String?)
    /// The signing slot holds a different key than the one that should sign (or none).
    case wrongSigningKey(expected: String, found: String?)
    /// The PIN is blocked (no attempts left).
    case pinBlocked
    /// Only one attempt is left, and the user has not confirmed that it may be used.
    case lastAttempt
    /// The card did not accept the PIN. `retriesLeft` is read from the card afterwards.
    case wrongPin(retriesLeft: UInt8?)
    /// The card requires touch or another condition that was not met.
    case conditionsNotSatisfied
}

/// The OpenPGP card protocol over an arbitrary transport. All parsing happens in the Rust core.
///
/// The flow follows `run_decrypt` in `core/tests/decrypt_flow.rs`.
struct CardSession {
    let send: CardSend

    /// Sends a command and joins the response across 61xx / GET RESPONSE.
    func exchange(_ command: Data) async throws -> CardResponse {
        var next = command
        var data = Data()
        // Limit the number of GET RESPONSE calls even if the card never finishes its response.
        for _ in 0..<32 {
            let response = try parseResponse(raw: await send(next))
            data.append(response.data)
            guard case .moreData(let remaining) = response.status else {
                return CardResponse(data: data, sw: response.sw, status: response.status)
            }
            next = getResponseApdu(le: remaining)
        }
        throw CardError.incomplete
    }

    /// Like `exchange`, but anything other than 9000 is an error.
    @discardableResult
    func command(_ command: Data) async throws -> Data {
        let response = try await exchange(command)
        guard response.status == .ok else { throw CardError.rejected(sw: response.sw) }
        return response.data
    }

    func select() async throws {
        try await command(selectOpenpgpApdu())
    }

    func cardInfo() async throws -> CardInfo {
        try parseCardInfo(data: await command(getDataApdu(object: .applicationRelatedData)))
    }

    /// The URL of the public key, if the card has one.
    func publicKeyURL() async throws -> String? {
        let response = try await exchange(getDataApdu(object: .url))
        guard response.status == .ok else { return nil }
        let text = String(decoding: response.data, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return text.isEmpty ? nil : text
    }

    /// The KDF settings (F9). Empty when the card does not have the data object.
    func kdfSettings() async throws -> Data {
        let response = try await exchange(getDataApdu(object: .kdfDo))
        switch response.status {
        case .ok: return response.data
        // Cards older than OpenPGP 3.3 do not know F9 and answer 6A88 or 6B00.
        case .notFound, .other(sw: 0x6B00): return Data()
        default: throw CardError.rejected(sw: response.sw)
        }
    }

    /// The signature counter (from 7A), or `nil` when the card does not report it.
    func signatureCounter() async throws -> UInt32? {
        let response = try await exchange(getDataApdu(object: .securitySupportTemplate))
        guard response.status == .ok else { return nil }
        return try? parseSignatureCounter(data: response.data)
    }

    /// Selects the applet and reads what can be read without a PIN.
    func readCard() async throws -> CardSnapshot {
        try await select()
        let info = try await cardInfo()
        // The URL and counter are optional. A card that does not answer them must still be readable.
        let url = try? await publicKeyURL()
        let counter = try? await signatureCounter()
        return CardSnapshot(info: info, publicKeyURL: url, signatureCount: counter)
    }

    enum PinMode {
        /// PW1 in mode 82: decryption.
        case decrypt
        /// PW1 in mode 81: signing.
        case sign
    }

    /// Shared by decryption and signing: selects the applet, checks the card with `check`, checks
    /// the retry counter and the KDF setup, and sends the PIN once.
    private func verifyPin(
        _ pin: Data,
        mode: PinMode,
        allowLastAttempt: Bool,
        check: (CardInfo) throws -> Void
    ) async throws {
        try await select()
        let info = try await cardInfo()
        try check(info)
        switch info.pwStatus.pw1Retries {
        case 0: throw CardError.pinBlocked
        case 1 where !allowLastAttempt: throw CardError.lastAttempt
        default: break
        }
        let kdf = try await kdfSettings()

        var verify: Data
        switch mode {
        case .decrypt: verify = try verifyPw1ApduForCard(pin: pin, kdfDo: kdf)
        case .sign: verify = try verifyPw1SignApduForCard(pin: pin, kdfDo: kdf)
        }
        defer { verify.resetBytes(in: 0..<verify.count) }
        let verified = try await exchange(verify)
        switch verified.status {
        case .ok:
            return
        case .pinBlocked:
            throw CardError.pinBlocked
        case .wrongPin(let retriesLeft):
            throw CardError.wrongPin(retriesLeft: retriesLeft)
        case .securityStatusNotSatisfied:
            // YubiKey answers 6982 to a wrong PIN. The counter is read from the PIN status.
            let status = try? parsePwStatus(data: await command(getDataApdu(object: .pwStatus)))
            throw CardError.wrongPin(retriesLeft: status?.pw1Retries)
        default:
            throw CardError.rejected(sw: verified.sw)
        }
    }

    /// Lets the card sign. Returns the response `PreparedSignature.finish` expects.
    ///
    /// Same rules as `decipher`: the PIN (mode 81) is sent once, and only when the signing slot
    /// holds the key that should sign. Errors after the PIN is sent never lead to a new attempt.
    func sign(
        _ request: SignatureRequest,
        pin: Data,
        allowLastAttempt: Bool = false
    ) async throws -> Data {
        try await verifyPin(pin, mode: .sign, allowLastAttempt: allowLastAttempt) { info in
            guard info.signatureFingerprint == request.keyFingerprint else {
                throw CardError.wrongSigningKey(
                    expected: request.keyFingerprint, found: info.signatureFingerprint)
            }
        }
        let response = try await exchange(computeSignatureApdu(cdsData: request.cdsData))
        switch response.status {
        case .ok: return response.data
        // Touch that never came. A new attempt requires the user to start over.
        case .conditionsNotSatisfied: throw CardError.conditionsNotSatisfied
        default: throw CardError.rejected(sw: response.sw)
        }
    }

    /// Lets the card decipher the session key. Returns the response `finishDecrypt` expects.
    ///
    /// The PIN is sent exactly once, and only after the card has been checked: right key in the
    /// decryption slot, attempts left, and KDF settings read. If anything fails after the PIN
    /// is sent, an error is thrown. No new attempt is ever made here.
    func decipher(
        _ request: DecryptionRequest,
        pin: Data,
        allowLastAttempt: Bool = false
    ) async throws -> Data {
        try await verifyPin(pin, mode: .decrypt, allowLastAttempt: allowLastAttempt) { info in
            guard info.decryptionFingerprint == request.keyFingerprint else {
                throw CardError.wrongCard(
                    expected: request.keyFingerprint, found: info.decryptionFingerprint)
            }
        }

        var apdus = try decipherApdus(decipherData: request.decipherData, framing: .chained)
        let last = apdus.removeLast()
        for apdu in apdus {
            try await command(apdu)
        }
        let response = try await exchange(last)
        switch response.status {
        case .ok: return response.data
        case .conditionsNotSatisfied: throw CardError.conditionsNotSatisfied
        default: throw CardError.rejected(sw: response.sw)
        }
    }
}

/// What is read from the card without a PIN.
struct CardSnapshot: Equatable {
    let info: CardInfo
    let publicKeyURL: String?
    /// Number of signatures the card has made, when the card reports it.
    var signatureCount: UInt32? = nil
}
