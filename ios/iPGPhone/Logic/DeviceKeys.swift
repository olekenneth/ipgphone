import Foundation

/// What the Secure Enclave does for the app. The real implementation is in
/// `UI/SecureEnclave.swift`; the tests use a fake. Calls may wait for Face ID or the passcode and
/// must not be made on the main thread.
protocol DeviceKeyBackend {
    /// Whether keys can be created here (the Secure Enclave exists and the device has a passcode).
    func checkAvailable() throws
    /// Creates a new P-256 key under `tag` and returns the public point (04 ‖ X ‖ Y).
    func generate(tag: String) throws -> Data
    /// Signs finished SHA-256 hashes with the key. The user is asked once for all of them.
    /// The results are DER-encoded ECDSA signatures (X9.62).
    func sign(tag: String, digests: [Data], reason: String) throws -> [Data]
    /// ECDH with the sender's point (04 ‖ X ‖ Y). Returns the X coordinate of the shared point.
    func sharedSecret(tag: String, peerPoint: Data, reason: String) throws -> Data
    /// Deletes the key. A key that does not exist is not an error.
    func delete(tag: String) throws

    /// The details of the keys (`DeviceKeyRecord` as JSON), stored alongside the keys.
    func saveRecord(_ data: Data, id: String) throws
    func records() throws -> [Data]
    func deleteRecord(id: String) throws
}

/// What can go wrong with a key in the Secure Enclave.
enum DeviceKeyError: Error, Equatable {
    /// The device has no Secure Enclave (for example the simulator).
    case unavailable
    /// The device has no passcode. The key cannot be protected then.
    case noPasscode
    /// The user cancelled Face ID or the passcode prompt.
    case cancelled
    /// The private key no longer exists in the Secure Enclave.
    case missingKey
    /// The key was not created on this device.
    case notDeviceKey
    /// The request cannot be served by the Secure Enclave (algorithm other than P-256).
    case unsupported
    /// The name or email address cannot be used in a user ID.
    case invalidUserID
    /// The Secure Enclave returned a response that cannot be parsed.
    case badResponse
    /// Error from the system (`OSStatus` or the error code from Security).
    case system(Int)
}

/// Which Secure Enclave keys belong to an OpenPGP key. Contains nothing secret: the tags
/// point to the keys, and the certificate is the public key.
struct DeviceKeyRecord: Codable, Equatable, Identifiable {
    /// Fingerprint of the primary key (the signing key).
    let fingerprint: String
    /// Fingerprint of the subkey (the encryption key).
    let encryptionFingerprint: String
    let signingTag: String
    let encryptionTag: String
    /// The public key as it was created. Used to put the key back in the key list if it is
    /// missing there.
    let armored: String
    /// Created, in seconds since 1970.
    let created: UInt64

    var id: String { fingerprint }

    func contains(fingerprint other: String) -> Bool {
        fingerprint == other || encryptionFingerprint == other
    }
}

/// OpenPGP keys whose private keys live in the Secure Enclave on this device.
///
/// Here the Secure Enclave plays the role the YubiKey otherwise has: the app prepares the request
/// in the core, the Secure Enclave signs the hash or computes the shared secret, and the core
/// finishes. Private keys cannot be exported, backed up or moved to another device.
struct DeviceKeys {
    let backend: DeviceKeyBackend
    /// The clock, in seconds since 1970. Replaced in the tests.
    var now: () -> UInt64 = { UInt64(Date().timeIntervalSince1970) }

    static let tagPrefix = "no.pgphone.devicekey."

    // MARK: User ID

    /// Builds "Name <email>". `nil` when the name is missing or something cannot be used.
    /// The email address is optional.
    static func userID(name: String, email: String) -> String? {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let email = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let forbidden: (Character) -> Bool = { char in
            char == "<" || char == ">" || char.unicodeScalars.contains { $0.properties.generalCategory == .control }
        }
        guard !name.isEmpty, !name.contains(where: forbidden) else { return nil }
        if email.isEmpty { return name.utf8.count <= 255 ? name : nil }
        let parts = email.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty, parts[1].contains("."),
            !parts[1].hasPrefix("."), !parts[1].hasSuffix("."),
            !email.contains(where: { forbidden($0) || $0.isWhitespace })
        else { return nil }
        let userID = "\(name) <\(email)>"
        return userID.utf8.count <= 255 ? userID : nil
    }

    // MARK: Signature format

    /// Turns a DER-encoded ECDSA signature (SEQUENCE { INTEGER r, INTEGER s }) into r ‖ s with
    /// 32 bytes each, as the core expects for P-256.
    static func rawSignature(der: Data) throws -> Data {
        var bytes = ArraySlice([UInt8](der))

        /// Reads one TLV with short or long length and returns the content.
        func take(tag: UInt8) throws -> ArraySlice<UInt8> {
            guard bytes.popFirst() == tag, let first = bytes.popFirst() else {
                throw DeviceKeyError.badResponse
            }
            var length = Int(first)
            if first & 0x80 != 0 {
                let count = Int(first & 0x7F)
                guard count == 1, let long = bytes.popFirst(), long >= 0x80 else {
                    throw DeviceKeyError.badResponse
                }
                length = Int(long)
            }
            guard bytes.count >= length else { throw DeviceKeyError.badResponse }
            let value = bytes.prefix(length)
            bytes = bytes.dropFirst(length)
            return value
        }

        /// The integer without a sign byte, padded to 32 bytes.
        func integer() throws -> [UInt8] {
            let value = try take(tag: 0x02)
            guard let first = value.first, first & 0x80 == 0 else {
                throw DeviceKeyError.badResponse  // empty or negative
            }
            let digits = value.drop { $0 == 0 }
            guard !digits.isEmpty, digits.count <= 32 else { throw DeviceKeyError.badResponse }
            return [UInt8](repeating: 0, count: 32 - digits.count) + digits
        }

        let sequence = try take(tag: 0x30)
        guard bytes.isEmpty else { throw DeviceKeyError.badResponse }
        bytes = sequence
        let r = try integer()
        let s = try integer()
        guard bytes.isEmpty else { throw DeviceKeyError.badResponse }
        return Data(r + s)
    }

    // MARK: Keys

    /// All keys created on this device. Records that cannot be read are skipped.
    func records() -> [DeviceKeyRecord] {
        let decoder = JSONDecoder()
        return ((try? backend.records()) ?? [])
            .compactMap { try? decoder.decode(DeviceKeyRecord.self, from: $0) }
            .sorted { ($0.created, $0.fingerprint) < ($1.created, $1.fingerprint) }
    }

    /// The key that has this fingerprint (primary key or subkey).
    func record(for fingerprint: String?) -> DeviceKeyRecord? {
        guard let fingerprint else { return nil }
        return records().first { $0.contains(fingerprint: fingerprint) }
    }

    /// Creates a new key: two P-256 keys in the Secure Enclave (signing and encryption) and the
    /// public OpenPGP key that binds them together. `reason` is shown when the user confirms
    /// with Face ID or the passcode. If anything fails, whatever was created is deleted.
    func create(userID: String, reason: String) throws -> DeviceKeyRecord {
        try backend.checkAvailable()
        let id = UUID().uuidString
        let signingTag = Self.tagPrefix + id + ".sign"
        let encryptionTag = Self.tagPrefix + id + ".encrypt"
        do {
            let signingPoint = try backend.generate(tag: signingTag)
            let encryptionPoint = try backend.generate(tag: encryptionTag)
            let request = try prepareDeviceKeyAt(
                userId: userID, signingPoint: signingPoint, encryptionPoint: encryptionPoint,
                created: now())
            let signatures = try backend.sign(
                tag: signingTag, digests: [request.userIdDigest, request.bindingDigest],
                reason: reason)
            guard signatures.count == 2 else { throw DeviceKeyError.badResponse }
            let info = try finishDeviceKey(
                request: request,
                userIdSignature: try Self.rawSignature(der: signatures[0]),
                bindingSignature: try Self.rawSignature(der: signatures[1]))
            let record = DeviceKeyRecord(
                fingerprint: info.fingerprint,
                encryptionFingerprint: request.encryptionFingerprint,
                signingTag: signingTag, encryptionTag: encryptionTag, armored: info.armored,
                created: request.created)
            try backend.saveRecord(try JSONEncoder().encode(record), id: record.fingerprint)
            return record
        } catch {
            try? backend.delete(tag: signingTag)
            try? backend.delete(tag: encryptionTag)
            throw error
        }
    }

    /// Signs the request from `prepareSignature`. Returns r ‖ s, which `PreparedSignature.finish`
    /// expects as the card's signature.
    func sign(_ request: SignatureRequest, reason: String) throws -> Data {
        guard let record = records().first(where: { $0.fingerprint == request.keyFingerprint })
        else { throw DeviceKeyError.notDeviceKey }
        guard request.algorithm == .ecdsaNistP256, request.cdsData.count == 32 else {
            throw DeviceKeyError.unsupported
        }
        let signatures = try backend.sign(
            tag: record.signingTag, digests: [request.cdsData], reason: reason)
        guard signatures.count == 1 else { throw DeviceKeyError.badResponse }
        return try Self.rawSignature(der: signatures[0])
    }

    /// Computes the shared secret for the request from `inspectMessage`. Returns what
    /// `PreparedDecryption.finish` expects as the card's response.
    func decipher(_ request: DecryptionRequest, reason: String) throws -> Data {
        guard
            let record = records().first(where: {
                $0.encryptionFingerprint == request.keyFingerprint
            })
        else { throw DeviceKeyError.notDeviceKey }
        guard request.algorithm == .ecdhNistP256, request.ephemeralPoint.count == 65 else {
            throw DeviceKeyError.unsupported
        }
        let secret = try backend.sharedSecret(
            tag: record.encryptionTag, peerPoint: request.ephemeralPoint, reason: reason)
        guard secret.count == 32 else { throw DeviceKeyError.badResponse }
        return secret
    }

    /// Deletes the private keys for good. Cannot be undone.
    func delete(fingerprint: String) throws {
        guard let record = records().first(where: { $0.fingerprint == fingerprint }) else {
            return
        }
        try backend.delete(tag: record.signingTag)
        try backend.delete(tag: record.encryptionTag)
        try backend.deleteRecord(id: record.fingerprint)
    }

    /// Puts the public keys back in the key list when they are missing there, for example
    /// after the app has been reinstalled. Returns how many were put back.
    @discardableResult
    func restoreMissing(into storage: KeyStorage) -> Int {
        let stored = Set(storage.load().map(\.id))
        return records()
            .filter { !stored.contains($0.fingerprint) }
            .filter { (try? storage.save(Data($0.armored.utf8))) != nil }
            .count
    }

    /// The keys sorted so that the ones on this device are tried first. A message encrypted to
    /// both a key here and one on the YubiKey then opens without the card.
    func preferred(_ keys: [StoredKey]) -> [StoredKey] {
        Self.preferred(keys, records: records())
    }

    /// After the keys on this device come the user's other keys (`mine`: the own key and the key
    /// of the card read last), and only then the rest. The rest are mostly other people's keys:
    /// a message the user encrypted to a recipient and to themselves must be opened with the
    /// user's key, not ask for the PIN of a key the user does not have.
    static func preferred(
        _ keys: [StoredKey], records: [DeviceKeyRecord], mine: [String] = []
    ) -> [StoredKey] {
        let device = Set(records.map(\.fingerprint))
        let mine = Set(mine).subtracting(device)
        return keys.filter { device.contains($0.id) } + keys.filter { mine.contains($0.id) }
            + keys.filter { !device.contains($0.id) && !mine.contains($0.id) }
    }
}
