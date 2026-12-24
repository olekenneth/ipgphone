import XCTest

@testable import iPGPhone

/// A fake Secure Enclave with the fixed keys in `DeviceKeyFixture`. It can only do what the
/// fixture has answers for: sign the two hashes from key creation and ECDH with one point.
final class FakeEnclave: DeviceKeyBackend {
    var available: DeviceKeyError?
    var failSigning: DeviceKeyError?
    /// The points `generate` returns, in order.
    var points = [DeviceKeyFixture.signingPoint, DeviceKeyFixture.encryptionPoint]
    var signatures = DeviceKeyFixture.signatures

    private(set) var keys = [String: Data]()
    private(set) var stored = [String: Data]()
    private(set) var prompts = [String]()
    private(set) var signCalls = 0
    private(set) var ecdhCalls = 0

    func checkAvailable() throws {
        if let available { throw available }
    }

    func generate(tag: String) throws -> Data {
        guard !points.isEmpty else { throw DeviceKeyError.system(-1) }
        let point = Fixture.hex(points.removeFirst())
        keys[tag] = point
        return point
    }

    func sign(tag: String, digests: [Data], reason: String) throws -> [Data] {
        signCalls += 1
        prompts.append(reason)
        if let failSigning { throw failSigning }
        guard keys[tag] == Fixture.hex(DeviceKeyFixture.signingPoint) else {
            throw DeviceKeyError.missingKey
        }
        return try digests.map { digest in
            let hex = digest.map { String(format: "%02x", $0) }.joined()
            guard let signature = signatures[hex] else { throw DeviceKeyError.system(-2) }
            return Fixture.hex(signature)
        }
    }

    func sharedSecret(tag: String, peerPoint: Data, reason: String) throws -> Data {
        ecdhCalls += 1
        prompts.append(reason)
        guard keys[tag] == Fixture.hex(DeviceKeyFixture.encryptionPoint) else {
            throw DeviceKeyError.missingKey
        }
        guard peerPoint == Fixture.hex(DeviceKeyFixture.ephemeralPoint) else {
            throw DeviceKeyError.system(-3)
        }
        return Fixture.hex(DeviceKeyFixture.sharedSecret)
    }

    func delete(tag: String) throws { keys[tag] = nil }
    func saveRecord(_ data: Data, id: String) throws { stored[id] = data }
    func records() throws -> [Data] { Array(stored.values) }
    func deleteRecord(id: String) throws { stored[id] = nil }
}

final class DeviceKeysTests: XCTestCase {
    private func setup() -> (FakeEnclave, DeviceKeys) {
        let enclave = FakeEnclave()
        var keys = DeviceKeys(backend: enclave)
        keys.now = { DeviceKeyFixture.created }
        return (enclave, keys)
    }

    private func temporaryStorage() -> KeyStorage {
        KeyStorage(
            directory: FileManager.default.temporaryDirectory
                .appendingPathComponent("ipgphone-device-\(UUID().uuidString)"))
    }

    func testCreateMakesTwoKeysAndOnePrompt() throws {
        let (enclave, keys) = setup()
        let record = try keys.create(userID: DeviceKeyFixture.userID, reason: "Lag nøkkel")

        XCTAssertEqual(record.fingerprint, DeviceKeyFixture.fingerprint)
        XCTAssertEqual(record.encryptionFingerprint, DeviceKeyFixture.encryptionFingerprint)
        XCTAssertEqual(record.created, DeviceKeyFixture.created)
        XCTAssertNotEqual(record.signingTag, record.encryptionTag)
        XCTAssertTrue(record.signingTag.hasPrefix(DeviceKeys.tagPrefix))
        // Two keys in the enclave, and both self-signatures in one prompt to the user.
        XCTAssertEqual(Set(enclave.keys.keys), [record.signingTag, record.encryptionTag])
        XCTAssertEqual(enclave.signCalls, 1)
        XCTAssertEqual(enclave.prompts, ["Lag nøkkel"])

        // The public key is a regular OpenPGP key that can sign and be encrypted to.
        let info = try parseCertificate(data: Data(record.armored.utf8))
        XCTAssertEqual(info.fingerprint, record.fingerprint)
        XCTAssertEqual(info.userIds, [DeviceKeyFixture.userID])
        XCTAssertEqual(info.algorithm, "NIST P-256")
        XCTAssertEqual(info.signingFingerprint, record.fingerprint)
        XCTAssertEqual(info.encryptionFingerprint, record.encryptionFingerprint)

        // The records are stored and can be found by both fingerprints.
        XCTAssertEqual(keys.records(), [record])
        XCTAssertEqual(keys.record(for: record.fingerprint), record)
        XCTAssertEqual(keys.record(for: record.encryptionFingerprint), record)
        XCTAssertNil(keys.record(for: String(repeating: "A", count: 40)))
        XCTAssertNil(keys.record(for: nil))
    }

    func testCreateCleansUpWhenSomethingFails() {
        // The user cancels Face ID: no keys and no records may be left behind.
        let (enclave, keys) = setup()
        enclave.failSigning = .cancelled
        XCTAssertThrowsError(try keys.create(userID: DeviceKeyFixture.userID, reason: "")) {
            XCTAssertEqual($0 as? DeviceKeyError, .cancelled)
        }
        XCTAssertTrue(enclave.keys.isEmpty)
        XCTAssertTrue(keys.records().isEmpty)

        // A signature that does not match the key is rejected by the core.
        let (wrong, wrongKeys) = setup()
        let values = Array(DeviceKeyFixture.signatures.values)
        wrong.signatures = Dictionary(
            uniqueKeysWithValues: zip(DeviceKeyFixture.signatures.keys, values.reversed()))
        XCTAssertThrowsError(try wrongKeys.create(userID: DeviceKeyFixture.userID, reason: ""))
        XCTAssertTrue(wrong.keys.isEmpty)
        XCTAssertTrue(wrongKeys.records().isEmpty)

        // The second key cannot be created: the first one is deleted.
        let (half, halfKeys) = setup()
        half.points = [DeviceKeyFixture.signingPoint]
        XCTAssertThrowsError(try halfKeys.create(userID: DeviceKeyFixture.userID, reason: ""))
        XCTAssertTrue(half.keys.isEmpty)

        // Without a Secure Enclave or passcode nothing is created.
        let (none, noneKeys) = setup()
        none.available = .noPasscode
        XCTAssertThrowsError(try noneKeys.create(userID: DeviceKeyFixture.userID, reason: "")) {
            XCTAssertEqual($0 as? DeviceKeyError, .noPasscode)
        }
        XCTAssertEqual(none.points.count, 2)
    }

    func testDecryptWithDeviceKeyNeedsNoCard() throws {
        let (enclave, keys) = setup()
        let record = try keys.create(userID: DeviceKeyFixture.userID, reason: "")
        let stored = StoredKey(info: try parseCertificate(data: Data(record.armored.utf8)))

        let prepared = try Messages.prepare(text: DeviceKeyFixture.message, keys: [stored])
        XCTAssertEqual(prepared.request.keyFingerprint, record.encryptionFingerprint)
        XCTAssertEqual(prepared.request.algorithm, .ecdhNistP256)
        XCTAssertEqual(prepared.request.ephemeralPoint, Fixture.hex(DeviceKeyFixture.ephemeralPoint))

        let secret = try keys.decipher(prepared.request, reason: "Dekrypter")
        XCTAssertEqual(enclave.ecdhCalls, 1)
        XCTAssertEqual(enclave.prompts.last, "Dekrypter")
        let message = try prepared.finish(cardResponse: secret)
        XCTAssertEqual(Messages.displayText(of: message), "til enklaven")
    }

    func testOtherKeysAreNotSentToTheEnclave() throws {
        let (enclave, keys) = setup()
        _ = try keys.create(userID: DeviceKeyFixture.userID, reason: "")

        // A message to a YubiKey key (RSA) does not belong in the enclave.
        let rsa = try Messages.prepare(
            data: try Fixture.data("rsa2048", "message.asc"), keys: [try Fixture.key("rsa2048")])
        XCTAssertTrue(rsa.request.ephemeralPoint.isEmpty)
        XCTAssertThrowsError(try keys.decipher(rsa.request, reason: "")) {
            XCTAssertEqual($0 as? DeviceKeyError, .notDeviceKey)
        }
        // The same goes for a P-256 key that was not created here.
        let other = try Signing.prepare(
            data: Data("x".utf8), signer: try Fixture.key("sign-nistp256"), recipients: [])
        XCTAssertThrowsError(try keys.sign(other.request, reason: "")) {
            XCTAssertEqual($0 as? DeviceKeyError, .notDeviceKey)
        }
        XCTAssertEqual(enclave.ecdhCalls, 0)
        XCTAssertEqual(enclave.signCalls, 1)  // only the creation
    }

    func testSignUsesTheSigningKeyAndGivesRawSignature() throws {
        let (enclave, keys) = setup()
        let record = try keys.create(userID: DeviceKeyFixture.userID, reason: "")
        let stored = StoredKey(info: try parseCertificate(data: Data(record.armored.utf8)))

        let prepared = try Signing.prepare(
            data: Data("Hei\n".utf8), signer: stored, recipients: [])
        XCTAssertEqual(prepared.request.keyFingerprint, record.fingerprint)
        XCTAssertEqual(prepared.request.algorithm, .ecdsaNistP256)
        XCTAssertEqual(prepared.request.cdsData.count, 32)

        // The fake enclave answers with a signature from key creation: the format is right,
        // but the hash is different, so the core rejects it when the message is assembled.
        let hex = prepared.request.cdsData.map { String(format: "%02x", $0) }.joined()
        enclave.signatures[hex] = DeviceKeyFixture.signatures.values.first!
        let signature = try keys.sign(prepared.request, reason: "Signer")
        XCTAssertEqual(signature.count, 64)
        XCTAssertEqual(enclave.prompts.last, "Signer")
        XCTAssertThrowsError(try prepared.finish(cardSignature: signature))
    }

    func testDeleteRemovesKeysAndRecord() throws {
        let (enclave, keys) = setup()
        let record = try keys.create(userID: DeviceKeyFixture.userID, reason: "")
        try keys.delete(fingerprint: record.encryptionFingerprint)  // only the primary key counts
        XCTAssertEqual(keys.records().count, 1)
        try keys.delete(fingerprint: record.fingerprint)
        XCTAssertTrue(enclave.keys.isEmpty)
        XCTAssertTrue(keys.records().isEmpty)
        try keys.delete(fingerprint: record.fingerprint)  // no longer exists: not an error
    }

    func testRestoreMissingAndPreferredOrder() throws {
        let (_, keys) = setup()
        let record = try keys.create(userID: DeviceKeyFixture.userID, reason: "")
        let storage = temporaryStorage()
        defer { try? FileManager.default.removeItem(at: storage.directory) }

        // The key list is empty (the app was reinstalled): the key is put back once.
        XCTAssertEqual(keys.restoreMissing(into: storage), 1)
        XCTAssertEqual(storage.load().map(\.id), [record.fingerprint])
        XCTAssertEqual(keys.restoreMissing(into: storage), 0)

        // Keys on the device are tried before the others.
        let other = try Fixture.key("cv25519")
        let device = storage.load()[0]
        XCTAssertEqual(keys.preferred([other, device]).map(\.id), [device.id, other.id])
        XCTAssertEqual(keys.preferred([other]).map(\.id), [other.id])
    }

    func testRawSignatureFromDER() throws {
        func der(_ r: [UInt8], _ s: [UInt8]) -> Data {
            let body = [0x02, UInt8(r.count)] + r + [0x02, UInt8(s.count)] + s
            return Data([0x30, UInt8(body.count)] + body)
        }
        let full = [UInt8](repeating: 0x7F, count: 32)
        let high = [UInt8](repeating: 0xFF, count: 32)

        // Regular, with a sign byte before a high value, and short values that get padded.
        XCTAssertEqual(try DeviceKeys.rawSignature(der: der(full, full)), Data(full + full))
        XCTAssertEqual(
            try DeviceKeys.rawSignature(der: der([0] + high, full)), Data(high + full))
        XCTAssertEqual(
            try DeviceKeys.rawSignature(der: der([0x01], [0x00, 0x80])),
            Data([UInt8](repeating: 0, count: 31) + [0x01] + [UInt8](repeating: 0, count: 31) + [0x80]))

        // The fixture signatures use long length (0x46 bytes) and sign bytes.
        for signature in DeviceKeyFixture.signatures.values {
            XCTAssertEqual(try DeviceKeys.rawSignature(der: Fixture.hex(signature)).count, 64)
        }
        // Long length form (81 xx) is accepted when needed.
        let long = Data([0x30, 0x81, 0x80]) + Data([0x02, 0x20] + full + [0x02, 0x5C] + [UInt8](repeating: 0, count: 60) + full)
        XCTAssertEqual(try DeviceKeys.rawSignature(der: long), Data(full + full))

        for bad in [
            Data(), Data([0x30, 0x00]), der(full, []), der(high, full),  // negative r
            der([0, 0], full),  // zero
            der([UInt8](repeating: 1, count: 33), full),  // too long
            der(full, full) + Data([0]),  // trailing garbage
            Data([0x31]) + der(full, full).dropFirst(),  // wrong tag
            Data([0x30, 0x50]) + der(full, full).dropFirst(2),  // length out of range
        ] {
            XCTAssertThrowsError(try DeviceKeys.rawSignature(der: bad), "\([UInt8](bad))") {
                XCTAssertEqual($0 as? DeviceKeyError, .badResponse)
            }
        }
    }

    func testUserID() {
        XCTAssertEqual(
            DeviceKeys.userID(name: " Kari Nordmann ", email: " kari@example.org "),
            "Kari Nordmann <kari@example.org>")
        XCTAssertEqual(DeviceKeys.userID(name: "Kari", email: ""), "Kari")
        for (name, email) in [
            ("", "kari@example.org"), ("  ", ""), ("Kari <x>", ""), ("Kari\nNordmann", ""),
            ("Kari", "kari"), ("Kari", "kari@localhost"), ("Kari", "@example.org"),
            ("Kari", "kari@example.org>"), ("Kari", "kari @example.org"),
            ("Kari", "a@b@example.org"), ("Kari", "kari@.org"),
            (String(repeating: "x", count: 256), ""),
        ] {
            XCTAssertNil(DeviceKeys.userID(name: name, email: email), "\(name) / \(email)")
        }
    }

    func testErrorsHaveText() {
        let errors: [DeviceKeyError] = [
            .unavailable, .noPasscode, .cancelled, .missingKey, .notDeviceKey, .unsupported,
            .invalidUserID, .badResponse, .system(-25300),
        ]
        for error in errors {
            XCTAssertFalse(ErrorText.describe(error).isEmpty)
        }
    }
}
