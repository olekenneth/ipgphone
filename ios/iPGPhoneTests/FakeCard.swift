import Foundation
import XCTest

@testable import iPGPhone

/// A simulated OpenPGP card. Parses the APDUs itself, independently of the builders in the core,
/// and answers like a YubiKey does (6982 on a wrong PIN, 61xx when the response does not fit).
final class FakeCard {
    var pin = Data("123456".utf8)
    var retries: UInt8 = 3
    var decryptionFingerprint = Data(repeating: 0xBB, count: 20)
    var signatureFingerprint = Data(repeating: 0, count: 20)
    /// The response to PSO:CDS and the status word the card returns.
    var signResponse = Data(repeating: 0x5A, count: 64)
    var signStatus: [UInt8] = [0x90, 0x00]
    /// The data field PSO:CDS last received.
    private(set) var lastSignData: Data?
    var signatureCounter: UInt32 = 41
    var url = ""
    /// The response to GET DATA F9. `nil` means the card does not know the data object.
    var kdf: Data? = Data([0x81, 0x01, 0x00])
    /// What VERIFY should contain. Equals the PIN when KDF is off.
    var expectedVerifyData: Data?
    /// The data field PSO:DECIPHER should get, and what the card answers with.
    var expectedDecipherData = Data()
    var decipherResponse = Data()
    var decipherStatus: [UInt8] = [0x90, 0x00]
    /// How many bytes the card returns per response.
    var maxResponse = 256

    private(set) var log = [Data]()
    private var selected = false
    private var verified = false
    private var verifiedForSigning = false
    private var chain = Data()
    private var pending = Data()

    func count(ins: UInt8) -> Int { log.filter { $0[1] == ins }.count }

    var applicationData: Data {
        var body = Data([
            0x4F, 16, 0xD2, 0x76, 0, 1, 0x24, 1, 3, 4, 0, 6, 0x12, 0x34, 0x56, 0x78, 0, 0,
        ])
        // C1–C3: RSA 2048, cv25519, Ed25519.
        body.append(contentsOf: [0xC1, 6, 0x01, 0x08, 0x00, 0x00, 0x11, 0x00])
        body.append(contentsOf: [
            0xC2, 11, 0x12, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
        ])
        body.append(contentsOf: [
            0xC3, 10, 0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01,
        ])
        body.append(contentsOf: [0xC4, 7, 0, 127, 127, 127, retries, 0, 3])
        body.append(contentsOf: [0xC5, 60])
        body.append(signatureFingerprint)
        body.append(decryptionFingerprint)
        body.append(Data(repeating: 0xCC, count: 20))
        return Data([0x6E, 0x81, UInt8(body.count)]) + body
    }

    func send(_ command: Data) -> Data {
        let apdu = Data(command)  // zero-based indexing
        log.append(apdu)
        let (cla, ins, p1, p2) = (apdu[0], apdu[1], apdu[2], apdu[3])
        // Short APDU: [Lc data] [Le]. Four or five bytes means no data.
        let data = apdu.count > 5 ? Data(apdu[5..<(5 + Int(apdu[4]))]) : Data()

        if cla & 0x10 != 0 {
            chain.append(data)
            return Data([0x90, 0x00])
        }
        let full = chain + data
        chain = Data()

        switch (ins, p1, p2) {
        case (0xA4, 0x04, 0x00):
            selected = full == Data([0xD2, 0x76, 0x00, 0x01, 0x24, 0x01])
            return Data(selected ? [0x90, 0x00] : [0x6A, 0x82])
        case _ where !selected:
            return Data([0x6D, 0x00])
        case (0xCA, 0x00, 0x6E):
            pending = applicationData
            return nextChunk()
        case (0xCA, 0x00, 0xC4):
            return Data([0, 127, 127, 127, retries, 0, 3, 0x90, 0x00])
        case (0xCA, 0x00, 0xF9):
            guard let kdf else { return Data([0x6A, 0x88]) }
            return kdf + Data([0x90, 0x00])
        case (0xCA, 0x5F, 0x50):
            return Data(url.utf8) + Data([0x90, 0x00])
        case (0x20, 0x00, 0x82):
            guard retries > 0 else { return Data([0x69, 0x83]) }
            verified = full == (expectedVerifyData ?? pin)
            if verified {
                retries = 3
                return Data([0x90, 0x00])
            }
            retries -= 1
            return Data([0x69, 0x82])
        case (0x20, 0x00, 0x81):
            guard retries > 0 else { return Data([0x69, 0x83]) }
            verifiedForSigning = full == (expectedVerifyData ?? pin)
            if verifiedForSigning {
                retries = 3
                return Data([0x90, 0x00])
            }
            retries -= 1
            return Data([0x69, 0x82])
        case (0x2A, 0x9E, 0x9A):
            guard verifiedForSigning else { return Data([0x69, 0x82]) }
            guard signStatus == [0x90, 0x00] else { return Data(signStatus) }
            lastSignData = full
            // PW1 is valid for one signature (C4 byte 0 = 00).
            verifiedForSigning = false
            signatureCounter += 1
            return signResponse + Data([0x90, 0x00])
        case (0xCA, 0x00, 0x7A):
            let c = signatureCounter
            return Data([0x7A, 5, 0x93, 3, UInt8(c >> 16 & 0xFF), UInt8(c >> 8 & 0xFF), UInt8(c & 0xFF), 0x90, 0x00])
        case (0x2A, 0x80, 0x86):
            guard verified else { return Data([0x69, 0x82]) }
            guard decipherStatus == [0x90, 0x00] else { return Data(decipherStatus) }
            XCTAssertEqual(full, expectedDecipherData, "the data field of PSO:DECIPHER")
            pending = decipherResponse
            return nextChunk()
        case (0xC0, 0x00, 0x00):
            return nextChunk()
        default:
            return Data([0x6D, 0x00])
        }
    }

    private func nextChunk() -> Data {
        let out = Data(pending.prefix(maxResponse))
        pending = Data(pending.dropFirst(out.count))
        let status: [UInt8] = pending.isEmpty ? [0x90, 0x00] : [0x61, UInt8(min(pending.count, 255))]
        return out + Data(status)
    }

    var session: CardSession { CardSession(send: { [self] in send($0) }) }
}

/// Only names the test bundle.
private final class FixtureBundle {}

/// The fixtures created by `scripts/make-fixtures.sh`.
enum Fixture {
    static let root: URL = {
        if let path = ProcessInfo.processInfo.environment["IPGPHONE_FIXTURES"] {
            return URL(fileURLWithPath: path)
        }
        // Xcode copies the fixtures into the test bundle (ios/project.yml), because Xcode Cloud
        // runs the tests on a machine that does not have the repository.
        if let bundled = Bundle(for: FixtureBundle.self).resourceURL?.appendingPathComponent("gnupg"),
           FileManager.default.fileExists(atPath: bundled.path) {
            return bundled
        }
        // ios/iPGPhoneTests/FakeCard.swift -> core/tests/fixtures/gnupg
        return URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("core/tests/fixtures/gnupg")
    }()

    static func data(_ name: String, _ file: String) throws -> Data {
        try Data(contentsOf: root.appendingPathComponent(name).appendingPathComponent(file))
    }

    static func text(_ name: String, _ file: String) throws -> String {
        String(decoding: try data(name, file), as: UTF8.self)
    }

    static func key(_ name: String) throws -> StoredKey {
        StoredKey(info: try parseCertificate(data: try data(name, "cert.asc")))
    }

    /// What a card answers to PSO:DECIPHER for the RSA fixture: "algorithm || session key ||
    /// checksum", computed from the session key GnuPG reported.
    static func rsaCardResponse(
        _ name: String = "rsa2048", _ file: String = "session_key.txt"
    ) throws -> Data {
        let parts = try text(name, file)
            .trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ":")
        let key = [UInt8](hex(String(parts[1])))
        let sum = key.reduce(0) { ($0 + Int($1)) & 0xFFFF }
        return Data([UInt8(parts[0])!] + key + [UInt8(sum >> 8), UInt8(sum & 0xFF)])
    }

    static func hex(_ string: String) -> Data {
        var out = Data()
        var rest = string[...]
        while !rest.isEmpty {
            out.append(UInt8(rest.prefix(2), radix: 16)!)
            rest = rest.dropFirst(2)
        }
        return out
    }
}
