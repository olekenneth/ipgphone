import XCTest

@testable import iPGPhone

final class KeysAndMessagesTests: XCTestCase {
    func testOnlyTheSystemsInboxCopiesAreDeleted() {
        let home = "/var/mobile/Containers/Data/Application/1234"
        for path in [
            "/Documents/Inbox/message.asc",
            "/tmp/no.pgphone.PGPhone-Inbox/message.asc",
            "/tmp/no.pgphone.PGPhone-Inbox/folder/message.asc",
        ] {
            XCTAssertTrue(IncomingFile.isInboxCopy(path: home + path, home: home), path)
        }
        for path in [
            "/Documents/message.asc",
            "/Documents/MyInbox/message.asc",
            "/Documents/Inbox",
            "/Documents/Not the Inbox/message.asc",
        ] {
            XCTAssertFalse(IncomingFile.isInboxCopy(path: home + path, home: home), path)
        }
        // Outside the container: a file opened in place, also when a folder is called Inbox.
        XCTAssertFalse(
            IncomingFile.isInboxCopy(path: "/Users/kari/Inbox/message.asc", home: home))
        XCTAssertFalse(
            IncomingFile.isInboxCopy(path: home + "-other/Documents/Inbox/a.asc", home: home))
    }

    private var directory: URL!

    override func setUp() {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ipgphone-tests-\(UUID().uuidString)", isDirectory: true)
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: directory)
    }

    func testStorageSavesListsAndDeletes() throws {
        let storage = KeyStorage(directory: directory)
        XCTAssertEqual(storage.load(), [])

        let rsa = try storage.save(try Fixture.data("rsa2048", "cert.asc"))
        let cv = try storage.save(try Fixture.data("cv25519", "cert.asc"))
        // The same key once more does not create a copy.
        try storage.save(try Fixture.data("rsa2048", "cert.asc"))

        // Sorted by name: cv25519 before rsa2048.
        XCTAssertEqual(storage.load().map(\.id), [cv.id, rsa.id])
        XCTAssertEqual(rsa.title, "PGPhone test rsa2048 <rsa2048@example.org>")
        XCTAssertTrue(rsa.canEncrypt)
        XCTAssertTrue(rsa.contains(fingerprint: rsa.info.encryptionFingerprint))
        XCTAssertTrue(rsa.contains(fingerprint: rsa.info.fingerprint))
        XCTAssertFalse(rsa.contains(fingerprint: cv.info.fingerprint))
        XCTAssertFalse(rsa.contains(fingerprint: nil))

        try storage.delete(fingerprint: rsa.id)
        XCTAssertEqual(storage.load().map(\.id), [cv.id])
    }

    func testStorageRejectsGarbageAndPrivateKeys() throws {
        let storage = KeyStorage(directory: directory)
        XCTAssertThrowsError(try storage.save(Data("hei".utf8)))
        XCTAssertThrowsError(try storage.save(try Fixture.data("cv25519", "secret.asc")))
        XCTAssertEqual(storage.load(), [])
    }

    func testRevokedKeyIsStoredButCannotEncrypt() throws {
        let storage = KeyStorage(directory: directory)
        let key = try storage.save(try Fixture.data("revoked", "cert.asc"))
        XCTAssertTrue(key.info.revoked)
        XCTAssertFalse(key.canEncrypt)
    }

    func testFingerprintGrouping() {
        XCTAssertEqual(Fingerprint.grouped("0123456789AB"), "0123 4567 89AB")
        XCTAssertEqual(Fingerprint.grouped("01234"), "0123 4")
        XCTAssertEqual(Fingerprint.grouped(""), "")
    }

    // MARK: Messages

    func testExtractsMessageFromSurroundingText() throws {
        let armored = try Fixture.text("cv25519", "message.asc")
        let quoted = armored.split(separator: "\n", omittingEmptySubsequences: false)
            .map { "> " + $0 }.joined(separator: "\r\n")
        let text = "Hei!\n\nHer er meldingen:\n\(quoted)\n\nHilsen meg"

        let extracted = try XCTUnwrap(Messages.extractArmored(from: text))
        XCTAssertEqual(
            extracted.trimmingCharacters(in: .whitespacesAndNewlines),
            armored.trimmingCharacters(in: .whitespacesAndNewlines))
        XCTAssertNil(Messages.extractArmored(from: "ingen melding her"))
        XCTAssertNil(Messages.extractArmored(from: "-----BEGIN PGP MESSAGE-----\nuten slutt"))
    }

    func testIncomingFilesAreClassified() throws {
        let message = try Fixture.text("cv25519", "message.asc")
        guard case .message(let armored) = IncomingFile.classify(Data(message.utf8)) else {
            return XCTFail("the message was not recognised")
        }
        XCTAssertEqual(armored, Messages.extractArmored(from: message))
        XCTAssertEqual(
            IncomingFile.classify(Data("-----BEGIN PGP PUBLIC KEY BLOCK-----\n".utf8)), .publicKey)
        XCTAssertEqual(IncomingFile.classify(Data("bare tekst".utf8)), .unknown)
        XCTAssertEqual(IncomingFile.classify(Data([0x00, 0xFF, 0x00])), .unknown)
        // Binary message (first packet is PKESK) and binary public key.
        let binary = try encryptData(
            data: Data("x".utf8), fileName: "", recipientCerts: [try Fixture.text("cv25519", "cert.asc")],
            armored: false)
        XCTAssertEqual(IncomingFile.classify(binary), .binaryMessage(binary))
        XCTAssertEqual(PacketHeader.firstTag(binary), 1)
        // Old format: 0x99 is tag 6 (public key) with a two-byte length.
        XCTAssertEqual(PacketHeader.firstTag(Data([0x99, 0x01, 0x0D])), 6)
        XCTAssertEqual(IncomingFile.classify(Data([0x99, 0x01, 0x0D])), .publicKey)
        XCTAssertNil(PacketHeader.firstTag(Data("-----BEGIN".utf8)))
    }

    func testMessageFile() throws {
        let root = directory.appendingPathComponent("tmp", isDirectory: true)
        let armored = "-----BEGIN PGP MESSAGE-----\n\nwcBMA æøå\n-----END PGP MESSAGE-----\n"
        let url = try TemporaryFiles.writeMessage(armored, root: root)
        XCTAssertEqual(TemporaryFiles.messageName, "Message.asc")
        XCTAssertEqual(url.lastPathComponent, "Message.asc")
        XCTAssertEqual(url.pathExtension, "asc")
        XCTAssertEqual(TemporaryFiles.messageTypes.last, "public.plain-text")
        XCTAssertEqual(try Data(contentsOf: url), Data(armored.utf8))
        // The file is recognised as a message when it is opened in the app again.
        XCTAssertEqual(IncomingFile.classify(try Data(contentsOf: url)), .message(armored))
        // Each message gets its own folder, so a new one does not overwrite one being shared.
        XCTAssertNotEqual(try TemporaryFiles.writeMessage(armored, root: root), url)
        TemporaryFiles.removeAll(root: root)
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
    }

    func testTemporaryFiles() throws {
        let root = directory.appendingPathComponent("tmp", isDirectory: true)
        let first = try TemporaryFiles.write(Data("a".utf8), name: "../rapport.pdf", root: root)
        let second = try TemporaryFiles.write(Data("b".utf8), name: "rapport.pdf", root: root)
        XCTAssertEqual(first.lastPathComponent, "rapport.pdf")
        XCTAssertEqual(second.lastPathComponent, "rapport.pdf")
        XCTAssertNotEqual(first, second)
        XCTAssertEqual(try Data(contentsOf: first), Data("a".utf8))
        TemporaryFiles.removeAll(root: root)
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.path))

        XCTAssertEqual(TemporaryFiles.safeName("a/b\\c\n.txt"), "c.txt")
        XCTAssertEqual(TemporaryFiles.safeName(".."), "File")
        XCTAssertEqual(TemporaryFiles.encryptedName(for: "bilde.heic"), "bilde.heic.gpg")
        XCTAssertEqual(
            TemporaryFiles.decryptedName(fromMessage: "notat.txt", sourceName: "x.gpg"), "notat.txt")
        XCTAssertEqual(
            TemporaryFiles.decryptedName(fromMessage: nil, sourceName: "Bilde.JPG.gpg"), "Bilde.JPG")
        XCTAssertEqual(TemporaryFiles.decryptedName(fromMessage: nil, sourceName: ".gpg"), "Decrypted")
        XCTAssertEqual(TemporaryFiles.decryptedName(fromMessage: nil, sourceName: nil), "Decrypted")
    }

    /// A message to a recipient and to the user opens with the user's key, also when the
    /// recipient's key comes first in the list.
    func testAMessageToMeAndSomeoneElseOpensWithMyKey() throws {
        let recipient = try Fixture.key("cv25519")
        let own = try Fixture.key("rsa2048")
        let message = try encryptData(
            data: Data("hei".utf8), fileName: "",
            recipientCerts: [recipient.info.armored, own.info.armored], armored: true)

        let stored = [recipient, own]
        // Without knowing whose keys they are, the first match is taken: the recipient's.
        XCTAssertEqual(try Messages.prepare(data: message, keys: stored).key.id, recipient.id)

        let ordered = DeviceKeys.preferred(stored, records: [], mine: [own.id])
        XCTAssertEqual(ordered.map(\.id), [own.id, recipient.id])
        XCTAssertEqual(try Messages.prepare(data: message, keys: ordered).key.id, own.id)
        // An own key that is not stored changes nothing.
        XCTAssertEqual(
            DeviceKeys.preferred(stored, records: [], mine: ["FF"]).map(\.id),
            [recipient.id, own.id])
    }

    /// Only a key known as the user's own is used without asking.
    func testOnlyKeysKnownAsMineDecryptWithoutAsking() throws {
        let recipient = try Fixture.key("cv25519")
        let own = try Fixture.key("rsa2048")
        let stored = [recipient, own]
        let both = try encryptData(
            data: Data("hei".utf8), fileName: "",
            recipientCerts: [recipient.info.armored, own.info.armored], armored: true)
        func candidates(_ ownKeys: OwnKeys) throws -> DecryptionCandidates {
            try Messages.candidates(data: both, keys: stored, own: ownKeys)
        }
        func mine(_ ownKeys: OwnKeys) throws -> String? {
            if case .mine(let prepared) = try candidates(ownKeys) { return prepared.key.id }
            return nil
        }
        let ownSubkey = try XCTUnwrap(own.info.encryptionFingerprint)

        // The own key is taken although the recipient's key comes first in the list.
        XCTAssertEqual(try mine(OwnKeys(ownKey: own.id)), own.id)
        XCTAssertEqual(try mine(OwnKeys(device: [own.id])), own.id)
        XCTAssertEqual(try mine(OwnKeys(card: [ownSubkey])), own.id)

        // Nothing is known as mine: every key the message is to is offered, none is chosen.
        guard case .unconfirmed(let offered) = try candidates(OwnKeys()) else {
            return XCTFail("a key was used without asking")
        }
        XCTAssertEqual(offered.map(\.key.id), [recipient.id, own.id])

        // A card key counts by the fingerprint of the key itself, not of the certificate.
        XCTAssertNil(try mine(OwnKeys(card: [own.id.lowercased()])))
        if own.id != ownSubkey { XCTAssertNil(try mine(OwnKeys(card: [own.id]))) }

        // A message to nobody stored is still an error.
        let other = try Fixture.key("nistp384")
        let foreign = try encryptData(
            data: Data("hei".utf8), fileName: "", recipientCerts: [other.info.armored],
            armored: true)
        XCTAssertThrowsError(
            try Messages.candidates(data: foreign, keys: stored, own: OwnKeys(ownKey: own.id))
        ) { XCTAssertEqual($0 as? MessageError, .noMatchingKey) }
    }

    func testCardKeysAreRememberedAndForgotten() throws {
        let name = "card-keys-" + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let prefs = Preferences(defaults: defaults)

        prefs.noteCardKey(nil)
        prefs.noteCardKey("")
        XCTAssertEqual(prefs.cardKeyFingerprints, [])
        prefs.noteCardKey("AA")
        prefs.noteCardKey("BB")
        prefs.noteCardKey("AA")
        XCTAssertEqual(Preferences(defaults: defaults).cardKeyFingerprints, ["AA", "BB"])
        // Deleting a certificate forgets the card keys in it.
        prefs.forgetCardKeys(in: ["CC", "AA"])
        XCTAssertEqual(Preferences(defaults: defaults).cardKeyFingerprints, ["BB"])
        XCTAssertTrue(Preferences.allKeys.contains("cardKeyFingerprints"))
    }

    func testBinaryFileRoundTripKeepsName() throws {
        let key = try Fixture.key("rsa2048")
        let data = Data((0..<1000).map { UInt8($0 % 251) })
        let binary = try encryptData(
            data: data, fileName: "bilde.jpg", recipientCerts: [key.info.armored], armored: false)
        let prepared = try Messages.prepare(data: binary, keys: [key])
        XCTAssertEqual(prepared.request.keyFingerprint, key.info.encryptionFingerprint)
        XCTAssertThrowsError(
            try encryptData(
                data: Data(count: Attachment.maxBytes + 1), fileName: "", recipientCerts: [key.info.armored],
                armored: false)
        ) {
            guard case CoreError.TooLarge = $0 else { return XCTFail("\($0)") }
        }
    }

    func testPrepareFindsTheRightKey() throws {
        let keys = [try Fixture.key("rsa2048"), try Fixture.key("nistp384"), try Fixture.key("cv25519")]
        let prepared = try Messages.prepare(
            text: try Fixture.text("cv25519", "message.asc"), keys: keys)
        XCTAssertEqual(prepared.key.id, keys[2].id)
        XCTAssertEqual(prepared.request.algorithm, .ecdhCurve25519)
        XCTAssertEqual(prepared.request.keyFingerprint, keys[2].info.encryptionFingerprint)
    }

    func testPrepareErrors() throws {
        let rsa = try Fixture.key("rsa2048")
        let message = try Fixture.text("cv25519", "message.asc")

        XCTAssertThrowsError(try Messages.prepare(text: "hei", keys: [rsa])) {
            XCTAssertEqual($0 as? MessageError, .notAMessage)
        }
        XCTAssertThrowsError(try Messages.prepare(text: message, keys: [])) {
            XCTAssertEqual($0 as? MessageError, .noKeys)
        }
        XCTAssertThrowsError(try Messages.prepare(text: message, keys: [rsa])) {
            XCTAssertEqual($0 as? MessageError, .noMatchingKey)
        }
        let broken = "-----BEGIN PGP MESSAGE-----\n\nikke base64 !!!\n-----END PGP MESSAGE-----"
        XCTAssertThrowsError(try Messages.prepare(text: broken, keys: [rsa])) {
            XCTAssertEqual($0 as? MessageError, .notAMessage)
        }
    }

    func testEncryptThenPrepare() throws {
        let keys = [try Fixture.key("rsa2048"), try Fixture.key("cv25519")]
        let message = try encryptMessage(
            plaintext: Data("Hei æøå".utf8), recipientCerts: keys.map(\.info.armored))
        for key in keys {
            let prepared = try Messages.prepare(text: message, keys: [key])
            XCTAssertEqual(prepared.request.keyFingerprint, key.info.encryptionFingerprint)
        }
        XCTAssertThrowsError(
            try encryptMessage(
                plaintext: Data("x".utf8),
                recipientCerts: [try Fixture.text("revoked", "cert.asc")]))
    }

    // MARK: Fetching

    func testKeyserverURLs() {
        let fingerprint = "19FA485BA79A54EA103A2FAACE8D56DD7E102AE5"
        let byFingerprint = "https://keys.openpgp.org/vks/v1/by-fingerprint/\(fingerprint)"
        XCTAssertEqual(KeyFetcher.keyserverURL(query: fingerprint)?.absoluteString, byFingerprint)
        XCTAssertEqual(
            KeyFetcher.keyserverURL(query: " 19fa 485b a79a 54ea 103a 2faa ce8d 56dd 7e10 2ae5 ")?
                .absoluteString, byFingerprint)
        XCTAssertEqual(
            KeyFetcher.keyserverURL(query: "0xCE8D56DD7E102AE5")?.absoluteString,
            "https://keys.openpgp.org/vks/v1/by-keyid/CE8D56DD7E102AE5")
        XCTAssertEqual(
            KeyFetcher.keyserverURL(query: "ola+test@example.org")?.absoluteString,
            "https://keys.openpgp.org/vks/v1/by-email/ola%2Btest%40example%2Eorg")
        XCTAssertNil(KeyFetcher.keyserverURL(query: "Ola Nordmann"))
        XCTAssertNil(KeyFetcher.keyserverURL(query: "ABCD"))
        XCTAssertNil(KeyFetcher.keyserverURL(query: ""))
    }

    func testOnlyHttpsAddresses() throws {
        XCTAssertEqual(
            try KeyFetcher.url(from: " https://example.org/key.asc\n").absoluteString,
            "https://example.org/key.asc")
        for bad in ["http://example.org/key.asc", "file:///etc/passwd", "example.org", ""] {
            XCTAssertThrowsError(try KeyFetcher.url(from: bad), bad) {
                XCTAssertEqual($0 as? KeyFetcher.FetchError, .invalidAddress)
            }
        }
    }
}
