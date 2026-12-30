import XCTest

@testable import iPGPhone

final class ImportPreviewTests: XCTestCase {
    private var storage: KeyStorage!

    override func setUp() {
        storage = KeyStorage(
            directory: FileManager.default.temporaryDirectory
                .appendingPathComponent("ipgphone-tests-\(UUID().uuidString)", isDirectory: true))
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: storage.directory)
    }

    private func info(_ copy: String) throws -> CertificateInfo {
        try parseCertificate(data: try Fixture.data("merge", "cert-\(copy).asc"))
    }

    private func preview(_ copy: String) throws -> ImportPreview {
        let previews = try ImportPreview.make(incoming: [try info(copy)], saved: storage.load())
        XCTAssertEqual(previews.count, 1)
        return previews[0]
    }

    // MARK: Storage (M2)

    func testAnOldCopyDoesNotUndoARevocation() throws {
        let key = try storage.store(try info("revoked"))
        try storage.setVerified(key.id, true)
        let again = try storage.save(try Fixture.data("merge", "cert-old.asc"))
        XCTAssertTrue(again.info.revoked)
        let loaded = try XCTUnwrap(storage.load().first)
        XCTAssertTrue(loaded.info.revoked)
        XCTAssertFalse(loaded.canEncrypt)
        XCTAssertTrue(loaded.verified)
    }

    func testCopiesAreMergedNotReplaced() throws {
        try storage.store(try info("new-subkey"))
        try storage.saveAll(try Fixture.data("merge", "cert-new-uid.asc"))
        let loaded = try XCTUnwrap(storage.load().first)
        XCTAssertEqual(loaded.info.subkeys.count, 2)
        XCTAssertEqual(loaded.info.userIds.count, 2)
    }

    func testAnUnreadableFileIsReplaced() throws {
        let old = try info("old")
        try storage.store(old)
        try Data("junk".utf8).write(
            to: storage.directory.appendingPathComponent(old.fingerprint + ".asc"))
        XCTAssertEqual(storage.load(), [])
        try storage.store(old)
        XCTAssertEqual(storage.load().map(\.id), [old.fingerprint])
    }

    // MARK: Preview (M3)

    func testNewAndUnchanged() throws {
        XCTAssertEqual(try preview("old").change, .new)
        XCTAssertEqual(storage.load(), [], "a preview must not store anything")
        try storage.store(try info("old"))
        XCTAssertEqual(try preview("old").change, .unchanged)
        // An older copy of a key that has since been updated changes nothing.
        try storage.store(try info("new-subkey"))
        XCTAssertEqual(try preview("old").change, .unchanged)
    }

    func testSignaturesFromOthersAreNotAChange() throws {
        let certified = try parseCertificate(data: try Fixture.data("certified", "cert.asc"))
        try storage.store(certified)
        let again = try ImportPreview.make(incoming: [certified], saved: storage.load())
        XCTAssertEqual(again.map(\.change), [.unchanged])
    }

    func testUpdateAddsSubkeyAndChangesEncryptionKey() throws {
        let key = try storage.store(try info("old"))
        try storage.setVerified(key.id, true)
        let result = try preview("new-subkey")
        let added = try XCTUnwrap(try info("new-subkey").encryptionFingerprint)
        XCTAssertEqual(
            result.change,
            .update(ImportPreview.Update(addsSubkeys: [added], changesEncryptionKey: true)))
        XCTAssertTrue(result.verified)
    }

    func testUpdateAddsUserID() throws {
        try storage.store(try info("old"))
        XCTAssertEqual(
            try preview("new-uid").change,
            .update(ImportPreview.Update(addsUserIDs: ["Second name <second@example.org>"])))
    }

    func testRevocationIsShownAndCannotBeDropped() throws {
        try storage.store(try info("old"))
        let revoking = try preview("revoked")
        XCTAssertEqual(revoking.change, .update(ImportPreview.Update(revokes: true)))
        XCTAssertFalse(revoking.lacksSavedRevocation)

        try storage.store(try info("revoked"))
        let old = try preview("old")
        XCTAssertEqual(old.change, .unchanged)
        XCTAssertTrue(old.lacksSavedRevocation)
        XCTAssertTrue(old.info.revoked)
    }

    func testSeveralCopiesInOneFileBecomeOne() throws {
        let previews = try ImportPreview.make(
            incoming: [try info("revoked"), try info("old"), try info("new-uid")], saved: [])
        XCTAssertEqual(previews.count, 1)
        XCTAssertTrue(previews[0].info.revoked)
        XCTAssertEqual(previews[0].info.userIds.count, 2)
    }

    // MARK: Own key

    func testOwnKeyIsOfferedOnlyWhenItIsUnambiguous() throws {
        let mine = try Fixture.key("cv25519")
        let other = try Fixture.key("rsa2048")
        let card = mine.info.encryptionFingerprint
        func candidate(_ incoming: [StoredKey], saved: [StoredKey], own: String? = nil) throws
            -> String?
        {
            try PendingImport(
                incoming: incoming.map(\.info), saved: saved, ownKey: own,
                cardDecryptionFingerprint: card
            ).ownKeyCandidate
        }
        XCTAssertEqual(try candidate([mine], saved: []), mine.id)
        XCTAssertNil(try candidate([other], saved: []))
        // An own key that is already chosen is never up for replacement.
        XCTAssertNil(try candidate([mine], saved: [other], own: other.id))
        XCTAssertNil(
            try PendingImport(incoming: [mine.info], saved: []).ownKeyCandidate,
            "no card has been read")
    }

    func testSignerLookupOnlyAcceptsTheIssuer() throws {
        let key = try Fixture.key("sign-ed25519").info
        let sub = try XCTUnwrap(key.subkeyFingerprints.first)
        XCTAssertTrue(KeyFetcher.matches(issuer: key.fingerprint, key))
        XCTAssertTrue(KeyFetcher.matches(issuer: String(sub.suffix(16)), key))
        XCTAssertFalse(KeyFetcher.matches(issuer: "", key))
        XCTAssertFalse(KeyFetcher.matches(issuer: try Fixture.key("cv25519").id, key))
    }
}
