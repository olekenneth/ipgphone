import XCTest

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

@testable import iPGPhone

final class PreferencesAndRecipientsTests: XCTestCase {
    private var suite: String!
    private var defaults: UserDefaults!
    private var directory: URL!

    override func setUp() {
        suite = "ipgphone-tests-\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suite)
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ipgphone-tests-\(UUID().uuidString)", isDirectory: true)
    }

    override func tearDown() {
        defaults.removePersistentDomain(forName: suite)
        try? FileManager.default.removeItem(at: directory)
    }

    func testPreferencesDefaultsAndRoundTrip() {
        let prefs = Preferences(defaults: defaults)
        XCTAssertNil(prefs.ownKeyFingerprint)
        XCTAssertTrue(prefs.encryptToSelf)
        XCTAssertFalse(prefs.signMessages)
        XCTAssertEqual(prefs.recentRecipients, [])
        XCTAssertEqual(prefs.selectedRecipients, [])

        prefs.ownKeyFingerprint = "AA"
        prefs.encryptToSelf = false
        prefs.signMessages = true
        prefs.selectedRecipients = ["B", "A"]

        // A new instance over the same store sees the same (settings persist between sessions).
        let again = Preferences(defaults: defaults)
        XCTAssertEqual(again.ownKeyFingerprint, "AA")
        XCTAssertFalse(again.encryptToSelf)
        XCTAssertTrue(again.signMessages)
        XCTAssertEqual(again.selectedRecipients, ["A", "B"])
    }

    func testRecentRecipientsMoveToTopAndAreCapped() {
        let prefs = Preferences(defaults: defaults)
        prefs.noteUsed(["A", "B"])
        prefs.noteUsed(["C"])
        prefs.noteUsed(["B"])
        XCTAssertEqual(prefs.recentRecipients, ["B", "C", "A"])

        prefs.noteUsed((0..<30).map { String($0) })
        XCTAssertEqual(prefs.recentRecipients.count, Preferences.recentLimit)
        XCTAssertEqual(prefs.recentRecipients.first, "0")
    }

    func testRecipientOrderAndSearch() throws {
        let rsa = try Fixture.key("rsa2048")
        let cv = try Fixture.key("cv25519")
        let p384 = try Fixture.key("nistp384")
        let keys = [cv, p384, rsa]  // alphabetical, as the store returns them

        XCTAssertEqual(Recipients.ordered(keys, recent: []).map(\.id), keys.map(\.id))
        // Recently used on top, newest first. Unknown fingerprints are ignored.
        XCTAssertEqual(
            Recipients.ordered(keys, recent: [rsa.id, "UKJENT", p384.id]).map(\.id),
            [rsa.id, p384.id, cv.id])

        XCTAssertEqual(Recipients.ordered(keys, recent: [], query: "NISTP384").map(\.id), [p384.id])
        XCTAssertEqual(
            Recipients.ordered(keys, recent: [], query: "example.org").count, keys.count)
        // Fingerprint with spaces, also for a subkey.
        let grouped = Fingerprint.grouped(String(rsa.info.fingerprint.suffix(8)))
        XCTAssertEqual(Recipients.ordered(keys, recent: [], query: grouped).map(\.id), [rsa.id])
        let sub = try XCTUnwrap(cv.info.subkeyFingerprints.first)
        XCTAssertEqual(
            Recipients.ordered(keys, recent: [], query: String(sub.suffix(16)).lowercased())
                .map(\.id), [cv.id])
        XCTAssertEqual(Recipients.ordered(keys, recent: [], query: "ingen slik"), [])
    }

    func testResolveAddsOwnKeyOnce() throws {
        let rsa = try Fixture.key("rsa2048")
        let cv = try Fixture.key("cv25519")
        let revoked = try Fixture.key("revoked")
        let keys = [cv, revoked, rsa]

        XCTAssertEqual(
            Recipients.resolve(selected: [rsa.id], keys: keys, encryptToSelf: true, ownKey: cv.id)
                .map(\.id), [rsa.id, cv.id])
        XCTAssertEqual(
            Recipients.resolve(selected: [cv.id], keys: keys, encryptToSelf: true, ownKey: cv.id)
                .map(\.id), [cv.id])
        XCTAssertEqual(
            Recipients.resolve(selected: [rsa.id], keys: keys, encryptToSelf: false, ownKey: cv.id)
                .map(\.id), [rsa.id])
        // Unusable keys and fingerprints that do not exist are left out.
        XCTAssertEqual(
            Recipients.resolve(
                selected: [revoked.id, "BORTE"], keys: keys, encryptToSelf: true,
                ownKey: revoked.id), [])
    }

    func testOwnKeyIsOnlySetAutomaticallyWhenUnambiguous() throws {
        let rsa = try Fixture.key("rsa2048")
        let cv = try Fixture.key("cv25519")
        let card = try XCTUnwrap(cv.info.encryptionFingerprint)

        // No own key: the card's key is chosen.
        XCTAssertEqual(
            OwnKey.automatic(current: nil, cardDecryptionFingerprint: card, keys: [rsa, cv]),
            cv.id)
        // A chosen own key is never replaced automatically.
        XCTAssertNil(
            OwnKey.automatic(current: rsa.id, cardDecryptionFingerprint: card, keys: [rsa, cv]))
        // If the chosen key has been deleted, the card's key is chosen.
        XCTAssertEqual(
            OwnKey.automatic(current: "GONE", cardDecryptionFingerprint: card, keys: [rsa, cv]),
            cv.id)
        // Two saved keys contain the card's key (for example an imported key with a copy of
        // the subkey): none is chosen.
        XCTAssertNil(
            OwnKey.automatic(current: nil, cardDecryptionFingerprint: card, keys: [cv, cv]))
        XCTAssertNil(
            OwnKey.automatic(current: nil, cardDecryptionFingerprint: nil, keys: [rsa, cv]))
    }

    func testMailAddresses() throws {
        let rsa = try Fixture.key("rsa2048")
        let cv = try Fixture.key("cv25519")
        XCTAssertEqual(
            Recipients.mailAddresses([rsa, cv, rsa]),
            ["rsa2048@example.org", "cv25519@example.org"])
        XCTAssertEqual(Recipients.mailAddresses([]), [])
    }

    // MARK: Verified mark

    func testVerifiedMarkSurvivesUpdateAndIsRemovedWithKey() throws {
        let storage = KeyStorage(directory: directory)
        let key = try storage.save(try Fixture.data("cv25519", "cert.asc"))
        XCTAssertFalse(key.verified)

        try storage.setVerified(key.id, true)
        XCTAssertTrue(try XCTUnwrap(storage.load().first).verified)

        // The same key imported again (an update) keeps the mark.
        let updated = try storage.save(try Fixture.data("cv25519", "cert.asc"))
        XCTAssertTrue(updated.verified)
        XCTAssertTrue(try XCTUnwrap(storage.load().first).verified)

        try storage.setVerified(key.id, false)
        XCTAssertFalse(try XCTUnwrap(storage.load().first).verified)

        try storage.setVerified(key.id, true)
        try storage.delete(fingerprint: key.id)
        XCTAssertFalse(storage.isVerified(key.id))
        // The mark cannot be set for a key that is not stored.
        XCTAssertThrowsError(try storage.setVerified(key.id, true))
    }

    func testSaveAllImportsEveryKey() throws {
        let storage = KeyStorage(directory: directory)
        let text =
            try Fixture.text("rsa2048", "cert.asc") + "\n" + Fixture.text("cv25519", "cert.asc")
        let saved = try storage.saveAll(Data(text.utf8))
        XCTAssertEqual(saved.count, 2)
        XCTAssertEqual(storage.load().count, 2)
    }

    func testMigrationToAppGroup() throws {
        let legacy = directory.appendingPathComponent("legacy", isDirectory: true)
        let target = directory.appendingPathComponent("group", isDirectory: true)
        let old = KeyStorage(directory: legacy)
        let cv = try old.save(try Fixture.data("cv25519", "cert.asc"))
        let rsa = try old.save(try Fixture.data("rsa2048", "cert.asc"))
        try old.setVerified(cv.id, true)
        // rsa already exists in the group; it must not be overwritten.
        let new = KeyStorage(directory: target)
        try new.save(try Fixture.data("rsa2048", "cert.asc"))

        AppLocation.migrateFiles(from: legacy, to: target)
        XCTAssertEqual(Set(new.load().map(\.id)), [cv.id, rsa.id])
        XCTAssertTrue(new.isVerified(cv.id))
        XCTAssertFalse(FileManager.default.fileExists(atPath: legacy.path))
        // Running it again does nothing.
        AppLocation.migrateFiles(from: legacy, to: target)
        XCTAssertEqual(new.load().count, 2)

        let otherSuite = "ipgphone-tests-\(UUID().uuidString)"
        let group = try XCTUnwrap(UserDefaults(suiteName: otherSuite))
        defer { group.removePersistentDomain(forName: otherSuite) }
        let prefs = Preferences(defaults: defaults)
        prefs.ownKeyFingerprint = cv.id
        prefs.encryptToSelf = false
        AppLocation.migrateDefaults(from: defaults, to: group)
        let moved = Preferences(defaults: group)
        XCTAssertEqual(moved.ownKeyFingerprint, cv.id)
        XCTAssertFalse(moved.encryptToSelf)
        // Only once: later changes in the old store are not carried over.
        prefs.ownKeyFingerprint = rsa.id
        AppLocation.migrateDefaults(from: defaults, to: group)
        XCTAssertEqual(moved.ownKeyFingerprint, cv.id)
    }

    // MARK: QR

    func testQRPayload() throws {
        let fpr = try Fixture.key("cv25519").info.fingerprint
        XCTAssertEqual(Fingerprint.qrPayload(fpr), "OPENPGP4FPR:" + fpr)
        XCTAssertEqual(Fingerprint.fromQR(Fingerprint.qrPayload(fpr)), fpr)
        XCTAssertEqual(Fingerprint.fromQR("openpgp4fpr:" + fpr.lowercased()), fpr)
        XCTAssertEqual(Fingerprint.fromQR("OPENPGP4FPR:" + fpr + "#a=b"), fpr)
        XCTAssertEqual(Fingerprint.fromQR(" OPENPGP4FPR:" + Fingerprint.grouped(fpr) + "\n"), fpr)
        XCTAssertNil(Fingerprint.fromQR(fpr))
        XCTAssertNil(Fingerprint.fromQR("OPENPGP4FPR:1234"))
        XCTAssertNil(Fingerprint.fromQR("OPENPGP4FPR:" + String(repeating: "Z", count: 40)))
        XCTAssertNil(Fingerprint.fromQR("https://example.org"))
    }

    func testQRMatchesStoredKey() throws {
        let rsa = try Fixture.key("rsa2048")
        let cv = try Fixture.key("cv25519")
        XCTAssertEqual(Fingerprint.match(cv.info.fingerprint, in: [rsa, cv])?.id, cv.id)
        // The subkey fingerprint is not what is shared, so it gives no match.
        let sub = try XCTUnwrap(cv.info.subkeyFingerprints.first)
        XCTAssertNil(Fingerprint.match(sub, in: [rsa, cv]))
    }

    // MARK: WKD

    func testWKDTriesAdvancedThenDirect() async throws {
        let cert = try Fixture.data("cv25519", "cert.asc")
        var asked = [URL]()
        let keys = try await KeyFetcher.lookupWKD(email: "CV25519@Example.org") { url in
            asked.append(url)
            if url.host == "openpgpkey.example.org" { throw URLError(.cannotFindHost) }
            return cert
        }
        XCTAssertEqual(keys.map(\.fingerprint), [try Fixture.key("cv25519").id])
        XCTAssertEqual(asked.map { $0.host ?? "" }, ["openpgpkey.example.org", "example.org"])
        XCTAssertTrue(asked[0].absoluteString.contains("/.well-known/openpgpkey/example.org/hu/"))
        XCTAssertEqual(asked[1].query, "l=CV25519")
    }

    func testWKDRejectsKeysWithoutTheAddress() async throws {
        let other = try Fixture.data("rsa2048", "cert.asc")
        do {
            _ = try await KeyFetcher.lookupWKD(email: "cv25519@example.org") { _ in other }
            XCTFail("a key without the address should have been rejected")
        } catch KeyFetcher.FetchError.notFound {
        }
        do {
            _ = try await KeyFetcher.lookupWKD(email: "ikke en adresse") { _ in other }
            XCTFail("an invalid address should have thrown")
        } catch KeyFetcher.FetchError.invalidAddress {
        }
    }

    func testAddressInUserID() {
        XCTAssertEqual(KeyFetcher.address(in: "Navn <a@b.no>"), "a@b.no")
        XCTAssertEqual(KeyFetcher.address(in: "a@b.no"), "a@b.no")
        XCTAssertNil(KeyFetcher.address(in: "Bare navn"))
        XCTAssertNil(KeyFetcher.address(in: "Navn <ikke-adresse>"))
    }
}

final class AppURLTests: XCTestCase {
    func testAURLCannotChangeTheReadersWithoutAsking() {
        for hasDraft in [false, true] {
            // Another selection: the user is asked, with or without a draft. The selection is
            // remembered, so the next message would otherwise go to someone else.
            XCTAssertEqual(
                RecipientRequest.decide(recipient: "A", selected: ["B"], hasDraft: hasDraft), .ask)
            // Already a recipient, alone or with others: nothing changes, and nobody is removed.
            XCTAssertEqual(
                RecipientRequest.decide(recipient: "A", selected: ["A"], hasDraft: hasDraft),
                .nothing)
            XCTAssertEqual(
                RecipientRequest.decide(recipient: "A", selected: ["A", "B"], hasDraft: hasDraft),
                .nothing)
        }
        // Nobody selected: with a draft the user is asked, without one the recipient is selected.
        XCTAssertEqual(
            RecipientRequest.decide(recipient: "A", selected: [], hasDraft: true), .ask)
        XCTAssertEqual(
            RecipientRequest.decide(recipient: "A", selected: [], hasDraft: false), .select)
    }

    func testQuotesTheTextForAReply() {
        XCTAssertEqual(
            ReplyQuote.quote("Hei!\n\nHvordan går det?"), "> Hei!\n>\n> Hvordan går det?")
        // Line endings from email, and empty lines around the text.
        XCTAssertEqual(ReplyQuote.quote("\r\n one\r\n  \r\ntwo\r\n\r\n"), ">  one\n>\n> two")
        // A quote in the text gets one more level.
        XCTAssertEqual(ReplyQuote.quote("yes\n> no\n>> maybe"), "> yes\n>> no\n>>> maybe")
        XCTAssertEqual(ReplyQuote.draft(quoting: "a"), "\n\n> a")
        XCTAssertNil(ReplyQuote.quote(" \n\n"))
        XCTAssertNil(ReplyQuote.draft(quoting: ""))
        XCTAssertFalse(ReplyQuote.canQuote(String(repeating: "a", count: ReplyQuote.maxBytes + 1)))
        XCTAssertTrue(ReplyQuote.canQuote(String(repeating: "a", count: ReplyQuote.maxBytes)))
    }

    func testAQuoteNeverGoesToARememberedSelection() {
        // A valid signer is the only recipient, with or without a quote.
        for quoting in [false, true] {
            XCTAssertEqual(
                ReplyQuote.recipients(signer: "A", quoting: quoting, selected: ["B"]), ["A"])
        }
        // No known signer: the quote starts with nobody, a plain reply keeps the selection.
        XCTAssertEqual(ReplyQuote.recipients(signer: nil, quoting: true, selected: ["B"]), [])
        XCTAssertEqual(ReplyQuote.recipients(signer: nil, quoting: false, selected: ["B"]), ["B"])
    }

    func testParsesActions() {
        let fpr = String(repeating: "AB", count: 20)
        XCTAssertEqual(AppURL.parse(URL(string: "ipgphone://decrypt")!), .decrypt)
        XCTAssertEqual(AppURL.parse(URL(string: "IPGPHONE://Decrypt/")!), .decrypt)
        XCTAssertEqual(AppURL.parse(URL(string: "ipgphone:decrypt")!), .decrypt)
        XCTAssertEqual(AppURL.parse(URL(string: "ipgphone://encrypt")!), .encrypt(recipient: nil))
        XCTAssertEqual(
            AppURL.parse(URL(string: "ipgphone://encrypt?to=\(fpr.lowercased())")!),
            .encrypt(recipient: fpr))
        XCTAssertEqual(
            AppURL.parse(URL(string: "ipgphone://encrypt?to=ABAB%20ABAB%20ABAB%20ABAB%20ABAB%20ABAB%20ABAB%20ABAB%20ABAB%20ABAB")!),
            .encrypt(recipient: fpr))
    }

    func testRejectsOthers() {
        XCTAssertNil(AppURL.parse(URL(string: "ipgphone://encrypt?to=1234")!))
        XCTAssertNil(AppURL.parse(URL(string: "ipgphone://sign")!))
        XCTAssertNil(AppURL.parse(URL(string: "https://decrypt")!))
        XCTAssertNil(AppURL.parse(URL(fileURLWithPath: "/tmp/decrypt")))
        // Text in the URL is ignored; there is no parameter for it.
        XCTAssertEqual(AppURL.parse(URL(string: "ipgphone://decrypt?text=hei")!), .decrypt)
    }
}
