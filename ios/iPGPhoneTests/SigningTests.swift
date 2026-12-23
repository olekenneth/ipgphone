import XCTest

@testable import iPGPhone

final class SigningTests: XCTestCase {
    private func signerSetup(_ name: String = "sign-ed25519") throws -> (FakeCard, PreparedSignature) {
        let key = try Fixture.key(name)
        let prepared = try Signing.prepare(
            data: Data("Hei æøå\n".utf8), signer: key, recipients: [])
        let card = FakeCard()
        card.signatureFingerprint = Fixture.hex(prepared.request.keyFingerprint)
        return (card, prepared)
    }

    func testPrepareChoosesKindAndKey() throws {
        let key = try Fixture.key("sign-ed25519")
        let fprs = try Fixture.text("sign-ed25519", "fingerprints.txt")
            .split(separator: "\n").map(String.init)

        let clear = try Signing.prepare(data: Data("x".utf8), signer: key, recipients: [])
        XCTAssertEqual(clear.request.kind, .cleartext)
        XCTAssertEqual(clear.request.keyFingerprint, fprs[1])
        XCTAssertEqual(clear.request.algorithm, .ed25519)

        let message = try Signing.prepare(
            data: Data("x".utf8), signer: key, recipients: [try Fixture.key("cv25519")])
        XCTAssertEqual(message.request.kind, .message)

        // File without a recipient: a signed message, not cleartext.
        let file = try Signing.prepare(
            data: Data([0, 1, 2]), fileName: "a.bin", signer: key, recipients: [], armored: false)
        XCTAssertEqual(file.request.kind, .message)

        // The card's signing slot is only used when it belongs to the own key.
        let other = try Signing.prepare(
            data: Data("x".utf8), signer: key, recipients: [], cardSigningKey: "AB" + String(repeating: "0", count: 38))
        XCTAssertEqual(other.request.keyFingerprint, fprs[1])

        XCTAssertThrowsError(try Signing.prepare(data: Data(), signer: nil, recipients: [])) {
            XCTAssertEqual($0 as? SigningError, .noOwnKey)
        }
        XCTAssertThrowsError(
            try Signing.prepare(data: Data("x".utf8), signer: try Fixture.key("cv25519"), recipients: [])
        ) {
            XCTAssertEqual($0 as? SigningError, .cannotSign)
        }
    }

    func testSignSessionSendsPinInMode81Once() async throws {
        let (card, prepared) = try signerSetup()
        let response = try await card.session.sign(prepared.request, pin: card.pin)
        XCTAssertEqual(response, card.signResponse)
        XCTAssertEqual(card.lastSignData, prepared.request.cdsData)
        // SELECT, 6E, F9, VERIFY (81), CDS.
        XCTAssertEqual(card.log.map { $0[1] }, [0xA4, 0xCA, 0xCA, 0x20, 0x2A])
        XCTAssertEqual(card.log.first { $0[1] == 0x20 }?[3], 0x81)
        XCTAssertEqual(card.log.last?[2...3], Data([0x9E, 0x9A])[...])

        // The card's response is not a real signature, so assembling it is rejected.
        XCTAssertThrowsError(try prepared.finish(cardSignature: response))
    }

    func testSignStopsOnWrongSlotBeforePin() async throws {
        let (card, prepared) = try signerSetup()
        card.signatureFingerprint = Data(repeating: 0, count: 20)
        do {
            _ = try await card.session.sign(prepared.request, pin: card.pin)
            XCTFail("an empty signing slot should have stopped it")
        } catch CardError.wrongSigningKey(let expected, let found) {
            XCTAssertEqual(expected, prepared.request.keyFingerprint)
            XCTAssertNil(found)
        }
        XCTAssertEqual(card.count(ins: 0x20), 0)
    }

    func testWrongPinAndLastAttemptWhenSigning() async throws {
        let (card, prepared) = try signerSetup()
        do {
            _ = try await card.session.sign(prepared.request, pin: Data("654321".utf8))
            XCTFail("wrong PIN")
        } catch CardError.wrongPin(let left) {
            XCTAssertEqual(left, 2)
        }
        XCTAssertEqual(card.count(ins: 0x20), 1)
        XCTAssertEqual(card.count(ins: 0x2A), 0)

        card.retries = 1
        do {
            _ = try await card.session.sign(prepared.request, pin: card.pin)
            XCTFail("the last attempt requires confirmation")
        } catch CardError.lastAttempt {}
        XCTAssertEqual(card.count(ins: 0x20), 1)
        _ = try await card.session.sign(prepared.request, pin: card.pin, allowLastAttempt: true)
    }

    func testTouchTimeoutIsNotRetried() async throws {
        let (card, prepared) = try signerSetup()
        card.signStatus = [0x69, 0x85]
        do {
            _ = try await card.session.sign(prepared.request, pin: card.pin)
            XCTFail("missing touch")
        } catch CardError.conditionsNotSatisfied {}
        XCTAssertEqual(card.count(ins: 0x20), 1)
        XCTAssertEqual(card.count(ins: 0x2A), 1)
    }

    func testReadCardIncludesSignatureCounter() async throws {
        let card = FakeCard()
        card.signatureCounter = 300
        let snapshot = try await card.session.readCard()
        XCTAssertEqual(snapshot.signatureCount, 300)
    }

    // MARK: Verification

    func testCleartextFromGnuPGIsVerified() throws {
        let key = try Fixture.key("sign-nistp256")
        let text = "Hei\n\n" + (try Fixture.text("sign-nistp256", "clearsigned.asc")) + "\nhilsen"
        let block = try XCTUnwrap(Messages.extractCleartextSigned(from: text))
        let verified = try Messages.verifySigned(block, keys: [key])
        XCTAssertEqual(SignatureSummary(verified.signature, keys: [key]), .valid(key: key))
        XCTAssertEqual(SignatureSummary(verified.signature, keys: [key]).replyRecipient, key.id)

        let unknown = try Messages.verifySigned(block, keys: [])
        guard case .unknownSigner = SignatureSummary(unknown.signature, keys: []) else {
            return XCTFail("\(unknown.signature)")
        }
        XCTAssertNil(Messages.extractCleartextSigned(from: "ingen signatur"))
    }

    func testSignedMessageFromGnuPGViaCard() async throws {
        // RSA message signed by sign-ed25519, encrypted to sign-rsa2048.
        let rsa = try Fixture.key("sign-rsa2048")
        let ed = try Fixture.key("sign-ed25519")
        let prepared = try Messages.prepare(
            text: try Fixture.text("sign-rsa2048", "other-signed.asc"), keys: [rsa])
        let card = FakeCard()
        card.decryptionFingerprint = Fixture.hex(prepared.request.keyFingerprint)
        card.expectedDecipherData = prepared.request.decipherData
        card.decipherResponse = try Fixture.rsaCardResponse("sign-rsa2048", "other-session_key.txt")
        let response = try await card.session.decipher(prepared.request, pin: card.pin)

        let result = try prepared.finish(cardResponse: response, knownKeys: [rsa])
        let summary = SignatureSummary(result.signature, keys: [rsa])
        guard case .unknownSigner(let issuer) = summary else { return XCTFail("\(summary)") }
        XCTAssertTrue(ed.contains(fingerprint: issuer))
        XCTAssertNil(summary.replyRecipient)

        // The key is fetched, and the signature is verified again without the card.
        let again = try verifyDetached(
            data: result.plaintext, signatures: result.signatures,
            knownCerts: [rsa, ed].map(\.info.armored))
        XCTAssertEqual(SignatureSummary(again, keys: [rsa, ed]), .valid(key: ed))
    }
}
