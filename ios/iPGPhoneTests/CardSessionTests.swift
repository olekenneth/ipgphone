import XCTest

@testable import iPGPhone

final class CardSessionTests: XCTestCase {
    func testReadsCardInSmallChunks() async throws {
        let card = FakeCard()
        card.maxResponse = 100
        card.url = "https://example.org/key.asc\n"
        let snapshot = try await card.session.readCard()

        XCTAssertEqual(snapshot.info.identity.serial, "12345678")
        XCTAssertEqual(snapshot.info.pwStatus.pw1Retries, 3)
        XCTAssertNil(snapshot.info.signatureFingerprint)
        XCTAssertEqual(snapshot.info.decryptionFingerprint, String(repeating: "BB", count: 20))
        XCTAssertEqual(snapshot.info.signatureAlgorithm, "RSA 2048")
        XCTAssertEqual(snapshot.info.decryptionAlgorithm, "cv25519")
        XCTAssertEqual(snapshot.info.authenticationAlgorithm, "Ed25519")
        XCTAssertEqual(snapshot.publicKeyURL, "https://example.org/key.asc")
        XCTAssertGreaterThan(card.count(ins: 0xC0), 0, "GET RESPONSE was used")
        XCTAssertEqual(card.count(ins: 0x20), 0, "reading never sends the PIN")
        XCTAssertEqual(card.log.first, selectOpenpgpApdu())
    }

    func testEmptyURLIsNil() async throws {
        let snapshot = try await FakeCard().session.readCard()
        XCTAssertNil(snapshot.publicKeyURL)
    }

    func testRejectedSelectStopsImmediately() async throws {
        var count = 0
        let session = CardSession { _ in
            count += 1
            return Data([0x6A, 0x82])
        }
        do {
            _ = try await session.readCard()
            XCTFail("the card rejected SELECT")
        } catch CardError.rejected(let sw) {
            XCTAssertEqual(sw, 0x6A82)
            XCTAssertEqual(count, 1)
        }
    }

    func testEndlessResponseIsCutOff() async throws {
        let session = CardSession { _ in Data([0x00, 0x61, 0x01]) }
        do {
            _ = try await session.exchange(selectOpenpgpApdu())
            XCTFail("the response never ended")
        } catch CardError.incomplete {}
    }

    // MARK: Decryption

    /// Card and request for the RSA fixture from GnuPG.
    private func rsaSetup() throws -> (FakeCard, PreparedDecryption) {
        let key = try Fixture.key("rsa2048")
        let prepared = try Messages.prepare(
            text: try Fixture.text("rsa2048", "message.asc"), keys: [key])
        let card = FakeCard()
        card.decryptionFingerprint = Fixture.hex(prepared.request.keyFingerprint)
        card.expectedDecipherData = prepared.request.decipherData
        card.decipherResponse = try Fixture.rsaCardResponse()
        return (card, prepared)
    }

    func testDecryptsGnuPGMessage() async throws {
        let (card, prepared) = try rsaSetup()
        card.maxResponse = 16
        let response = try await card.session.decipher(prepared.request, pin: card.pin)
        let result = try prepared.finish(cardResponse: response, knownKeys: [prepared.key])

        XCTAssertEqual(Messages.text(from: result.plaintext), try Fixture.text("rsa2048", "plain.txt"))
        XCTAssertEqual(result.signature, .notSigned)
        // GnuPG puts the file name in the message, so the plaintext is offered as a file.
        XCTAssertEqual(result.fileName, "plain.txt")
        XCTAssertNil(Messages.displayText(of: result))
        XCTAssertEqual(card.count(ins: 0x20), 1)
        // 257 bytes in two parts: the first with the chaining bit in CLA.
        XCTAssertEqual(card.log.filter { $0[1] == 0x2A }.map { $0[0] }, [0x10, 0x00])
        // The order: SELECT, 6E, F9, VERIFY, DECIPHER (GET RESPONSE left out).
        let order = card.log.map { $0[1] }.filter { $0 != 0xC0 }
        XCTAssertEqual(order, [0xA4, 0xCA, 0xCA, 0x20, 0x2A, 0x2A])
    }

    func testWrongPinIsSentOnceAndReportsRetries() async throws {
        let (card, prepared) = try rsaSetup()
        do {
            _ = try await card.session.decipher(prepared.request, pin: Data("654321".utf8))
            XCTFail("wrong PIN")
        } catch CardError.wrongPin(let retriesLeft) {
            XCTAssertEqual(retriesLeft, 2)
        }
        XCTAssertEqual(card.count(ins: 0x20), 1, "no new attempts")
        XCTAssertEqual(card.count(ins: 0x2A), 0, "DECIPHER is not sent without an accepted PIN")
    }

    func testWrongCardStopsBeforePin() async throws {
        let (card, prepared) = try rsaSetup()
        card.decryptionFingerprint = Data(repeating: 0xAA, count: 20)
        do {
            _ = try await card.session.decipher(prepared.request, pin: card.pin)
            XCTFail("wrong card")
        } catch CardError.wrongCard(let expected, let found) {
            XCTAssertEqual(expected, prepared.request.keyFingerprint)
            XCTAssertEqual(found, String(repeating: "AA", count: 20))
        }
        XCTAssertEqual(card.count(ins: 0x20), 0)
    }

    func testBlockedPinStopsBeforePin() async throws {
        let (card, prepared) = try rsaSetup()
        card.retries = 0
        do {
            _ = try await card.session.decipher(prepared.request, pin: card.pin)
            XCTFail("blocked PIN")
        } catch CardError.pinBlocked {}
        XCTAssertEqual(card.count(ins: 0x20), 0)
    }

    func testLastAttemptNeedsConfirmation() async throws {
        let (card, prepared) = try rsaSetup()
        card.retries = 1
        do {
            _ = try await card.session.decipher(prepared.request, pin: card.pin)
            XCTFail("the last attempt must be confirmed")
        } catch CardError.lastAttempt {}
        XCTAssertEqual(card.count(ins: 0x20), 0)

        let response = try await card.session.decipher(
            prepared.request, pin: card.pin, allowLastAttempt: true)
        XCTAssertEqual(response, card.decipherResponse)
    }

    func testKdfCardGetsHashedPin() async throws {
        let (card, prepared) = try rsaSetup()
        // SHA-256, 100,000 bytes, salt 01..08. The expected value was computed with Python:
        // hashlib.sha256(((salt + pin) * n)[:100000]).
        card.kdf = Fixture.hex("810103" + "820108" + "8304000186A0" + "84080102030405060708")
        card.expectedVerifyData = Fixture.hex("8FC77436DED3825377DA921ACC4FB1E0C619E426B926C30F06FBB428C6AC9701")
        let response = try await card.session.decipher(prepared.request, pin: card.pin)
        XCTAssertEqual(response, card.decipherResponse)
        XCTAssertEqual(card.log.first { $0[1] == 0x20 }?.count, 5 + 32)
    }

    func testCardWithoutKdfObject() async throws {
        let (card, prepared) = try rsaSetup()
        card.kdf = nil
        let response = try await card.session.decipher(prepared.request, pin: card.pin)
        XCTAssertEqual(response, card.decipherResponse)
    }

    func testUnknownKdfStopsBeforePin() async throws {
        let (card, prepared) = try rsaSetup()
        card.kdf = Data([0x81, 0x01, 0x02])
        do {
            _ = try await card.session.decipher(prepared.request, pin: card.pin)
            XCTFail("unknown KDF")
        } catch is CoreError {}
        XCTAssertEqual(card.count(ins: 0x20), 0)
    }

    func testTouchNotGiven() async throws {
        let (card, prepared) = try rsaSetup()
        card.decipherStatus = [0x69, 0x85]
        do {
            _ = try await card.session.decipher(prepared.request, pin: card.pin)
            XCTFail("touch missing")
        } catch CardError.conditionsNotSatisfied {}
        XCTAssertEqual(card.count(ins: 0x20), 1)
    }

    func testTransportErrorAfterPinIsNotRetried() async throws {
        struct Lost: Error {}
        let (card, prepared) = try rsaSetup()
        let session = CardSession { apdu in
            if apdu[apdu.startIndex + 1] == 0x2A { throw Lost() }
            return card.send(apdu)
        }
        do {
            _ = try await session.decipher(prepared.request, pin: card.pin)
            XCTFail("the connection was lost")
        } catch is Lost {}
        XCTAssertEqual(card.count(ins: 0x20), 1)
    }
}
