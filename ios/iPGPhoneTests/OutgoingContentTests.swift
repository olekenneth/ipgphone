import XCTest

@testable import iPGPhone

final class OutgoingContentTests: XCTestCase {
    private let png = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3])

    func testTextAloneIsTheText() throws {
        let content = try OutgoingContent.make(text: "Hei\n", attachments: [])
        XCTAssertEqual(content.data, Data("Hei\n".utf8))
        XCTAssertEqual(content.fileName, "")
        XCTAssertTrue(content.armored)
        XCTAssertFalse(content.combined)
    }

    func testOneFileAloneIsTheFile() throws {
        let file = Attachment(name: "kart.png", data: png)
        for text in ["", " \n"] {
            let content = try OutgoingContent.make(text: text, attachments: [file])
            XCTAssertEqual(content.data, png)
            XCTAssertEqual(content.fileName, "kart.png")
            XCTAssertFalse(content.armored)
            XCTAssertFalse(content.combined)
        }
    }

    func testTextAndFilesRoundTrip() throws {
        // The text looks like a boundary and a header, and has characters outside ASCII.
        let text = "Hei på deg 👋\n--iPGPhone\nContent-Type: text/html\n\n"
        let binary = Data((0..<5000).map { UInt8(truncatingIfNeeded: $0 &* 31) })
        let content = try OutgoingContent.make(
            text: text,
            attachments: [
                Attachment(name: "kart.png", data: png), Attachment(name: "tom.bin", data: Data()),
                Attachment(name: "data.bin", data: binary),
            ])
        XCTAssertTrue(content.combined)
        XCTAssertFalse(content.armored)
        XCTAssertEqual(content.fileName, "")

        let display = try XCTUnwrap(MIMEMessage.display(decrypted: content.data, fileName: nil))
        XCTAssertEqual(display.body?.text, text)
        XCTAssertEqual(display.body?.kind, .text)
        XCTAssertNil(display.subject)
        XCTAssertNil(display.from)
        XCTAssertEqual(display.attachments.map(\.name), ["kart.png", "tom.bin", "data.bin"])
        XCTAssertEqual(display.attachments.map(\.data), [png, Data(), binary])
        XCTAssertEqual(display.attachments[0].kind, .image)
    }

    func testSeveralFilesWithoutText() throws {
        // A text file must stay an attachment and not become the message.
        let content = try OutgoingContent.make(
            text: "",
            attachments: [
                Attachment(name: "notat.txt", data: Data("Hei".utf8)),
                Attachment(name: "kart.png", data: png),
            ])
        let display = try XCTUnwrap(MIMEMessage.display(decrypted: content.data, fileName: nil))
        XCTAssertNil(display.body)
        XCTAssertEqual(display.attachments.map(\.name), ["notat.txt", "kart.png"])
    }

    func testFileNamesCannotChangeTheMessage() throws {
        let names = [
            "a\r\nContent-Type: text/html\r\n\r\n<b>.png": "html<b>.png",
            "../../hemmelig.png": "hemmelig.png",
            "blå \"bær\"; x=y.png": "blå \"bær\"; x=y.png",
            "100%.png": "100%.png",
            "写真.png": "写真.png",
        ]
        for (name, expected) in names {
            let content = try OutgoingContent.make(
                text: "Hei", attachments: [Attachment(name: name, data: png)])
            let display = try XCTUnwrap(
                MIMEMessage.display(decrypted: content.data, fileName: nil), name)
            XCTAssertEqual(display.body?.text, "Hei", name)
            XCTAssertEqual(display.attachments.map(\.name), [expected])
            XCTAssertEqual(display.attachments.map(\.data), [png], name)
        }
        XCTAssertFalse(OutgoingContent.fileNameParameter("a\r\nb\".png").contains { $0.isNewline })
    }

    func testLimits() throws {
        let half = Data(count: OutgoingContent.maxCombinedBytes / 2)
        let files = [Attachment(name: "a", data: half), Attachment(name: "b", data: half)]
        // The largest allowed message must fit in what the core takes.
        let largest = try OutgoingContent.make(text: "", attachments: files)
        XCTAssertLessThanOrEqual(largest.data.count, Attachment.maxBytes)
        // It is above the limit for text shown directly, and is still read as a message.
        let started = Date()
        let display = try XCTUnwrap(MIMEMessage.display(decrypted: largest.data, fileName: nil))
        print("parsing \(largest.data.count) bytes: \(Date().timeIntervalSince(started)) s")
        XCTAssertEqual(display.attachments.map(\.data.count), [half.count, half.count])

        XCTAssertThrowsError(try OutgoingContent.make(text: "xx", attachments: files)) {
            XCTAssertEqual($0 as? OutgoingError, .tooLarge)
        }
        let many = (0...OutgoingContent.maxAttachments).map {
            Attachment(name: "\($0)", data: Data([1]))
        }
        XCTAssertThrowsError(try OutgoingContent.make(text: "", attachments: many)) {
            XCTAssertEqual($0 as? OutgoingError, .tooManyAttachments)
        }
        let allowed = try OutgoingContent.make(text: "x", attachments: Array(many.dropLast()))
        XCTAssertEqual(
            MIMEMessage.display(decrypted: allowed.data, fileName: nil)?.attachments.count,
            OutgoingContent.maxAttachments)
    }

    func testTheFileNameIsOnlyAHint() throws {
        let content = try OutgoingContent.make(
            text: "Hei", attachments: [Attachment(name: "kart.png", data: png)])
        XCTAssertNotNil(MIMEMessage.display(decrypted: content.data, fileName: "Message.EML"))
        XCTAssertNil(MIMEMessage.display(decrypted: content.data, fileName: "a.txt"))
        for data in [Data("Hei\n\nContent-Type: text/plain\n\nx".utf8), png, Data()] {
            XCTAssertNil(MIMEMessage.display(decrypted: data, fileName: "Message.eml"))
        }
    }

    /// One signature covers the text and the files, with and without recipients.
    func testSigningCombinedContent() throws {
        let key = try Fixture.key("sign-ed25519")
        let files = [Attachment(name: "kart.png", data: png)]
        for recipients in [[], [try Fixture.key("cv25519")]] {
            let content = try OutgoingContent.make(
                text: "Hei", attachments: files, signedOnly: recipients.isEmpty)
            let prepared = try Signing.prepare(
                data: content.data, fileName: content.fileName, signer: key,
                recipients: recipients, armored: content.armored)
            XCTAssertEqual(prepared.request.kind, .message)
        }
    }

    func testUniqueNames() {
        let taken = ["Image.JPG", "Image 2.jpg", "notes"].map { Attachment(name: $0, data: Data()) }
        XCTAssertEqual(Attachment.uniqueName("a.jpg", among: taken), "a.jpg")
        XCTAssertEqual(Attachment.uniqueName("Image.jpg", among: taken), "Image 3.jpg")
        XCTAssertEqual(Attachment.uniqueName("notes", among: taken), "notes 2")
    }

    func testNameAndAddressOfAKey() throws {
        let key = try Fixture.key("sign-ed25519")
        XCTAssertTrue(key.title.contains(try XCTUnwrap(key.displayAddress)))
        XCTAssertFalse(key.displayName.contains("<"))
        XCTAssertFalse(key.displayName.isEmpty)
    }
}
