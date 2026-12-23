import XCTest

@testable import iPGPhone

final class MIMEMessageTests: XCTestCase {
    private func crlf(_ text: String) -> Data {
        Data(text.replacingOccurrences(of: "\n", with: "\r\n").utf8)
    }

    private let png: [UInt8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3]

    /// How Thunderbird builds an encrypted email: protected headers, alternative text/HTML and an
    /// attachment.
    private func thunderbirdMessage() -> String {
        let image = Data(png).base64EncodedString()
        return """
            Content-Type: multipart/mixed; boundary="------------outer";
             protected-headers="v1"
            Subject: =?UTF-8?B?TcO4dGUgaSBtb3JnZW4=?=
            From: Kari <kari@example.org>

            This is a multi-part message in MIME format.
            --------------outer
            Content-Type: multipart/alternative;
             boundary="------------alt"

            --------------alt
            Content-Type: text/plain; charset=UTF-8; format=flowed
            Content-Transfer-Encoding: 8bit

            Hei på deg
            --------------alt
            Content-Type: text/html; charset=iso-8859-1
            Content-Transfer-Encoding: quoted-printable

            <html><body><p>Hei p=E5 deg</p><img src=3D"https://sporing.example/x.gif"></bo=
            dy></html>
            --------------alt--

            --------------outer
            Content-Type: image/png; name="kart.png"
            Content-Disposition: attachment; filename="kart.png"
            Content-Transfer-Encoding: base64

            \(image)
            --------------outer--
            """
    }

    func testThunderbirdMessage() throws {
        for data in [Data(thunderbirdMessage().utf8), crlf(thunderbirdMessage())] {
            let display = try XCTUnwrap(MIMEMessage.display(data))
            XCTAssertEqual(display.subject, "Møte i morgen")
            XCTAssertEqual(display.from, "Kari <kari@example.org>")
            let body = try XCTUnwrap(display.body)
            XCTAssertEqual(body.kind, .html)
            // Latin-1 and quoted-printable are converted to UTF-8, soft line break removed.
            XCTAssertEqual(
                body.text,
                "<html><body><p>Hei på deg</p><img src=\"https://sporing.example/x.gif\"></body></html>")
            XCTAssertEqual(display.attachments.count, 1)
            XCTAssertEqual(display.attachments[0].name, "kart.png")
            XCTAssertEqual(display.attachments[0].kind, .image)
            XCTAssertEqual(display.attachments[0].data, Data(png))
        }
    }

    func testPlainTextOnlyAndExtraTextPartsAreNotJoined() throws {
        let message = """
            Content-Type: multipart/mixed; boundary=b

            --b
            Content-Type: text/plain; charset=utf-8

            Første del
            --b
            Content-Type: text/plain; charset=utf-8

            Andre del
            --b--
            """
        let display = try XCTUnwrap(MIMEMessage.display(Data(message.utf8)))
        XCTAssertEqual(display.body?.kind, .text)
        XCTAssertEqual(display.body?.text, "Første del")
        // The second part is shown on its own, never in the same document (EFAIL).
        XCTAssertEqual(display.attachments.map(\.text), ["Andre del"])
        XCTAssertEqual(display.attachments.first?.name, "Attachment 1.txt")
    }

    func testRelatedImagesAreInlinedAsDataURLs() throws {
        let message = """
            Content-Type: multipart/related; boundary="rel"

            --rel
            Content-Type: text/html; charset=utf-8

            <html><img src="cid:logo@example"></html>
            --rel
            Content-Type: image/png
            Content-ID: <logo@example>
            Content-Transfer-Encoding: base64

            \(Data(png).base64EncodedString())
            --rel--
            """
        let display = try XCTUnwrap(MIMEMessage.display(Data(message.utf8)))
        XCTAssertEqual(
            display.body?.text,
            "<html><img src=\"data:image/png;base64,\(Data(png).base64EncodedString())\"></html>")
        // The image is used in the message and is not listed as an attachment.
        XCTAssertEqual(display.attachments, [])
    }

    func testImageTypeWithOtherCharactersIsNotInlined() throws {
        let message = """
            Content-Type: multipart/related; boundary="rel"

            --rel
            Content-Type: text/html; charset=utf-8

            <html><img src="cid:logo@example"></html>
            --rel
            Content-Type: image/png"><b
            Content-ID: <logo@example>
            Content-Transfer-Encoding: base64

            \(Data(png).base64EncodedString())
            --rel--
            """
        let display = try XCTUnwrap(MIMEMessage.display(Data(message.utf8)))
        let html = try XCTUnwrap(display.body?.text)
        XCTAssertFalse(html.contains("data:"), html)
        XCTAssertTrue(MIMEMessage.isImageType("image/png"))
        XCTAssertTrue(MIMEMessage.isImageType("image/svg+xml"))
        XCTAssertFalse(MIMEMessage.isImageType("image/"))
        XCTAssertFalse(MIMEMessage.isImageType("image/png;x"))
        XCTAssertFalse(MIMEMessage.isImageType("text/html"))
    }

    func testSinglePartHTMLAndSignedMessage() throws {
        let html = "Content-Type: text/html; charset=utf-8\n\n<p>hei</p>\n"
        XCTAssertEqual(MIMEMessage.display(Data(html.utf8))?.body?.kind, .html)

        let signed = """
            Content-Type: multipart/signed; micalg=pgp-sha256; protocol="application/pgp-signature"; boundary="s"

            --s
            Content-Type: text/plain

            Signert tekst
            --s
            Content-Type: application/pgp-signature

            -----BEGIN PGP SIGNATURE-----
            -----END PGP SIGNATURE-----
            --s--
            """
        let display = try XCTUnwrap(MIMEMessage.display(Data(signed.utf8)))
        XCTAssertEqual(display.body?.text, "Signert tekst")
        XCTAssertEqual(display.attachments, [])
    }

    func testOrdinaryTextIsNotMIME() {
        XCTAssertNil(MIMEMessage.display(Data("Hei på deg\n\nHilsen Kari".utf8)))
        XCTAssertNil(MIMEMessage.display(Data("Merk: dette er ikke e-post\n\nTekst".utf8)))
        XCTAssertNil(MIMEMessage.display(Data("Content-Type: text/plain".utf8)))
        XCTAssertNil(MIMEMessage.display(Data("Content-Type: text/plain\nikke et felt\n\nx".utf8)))
    }

    func testTruncatedOrBrokenMultipartFallsBackToText() {
        let truncated = """
            Content-Type: multipart/mixed; boundary=b

            --b
            Content-Type: text/plain

            Avkortet
            """
        XCTAssertNil(MIMEMessage.display(Data(truncated.utf8)))
        let noBoundary = "Content-Type: multipart/mixed\n\n--b\n\nx\n--b--\n"
        XCTAssertNil(MIMEMessage.display(Data(noBoundary.utf8)))
        let badEncoding = "Content-Type: text/plain\nContent-Transfer-Encoding: x-uuencode\n\nx\n"
        XCTAssertNil(MIMEMessage.display(Data(badEncoding.utf8)))
    }

    func testAttachmentNamesFromTheMessageAreSanitized() throws {
        let message = """
            Content-Type: multipart/mixed; boundary=b

            --b
            Content-Type: application/octet-stream
            Content-Disposition: attachment; filename="../../x.png"

            a
            --b
            Content-Type: application/octet-stream; name="a/b\u{0}.html"

            b
            --b
            Content-Type: application/octet-stream
            Content-Disposition: attachment; filename=".."

            c
            --b--
            """
        let display = try XCTUnwrap(MIMEMessage.display(Data(message.utf8)))
        XCTAssertEqual(display.attachments.map(\.name), ["x.png", "b.html", "File.txt"])
    }

    func testHeaderLikeTextWithoutContentTypeIsNotMIME() {
        XCTAssertNil(MIMEMessage.display(Data("Subject: hei\n\nVanlig tekst".utf8)))
        XCTAssertEqual(
            DecryptedItem(data: Data("Subject: hei\n\nVanlig tekst".utf8), name: nil).kind, .text)
    }

    func testParametersAndEncodedWords() {
        let (type, parameters) = MIMEMessage.parameters(
            of: "Attachment; filename*=utf-8''bl%C3%A5b%C3%A6r.txt; size=\"12\"")
        XCTAssertEqual(type, "attachment")
        XCTAssertEqual(parameters["filename"], "blåbær.txt")
        XCTAssertEqual(parameters["size"], "12")

        let continued = MIMEMessage.parameters(
            of: "attachment; filename*0*=utf-8''%C3%A6; filename*1*=r.txt").1
        XCTAssertEqual(continued["filename"], "ær.txt")

        let quoted = MIMEMessage.parameters(of: "text/plain; name=\"a;b \\\"c\\\".txt\"").1
        XCTAssertEqual(quoted["name"], "a;b \"c\".txt")

        XCTAssertEqual(
            MIMEMessage.decodeEncodedWords("=?ISO-8859-1?Q?bl=E5b=E6r?= =?utf-8?B?IG9n?= mer"),
            "blåbær og mer")
        XCTAssertEqual(MIMEMessage.decodeEncodedWords("vanlig tekst"), "vanlig tekst")
    }

    func testQuotedPrintable() {
        let decoded = MIMEMessage.decodeQuotedPrintable(Data("a=3Db=\r\nc=\nd =C3=A6 =ZZ".utf8))
        XCTAssertEqual(String(decoding: decoded, as: UTF8.self), "a=bcd æ =ZZ")
    }
}
