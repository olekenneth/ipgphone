import XCTest

@testable import iPGPhone

final class DecryptedContentTests: XCTestCase {
    private func sniff(_ bytes: [UInt8], _ name: String? = nil) -> ContentType {
        ContentSniffer.sniff(Data(bytes), fileName: name)
    }

    private func sniff(_ text: String, _ name: String? = nil) -> ContentType {
        ContentSniffer.sniff(Data(text.utf8), fileName: name)
    }

    func testImagesAreRecognizedByMagicBytes() {
        XCTAssertEqual(
            sniff([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0]),
            ContentType(kind: .image, fileExtension: "png"))
        XCTAssertEqual(sniff([0xFF, 0xD8, 0xFF, 0xE0]), ContentType(kind: .image, fileExtension: "jpg"))
        XCTAssertEqual(sniff(Array("GIF89a..".utf8)), ContentType(kind: .image, fileExtension: "gif"))
        XCTAssertEqual(
            sniff(Array("RIFF\u{0}\u{0}\u{0}\u{0}WEBPVP8 ".utf8)),
            ContentType(kind: .image, fileExtension: "webp"))
        XCTAssertEqual(
            sniff([0, 0, 0, 0x18] + Array("ftypheic".utf8)),
            ContentType(kind: .image, fileExtension: "heic"))
        XCTAssertEqual(sniff([0x49, 0x49, 0x2A, 0x00]), ContentType(kind: .image, fileExtension: "tiff"))
    }

    func testVideoAndPDF() {
        XCTAssertEqual(
            sniff([0, 0, 0, 0x14] + Array("ftypqt  ".utf8)),
            ContentType(kind: .video, fileExtension: "mov"))
        XCTAssertEqual(
            sniff([0, 0, 0, 0x20] + Array("ftypisom".utf8)),
            ContentType(kind: .video, fileExtension: "mp4"))
        XCTAssertEqual(sniff("%PDF-1.7\n"), ContentType(kind: .pdf, fileExtension: "pdf"))
        // Unknown ISO brand (e.g. audio) becomes a file.
        XCTAssertEqual(sniff([0, 0, 0, 0x20] + Array("ftypM4A ".utf8), "lyd.m4a").kind, .file)
    }

    func testBytesWinOverTheName() {
        XCTAssertEqual(sniff([0xFF, 0xD8, 0xFF, 0xE0], "notat.txt").kind, .image)
        XCTAssertEqual(sniff("%PDF-1.4", "bilde.jpg").kind, .pdf)
    }

    func testNameDecidesWhenBytesAreUnknown() {
        XCTAssertEqual(sniff([1, 2, 3], "ferie.HEIC"), ContentType(kind: .image, fileExtension: "heic"))
        XCTAssertEqual(sniff([1, 2, 3], "klipp.mov").kind, .video)
        XCTAssertEqual(sniff("<p>hei</p>", "side.html"), ContentType(kind: .html, fileExtension: "html"))
        XCTAssertEqual(sniff("{\"a\": 1}", "data.json"), ContentType(kind: .text, fileExtension: "json"))
        XCTAssertEqual(sniff("PK", "arkiv.zip"), ContentType(kind: .file, fileExtension: "zip"))
    }

    func testHTMLOnlyWhenTheDocumentStartsAsHTML() {
        XCTAssertEqual(sniff("<!DOCTYPE html><p>x</p>").kind, .html)
        XCTAssertEqual(sniff("\u{FEFF}\n  <HTML><body>x</body></HTML>").kind, .html)
        XCTAssertEqual(sniff("<!doctype html>").fileExtension, "html")
        // Text with tags, and HTML in a file with a text extension, is text.
        XCTAssertEqual(sniff("Hei <b>du</b>").kind, .text)
        XCTAssertEqual(sniff("<!DOCTYPE html>", "kilde.txt").kind, .text)
    }

    func testTextAndBinaryWithoutName() {
        XCTAssertEqual(sniff("Hei på deg"), ContentType(kind: .text, fileExtension: "txt"))
        XCTAssertEqual(sniff([0xC3, 0x28, 0x00, 0x01]), ContentType(kind: .file, fileExtension: nil))
        XCTAssertEqual(sniff(Data().map { $0 }), ContentType(kind: .text, fileExtension: "txt"))
    }

    func testSVGIsShownAsSourceAndLargeTextIsAFile() {
        XCTAssertEqual(sniff("<svg xmlns=\"http://www.w3.org/2000/svg\"/>", "drawing.svg").kind, .text)
        let large = String(repeating: "a", count: ContentSniffer.maxInlineText + 1)
        XCTAssertEqual(sniff(large, "stor.txt").kind, .file)
    }

    func testFileNameGetsExtensionFromContent() {
        let jpeg = ContentType(kind: .image, fileExtension: "jpg")
        XCTAssertEqual(ContentSniffer.fileName("Dekryptert", for: jpeg), "Dekryptert.jpg")
        XCTAssertEqual(ContentSniffer.fileName("ferie.jpeg", for: jpeg), "ferie.jpeg")
        XCTAssertEqual(ContentSniffer.fileName(".skjult", for: jpeg), ".skjult.jpg")
        XCTAssertEqual(
            ContentSniffer.fileName("x", for: ContentType(kind: .file, fileExtension: nil)), "x")
    }

    func testPathExtension() {
        XCTAssertEqual(ContentSniffer.pathExtension("a.tar.GZ"), "gz")
        XCTAssertNil(ContentSniffer.pathExtension("ingen"))
        XCTAssertNil(ContentSniffer.pathExtension("slutt."))
        XCTAssertNil(ContentSniffer.pathExtension("navn med. mellomrom"))
    }
}

final class DecryptedItemTests: XCTestCase {
    func testItemNamesAndText() {
        let jpeg = DecryptedItem(data: Data([0xFF, 0xD8, 0xFF, 0xE0]), name: nil, sourceName: "ferie.gpg")
        XCTAssertEqual(jpeg.name, "ferie.jpg")
        XCTAssertEqual(jpeg.kind, .image)
        XCTAssertNil(jpeg.text)

        let note = DecryptedItem(data: Data("hei".utf8), name: "notat.txt")
        XCTAssertEqual(note.name, "notat.txt")
        XCTAssertEqual(note.text, "hei")

        let html = DecryptedItem(data: Data("<!doctype html><p>x".utf8), name: nil)
        XCTAssertEqual(html.kind, .html)
        XCTAssertTrue(html.name.hasSuffix(".html"))
        XCTAssertEqual(html.text, "<!doctype html><p>x")
    }

    func testOnlyInactiveContentOpensInQuickLook() {
        func previewName(_ bytes: String, _ name: String?) -> String? {
            DecryptedItem(data: Data(bytes.utf8), name: name).previewName
        }
        XCTAssertEqual(previewName("%PDF-1.7", "report.pdf"), "report.pdf")
        XCTAssertEqual(previewName("GIF89a..", "cat.gif"), "cat.gif")
        for name in [
            "page.html", "page.xhtml", "drawing.svg", "feed.xml", "page.webarchive", "page.mht",
            "letter.docx", "letter.doc", "sheet.xlsx", "slides.key", "notes.rtf", "archive.zip",
            "notes.txt",
        ] {
            XCTAssertNil(previewName("<html>PK", name), name)
        }
        XCTAssertNil(previewName("<!doctype html><p>x", nil))
        // Quick Look goes by the extension, so the sender's name must match the content.
        XCTAssertEqual(previewName("%PDF-1.7", "page.html"), "page.html.pdf")
        XCTAssertEqual(previewName("GIF89a..", "page.webarchive"), "page.webarchive.gif")
    }

    func testHTMLGetsPolicyFirst() {
        let prepared = HTMLContent.prepare("\u{FEFF}<!DOCTYPE html><html><head></head></html>")
        XCTAssertTrue(prepared.hasPrefix("<meta http-equiv=\"Content-Security-Policy\""))
        XCTAssertTrue(prepared.contains("default-src 'none'"))
        XCTAssertTrue(prepared.hasSuffix("<!DOCTYPE html><html><head></head></html>"))
        XCTAssertFalse(prepared.contains("\u{FEFF}"))
    }

    func testOpenableLinks() {
        XCTAssertTrue(HTMLContent.isOpenableLink(URL(string: "https://example.org")!))
        XCTAssertTrue(HTMLContent.isOpenableLink(URL(string: "MAILTO:a@example.org")!))
        XCTAssertFalse(HTMLContent.isOpenableLink(URL(string: "javascript:alert(1)")!))
        XCTAssertFalse(HTMLContent.isOpenableLink(URL(string: "file:///etc/passwd")!))
        XCTAssertFalse(HTMLContent.isOpenableLink(URL(string: "ipgphone://decrypt")!))
    }
}
