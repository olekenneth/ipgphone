import Foundation

/// Why the text and the attachments cannot be put together.
enum OutgoingError: Error, Equatable {
    /// Together they are larger than `OutgoingContent.maxCombinedBytes`.
    case tooLarge
    /// More than `OutgoingContent.maxAttachments`.
    case tooManyAttachments
}

/// What is encrypted or signed when the user has written text, attached files, or both.
///
/// - Text alone is the text itself, as an armored message.
/// - One file alone is the file itself, under its own name.
/// - Anything else is one MIME message (`multipart/mixed`), the form an encrypted email has. It
///   is one message with one signature, so the YubiKey asks for the PIN once, and the text and
///   the files cannot be separated or swapped without breaking the signature. The app shows it
///   as text with attachments; after GnuPG it is an `.eml` file that email apps open.
struct OutgoingContent: Equatable {
    let data: Data
    /// The name in the literal data packet. Empty for text and for a MIME message with recipients.
    let fileName: String
    /// Armored text instead of binary `.gpg`.
    let armored: Bool
    /// Whether text and files were put together in a MIME message.
    let combined: Bool

    /// Largest text and attachments together. Base64 adds more than a third, and the core takes
    /// 50 MB.
    static let maxCombinedBytes = 35 * 1024 * 1024
    /// Well below the number of parts `MIMEMessage` reads.
    static let maxAttachments = 100

    /// The name of a MIME message: "Message.eml".
    static var messageFileName: String { localized("Message") + ".eml" }

    /// Puts the content together. `signedOnly` is set when nobody is chosen as a recipient. The
    /// message then needs a name, because text without a name is signed as cleartext.
    static func make(text: String, attachments: [Attachment], signedOnly: Bool = false) throws
        -> OutgoingContent
    {
        guard let first = attachments.first else {
            return OutgoingContent(
                data: Data(text.utf8), fileName: "", armored: true, combined: false)
        }
        let hasText = text.contains { !$0.isWhitespace }
        if attachments.count == 1, !hasText {
            return OutgoingContent(
                data: first.data, fileName: first.name, armored: false, combined: false)
        }
        guard attachments.count <= maxAttachments else { throw OutgoingError.tooManyAttachments }
        let total = attachments.reduce(text.utf8.count) { $0 + $1.data.count }
        guard total <= maxCombinedBytes else { throw OutgoingError.tooLarge }
        return OutgoingContent(
            data: mime(text: hasText ? text : nil, attachments: attachments),
            fileName: signedOnly ? messageFileName : "", armored: false, combined: true)
    }

    // MARK: MIME

    /// Every part is base64, so no content can look like a boundary or a header field.
    private static func mime(text: String?, attachments: [Attachment]) -> Data {
        let boundary = "iPGPhone-" + UUID().uuidString
        var output = Data()
        func line(_ text: String) { output.append(Data((text + "\r\n").utf8)) }
        func part(_ headers: [String], _ content: Data) {
            line("--" + boundary)
            headers.forEach(line)
            line("Content-Transfer-Encoding: base64")
            line("")
            output.append(
                content.base64EncodedData(options: [
                    .lineLength76Characters, .endLineWithCarriageReturn, .endLineWithLineFeed,
                ]))
            line("")
        }
        line("MIME-Version: 1.0")
        line("Content-Type: multipart/mixed; boundary=\"\(boundary)\"")
        line("")
        if let text {
            part(["Content-Type: text/plain; charset=utf-8"], Data(text.utf8))
        }
        for attachment in attachments {
            let name = TemporaryFiles.safeName(attachment.name)
            part(
                [
                    "Content-Type: " + contentType(attachment.data, name: name),
                    "Content-Disposition: attachment; " + fileNameParameter(name),
                ], attachment.data)
        }
        line("--" + boundary + "--")
        return output
    }

    /// `filename="photo.jpg"`, or percent-encoded (RFC 2231) when the name has anything but plain
    /// characters. Line breaks and quotes in a name can therefore never end the header field.
    static func fileNameParameter(_ name: String) -> String {
        let letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        let plain = CharacterSet(charactersIn: letters + " ._-()")
        if name.unicodeScalars.allSatisfy(plain.contains) { return "filename=\"\(name)\"" }
        let unreserved = CharacterSet(charactersIn: letters + "._-")
        let encoded = name.addingPercentEncoding(withAllowedCharacters: unreserved) ?? "file"
        return "filename*=utf-8''" + encoded
    }

    /// The type email apps use to show images and PDFs. Anything else is just a file.
    private static func contentType(_ data: Data, name: String) -> String {
        let type = ContentSniffer.sniff(data.prefix(64), fileName: name)
        switch (type.kind, type.fileExtension) {
        case (.pdf, _): return "application/pdf"
        case (.image, "jpg"?), (.image, "jpeg"?): return "image/jpeg"
        case (.image, "tif"?): return "image/tiff"
        case (.image, let ext?): return "image/" + ext
        case (.video, "mov"?): return "video/quicktime"
        case (.video, _): return "video/mp4"
        default: return "application/octet-stream"
        }
    }
}
