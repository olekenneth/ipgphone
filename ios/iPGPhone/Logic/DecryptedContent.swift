import Foundation

/// What kind of content a decrypted message has, and thus how the app shows it.
enum ContentKind: Equatable {
    /// Text shown directly.
    case text
    /// An HTML document. Shown in a restricted web view without scripts or network access.
    case html
    /// An image iOS can show and save to Photos.
    case image
    /// A video. Shown with Quick Look and can be saved to Photos.
    case video
    case pdf
    /// Everything else: offered as a file.
    case file

    /// Whether the content may be opened in Quick Look. Only types without active content: HTML,
    /// SVG, web archives and Office files can load things from the web or run code there.
    var previewsInQuickLook: Bool { self == .image || self == .video || self == .pdf }

    /// Whether the content can be saved to Photos.
    var savesToPhotos: Bool { self == .image || self == .video }
}

/// The result of detection.
struct ContentType: Equatable {
    let kind: ContentKind
    /// The file extension that matches the content, without the dot, or `nil` when unknown.
    let fileExtension: String?
}

/// One piece of decrypted content to show: the whole plaintext, or a part of a MIME message.
///
/// Kept in memory only. It is written to a temporary file only when the user wants to view it in
/// Quick Look, share it or save it.
struct DecryptedItem: Equatable, Identifiable {
    let id = UUID()
    /// The file name, with an extension from the content when the name had none.
    let name: String
    let data: Data
    let type: ContentType

    var kind: ContentKind { type.kind }

    /// The file name for Quick Look, or `nil` when the content must not be opened there. Quick
    /// Look goes by the extension, and the name comes from the sender, so an extension that does
    /// not match the content (a PDF named `x.html`) is replaced.
    var previewName: String? {
        guard kind.previewsInQuickLook else { return nil }
        if let ext = ContentSniffer.pathExtension(name),
            ContentSniffer.previewExtensions(kind).contains(ext)
        {
            return name
        }
        guard let ext = type.fileExtension else { return nil }
        return name + "." + ext
    }

    /// The text, for text and HTML.
    var text: String? {
        kind == .text || kind == .html ? String(data: data, encoding: .utf8) : nil
    }

    init(data: Data, name: String?, sourceName: String? = nil) {
        let type = ContentSniffer.sniff(data, fileName: name)
        let base = TemporaryFiles.decryptedName(fromMessage: name, sourceName: sourceName)
        self.data = data
        self.type = type
        self.name = ContentSniffer.fileName(base, for: type)
    }

    /// When the type is already known, for example from a MIME part.
    init(data: Data, name: String, type: ContentType) {
        self.data = data
        self.type = type
        self.name = ContentSniffer.fileName(TemporaryFiles.safeName(name), for: type)
    }
}

/// HTML to show in the web view.
enum HTMLContent {
    /// Content policy that blocks everything except inline images, styles and fonts (`data:`).
    /// No scripts, frames, forms or web addresses.
    static let contentSecurityPolicy =
        "default-src 'none'; img-src data:; style-src 'unsafe-inline' data:; font-src data:; "
        + "form-action 'none'; base-uri 'none'"

    /// Puts the content policy and the viewport first in the document. It does not look for
    /// `<head>`, which a crafted document could fool. The web view also blocks network access and
    /// scripts itself; this is an extra layer.
    static func prepare(_ html: String) -> String {
        let body = html.drop { $0 == "\u{FEFF}" }
        return "<meta http-equiv=\"Content-Security-Policy\" content=\"\(contentSecurityPolicy)\">"
            + "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            + body
    }

    /// Links that can be opened outside the app after the user confirms.
    static func isOpenableLink(_ url: URL) -> Bool {
        ["http", "https", "mailto"].contains(url.scheme?.lowercased() ?? "")
    }
}

/// Detects the content from the first bytes (magic numbers), then the file name and finally
/// whether it is text. The bytes win over the name, so a file named `.txt` that is an image is
/// shown as an image. Foundation only, so it can be tested without Xcode.
enum ContentSniffer {
    /// Largest text shown directly. Larger text is offered as a file.
    static let maxInlineText = 1024 * 1024

    private static let imageExtensions: Set<String> = [
        "jpg", "jpeg", "png", "gif", "heic", "heif", "webp", "tif", "tiff", "bmp", "avif",
    ]
    private static let videoExtensions: Set<String> = ["mov", "mp4", "m4v"]
    private static let htmlExtensions: Set<String> = ["html", "htm", "xhtml"]
    /// Files with these extensions are shown as text when they are valid UTF-8.
    private static let textExtensions: Set<String> = [
        "txt", "text", "md", "markdown", "csv", "tsv", "json", "xml", "log", "ini", "conf",
        "yaml", "yml", "toml", "asc", "eml", "vcf", "ics", "sh", "py", "swift", "rs", "js",
        "css", "svg",
    ]

    /// The extensions a file of this kind may have in Quick Look.
    static func previewExtensions(_ kind: ContentKind) -> Set<String> {
        switch kind {
        case .image: return imageExtensions
        case .video: return videoExtensions
        case .pdf: return ["pdf"]
        case .text, .html, .file: return []
        }
    }

    static func sniff(_ data: Data, fileName: String?) -> ContentType {
        if let magic = magic(data) { return magic }
        let ext = fileName.flatMap(pathExtension)
        if let ext {
            if imageExtensions.contains(ext) { return ContentType(kind: .image, fileExtension: ext) }
            if videoExtensions.contains(ext) { return ContentType(kind: .video, fileExtension: ext) }
        }
        // The rest must be text to be shown as anything other than a file.
        guard data.count <= maxInlineText, let text = String(data: data, encoding: .utf8)
        else { return ContentType(kind: .file, fileExtension: ext) }

        // A name decides; without a name the text must start like an HTML document.
        if let ext, htmlExtensions.contains(ext) { return ContentType(kind: .html, fileExtension: ext) }
        if ext == nil, looksLikeHTML(text) { return ContentType(kind: .html, fileExtension: "html") }
        // SVG is active content, so it is shown as source and not as an image. A name without a
        // text extension gives a file.
        if let ext, !textExtensions.contains(ext) {
            return ContentType(kind: .file, fileExtension: ext)
        }
        return ContentType(kind: .text, fileExtension: ext ?? "txt")
    }

    /// The extension in lower case, or `nil` when the name has none.
    static func pathExtension(_ name: String) -> String? {
        guard let dot = name.lastIndex(of: "."), dot != name.startIndex else { return nil }
        let ext = name[name.index(after: dot)...].lowercased()
        guard !ext.isEmpty, ext.count <= 10, ext.allSatisfy({ $0.isLetter || $0.isNumber })
        else { return nil }
        return ext
    }

    /// The file name the app uses: the name from the message, with the extension from the content
    /// added when the name lacks one. Quick Look and Photos need it to recognise the file.
    static func fileName(_ name: String, for type: ContentType) -> String {
        guard pathExtension(name) == nil, let ext = type.fileExtension else { return name }
        return name + "." + ext
    }

    /// HTML only when the document starts like an HTML document. Text that merely contains tags
    /// is still text.
    static func looksLikeHTML(_ text: String) -> Bool {
        let start = text.drop { $0 == "\u{FEFF}" || $0.isWhitespace }.prefix(64).lowercased()
        return start.hasPrefix("<!doctype html") || start.hasPrefix("<html")
    }

    // MARK: Magic numbers

    private static func magic(_ data: Data) -> ContentType? {
        let bytes = [UInt8](data.prefix(16))
        func starts(_ prefix: [UInt8], at offset: Int = 0) -> Bool {
            bytes.count >= offset + prefix.count
                && Array(bytes[offset..<offset + prefix.count]) == prefix
        }
        func ascii(_ s: String, at offset: Int = 0) -> Bool { starts(Array(s.utf8), at: offset) }

        if starts([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
            return ContentType(kind: .image, fileExtension: "png")
        }
        if starts([0xFF, 0xD8, 0xFF]) { return ContentType(kind: .image, fileExtension: "jpg") }
        if ascii("GIF87a") || ascii("GIF89a") {
            return ContentType(kind: .image, fileExtension: "gif")
        }
        if ascii("RIFF"), ascii("WEBP", at: 8) {
            return ContentType(kind: .image, fileExtension: "webp")
        }
        if starts([0x49, 0x49, 0x2A, 0x00]) || starts([0x4D, 0x4D, 0x00, 0x2A]) {
            return ContentType(kind: .image, fileExtension: "tiff")
        }
        if ascii("%PDF-") { return ContentType(kind: .pdf, fileExtension: "pdf") }
        // ISO media files: "ftyp" at byte 4 and the brand at byte 8.
        if ascii("ftyp", at: 4), bytes.count >= 12 {
            let brand = String(decoding: bytes[8..<12], as: UTF8.self)
            switch brand {
            case "heic", "heix", "hevc", "heim", "heis", "mif1", "msf1":
                return ContentType(kind: .image, fileExtension: "heic")
            case "avif", "avis":
                return ContentType(kind: .image, fileExtension: "avif")
            case "qt  ":
                return ContentType(kind: .video, fileExtension: "mov")
            case "isom", "iso2", "mp41", "mp42", "avc1", "M4V ", "dash":
                return ContentType(kind: .video, fileExtension: "mp4")
            default:
                return nil
            }
        }
        return nil
    }
}
