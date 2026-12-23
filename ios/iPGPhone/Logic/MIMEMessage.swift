import Foundation

/// One part of a MIME message, with the content already decoded (base64 or quoted-printable).
struct MIMEPart: Equatable {
    /// The header fields with lower-case names, in order, with folding removed.
    let headers: [(name: String, value: String)]
    /// `type/subtype` in lower case. `text/plain` when the field is missing.
    let contentType: String
    let parameters: [String: String]
    let body: Data
    /// The subparts of a `multipart/*`.
    let parts: [MIMEPart]

    static func == (a: MIMEPart, b: MIMEPart) -> Bool {
        a.headers.map(\.name) == b.headers.map(\.name) && a.headers.map(\.value) == b.headers.map(\.value)
            && a.contentType == b.contentType && a.parameters == b.parameters && a.body == b.body
            && a.parts == b.parts
    }

    func header(_ name: String) -> String? {
        headers.first { $0.name == name }?.value
    }

    var isMultipart: Bool { contentType.hasPrefix("multipart/") }

    /// The file name from `Content-Disposition` or `Content-Type`.
    var fileName: String? {
        if let disposition = header("content-disposition"),
            let name = MIMEMessage.parameters(of: disposition).1["filename"], !name.isEmpty
        {
            return name
        }
        if let name = parameters["name"], !name.isEmpty { return name }
        return nil
    }

    var isAttachment: Bool {
        header("content-disposition").map { MIMEMessage.parameters(of: $0).0 == "attachment" } ?? false
    }

    /// `Content-ID` without angle brackets.
    var contentID: String? {
        header("content-id").map {
            $0.trimmingCharacters(in: CharacterSet(charactersIn: "<> \t"))
        }
    }

    /// The text of a text part, converted from the character set in `charset`.
    var text: String? {
        MIMEMessage.decode(body, charset: parameters["charset"])
    }
}

/// What is shown of a MIME message: one body and the attachments. The parts are never joined
/// into one document, so a part from another source cannot read or change the rest (EFAIL).
struct MIMEDisplay: Equatable {
    let subject: String?
    let from: String?
    /// The body: HTML when the message has it, otherwise plain text. `nil` when it is missing.
    let body: DecryptedItem?
    let attachments: [DecryptedItem]

    static func == (a: MIMEDisplay, b: MIMEDisplay) -> Bool {
        a.subject == b.subject && a.from == b.from && a.body?.data == b.body?.data
            && a.body?.type == b.body?.type && a.attachments.map(\.data) == b.attachments.map(\.data)
            && a.attachments.map(\.name) == b.attachments.map(\.name)
    }
}

/// A small MIME parser for decrypted PGP/MIME messages (RFC 2045–2047, 2231, 3156).
///
/// It is deliberately strict: if anything is unclear it returns `nil`, and the app shows text.
enum MIMEMessage {
    private static let maxDepth = 8
    private static let maxParts = 200

    // MARK: Display

    /// What to show, or `nil` when `data` is not a MIME message.
    static func display(_ data: Data) -> MIMEDisplay? {
        guard let root = parse(data) else { return nil }
        var body: MIMEPart?
        var attachments: [MIMEPart] = []
        collect(root, body: &body, attachments: &attachments)

        var bodyItem: DecryptedItem?
        var referenced = Set<String>()
        if let body, let text = body.text {
            if body.contentType == "text/html" {
                let (html, used) = inlineImages(in: text, parts: attachments)
                referenced = used
                bodyItem = DecryptedItem(
                    data: Data(html.utf8), name: localized("Message") + ".html",
                    type: ContentType(kind: .html, fileExtension: "html"))
            } else {
                bodyItem = DecryptedItem(
                    data: Data(text.utf8), name: localized("Message") + ".txt",
                    type: ContentType(kind: .text, fileExtension: "txt"))
            }
        }
        let items = attachments.enumerated().compactMap { index, part -> DecryptedItem? in
            if let id = part.contentID, referenced.contains(id) { return nil }
            var data = part.body
            // Text parts are converted to UTF-8 so they display correctly.
            if part.contentType.hasPrefix("text/"), let text = part.text { data = Data(text.utf8) }
            let name = part.fileName ?? defaultName(index: index + 1, contentType: part.contentType)
            return DecryptedItem(data: data, name: name)
        }
        let decode = { (value: String?) in value.map(decodeEncodedWords) }
        return MIMEDisplay(
            subject: decode(root.header("subject")), from: decode(root.header("from")),
            body: bodyItem, attachments: items)
    }

    /// Finds the body (the first text part that is not an attachment; in `multipart/alternative`
    /// the last part the app can show, as RFC 2046 says) and collects the rest as attachments.
    private static func collect(_ part: MIMEPart, body: inout MIMEPart?, attachments: inout [MIMEPart]) {
        if part.isMultipart {
            if part.contentType == "multipart/alternative", body == nil {
                let candidates = part.parts.filter { isBodyCandidate($0) || $0.isMultipart }
                if let chosen = candidates.last(where: { $0.contentType == "text/html" })
                    ?? candidates.last(where: { $0.contentType == "text/plain" })
                    ?? candidates.last
                {
                    collect(chosen, body: &body, attachments: &attachments)
                }
                return
            }
            // The signature in multipart/signed is not content.
            for child in part.parts where child.contentType != "application/pgp-signature" {
                collect(child, body: &body, attachments: &attachments)
            }
            return
        }
        if body == nil, isBodyCandidate(part) {
            body = part
        } else {
            attachments.append(part)
        }
    }

    private static func isBodyCandidate(_ part: MIMEPart) -> Bool {
        (part.contentType == "text/plain" || part.contentType == "text/html") && !part.isAttachment
            && part.fileName == nil && part.text != nil
    }

    /// Tells whether a content type is a plain image type such as `image/png` or
    /// `image/svg+xml`. The type goes into the HTML as part of a `data:` URL, so it must not
    /// contain anything that could end the attribute it is in.
    static func isImageType(_ type: String) -> Bool {
        let prefix = "image/"
        guard type.hasPrefix(prefix), type.count > prefix.count else { return false }
        return type.dropFirst(prefix.count).unicodeScalars.allSatisfy {
            ("a"..."z").contains($0) || ("0"..."9").contains($0) || ".+-".unicodeScalars.contains($0)
        }
    }

    /// Replaces `cid:` links to images in the message with `data:` URLs, so they show offline.
    static func inlineImages(in html: String, parts: [MIMEPart]) -> (String, Set<String>) {
        var result = html
        var used = Set<String>()
        for part in parts {
            guard let id = part.contentID, !id.isEmpty, isImageType(part.contentType) else {
                continue
            }
            let reference = "cid:" + id
            guard result.range(of: reference, options: .caseInsensitive) != nil else { continue }
            let url = "data:\(part.contentType);base64," + part.body.base64EncodedString()
            result = result.replacingOccurrences(of: reference, with: url, options: .caseInsensitive)
            used.insert(id)
        }
        return (result, used)
    }

    private static func defaultName(index: Int, contentType: String) -> String {
        let ext: String
        switch contentType {
        case "text/plain": ext = ".txt"
        case "text/html": ext = ".html"
        case "message/rfc822": ext = ".eml"
        default: ext = ""
        }
        return localized("Attachment") + " \(index)" + ext
    }

    // MARK: Parsing

    /// Parses `data` as a MIME entity, or returns `nil` when it does not look like one.
    static func parse(_ data: Data) -> MIMEPart? {
        // Latin-1 gives one character per byte, so parts can be turned back into the same bytes.
        // "\r\n" is one character in Swift and would not be split on "\n". Email uses CRLF, so
        // line endings are normalised first. Binary parts in practice arrive as base64.
        guard let latin1 = String(data: data, encoding: .isoLatin1) else { return nil }
        let raw = latin1.replacingOccurrences(of: "\r\n", with: "\n")
        var count = 0
        return entity(raw, depth: 0, count: &count, requireContentType: true)
    }

    private static func entity(_ raw: String, depth: Int, count: inout Int, requireContentType: Bool)
        -> MIMEPart?
    {
        count += 1
        guard depth <= maxDepth, count <= maxParts else { return nil }
        guard let (headerLines, bodyText) = splitHeader(raw) else { return nil }
        guard let headers = parseHeaders(headerLines) else { return nil }
        let typeField = headers.first { $0.name == "content-type" }?.value
        if requireContentType, typeField == nil { return nil }
        let (type, parameters) = typeField.map(parameters(of:)) ?? ("text/plain", [:])
        guard type.contains("/") else { return nil }

        if type.hasPrefix("multipart/") {
            guard let boundary = parameters["boundary"], !boundary.isEmpty,
                let pieces = split(bodyText, boundary: boundary)
            else { return nil }
            var parts: [MIMEPart] = []
            for piece in pieces {
                guard let part = entity(piece, depth: depth + 1, count: &count, requireContentType: false)
                else { return nil }
                parts.append(part)
            }
            return MIMEPart(headers: headers, contentType: type, parameters: parameters, body: Data(), parts: parts)
        }

        let encoding = headers.first { $0.name == "content-transfer-encoding" }?.value
            .trimmingCharacters(in: .whitespaces).lowercased() ?? "7bit"
        let bytes = bodyText.data(using: .isoLatin1) ?? Data()
        let body: Data
        switch encoding {
        case "base64":
            guard let decoded = Data(base64Encoded: bytes, options: .ignoreUnknownCharacters) else {
                return nil
            }
            body = decoded
        case "quoted-printable":
            body = decodeQuotedPrintable(bytes)
        case "7bit", "8bit", "binary":
            body = bytes
        default:
            return nil
        }
        return MIMEPart(headers: headers, contentType: type, parameters: parameters, body: body, parts: [])
    }

    /// Separates the header fields from the content at the first empty line. A part without fields
    /// (empty line first) is allowed inside a multipart.
    private static func splitHeader(_ raw: String) -> ([String], String)? {
        var lines: [String] = []
        var rest = raw[...]
        while true {
            guard let newline = rest.firstIndex(of: "\n") else { return nil }
            var line = rest[..<newline]
            if line.hasSuffix("\r") { line = line.dropLast() }
            rest = rest[rest.index(after: newline)...]
            if line.isEmpty { return (lines, String(rest)) }
            lines.append(String(line))
            if lines.count > 500 { return nil }
        }
    }

    /// The header fields with folding removed. `nil` when a line is not a field, so plain text that
    /// happens to start with "Content-Type:" is not parsed as MIME.
    private static func parseHeaders(_ lines: [String]) -> [(name: String, value: String)]? {
        var headers: [(name: String, value: String)] = []
        for line in lines {
            if line.first == " " || line.first == "\t" {
                guard !headers.isEmpty else { return nil }
                headers[headers.count - 1].value += " " + line.trimmingCharacters(in: .whitespaces)
                continue
            }
            guard let colon = line.firstIndex(of: ":") else { return nil }
            let name = line[..<colon]
            guard !name.isEmpty,
                name.unicodeScalars.allSatisfy({ $0.value > 32 && $0.value < 127 && $0 != ":" })
            else { return nil }
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            headers.append((name.lowercased(), value))
        }
        return headers
    }

    /// The parts between the `--boundary` lines. The line break before a boundary belongs to it.
    private static func split(_ body: String, boundary: String) -> [String]? {
        let delimiter = "--" + boundary
        var parts: [String] = []
        var current: [Substring]?
        var closed = false
        for line in body.split(separator: "\n", omittingEmptySubsequences: false) {
            let trimmed = line.hasSuffix("\r") ? line.dropLast() : line
            let bare = trimmed.reversed().drop { $0 == " " || $0 == "\t" }.reversed()
            let marker = String(bare)
            if marker == delimiter || marker == delimiter + "--" {
                if let current { parts.append(joined(current)) }
                if marker == delimiter + "--" {
                    closed = true
                    break
                }
                current = []
                continue
            }
            current?.append(line)
        }
        // Without a closing boundary the message is truncated. Then it is better shown as text.
        guard closed, !parts.isEmpty else { return nil }
        return parts
    }

    private static func joined(_ lines: [Substring]) -> String {
        var text = lines.joined(separator: "\n")
        if text.hasSuffix("\r") { text.removeLast() }
        return text
    }

    /// `type/subtype; name=value; name="value"` → the type in lower case and the parameters.
    /// Understands RFC 2231 (`filename*=utf-8''…`) and encoded words in values.
    static func parameters(of field: String) -> (String, [String: String]) {
        var pieces: [String] = []
        var current = ""
        var quoted = false
        var escaped = false
        for character in field {
            if escaped {
                current.append(character)
                escaped = false
            } else if quoted, character == "\\" {
                escaped = true
            } else if character == "\"" {
                quoted.toggle()
            } else if character == ";", !quoted {
                pieces.append(current)
                current = ""
            } else {
                current.append(character)
            }
        }
        pieces.append(current)
        let type = pieces.removeFirst().trimmingCharacters(in: .whitespaces).lowercased()
        var parameters: [String: String] = [:]
        var continued: [String: [(Int, String, Bool)]] = [:]
        for piece in pieces {
            guard let equals = piece.firstIndex(of: "=") else { continue }
            let name = piece[..<equals].trimmingCharacters(in: .whitespaces).lowercased()
            let value = piece[piece.index(after: equals)...].trimmingCharacters(in: .whitespaces)
            // RFC 2231 continuations: name*0*=…; name*1*=…
            let segments = name.split(separator: "*", omittingEmptySubsequences: false)
            if segments.count >= 2, let index = Int(segments[1]) {
                continued[String(segments[0]), default: []].append(
                    (index, value, name.hasSuffix("*")))
            } else if name.hasSuffix("*") {
                parameters[String(name.dropLast())] = decodeRFC2231(value, extended: true)
            } else {
                parameters[name] = decodeEncodedWords(value)
            }
        }
        for (name, list) in continued {
            let sorted = list.sorted { $0.0 < $1.0 }
            let extended = sorted.first?.2 ?? false
            let value = sorted.map(\.1).joined()
            parameters[name] = extended ? decodeRFC2231(value, extended: true) : value
        }
        return (type, parameters)
    }

    /// `utf-8'no'%C3%A6` → "æ".
    private static func decodeRFC2231(_ value: String, extended: Bool) -> String {
        let parts = value.split(separator: "'", maxSplits: 2, omittingEmptySubsequences: false)
        guard extended, parts.count == 3 else { return value.removingPercentEncoding ?? value }
        var bytes = Data()
        var iterator = parts[2].utf8.makeIterator()
        while let byte = iterator.next() {
            if byte == UInt8(ascii: "%"), let high = iterator.next(), let low = iterator.next(),
                let value = UInt8(String(bytes: [high, low], encoding: .ascii) ?? "", radix: 16)
            {
                bytes.append(value)
            } else {
                bytes.append(byte)
            }
        }
        return decode(bytes, charset: String(parts[0])) ?? String(decoding: bytes, as: UTF8.self)
    }

    // MARK: Decoding

    /// Encoded words in header fields (RFC 2047): `=?utf-8?B?…?=` and `=?iso-8859-1?Q?…?=`.
    static func decodeEncodedWords(_ value: String) -> String {
        guard value.contains("=?") else { return value }
        var result = ""
        var rest = value[...]
        var lastWasWord = false
        while let start = rest.range(of: "=?") {
            let before = rest[..<start.lowerBound]
            let afterStart = rest[start.upperBound...]
            // charset?enc?text?=
            let fields = afterStart.split(separator: "?", maxSplits: 2, omittingEmptySubsequences: false)
            guard fields.count == 3, let end = fields[2].range(of: "?=") else { break }
            let text = fields[2][..<end.lowerBound]
            let charset = String(fields[0]).split(separator: "*").first.map(String.init) ?? ""
            var bytes: Data?
            switch fields[1].lowercased() {
            case "b": bytes = Data(base64Encoded: String(text), options: .ignoreUnknownCharacters)
            case "q":
                bytes = decodeQuotedPrintable(Data(text.replacingOccurrences(of: "_", with: " ").utf8))
            default: bytes = nil
            }
            guard let bytes, let decoded = decode(bytes, charset: charset) else { break }
            // Whitespace between two encoded words disappears.
            if !(lastWasWord && before.allSatisfy(\.isWhitespace)) { result += before }
            result += decoded
            lastWasWord = true
            rest = fields[2][end.upperBound...]
        }
        return result + rest
    }

    static func decodeQuotedPrintable(_ data: Data) -> Data {
        var output = Data(capacity: data.count)
        let bytes = [UInt8](data)
        var i = 0
        func hex(_ b: UInt8) -> UInt8? {
            switch b {
            case 0x30...0x39: return b - 0x30
            case 0x41...0x46: return b - 0x41 + 10
            case 0x61...0x66: return b - 0x61 + 10
            default: return nil
            }
        }
        while i < bytes.count {
            let byte = bytes[i]
            if byte == UInt8(ascii: "=") {
                // Soft line break: "=" at the end of the line.
                if i + 1 < bytes.count, bytes[i + 1] == 0x0A {
                    i += 2
                    continue
                }
                if i + 2 < bytes.count, bytes[i + 1] == 0x0D, bytes[i + 2] == 0x0A {
                    i += 3
                    continue
                }
                if i + 2 < bytes.count, let high = hex(bytes[i + 1]), let low = hex(bytes[i + 2]) {
                    output.append(high << 4 | low)
                    i += 3
                    continue
                }
            }
            output.append(byte)
            i += 1
        }
        return output
    }

    /// Text in the character sets email actually uses. An unknown charset, or bytes that do not
    /// match the declared one, are tried as UTF-8 and finally Latin-1 (which always succeeds).
    static func decode(_ data: Data, charset: String?) -> String? {
        let encoding: String.Encoding
        switch charset?.lowercased().trimmingCharacters(in: .whitespaces) {
        case "iso-8859-1", "latin1", "iso-8859-15", "latin-9": encoding = .isoLatin1
        case "windows-1252", "cp1252": encoding = .windowsCP1252
        default: encoding = .utf8
        }
        return String(data: data, encoding: encoding) ?? String(data: data, encoding: .utf8)
            ?? String(data: data, encoding: .isoLatin1)
    }
}
