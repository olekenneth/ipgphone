import Foundation

/// What a file opened in the app contains.
enum IncomingContent: Equatable {
    /// An armored, encrypted message.
    case message(String)
    /// A binary, encrypted message (`.gpg`/`.pgp`).
    case binaryMessage(Data)
    /// An armored public key.
    case publicKey
    case unknown
}

enum IncomingError: Error, Equatable {
    case tooLarge
}

/// The packet header in binary OpenPGP.
enum PacketHeader {
    /// The tag of the first packet, or `nil` when the first byte is not a packet header.
    static func firstTag(_ data: Data) -> UInt8? {
        guard let first = data.first, first & 0x80 != 0 else { return nil }
        // New format: bit 6 set, the tag in the six lowest bits. Old format: bits 5–2.
        return first & 0x40 != 0 ? first & 0x3F : (first >> 2) & 0x0F
    }
}

enum IncomingFile {
    /// Largest file read in: 50 MB of content; armored it is roughly a third more.
    static let maxBytes = 75 * 1024 * 1024

    private static let publicKeyHeader = "-----BEGIN PGP PUBLIC KEY BLOCK-----"

    /// Tells whether `path` is a copy the system made for the app when a file was opened in it:
    /// a file in an inbox folder inside the app's own container (`home`). The system names the
    /// folders `Inbox` (in Documents) and `<bundle ID>-Inbox` (in tmp). Such a copy is deleted
    /// once it has been read; a file opened in place is never touched.
    static func isInboxCopy(path: String, home: String) -> Bool {
        let root = home.hasSuffix("/") ? home : home + "/"
        guard path.hasPrefix(root) else { return false }
        // The folders above the file, not the file's own name.
        let folders = path.dropFirst(root.count).split(separator: "/").dropLast()
        return folders.contains { $0 == "Inbox" || $0.hasSuffix("-Inbox") }
    }

    /// Decides what the content is from the armor or the packet header. An `.asc` file can be
    /// either. In binary, only a message starting with a session key packet (tag 1 or 3) and a
    /// public key (tag 6) are accepted. The core decides the rest.
    static func classify(_ data: Data) -> IncomingContent {
        switch PacketHeader.firstTag(data) {
        case 1, 3: return .binaryMessage(data)
        case 6: return .publicKey
        default: break
        }
        guard let text = String(data: data, encoding: .utf8) else { return .unknown }
        if let message = Messages.extractArmored(from: text) { return .message(message) }
        if text.contains(publicKeyHeader) { return .publicKey }
        return .unknown
    }
}
