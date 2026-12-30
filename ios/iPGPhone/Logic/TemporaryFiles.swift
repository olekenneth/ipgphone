import Foundation

/// Temporary files: decrypted attachments, and encrypted files and messages to be shared.
///
/// The files live in the app's `tmp` with full file protection, each in its own folder so the
/// name from the message can be used as is. All of it is deleted on backgrounding and at launch.
enum TemporaryFiles {
    static var root: URL {
        FileManager.default.temporaryDirectory.appendingPathComponent(
            "PGPhoneFiles", isDirectory: true)
    }

    /// Writes `data` to a new file named `name` and returns its URL.
    static func write(_ data: Data, name: String, root: URL = TemporaryFiles.root) throws -> URL {
        let folder = root.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let file = folder.appendingPathComponent(safeName(name))
        #if os(iOS)
        try data.write(to: file, options: [.atomic, .completeFileProtection])
        #else
        try data.write(to: file, options: .atomic)
        #endif
        return file
    }

    /// Deletes all temporary files.
    static func removeAll(root: URL = TemporaryFiles.root) {
        try? FileManager.default.removeItem(at: root)
    }

    /// The name without paths or control characters. The core has already sanitised names from
    /// messages; this also covers names from the file picker.
    static func safeName(_ name: String) -> String {
        let last = name.split(whereSeparator: { $0 == "/" || $0 == "\\" }).last.map(String.init) ?? ""
        let clean = String(last.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) })
            .trimmingCharacters(in: .whitespaces)
        if clean.isEmpty || clean == "." || clean == ".." { return localized("File") }
        return clean
    }

    /// Name of an encrypted file: `<name>.gpg`.
    static func encryptedName(for name: String) -> String {
        safeName(name) + ".gpg"
    }

    /// Name of an armored text message shared as a file: "Message.asc".
    static var messageName: String {
        localized("Message") + ".asc"
    }

    /// The types an armored message can be sent as in Messages, in order of preference: the app's
    /// own type for `.asc`, otherwise plain text (which everyone accepts).
    static let messageTypes = ["no.pgphone.openpgp-armored", "public.plain-text"]

    /// Writes an armored message to an `.asc` file that can be shared. The content is the text
    /// unchanged, so the recipient can open the file in the app or pass it to `gpg`.
    static func writeMessage(_ armored: String, root: URL = TemporaryFiles.root) throws -> URL {
        try write(Data(armored.utf8), name: messageName, root: root)
    }

    /// Name for a file without a name in the message: the name of the encrypted file without
    /// `.gpg`/`.pgp`, otherwise "Decrypted".
    static func decryptedName(fromMessage fileName: String?, sourceName: String?) -> String {
        if let fileName, !fileName.isEmpty { return safeName(fileName) }
        if let sourceName {
            let lower = sourceName.lowercased()
            for ext in [".gpg", ".pgp", ".asc"] where lower.hasSuffix(ext) && lower.count > ext.count {
                return safeName(String(sourceName.dropLast(ext.count)))
            }
        }
        return localized("Decrypted")
    }
}

/// An attachment to be encrypted.
struct Attachment: Equatable, Identifiable {
    let id = UUID()
    let name: String
    let data: Data

    /// Largest attachment the core accepts (50 MB).
    static let maxBytes = 50 * 1024 * 1024

    /// Compared by identity, so a change in the list does not compare megabytes of content.
    static func == (a: Attachment, b: Attachment) -> Bool { a.id == b.id }

    /// `name`, or "name 2.jpg" when an attachment already has it. Images from the photo library
    /// come without names of their own.
    static func uniqueName(_ name: String, among attachments: [Attachment]) -> String {
        let taken = Set(attachments.map { $0.name.lowercased() })
        guard taken.contains(name.lowercased()) else { return name }
        let ext = ContentSniffer.pathExtension(name)
        let base = ext.map { String(name.dropLast($0.count + 1)) } ?? name
        // The extension as it was written, not in lower case.
        let suffix = ext == nil ? "" : String(name.dropFirst(base.count))
        var number = 2
        while taken.contains("\(base) \(number)\(suffix)".lowercased()) { number += 1 }
        return "\(base) \(number)\(suffix)"
    }
}

/// An encrypted file opened in the app (binary `.gpg`/`.pgp` or armored `.asc`).
struct EncryptedFile: Equatable {
    let name: String
    let data: Data
}
