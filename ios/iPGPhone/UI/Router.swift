import SwiftUI
import UniformTypeIdentifiers

enum AppTab: Hashable { case decrypt, encrypt, keys }

/// A message to write in Encrypt: a reply, or an `ipgphone://encrypt` URL.
struct ReplyRequest: Equatable {
    let id = UUID()
    /// The recipient's fingerprint, when known from the signature or the URL.
    let recipient: String?
    /// Replies start with empty text. From a URL, the text already there is kept.
    var clearText = true
    /// What a reply starts with: empty, or the decrypted text as a quote.
    var text = ""
}

extension UTType {
    /// ASCII-armored OpenPGP files (`.asc`), declared in Info.plist.
    static let openPGPArmored = UTType(importedAs: "no.pgphone.openpgp-armored")
    /// Binary OpenPGP files (`.gpg`, `.pgp`), declared in Info.plist.
    static let openPGPBinary = UTType(importedAs: "no.pgphone.openpgp-binary")
}

/// State shared by the tabs: which tab is shown, the message to decrypt and files opened
/// in the app from Files, Mail or the share sheet.
final class Router: ObservableObject {
    @Published var tab: AppTab = .decrypt
    /// The encrypted message in the Decrypt tab, as text.
    @Published var encryptedMessage = "" {
        didSet {
            if !encryptedMessage.isEmpty, encryptedFile != nil { encryptedFile = nil }
        }
    }
    /// An encrypted file opened in the app. Used instead of `encryptedMessage`.
    @Published var encryptedFile: EncryptedFile? {
        didSet {
            if encryptedFile != nil, !encryptedMessage.isEmpty { encryptedMessage = "" }
        }
    }
    /// A notice shown in a dialog, for example after a file has been opened.
    @Published var notice: String?
    /// Keys from an opened file, shown in a sheet until the user confirms or cancels.
    @Published var pendingImport: PendingImport?
    /// Set when the user taps "Reply". The Encrypt tab picks it up and clears it.
    @Published var reply: ReplyRequest?

    /// Switches to Encrypt with empty text, or with `quote` ("Reply with quote"). With `signer`
    /// it is selected as recipient, otherwise the recipient list opens.
    func reply(to signer: String?, quote: String = "") {
        reply = ReplyRequest(recipient: signer, text: quote)
        tab = .encrypt
    }

    /// The file types the file picker offers. `.asc` from other apps may have a different type.
    static let openableTypes: [UTType] = [.openPGPArmored, .openPGPBinary, .plainText, .data]

    func open(_ url: URL, store: KeyStore) {
        if url.scheme?.lowercased() == AppURL.scheme {
            handle(AppURL.parse(url), store: store)
            return
        }
        let data: Data
        do {
            data = try Self.read(url)
        } catch {
            notice = Self.describe(error)
            return
        }
        switch IncomingFile.classify(data) {
        case .message(let text):
            encryptedMessage = text
            tab = .decrypt
        case .binaryMessage(let binary):
            encryptedFile = EncryptedFile(name: url.lastPathComponent, data: binary)
            tab = .decrypt
        case .publicKey:
            do {
                pendingImport = try store.previewImport(data)
                tab = .keys
            } catch {
                notice = ErrorText.describe(error)
            }
        case .unknown:
            notice = localized(
                "The file contains neither an encrypted message nor a public key.")
        }
    }

    /// `ipgphone://` URLs only open the right tab. They never start a card session.
    private func handle(_ action: AppURL?, store: KeyStore) {
        switch action {
        case .decrypt:
            tab = .decrypt
        case .encrypt(let recipient):
            if let recipient, store.key(fingerprint: recipient) == nil {
                notice = localized(
                    "No stored key has the fingerprint %@.", Fingerprint.grouped(recipient))
                tab = .encrypt
                return
            }
            if let recipient {
                reply = ReplyRequest(recipient: recipient, clearText: false)
            }
            tab = .encrypt
        case nil:
            notice = localized("The address is not an iPGPhone address the app knows.")
        }
    }

    /// Reads a file the app was given access to. Copies iOS put in the app's inbox are deleted.
    static func read(_ url: URL, maxBytes: Int = IncomingFile.maxBytes) throws -> Data {
        let scoped = url.startAccessingSecurityScopedResource()
        defer {
            if scoped { url.stopAccessingSecurityScopedResource() }
            removeInboxCopy(url)
        }
        let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
        guard size <= maxBytes else { throw IncomingError.tooLarge }
        return try Data(contentsOf: url)
    }

    static func describe(_ error: Error) -> String {
        if error is IncomingError {
            return localized("The file is larger than the 50 MB limit.")
        }
        if error is CoreError { return ErrorText.describe(error) }
        return localized("The file could not be read.")
    }

    /// Deletes only the copies the system put in the app's own container. Files opened in place
    /// are left untouched.
    private static func removeInboxCopy(_ url: URL) {
        let home = URL(fileURLWithPath: NSHomeDirectory()).resolvingSymlinksInPath().path
        let path = url.resolvingSymlinksInPath().path
        guard IncomingFile.isInboxCopy(path: path, home: home) else { return }
        try? FileManager.default.removeItem(at: url)
    }
}
