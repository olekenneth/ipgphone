import AppKit

/// The clipboard on the Mac. The interface is the same as in the iPhone app.
enum Clipboard {
    /// How long decrypted text stays on the clipboard.
    static let secretLifetime: TimeInterval = 90

    /// The marker from nspasteboard.org that clipboard managers use to leave secrets alone.
    private static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")

    /// The clipboard's change count right after the secret was copied. `nil` when there is none.
    private static var secretChangeCount: Int?
    private static var expiry: DispatchWorkItem?

    /// Copies secret text: on this Mac only (not Universal Clipboard), and with an expiration
    /// time. macOS has no expiry of its own, so the app clears the clipboard when the time is up,
    /// unless something else has been copied in the meantime. Called on the main thread.
    static func copySecret(_ text: String) {
        let board = NSPasteboard.general
        board.prepareForNewContents(with: .currentHostOnly)
        board.setString(text, forType: .string)
        board.setString("", forType: concealedType)
        secretChangeCount = board.changeCount

        expiry?.cancel()
        let work = DispatchWorkItem { clearSecret() }
        expiry = work
        DispatchQueue.main.asyncAfter(deadline: .now() + secretLifetime, execute: work)
    }

    /// Removes the secret text from the clipboard if it is still there. Also called when the app
    /// quits, because the expiry only runs while the app does.
    static func clearSecret() {
        expiry?.cancel()
        expiry = nil
        guard let count = secretChangeCount else { return }
        secretChangeCount = nil
        let board = NSPasteboard.general
        if board.changeCount == count { board.clearContents() }
    }

    /// Copies text that is not secret (encrypted messages, fingerprints).
    static func copy(_ text: String) {
        let board = NSPasteboard.general
        board.clearContents()
        board.setString(text, forType: .string)
    }
}
