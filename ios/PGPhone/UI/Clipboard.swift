import UIKit
import UniformTypeIdentifiers

enum Clipboard {
    /// How long decrypted text stays on the clipboard.
    static let secretLifetime: TimeInterval = 90

    /// Copies secret text: on this device only (not Universal Clipboard), and with an
    /// expiration time.
    static func copySecret(_ text: String) {
        UIPasteboard.general.setItems(
            [[UTType.utf8PlainText.identifier: text]],
            options: [
                .localOnly: true,
                .expirationDate: Date().addingTimeInterval(secretLifetime),
            ])
    }

    /// Copies text that is not secret (encrypted messages, fingerprints).
    static func copy(_ text: String) {
        UIPasteboard.general.string = text
    }
}
