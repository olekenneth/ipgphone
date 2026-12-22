import AppIntents
import Combine
import Foundation

/// "Encrypt text": runs in the background and returns the armored message. Needs no YubiKey.
struct EncryptTextIntent: AppIntent {
    static var title: LocalizedStringResource = "Encrypt text"
    static var description = IntentDescription(
        "Encrypts the text to a stored public key and returns the encrypted message. If “Also encrypt to me” is on in the app, it is also encrypted to your own key.")
    static var openAppWhenRun = false

    @Parameter(title: "Text")
    var text: String

    @Parameter(title: "Recipient")
    var recipient: KeyEntity

    func perform() async throws -> some IntentResult & ReturnsValue<String> {
        guard text.utf8.count <= Attachment.maxBytes else { throw IntentFailure.tooLarge }
        let keys = IntentKeys.load()
        guard let key = keys.first(where: { $0.id == recipient.id }) else {
            throw IntentFailure.keyMissing
        }
        guard key.canEncrypt else { throw IntentFailure.cannotEncrypt }
        let prefs = Preferences()
        let chosen = Recipients.resolve(
            selected: [key.id], keys: keys, encryptToSelf: prefs.encryptToSelf,
            ownKey: prefs.ownKeyFingerprint)
        do {
            let message = try encryptMessage(
                plaintext: Data(text.utf8), recipientCerts: chosen.map(\.info.armored))
            return .result(value: message)
        } catch {
            throw IntentFailure.failed(ErrorText.describe(error))
        }
    }
}

/// "Decrypt message": opens the app with the message in Decrypt. The PIN is entered in the app.
struct DecryptMessageIntent: AppIntent {
    static var title: LocalizedStringResource = "Decrypt message"
    static var description = IntentDescription(
        "Opens iPGPhone with the message in Decrypt. You enter the PIN and hold the YubiKey to the phone in the app.")
    static var openAppWhenRun = true

    @Parameter(title: "Message")
    var message: String

    func perform() async throws -> some IntentResult {
        guard message.utf8.count <= IncomingFile.maxBytes else { throw IntentFailure.tooLarge }
        IntentInbox.deliver(message)
        return .result()
    }
}

/// "Get fingerprint" for a stored key.
struct GetFingerprintIntent: AppIntent {
    static var title: LocalizedStringResource = "Get fingerprint"
    static var description = IntentDescription("Returns the fingerprint of a stored key.")
    static var openAppWhenRun = false

    @Parameter(title: "Key")
    var key: KeyEntity

    func perform() async throws -> some IntentResult & ReturnsValue<String> {
        .result(value: key.id)
    }
}

/// Messages from "Decrypt message" to the app. The shortcut can run before the UI is ready,
/// so the message waits here until the app picks it up.
enum IntentInbox {
    static let notification = Notification.Name("no.pgphone.intent-message")
    private static let lock = NSLock()
    private static var pending: String?

    static func deliver(_ message: String) {
        lock.lock()
        pending = message
        lock.unlock()
        NotificationCenter.default.post(name: notification, object: nil)
    }

    static func take() -> String? {
        lock.lock()
        defer {
            pending = nil
            lock.unlock()
        }
        return pending
    }

    /// Notifies on the main thread.
    static var publisher: AnyPublisher<Notification, Never> {
        NotificationCenter.default.publisher(for: notification)
            .receive(on: DispatchQueue.main)
            .eraseToAnyPublisher()
    }
}
