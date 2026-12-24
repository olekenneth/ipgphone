import AppIntents
import Foundation

/// A stored public key, as Shortcuts shows it.
struct KeyEntity: AppEntity {
    static var typeDisplayRepresentation = TypeDisplayRepresentation(name: "Key")
    static var defaultQuery = KeyEntityQuery()

    /// The primary fingerprint.
    let id: String
    let title: String

    var displayRepresentation: DisplayRepresentation {
        DisplayRepresentation(
            title: "\(title)", subtitle: "\(Fingerprint.grouped(String(id.suffix(16))))")
    }

    init(key: StoredKey) {
        id = key.id
        title = key.title
    }
}

struct KeyEntityQuery: EntityQuery {
    func entities(for identifiers: [String]) async throws -> [KeyEntity] {
        IntentKeys.load().filter { identifiers.contains($0.id) }.map(KeyEntity.init(key:))
    }

    func suggestedEntities() async throws -> [KeyEntity] {
        IntentKeys.load().map(KeyEntity.init(key:))
    }
}

/// The keys the shortcuts see: the same as the app, from the same storage (`AppLocation`).
enum IntentKeys {
    static func load() -> [StoredKey] {
        (try? KeyStorage.standard())?.load() ?? []
    }
}

/// Errors from the shortcuts.
enum IntentFailure: Error, CustomLocalizedStringResourceConvertible {
    case keyMissing
    case cannotEncrypt
    case tooLarge
    case failed(String)

    var localizedStringResource: LocalizedStringResource {
        switch self {
        case .keyMissing:
            return LocalizedStringResource("The key no longer exists in iPGPhone.")
        case .cannotEncrypt:
            return LocalizedStringResource("The key cannot be used for encryption.")
        case .tooLarge:
            return LocalizedStringResource("The text is larger than the 50 MB limit.")
        case .failed(let message):
            return "\(message)"
        }
    }
}
