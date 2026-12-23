import Foundation

/// URLs with the `ipgphone://` scheme. They only open the right tab; text never comes from
/// the URL, but from the clipboard via the Paste button in the app.
enum AppURL: Equatable {
    /// `ipgphone://decrypt`: opens Decrypt.
    case decrypt
    /// `ipgphone://encrypt` or `ipgphone://encrypt?to=<fingerprint>`: opens Encrypt, with the
    /// recipient selected when the fingerprint belongs to a stored key.
    case encrypt(recipient: String?)

    static let scheme = "ipgphone"

    /// Parses the URL. `nil` when it is not one of ours, or when the fingerprint is invalid.
    static func parse(_ url: URL) -> AppURL? {
        guard url.scheme?.lowercased() == scheme,
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        else { return nil }
        // "ipgphone://decrypt" has the action as host, "ipgphone:decrypt" as path.
        let action = (components.host ?? components.path)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/")).lowercased()
        switch action {
        case "decrypt":
            return .decrypt
        case "encrypt":
            guard let to = components.queryItems?.first(where: { $0.name == "to" })?.value else {
                return .encrypt(recipient: nil)
            }
            let fingerprint = to.replacingOccurrences(of: " ", with: "").uppercased()
            guard fingerprint.count == 40 || fingerprint.count == 64,
                fingerprint.allSatisfy({ $0.isHexDigit && $0.isASCII })
            else { return nil }
            return .encrypt(recipient: fingerprint)
        default:
            return nil
        }
    }
}

/// What to do when an `ipgphone://encrypt?to=` URL names a recipient. Any web page or app can open
/// such a URL, so it must not change who can read a message the user has already started on.
enum RecipientRequest: Equatable {
    /// Nothing has been written: the recipient is selected.
    case select
    /// There is a draft: the user is asked before the recipient is added.
    case ask
    /// There is a draft, and the recipient is already selected.
    case nothing

    static func decide(recipient: String, selected: Set<String>, hasDraft: Bool)
        -> RecipientRequest
    {
        guard hasDraft else { return .select }
        return selected.contains(recipient) ? .nothing : .ask
    }
}
