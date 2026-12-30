import Foundation

/// Settings remembered between sessions. Only fingerprints and toggles are stored, never text/PIN.
struct Preferences {
    let defaults: UserDefaults

    init(defaults: UserDefaults = AppLocation.defaults) {
        self.defaults = defaults
    }

    private enum Key {
        static let ownKey = "ownKeyFingerprint"
        static let encryptToSelf = "encryptToSelf"
        static let recentRecipients = "recentRecipients"
        static let selectedRecipients = "selectedRecipients"
        static let signMessages = "signMessages"
        static let cardKeys = "cardKeyFingerprints"
    }

    /// All keys the settings are stored under, for moving to the App Group.
    static let allKeys = [
        Key.ownKey, Key.encryptToSelf, Key.recentRecipients, Key.selectedRecipients,
        Key.signMessages, Key.cardKeys,
    ]

    /// How many recently used recipients are remembered.
    static let recentLimit = 20

    /// Primary fingerprint of the user's own key: the one last linked to the card, or the one
    /// the user has chosen.
    var ownKeyFingerprint: String? {
        get { defaults.string(forKey: Key.ownKey) }
        nonmutating set { defaults.set(newValue, forKey: Key.ownKey) }
    }

    /// Fingerprints of the decryption keys seen on the user's YubiKey (see `OwnKeys.card`).
    var cardKeyFingerprints: Set<String> {
        get { Set(defaults.stringArray(forKey: Key.cardKeys) ?? []) }
        nonmutating set { defaults.set(newValue.sorted(), forKey: Key.cardKeys) }
    }

    /// Remembers a decryption key seen on the card. An empty slot has no fingerprint.
    func noteCardKey(_ fingerprint: String?) {
        guard let fingerprint, !fingerprint.isEmpty else { return }
        var known = cardKeyFingerprints
        if known.insert(fingerprint).inserted { cardKeyFingerprints = known }
    }

    /// Forgets the card keys that are in a certificate being deleted.
    func forgetCardKeys(in fingerprints: [String]) {
        let known = cardKeyFingerprints
        let left = known.subtracting(fingerprints)
        if left != known { cardKeyFingerprints = left }
    }

    /// "Also encrypt to me". On by default, so the user can read what they have sent.
    var encryptToSelf: Bool {
        get { defaults.object(forKey: Key.encryptToSelf) as? Bool ?? true }
        nonmutating set { defaults.set(newValue, forKey: Key.encryptToSelf) }
    }

    /// "Sign" in Encrypt. Off by default.
    var signMessages: Bool {
        get { defaults.bool(forKey: Key.signMessages) }
        nonmutating set { defaults.set(newValue, forKey: Key.signMessages) }
    }

    /// Fingerprints of recipients last encrypted to, newest first.
    var recentRecipients: [String] {
        get { defaults.stringArray(forKey: Key.recentRecipients) ?? [] }
        nonmutating set {
            defaults.set(Array(newValue.prefix(Self.recentLimit)), forKey: Key.recentRecipients)
        }
    }

    /// The recipients selected in Encrypt.
    var selectedRecipients: Set<String> {
        get { Set(defaults.stringArray(forKey: Key.selectedRecipients) ?? []) }
        nonmutating set { defaults.set(newValue.sorted(), forKey: Key.selectedRecipients) }
    }

    /// Moves the recipients to the top of the recently used list.
    func noteUsed(_ fingerprints: [String]) {
        var recent = recentRecipients.filter { !fingerprints.contains($0) }
        recent.insert(contentsOf: fingerprints, at: 0)
        recentRecipients = recent
    }
}

/// Selection and sorting of recipients in Encrypt.
enum Recipients {
    /// The keys in the order the recipient list shows them: recently used on top (newest first),
    /// then the rest in stored order (alphabetical). The search matches user IDs and
    /// fingerprints, ignoring case and spaces in the fingerprint.
    static func ordered(_ keys: [StoredKey], recent: [String], query: String = "") -> [StoredKey] {
        let rank = Dictionary(
            recent.enumerated().map { ($1, $0) }, uniquingKeysWith: { first, _ in first })
        let matching = keys.filter { matches($0, query: query) }
        return matching.enumerated()
            .sorted { a, b in
                let ra = rank[a.element.id] ?? Int.max
                let rb = rank[b.element.id] ?? Int.max
                return ra != rb ? ra < rb : a.offset < b.offset
            }
            .map(\.element)
    }

    static func matches(_ key: StoredKey, query: String) -> Bool {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return true }
        if key.info.userIds.contains(where: { $0.localizedCaseInsensitiveContains(trimmed) }) {
            return true
        }
        var hex = trimmed.replacingOccurrences(of: " ", with: "").uppercased()
        if hex.hasPrefix("0X") { hex.removeFirst(2) }
        guard hex.count >= 4, hex.allSatisfy({ $0.isHexDigit }) else { return false }
        return key.info.fingerprint.contains(hex)
            || key.info.subkeyFingerprints.contains { $0.contains(hex) }
    }

    /// The email addresses in the first user ID of each recipient, without duplicates. Keys
    /// without an address are skipped.
    static func mailAddresses(_ keys: [StoredKey]) -> [String] {
        var seen = Set<String>()
        return keys.compactMap { key in
            guard let first = key.info.userIds.first,
                let address = KeyFetcher.address(in: first),
                seen.insert(address.lowercased()).inserted
            else { return nil }
            return address
        }
    }

    /// The keys to actually encrypt to: the selected ones that exist and are usable, plus your own
    /// key when "Also encrypt to me" is on. Your own key is not included twice.
    static func resolve(
        selected: Set<String>, keys: [StoredKey], encryptToSelf: Bool, ownKey: String?
    ) -> [StoredKey] {
        var chosen = keys.filter { selected.contains($0.id) && $0.canEncrypt }
        if encryptToSelf, let ownKey, !selected.contains(ownKey),
            let own = keys.first(where: { $0.id == ownKey }), own.canEncrypt
        {
            chosen.append(own)
        }
        return chosen
    }
}

/// When the user's own key is set automatically from the card that is read.
enum OwnKey {
    /// The fingerprint that becomes the user's own key, or `nil` when nothing should change.
    ///
    /// Only when no own key is chosen (or the chosen one has been deleted), and only when exactly
    /// one saved key contains the card's decryption key. An imported key can contain someone
    /// else's public subkeys; if it could replace the own key, "Also encrypt to me" would go to
    /// the encryption key chosen by whoever made it. Switching is done by hand under Keys.
    static func automatic(
        current: String?, cardDecryptionFingerprint: String?, keys: [StoredKey]
    ) -> String? {
        if let current, keys.contains(where: { $0.id == current }) { return nil }
        guard let fingerprint = cardDecryptionFingerprint else { return nil }
        let matches = keys.filter { $0.contains(fingerprint: fingerprint) }
        return matches.count == 1 ? matches[0].id : nil
    }
}
