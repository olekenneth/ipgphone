import Foundation

/// Where the app stores keys and settings. Everything that reads or writes them (the app, the
/// shortcuts and the share extension) goes through this single point.
///
/// On iOS, keys and settings live in the App Group, so the share extension sees them. If the
/// group does not exist (a signing error), the app's own directory is used. The Mac app has no
/// share extension and no App Group, and always uses its own sandbox container.
enum AppLocation {
    static let appGroup = "group.no.pgphone.PGPhone"

    private static var groupContainer: URL? {
        #if os(iOS)
        return FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
        #else
        // macOS returns a URL for any group name, also one the app has no entitlement for, so it
        // is not asked. Linux (the tests) has no App Group.
        return nil
        #endif
    }

    /// Where keys lived before the App Group: Application Support/Keys in the app container.
    static func legacyKeysDirectory() throws -> URL {
        let base = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil,
            create: true)
        return base.appendingPathComponent("Keys", isDirectory: true)
    }

    #if DEBUG
    /// Separate store for screenshots in the simulator (`ScreenshotDemo`). Not in release builds,
    /// so the App Store app can never switch key stores.
    static var overrideDirectory: URL?
    static var overrideDefaults: UserDefaults?
    #endif

    /// The directory with public keys.
    static func keysDirectory() throws -> URL {
        #if DEBUG
        if let overrideDirectory { return overrideDirectory }
        #endif
        guard let group = groupContainer else { return try legacyKeysDirectory() }
        return group.appendingPathComponent("Keys", isDirectory: true)
    }

    /// The settings in `Preferences`.
    static var defaults: UserDefaults {
        #if DEBUG
        if let overrideDefaults { return overrideDefaults }
        #endif
        return groupContainer != nil
            ? (UserDefaults(suiteName: appGroup) ?? .standard) : .standard
    }

    /// Moves keys and settings from the app's own container to the App Group, once. Called by
    /// the app at launch. Does nothing when the group does not exist.
    static func migrateToAppGroup() {
        guard groupContainer != nil, let target = try? keysDirectory(),
            let legacy = try? legacyKeysDirectory()
        else { return }
        migrateFiles(from: legacy, to: target)
        migrateDefaults(from: .standard, to: defaults)
    }

    /// Moves the files that do not already exist in the target, and deletes the old directory when
    /// it is empty. Files that cannot be moved stay until next time.
    static func migrateFiles(from legacy: URL, to target: URL) {
        let files = FileManager.default
        guard legacy.standardizedFileURL != target.standardizedFileURL,
            let names = try? files.contentsOfDirectory(atPath: legacy.path), !names.isEmpty
        else { return }
        try? files.createDirectory(at: target, withIntermediateDirectories: true)
        for name in names {
            let source = legacy.appendingPathComponent(name)
            let destination = target.appendingPathComponent(name)
            if files.fileExists(atPath: destination.path) {
                try? files.removeItem(at: source)
            } else {
                try? files.moveItem(at: source, to: destination)
            }
        }
        if (try? files.contentsOfDirectory(atPath: legacy.path))?.isEmpty ?? false {
            try? files.removeItem(at: legacy)
        }
    }

    private static let migratedKey = "migratedToAppGroup"

    /// Copies the settings to the group's `UserDefaults` once.
    static func migrateDefaults(from old: UserDefaults, to new: UserDefaults) {
        guard old !== new, !new.bool(forKey: migratedKey) else { return }
        for key in Preferences.allKeys {
            if let value = old.object(forKey: key), new.object(forKey: key) == nil {
                new.set(value, forKey: key)
            }
        }
        new.set(true, forKey: migratedKey)
    }
}

/// A stored public key.
struct StoredKey: Identifiable, Equatable {
    let info: CertificateInfo
    /// The user has confirmed that the fingerprint matches (compared or scanned).
    var verified = false

    var id: String { info.fingerprint }

    /// First user ID, or the fingerprint when the key has none.
    var title: String { info.userIds.first ?? Fingerprint.grouped(info.fingerprint) }

    /// The name in the first user ID, without the address: "Kari" for "Kari <kari@example.org>".
    /// The whole title when there is no name.
    var displayName: String {
        guard address != nil, let open = title.lastIndex(of: "<") else { return title }
        let name = title[..<open].trimmingCharacters(in: .whitespaces)
        return name.isEmpty ? title : name
    }

    /// The email address in the first user ID, when `displayName` does not already show it.
    var displayAddress: String? {
        address.flatMap { displayName.contains($0) ? nil : $0 }
    }

    private var address: String? { info.userIds.first.flatMap(KeyFetcher.address(in:)) }

    var canEncrypt: Bool { info.encryptionFingerprint != nil }

    /// Whether the key (primary key or subkey) has this fingerprint.
    func contains(fingerprint: String?) -> Bool {
        guard let fingerprint else { return false }
        return info.fingerprint == fingerprint || info.subkeyFingerprints.contains(fingerprint)
    }
}

enum Fingerprint {
    /// Splits the fingerprint into groups of four characters, as GnuPG shows it.
    static func grouped(_ fingerprint: String) -> String {
        var groups = [Substring]()
        var rest = Substring(fingerprint)
        while !rest.isEmpty {
            groups.append(rest.prefix(4))
            rest = rest.dropFirst(4)
        }
        return groups.joined(separator: " ")
    }

    private static let qrScheme = "OPENPGP4FPR:"

    /// The QR code content for a fingerprint, as OpenKeychain and others create it.
    static func qrPayload(_ fingerprint: String) -> String {
        qrScheme + fingerprint.uppercased()
    }

    /// The fingerprint in a scanned QR code (`OPENPGP4FPR:<fpr>`), or `nil` when the code is
    /// something else. Accepts lower case, spaces and parameters after the fingerprint.
    static func fromQR(_ text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.uppercased().hasPrefix(qrScheme) else { return nil }
        let rest = trimmed.dropFirst(qrScheme.count)
        let value = rest.prefix { $0 != "#" && $0 != "?" }
            .replacingOccurrences(of: " ", with: "").uppercased()
        guard value.count == 40 || value.count == 64,
            value.allSatisfy({ $0.isHexDigit && $0.isASCII })
        else { return nil }
        return value
    }

    /// The stored key a scanned fingerprint belongs to. Only the primary fingerprint counts,
    /// since that is the one shown and shared.
    static func match(_ scanned: String, in keys: [StoredKey]) -> StoredKey? {
        keys.first { $0.info.fingerprint == scanned }
    }
}

/// Public keys as files in one directory, `<fingerprint>.asc`.
///
/// Public keys are not secret, so they are stored as plain files. Validity (expiry,
/// revocation) is re-evaluated every time the list is read. The verified mark is an empty file
/// `<fingerprint>.verified` next to the key, so it survives the key being
/// updated.
struct KeyStorage {
    let directory: URL

    /// The directory the app uses.
    static func standard() throws -> KeyStorage {
        KeyStorage(directory: try AppLocation.keysDirectory())
    }

    private func file(_ fingerprint: String) -> URL {
        directory.appendingPathComponent(fingerprint).appendingPathExtension("asc")
    }

    private func mark(_ fingerprint: String) -> URL {
        directory.appendingPathComponent(fingerprint).appendingPathExtension("verified")
    }

    func isVerified(_ fingerprint: String) -> Bool {
        FileManager.default.fileExists(atPath: mark(fingerprint).path)
    }

    /// Sets or removes the verified mark for a stored key.
    func setVerified(_ fingerprint: String, _ verified: Bool) throws {
        if verified {
            guard FileManager.default.fileExists(atPath: file(fingerprint).path) else {
                throw CocoaError(.fileNoSuchFile)
            }
            try Data().write(to: mark(fingerprint), options: .atomic)
        } else if isVerified(fingerprint) {
            try FileManager.default.removeItem(at: mark(fingerprint))
        }
    }

    /// All stored keys, sorted by name. Files that cannot be read are skipped.
    func load() -> [StoredKey] {
        let files =
            (try? FileManager.default.contentsOfDirectory(
                at: directory, includingPropertiesForKeys: nil)) ?? []
        return
            files
            .filter { $0.pathExtension == "asc" }
            .compactMap { try? Data(contentsOf: $0) }
            .compactMap { try? parseCertificate(data: $0) }
            .map { StoredKey(info: $0, verified: isVerified($0.fingerprint)) }
            .sorted { ($0.title.lowercased(), $0.id) < ($1.title.lowercased(), $1.id) }
    }

    /// Parses and stores a key (armored or binary). A saved copy of the same key is merged with
    /// it, so an old copy can never undo a revocation.
    @discardableResult
    func save(_ data: Data) throws -> StoredKey {
        let info = try parseCertificate(data: data)
        return try store(info)
    }

    /// Parses and stores all keys in the data (a keyring or several blocks).
    @discardableResult
    func saveAll(_ data: Data) throws -> [StoredKey] {
        try parseCertificates(data: data).map(store)
    }

    @discardableResult
    func store(_ incoming: CertificateInfo) throws -> StoredKey {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var info = incoming
        // A saved file that cannot be read is not shown as a key either, and is replaced.
        if let saved = try? Data(contentsOf: file(incoming.fingerprint)),
            let old = try? parseCertificate(data: saved)
        {
            let merged = try mergeCertificates(saved: old.armored, incoming: incoming.armored)
            info = try parseCertificate(data: Data(merged.utf8))
        }
        try Data(info.armored.utf8).write(to: file(info.fingerprint), options: .atomic)
        return StoredKey(info: info, verified: isVerified(info.fingerprint))
    }

    /// Deletes the key and the verified mark.
    func delete(fingerprint: String) throws {
        try FileManager.default.removeItem(at: file(fingerprint))
        try? FileManager.default.removeItem(at: mark(fingerprint))
    }
}
