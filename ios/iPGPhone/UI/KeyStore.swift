import Foundation
import SwiftUI

/// The app's key state: the stored public keys, the last card read and the own key.
final class KeyStore: ObservableObject {
    @Published private(set) var keys: [StoredKey] = []
    /// The card read most recently. Kept in memory only.
    @Published var card: CardSnapshot? {
        didSet {
            rememberOwnKey()
            prefs.noteCardKey(card?.info.decryptionFingerprint)
        }
    }
    /// The fingerprint of the user's own key (see `Preferences.ownKeyFingerprint`).
    @Published private(set) var ownKeyFingerprint: String?

    /// The keys whose private keys are in the Secure Enclave on this device.
    @Published private(set) var deviceRecords: [DeviceKeyRecord] = []

    let prefs: Preferences
    private let storage: KeyStorage?
    /// The Secure Enclave on this device.
    let deviceKeys = DeviceKeys(backend: SecureEnclaveBackend())

    init(prefs: Preferences = Preferences()) {
        self.prefs = prefs
        storage = try? KeyStorage.standard()
        ownKeyFingerprint = prefs.ownKeyFingerprint
        // Public keys missing from the list (the app was reinstalled) are added back.
        if let storage { deviceKeys.restoreMissing(into: storage) }
        reload()
    }

    /// Reloads the list, so expiry is evaluated against the current time.
    func reload() {
        keys = storage?.load() ?? []
        deviceRecords = deviceKeys.records()
    }

    /// Whether the private keys of this key are in the Secure Enclave here.
    func isDeviceKey(_ key: StoredKey?) -> Bool {
        guard let key else { return false }
        return deviceRecords.contains { $0.fingerprint == key.id }
    }

    /// The keys with those on this device first, so a message to several of your keys
    /// opens without a YubiKey when possible, then the own key and the key of the card read
    /// last, and other people's keys at the end.
    var keysForDecryption: [StoredKey] {
        let cardKey = card.flatMap { key(for: $0.info)?.id }
        return DeviceKeys.preferred(
            keys, records: deviceRecords, mine: [ownKeyFingerprint, cardKey].compactMap { $0 })
    }

    /// The keys that count as the user's own when a message is decrypted.
    var ownKeys: OwnKeys {
        OwnKeys(
            device: Set(deviceRecords.map(\.fingerprint)), ownKey: ownKeyFingerprint,
            card: prefs.cardKeyFingerprints)
    }

    /// Remembers a key the card has just decrypted with as the user's own.
    func noteCardKey(_ fingerprint: String) {
        prefs.noteCardKey(fingerprint)
    }

    /// Creates a new key in the Secure Enclave and stores the public key. Becomes the own key
    /// when none is selected yet. `reason` is shown in the Face ID prompt.
    @MainActor
    func createDeviceKey(userID: String, reason: String) async throws -> StoredKey {
        guard let storage else { throw CocoaError(.fileWriteUnknown) }
        let deviceKeys = deviceKeys
        // The Secure Enclave waits for Face ID or passcode, so this runs off the main thread.
        let record = try await Task.detached(priority: .userInitiated) {
            try deviceKeys.create(userID: userID, reason: reason)
        }.value
        let key: StoredKey
        do {
            key = try storage.save(Data(record.armored.utf8))
        } catch {
            try? deviceKeys.delete(fingerprint: record.fingerprint)
            throw error
        }
        try? storage.setVerified(key.id, true)  // own key, created here
        reload()
        if ownKey == nil { setOwnKey(key.id) }
        return keys.first { $0.id == key.id } ?? key
    }

    /// Reads the keys in the data, armored or binary, without storing anything. The user
    /// confirms the result in `ImportConfirmSheet`.
    func previewImport(_ data: Data) throws -> PendingImport {
        try previewImport(try parseCertificates(data: data))
    }

    func previewImport(_ incoming: [CertificateInfo]) throws -> PendingImport {
        try PendingImport(
            incoming: incoming, saved: keys, ownKey: ownKeyFingerprint,
            cardDecryptionFingerprint: card?.info.decryptionFingerprint)
    }

    /// Stores the keys the user has confirmed. The own key changes only when `useAsOwnKey` is
    /// set, which the user chooses in the sheet.
    @discardableResult
    func confirmImport(_ pending: PendingImport, useAsOwnKey: Bool = false) throws -> [StoredKey] {
        guard let storage else { throw CocoaError(.fileWriteUnknown) }
        defer { reload() }
        let imported = try pending.previews.map { try storage.store($0.info) }
        if useAsOwnKey, let own = pending.ownKeyCandidate { setOwnKey(own) }
        return imported
    }

    /// Deletes the key. For a key in the Secure Enclave the private keys are deleted too, which
    /// cannot be undone. If the private keys are not deleted, the public key is kept as well.
    func delete(_ key: StoredKey) {
        if isDeviceKey(key) {
            do {
                try deviceKeys.delete(fingerprint: key.id)
            } catch {
                reload()
                return
            }
        }
        try? storage?.delete(fingerprint: key.id)
        prefs.forgetCardKeys(in: [key.info.fingerprint] + key.info.subkeyFingerprints)
        if ownKeyFingerprint == key.id { setOwnKey(nil) }
        reload()
    }

    func setVerified(_ key: StoredKey, _ verified: Bool) {
        try? storage?.setVerified(key.id, verified)
        reload()
    }

    /// The own key chosen by hand under Keys, or removed.
    func setOwnKey(_ fingerprint: String?) {
        prefs.ownKeyFingerprint = fingerprint
        ownKeyFingerprint = fingerprint
    }

    var ownKey: StoredKey? {
        keys.first { $0.id == ownKeyFingerprint }
    }

    /// The stored key that belongs to the card's decryption slot.
    func key(for card: CardInfo) -> StoredKey? {
        keys.first { $0.contains(fingerprint: card.decryptionFingerprint) }
    }

    func key(fingerprint: String) -> StoredKey? {
        keys.first { $0.contains(fingerprint: fingerprint) }
    }

    /// The key belonging to the card read most recently becomes the user's own when none is
    /// chosen and the card matches exactly one saved key (see `OwnKey.automatic`).
    private func rememberOwnKey() {
        guard let card,
            let id = OwnKey.automatic(
                current: ownKeyFingerprint,
                cardDecryptionFingerprint: card.info.decryptionFingerprint, keys: keys)
        else { return }
        setOwnKey(id)
    }
}
