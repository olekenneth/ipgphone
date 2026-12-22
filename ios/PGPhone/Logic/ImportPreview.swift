import Foundation

/// What importing one key would do to the saved keys. Made before anything is stored, so the
/// user sees it and confirms first.
struct ImportPreview: Identifiable, Equatable {
    /// What an update does to a key that is already saved.
    struct Update: Equatable {
        /// Fingerprints of the subkeys that are added.
        var addsSubkeys: [String] = []
        var addsUserIDs: [String] = []
        /// Messages will be encrypted to a different key than before.
        var changesEncryptionKey = false
        /// The key, or one of its subkeys, becomes revoked.
        var revokes = false
        var changesExpiry = false
    }

    enum Change: Equatable {
        case new
        /// Already saved, with everything the incoming copy has.
        case unchanged
        case update(Update)
    }

    /// The key as it will be stored: merged with the saved copy when there is one.
    let info: CertificateInfo
    let change: Change
    /// The saved key is marked as compared. The mark stays.
    let verified: Bool
    /// The saved key is revoked, but the incoming copy does not say so. It stays revoked.
    let lacksSavedRevocation: Bool

    var id: String { info.fingerprint }

    /// The first user ID, or the fingerprint when the key has none.
    var title: String { info.userIds.first ?? Fingerprint.grouped(info.fingerprint) }

    /// Compares the incoming keys with the saved ones. Several copies of the same key in the
    /// data become one entry.
    static func make(incoming: [CertificateInfo], saved: [StoredKey]) throws -> [ImportPreview] {
        var order = [String]()
        var byID = [String: CertificateInfo]()
        for info in incoming {
            if let earlier = byID[info.fingerprint] {
                byID[info.fingerprint] = try merged(earlier, info)
            } else {
                order.append(info.fingerprint)
                byID[info.fingerprint] = info
            }
        }
        return try order.compactMap { byID[$0] }.map { info in
            guard let old = saved.first(where: { $0.id == info.fingerprint }) else {
                return ImportPreview(
                    info: info, change: .new, verified: false, lacksSavedRevocation: false)
            }
            let result = try merged(old.info, info)
            return ImportPreview(
                info: result, change: try change(from: old.info, to: result),
                verified: old.verified,
                lacksSavedRevocation: old.info.revoked && !info.revoked)
        }
    }

    private static func merged(_ a: CertificateInfo, _ b: CertificateInfo) throws -> CertificateInfo {
        try parseCertificate(
            data: Data(try mergeCertificates(saved: a.armored, incoming: b.armored).utf8))
    }

    private static func change(from old: CertificateInfo, to new: CertificateInfo) throws -> Change {
        // The saved copy may have signatures the merge drops, so it is normalised the same way.
        if try mergeCertificates(saved: old.armored, incoming: old.armored) == new.armored {
            return .unchanged
        }
        let revokedBefore = Set(old.subkeys.filter(\.revoked).map(\.fingerprint))
        let revokedAfter = Set(new.subkeys.filter(\.revoked).map(\.fingerprint))
        return .update(
            Update(
                addsSubkeys: new.subkeyFingerprints.filter { !old.subkeyFingerprints.contains($0) },
                addsUserIDs: new.userIds.filter { !old.userIds.contains($0) },
                changesEncryptionKey: new.encryptionFingerprint != nil
                    && new.encryptionFingerprint != old.encryptionFingerprint,
                revokes: (new.revoked && !old.revoked) || !revokedAfter.isSubset(of: revokedBefore),
                changesExpiry: new.expires != old.expires))
    }
}

/// Keys that have been read but not stored yet, waiting for the user to confirm.
struct PendingImport: Identifiable, Equatable {
    let id = UUID()
    let previews: [ImportPreview]
    /// The key that belongs to the card read last, when the user has no own key yet. The user
    /// can choose it as the own key while importing; it never happens by itself.
    let ownKeyCandidate: String?

    init(
        incoming: [CertificateInfo], saved: [StoredKey], ownKey: String? = nil,
        cardDecryptionFingerprint: String? = nil
    ) throws {
        previews = try ImportPreview.make(incoming: incoming, saved: saved)
        let hasOwnKey = saved.contains { $0.id == ownKey }
        let matches = previews.filter {
            StoredKey(info: $0.info).contains(fingerprint: cardDecryptionFingerprint)
        }
        let othersMatch = saved.contains { key in
            key.contains(fingerprint: cardDecryptionFingerprint)
                && !matches.contains { $0.id == key.id }
        }
        // As in `OwnKey.automatic`: with more than one match, none is offered.
        ownKeyCandidate =
            !hasOwnKey && !othersMatch && matches.count == 1 ? matches[0].id : nil
    }

    /// True when importing would not change anything.
    var isUnchanged: Bool { previews.allSatisfy { $0.change == .unchanged } }
}
