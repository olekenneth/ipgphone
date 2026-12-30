import SwiftUI

/// Shows what an import will do, and stores the keys only when the user taps Import.
struct ImportConfirmSheet: View {
    @EnvironmentObject private var store: KeyStore
    @Environment(\.dismiss) private var dismiss

    let pending: PendingImport
    /// Called with the stored keys after the user has confirmed.
    let onImported: ([StoredKey]) -> Void

    @State private var useAsOwnKey = false
    @State private var error: String?

    var body: some View {
        NavigationStack {
            GroupedList {
                ForEach(pending.previews) { preview in
                    Section { rows(preview) }
                }
                if pending.ownKeyCandidate != nil {
                    Section {
                        Toggle("Use as my key", isOn: $useAsOwnKey)
                    } footer: {
                        Text("The key matches the YubiKey you read. Turn this on only if the key is yours.")
                            .footerFont()
                    }
                }
                Section {
                    if let error { ErrorRow(message: error) }
                    // A form on the Mac draws an empty box for a section without rows.
                    #if os(macOS)
                    Text(verbatim: DeviceText.importNote)
                        .font(.appFootnote)
                        .foregroundStyle(.secondary)
                    #endif
                } footer: {
                    #if os(iOS)
                    Text(verbatim: DeviceText.importNote)
                        .footerFont()
                    #endif
                }
            }
            .navigationTitle("Import key")
            .inlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Import") { confirm() }
                }
            }
        }
        .sheetSize()
    }

    @ViewBuilder private func rows(_ preview: ImportPreview) -> some View {
        if preview.info.userIds.isEmpty {
            Text("No valid user IDs").foregroundStyle(.secondary)
        }
        ForEach(preview.info.userIds, id: \.self) { Text(verbatim: $0) }
        FingerprintText(fingerprint: preview.info.fingerprint)
        switch preview.change {
        case .new:
            Label("New key", systemImage: "plus.circle")
        case .unchanged:
            Label("Already saved, nothing changes", systemImage: "checkmark.circle")
                .foregroundStyle(.secondary)
        case .update(let update):
            Label("Updates a saved key", systemImage: "arrow.triangle.2.circlepath")
            updateRows(update, verified: preview.verified)
        }
        if preview.lacksSavedRevocation {
            warning(title: "This copy does not show that the key is revoked. The key stays revoked.")
        } else if preview.info.revoked {
            warning(title: "The key has been revoked.")
        } else if preview.info.expired {
            warning(title: "The key has expired.")
        }
    }

    @ViewBuilder private func updateRows(_ update: ImportPreview.Update, verified: Bool) -> some View {
        ForEach(update.addsUserIDs, id: \.self) { userID in
            VStack(alignment: .leading, spacing: 2) {
                Text("Adds a user ID").font(.appCaption).foregroundStyle(.secondary)
                Text(verbatim: userID)
            }
        }
        ForEach(update.addsSubkeys, id: \.self) { fingerprint in
            VStack(alignment: .leading, spacing: 2) {
                Text("Adds a subkey").font(.appCaption).foregroundStyle(.secondary)
                FingerprintText(fingerprint: fingerprint)
            }
        }
        if update.changesExpiry { Text("Changes the expiry date") }
        if update.revokes { warning(title: "Revokes the key or a subkey") }
        if update.changesEncryptionKey {
            warning(title: "Messages will be encrypted to a different subkey than before.")
            if verified {
                warning(title: "You have compared the fingerprint of this key. Check with the owner that the change is expected.")
            }
        }
    }

    private func warning(title: LocalizedStringKey) -> some View {
        Label(title, systemImage: "exclamationmark.triangle.fill")
            .foregroundStyle(.orange)
    }

    private func confirm() {
        do {
            let keys = try store.confirmImport(pending, useAsOwnKey: useAsOwnKey)
            Haptics.success()
            dismiss()
            onImported(keys)
        } catch {
            self.error = ErrorText.describe(error)
            Haptics.failure()
        }
    }
}
