import SwiftUI
import UIKit

enum Haptics {
    static func success() {
        UINotificationFeedbackGenerator().notificationOccurred(.success)
    }

    static func failure() {
        UINotificationFeedbackGenerator().notificationOccurred(.error)
    }
}

/// The sheet where the PIN is entered before a card session (decryption or signing).
///
/// The sheet sends the PIN only when the user taps, and never retries on its own. With one
/// attempt left, the user must confirm before `action` is called with `allowLastAttempt`.
struct PinSheet: View {
    @EnvironmentObject private var store: KeyStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    let title: LocalizedStringKey
    let actionTitle: LocalizedStringKey
    /// The key the card should use.
    let key: StoredKey?
    let keyFingerprint: String
    /// Runs the card session. Throws `CardError.lastAttempt` when the user must confirm.
    let action: @MainActor (_ pin: Data, _ allowLastAttempt: Bool) async throws -> Void

    @State private var pin = ""
    @State private var working = false
    @State private var error: String?
    @State private var confirmLastAttempt = false
    @FocusState private var pinFocused: Bool

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    if let key {
                        Text(verbatim: key.title)
                    }
                    FingerprintText(fingerprint: keyFingerprint)
                } header: {
                    Text("Key on the YubiKey")
                }

                Section {
                    SecureField("PIN", text: $pin)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .focused($pinFocused)
                        .submitLabel(.go)
                        .onSubmit { start(allowLastAttempt: false) }
                    Button {
                        start(allowLastAttempt: false)
                    } label: {
                        if working {
                            Label("Waiting for YubiKey…", systemImage: "wave.3.right.circle")
                        } else {
                            Label(actionTitle, systemImage: "key.radiowaves.forward")
                        }
                    }
                    .disabled(working || pin.utf8.count < 6)
                } header: {
                    Text("YubiKey PIN")
                } footer: {
                    if let retries = store.card?.info.pwStatus.pw1Retries {
                        Text("PIN attempts left at the last reading: \(Int(retries)). The PIN is sent only once and is not stored.")
                    } else {
                        Text("The PIN is sent only once and is not stored. Enter it before you hold the YubiKey against the phone.")
                    }
                }

                if let error {
                    Section { ErrorRow(message: error) }
                }
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .disabled(working)
                }
            }
            .confirmationDialog(
                "Only one PIN attempt is left",
                isPresented: $confirmLastAttempt,
                titleVisibility: .visible
            ) {
                Button("Use the last attempt", role: .destructive) {
                    start(allowLastAttempt: true)
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("If the PIN is wrong, it will be blocked and must be unblocked with the reset code or the admin PIN.")
            }
            .onChange(of: scenePhase) { phase in
                // The PIN must not linger when the app goes to the background.
                if phase == .background, !working { pin = "" }
            }
            .task {
                // Focus is set after the sheet has settled, otherwise it is ignored.
                try? await Task.sleep(nanoseconds: 350_000_000)
                pinFocused = true
            }
        }
        .interactiveDismissDisabled(working)
    }

    private func start(allowLastAttempt: Bool) {
        guard !working, pin.utf8.count >= 6 else { return }
        pinFocused = false
        error = nil
        working = true
        Task { @MainActor in
            var pinData = Data(pin.utf8)
            defer {
                // The app's own copy is zeroed. The Swift string in the field cannot be zeroed.
                pinData.resetBytes(in: pinData.startIndex..<pinData.endIndex)
                working = false
            }
            do {
                try await action(pinData, allowLastAttempt)
                pin = ""
                // The PIN was correct, so the counter is back at its full value. It is read again
                // the next time the card is read.
                store.card = nil
                Haptics.success()
                dismiss()
            } catch CardError.lastAttempt {
                confirmLastAttempt = true
            } catch {
                // The PIN must not linger after an error. Only on the last attempt (above) is it
                // kept, because the user confirms and sends the same PIN.
                pin = ""
                if error is CardError {
                    // The counter may have changed. Hide it until the card has been read again.
                    store.card = nil
                }
                if let message = CardConnection.message(for: error) {
                    self.error = message
                    Haptics.failure()
                }
            }
        }
    }
}
