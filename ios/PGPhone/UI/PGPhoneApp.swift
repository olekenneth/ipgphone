import SwiftUI

@main
struct PGPhoneApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var store = KeyStore()
    @StateObject private var router = Router()
    @Environment(\.scenePhase) private var scenePhase

    init() {
        #if DEBUG
        // App Store screenshots: separate storage with fictional keys, the App Group is untouched.
        if ScreenshotDemo.isActive {
            ScreenshotDemo.prepare()
            return
        }
        #endif
        // Keys and settings are moved once to the App Group so the share extension sees them. Must
        // happen before KeyStore reads them.
        AppLocation.migrateToAppGroup()
        // Temporary files from last time (decrypted attachments) are deleted at launch.
        TemporaryFiles.removeAll()
    }

    var body: some Scene {
        WindowGroup {
            TabView(selection: $router.tab) {
                DecryptView()
                    .tabItem { Label("Decrypt", systemImage: "lock.open") }
                    .tag(AppTab.decrypt)
                EncryptView()
                    .tabItem { Label("Encrypt", systemImage: "lock") }
                    .tag(AppTab.encrypt)
                KeysView()
                    .tabItem { Label("Keys", systemImage: "key") }
                    .tag(AppTab.keys)
            }
            .environmentObject(store)
            .environmentObject(router)
            .onChange(of: scenePhase) { phase in
                switch phase {
                case .active:
                    store.reload()
                    takeIntentMessage()
                // Decrypted files must not linger when the app goes to the background.
                case .background: TemporaryFiles.removeAll()
                default: break
                }
            }
            .sheet(item: $router.pendingImport) { pending in
                ImportConfirmSheet(pending: pending) { _ in }
                    .environmentObject(store)
            }
            // Files opened in the app from Files, Mail or the share sheet.
            .onOpenURL { url in
                router.open(url, store: store)
            }
            // "Decrypt message" from Shortcuts.
            .onReceive(IntentInbox.publisher) { _ in takeIntentMessage() }
            .onAppear {
                takeIntentMessage()
                #if DEBUG
                if ScreenshotDemo.isActive { router.encryptedMessage = ScreenshotDemo.message }
                #endif
            }
            .alert(
                Text(verbatim: router.notice ?? ""),
                isPresented: Binding(
                    get: { router.notice != nil },
                    set: { if !$0 { router.notice = nil } })
            ) {
                Button("OK", role: .cancel) {}
            }
        }
    }
}

extension PGPhoneApp {
    /// Puts a message from Shortcuts into Decrypt. A card session is never started from here.
    fileprivate func takeIntentMessage() {
        guard let message = IntentInbox.take() else { return }
        router.encryptedMessage = message
        router.tab = .decrypt
    }
}

/// Error text in a list, in red with an icon.
struct ErrorRow: View {
    let message: String

    var body: some View {
        Label {
            Text(verbatim: message)
        } icon: {
            Image(systemName: "exclamationmark.triangle.fill")
        }
        .foregroundStyle(.red)
        .font(.callout)
    }
}

/// A fingerprint in groups of four, in a monospaced font.
struct FingerprintText: View {
    let fingerprint: String

    var body: some View {
        Text(verbatim: Fingerprint.grouped(fingerprint))
            .font(.footnote.monospaced())
            .textSelection(.enabled)
    }
}
