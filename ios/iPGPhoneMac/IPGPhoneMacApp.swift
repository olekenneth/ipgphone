import AppKit
import SwiftUI

/// The Mac app. It shows the same three views as the iPhone app (`iPGPhone/UI`), in one window.
@main
struct IPGPhoneMacApp: App {
    @NSApplicationDelegateAdaptor(MacAppDelegate.self) private var appDelegate
    @StateObject private var store = KeyStore()
    @StateObject private var router = Router()

    init() {
        // Temporary files from last time (decrypted attachments) are deleted at launch.
        TemporaryFiles.removeAll()
    }

    var body: some Scene {
        Window(Text(verbatim: "iPGPhone"), id: "main") {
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
            .formStyle(.grouped)
            .font(.appBody)
            .controlSize(.large)
            .frame(minWidth: 620, idealWidth: 860, minHeight: 600, idealHeight: 780)
            .environmentObject(store)
            .environmentObject(router)
            // Expiry is evaluated against the current time when the user comes back to the app.
            .onReceive(
                NotificationCenter.default.publisher(
                    for: NSApplication.didBecomeActiveNotification)
            ) { _ in
                store.reload()
            }
            .sheet(item: $router.pendingImport) { pending in
                ImportConfirmSheet(pending: pending) { _ in }
                    .environmentObject(store)
            }
            // Files opened from Finder or Mail, and `ipgphone://` links.
            .onOpenURL { url in
                router.open(url, store: store)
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
        .defaultSize(width: 860, height: 780)
        .commands {
            // The app has one window and no documents of its own, so "New" becomes "Open".
            CommandGroup(replacing: .newItem) {
                Button("Open file") {
                    if let url = MacFiles.chooseFile() { router.open(url, store: store) }
                }
                .keyboardShortcut("o")
            }
            CommandGroup(before: .toolbar) {
                Button("Decrypt") { router.tab = .decrypt }.keyboardShortcut("1")
                Button("Encrypt") { router.tab = .encrypt }.keyboardShortcut("2")
                Button("Keys") { router.tab = .keys }.keyboardShortcut("3")
                Divider()
            }
        }
    }
}

/// The parts of the app's life cycle SwiftUI has no API for.
final class MacAppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        PrivacyShield.shared.start()
    }

    /// The app is its one window, so closing it quits the app. Nothing decrypted stays in memory
    /// behind a closed window.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    func applicationWillTerminate(_ notification: Notification) {
        // Decrypted files must not linger after the app has quit, and copied plaintext would
        // otherwise outlive its expiry, which only runs while the app does.
        TemporaryFiles.removeAll()
        Clipboard.clearSecret()
    }
}

/// Keeps the app's windows out of screenshots, recordings and screen sharing while decrypted
/// content is open. This is the Mac's counterpart to covering the app in the iOS app switcher.
/// It is a request to the system: capture software that reads the screen in other ways, and
/// some newer macOS capture paths, can still see the window.
@MainActor
final class PrivacyShield: NSObject {
    static let shared = PrivacyShield()

    /// Set while decrypted content is open.
    var isNeeded = false {
        didSet { apply() }
    }

    func start() {
        // Sheets and Quick Look are windows of their own and may open while content is shown.
        NotificationCenter.default.addObserver(
            self, selector: #selector(windowChanged), name: NSWindow.didBecomeKeyNotification,
            object: nil)
    }

    @objc private func windowChanged() {
        apply()
    }

    private func apply() {
        for window in NSApplication.shared.windows {
            window.sharingType = isNeeded ? .none : .readOnly
        }
    }
}
