import SwiftUI
import UIKit

/// The parts of the app's life cycle SwiftUI has no API for.
final class AppDelegate: NSObject, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        PrivacyShield.shared.start()
        return true
    }

    /// Third-party keyboards can see and send on everything that is typed, so they are not
    /// allowed in the app.
    func application(
        _ application: UIApplication,
        shouldAllowExtensionPointIdentifier identifier: UIApplication.ExtensionPointIdentifier
    ) -> Bool {
        identifier != .keyboard
    }
}

/// Covers the app while it is inactive and decrypted content is open, so the content does not
/// end up in the picture iOS takes for the app switcher. It is a window of its own, so sheets and
/// previews are covered too.
@MainActor
final class PrivacyShield: NSObject {
    static let shared = PrivacyShield()

    /// Set while decrypted content is open.
    var isNeeded = false

    private var window: UIWindow?

    func start() {
        let center = NotificationCenter.default
        center.addObserver(
            self, selector: #selector(cover), name: UIApplication.willResignActiveNotification,
            object: nil)
        center.addObserver(
            self, selector: #selector(uncover), name: UIApplication.didBecomeActiveNotification,
            object: nil)
    }

    @objc private func cover() {
        guard isNeeded, window == nil,
            let scene = UIApplication.shared.connectedScenes
                .compactMap({ $0 as? UIWindowScene }).first
        else { return }
        let shield = UIWindow(windowScene: scene)
        shield.windowLevel = .alert + 1
        shield.rootViewController = UIHostingController(rootView: ShieldView())
        shield.isHidden = false
        window = shield
    }

    @objc private func uncover() {
        window?.isHidden = true
        window = nil
    }
}

private struct ShieldView: View {
    var body: some View {
        ZStack {
            Color(uiColor: .systemBackground).ignoresSafeArea()
            Image(systemName: "lock.fill")
                .font(.system(size: 56))
                .foregroundStyle(.secondary)
        }
    }
}
