import SwiftUI

#if os(iOS)
import UIKit
#endif

// The few places where the shared views need something that exists on one platform only. The
// views call these helpers, so they contain no platform checks of their own for modifiers.

extension View {
    /// A small title in the navigation bar. The Mac shows the title in the window's title bar.
    func inlineNavigationTitle() -> some View {
        #if os(iOS)
        return navigationBarTitleDisplayMode(.inline)
        #else
        return self
        #endif
    }

    /// For fields with addresses, fingerprints and PINs: the iOS keyboard must not capitalise.
    func noAutocapitalization() -> some View {
        #if os(iOS)
        return textInputAutocapitalization(.never)
        #else
        return self
        #endif
    }

    /// The iOS keyboard with @ and the full stop.
    func emailKeyboard() -> some View {
        #if os(iOS)
        return keyboardType(.emailAddress)
        #else
        return self
        #endif
    }

    /// Lets iOS suggest the user's own name.
    func nameContentType() -> some View {
        #if os(iOS)
        return textContentType(.name)
        #else
        return self
        #endif
    }

    /// Lets iOS suggest the user's own email address.
    func emailContentType() -> some View {
        #if os(iOS)
        return textContentType(.emailAddress)
        #else
        return self
        #endif
    }

    /// The size of a sheet on the Mac, where a sheet is as small as its content allows. On iOS the
    /// system decides.
    func sheetSize(width: CGFloat = 480, height: CGFloat = 520) -> some View {
        #if os(macOS)
        return frame(
            minWidth: width, idealWidth: width, minHeight: height, idealHeight: height)
        #else
        return self
        #endif
    }
}

/// Feedback after an action. The Mac has no equivalent for these, so nothing happens there.
enum Haptics {
    static func success() {
        #if os(iOS)
        UINotificationFeedbackGenerator().notificationOccurred(.success)
        #endif
    }

    static func failure() {
        #if os(iOS)
        UINotificationFeedbackGenerator().notificationOccurred(.error)
        #endif
    }
}
