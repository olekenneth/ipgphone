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
    ///
    /// Also gives the forms in the sheet the grouped style of the main window. A sheet does not
    /// inherit the window's form style, and the Mac's default puts the labels in a column to the
    /// left of the fields and leaves the form at its smallest size in the middle of the sheet.
    func sheetSize(width: CGFloat = 480, height: CGFloat = 520) -> some View {
        #if os(macOS)
        return frame(
            minWidth: width, idealWidth: width, minHeight: height, idealHeight: height
        )
        .formStyle(.grouped)
        .font(.appBody)
        .controlSize(.large)
        #else
        return self
        #endif
    }

    /// The text under a section. The Mac's own size for it is too small to read comfortably.
    func footerFont() -> some View {
        #if os(macOS)
        return font(.appFootnote)
        #else
        return self
        #endif
    }

    /// The main button of a screen. On iOS a button in a form is a plain row.
    func prominentOnMac() -> some View {
        #if os(macOS)
        return buttonStyle(.borderedProminent)
        #else
        return self
        #endif
    }

    /// Buttons in the bar under the text: only the symbol on the iPhone, with the name on the Mac.
    func barLabelStyle() -> some View {
        #if os(macOS)
        return labelStyle(.titleAndIcon)
        #else
        return labelStyle(.iconOnly)
        #endif
    }
}

/// Text sizes. On iOS these are the system's text styles, which follow the user's text size. The
/// Mac has no such setting, and its styles are small (the body is 13 points and captions 10), so
/// there the sizes are set here.
extension Font {
    #if os(macOS)
    static let appTitle = Font.system(size: 22, weight: .semibold)
    static let appHeadline = Font.system(size: 15, weight: .semibold)
    static let appBody = Font.system(size: 15)
    static let appEditor = Font.system(size: 16)
    static let appCallout = Font.system(size: 14)
    static let appSubheadline = Font.system(size: 14)
    static let appFootnote = Font.system(size: 13)
    static let appCaption = Font.system(size: 13)
    static let appCaption2 = Font.system(size: 12)
    #else
    static let appTitle = Font.title2
    static let appHeadline = Font.headline
    static let appBody = Font.body
    static let appEditor = Font.body
    static let appCallout = Font.callout
    static let appSubheadline = Font.subheadline
    static let appFootnote = Font.footnote
    static let appCaption = Font.caption
    static let appCaption2 = Font.caption2
    #endif
}

/// The margins of the text field in Encrypt. The placeholder is a text of its own on top of the
/// field, so it must start exactly where the field puts the cursor. Both platforms indent the
/// text 5 points; only iOS also has 8 points above it.
enum EditorMetrics {
    #if os(macOS)
    static let horizontal: CGFloat = 15
    static let top: CGFloat = 14
    private static let insetAbove: CGFloat = 0
    #else
    static let horizontal: CGFloat = 11
    static let top: CGFloat = 4
    private static let insetAbove: CGFloat = 8
    #endif
    static let placeholderLeading = horizontal + 5
    static let placeholderTop = top + insetAbove
}

/// A scrolling list of sections: a list on the iPhone, a grouped form on the Mac. A list on the
/// Mac is a plain table across the whole window, and the form style does not apply to it.
struct GroupedList<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        #if os(macOS)
        Form { content }.formStyle(.grouped)
        #else
        List { content }
        #endif
    }
}

/// Buttons that belong together: one row each on the iPhone, side by side on the Mac (below each
/// other when the window is too narrow).
struct ButtonRow<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        #if os(macOS)
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 10) { content }
            VStack(alignment: .leading, spacing: 10) { content }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        #else
        content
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
