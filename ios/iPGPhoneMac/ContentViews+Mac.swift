import AppKit
import SwiftUI
import UniformTypeIdentifiers
import WebKit

// The parts of the decrypted-content views that are AppKit. The iPhone app has its own in
// `iPGPhone/UI/ContentViews+iOS.swift`.

/// Puts the locked-down web view (`HTMLWebView`) into SwiftUI.
struct HTMLView: NSViewRepresentable {
    let html: String
    let rules: WKContentRuleList
    let onLink: (URL) -> Void

    func makeCoordinator() -> HTMLWebView.Coordinator { HTMLWebView.Coordinator(onLink: onLink) }

    func makeNSView(context: Context) -> WKWebView {
        HTMLWebView.make(html: html, rules: rules, coordinator: context.coordinator)
    }

    func updateNSView(_ view: WKWebView, context: Context) {}
}

/// The Mac's own panels for files. Called from the views' button actions, on the main thread.
enum MacFiles {
    /// Asks which file to open (an encrypted message or a public key).
    static func chooseFile() -> URL? {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = Router.openableTypes
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        return panel.runModal() == .OK ? panel.url : nil
    }

    /// "Save as…": asks where to save and copies the temporary file there. Returns whether the
    /// file was saved.
    static func saveCopy(of url: URL) -> Bool {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = url.lastPathComponent
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let target = panel.url else { return false }
        do {
            // The panel has already asked before replacing a file.
            if FileManager.default.fileExists(atPath: target.path) {
                try FileManager.default.removeItem(at: target)
            }
            try FileManager.default.copyItem(at: url, to: target)
            return true
        } catch {
            NSSound.beep()
            return false
        }
    }

    /// The share menu for a file, shown at the pointer.
    static func share(_ url: URL) {
        guard let window = NSApplication.shared.keyWindow, let view = window.contentView else {
            return
        }
        let point = view.convert(window.mouseLocationOutsideOfEventStream, from: nil)
        let anchor = NSRect(x: point.x, y: point.y, width: 1, height: 1)
        NSSharingServicePicker(items: [url]).show(relativeTo: anchor, of: view, preferredEdge: .minY)
    }
}
