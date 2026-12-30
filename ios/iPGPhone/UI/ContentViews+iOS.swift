import Photos
import SwiftUI
import UIKit
import WebKit

// The parts of the decrypted-content views that are UIKit. The Mac has its own in
// `iPGPhoneMac/ContentViews+Mac.swift`.

// MARK: Saving

enum PhotoLibraryError: Error {
    /// The user has not allowed the app to add to Photos.
    case denied
}

enum PhotoLibrary {
    /// Adds the image or video to Photos. Only asks for add-only access.
    static func save(_ url: URL, kind: ContentKind) async throws {
        let status = await PHPhotoLibrary.requestAuthorization(for: .addOnly)
        guard status == .authorized || status == .limited else { throw PhotoLibraryError.denied }
        try await PHPhotoLibrary.shared().performChanges {
            let request = PHAssetCreationRequest.forAsset()
            request.addResource(with: kind == .video ? .video : .photo, fileURL: url, options: nil)
        }
    }

    static func describe(_ error: Error) -> String {
        if error is PhotoLibraryError {
            return localized(
                "iPGPhone is not allowed to add to Photos. Turn it on in Settings → iPGPhone → Photos.")
        }
        return localized("Photos did not accept the file.")
    }
}

/// "Save to Files": the document picker in export mode. The file is copied, so the temporary
/// one can be deleted afterwards.
struct DocumentExporter: UIViewControllerRepresentable {
    let url: URL
    var onFinish: (Bool) -> Void = { _ in }

    func makeCoordinator() -> Coordinator { Coordinator(onFinish: onFinish) }

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forExporting: [url], asCopy: true)
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ controller: UIDocumentPickerViewController, context: Context) {}

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onFinish: (Bool) -> Void
        init(onFinish: @escaping (Bool) -> Void) { self.onFinish = onFinish }

        func documentPicker(
            _ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]
        ) {
            onFinish(true)
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            onFinish(false)
        }
    }
}

/// The share sheet for a file that is only written when the user asks for it.
struct ActivityView: UIViewControllerRepresentable {
    let url: URL

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: [url], applicationActivities: nil)
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}

// MARK: HTML

/// Puts the locked-down web view (`HTMLWebView`) into SwiftUI.
struct HTMLView: UIViewRepresentable {
    let html: String
    let rules: WKContentRuleList
    let onLink: (URL) -> Void

    func makeCoordinator() -> HTMLWebView.Coordinator { HTMLWebView.Coordinator(onLink: onLink) }

    func makeUIView(context: Context) -> WKWebView {
        HTMLWebView.make(html: html, rules: rules, coordinator: context.coordinator)
    }

    func updateUIView(_ view: WKWebView, context: Context) {}
}
