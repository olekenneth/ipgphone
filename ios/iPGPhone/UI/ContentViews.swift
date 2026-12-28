import ImageIO
import QuickLook
import SwiftUI
import WebKit

// MARK: Images

enum ImageThumbnail {
    /// A downscaled image straight from the data, without decoding the full image into memory.
    /// Respects the EXIF orientation.
    static func make(_ data: Data, maxPixels: Int) -> CGImage? {
        let sourceOptions = [kCGImageSourceShouldCache: false] as CFDictionary
        guard let source = CGImageSourceCreateWithData(data as CFData, sourceOptions) else {
            return nil
        }
        let options =
            [
                kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceCreateThumbnailWithTransform: true,
                kCGImageSourceShouldCacheImmediately: true,
                kCGImageSourceThumbnailMaxPixelSize: maxPixels,
            ] as CFDictionary
        return CGImageSourceCreateThumbnailAtIndex(source, 0, options)
    }
}

/// The image in the result. Made in the background; a tap opens Quick Look.
struct ImagePreview: View {
    let data: Data
    let action: () -> Void

    @State private var image: CGImage?
    @State private var failed = false

    var body: some View {
        Group {
            if let image {
                Button(action: action) {
                    Image(decorative: image, scale: 1)
                        .resizable()
                        .scaledToFit()
                        .frame(maxWidth: .infinity, maxHeight: 360)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain)
                .accessibilityLabel(Text("Image"))
                .privacySensitive()
            } else if failed {
                Label("The image cannot be shown here.", systemImage: "photo")
                    .foregroundStyle(.secondary)
            } else {
                ProgressView()
                    .frame(maxWidth: .infinity, minHeight: 120)
            }
        }
        .task(id: data) {
            let data = data
            let pixels = 1200
            let made = await Task.detached(priority: .userInitiated) {
                ImageThumbnail.make(data, maxPixels: pixels)
            }.value
            image = made
            failed = made == nil
        }
    }
}

/// A file to show in a sheet (save to Files, share).
struct FileSheet: Identifiable {
    enum Action { case export, share }
    let id = UUID()
    let url: URL
    let action: Action
}

// MARK: HTML

/// Content blocking for the web view: all URLs are blocked, only `data:` and
/// `about:` get through.
enum HTMLRules {
    private static let identifier = "no.pgphone.block-all"
    private static let rules = """
        [
          {"trigger": {"url-filter": ".*"}, "action": {"type": "block"}},
          {"trigger": {"url-filter": "^data:"}, "action": {"type": "ignore-previous-rules"}},
          {"trigger": {"url-filter": "^about:"}, "action": {"type": "ignore-previous-rules"}}
        ]
        """

    @MainActor private static var cached: WKContentRuleList?

    /// The compiled rules, or `nil` when compilation fails. HTML is then not shown.
    @MainActor static func compiled() async -> WKContentRuleList? {
        if let cached { return cached }
        let list: WKContentRuleList? = await withCheckedContinuation { continuation in
            WKContentRuleListStore.default().compileContentRuleList(
                forIdentifier: identifier, encodedContentRuleList: rules
            ) { list, _ in
                continuation.resume(returning: list)
            }
        }
        cached = list
        return list
    }
}

/// The web view for decrypted HTML. Locked down: no scripts, no network access (content blocking
/// and CSP), no stored data, and no navigation beyond the first load. Links are sent to
/// `onLink`, which asks the user before anything is opened.
///
/// The configuration and the navigation policy are here, shared by both platforms. `HTMLView`
/// (one per platform) only puts the view into SwiftUI.
enum HTMLWebView {
    @MainActor static func make(
        html: String, rules: WKContentRuleList, coordinator: Coordinator
    ) -> WKWebView {
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        configuration.defaultWebpagePreferences.allowsContentJavaScript = false
        configuration.preferences.javaScriptCanOpenWindowsAutomatically = false
        configuration.userContentController.add(rules)
        configuration.mediaTypesRequiringUserActionForPlayback = .all
        #if os(iOS)
        configuration.dataDetectorTypes = []
        configuration.allowsInlineMediaPlayback = false
        #endif

        let view = WKWebView(frame: .zero, configuration: configuration)
        view.navigationDelegate = coordinator
        view.allowsLinkPreview = false
        #if os(iOS)
        view.isOpaque = false
        view.backgroundColor = .clear
        #endif
        view.loadHTMLString(HTMLContent.prepare(html), baseURL: nil)
        return view
    }

    final class Coordinator: NSObject, WKNavigationDelegate {
        let onLink: (URL) -> Void
        private var loaded = false

        init(onLink: @escaping (URL) -> Void) { self.onLink = onLink }

        func webView(
            _ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
            decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
        ) {
            // Only the first load of the document itself gets through.
            if !loaded, action.targetFrame?.isMainFrame == true,
                action.navigationType == .other, action.request.url?.scheme == "about"
            {
                loaded = true
                decisionHandler(.allow)
                return
            }
            if action.navigationType == .linkActivated, let url = action.request.url,
                HTMLContent.isOpenableLink(url)
            {
                onLink(url)
            }
            decisionHandler(.cancel)
        }
    }
}

/// The HTML content: the web view when the rules are ready, otherwise the source. Can show source.
struct HTMLContentView: View {
    let html: String
    var height: CGFloat? = 360

    @Environment(\.openURL) private var openURL
    @State private var rules: WKContentRuleList?
    @State private var rulesFailed = false
    @State private var showSource = false
    @State private var link: URL?

    var body: some View {
        Group {
            if showSource || rulesFailed {
                ScrollView {
                    Text(verbatim: html)
                        .font(.appCaption.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else if let rules {
                HTMLView(html: html, rules: rules) { url in link = url }
            } else {
                ProgressView().frame(maxWidth: .infinity)
            }
        }
        .frame(height: height)
        .frame(maxHeight: height == nil ? .infinity : nil)
        .privacySensitive()
        .task {
            rules = await HTMLRules.compiled()
            rulesFailed = rules == nil
        }
        .toolbar {
            if height == nil {
                ToolbarItem(placement: .primaryAction) {
                    Toggle(isOn: $showSource) {
                        Label("Show source", systemImage: "chevron.left.forwardslash.chevron.right")
                    }
                    .disabled(rulesFailed)
                }
            }
        }
        .confirmationDialog(
            "Open the link?",
            isPresented: Binding(get: { link != nil }, set: { if !$0 { link = nil } }),
            titleVisibility: .visible,
            presenting: link
        ) { url in
            Button("Open") { openURL(url) }
            Button("Copy link") { Clipboard.copySecret(url.absoluteString) }
        } message: { url in
            Text(verbatim: url.absoluteString)
        }
    }
}

/// HTML in full screen, with a toggle for the source.
struct HTMLSheet: View {
    let title: String
    let html: String
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            HTMLContentView(html: html, height: nil)
                .padding(.horizontal, 4)
                .navigationTitle(Text(verbatim: title))
                .inlineNavigationTitle()
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Close") { dismiss() }
                    }
                }
        }
        .sheetSize(width: 720, height: 640)
    }
}

// MARK: One decrypted content

/// The rows for one decrypted content: the view by type and the buttons for Quick Look, Files,
/// Photos and sharing. The file is written to the app's tmp only when one of the buttons is used.
struct DecryptedItemRows: View {
    let item: DecryptedItem
    /// Whether the content is offered as a file (Preview, Files, Share). A text without a file name
    /// is the message itself and is never written to a file.
    var offersFile = true

    @State private var fileURL: URL?
    @State private var previewURL: URL?
    @State private var sheet: FileSheet?
    @State private var fullScreenHTML = false
    @State private var copied = false
    @State private var savingToPhotos = false
    @State private var status: String?
    @State private var error: String?

    var body: some View {
        content
            .quickLookPreview($previewURL)
            #if os(iOS)
            .sheet(item: $sheet) { sheet in
                switch sheet.action {
                case .export:
                    DocumentExporter(url: sheet.url) { saved in
                        if saved { status = DeviceText.savedFile }
                        self.sheet = nil
                    }
                    .ignoresSafeArea()
                case .share:
                    ActivityView(url: sheet.url)
                        .presentationDetents([.medium, .large])
                }
            }
            #endif
            .sheet(isPresented: $fullScreenHTML) {
                HTMLSheet(title: item.name, html: item.text ?? "")
            }
        ButtonRow { actions }
        if let status {
            Label(status, systemImage: "checkmark.circle")
                .foregroundStyle(.green)
        }
        if let error {
            ErrorRow(message: error)
        }
    }

    @ViewBuilder private var content: some View {
        switch item.kind {
        case .text:
            if let text = item.text {
                Text(verbatim: text)
                    .font(.appEditor)
                    .textSelection(.enabled)
                    .privacySensitive()
            }
        case .html:
            if let html = item.text {
                HTMLContentView(html: html)
                    .listRowInsets(EdgeInsets(top: 4, leading: 4, bottom: 4, trailing: 4))
            }
        case .image:
            ImagePreview(data: item.data) { preview() }
        case .video, .pdf, .file:
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: item.name)
                    Text(verbatim: DecryptView.size(item.data.count))
                        .font(.appCaption)
                        .foregroundStyle(.secondary)
                }
            } icon: {
                Image(systemName: icon)
            }
        }
    }

    private var icon: String {
        switch item.kind {
        case .video: return "film"
        case .pdf: return "doc.richtext"
        default: return "doc"
        }
    }

    @ViewBuilder private var actions: some View {
        if let text = item.text, item.kind == .text {
            Button {
                Clipboard.copySecret(text)
                copied = true
            } label: {
                Label(
                    copied ? "Copied" : "Copy",
                    systemImage: copied ? "checkmark" : "doc.on.doc")
            }
            // The text is passed straight to the share sheet and is not written to a file.
            if !offersFile {
                ShareLink(item: text) {
                    Label("Share", systemImage: "square.and.arrow.up")
                }
            }
        }
        if item.kind == .html {
            Button {
                fullScreenHTML = true
            } label: {
                Label("Show full screen", systemImage: "arrow.up.left.and.arrow.down.right")
            }
        }
        if offersFile, item.previewName != nil {
            Button {
                preview()
            } label: {
                Label("Preview", systemImage: "eye")
            }
        }
        #if os(iOS)
        if offersFile, item.kind.savesToPhotos {
            Button {
                saveToPhotos()
            } label: {
                Label(
                    savingToPhotos ? "Saving …" : "Save to Photos",
                    systemImage: "photo.on.rectangle")
            }
            .disabled(savingToPhotos)
        }
        #endif
        if offersFile {
            Button {
                open(.export)
            } label: {
                Label {
                    Text(verbatim: DeviceText.saveFile)
                } icon: {
                    Image(systemName: "folder")
                }
            }
            Button {
                open(.share)
            } label: {
                Label("Share", systemImage: "square.and.arrow.up")
            }
        }
    }

    /// The temporary file, written on first use.
    private func file() -> URL? {
        if let fileURL, FileManager.default.fileExists(atPath: fileURL.path) { return fileURL }
        do {
            let url = try TemporaryFiles.write(item.data, name: item.name)
            fileURL = url
            return url
        } catch {
            self.error = localized("The file could not be saved temporarily.")
            return nil
        }
    }

    private func preview() {
        guard let name = item.previewName else { return }
        do {
            // A copy of its own, because the name can differ from the one that is shared.
            previewURL = try TemporaryFiles.write(item.data, name: name)
        } catch {
            self.error = localized("The file could not be saved temporarily.")
        }
    }

    private func open(_ action: FileSheet.Action) {
        status = nil
        error = nil
        guard let url = file() else { return }
        #if os(macOS)
        // The Mac has panels of its own for this, so no sheet is involved.
        switch action {
        case .export:
            if MacFiles.saveCopy(of: url) { status = DeviceText.savedFile }
        case .share:
            MacFiles.share(url)
        }
        #else
        sheet = FileSheet(url: url, action: action)
        #endif
    }

    #if os(iOS)
    private func saveToPhotos() {
        status = nil
        error = nil
        guard let url = file() else { return }
        savingToPhotos = true
        Task { @MainActor in
            defer { savingToPhotos = false }
            do {
                try await PhotoLibrary.save(url, kind: item.kind)
                status = localized("Saved to Photos.")
                Haptics.success()
            } catch {
                self.error = PhotoLibrary.describe(error)
                Haptics.failure()
            }
        }
    }
    #endif
}
