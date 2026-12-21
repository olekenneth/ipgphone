import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// The texts are looked up with `localized`, because the translations are in the app's bundle
/// and not the extension's (where SwiftUI would otherwise look).
///
/// The share extension: encrypts shared text to stored keys. It cannot use the YubiKey
/// (CoreNFC does not work in extensions), so it neither decrypts nor signs.
@objc(ShareViewController)
final class ShareViewController: UIViewController {
    override func viewDidLoad() {
        super.viewDidLoad()
        let model = ShareModel(context: extensionContext)
        let host = UIHostingController(rootView: ShareView(model: model))
        addChild(host)
        host.view.frame = view.bounds
        host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(host.view)
        host.didMove(toParent: self)
        model.loadText()
    }
}

@MainActor
final class ShareModel: ObservableObject {
    /// Extensions have little memory. Text larger than this is encrypted in the app.
    static let maxBytes = 1_000_000

    @Published var text: String?
    @Published var keys: [StoredKey]
    @Published var selection: Set<String>
    @Published var query = ""
    @Published var result: String?
    /// The encrypted message as an `.asc` file in the extension's tmp, for "Share as file".
    @Published var fileURL: URL?
    @Published var error: String?
    @Published var copied = false

    let prefs = Preferences()
    private weak var context: NSExtensionContext?

    init(context: NSExtensionContext?) {
        self.context = context
        // Files from last time. The extension has its own tmp, so the app's files are not touched.
        TemporaryFiles.removeAll()
        let keys = (try? KeyStorage.standard())?.load() ?? []
        self.keys = keys
        let ids = Set(keys.map(\.id))
        selection = prefs.selectedRecipients.intersection(ids)
    }

    var ordered: [StoredKey] {
        Recipients.ordered(keys, recent: prefs.recentRecipients, query: query)
    }

    var chosen: [StoredKey] {
        Recipients.resolve(
            selected: selection, keys: keys, encryptToSelf: prefs.encryptToSelf,
            ownKey: prefs.ownKeyFingerprint)
    }

    func loadText() {
        let items = context?.inputItems.compactMap { $0 as? NSExtensionItem } ?? []
        let providers = items.flatMap { $0.attachments ?? [] }
        let type = UTType.plainText.identifier
        guard let provider = providers.first(where: { $0.hasItemConformingToTypeIdentifier(type) })
        else {
            error = localized("Found no text to encrypt.")
            return
        }
        provider.loadItem(forTypeIdentifier: type, options: nil) { [weak self] item, _ in
            let value = (item as? String) ?? (item as? Data).flatMap { String(data: $0, encoding: .utf8) }
            Task { @MainActor in self?.receive(value) }
        }
    }

    private func receive(_ value: String?) {
        guard let value, !value.isEmpty else {
            error = localized("Found no text to encrypt.")
            return
        }
        guard value.utf8.count <= Self.maxBytes else {
            error = localized("The text is too large for the share sheet. Encrypt it in the app.")
            return
        }
        text = value
    }

    func toggle(_ key: StoredKey) {
        if selection.contains(key.id) {
            selection.remove(key.id)
        } else {
            selection.insert(key.id)
        }
        prefs.selectedRecipients = selection
        result = nil
        fileURL = nil
    }

    func encrypt() {
        guard let text else { return }
        error = nil
        do {
            result = try encryptMessage(
                plaintext: Data(text.utf8), recipientCerts: chosen.map(\.info.armored))
            prefs.noteUsed(keys.filter { selection.contains($0.id) }.map(\.id))
            // Without the file, "Share as file" is simply not shown.
            fileURL = result.flatMap { try? TemporaryFiles.writeMessage($0) }
        } catch {
            result = nil
            fileURL = nil
            self.error = ErrorText.describe(error)
        }
    }

    func copy() {
        guard let result else { return }
        UIPasteboard.general.string = result
        copied = true
    }

    /// Returns the result to the app that shared the text, when it accepts it.
    func done() {
        TemporaryFiles.removeAll()
        guard let result else {
            context?.completeRequest(returningItems: nil)
            return
        }
        let item = NSExtensionItem()
        item.attributedContentText = NSAttributedString(string: result)
        item.attachments = [NSItemProvider(object: result as NSString)]
        context?.completeRequest(returningItems: [item])
    }

    func cancel() {
        TemporaryFiles.removeAll()
        context?.cancelRequest(
            withError: NSError(domain: NSCocoaErrorDomain, code: NSUserCancelledError))
    }
}

struct ShareView: View {
    @ObservedObject var model: ShareModel

    var body: some View {
        NavigationStack {
            List {
                if let text = model.text {
                    Section {
                        Text(verbatim: String(text.prefix(300)))
                            .lineLimit(4)
                            .foregroundStyle(.secondary)
                    } header: {
                        Text(localized("Text"))
                    }
                }
                if let error = model.error {
                    Section {
                        Label {
                            Text(verbatim: error)
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill")
                        }
                        .foregroundStyle(.red)
                    }
                }
                if let result = model.result {
                    Section {
                        Text(verbatim: result)
                            .font(.caption2.monospaced())
                            .lineLimit(8)
                        Button {
                            model.copy()
                        } label: {
                            Label(
                                model.copied ? localized("Copied") : localized("Copy"),
                                systemImage: model.copied ? "checkmark" : "doc.on.doc")
                        }
                        ShareLink(item: result) {
                            Label(localized("Share"), systemImage: "square.and.arrow.up")
                        }
                        if let fileURL = model.fileURL {
                            ShareLink(item: fileURL) {
                                Label(localized("Share as file"), systemImage: "arrow.up.doc")
                            }
                        }
                    } header: {
                        Text(localized("Encrypted message"))
                    }
                } else if model.text != nil {
                    recipients
                    Section {
                        Button {
                            model.encrypt()
                        } label: {
                            Label(localized("Encrypt"), systemImage: "lock")
                        }
                        .disabled(model.chosen.isEmpty)
                    } footer: {
                        Text(localized("The share sheet can only encrypt. To decrypt or sign, open iPGPhone."))
                    }
                }
            }
            .navigationTitle(Text(verbatim: "iPGPhone"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(localized("Cancel")) { model.cancel() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(localized("Done")) { model.done() }
                        .disabled(model.result == nil)
                }
            }
        }
    }

    @ViewBuilder private var recipients: some View {
        Section {
            if model.keys.isEmpty {
                Text(localized("Import public keys in iPGPhone to be able to encrypt to them."))
                    .foregroundStyle(.secondary)
            }
            TextField(localized("Name, email or fingerprint"), text: $model.query)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
            ForEach(model.ordered) { key in
                Button {
                    model.toggle(key)
                } label: {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: key.title)
                                .foregroundStyle(key.canEncrypt ? Color.primary : Color.secondary)
                            Text(verbatim: String(key.info.fingerprint.suffix(16)))
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if model.selection.contains(key.id) && key.canEncrypt {
                            Image(systemName: "checkmark").foregroundStyle(.tint)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(!key.canEncrypt)
            }
        } header: {
            Text(localized("Recipients"))
        } footer: {
            if model.prefs.encryptToSelf, model.prefs.ownKeyFingerprint != nil {
                Text(localized("Also encrypted to your own key, as chosen in the app."))
            }
        }
    }
}
