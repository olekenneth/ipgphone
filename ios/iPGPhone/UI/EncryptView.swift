import PhotosUI
import SwiftUI

struct EncryptView: View {
    @EnvironmentObject private var store: KeyStore
    @EnvironmentObject private var router: Router
    @Environment(\.scenePhase) private var scenePhase

    @State private var text = ""
    @State private var recipients = Set<String>()
    @State private var encryptToSelf = true
    @State private var sign = false
    /// The signing ready for the card. Set while the PIN sheet is shown.
    @State private var preparedSignature: PreparedSignature?
    /// Set while the Secure Enclave signs (waiting for Face ID or passcode).
    @State private var signing = false
    /// A file or image that is encrypted instead of the text.
    @State private var attachment: Attachment?
    @State private var pickingAttachment = false
    @State private var pickingPhoto = false
    @State private var photo: PhotosPickerItem?
    @State private var loadingPhoto = false
    /// The encrypted file in the app's tmp, when an attachment has been encrypted.
    @State private var encryptedURL: URL?
    @State private var mailing = false
    @State private var messaging = false
    @State private var result: String?
    /// The keys the result was encrypted to. Empty when it is only signed.
    @State private var outputRecipients: [StoredKey] = []
    /// The armored message as an `.asc` file in the app's tmp, for "Share as file".
    @State private var messageURL: URL?
    @State private var error: String?
    @State private var copied = false
    @State private var picking = false
    /// A recipient from a URL, until the user has said yes to adding it.
    @State private var requested: StoredKey?
    @State private var loaded = false
    @FocusState private var editing: Bool

    /// The keys to encrypt to, including the own key when the toggle is on.
    private var chosen: [StoredKey] {
        Recipients.resolve(
            selected: recipients, keys: store.keys, encryptToSelf: encryptToSelf,
            ownKey: store.ownKeyFingerprint)
    }

    /// The selected recipients that exist, in list order.
    private var selectedKeys: [StoredKey] {
        Recipients.ordered(store.keys, recent: store.prefs.recentRecipients)
            .filter { recipients.contains($0.id) }
    }

    private var requestedTitle: String { requested?.title ?? "" }

    /// True when there is an encrypted or signed message or file to show.
    private var hasOutput: Bool { result != nil || encryptedURL != nil }

    var body: some View {
        NavigationStack {
            Group {
                // The screen is either the editor or the result. The result belongs to the text it
                // was made from, so "Edit" and "New message" lead back to the editor.
                if hasOutput {
                    outputList
                } else {
                    composer
                }
            }
            .navigationTitle("Encrypt")
            .inlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .primaryAction) { optionsMenu }
            }
            .sheet(isPresented: $picking) {
                RecipientPicker(selection: $recipients)
            }
            .confirmationDialog(
                Text("Add \(requestedTitle) as a recipient?"),
                isPresented: Binding(
                    get: { requested != nil }, set: { if !$0 { requested = nil } }),
                titleVisibility: .visible, presenting: requested
            ) { key in
                Button("Add recipient") { recipients.insert(key.id) }
                Button("Cancel", role: .cancel) {}
            } message: { _ in
                Text("A link asked for this. Everyone you add can read the message.")
            }
            // The Mac has no compose sheets. Mail and Messages are in its share menu.
            #if os(iOS)
            .sheet(isPresented: $mailing) {
                MailComposer(
                    recipients: Recipients.mailAddresses(selectedKeys), body: result ?? ""
                ) { mailing = false }
                .ignoresSafeArea()
            }
            .sheet(isPresented: $messaging) {
                MessageComposer(armored: result ?? "") { messaging = false }
                    .ignoresSafeArea()
            }
            #endif
            .sheet(item: $preparedSignature) { prepared in
                PinSheet(
                    title: "Sign",
                    actionTitle: "Sign with YubiKey",
                    key: prepared.signer,
                    keyFingerprint: prepared.request.keyFingerprint
                ) { pin, allowLastAttempt in
                    let signature = try await CardConnection.run(
                        prompt: localized("Hold the YubiKey against the top of the iPhone."),
                        success: localized("Done.")
                    ) { session in
                        try await session.sign(
                            prepared.request, pin: pin, allowLastAttempt: allowLastAttempt)
                    }
                    try finishSigning(prepared, signature: signature)
                }
            }
            .onAppear {
                guard !loaded else { return }
                loaded = true
                recipients = store.prefs.selectedRecipients
                encryptToSelf = store.prefs.encryptToSelf
                sign = store.prefs.signMessages
                takeReply()
            }
            .onChange(of: router.reply) { _ in takeReply() }
            .fileImporter(isPresented: $pickingAttachment, allowedContentTypes: [.data]) { picked in
                guard case .success(let url) = picked else { return }
                do {
                    let data = try Router.read(url, maxBytes: Attachment.maxBytes)
                    attachment = Attachment(name: url.lastPathComponent, data: data)
                } catch {
                    self.error = Router.describe(error)
                }
            }
            .photosPicker(isPresented: $pickingPhoto, selection: $photo, matching: .images)
            .onChange(of: photo) { item in
                guard let item else { return }
                loadPhoto(item)
            }
            .onChange(of: text) { _ in
                // The result belongs to the text it was made from.
                clearOutput()
            }
            .onChange(of: attachment) { _ in clearOutput() }
            .onChange(of: result) { _ in writeMessageFile() }
            .onChange(of: scenePhase) { phase in
                // The file was deleted when the app went to the background. The message remains.
                if phase == .active { writeMessageFile() }
            }
            .onChange(of: recipients) { value in
                store.prefs.selectedRecipients = value
                clearOutput()
            }
            .onChange(of: sign) { value in
                store.prefs.signMessages = value
                clearOutput()
            }
            .onChange(of: encryptToSelf) { value in
                store.prefs.encryptToSelf = value
                clearOutput()
            }
        }
    }

    // MARK: Editor

    /// Recipients at the top, the text filling the rest of the screen and the actions in a bar
    /// that follows the keyboard.
    private var composer: some View {
        VStack(spacing: 0) {
            recipientBar
            Divider()
            if let attachment {
                attachmentCard(attachment)
            } else {
                editor
            }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { actionBar }
    }

    private var editor: some View {
        TextEditor(text: $text)
            .focused($editing)
            .scrollContentBackground(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .padding(.horizontal, 11)
            .padding(.top, 4)
            .overlay(alignment: .topLeading) {
                // TextEditor has no placeholder. The spacing follows the text's own margin.
                if text.isEmpty {
                    Text("Type or paste the text")
                        .foregroundStyle(.tertiary)
                        .padding(.horizontal, 16)
                        .padding(.top, 12)
                        .allowsHitTesting(false)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func attachmentCard(_ attachment: Attachment) -> some View {
        VStack(spacing: 12) {
            Spacer()
            Image(systemName: "paperclip")
                .font(.largeTitle)
                .foregroundStyle(.secondary)
            Text(verbatim: attachment.name)
                .font(.headline)
                .multilineTextAlignment(.center)
            Text(verbatim: DecryptView.size(attachment.data.count))
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Button("Remove", role: .destructive) { self.attachment = nil }
                .buttonStyle(.bordered)
            Text("The attachment is encrypted to a .gpg file. The text is not used. The limit is 50 MB.")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Spacer()
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    /// The own key when it comes in addition to the selected recipients.
    private var ownChipKey: StoredKey? {
        guard encryptToSelf, let own = store.ownKey, own.canEncrypt,
            !recipients.contains(own.id)
        else { return nil }
        return own
    }

    @ViewBuilder private var recipientBar: some View {
        if store.keys.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                Text("Import public keys under Keys to be able to encrypt to them.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Button {
                    router.tab = .keys
                } label: {
                    Label("Go to Keys", systemImage: "key")
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal)
            .padding(.vertical, 10)
        } else {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Text("To:")
                        .foregroundStyle(.secondary)
                    ScrollView(.horizontal, showsIndicators: false) {
                        recipientChips
                    }
                    Button {
                        picking = true
                    } label: {
                        Image(systemName: "person.crop.circle.badge.plus")
                            .imageScale(.large)
                    }
                    .accessibilityLabel(Text("Change recipients"))
                }
                if encryptToSelf, store.ownKey == nil {
                    Text("Read the YubiKey under Keys, or choose your own key in the key details, to be able to encrypt to yourself.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal)
            .padding(.vertical, 8)
        }
    }

    /// Everyone the message is encrypted to, as chips: the selected recipients and the own key
    /// when the toggle is on. The cross removes the recipient, or turns off "Also encrypt to me".
    private var recipientChips: some View {
        HStack(spacing: 6) {
            ForEach(selectedKeys) { key in
                RecipientChip(title: key.title, usable: key.canEncrypt) {
                    recipients.remove(key.id)
                }
            }
            if let own = ownChipKey {
                RecipientChip(title: own.title, systemImage: "person.fill", usable: true) {
                    encryptToSelf = false
                }
            }
            if selectedKeys.isEmpty && ownChipKey == nil {
                Button("Choose recipients") { picking = true }
            }
        }
    }

    private var actionBar: some View {
        VStack(spacing: 8) {
            if let error {
                ErrorRow(message: error)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack {
                signingStatus
                Spacer()
                if attachment == nil, !text.isEmpty {
                    Text("\(Int(text.count)) characters")
                        .monospacedDigit()
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            HStack(spacing: 16) {
                if attachment == nil, text.isEmpty {
                    PasteButton(payloadType: String.self) { strings in
                        let pasted = strings.joined(separator: "\n")
                        Task { @MainActor in
                            text = pasted
                            result = nil
                        }
                    }
                    .labelStyle(.iconOnly)
                }
                attachMenu
                Toggle(isOn: $sign) {
                    Label("Sign", systemImage: "signature")
                }
                .toggleStyle(.button)
                .labelStyle(.iconOnly)
                Spacer()
                // Hides the on-screen keyboard, which the Mac does not have.
                #if os(iOS)
                if editing {
                    Button {
                        editing = false
                    } label: {
                        Image(systemName: "keyboard.chevron.compact.down")
                            .imageScale(.large)
                    }
                    .accessibilityLabel(Text("Done"))
                    .accessibilityIdentifier("composer.done")
                }
                #endif
                Button {
                    encrypt()
                } label: {
                    if sign {
                        Label("Sign and encrypt", systemImage: "lock.shield")
                    } else {
                        Label("Encrypt", systemImage: "lock")
                    }
                }
                .labelStyle(.titleOnly)
                .buttonStyle(.borderedProminent)
                .disabled(!hasContent || chosen.isEmpty || signing)
                .accessibilityIdentifier("composer.encrypt")
            }
        }
        .padding(.horizontal)
        .padding(.vertical, 8)
        .background(.bar)
    }

    private var attachMenu: some View {
        Menu {
            Button {
                pickingAttachment = true
            } label: {
                Label("Attach file", systemImage: "paperclip")
            }
            Button {
                pickingPhoto = true
            } label: {
                Label(loadingPhoto ? "Fetching…" : "Attach image", systemImage: "photo")
            }
        } label: {
            // The menu is disabled while the image loads, so the button itself shows progress.
            if loadingPhoto {
                ProgressView()
            } else {
                Image(systemName: "paperclip")
                    .imageScale(.large)
            }
        }
        .disabled(loadingPhoto)
        .accessibilityLabel(Text("Attachment"))
    }

    @ViewBuilder private var signingStatus: some View {
        if sign, store.isDeviceKey(store.ownKey) {
            Text(verbatim: DeviceText.signedWithDeviceKey)
        } else if sign {
            Text("Signed with the YubiKey and PIN")
        } else {
            Text("Won't be signed")
        }
    }

    /// The options that do not need a fixed place on screen.
    private var optionsMenu: some View {
        Menu {
            Toggle("Also encrypt to me", isOn: $encryptToSelf)
            Toggle("Sign", isOn: $sign)
            if recipients.isEmpty {
                Button {
                    signCleartext()
                } label: {
                    Label("Sign without encrypting", systemImage: "signature")
                }
                .disabled(!hasContent || signing)
            }
            if hasContent {
                Button(role: .destructive) {
                    startOver()
                } label: {
                    Label("Clear", systemImage: "trash")
                }
            }
        } label: {
            Image(systemName: "ellipsis.circle")
        }
        .accessibilityLabel(Text("Options"))
    }

    // MARK: Result

    private var outputList: some View {
        Form {
            if let encryptedURL {
                Section {
                    Label(encryptedURL.lastPathComponent, systemImage: "doc.badge.lock")
                    #if os(macOS)
                    // The Mac's share menu cannot save to a folder, so saving has its own button.
                    ShareLink(item: encryptedURL) {
                        Label("Share", systemImage: "square.and.arrow.up")
                    }
                    saveButton(encryptedURL)
                    #else
                    ShareLink(item: encryptedURL) {
                        Label("Share or save", systemImage: "square.and.arrow.up")
                    }
                    #endif
                } header: {
                    Text("Encrypted file")
                } footer: {
                    Text(verbatim: DeviceText.temporaryFileNote)
                }
            }

            if let result {
                Section {
                    Text(verbatim: result)
                        .font(.caption2.monospaced())
                        .textSelection(.enabled)
                        .lineLimit(12)
                    Button {
                        Clipboard.copy(result)
                        copied = true
                    } label: {
                        Label(
                            copied ? "Copied" : "Copy",
                            systemImage: copied ? "checkmark" : "doc.on.doc")
                    }
                    ShareLink(item: result) {
                        Label("Share", systemImage: "square.and.arrow.up")
                    }
                    if let messageURL {
                        ShareLink(item: messageURL) {
                            Label("Share as file", systemImage: "arrow.up.doc")
                        }
                        #if os(macOS)
                        saveButton(messageURL)
                        #endif
                    }
                    #if os(iOS)
                    if MailComposer.canSend {
                        Button {
                            mailing = true
                        } label: {
                            Label("Send as email", systemImage: "envelope")
                        }
                    }
                    if MessageComposer.canSend {
                        Button {
                            messaging = true
                        } label: {
                            Label("Send as message", systemImage: "message")
                        }
                    }
                    #endif
                } header: {
                    if result.hasPrefix("-----BEGIN PGP SIGNED MESSAGE-----") {
                        Text("Signed message")
                    } else {
                        Text("Encrypted message")
                    }
                } footer: {
                    if messageURL != nil {
                        Text(verbatim: DeviceText.shareAsFileNote)
                    }
                }
            }

            if !outputRecipients.isEmpty {
                Section {
                    ForEach(outputRecipients) { key in
                        RecipientRow(key: key, selected: nil)
                    }
                } header: {
                    Text("Recipients")
                }
            }

            Section {
                Button {
                    clearOutput()
                } label: {
                    Label("Edit", systemImage: "pencil")
                }
                Button {
                    startOver()
                } label: {
                    Label("New message", systemImage: "square.and.pencil")
                }
            }
        }
    }

    #if os(macOS)
    /// "Save as…" for an encrypted file or message, with the Mac's save panel.
    private func saveButton(_ url: URL) -> some View {
        Button {
            _ = MacFiles.saveCopy(of: url)
        } label: {
            Label {
                Text(verbatim: DeviceText.saveFile)
            } icon: {
                Image(systemName: "folder")
            }
        }
    }
    #endif

    /// Empty text, no attachment and no result. Recipients and toggles are kept.
    private func startOver() {
        text = ""
        attachment = nil
        clearOutput()
        error = nil
    }

    /// Receives "Reply" from Decrypt (empty text or a quote, the signer as recipient when known) and
    /// `ipgphone://encrypt?to=` (recipient selected, text kept).
    private func takeReply() {
        guard let reply = router.reply else { return }
        router.reply = nil
        // From a URL: neither a draft nor a selection of other recipients is given a new reader
        // without asking.
        if !reply.clearText, let recipient = reply.recipient,
            let key = store.key(fingerprint: recipient)
        {
            switch RecipientRequest.decide(
                recipient: key.id, selected: recipients, hasDraft: hasContent)
            {
            case .select: break
            case .ask:
                requested = key
                return
            case .nothing: return
            }
        }
        if reply.clearText {
            text = reply.text
            attachment = nil
        }
        clearOutput()
        error = nil
        let quoting = reply.clearText && !reply.text.isEmpty
        let signer = reply.recipient.flatMap { store.key(fingerprint: $0)?.id }
        // A quote is plaintext: it never goes to a selection remembered from another message.
        recipients = ReplyQuote.recipients(
            signer: signer, quoting: quoting, selected: recipients)
        if signer != nil {
            // With a quote the cursor would land below it, so the user places it instead.
            editing = !quoting
        } else {
            picking = true
        }
    }

    private var hasContent: Bool { attachment != nil || !text.isEmpty }

    private func clearOutput() {
        result = nil
        copied = false
        encryptedURL = nil
        messageURL = nil
        outputRecipients = []
    }

    /// Writes the armored message to a temporary `.asc` file for "Share as file". If that
    /// fails, the button is simply not shown; the text can still be copied and shared.
    private func writeMessageFile() {
        guard let result else {
            messageURL = nil
            return
        }
        if let messageURL, FileManager.default.fileExists(atPath: messageURL.path) { return }
        messageURL = try? TemporaryFiles.writeMessage(result)
    }

    private func encrypt() {
        editing = false
        error = nil
        clearOutput()
        let keys = chosen
        if sign {
            startSigning(recipients: keys)
            return
        }
        if let attachment {
            do {
                let output = try encryptData(
                    data: attachment.data, fileName: attachment.name,
                    recipientCerts: keys.map(\.info.armored), armored: false)
                encryptedURL = try TemporaryFiles.write(
                    output, name: TemporaryFiles.encryptedName(for: attachment.name))
                outputRecipients = keys
                store.prefs.noteUsed(selectedKeys.map(\.id))
            } catch {
                self.error = ErrorText.describe(error)
            }
            return
        }
        do {
            result = try encryptMessage(
                plaintext: Data(text.utf8), recipientCerts: keys.map(\.info.armored))
            outputRecipients = keys
            store.prefs.noteUsed(selectedKeys.map(\.id))
        } catch {
            result = nil
            self.error = ErrorText.describe(error)
        }
    }
}

extension EncryptView {
    /// Cleartext signing of the text, without encryption.
    fileprivate func signCleartext() {
        editing = false
        error = nil
        clearOutput()
        startSigning(recipients: [])
    }

    /// Loads the image from the photo library as an attachment.
    fileprivate func loadPhoto(_ item: PhotosPickerItem) {
        loadingPhoto = true
        error = nil
        Task { @MainActor in
            defer {
                loadingPhoto = false
                photo = nil
            }
            do {
                guard let data = try await item.loadTransferable(type: Data.self) else {
                    throw CocoaError(.fileReadUnknown)
                }
                guard data.count <= Attachment.maxBytes else { throw IncomingError.tooLarge }
                let ext = item.supportedContentTypes.first?.preferredFilenameExtension ?? "jpg"
                attachment = Attachment(name: localized("Image") + "." + ext, data: data)
            } catch {
                self.error = Router.describe(error)
            }
        }
    }

    /// Assembles the result once the card or the Secure Enclave has signed.
    private func finishSigning(_ prepared: PreparedSignature, signature: Data) throws {
        let output = try prepared.finish(cardSignature: signature)
        if prepared.armored {
            result = String(decoding: output, as: UTF8.self)
        } else {
            encryptedURL = try TemporaryFiles.write(
                output, name: TemporaryFiles.encryptedName(for: prepared.fileName))
        }
        outputRecipients = prepared.recipients
        if !prepared.recipients.isEmpty {
            store.prefs.noteUsed(selectedKeys.map(\.id))
        }
    }

    /// Signs with the key in the Secure Enclave: no PIN and no YubiKey, only Face ID or
    /// the passcode.
    private func signOnDevice(_ prepared: PreparedSignature) {
        signing = true
        error = nil
        let deviceKeys = store.deviceKeys
        let reason = DeviceText.signReason(keyTitle: prepared.signer.title)
        Task { @MainActor in
            defer { signing = false }
            do {
                let signature = try await Task.detached(priority: .userInitiated) {
                    try deviceKeys.sign(prepared.request, reason: reason)
                }.value
                try finishSigning(prepared, signature: signature)
                Haptics.success()
            } catch DeviceKeyError.cancelled {
                // The user cancelled.
            } catch {
                result = nil
                self.error = ErrorText.describe(error)
                Haptics.failure()
            }
        }
    }

    /// Prepares the signing before the PIN sheet opens, so errors show without a PIN entry.
    fileprivate func startSigning(recipients keys: [StoredKey]) {
        guard !signing else { return }
        do {
            // If the own key is in the Secure Enclave, it signs. The card's slot does not apply.
            let onDevice = store.isDeviceKey(store.ownKey)
            let cardKey = onDevice ? nil : store.card?.info.signatureFingerprint
            let prepared: PreparedSignature
            if let attachment {
                prepared = try Signing.prepare(
                    data: attachment.data, fileName: attachment.name, signer: store.ownKey,
                    recipients: keys, armored: false, cardSigningKey: cardKey)
            } else {
                prepared = try Signing.prepare(
                    data: Data(text.utf8), signer: store.ownKey, recipients: keys,
                    cardSigningKey: cardKey)
            }
            if onDevice {
                signOnDevice(prepared)
            } else {
                preparedSignature = prepared
            }
        } catch {
            result = nil
            self.error = ErrorText.describe(error)
            Haptics.failure()
        }
    }
}

/// One recipient in the bar above the text, with a cross to remove it. Orange when the key
/// cannot be used for encryption.
struct RecipientChip: View {
    let title: String
    var systemImage: String?
    let usable: Bool
    let remove: () -> Void

    var body: some View {
        HStack(spacing: 4) {
            if let systemImage {
                Image(systemName: systemImage).font(.caption)
            } else if !usable {
                Image(systemName: "exclamationmark.triangle").font(.caption)
            }
            Text(verbatim: title)
                .lineLimit(1)
            Button(action: remove) {
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(Text("Remove"))
        }
        .font(.subheadline)
        .padding(.leading, 10)
        .padding(.trailing, 6)
        .padding(.vertical, 5)
        .background(
            Capsule().fill(usable ? Color.accentColor.opacity(0.15) : Color.orange.opacity(0.2)))
        .frame(maxWidth: 220)
    }
}

/// The recipient list with search. Most recently used first.
struct RecipientPicker: View {
    @EnvironmentObject private var store: KeyStore
    @Environment(\.dismiss) private var dismiss
    @Binding var selection: Set<String>

    @State private var query = ""

    var body: some View {
        NavigationStack {
            List {
                let keys = Recipients.ordered(
                    store.keys, recent: store.prefs.recentRecipients, query: query)
                if keys.isEmpty {
                    Text("No keys match the search.").foregroundStyle(.secondary)
                }
                ForEach(keys) { key in
                    Button {
                        if selection.contains(key.id) {
                            selection.remove(key.id)
                        } else {
                            selection.insert(key.id)
                        }
                    } label: {
                        RecipientRow(key: key, selected: selection.contains(key.id))
                    }
                    .buttonStyle(.plain)
                    .disabled(!key.canEncrypt)
                }
            }
            .searchable(text: $query, prompt: Text("Name, email or fingerprint"))
            .autocorrectionDisabled()
            .noAutocapitalization()
            .navigationTitle("Recipients")
            .inlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .sheetSize()
    }
}

/// One key in the recipient list. `selected` is `nil` when the row cannot be selected.
struct RecipientRow: View {
    let key: StoredKey
    let selected: Bool?

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: key.title)
                    .foregroundStyle(key.canEncrypt ? Color.primary : Color.secondary)
                if key.canEncrypt {
                    HStack(spacing: 6) {
                        Text(verbatim: String(key.info.fingerprint.suffix(16)))
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                        VerifiedBadge(verified: key.verified)
                    }
                } else {
                    KeyStatusText(key: key).font(.caption)
                }
            }
            Spacer()
            if selected == true && key.canEncrypt {
                Image(systemName: "checkmark").foregroundStyle(.tint)
            }
        }
        .contentShape(Rectangle())
    }
}

/// Neutral badge for whether the fingerprint has been compared. Does not block encryption.
struct VerifiedBadge: View {
    let verified: Bool

    var body: some View {
        if verified {
            Label("Verified", systemImage: "checkmark.seal.fill")
                .labelStyle(.titleAndIcon)
                .font(.caption2)
                .foregroundStyle(.green)
        } else {
            Label("Not verified", systemImage: "seal")
                .labelStyle(.titleAndIcon)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }
}

/// Why a key cannot be used for encryption.
struct KeyStatusText: View {
    let key: StoredKey

    var body: some View {
        if key.info.revoked {
            Text("Revoked").foregroundStyle(.red)
        } else if key.info.expired {
            Text("Expired").foregroundStyle(.red)
        } else if !key.canEncrypt {
            Text("No valid encryption key").foregroundStyle(.orange)
        } else {
            Text("Valid").foregroundStyle(.secondary)
        }
    }
}
