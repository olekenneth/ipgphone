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
    /// Whether `preparedSignature` is for the text and the attachments put together.
    @State private var signingCombined = false
    /// Set while the Secure Enclave signs (waiting for Face ID or passcode).
    @State private var signing = false
    /// Files and images that are encrypted together with the text.
    @State private var attachments: [Attachment] = []
    @State private var pickingAttachment = false
    @State private var pickingPhoto = false
    @State private var photos: [PhotosPickerItem] = []
    @State private var loadingPhoto = false
    /// The encrypted file in the app's tmp, when an attachment has been encrypted.
    @State private var encryptedURL: URL?
    /// Whether that file is the text and the attachments put together (`OutgoingContent`).
    @State private var combined = false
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
            .fileImporter(
                isPresented: $pickingAttachment, allowedContentTypes: [.data],
                allowsMultipleSelection: true
            ) { picked in
                guard case .success(let urls) = picked else { return }
                error = nil
                urls.forEach(attach)
            }
            .photosPicker(isPresented: $pickingPhoto, selection: $photos, matching: .images)
            .onChange(of: photos) { items in
                if !items.isEmpty { loadPhotos(items) }
            }
            .onChange(of: text) { _ in
                // The result belongs to the text it was made from.
                clearOutput()
            }
            .onChange(of: attachments) { _ in clearOutput() }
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
            editor
            attachmentArea
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { actionBar }
    }

    private var editor: some View {
        TextEditor(text: $text)
            .focused($editing)
            .font(.appEditor)
            .scrollContentBackground(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .padding(.horizontal, EditorMetrics.horizontal)
            .padding(.top, EditorMetrics.top)
            .overlay(alignment: .topLeading) {
                // TextEditor has no placeholder. This one starts where the cursor is.
                if text.isEmpty {
                    Text("Type or paste the text")
                        .font(.appEditor)
                        .foregroundStyle(.tertiary)
                        .padding(.horizontal, EditorMetrics.placeholderLeading)
                        .padding(.top, EditorMetrics.placeholderTop)
                        .allowsHitTesting(false)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    /// The attachments under the text. On the Mac it is always there, as the place to drop files:
    /// the text field itself takes a dropped file as text.
    @ViewBuilder private var attachmentArea: some View {
        #if os(macOS)
        Group {
            if attachments.isEmpty {
                Label(
                    "Drop files or images here to encrypt them with the text",
                    systemImage: "paperclip"
                )
                .font(.appCallout)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, minHeight: 44)
            } else {
                attachmentList
            }
        }
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(
                    Color.secondary.opacity(0.4), style: StrokeStyle(lineWidth: 1, dash: [6])))
        .fileDrop(onFile: { url in
            error = nil
            attach(url)
        })
        .padding(.horizontal)
        .padding(.vertical, 8)
        #else
        if !attachments.isEmpty {
            Divider()
            attachmentList.padding(.vertical, 8)
        }
        #endif
    }

    private var attachmentList: some View {
        VStack(alignment: .leading, spacing: 6) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(attachments) { attachment in
                        AttachmentChip(attachment: attachment) {
                            attachments.removeAll { $0.id == attachment.id }
                        }
                    }
                }
                .padding(.horizontal)
            }
            if attachments.count > 1 || !text.isEmpty {
                Text("Everything is encrypted together in one .gpg file, up to 35 MB.")
                    .font(.appCaption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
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
                    .font(.appFootnote)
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
                        .font(.appCaption)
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
                if !text.isEmpty {
                    Text("\(Int(text.count)) characters")
                        .monospacedDigit()
                }
            }
            .font(.appCaption)
            .foregroundStyle(.secondary)
            HStack(spacing: 16) {
                if text.isEmpty {
                    PasteButton(payloadType: String.self) { strings in
                        let pasted = strings.joined(separator: "\n")
                        Task { @MainActor in
                            text = pasted
                            result = nil
                        }
                    }
                    .barLabelStyle()
                }
                attachMenu
                Toggle(isOn: $sign) {
                    Label("Sign", systemImage: "signature")
                }
                .toggleStyle(.button)
                .barLabelStyle()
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
                // Not while images load: they would be left out of the message.
                .disabled(!hasContent || chosen.isEmpty || signing || loadingPhoto)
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
                #if os(macOS)
                Label("Attachment", systemImage: "paperclip").labelStyle(.titleAndIcon)
                #else
                Image(systemName: "paperclip")
                    .imageScale(.large)
                #endif
            }
        }
        #if os(macOS)
        .fixedSize()
        #endif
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
                .disabled(!hasContent || signing || loadingPhoto)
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
                    ButtonRow {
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
                    }
                } header: {
                    Text("Encrypted file")
                } footer: {
                    VStack(alignment: .leading, spacing: 6) {
                        if combined {
                            Text("The recipient gets one file with the text and the attachments. In other apps it becomes an .eml file, which opens in an email app.")
                                .footerFont()
                        }
                        Text(verbatim: DeviceText.temporaryFileNote)
                            .footerFont()
                    }
                }
            }

            if let result {
                Section {
                    Text(verbatim: result)
                        .font(.appCaption2.monospaced())
                        .textSelection(.enabled)
                        .lineLimit(12)
                    ButtonRow {
                        Button {
                            Clipboard.copy(result)
                            copied = true
                        } label: {
                            Label(
                                copied ? "Copied" : "Copy",
                                systemImage: copied ? "checkmark" : "doc.on.doc")
                        }
                        .prominentOnMac()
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
                    }
                } header: {
                    if result.hasPrefix("-----BEGIN PGP SIGNED MESSAGE-----") {
                        Text("Signed message")
                    } else {
                        Text("Encrypted message")
                    }
                } footer: {
                    if messageURL != nil {
                        Text(verbatim: DeviceText.shareAsFileNote)
                            .footerFont()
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
                ButtonRow {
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
        attachments = []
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
            attachments = []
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

    private var hasContent: Bool { !attachments.isEmpty || !text.isEmpty }

    private func clearOutput() {
        result = nil
        copied = false
        encryptedURL = nil
        combined = false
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
        do {
            let content = try OutgoingContent.make(text: text, attachments: attachments)
            if content.armored {
                result = try encryptMessage(
                    plaintext: content.data, recipientCerts: keys.map(\.info.armored))
            } else {
                let output = try encryptData(
                    data: content.data, fileName: content.fileName,
                    recipientCerts: keys.map(\.info.armored), armored: false)
                try showFile(output, name: content.fileName, combined: content.combined)
            }
            outputRecipients = keys
            store.prefs.noteUsed(selectedKeys.map(\.id))
        } catch {
            result = nil
            self.error = ErrorText.describe(error)
        }
    }

    /// Writes the encrypted file to the app's tmp and shows it. A combined message has no name of
    /// its own inside the encryption, so the file gets one here.
    private func showFile(_ output: Data, name: String, combined: Bool) throws {
        encryptedURL = try TemporaryFiles.write(
            output,
            name: TemporaryFiles.encryptedName(
                for: combined ? OutgoingContent.messageFileName : name))
        self.combined = combined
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

    /// Adds a file the user picked or dropped. A file that cannot be read is left out, and the
    /// error is shown.
    fileprivate func attach(_ url: URL) {
        do {
            let data = try Router.read(url, maxBytes: Attachment.maxBytes)
            add(data, name: url.lastPathComponent)
        } catch {
            self.error = Router.describe(error)
        }
    }

    private func add(_ data: Data, name: String) {
        attachments.append(
            Attachment(name: Attachment.uniqueName(name, among: attachments), data: data))
    }

    /// Loads the images from the photo library as attachments, in the order they were chosen.
    fileprivate func loadPhotos(_ items: [PhotosPickerItem]) {
        loadingPhoto = true
        error = nil
        Task { @MainActor in
            defer {
                loadingPhoto = false
                photos = []
            }
            for item in items {
                do {
                    guard let data = try await item.loadTransferable(type: Data.self) else {
                        throw CocoaError(.fileReadUnknown)
                    }
                    guard data.count <= Attachment.maxBytes else { throw IncomingError.tooLarge }
                    let ext = item.supportedContentTypes.first?.preferredFilenameExtension ?? "jpg"
                    add(data, name: localized("Image") + "." + ext)
                } catch {
                    self.error = Router.describe(error)
                }
            }
        }
    }

    /// Assembles the result once the card or the Secure Enclave has signed.
    private func finishSigning(_ prepared: PreparedSignature, signature: Data) throws {
        let output = try prepared.finish(cardSignature: signature)
        if prepared.armored {
            result = String(decoding: output, as: UTF8.self)
        } else {
            try showFile(output, name: prepared.fileName, combined: signingCombined)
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
            let content = try OutgoingContent.make(
                text: text, attachments: attachments, signedOnly: keys.isEmpty)
            let prepared = try Signing.prepare(
                data: content.data, fileName: content.fileName, signer: store.ownKey,
                recipients: keys, armored: content.armored, cardSigningKey: cardKey)
            signingCombined = content.combined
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

/// One attachment under the text, with a cross to remove it. Images are shown as a small picture.
struct AttachmentChip: View {
    let attachment: Attachment
    let remove: () -> Void

    @State private var image: CGImage?

    var body: some View {
        HStack(spacing: 8) {
            Group {
                if let image {
                    Image(decorative: image, scale: 1)
                        .resizable()
                        .scaledToFill()
                } else {
                    Image(systemName: "doc").foregroundStyle(.secondary)
                }
            }
            .frame(width: 36, height: 36)
            .clipShape(RoundedRectangle(cornerRadius: 6))
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: attachment.name)
                    .font(.appSubheadline)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(verbatim: DecryptView.size(attachment.data.count))
                    .font(.appCaption)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
            Button(action: remove) {
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(Text("Remove"))
        }
        .padding(8)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color.secondary.opacity(0.12)))
        .frame(width: 230)
        .task(id: attachment.id) {
            let data = attachment.data
            image = await Task.detached(priority: .utility) {
                ImageThumbnail.make(data, maxPixels: 108)
            }.value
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

    #if os(macOS)
    private static let maxWidth: CGFloat = 360
    #else
    private static let maxWidth: CGFloat = 220
    #endif

    var body: some View {
        HStack(spacing: 4) {
            if let systemImage {
                Image(systemName: systemImage).font(.appCaption)
            } else if !usable {
                Image(systemName: "exclamationmark.triangle").font(.appCaption)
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
        .font(.appSubheadline)
        .padding(.leading, 10)
        .padding(.trailing, 6)
        .padding(.vertical, 5)
        .background(
            Capsule().fill(usable ? Color.accentColor.opacity(0.15) : Color.orange.opacity(0.2)))
        .frame(maxWidth: Self.maxWidth)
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
                            .font(.appCaption.monospaced())
                            .foregroundStyle(.secondary)
                        VerifiedBadge(verified: key.verified)
                    }
                } else {
                    KeyStatusText(key: key).font(.appCaption)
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
                .font(.appCaption2)
                .foregroundStyle(.green)
        } else {
            Label("Not verified", systemImage: "seal")
                .labelStyle(.titleAndIcon)
                .font(.appCaption2)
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
