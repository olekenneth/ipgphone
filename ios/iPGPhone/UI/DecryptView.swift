import SwiftUI

struct DecryptView: View {
    @EnvironmentObject private var store: KeyStore
    @EnvironmentObject private var router: Router
    @Environment(\.scenePhase) private var scenePhase

    /// The result: plaintext, file name and signature. Kept in memory only.
    @State private var result: DecryptedMessage?
    @State private var error: String?
    @State private var pickingFile = false
    @State private var lookingUp = false
    @State private var lookupError: String?
    /// The signer's key from the keyserver, until the user confirms the import.
    @State private var pendingSigner: PendingImport?
    /// The message ready for the card. Set while the PIN sheet is shown.
    @State private var prepared: PreparedDecryption?
    /// The keys the message is encrypted to when none of them is known as the user's own. The
    /// user chooses one before the PIN sheet opens.
    @State private var unconfirmed: [PreparedDecryption] = []
    /// Set while the Secure Enclave decrypts (waiting for Face ID or passcode).
    @State private var decrypting = false
    /// Set while a large message with attachments is taken apart. Cleared with the result, so
    /// plaintext that is ready too late is dropped.
    @State private var unpacking: UUID?
    /// The plaintext content, recognised by type. Set together with `result`.
    @State private var item: DecryptedItem?
    /// Set when the plaintext is a MIME message (encrypted email): body and attachments.
    @State private var mime: MIMEDisplay?
    /// Shows the MIME message as raw text.
    @State private var showRawMIME = false

    private var message: String { router.encryptedMessage }
    private var hasMessage: Bool { !message.isEmpty || router.encryptedFile != nil }
    private var isCleartextSigned: Bool {
        Messages.extractCleartextSigned(from: message) != nil
            && Messages.extractArmored(from: message) == nil
    }

    var body: some View {
        NavigationStack {
            screen
            .navigationTitle("Decrypt")
            .sheet(item: $prepared) { prepared in
                PinSheet(
                    title: "Decrypt",
                    actionTitle: "Decrypt with YubiKey",
                    key: prepared.key,
                    keyFingerprint: prepared.request.keyFingerprint
                ) { pin, allowLastAttempt in
                    let response = try await CardConnection.run(
                        prompt: localized("Hold the YubiKey against the top of the iPhone."),
                        success: localized("Done.")
                    ) { session in
                        try await session.decipher(
                            prepared.request, pin: pin, allowLastAttempt: allowLastAttempt)
                    }
                    // The card held the key and took the PIN: the key is the user's.
                    store.noteCardKey(prepared.request.keyFingerprint)
                    present(try prepared.finish(cardResponse: response, knownKeys: store.keys))
                }
            }
            .confirmationDialog(
                "The key is not known as yours",
                isPresented: Binding(
                    get: { !unconfirmed.isEmpty }, set: { if !$0 { unconfirmed = [] } }),
                titleVisibility: .visible
            ) {
                ForEach(unconfirmed) { candidate in
                    Button {
                        prepared = candidate
                    } label: {
                        Text(verbatim: candidate.key.title)
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("The message is encrypted to a key the app has not seen on your YubiKey. Choose it only if the key is yours.")
            }
            .sheet(item: $pendingSigner) { pending in
                ImportConfirmSheet(pending: pending) { _ in verifyAgain() }
            }
            .fileImporter(isPresented: $pickingFile, allowedContentTypes: Router.openableTypes) {
                result in
                if case .success(let url) = result { router.open(url, store: store) }
            }
            // Covers the app in the app switcher while decrypted content is open.
            .onChange(of: result) { PrivacyShield.shared.isNeeded = $0 != nil }
            .onChange(of: router.encryptedMessage) { _ in clearResult() }
            .onChange(of: router.encryptedFile) { _ in clearResult() }
            .onChange(of: scenePhase) { phase in
                // Plaintext must not linger when the app goes to the background.
                if phase == .background { clearResult() }
            }
        }
    }

    /// The Mac starts with one large place for the message, and shows the result above the message
    /// it came from. The iPhone has everything in one form.
    @ViewBuilder private var screen: some View {
        #if os(macOS)
        Group {
            if hasMessage {
                Form {
                    if let result { resultSection(result) }
                    messageSection
                    if result == nil { actionSection }
                    errorSection
                }
            } else {
                DecryptWelcome(
                    showsGuide: store.keys.isEmpty,
                    paste: { router.encryptedMessage = $0 },
                    openFile: { pickingFile = true })
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .fileDrop(
            onFile: { router.open($0, store: store) },
            onText: { text in
                // Only a message. A selection dragged from the decrypted text must not replace it.
                guard Messages.extractArmored(from: text) != nil
                    || Messages.extractCleartextSigned(from: text) != nil
                else { return }
                router.encryptedMessage = text
            })
        #else
        Form {
            if store.keys.isEmpty {
                GettingStartedSection()
            }
            messageSection
            actionSection
            errorSection
            if let result {
                resultSection(result)
            }
        }
        #endif
    }

    private var messageSection: some View {
        Section {
            // The message is shown as a short excerpt. It is never edited by hand, and a
            // text field with the whole block is both long and tedious to scroll past.
            if let file = router.encryptedFile {
                Label {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: file.name)
                        Text(verbatim: Self.size(file.data.count))
                            .font(.appCaption)
                            .foregroundStyle(.secondary)
                    }
                } icon: {
                    Image(systemName: "doc.fill")
                }
            } else if message.isEmpty {
                Text("No message yet.")
                    .foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    Text(verbatim: preview)
                        .font(.appCaption.monospaced())
                        .lineLimit(4)
                        .truncationMode(.middle)
                        .foregroundStyle(.secondary)
                    Text("\(Int(message.count)) characters")
                        .font(.appCaption)
                        .foregroundStyle(.secondary)
                }
            }
            #if os(macOS)
            ButtonRow {
                pasteButton
                openFileButton
                clearButton
            }
            #else
            HStack {
                pasteButton
                Spacer()
                if hasMessage { clearButton.buttonStyle(.borderless) }
            }
            openFileButton
            #endif
        } header: {
            Text("Encrypted message")
        } footer: {
            #if os(iOS)
            Text("Paste the whole message, from “-----BEGIN PGP MESSAGE-----” to “-----END PGP MESSAGE-----”, or open an .asc, .gpg or .pgp file.")
                .footerFont()
            #endif
        }
    }

    private var pasteButton: some View {
        PasteButton(payloadType: String.self) { strings in
            let text = strings.joined(separator: "\n")
            Task { @MainActor in router.encryptedMessage = text }
        }
        .labelStyle(.titleAndIcon)
    }

    private var openFileButton: some View {
        Button {
            pickingFile = true
        } label: {
            Label("Open file", systemImage: "doc")
        }
    }

    private var clearButton: some View {
        Button("Clear", role: .destructive) {
            router.encryptedMessage = ""
            router.encryptedFile = nil
        }
    }

    private var actionSection: some View {
        Section {
            if isCleartextSigned {
                Button {
                    verifyCleartext()
                } label: {
                    Label("Verify signature", systemImage: "checkmark.seal")
                }
                .prominentOnMac()
            } else {
                Button {
                    prepare()
                } label: {
                    Label(
                        decrypting || unpacking != nil ? "Decrypting …" : "Decrypt",
                        systemImage: "lock.open")
                }
                .prominentOnMac()
                .disabled(!hasMessage || decrypting || unpacking != nil)
            }
        } footer: {
            if isCleartextSigned {
                Text("The message is signed but not encrypted. The signature is checked without the YubiKey.")
                    .footerFont()
            } else if !store.keys.isEmpty {
                Text(verbatim: DeviceText.decryptNote)
                    .footerFont()
            }
        }
    }

    @ViewBuilder private var errorSection: some View {
        if let error {
            Section { ErrorRow(message: error) }
        }
    }

    @ViewBuilder private func resultSection(_ result: DecryptedMessage) -> some View {
        let summary = SignatureSummary(result.signature, keys: store.keys)
        // A text without a file name is the message itself: it is shown and copied, but never
        // written to a file.
        let isMessageText = item?.kind == .text && result.fileName == nil
        let mail = showRawMIME ? nil : mime
        // The body of an email is text to copy, not a file.
        let shown: DecryptedItem? = mail != nil ? mail?.body : item
        let shownIsText = mail != nil ? shown?.kind == .text : isMessageText
        Section {
            SignatureLine(summary: summary)
            if case .unknownSigner(let issuer) = summary {
                Button {
                    lookUpSigner(issuer)
                } label: {
                    Label(
                        lookingUp ? "Fetching…" : "Search for the key on keys.openpgp.org",
                        systemImage: "magnifyingglass")
                }
                .disabled(lookingUp)
                if let lookupError {
                    ErrorRow(message: lookupError)
                }
            }
            if let mail {
                if let subject = mail.subject {
                    LabeledContent("Subject") { Text(verbatim: subject).privacySensitive() }
                }
                if let from = mail.from {
                    VStack(alignment: .leading, spacing: 2) {
                        LabeledContent("From") { Text(verbatim: from).privacySensitive() }
                        // This field is in the message and can be written by anyone. Only the
                        // signature line above says who actually signed.
                        Text("The sender field is not verified. See the signature above.")
                            .font(.appCaption)
                            .foregroundStyle(.secondary)
                    }
                }
                // A message with files only is complete without a text. An email is not.
                if mail.body == nil, mail.isEmail {
                    Text("The email has no text.")
                        .foregroundStyle(.secondary)
                }
            }
            if let shown {
                DecryptedItemRows(item: shown, offersFile: !shownIsText)
                    .id(shown.id)
            }
            ButtonRow {
                if mime != nil {
                    Button {
                        showRawMIME.toggle()
                    } label: {
                        Label(
                            showRawMIME ? "Show as email" : "Show raw message",
                            systemImage: showRawMIME ? "envelope" : "doc.plaintext")
                    }
                }
                Button {
                    router.reply(to: summary.replyRecipient)
                } label: {
                    Label("Reply", systemImage: "arrowshape.turn.up.left")
                }
                // Only for text shown as text: the quote is plaintext the user has read.
                if shownIsText, let text = shown?.text, ReplyQuote.canQuote(text) {
                    Button {
                        router.reply(
                            to: summary.replyRecipient, quote: ReplyQuote.draft(quoting: text) ?? "")
                    } label: {
                        Label("Reply with quote", systemImage: "text.quote")
                    }
                }
            }
        } header: {
            if let mail {
                if mail.isEmail { Text("Email") } else { Text("Message") }
            } else {
                sectionTitle
            }
        } footer: {
            if shownIsText {
                Text("Copied text stays on this device only and is removed from the clipboard after a minute and a half. The plaintext is not stored.")
                    .footerFont()
            } else {
                Text(verbatim: DeviceText.temporaryContentNote)
                    .footerFont()
            }
        }
        if let mail, !mail.attachments.isEmpty {
            ForEach(mail.attachments) { attachment in
                Section {
                    DecryptedItemRows(item: attachment)
                } header: {
                    Text(verbatim: attachment.name)
                }
            }
        }
    }

    private var sectionTitle: Text {
        switch item?.kind {
        case .text?: return Text("Plaintext")
        case .html?: return Text("HTML")
        case .image?: return Text("Image")
        case .video?: return Text("Video")
        case .pdf?: return Text("PDF")
        default: return Text("Decrypted file")
        }
    }

    /// The start of the message, without surrounding blank lines.
    private var preview: String {
        String(message.trimmingCharacters(in: .whitespacesAndNewlines).prefix(400))
    }

    private func clearResult() {
        unpacking = nil
        result = nil
        item = nil
        mime = nil
        showRawMIME = false
        error = nil
        lookupError = nil
        pendingSigner = nil
        TemporaryFiles.removeAll()
    }

    static func size(_ bytes: Int) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .file)
    }

    /// Shows the result by content type. Nothing is written to a file until the user asks.
    private func present(_ decrypted: DecryptedMessage) {
        let item = DecryptedItem(
            data: decrypted.plaintext, name: decrypted.fileName,
            sourceName: router.encryptedFile?.name)
        func show(_ mime: MIMEDisplay?) {
            self.item = item
            self.mime = mime
            result = decrypted
        }
        // An encrypted email (PGP/MIME), or a text with attachments from this app. A large one
        // counts as a file, not as text. If it cannot be parsed, it is shown as it is.
        guard item.kind == .text || item.kind == .file else { return show(nil) }
        let data = decrypted.plaintext
        let name = decrypted.fileName
        guard data.count > ContentSniffer.maxInlineText else {
            return show(MIMEMessage.display(decrypted: data, fileName: name))
        }
        // Tens of megabytes take a second or two, which must not stop the window.
        let id = UUID()
        unpacking = id
        Task { @MainActor in
            let mime = await Task.detached(priority: .userInitiated) {
                MIMEMessage.display(decrypted: data, fileName: name)
            }.value
            guard unpacking == id else { return }
            unpacking = nil
            show(mime)
        }
    }

    /// Checks the message before the PIN sheet opens, so message errors show without a PIN entry.
    private func prepare() {
        clearResult()
        if let file = router.encryptedFile {
            prepare(data: file.data)
            return
        }
        guard let armored = Messages.extractArmored(from: message) else {
            error = ErrorText.describe(MessageError.notAMessage)
            Haptics.failure()
            return
        }
        prepare(data: Data(armored.utf8))
    }

    private func prepare(data: Data) {
        do {
            // Keys on this iPhone are tried first, so the YubiKey is only needed when necessary,
            // and only keys known as the user's own are used without asking.
            switch try Messages.candidates(
                data: data, keys: store.keysForDecryption, own: store.ownKeys)
            {
            case .mine(let prepared):
                if store.isDeviceKey(prepared.key) {
                    decryptOnDevice(prepared)
                } else {
                    self.prepared = prepared
                }
            case .unconfirmed(let candidates):
                unconfirmed = Array(candidates.prefix(5))
            }
        } catch {
            // A message that is only signed opens without the card.
            if let signed = try? verifySignedMessage(
                message: data, knownCerts: store.keys.map(\.info.armored))
            {
                present(signed)
                return
            }
            self.error = ErrorText.describe(error)
            Haptics.failure()
        }
    }

    /// Decrypts with the key in the Secure Enclave: no PIN and no YubiKey, only Face ID
    /// or the passcode.
    private func decryptOnDevice(_ prepared: PreparedDecryption) {
        guard !decrypting else { return }
        decrypting = true
        let deviceKeys = store.deviceKeys
        let reason = DeviceText.decryptReason(keyTitle: prepared.key.title)
        Task { @MainActor in
            defer { decrypting = false }
            do {
                let secret = try await Task.detached(priority: .userInitiated) {
                    try deviceKeys.decipher(prepared.request, reason: reason)
                }.value
                present(try prepared.finish(cardResponse: secret, knownKeys: store.keys))
                Haptics.success()
            } catch DeviceKeyError.cancelled {
                // The user cancelled.
            } catch {
                self.error = ErrorText.describe(error)
                Haptics.failure()
            }
        }
    }

    private func verifyCleartext() {
        clearResult()
        guard let block = Messages.extractCleartextSigned(from: message) else { return }
        do {
            let verified = try Messages.verifySigned(block, keys: store.keys)
            present(
                DecryptedMessage(
                    plaintext: Data(verified.text.utf8), fileName: nil,
                    signature: verified.signature, signatures: verified.signatures))
        } catch {
            self.error = ErrorText.describe(error)
            Haptics.failure()
        }
    }

    /// Fetches the signer's key. It is stored only after the user has confirmed it.
    private func lookUpSigner(_ issuer: String) {
        guard let url = KeyFetcher.keyserverURL(query: issuer) else { return }
        lookingUp = true
        lookupError = nil
        Task { @MainActor in
            defer { lookingUp = false }
            do {
                let found = try parseCertificates(data: try await KeyFetcher.fetch(url))
                    .filter { KeyFetcher.matches(issuer: issuer, $0) }
                guard !found.isEmpty else { throw KeyFetcher.FetchError.notFound }
                // The message may have been cleared while the key was fetched.
                guard result != nil else { return }
                pendingSigner = try store.previewImport(found)
            } catch {
                lookupError = ErrorText.describe(error)
            }
        }
    }

    /// Verifies the signature again with the plaintext in memory, after a key has come in.
    private func verifyAgain() {
        guard let decrypted = result else { return }
        do {
            let status = try verifyDetached(
                data: decrypted.plaintext, signatures: decrypted.signatures,
                knownCerts: store.keys.map(\.info.armored))
            result = DecryptedMessage(
                plaintext: decrypted.plaintext, fileName: decrypted.fileName,
                signature: status, signatures: decrypted.signatures)
        } catch {
            lookupError = ErrorText.describe(error)
        }
    }
}

/// The line above the plaintext that says who signed.
struct SignatureLine: View {
    let summary: SignatureSummary

    private func short(_ fingerprint: String) -> String {
        String(fingerprint.suffix(16))
    }

    var body: some View {
        switch summary {
        case .notSigned:
            Label("Not signed", systemImage: "seal")
                .foregroundStyle(.secondary)
        case .valid(let key):
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Signed by \(key.title)")
                    if key.info.revoked {
                        Text("The key has been revoked.")
                            .font(.appCaption)
                            .foregroundStyle(.orange)
                    } else if key.info.expired {
                        Text("The key has expired.")
                            .font(.appCaption)
                            .foregroundStyle(.orange)
                    }
                    if !key.verified {
                        Text("The fingerprint has not been compared.")
                            .font(.appCaption)
                            .foregroundStyle(.secondary)
                    }
                }
            } icon: {
                Image(systemName: "checkmark.seal.fill")
                    .foregroundStyle(key.verified ? Color.green : Color.secondary)
            }
        case .validUnknownKey(let fingerprint):
            Label("Valid signature from \(short(fingerprint))", systemImage: "checkmark.seal")
        case .unknownSigner(let issuer):
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Signed by an unknown key")
                    Text(verbatim: Fingerprint.grouped(issuer))
                        .font(.appCaption.monospaced())
                        .foregroundStyle(.secondary)
                }
            } icon: {
                Image(systemName: "questionmark.diamond").foregroundStyle(.orange)
            }
        case .invalid(let key):
            Label {
                if let key {
                    Text("Invalid signature from \(key.title). The message may have been altered.")
                } else {
                    Text("Invalid signature. The message may have been altered.")
                }
            } icon: {
                Image(systemName: "xmark.seal.fill")
            }
            .foregroundStyle(.red)
        }
    }
}

/// First-run guide, shown as long as no key is stored.
struct GettingStartedSection: View {
    @EnvironmentObject private var router: Router

    var body: some View {
        Section {
            Label("Read the YubiKey under Keys", systemImage: "1.circle")
            Label("Import the public key that belongs to it", systemImage: "2.circle")
            Label("Paste an encrypted message and decrypt", systemImage: "3.circle")
            Button {
                router.tab = .keys
            } label: {
                Label("Go to Keys", systemImage: "key")
            }
        } header: {
            Text("Get started")
        } footer: {
            Text(verbatim: DeviceText.gettingStartedNote)
                .footerFont()
        }
    }
}
