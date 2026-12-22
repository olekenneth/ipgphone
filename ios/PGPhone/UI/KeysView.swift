import SwiftUI

struct KeysView: View {
    @EnvironmentObject private var store: KeyStore

    @State private var reading = false
    @State private var fetching = false
    @State private var error: String?
    @State private var notice: String?
    @State private var importNotice: String?
    @State private var importing = false
    @State private var scanning = false
    @State private var creating = false
    /// Keys that were fetched for the card, until the user confirms the import.
    @State private var pending: PendingImport?
    /// The Secure Enclave key the user asked to delete, until it is confirmed.
    @State private var deleting: StoredKey?

    var body: some View {
        NavigationStack {
            List {
                cardSection
                if let card = store.card {
                    cardDetails(card)
                }
                keysSection
                Section {
                    LabeledContent("iPGPhone core", value: coreVersion())
                }
            }
            .navigationTitle("Keys")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Menu {
                        Button {
                            importing = true
                        } label: {
                            Label("Import key", systemImage: "plus")
                        }
                        Button {
                            creating = true
                        } label: {
                            Label("Create key", systemImage: "key.viewfinder")
                        }
                        Button {
                            scanning = true
                        } label: {
                            Label("Scan fingerprint", systemImage: "qrcode.viewfinder")
                        }
                    } label: {
                        Label("Add", systemImage: "plus")
                    }
                }
            }
            .sheet(isPresented: $importing) {
                ImportKeyView { keys in importNotice = ImportSummary.text(for: keys) }
            }
            .sheet(item: $pending) { pending in
                ImportConfirmSheet(pending: pending) { keys in
                    importNotice = ImportSummary.text(for: keys)
                }
            }
            .sheet(isPresented: $scanning) {
                ScanFingerprintSheet(expected: nil)
            }
            .sheet(isPresented: $creating) {
                CreateKeyView { key in
                    importNotice = localized("The key “%@” was created.", key.title)
                }
            }
            .confirmationDialog(
                "Delete the key and the private key?",
                isPresented: Binding(
                    get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
                titleVisibility: .visible, presenting: deleting
            ) { key in
                Button("Delete for good", role: .destructive) { store.delete(key) }
                Button("Cancel", role: .cancel) {}
            } message: { _ in
                Text(verbatim: DeviceKeyText.deleteWarning)
            }
        }
    }

    // MARK: Card

    private var cardSection: some View {
        Section {
            Button {
                readCard()
            } label: {
                Label(reading ? "Reading…" : "Read YubiKey", systemImage: "wave.3.right.circle")
            }
            .disabled(reading)
            if let error {
                ErrorRow(message: error)
            }
        } header: {
            Text("OpenPGP card")
        } footer: {
            Text("Reads the serial number, PIN status and fingerprints without entering the PIN. Use USB-C, or hold the YubiKey against the top of the iPhone.")
        }
    }

    @ViewBuilder private func cardDetails(_ card: CardSnapshot) -> some View {
        Section("Card information") {
            LabeledContent("Serial number", value: card.info.identity.serial)
            LabeledContent(
                "OpenPGP", value: "\(card.info.identity.specMajor).\(card.info.identity.specMinor)")
            LabeledContent("PIN attempts left", value: String(card.info.pwStatus.pw1Retries))
            LabeledContent(
                "PIN for signing",
                value: card.info.pwStatus.pw1ValidForMultipleSignatures
                    ? localized("Valid for several signatures") : localized("Valid for one signature"))
            if let count = card.signatureCount {
                LabeledContent("Signatures made", value: String(count))
            }
        }
        Section("Keys on the card") {
            slot("Signing", card.info.signatureFingerprint, card.info.signatureAlgorithm)
            slot("Decryption", card.info.decryptionFingerprint, card.info.decryptionAlgorithm)
            slot(
                "Authentication", card.info.authenticationFingerprint,
                card.info.authenticationAlgorithm)
        }
        Section {
            if let key = store.key(for: card.info) {
                Label {
                    Text(verbatim: key.title)
                } icon: {
                    Image(systemName: "checkmark.seal.fill").foregroundStyle(.green)
                }
            } else if card.info.decryptionFingerprint == nil {
                Text("The card has no decryption key.").foregroundStyle(.secondary)
            } else {
                if let url = card.publicKeyURL {
                    Button {
                        fetch(from: url, for: card.info)
                    } label: {
                        Label("Fetch from the address on the card", systemImage: "link")
                    }
                    .disabled(fetching)
                }
                Button {
                    fetchFromKeyserver(for: card.info)
                } label: {
                    Label("Search keys.openpgp.org", systemImage: "magnifyingglass")
                }
                .disabled(fetching)
                Button {
                    importing = true
                } label: {
                    Label("Paste the key", systemImage: "doc.on.clipboard")
                }
            }
            if let notice {
                Text(verbatim: notice).font(.callout).foregroundStyle(.secondary)
            }
        } header: {
            Text("Public key for the card")
        } footer: {
            if store.key(for: card.info) == nil, card.info.decryptionFingerprint != nil {
                if let url = card.publicKeyURL {
                    Text(verbatim: url)
                } else {
                    Text("The card does not store the public key. It must be imported before the app can decrypt.")
                }
            }
        }
    }

    private func slot(_ title: LocalizedStringKey, _ fingerprint: String?, _ algorithm: String?)
        -> some View
    {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(title).font(.subheadline)
                Spacer()
                if fingerprint != nil, let algorithm {
                    Text(verbatim: algorithm).font(.subheadline).foregroundStyle(.secondary)
                }
            }
            if let fingerprint {
                FingerprintText(fingerprint: fingerprint)
            } else {
                Text("Empty key slot").font(.footnote).foregroundStyle(.secondary)
            }
        }
    }

    // MARK: Stored keys

    private var keysSection: some View {
        Section {
            if let importNotice {
                Label {
                    Text(verbatim: importNotice)
                } icon: {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                }
                .font(.callout)
            }
            if store.keys.isEmpty {
                Text("No keys have been imported.").foregroundStyle(.secondary)
                Button {
                    importing = true
                } label: {
                    Label("Import key", systemImage: "plus")
                }
                Button {
                    creating = true
                } label: {
                    Label("Create key", systemImage: "key.viewfinder")
                }
            }
            ForEach(store.keys) { key in
                NavigationLink {
                    KeyDetailView(fingerprint: key.id)
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(verbatim: key.title)
                            if key.id == store.ownKeyFingerprint {
                                Text("My key")
                                    .font(.caption2)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Capsule().fill(Color.accentColor.opacity(0.15)))
                            }
                            if store.isDeviceKey(key) {
                                Image(systemName: "iphone")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .accessibilityLabel(Text("Private key on this iPhone"))
                            }
                        }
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
                }
            }
            .onDelete { offsets in
                for key in offsets.map({ store.keys[$0] }) {
                    // A key in the Secure Enclave cannot be recovered, so it is confirmed first.
                    if store.isDeviceKey(key) {
                        deleting = key
                    } else {
                        store.delete(key)
                    }
                }
            }
        } header: {
            Text("Public keys")
        }
    }

    // MARK: Actions

    private func readCard() {
        reading = true
        error = nil
        notice = nil
        Task { @MainActor in
            defer { reading = false }
            do {
                store.card = try await CardConnection.run(
                    prompt: localized("Hold the YubiKey against the top of the iPhone."),
                    success: localized("The card has been read.")
                ) { session in
                    try await session.readCard()
                }
                Haptics.success()
            } catch {
                store.card = nil
                self.error = CardConnection.message(for: error)
                if self.error != nil { Haptics.failure() }
            }
        }
    }

    private func fetch(from address: String, for card: CardInfo) {
        download(for: card) { try KeyFetcher.url(from: address) }
    }

    private func fetchFromKeyserver(for card: CardInfo) {
        // The card reports the subkey fingerprint. The keyserver finds the full key from it.
        download(for: card) {
            guard
                let fingerprint = card.decryptionFingerprint,
                let url = KeyFetcher.keyserverURL(query: fingerprint)
            else { throw KeyFetcher.FetchError.notFound }
            return url
        }
    }

    private func download(for card: CardInfo, url: @escaping () throws -> URL) {
        fetching = true
        notice = nil
        Task { @MainActor in
            defer { fetching = false }
            do {
                let found = try parseCertificates(data: try await KeyFetcher.fetch(try url()))
                // Only the key the card asks for is offered.
                let matching = found.filter {
                    StoredKey(info: $0).contains(fingerprint: card.decryptionFingerprint)
                }
                guard !matching.isEmpty else {
                    notice = localized("The key that was found does not belong to this card.")
                    return
                }
                pending = try store.previewImport(matching)
            } catch {
                notice = ErrorText.describe(error)
            }
        }
    }
}

struct KeyDetailView: View {
    @EnvironmentObject private var store: KeyStore
    @Environment(\.dismiss) private var dismiss
    let fingerprint: String

    @State private var confirmDelete = false
    @State private var refreshing = false
    @State private var notice: String?
    @State private var copiedFingerprint = false
    @State private var showingQR = false
    @State private var scanning = false
    @State private var pending: PendingImport?

    var body: some View {
        if let key = store.keys.first(where: { $0.id == fingerprint }) {
            content(key)
        } else {
            Text("The key has been deleted.").foregroundStyle(.secondary)
        }
    }

    private func content(_ key: StoredKey) -> some View {
        List {
            Section("User IDs") {
                if key.info.userIds.isEmpty {
                    Text("No valid user IDs").foregroundStyle(.secondary)
                }
                ForEach(key.info.userIds, id: \.self) { userID in
                    Text(verbatim: userID).textSelection(.enabled)
                }
            }
            Section {
                LabeledContent("Algorithm", value: key.info.algorithm)
                LabeledContent("Usage", value: usage(key.info.primaryUsage))
                LabeledContent("Created", value: date(key.info.created))
                if let expires = key.info.expires {
                    LabeledContent("Expires", value: date(expires))
                }
                LabeledContent("Status") { KeyStatusText(key: key) }
                FingerprintText(fingerprint: key.info.fingerprint)
                Button {
                    Clipboard.copy(key.info.fingerprint)
                    copiedFingerprint = true
                } label: {
                    Label(
                        copiedFingerprint ? "Copied" : "Copy fingerprint",
                        systemImage: copiedFingerprint ? "checkmark" : "doc.on.doc")
                }
            } header: {
                Text("Primary key")
            }
            if !key.info.subkeys.isEmpty {
                Section("Subkeys") {
                    ForEach(key.info.subkeys, id: \.fingerprint) { sub in
                        subkeyRow(sub, encryption: sub.fingerprint == key.info.encryptionFingerprint)
                    }
                }
            }
            if store.isDeviceKey(key) {
                Section {
                    Label("Private key on this iPhone", systemImage: "iphone")
                } header: {
                    Text("Secure Enclave")
                } footer: {
                    Text(verbatim: DeviceKeyText.storageNote)
                }
            }
            Section {
                Toggle(
                    "Fingerprint has been compared",
                    isOn: Binding(
                        get: { key.verified },
                        set: { store.setVerified(key, $0) }))
                Button {
                    scanning = true
                } label: {
                    Label("Scan QR code and compare", systemImage: "qrcode.viewfinder")
                }
                Button {
                    showingQR = true
                } label: {
                    Label("Show fingerprint as QR code", systemImage: "qrcode")
                }
            } header: {
                Text("Verification")
            } footer: {
                Text("Compare the fingerprint with the owner of the key, for example face to face or by scanning the QR code in their app. The mark is only for you and is not shared.")
            }
            Section {
                if key.id == store.ownKeyFingerprint {
                    Label("This is your key", systemImage: "person.crop.circle.badge.checkmark")
                    Button("Don't use as my key") { store.setOwnKey(nil) }
                } else {
                    Button {
                        store.setOwnKey(key.id)
                    } label: {
                        Label("Use as my key", systemImage: "person.crop.circle")
                    }
                }
            } footer: {
                Text("Your own key is used by “Also encrypt to me”. The key that belongs to the YubiKey is chosen automatically when the card is read.")
            }
            Section {
                Button {
                    refresh(key)
                } label: {
                    Label(
                        refreshing ? "Fetching…" : "Update from keyserver",
                        systemImage: "arrow.clockwise")
                }
                .disabled(refreshing)
                if let notice {
                    Text(verbatim: notice).font(.callout).foregroundStyle(.secondary)
                }
                ShareLink(item: key.info.armored) {
                    Label("Share key", systemImage: "square.and.arrow.up")
                }
                Button {
                    Clipboard.copy(key.info.armored)
                } label: {
                    Label("Copy public key", systemImage: "doc.on.doc")
                }
                Button(role: .destructive) {
                    confirmDelete = true
                } label: {
                    Label("Delete", systemImage: "trash")
                }
            } footer: {
                Text("Updating fetches the key from keys.openpgp.org by fingerprint, for example to get a new expiry date or a revocation.")
            }
        }
        .navigationTitle(Text(verbatim: key.title))
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog(
            "Delete the key?", isPresented: $confirmDelete, titleVisibility: .visible
        ) {
            if store.isDeviceKey(key) {
                Button("Delete for good", role: .destructive) {
                    store.delete(key)
                    dismiss()
                }
            } else {
                Button("Delete", role: .destructive) {
                    store.delete(key)
                    dismiss()
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            if store.isDeviceKey(key) {
                Text(verbatim: DeviceKeyText.deleteWarning)
            }
        }
        .sheet(item: $pending) { pending in
            ImportConfirmSheet(pending: pending) { _ in
                notice = localized("The key has been updated.")
            }
        }
        .sheet(isPresented: $showingQR) {
            FingerprintQRSheet(key: key)
        }
        .sheet(isPresented: $scanning) {
            ScanFingerprintSheet(expected: key)
        }
    }

    private func subkeyRow(_ sub: SubkeyInfo, encryption: Bool) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(verbatim: sub.algorithm).font(.subheadline)
                Spacer()
                Text(verbatim: usage(sub.usage)).font(.subheadline).foregroundStyle(.secondary)
            }
            FingerprintText(fingerprint: sub.fingerprint)
            Group {
                if sub.revoked {
                    Text("Revoked").foregroundStyle(.red)
                } else if !sub.bound {
                    Text("Not bound to the key").foregroundStyle(.orange)
                } else if sub.expired {
                    Text("Expired").foregroundStyle(.red)
                } else if let expires = sub.expires {
                    Text("Created \(date(sub.created)), expires \(date(expires))")
                        .foregroundStyle(.secondary)
                } else {
                    Text("Created \(date(sub.created)), does not expire")
                        .foregroundStyle(.secondary)
                }
            }
            .font(.caption)
            if encryption {
                Text("Used for encryption").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func usage(_ usage: KeyUsage) -> String {
        var parts = [String]()
        if usage.certify { parts.append(localized("Certification")) }
        if usage.sign { parts.append(localized("Signing")) }
        if usage.encrypt { parts.append(localized("Encryption")) }
        if usage.authenticate { parts.append(localized("Authentication")) }
        return parts.isEmpty ? "–" : parts.joined(separator: ", ")
    }

    private func date(_ seconds: UInt64) -> String {
        Date(timeIntervalSince1970: TimeInterval(seconds))
            .formatted(date: .abbreviated, time: .omitted)
    }

    private func refresh(_ key: StoredKey) {
        guard let url = KeyFetcher.keyserverURL(query: key.info.fingerprint) else { return }
        refreshing = true
        notice = nil
        Task { @MainActor in
            defer { refreshing = false }
            do {
                let data = try await KeyFetcher.fetch(url)
                // Only the same key is accepted. The verified badge stays.
                let fresh = try parseCertificates(data: data)
                    .filter { $0.fingerprint == key.info.fingerprint }
                guard !fresh.isEmpty else { throw KeyFetcher.FetchError.notFound }
                let preview = try store.previewImport(fresh)
                if preview.isUnchanged {
                    notice = localized("The key is already up to date.")
                } else {
                    pending = preview
                }
            } catch {
                notice = ErrorText.describe(error)
            }
        }
    }
}

/// The fingerprint as a QR code, so others can scan it.
struct FingerprintQRSheet: View {
    @Environment(\.dismiss) private var dismiss
    let key: StoredKey

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                QRCodeView(text: Fingerprint.qrPayload(key.info.fingerprint))
                    .padding(24)
                    .background(Color.white)
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                    .padding()
                Text(verbatim: key.title).font(.headline)
                FingerprintText(fingerprint: key.info.fingerprint)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
                Spacer()
            }
            .navigationTitle("Fingerprint")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}

/// Import by pasting a key, or by fetching it from a URL, keyserver or WKD.
struct ImportKeyView: View {
    @EnvironmentObject private var store: KeyStore
    @Environment(\.dismiss) private var dismiss
    /// Called with the keys that came in.
    var onImported: ([StoredKey]) -> Void = { _ in }

    @State private var pickingFile = false
    @State private var query = ""
    @State private var error: String?
    @State private var fetching = false
    /// The keys that were read, until the user confirms the import.
    @State private var pending: PendingImport?
    @FocusState private var editing: Bool

    private var isEmail: Bool { KeyFetcher.wkdURLs(email: query) != nil }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    PasteButton(payloadType: String.self) { strings in
                        let text = strings.joined(separator: "\n")
                        Task { @MainActor in review(Data(text.utf8)) }
                    }
                    .labelStyle(.titleAndIcon)
                    Button {
                        pickingFile = true
                    } label: {
                        Label("Open file", systemImage: "doc")
                    }
                } header: {
                    Text("Paste or open a public key")
                } footer: {
                    Text("The whole block starting with “-----BEGIN PGP PUBLIC KEY BLOCK-----”, or an .asc file. If it contains several keys, all are imported.")
                }

                Section {
                    TextField("Email, fingerprint or https address", text: $query)
                        .keyboardType(.emailAddress)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .focused($editing)
                        .submitLabel(.search)
                        .onSubmit { search() }
                    Button {
                        search()
                    } label: {
                        Label(
                            fetching ? "Fetching…" : "Search keys.openpgp.org",
                            systemImage: "magnifyingglass")
                    }
                    .disabled(fetching || query.isEmpty)
                    if isEmail {
                        Button {
                            searchWKD()
                        } label: {
                            Label("Search the email domain (WKD)", systemImage: "globe")
                        }
                        .disabled(fetching)
                    }
                } header: {
                    Text("Fetch from the web")
                } footer: {
                    if isEmail {
                        Text("WKD asks the domain in the address directly. The lookup reveals to the domain that someone is looking up this address. Check the fingerprint against another source before you trust the key.")
                    } else {
                        Text("Email addresses and fingerprints are looked up on keys.openpgp.org. Check the fingerprint against another source before you trust the key.")
                    }
                }

                if let error {
                    Section { ErrorRow(message: error) }
                }
            }
            .navigationTitle("Import key")
            .navigationBarTitleDisplayMode(.inline)
            .sheet(item: $pending) { pending in
                ImportConfirmSheet(pending: pending) { keys in
                    onImported(keys)
                    dismiss()
                }
            }
            .fileImporter(isPresented: $pickingFile, allowedContentTypes: Router.openableTypes) {
                result in
                guard case .success(let url) = result else { return }
                do {
                    review(try Router.read(url))
                } catch {
                    self.error = Router.describe(error)
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }

    /// Reads the keys and asks the user to confirm. Nothing is stored here.
    private func review(_ data: Data) {
        error = nil
        do {
            pending = try store.previewImport(data)
        } catch {
            self.error = ErrorText.describe(error)
        }
    }

    private func search() {
        guard !fetching, !query.isEmpty else { return }
        editing = false
        error = nil
        let url: URL
        if let keyserver = KeyFetcher.keyserverURL(query: query) {
            url = keyserver
        } else if let address = try? KeyFetcher.url(from: query) {
            url = address
        } else {
            error = localized("Enter an email address, a fingerprint or an address that starts with https://.")
            return
        }
        fetching = true
        Task { @MainActor in
            defer { fetching = false }
            do {
                review(try await KeyFetcher.fetch(url))
            } catch {
                self.error = ErrorText.describe(error)
            }
        }
    }

    private func searchWKD() {
        guard !fetching else { return }
        editing = false
        error = nil
        let email = query
        fetching = true
        Task { @MainActor in
            defer { fetching = false }
            do {
                let keys = try await KeyFetcher.lookupWKD(email: email)
                review(Data(keys.map(\.armored).joined(separator: "\n").utf8))
            } catch {
                self.error = ErrorText.describe(error)
            }
        }
    }
}

/// Texts about Secure Enclave keys that are used in several places.
enum DeviceKeyText {
    static var storageNote: String {
        localized(
            "The private key is kept in the Secure Enclave and cannot be read out, backed up or moved. It does not move to a new phone, and it is gone if the phone is lost or erased. Every use is confirmed with Face ID, Touch ID or the passcode."
        )
    }

    static var deleteWarning: String {
        localized(
            "The private key in the Secure Enclave is deleted for good and cannot be recovered. Messages encrypted to the key can never be opened again."
        )
    }
}

/// Creates a new OpenPGP key whose private keys live in the Secure Enclave.
struct CreateKeyView: View {
    @EnvironmentObject private var store: KeyStore
    @Environment(\.dismiss) private var dismiss
    /// Called with the new key.
    var onCreated: (StoredKey) -> Void = { _ in }

    @State private var name = ""
    @State private var email = ""
    @State private var working = false
    @State private var error: String?
    @FocusState private var focus: Field?

    private enum Field { case name, email }

    private var userID: String? { DeviceKeys.userID(name: name, email: email) }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Name", text: $name)
                        .textContentType(.name)
                        .autocorrectionDisabled()
                        .focused($focus, equals: .name)
                        .submitLabel(.next)
                        .onSubmit { focus = .email }
                    TextField("Email (optional)", text: $email)
                        .textContentType(.emailAddress)
                        .keyboardType(.emailAddress)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .focused($focus, equals: .email)
                        .submitLabel(.done)
                        .onSubmit { focus = nil }
                } header: {
                    Text("Who the key belongs to")
                } footer: {
                    if let userID {
                        Text(verbatim: userID)
                    } else {
                        Text("The name and email address are part of the public key and visible to everyone who gets it.")
                    }
                }

                Section {
                    LabeledContent("Algorithm", value: "NIST P-256")
                    LabeledContent("Signing", value: "ECDSA")
                    LabeledContent("Encryption", value: "ECDH")
                    LabeledContent("Expires", value: localized("Never"))
                } header: {
                    Text("Secure Enclave")
                } footer: {
                    Text(verbatim: DeviceKeyText.storageNote)
                }

                Section {
                    Button {
                        create()
                    } label: {
                        Label(
                            working ? "Creating …" : "Create key",
                            systemImage: "key.viewfinder")
                    }
                    .disabled(working || userID == nil)
                } footer: {
                    Text("You confirm with Face ID, Touch ID or the passcode. Share the public key from the key details afterwards, so others can encrypt to you.")
                }

                if let error {
                    Section { ErrorRow(message: error) }
                }
            }
            .navigationTitle("Create key")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .disabled(working)
                }
            }
            .task {
                // Focus is set after the sheet has settled, otherwise it is ignored.
                try? await Task.sleep(nanoseconds: 350_000_000)
                focus = .name
            }
        }
        .interactiveDismissDisabled(working)
    }

    private func create() {
        guard !working else { return }
        guard let userID else {
            error = ErrorText.describe(DeviceKeyError.invalidUserID)
            return
        }
        focus = nil
        error = nil
        working = true
        Task { @MainActor in
            defer { working = false }
            do {
                let key = try await store.createDeviceKey(
                    userID: userID, reason: localized("Create a new key on this iPhone."))
                Haptics.success()
                onCreated(key)
                dismiss()
            } catch DeviceKeyError.cancelled {
                // The user cancelled. Nothing was created.
            } catch {
                self.error = ErrorText.describe(error)
                Haptics.failure()
            }
        }
    }
}
