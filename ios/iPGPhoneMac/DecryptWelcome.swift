import SwiftUI
import UniformTypeIdentifiers

/// The first screen of the Mac app while there is no message: one large place to drop, paste or
/// open it, and the first steps as long as no key is stored.
struct DecryptWelcome: View {
    let showsGuide: Bool
    let paste: (String) -> Void
    let openFile: () -> Void

    @EnvironmentObject private var router: Router

    var body: some View {
        VStack(spacing: 24) {
            VStack(spacing: 16) {
                Image(systemName: "lock.doc")
                    .font(.system(size: 56, weight: .light))
                    .foregroundStyle(Color.accentColor)
                    .accessibilityHidden(true)
                Text("Drop an encrypted message here")
                    .font(.appTitle)
                Text("Or paste the message, or open an .asc, .gpg or .pgp file.")
                    .foregroundStyle(.secondary)
                HStack(spacing: 12) {
                    // The system's own button: it reads the clipboard without asking, and is off
                    // when there is no text to paste.
                    PasteButton(payloadType: String.self) { strings in
                        let text = strings.joined(separator: "\n")
                        Task { @MainActor in paste(text) }
                    }
                    .labelStyle(.titleAndIcon)
                    Button(action: openFile) {
                        Label("Open file", systemImage: "doc")
                    }
                }
            }
            .multilineTextAlignment(.center)
            .padding(32)
            .frame(maxWidth: .infinity, maxHeight: 420)
            .background(
                RoundedRectangle(cornerRadius: 16).fill(Color.primary.opacity(0.04)))
            .overlay(
                RoundedRectangle(cornerRadius: 16)
                    .strokeBorder(
                        Color.secondary.opacity(0.4), style: StrokeStyle(lineWidth: 1.5, dash: [7])))

            if showsGuide {
                guide
            } else {
                Text(verbatim: DeviceText.decryptNote)
                    .font(.appFootnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(28)
        .frame(maxWidth: 760, maxHeight: .infinity)
        .frame(maxWidth: .infinity)
    }

    private var guide: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Get started").font(.appHeadline)
            Label("Read the YubiKey under Keys", systemImage: "1.circle")
            Label("Import the public key that belongs to it", systemImage: "2.circle")
            Label("Paste an encrypted message and decrypt", systemImage: "3.circle")
            Text(verbatim: DeviceText.gettingStartedNote)
                .font(.appFootnote)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Button {
                router.tab = .keys
            } label: {
                Label("Go to Keys", systemImage: "key")
            }
            .buttonStyle(.borderedProminent)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

extension View {
    /// Takes files dropped on the view, one call for each. With `onText` it takes text as well.
    func fileDrop(onFile: @escaping (URL) -> Void, onText: ((String) -> Void)? = nil) -> some View {
        modifier(FileDrop(onFile: onFile, onText: onText))
    }
}

private struct FileDrop: ViewModifier {
    let onFile: (URL) -> Void
    let onText: ((String) -> Void)?

    @State private var targeted = false

    func body(content: Content) -> some View {
        content
            .contentShape(Rectangle())
            .onDrop(
                of: onText == nil ? [.fileURL] : [.fileURL, .plainText], isTargeted: $targeted,
                perform: take
            )
            .overlay {
                if targeted {
                    RoundedRectangle(cornerRadius: 12)
                        .strokeBorder(Color.accentColor, lineWidth: 3)
                        .padding(4)
                        .allowsHitTesting(false)
                }
            }
    }

    private func take(_ providers: [NSItemProvider]) -> Bool {
        var taken = false
        for provider in providers {
            if provider.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) {
                taken = true
                _ = provider.loadObject(ofClass: URL.self) { url, _ in
                    guard let url else { return }
                    DispatchQueue.main.async { onFile(url) }
                }
            } else if let onText, provider.canLoadObject(ofClass: String.self) {
                taken = true
                _ = provider.loadObject(ofClass: String.self) { text, _ in
                    guard let text else { return }
                    DispatchQueue.main.async { onText(text) }
                }
            }
        }
        return taken
    }
}
