import SwiftUI

/// Error text in a list, in red with an icon.
struct ErrorRow: View {
    let message: String

    var body: some View {
        Label {
            Text(verbatim: message)
        } icon: {
            Image(systemName: "exclamationmark.triangle.fill")
        }
        .foregroundStyle(.red)
        .font(.appCallout)
    }
}

/// A fingerprint in groups of four, in a monospaced font.
struct FingerprintText: View {
    let fingerprint: String

    var body: some View {
        Text(verbatim: Fingerprint.grouped(fingerprint))
            .font(.appFootnote.monospaced())
            .textSelection(.enabled)
    }
}
