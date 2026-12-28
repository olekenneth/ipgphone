import SwiftUI

// How keys and the YubiKey are shown on the Mac, where there is room for more than a line. The
// iPhone's rows are in `iPGPhone/UI/KeysView.swift`.

/// The first letter of the name in a circle.
struct KeyAvatar: View {
    let key: StoredKey
    var size: CGFloat = 36

    var body: some View {
        Circle()
            .fill(Color.accentColor.opacity(0.18))
            .frame(width: size, height: size)
            .overlay {
                if key.info.userIds.isEmpty {
                    Image(systemName: "key").font(.system(size: size * 0.4))
                } else {
                    Text(verbatim: String(key.displayName.prefix(1)).uppercased())
                        .font(.system(size: size * 0.45, weight: .semibold))
                }
            }
            .foregroundStyle(Color.accentColor)
            .accessibilityHidden(true)
    }
}

/// "My key", where the private key is, and whether the key is verified and usable.
struct KeyBadges: View {
    let key: StoredKey
    let isOwn: Bool
    let onDevice: Bool

    var body: some View {
        HStack(spacing: 8) {
            if isOwn {
                Text("My key")
                    .font(.appCaption2)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(Color.accentColor.opacity(0.18)))
            }
            if onDevice {
                Image(systemName: DeviceText.deviceSymbol)
                    .font(.appCaption)
                    .foregroundStyle(.secondary)
                    .help(Text(verbatim: DeviceText.privateKeyOnDevice))
                    .accessibilityLabel(Text(verbatim: DeviceText.privateKeyOnDevice))
            }
            if key.canEncrypt {
                VerifiedBadge(verified: key.verified)
            } else {
                KeyStatusText(key: key).font(.appCaption)
            }
        }
    }
}

/// One key in the list.
struct KeyRow: View {
    let key: StoredKey
    let isOwn: Bool
    let onDevice: Bool

    var body: some View {
        HStack(spacing: 12) {
            KeyAvatar(key: key)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: key.displayName).font(.appHeadline).lineLimit(1)
                Text(verbatim: key.displayAddress ?? String(key.info.fingerprint.suffix(16)))
                    .font(.appCallout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 12)
            KeyBadges(key: key, isOwn: isOwn, onDevice: onDevice)
        }
        .padding(.vertical, 4)
        .contentShape(Rectangle())
    }
}

/// Who the key belongs to, at the top of the key details.
struct KeyHeader: View {
    let key: StoredKey
    let isOwn: Bool
    let onDevice: Bool

    var body: some View {
        HStack(spacing: 16) {
            KeyAvatar(key: key, size: 60)
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: key.displayName)
                    .font(.appTitle)
                    .textSelection(.enabled)
                if let address = key.displayAddress {
                    Text(verbatim: address)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
                KeyBadges(key: key, isOwn: isOwn, onDevice: onDevice)
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 6)
    }
}

/// The YubiKey: what was read from it, or how to read it, and the button.
struct CardRow: View {
    let card: CardSnapshot?
    /// The stored public key that belongs to the card.
    let key: StoredKey?
    let reading: Bool
    let read: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "key.horizontal.fill")
                .font(.system(size: 22))
                .foregroundStyle(card == nil ? Color.secondary : Color.accentColor)
                .frame(width: 36)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                if let card {
                    Text(verbatim: "YubiKey " + card.info.identity.serial).font(.appHeadline)
                    if let key {
                        Label {
                            Text(verbatim: key.title)
                        } icon: {
                            Image(systemName: "checkmark.seal.fill").foregroundStyle(.green)
                        }
                        .font(.appCallout)
                    }
                } else {
                    Text(verbatim: "YubiKey").font(.appHeadline)
                    Text(verbatim: DeviceText.readCardNote)
                        .font(.appFootnote)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 12)
            Button(action: read) {
                Text(reading ? "Reading…" : "Read YubiKey")
            }
            .disabled(reading)
        }
        .padding(.vertical, 4)
    }
}
