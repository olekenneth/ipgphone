import CryptoTokenKit
import Foundation
import YubiKit

/// The connection to the YubiKey on the Mac: a key plugged into a USB port, as a smart card.
/// The Mac has no NFC reader of its own.
///
/// The interface is the same as in the iPhone app (`iPGPhone/UI/CardConnection.swift`), so the
/// shared views do not know which one they use.
enum CardConnection {
    enum ConnectionError: LocalizedError {
        /// No YubiKey is plugged in.
        case unavailable

        var errorDescription: String? {
            localized("No YubiKey found. Connect it to the Mac and try again.")
        }
    }

    /// A YubiKey in a USB port, if there is one.
    private static func pluggedIn() async -> USBSmartCard.YubiKeyDevice? {
        // Without the smart card entitlement there is no slot manager. YubiKit then stops on an
        // assertion in debug builds, so this is checked first.
        guard TKSmartCardSlotManager.default != nil else { return nil }
        return try? await USBSmartCardConnection.availableDevices().first
    }

    /// Opens a connection, runs `body` and closes the connection again.
    ///
    /// `prompt` and `success` are texts for the NFC sheet on the iPhone and are not shown here.
    static func run<T>(
        prompt: String,
        success: String,
        _ body: (CardSession) async throws -> T
    ) async throws -> T {
        guard let device = await pluggedIn() else { throw ConnectionError.unavailable }
        let connection = try await USBSmartCardConnection.makeConnection(slot: device)
        do {
            let result = try await body(CardSession { try await connection.send(data: $0) })
            await connection.close(error: nil)
            return result
        } catch {
            await connection.close(error: error)
            throw error
        }
    }

    /// The error text to show, or `nil` when the user cancelled.
    static func message(for error: Error) -> String? {
        if let error = error as? SmartCardConnectionError {
            switch error {
            case .cancelled, .cancelledByUser:
                return nil
            case .connectionLost:
                return localized("Lost the connection to the YubiKey. Hold it still and try again.")
            case .busy:
                return localized("Another connection to the YubiKey is open. Try again.")
            case .unsupported, .noDevicesFound:
                return ConnectionError.unavailable.errorDescription
            default:
                return localized("Could not reach the YubiKey. Try again.")
            }
        }
        return ErrorText.describe(error)
    }
}
