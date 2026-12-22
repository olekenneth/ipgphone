import CoreNFC
import CryptoTokenKit
import Foundation
import YubiKit

/// The connection to the YubiKey. USB-C is used when a key is plugged in, otherwise NFC.
enum CardConnection {
    enum ConnectionError: LocalizedError {
        /// Neither NFC nor a connected YubiKey is available.
        case unavailable

        var errorDescription: String? {
            localized("No YubiKey found. Connect it with USB-C, or use an iPhone with NFC.")
        }
    }

    static var nfcAvailable: Bool { NFCTagReaderSession.readingAvailable }

    /// A YubiKey in the USB-C port, if there is one.
    private static func pluggedIn() async -> USBSmartCard.YubiKeyDevice? {
        // Without the smart card entitlement there is no slot manager. YubiKit then stops on an
        // assertion in debug builds, so this is checked first.
        guard TKSmartCardSlotManager.default != nil else { return nil }
        return try? await USBSmartCardConnection.availableDevices().first
    }

    /// Opens a connection, runs `body` and closes the connection again.
    ///
    /// `prompt` and `success` are shown in the NFC sheet. Anything that takes time (PIN, parsing
    /// the message) must be done before this is called, because the NFC session is short.
    static func run<T>(
        prompt: String,
        success: String,
        _ body: (CardSession) async throws -> T
    ) async throws -> T {
        if let device = await pluggedIn() {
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

        guard nfcAvailable else { throw ConnectionError.unavailable }
        let connection = try await NFCSmartCardConnection.makeConnection(alertMessage: prompt)
        do {
            let result = try await body(CardSession { try await connection.send(data: $0) })
            await connection.close(message: success)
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
