import Foundation
import LocalAuthentication
import Security

#if os(macOS)
import CryptoKit
#endif

/// The Secure Enclave on this device, through the Security framework.
///
/// The keys are P-256 keys created in the Secure Enclave (`kSecAttrTokenIDSecureEnclave`) that
/// can never be read out. Each use requires the user to confirm with Face ID, Touch ID or the
/// passcode (`.userPresence`). The passcode is accepted on purpose: a key bound to the current
/// biometry (`.biometryCurrentSet`) would become unusable when a face or finger is added, and
/// the key has no backup. The keys are `ThisDeviceOnly` and are not included in backups or
/// moved to a new phone.
///
/// On the Mac the user confirms with Touch ID or the login password, and the keys and records
/// are in the data protection keychain, which is the one the Secure Enclave works with there.
struct SecureEnclaveBackend: DeviceKeyBackend {
    /// The service name the records (`DeviceKeyRecord`) are stored under in the keychain.
    private static let recordService = "no.pgphone.devicekeys"

    func checkAvailable() throws {
        #if targetEnvironment(simulator)
        throw DeviceKeyError.unavailable
        #else
        #if os(macOS)
        // Intel Macs without a T2 chip have no Secure Enclave.
        guard SecureEnclave.isAvailable else { throw DeviceKeyError.unavailable }
        #endif
        // Without a device passcode, `.userPresence` can never be satisfied.
        var error: NSError?
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            throw DeviceKeyError.noPasscode
        }
        #endif
    }

    func generate(tag: String) throws -> Data {
        var error: Unmanaged<CFError>?
        guard
            let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                [.privateKeyUsage, .userPresence], &error)
        else { throw Self.error(from: error) }
        let attributes = Self.keychain([
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: Data(tag.utf8),
                kSecAttrAccessControl as String: access,
            ] as [String: Any],
        ])
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw Self.error(from: error)
        }
        guard let publicKey = SecKeyCopyPublicKey(key),
            let point = SecKeyCopyExternalRepresentation(publicKey, &error) as Data?
        else {
            try? delete(tag: tag)
            throw Self.error(from: error)
        }
        // ANSI X9.63: 04 ‖ X ‖ Y, which is the format OpenPGP uses for P-256.
        guard point.count == 65, point.first == 0x04 else {
            try? delete(tag: tag)
            throw DeviceKeyError.badResponse
        }
        return point
    }

    func sign(tag: String, digests: [Data], reason: String) throws -> [Data] {
        // One context for all signatures, so the user is asked only once.
        let key = try privateKey(tag: tag, context: Self.context(reason: reason))
        let algorithm = SecKeyAlgorithm.ecdsaSignatureDigestX962SHA256
        guard SecKeyIsAlgorithmSupported(key, .sign, algorithm) else {
            throw DeviceKeyError.unsupported
        }
        return try digests.map { digest in
            var error: Unmanaged<CFError>?
            guard let signature = SecKeyCreateSignature(key, algorithm, digest as CFData, &error)
            else { throw Self.error(from: error) }
            return signature as Data
        }
    }

    func sharedSecret(tag: String, peerPoint: Data, reason: String) throws -> Data {
        var error: Unmanaged<CFError>?
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 256,
        ]
        guard
            let peer = SecKeyCreateWithData(
                peerPoint as CFData, attributes as CFDictionary, &error)
        else { throw DeviceKeyError.badResponse }

        let key = try privateKey(tag: tag, context: Self.context(reason: reason))
        // "Standard" gives the raw X coordinate without a KDF. The OpenPGP KDF is done in the core.
        let algorithm = SecKeyAlgorithm.ecdhKeyExchangeStandard
        guard SecKeyIsAlgorithmSupported(key, .keyExchange, algorithm) else {
            throw DeviceKeyError.unsupported
        }
        let parameters = [String: Any]() as CFDictionary
        guard let secret = SecKeyCopyKeyExchangeResult(key, algorithm, peer, parameters, &error)
        else { throw Self.error(from: error) }
        return secret as Data
    }

    func delete(tag: String) throws {
        let query = Self.keychain([
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        ])
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw DeviceKeyError.system(Int(status))
        }
    }

    // MARK: Records

    func saveRecord(_ data: Data, id: String) throws {
        let query = Self.keychain([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.recordService,
            kSecAttrAccount as String: id,
        ])
        SecItemDelete(query as CFDictionary)
        var item = query
        item[kSecValueData as String] = data
        // Not secret, but must live as long as the keys: on this device only.
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw DeviceKeyError.system(Int(status)) }
    }

    func records() throws -> [Data] {
        let query = Self.keychain([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.recordService,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnData as String: true,
        ])
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess else { throw DeviceKeyError.system(Int(status)) }
        return (result as? [Data]) ?? []
    }

    func deleteRecord(id: String) throws {
        let query = Self.keychain([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.recordService,
            kSecAttrAccount as String: id,
        ])
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw DeviceKeyError.system(Int(status))
        }
    }

    // MARK: Helpers

    /// The attributes or query with the keychain to use. iOS has only one. On the Mac it must be
    /// the data protection keychain: the older file-based keychain cannot hold Secure Enclave
    /// keys, and is not private to the app.
    private static func keychain(_ query: [String: Any]) -> [String: Any] {
        #if os(macOS)
        var query = query
        query[kSecUseDataProtectionKeychain as String] = true
        return query
        #else
        return query
        #endif
    }

    private static func context(reason: String) -> LAContext {
        let context = LAContext()
        context.localizedReason = reason
        return context
    }

    /// Gets a reference to the private key. The key itself stays in the Secure Enclave.
    private func privateKey(tag: String, context: LAContext) throws -> SecKey {
        let query = Self.keychain([
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
            kSecUseAuthenticationContext as String: context,
        ])
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let result, CFGetTypeID(result) == SecKeyGetTypeID() else {
                throw DeviceKeyError.badResponse
            }
            return result as! SecKey
        case errSecItemNotFound: throw DeviceKeyError.missingKey
        case errSecUserCanceled: throw DeviceKeyError.cancelled
        default: throw DeviceKeyError.system(Int(status))
        }
    }

    private static func error(from error: Unmanaged<CFError>?) -> DeviceKeyError {
        guard let error = error?.takeRetainedValue() else { return .badResponse }
        let code = CFErrorGetCode(error)
        let domain = CFErrorGetDomain(error) as String
        if domain == LAError.errorDomain {
            switch LAError.Code(rawValue: code) {
            case .userCancel, .appCancel, .systemCancel: return .cancelled
            case .passcodeNotSet: return .noPasscode
            default: return .system(code)
            }
        }
        switch OSStatus(truncatingIfNeeded: code) {
        case errSecUserCanceled: return .cancelled
        case errSecItemNotFound: return .missingKey
        case errSecUnimplemented: return .unavailable
        default: return .system(code)
        }
    }
}
