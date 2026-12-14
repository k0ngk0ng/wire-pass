import Foundation
import LocalAuthentication
import Security

struct MobileVaultEntry: Decodable, Identifiable {
    let id: String
    let title: String
    let handle: String
}

struct MobileSecretDetail: Decodable {
    let id: String
    let title: String
    let username: String?
    let password: String?
    let totp: String?
}

struct FfiEnvelope<T: Decodable>: Decodable {
    let ok: Bool
    let data: T?
    let error: String?
}

final class SecureEnclaveKeyStore {
    private let service = "com.k0ngk0ng.wirepass.mobile"
    private let account = "device-x25519-private"

    func savePrivateKey(_ privateKeyB64: String) throws {
        guard let data = privateKeyB64.data(using: .utf8) else {
            throw NSError(domain: service, code: -1)
        }
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.biometryCurrentSet],
            nil
        ) else {
            throw NSError(domain: service, code: -2)
        }
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(deleteQuery as CFDictionary)

        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
            kSecAttrAccessControl as String: access
        ]
        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw NSError(domain: service, code: Int(status))
        }
    }

    func loadPrivateKey(reason: String) throws -> String {
        let context = LAContext()
        context.localizedReason = reason
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecUseAuthenticationContext as String: context
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess,
              let data = item as? Data,
              let key = String(data: data, encoding: .utf8) else {
            throw NSError(domain: service, code: Int(status))
        }
        return key
    }
}
