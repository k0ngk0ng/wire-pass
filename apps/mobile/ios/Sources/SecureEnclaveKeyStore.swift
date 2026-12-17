import Foundation
import LocalAuthentication
import Security

final class SecureEnclaveKeyStore: Sendable {
    private let service = "com.wirepass.iphone.k0ngk0ng"

    private func quickUnlockAccount(for databaseId: String) -> String {
        "quick-unlock-\(databaseId)"
    }

    private func syncAccount(for databaseId: String) -> String {
        "remote-sync-\(databaseId)"
    }

    func hasQuickUnlockKey(databaseId: String) -> Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: quickUnlockAccount(for: databaseId),
            kSecUseAuthenticationContext as String: context
        ]
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    func saveQuickUnlockKey(_ compositeKeyB64: String, databaseId: String) throws {
        guard let data = compositeKeyB64.data(using: .utf8) else {
            throw NSError(domain: service, code: -1)
        }
        deleteQuickUnlockKey(databaseId: databaseId)
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.biometryCurrentSet],
            nil
        ) else {
            throw NSError(domain: service, code: -2)
        }
        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: quickUnlockAccount(for: databaseId),
            kSecValueData as String: data,
            kSecAttrAccessControl as String: access
        ]
        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw NSError(domain: service, code: Int(status))
        }
    }

    func loadQuickUnlockKey(databaseId: String, reason: String) throws -> String {
        let context = LAContext()
        context.localizedReason = reason
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: quickUnlockAccount(for: databaseId),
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

    func deleteQuickUnlockKey(databaseId: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: quickUnlockAccount(for: databaseId)
        ]
        SecItemDelete(query as CFDictionary)
    }

    func saveSyncConfig(_ config: SyncConfig, databaseId: String) {
        guard let data = try? JSONEncoder().encode(config) else {
            return
        }
        deleteSyncConfig(databaseId: databaseId)
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: syncAccount(for: databaseId),
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        SecItemAdd(add as CFDictionary, nil)
    }

    func loadSyncConfig(databaseId: String) -> SyncConfig? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: syncAccount(for: databaseId),
            kSecReturnData as String: true
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess,
              let data = item as? Data,
              let cfg = try? JSONDecoder().decode(SyncConfig.self, from: data) else {
            return nil
        }
        return cfg
    }

    func deleteSyncConfig(databaseId: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: syncAccount(for: databaseId)
        ]
        SecItemDelete(query as CFDictionary)
    }
}
