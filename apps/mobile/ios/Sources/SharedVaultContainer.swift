import AuthenticationServices
import Foundation

enum SharedVaultContainer {
    static let appGroupId = "group.com.wirepass.iphone.k0ngk0ng"
    static let databasesKey = "wp_databases_v2"

    static var hasAppGroup: Bool {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupId) != nil
    }

    static var hasEmbeddedAutoFillExtension: Bool {
        guard let plugIns = Bundle.main.builtInPlugInsURL else {
            return false
        }
        let extUrl = plugIns.appendingPathComponent("WirePassAutoFill.appex")
        return FileManager.default.fileExists(atPath: extUrl.path)
    }

    static var defaults: UserDefaults {
        if hasAppGroup, let suite = UserDefaults(suiteName: appGroupId) {
            if suite.data(forKey: databasesKey) == nil,
               let legacy = UserDefaults.standard.data(forKey: databasesKey) {
                suite.set(legacy, forKey: databasesKey)
            }
            return suite
        }
        return UserDefaults.standard
    }

    static var sharedCacheDir: URL {
        let base = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupId)
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = base.appendingPathComponent("WirePassAutoFill", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    static func autofillDbUrl(for databaseId: String) -> URL {
        sharedCacheDir.appendingPathComponent("autofill-\(databaseId).kdbx")
    }

    static func autofillKeyfileUrl(for databaseId: String) -> URL {
        sharedCacheDir.appendingPathComponent("autofill-\(databaseId).keyx")
    }

    static func loadSavedDatabases() -> [SavedDatabase] {
        guard let data = defaults.data(forKey: databasesKey),
              let decoded = try? JSONDecoder().decode([SavedDatabase].self, from: data) else {
            return []
        }
        return decoded
    }

    static func mirrorEncryptedDatabase(from srcDb: URL, keyfile srcKey: URL?, databaseId: String) {
        if FileManager.default.fileExists(atPath: srcDb.path),
           let dbData = try? Data(contentsOf: srcDb) {
            try? dbData.write(to: autofillDbUrl(for: databaseId), options: [.atomic, .completeFileProtection])
        }
        let dstKey = autofillKeyfileUrl(for: databaseId)
        if let srcKey, FileManager.default.fileExists(atPath: srcKey.path),
           let keyData = try? Data(contentsOf: srcKey) {
            try? keyData.write(to: dstKey, options: [.atomic, .completeFileProtection])
        } else {
            try? FileManager.default.removeItem(at: dstKey)
        }
    }

    static func removeMirroredFiles(databaseId: String) {
        try? FileManager.default.removeItem(at: autofillDbUrl(for: databaseId))
        try? FileManager.default.removeItem(at: autofillKeyfileUrl(for: databaseId))
    }
}

enum AutoFillIdentitySync {
    static func extractHost(from rawUrl: String) -> String? {
        let trimmed = rawUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let normalized = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let host = URL(string: normalized)?.host?.lowercased(), !host.isEmpty else {
            return nil
        }
        return host
    }

    static func sync(entries: [KdbxEntrySummary], databaseId: String) {
        Task {
            let state = await ASCredentialIdentityStore.shared.state()
            guard state.isEnabled else { return }
            var identities: [ASCredentialIdentity] = []
            identities.reserveCapacity(min(entries.count, 500))
            for entry in entries {
                guard let host = extractHost(from: entry.url) else { continue }
                let user = entry.username.isEmpty ? entry.title : entry.username
                guard !user.isEmpty else { continue }
                let serviceId = ASCredentialServiceIdentifier(identifier: host, type: .domain)
                let recordId = "\(databaseId)|\(entry.id)"
                identities.append(
                    ASPasswordCredentialIdentity(
                        serviceIdentifier: serviceId,
                        user: user,
                        recordIdentifier: recordId
                    )
                )
            }
            try? await ASCredentialIdentityStore.shared.replaceCredentialIdentities(identities)
        }
    }

    static func clear() {
        Task {
            let state = await ASCredentialIdentityStore.shared.state()
            guard state.isEnabled else { return }
            try? await ASCredentialIdentityStore.shared.removeAllCredentialIdentities()
        }
    }
}
