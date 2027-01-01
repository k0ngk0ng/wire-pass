import AuthenticationServices
import Combine
import LocalAuthentication
import Security
import SwiftUI
import UIKit
import UniformTypeIdentifiers

@MainActor
final class VaultStore: ObservableObject {
    @Published var databases: [SavedDatabase] = []
    @Published var activeDatabase: SavedDatabase?
    @Published var allGroups: [KdbxGroupInfo] = []
    @Published var isReadOnly = false
    @Published var navPath: [VaultRoute] = []
    @Published var revision = 0
    @Published var toastMessage: String?
    @Published var clipboardExpiresAt: Date?
    let clipboardTotalSecs: Double = 20

    let ffi = WirePassFfiBridge()
    private let keyStore = SecureEnclaveKeyStore()
    private let databasesKey = "wp_databases_v2"
    private let legacyDbBookmarkKey = "wp_db_bookmark"
    private let legacyKeyBookmarkKey = "wp_key_bookmark"
    private var backgroundedAt: Date?

    private var stagedDbUrl: URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("wirepass-active.kdbx")
    }

    private var stagedKeyUrl: URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("wirepass-active.keyx")
    }

    private var documentsDir: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
    }

    private var remoteCacheDir: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = base.appendingPathComponent("WirePass", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    init() {
        loadDatabases()
        migrateLegacyIfNeeded()
    }

    private func loadDatabases() {
        databases = SharedVaultContainer.loadSavedDatabases()
    }

    private func persistDatabases() {
        if let data = try? JSONEncoder().encode(databases) {
            SharedVaultContainer.defaults.set(data, forKey: databasesKey)
            UserDefaults.standard.set(data, forKey: databasesKey)
        }
    }

    private func migrateLegacyIfNeeded() {
        guard databases.isEmpty,
              let bookmark = UserDefaults.standard.data(forKey: legacyDbBookmarkKey) else {
            return
        }
        var stale = false
        let url = try? URL(resolvingBookmarkData: bookmark, bookmarkDataIsStale: &stale)
        let name = url?.deletingPathExtension().lastPathComponent ?? "WirePass"
        let sourceLabel = url.map { inferFileSourceLabel($0) } ?? "file"
        let keyBookmark = UserDefaults.standard.data(forKey: legacyKeyBookmarkKey)
        var keyStale = false
        let keyName = keyBookmark.flatMap { (try? URL(resolvingBookmarkData: $0, bookmarkDataIsStale: &keyStale))?.lastPathComponent }
        let migrated = SavedDatabase(
            id: UUID().uuidString,
            name: name,
            sourceKind: "file",
            sourceLabel: sourceLabel,
            bookmarkData: bookmark,
            keyfileBookmarkData: keyBookmark,
            keyfileName: keyName,
            lastEtag: nil
        )
        databases = [migrated]
        persistDatabases()
        UserDefaults.standard.removeObject(forKey: legacyDbBookmarkKey)
        UserDefaults.standard.removeObject(forKey: legacyKeyBookmarkKey)
    }

    private func remoteCacheUrl(for databaseId: String) -> URL {
        remoteCacheDir.appendingPathComponent("remote-\(databaseId).kdbx")
    }

    private func inferFileSourceLabel(_ url: URL) -> String {
        let path = url.standardizedFileURL.path
        if path.hasPrefix(documentsDir.standardizedFileURL.path) {
            return "local"
        }
        let lower = path.lowercased()
        if lower.contains("com~apple~clouddocs") || lower.contains("icloud") {
            return "iCloud Drive"
        }
        if lower.contains("onedrive") {
            return "OneDrive"
        }
        if lower.contains("googledrive") || lower.contains("google drive") {
            return "Google Drive"
        }
        if lower.contains("dropbox") {
            return "Dropbox"
        }
        if lower.contains("nextcloud") {
            return "Nextcloud"
        }
        if lower.contains("synology") {
            return "Synology Drive"
        }
        return "file"
    }

    private func makeBookmark(_ url: URL) -> Data? {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
        }
        return try? url.bookmarkData()
    }

    private func resolveBookmark(_ data: Data?) -> URL? {
        guard let data else { return nil }
        var stale = false
        return try? URL(resolvingBookmarkData: data, bookmarkDataIsStale: &stale)
    }

    func showToast(_ msg: String) {
        toastMessage = msg
        Task {
            try? await Task.sleep(nanoseconds: 2_200_000_000)
            if toastMessage == msg {
                toastMessage = nil
            }
        }
    }

    func database(byId id: String) -> SavedDatabase? {
        databases.first { $0.id == id }
    }

    func canBiometricUnlock(_ db: SavedDatabase) -> Bool {
        guard keyStore.hasQuickUnlockKey(databaseId: db.id) else {
            return false
        }
        if db.isRemote {
            return FileManager.default.fileExists(atPath: remoteCacheUrl(for: db.id).path)
        }
        return db.bookmarkData != nil
    }

    var biometricIconName: String {
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {
            return "faceid"
        }
        return ctx.biometryType == .touchID ? "touchid" : "faceid"
    }

    var biometricLabel: String {
        biometricIconName == "touchid" ? L("触控 ID 解锁", "Unlock with Touch ID") : L("面容 ID 解锁", "Unlock with Face ID")
    }

    func addFileDatabase(_ url: URL) -> SavedDatabase {
        let name = url.deletingPathExtension().lastPathComponent
        let displayName = name.isEmpty ? "WirePass" : name
        let bookmark = makeBookmark(url)
        let label = inferFileSourceLabel(url)
        let standardized = url.standardizedFileURL
        if let idx = databases.firstIndex(where: { item in
            !item.isRemote && resolveBookmark(item.bookmarkData)?.standardizedFileURL == standardized
        }) {
            databases[idx].name = displayName
            databases[idx].sourceLabel = label
            if let bookmark {
                databases[idx].bookmarkData = bookmark
            }
            persistDatabases()
            return databases[idx]
        }
        let created = SavedDatabase(
            id: UUID().uuidString,
            name: displayName,
            sourceKind: "file",
            sourceLabel: label,
            bookmarkData: bookmark,
            keyfileBookmarkData: nil,
            keyfileName: nil,
            lastEtag: nil
        )
        databases.append(created)
        persistDatabases()
        return created
    }

    func addRemoteDatabase(name: String, config: SyncConfig) -> SavedDatabase {
        let created = SavedDatabase(
            id: UUID().uuidString,
            name: name,
            sourceKind: config.kind,
            sourceLabel: config.providerLabel,
            bookmarkData: nil,
            keyfileBookmarkData: nil,
            keyfileName: nil,
            lastEtag: nil
        )
        keyStore.saveSyncConfig(config, databaseId: created.id)
        databases.append(created)
        persistDatabases()
        return created
    }

    func loadSyncConfig(for databaseId: String) -> SyncConfig {
        keyStore.loadSyncConfig(databaseId: databaseId) ?? SyncConfig()
    }

    func updateRemoteConfig(for databaseId: String, config: SyncConfig) {
        keyStore.saveSyncConfig(config, databaseId: databaseId)
        if let idx = databases.firstIndex(where: { $0.id == databaseId }) {
            databases[idx].sourceKind = config.kind
            databases[idx].sourceLabel = config.providerLabel
            if activeDatabase?.id == databaseId {
                activeDatabase = databases[idx]
            }
            persistDatabases()
        }
    }

    func setPreferReadOnly(_ value: Bool, for databaseId: String) {
        guard let idx = databases.firstIndex(where: { $0.id == databaseId }) else {
            return
        }
        databases[idx].preferReadOnly = value
        if activeDatabase?.id == databaseId {
            activeDatabase = databases[idx]
        }
        persistDatabases()
    }

    func setKeyfile(_ url: URL?, for databaseId: String) -> SavedDatabase? {
        guard let idx = databases.firstIndex(where: { $0.id == databaseId }) else {
            return nil
        }
        if let url {
            databases[idx].keyfileBookmarkData = makeBookmark(url)
            databases[idx].keyfileName = url.lastPathComponent
        } else {
            databases[idx].keyfileBookmarkData = nil
            databases[idx].keyfileName = nil
        }
        if activeDatabase?.id == databaseId {
            activeDatabase = databases[idx]
        }
        persistDatabases()
        return databases[idx]
    }

    func removeDatabase(_ db: SavedDatabase) {
        if activeDatabase?.id == db.id {
            lock()
        }
        keyStore.deleteQuickUnlockKey(databaseId: db.id)
        keyStore.deleteSyncConfig(databaseId: db.id)
        SharedVaultContainer.removeMirroredFiles(databaseId: db.id)
        try? FileManager.default.removeItem(at: remoteCacheUrl(for: db.id))
        databases.removeAll { $0.id == db.id }
        persistDatabases()
    }

    private func copyCoordinated(from src: URL, to dst: URL) throws {
        let accessed = src.startAccessingSecurityScopedResource()
        defer {
            if accessed { src.stopAccessingSecurityScopedResource() }
        }
        var coordErr: NSError?
        var copyErr: Error?
        let coordinator = NSFileCoordinator()
        coordinator.coordinate(readingItemAt: src, options: [], error: &coordErr) { readableUrl in
            do {
                let data = try Data(contentsOf: readableUrl)
                try data.write(to: dst, options: [.atomic, .completeFileProtection])
            } catch {
                copyErr = error
            }
        }
        if let err = coordErr ?? copyErr {
            throw err
        }
    }

    private func stageDatabase(_ db: SavedDatabase) throws -> (String, String?) {
        if db.isRemote {
            let cache = remoteCacheUrl(for: db.id)
            if FileManager.default.fileExists(atPath: cache.path) {
                let data = try Data(contentsOf: cache)
                try data.write(to: stagedDbUrl, options: [.atomic, .completeFileProtection])
            } else {
                try? FileManager.default.removeItem(at: stagedDbUrl)
            }
        } else {
            guard let target = resolveBookmark(db.bookmarkData) else {
                throw NSError(domain: "WirePass", code: 1, userInfo: [NSLocalizedDescriptionKey: L("无法访问数据库文件", "Unable to access database file")])
            }
            try copyCoordinated(from: target, to: stagedDbUrl)
        }
        var kfPath: String?
        if let kfUrl = resolveBookmark(db.keyfileBookmarkData) {
            try copyCoordinated(from: kfUrl, to: stagedKeyUrl)
            kfPath = stagedKeyUrl.path
        }
        return (stagedDbUrl.path, kfPath)
    }

    private func persistStaged() throws {
        guard !isReadOnly, let db = activeDatabase else { return }
        let data = try Data(contentsOf: stagedDbUrl)
        let kfUrl = FileManager.default.fileExists(atPath: stagedKeyUrl.path) ? stagedKeyUrl : nil
        SharedVaultContainer.mirrorEncryptedDatabase(from: stagedDbUrl, keyfile: kfUrl, databaseId: db.id)
        if db.isRemote {
            try data.write(to: remoteCacheUrl(for: db.id), options: [.atomic, .completeFileProtection])
            return
        }
        guard let target = resolveBookmark(db.bookmarkData) else {
            throw NSError(domain: "WirePass", code: 2, userInfo: [NSLocalizedDescriptionKey: L("无法写入数据库文件", "Unable to write database file")])
        }
        let accessed = target.startAccessingSecurityScopedResource()
        defer {
            if accessed { target.stopAccessingSecurityScopedResource() }
        }
        var coordErr: NSError?
        var writeErr: Error?
        let coordinator = NSFileCoordinator()
        coordinator.coordinate(writingItemAt: target, options: .forReplacing, error: &coordErr) { writableUrl in
            do {
                try data.write(to: writableUrl, options: [.atomic])
            } catch {
                writeErr = error
            }
        }
        if let err = coordErr ?? writeErr {
            throw err
        }
    }

    private func wipeStaged() {
        try? FileManager.default.removeItem(at: stagedDbUrl)
        try? FileManager.default.removeItem(at: stagedKeyUrl)
        let oldUrl = FileManager.default.temporaryDirectory.appendingPathComponent("wirepass-active.old.kdbx")
        try? FileManager.default.removeItem(at: oldUrl)
    }

    private func uniqueLocalUrl(for name: String) -> URL {
        let safe = name
            .replacingOccurrences(of: "/", with: "-")
            .replacingOccurrences(of: ":", with: "-")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let stem = safe.isEmpty ? "WirePass" : safe
        var candidate = documentsDir.appendingPathComponent("\(stem).kdbx")
        var counter = 2
        while FileManager.default.fileExists(atPath: candidate.path) {
            candidate = documentsDir.appendingPathComponent("\(stem)-\(counter).kdbx")
            counter += 1
        }
        return candidate
    }

    func createNewDb(name: String, password: String) async throws -> SavedDatabase {
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let finalName = cleanName.isEmpty ? "WirePass" : cleanName
        let target = uniqueLocalUrl(for: finalName)
        let bridge = ffi
        let stagePath = stagedDbUrl.path
        if activeDatabase != nil {
            lock()
        }
        do {
            let snap = try await Task.detached(priority: .userInitiated) {
                try bridge.createDb(dbPath: stagePath, dbName: finalName, password: password, keyfilePath: nil)
            }.value
            let data = try Data(contentsOf: stagedDbUrl)
            try data.write(to: target, options: [.atomic, .completeFileProtection])
            let created = SavedDatabase(
                id: UUID().uuidString,
                name: finalName,
                sourceKind: "file",
                sourceLabel: "local",
                bookmarkData: makeBookmark(target),
                keyfileBookmarkData: nil,
                keyfileName: nil,
                lastEtag: nil
            )
            databases.append(created)
            persistDatabases()
            if let keyB64 = snap.composite_key_b64 {
                try? keyStore.saveQuickUnlockKey(keyB64, databaseId: created.id)
            }
            activeDatabase = created
            allGroups = snap.groups
            isReadOnly = false
            revision += 1
            openBrowserRoot(for: created)
            showToast(L("已创建", "Created"))
            return created
        } catch {
            wipeStaged()
            throw error
        }
    }

    func unlock(database: SavedDatabase, password: String, readOnly: Bool = false) async throws {
        if activeDatabase != nil {
            lock()
        }
        let bridge = ffi
        let pw = password.isEmpty ? nil : password
        do {
            let (dbPath, kfPath) = try stageDatabase(database)
            let snap: SessionSnapshot
            if database.isRemote {
                let cacheUrl = remoteCacheUrl(for: database.id)
                let hasCache = FileManager.default.fileExists(atPath: cacheUrl.path)
                if readOnly && hasCache {
                    snap = try await Task.detached(priority: .userInitiated) {
                        try bridge.open(dbPath: dbPath, password: pw, keyfilePath: kfPath)
                    }.value
                } else {
                    guard let config = keyStore.loadSyncConfig(databaseId: database.id) else {
                        throw NSError(domain: "WirePass", code: 3, userInfo: [NSLocalizedDescriptionKey: L("缺少远程连接配置", "Missing remote sync configuration")])
                    }
                    let targetJson = config.toTargetJson()
                    snap = try await Task.detached(priority: .userInitiated) {
                        try bridge.openRemote(dbPath: dbPath, targetJson: targetJson, password: pw, keyfilePath: kfPath)
                    }.value
                    if !readOnly || !hasCache {
                        let cached = try Data(contentsOf: stagedDbUrl)
                        try cached.write(to: cacheUrl, options: [.atomic, .completeFileProtection])
                    }
                }
            } else {
                snap = try await Task.detached(priority: .userInitiated) {
                    try bridge.open(dbPath: dbPath, password: pw, keyfilePath: kfPath)
                }.value
            }
            bridge.setReadOnly(readOnly)
            if let keyB64 = snap.composite_key_b64 {
                try? keyStore.saveQuickUnlockKey(keyB64, databaseId: database.id)
            }
            let kfUrl = FileManager.default.fileExists(atPath: stagedKeyUrl.path) ? stagedKeyUrl : nil
            SharedVaultContainer.mirrorEncryptedDatabase(from: stagedDbUrl, keyfile: kfUrl, databaseId: database.id)
            AutoFillIdentitySync.sync(entries: snap.entries, databaseId: database.id)
            isReadOnly = readOnly
            activeDatabase = database
            allGroups = snap.groups
            revision += 1
            openBrowserRoot(for: database)
        } catch {
            wipeStaged()
            throw error
        }
    }

    func unlockWithBiometrics(database: SavedDatabase, readOnly: Bool = false) async throws {
        if activeDatabase != nil {
            lock()
        }
        let store = keyStore
        let dbId = database.id
        let bridge = ffi
        let reason = L("解锁 \(database.name)", "Unlock \(database.name)")
        do {
            let keyB64 = try await Task.detached(priority: .userInitiated) {
                try store.loadQuickUnlockKey(databaseId: dbId, reason: reason)
            }.value
            let (dbPath, _) = try stageDatabase(database)
            guard FileManager.default.fileExists(atPath: dbPath) else {
                throw NSError(domain: "WirePass", code: 4, userInfo: [NSLocalizedDescriptionKey: L("首次打开请使用主密码", "Enter master password to open for the first time")])
            }
            let snap = try await Task.detached(priority: .userInitiated) {
                try bridge.openWithKey(dbPath: dbPath, compositeKeyB64: keyB64)
            }.value
            bridge.setReadOnly(readOnly)
            let kfUrl = FileManager.default.fileExists(atPath: stagedKeyUrl.path) ? stagedKeyUrl : nil
            SharedVaultContainer.mirrorEncryptedDatabase(from: stagedDbUrl, keyfile: kfUrl, databaseId: database.id)
            AutoFillIdentitySync.sync(entries: snap.entries, databaseId: database.id)
            isReadOnly = readOnly
            activeDatabase = database
            allGroups = snap.groups
            revision += 1
            openBrowserRoot(for: database)
            if database.isRemote && !readOnly {
                Task { _ = await self.runSync(silent: true) }
            }
        } catch {
            wipeStaged()
            throw error
        }
    }

    func openBrowserRoot(for database: SavedDatabase) {
        navPath = [.folder(id: nil, title: database.name, isRoot: true)]
    }

    func browse(groupId: String?) async throws -> BrowseResult {
        let bridge = ffi
        return try await Task.detached(priority: .userInitiated) {
            try bridge.browse(groupId: groupId)
        }.value
    }

    func search(query: String) async throws -> [KdbxEntrySummary] {
        let bridge = ffi
        return try await Task.detached(priority: .userInitiated) {
            try bridge.search(query: query)
        }.value
    }

    func createGroup(parentId: String?, name: String) async throws {
        guard !isReadOnly else {
            throw NSError(domain: "WirePass", code: 5, userInfo: [NSLocalizedDescriptionKey: L("数据库为只读模式", "Database is in read-only mode")])
        }
        let bridge = ffi
        _ = try await Task.detached(priority: .userInitiated) {
            try bridge.createGroup(parentId: parentId, name: name)
        }.value
        try persistStaged()
        await refreshAllGroups()
        revision += 1
        showToast(L("已新建文件夹", "Folder created"))
        if activeDatabase?.isRemote == true {
            Task { _ = await self.runSync(silent: true) }
        }
    }

    func refreshAllGroups() async {
        let bridge = ffi
        if let snap = try? await Task.detached(priority: .utility, operation: { try bridge.list() }).value {
            allGroups = snap.groups
        }
    }

    func loadDetail(uuid: String) async throws -> KdbxEntrySecret {
        let bridge = ffi
        return try await Task.detached(priority: .userInitiated) {
            try bridge.getEntry(uuid: uuid)
        }.value
    }

    func saveEntry(_ input: MobileEntryInput) async throws -> KdbxEntrySecret {
        guard !isReadOnly else {
            throw NSError(domain: "WirePass", code: 5, userInfo: [NSLocalizedDescriptionKey: L("数据库为只读模式", "Database is in read-only mode")])
        }
        let bridge = ffi
        let saved = try await Task.detached(priority: .userInitiated) {
            try bridge.saveEntry(input)
        }.value
        try persistStaged()
        revision += 1
        showToast(L("已保存", "Saved"))
        if activeDatabase?.isRemote == true {
            Task { _ = await self.runSync(silent: true) }
        }
        return saved
    }

    func deleteEntry(uuid: String) async {
        guard !isReadOnly else {
            showToast(L("数据库为只读模式", "Database is in read-only mode"))
            return
        }
        let bridge = ffi
        do {
            try await Task.detached(priority: .userInitiated) {
                try bridge.deleteEntry(uuid: uuid, permanent: false)
            }.value
            try persistStaged()
            revision += 1
            showToast(L("已移入回收站", "Moved to Recycle Bin"))
            if activeDatabase?.isRemote == true {
                Task { _ = await self.runSync(silent: true) }
            }
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func getAttachment(uuid: String, name: String) async throws -> AttachmentData {
        let bridge = ffi
        return try await Task.detached(priority: .userInitiated) {
            try bridge.getAttachment(uuid: uuid, name: name)
        }.value
    }

    func getHistoryAttachment(uuid: String, index: Int, name: String) async throws -> AttachmentData {
        let bridge = ffi
        return try await Task.detached(priority: .userInitiated) {
            try bridge.getHistoryAttachment(uuid: uuid, index: index, name: name)
        }.value
    }

    func putAttachment(uuid: String, name: String, data: Data) async throws -> KdbxEntrySecret {
        guard !isReadOnly else {
            throw NSError(domain: "WirePass", code: 5, userInfo: [NSLocalizedDescriptionKey: L("数据库为只读模式", "Database is in read-only mode")])
        }
        let bridge = ffi
        let b64 = data.base64EncodedString()
        let updated = try await Task.detached(priority: .userInitiated) {
            try bridge.putAttachment(uuid: uuid, name: name, dataB64: b64)
        }.value
        try persistStaged()
        revision += 1
        showToast(L("已导入附件", "Attachment imported"))
        if activeDatabase?.isRemote == true {
            Task { _ = await self.runSync(silent: true) }
        }
        return updated
    }

    func deleteAttachment(uuid: String, name: String) async throws -> KdbxEntrySecret {
        guard !isReadOnly else {
            throw NSError(domain: "WirePass", code: 5, userInfo: [NSLocalizedDescriptionKey: L("数据库为只读模式", "Database is in read-only mode")])
        }
        let bridge = ffi
        let updated = try await Task.detached(priority: .userInitiated) {
            try bridge.deleteAttachment(uuid: uuid, name: name)
        }.value
        try persistStaged()
        revision += 1
        showToast(L("已删除附件", "Attachment deleted"))
        if activeDatabase?.isRemote == true {
            Task { _ = await self.runSync(silent: true) }
        }
        return updated
    }

    func restoreHistory(uuid: String, index: Int) async throws -> KdbxEntrySecret {
        guard !isReadOnly else {
            throw NSError(domain: "WirePass", code: 5, userInfo: [NSLocalizedDescriptionKey: L("数据库为只读模式", "Database is in read-only mode")])
        }
        let bridge = ffi
        let updated = try await Task.detached(priority: .userInitiated) {
            try bridge.restoreHistory(uuid: uuid, index: index)
        }.value
        try persistStaged()
        revision += 1
        showToast(L("已恢复历史版本", "History version restored"))
        if activeDatabase?.isRemote == true {
            Task { _ = await self.runSync(silent: true) }
        }
        return updated
    }

    func deleteHistory(uuid: String, index: Int) async throws -> KdbxEntrySecret {
        guard !isReadOnly else {
            throw NSError(domain: "WirePass", code: 5, userInfo: [NSLocalizedDescriptionKey: L("数据库为只读模式", "Database is in read-only mode")])
        }
        let bridge = ffi
        let updated = try await Task.detached(priority: .userInitiated) {
            try bridge.deleteHistory(uuid: uuid, index: index)
        }.value
        try persistStaged()
        revision += 1
        showToast(L("已删除历史记录", "History entry deleted"))
        if activeDatabase?.isRemote == true {
            Task { _ = await self.runSync(silent: true) }
        }
        return updated
    }

    func testSync(_ config: SyncConfig) async -> String {
        let json = config.toTargetJson()
        let bridge = ffi
        do {
            let res = try await Task.detached(priority: .userInitiated) {
                try bridge.testSync(targetJson: json)
            }.value
            if !res.reachable {
                return L("无法访问目标", "Unable to reach remote target")
            }
            return res.remote_exists
                ? L("连接正常，远端文件已存在", "Connected. Remote file exists")
                : L("连接正常，远端文件尚未创建", "Connected. Remote file does not exist yet")
        } catch {
            return error.localizedDescription
        }
    }

    func runSync(silent: Bool = false) async -> String {
        guard !isReadOnly else {
            return L("数据库为只读模式", "Database is in read-only mode")
        }
        guard let db = activeDatabase, db.isRemote,
              let config = keyStore.loadSyncConfig(databaseId: db.id) else {
            return L("未配置远程连接", "Remote sync is not configured")
        }
        let json = config.toTargetJson()
        let etag = db.lastEtag
        let bridge = ffi
        do {
            let res = try await Task.detached(priority: .userInitiated) {
                try bridge.sync(targetJson: json, lastEtag: etag)
            }.value
            if let nextEtag = res.etag, let idx = databases.firstIndex(where: { $0.id == db.id }) {
                databases[idx].lastEtag = nextEtag
                if activeDatabase?.id == db.id {
                    activeDatabase = databases[idx]
                }
                persistDatabases()
            }
            try persistStaged()
            await refreshAllGroups()
            revision += 1
            let doneMessage = L("同步完成", "Sync complete")
            if !silent {
                showToast(doneMessage)
            }
            return doneMessage
        } catch {
            if !silent {
                showToast(L("同步失败", "Sync failed"))
            }
            return error.localizedDescription
        }
    }

    func lock() {
        if clipboardExpiresAt != nil {
            UIPasteboard.general.items = []
            clipboardExpiresAt = nil
        }
        activeDatabase = nil
        allGroups = []
        isReadOnly = false
        navPath.removeAll()
        ffi.lock()
        wipeStaged()
    }

    func handleScenePhase(_ phase: ScenePhase) {
        if phase == .background {
            backgroundedAt = Date()
        } else if phase == .active {
            if activeDatabase != nil, let since = backgroundedAt, Date().timeIntervalSince(since) > 60 {
                lock()
            }
            backgroundedAt = nil
        }
    }

    func copySensitive(_ value: String, label: String = L("已复制", "Copied")) {
        let expires = Date().addingTimeInterval(clipboardTotalSecs)
        let item: [String: Any] = [UTType.utf8PlainText.identifier: value]
        UIPasteboard.general.setItems(
            [item],
            options: [
                .localOnly: true,
                .expirationDate: expires
            ]
        )
        clipboardExpiresAt = expires
        showToast(label)
    }

    func clearClipboardNow() {
        UIPasteboard.general.items = []
        clipboardExpiresAt = nil
        showToast(L("已清空剪贴板", "Clipboard cleared"))
    }

    func copyPlain(_ value: String, label: String = L("已复制", "Copied")) {
        UIPasteboard.general.string = value
        showToast(label)
    }
}

@main
struct WirePassMobileApp: App {
    @StateObject private var store = VaultStore()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ZStack {
                NavigationStack(path: $store.navPath) {
                    DatabasesView(store: store)
                        .navigationDestination(for: VaultRoute.self) { route in
                            switch route {
                            case .folder(let id, let title, let isRoot):
                                GroupBrowserView(store: store, groupId: id, title: title, isRoot: isRoot)
                            case .entry(let id, let title):
                                EntryDetailView(store: store, entryId: id, title: title)
                            }
                        }
                }

                if scenePhase != .active {
                    Color(red: 0.04, green: 0.06, blue: 0.09)
                        .ignoresSafeArea()
                        .overlay {
                            Image(systemName: "lock.shield.fill")
                                .font(.system(size: 54))
                                .foregroundStyle(.blue)
                        }
                }

                VStack(spacing: 8) {
                    Spacer()
                    if let toast = store.toastMessage {
                        Text(toast)
                            .font(.subheadline.weight(.medium))
                            .padding(.horizontal, 16)
                            .padding(.vertical, 10)
                            .background(.ultraThinMaterial, in: Capsule())
                            .transition(.opacity)
                    }
                    if let expiresAt = store.clipboardExpiresAt {
                        TimelineView(.periodic(from: .now, by: 0.1)) { context in
                            let remain = max(0, expiresAt.timeIntervalSince(context.date))
                            if remain > 0 {
                                HStack(spacing: 10) {
                                    Text(L("剪贴板 \(Int(ceil(remain)))s", "Clipboard \(Int(ceil(remain)))s"))
                                        .font(.caption.monospacedDigit().weight(.medium))
                                        .foregroundStyle(.primary)
                                    ProgressView(value: remain, total: store.clipboardTotalSecs)
                                        .tint(.blue)
                                        .frame(width: 96)
                                    Button {
                                        store.clearClipboardNow()
                                    } label: {
                                        Image(systemName: "xmark.circle.fill")
                                            .font(.subheadline)
                                            .foregroundStyle(.secondary)
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityLabel(L("立即清空剪贴板", "Clear clipboard now"))
                                }
                                .padding(.horizontal, 14)
                                .padding(.vertical, 8)
                                .background(.ultraThinMaterial, in: Capsule())
                                .overlay(Capsule().strokeBorder(Color.white.opacity(0.12), lineWidth: 0.5))
                            } else {
                                Color.clear
                                    .frame(width: 0, height: 0)
                                    .onAppear {
                                        if store.clipboardExpiresAt == expiresAt {
                                            store.clipboardExpiresAt = nil
                                        }
                                    }
                            }
                        }
                    }
                }
                .padding(.bottom, 22)
            }
            .preferredColorScheme(.dark)
            .autocorrectionDisabled(true)
            .onChange(of: scenePhase) { _, next in
                store.handleScenePhase(next)
            }
        }
    }
}

struct DatabasesView: View {
    @ObservedObject var store: VaultStore
    @State private var pickingDb = false
    @State private var showingCreate = false
    @State private var showingAddRemote = false
    @State private var pendingUnlock: SavedDatabase?
    @State private var autofillEnabled = false
    @State private var showingAutofillGuide = false
    @State private var showingGenerator = false
    @State private var showingLanApprover = false
    @StateObject private var approvalMonitor = ApprovalNotificationMonitor.shared

    var body: some View {
        Group {
            if store.databases.isEmpty {
                ContentUnavailableView {
                    Label(L("没有数据库", "No Databases"), systemImage: "lock.shield.fill")
                } actions: {
                    Menu {
                        addMenuItems
                    } label: {
                        Label(L("添加数据库", "Add Database"), systemImage: "plus")
                            .padding(.horizontal, 8)
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else {
                List {
                    if SharedVaultContainer.hasEmbeddedAutoFillExtension {
                        Section {
                            Button {
                                showingAutofillGuide = true
                            } label: {
                                HStack(spacing: 12) {
                                    Image(systemName: autofillEnabled ? "checkmark.shield.fill" : "key.fill")
                                        .font(.title3)
                                        .foregroundStyle(autofillEnabled ? .green : .blue)
                                        .frame(width: 28)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(L("系统密码自动填充", "System Password AutoFill"))
                                            .font(.subheadline.weight(.semibold))
                                            .foregroundStyle(.primary)
                                        Text(
                                            autofillEnabled
                                                ? L("已开启 · 可在 Safari 与 App 中一键填充", "Enabled · Autofill in Safari & Apps")
                                                : L("前往系统设置开启 WirePass 自动填充", "Enable WirePass in iOS AutoFill Settings")
                                        )
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Image(systemName: "chevron.right")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.tertiary)
                                }
                                .padding(.vertical, 2)
                            }
                        }
                    }

                    Section {
                        ForEach(store.databases) { db in
                            Button {
                                if store.activeDatabase?.id == db.id {
                                    store.openBrowserRoot(for: db)
                                } else {
                                    pendingUnlock = db
                                }
                            } label: {
                                HStack(spacing: 14) {
                                    Image(systemName: db.iconName)
                                        .font(.title3)
                                        .foregroundStyle(db.isRemote ? .cyan : .blue)
                                        .frame(width: 28)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(db.name)
                                            .font(.body.weight(.semibold))
                                            .foregroundStyle(.primary)
                                            .lineLimit(1)
                                        Text(db.displaySourceLabel)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if store.activeDatabase?.id == db.id {
                                        if store.isReadOnly {
                                            Text(L("只读", "Read-Only"))
                                                .font(.caption2.weight(.semibold))
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 2)
                                                .background(Color.orange.opacity(0.18), in: Capsule())
                                                .foregroundStyle(.orange)
                                        }
                                        Image(systemName: "lock.open.fill")
                                            .font(.subheadline)
                                            .foregroundStyle(.green)
                                    } else {
                                        Image(systemName: "lock.fill")
                                            .font(.subheadline)
                                            .foregroundStyle(.tertiary)
                                    }
                                    Image(systemName: "chevron.right")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.tertiary)
                                }
                                .padding(.vertical, 4)
                            }
                            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                Button(L("移除", "Remove"), role: .destructive) {
                                    store.removeDatabase(db)
                                }
                            }
                        }
                    }
                }
                .listStyle(.insetGrouped)
            }
        }
        .navigationTitle("WirePass")
        .toolbar {
            if store.activeDatabase != nil {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        store.lock()
                    } label: {
                        Image(systemName: "lock.fill")
                    }
                    .accessibilityLabel(L("锁定", "Lock"))
                }
            }
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    showingLanApprover = true
                } label: {
                    Image(systemName: approvalMonitor.pendingCount > 0 ? "checkmark.shield.fill" : "checkmark.shield")
                        .foregroundStyle(approvalMonitor.pendingCount > 0 ? .orange : .primary)
                }
                .accessibilityLabel(L("授权审批", "Approvals"))
                Button {
                    showingGenerator = true
                } label: {
                    Image(systemName: "wand.and.stars")
                }
                .accessibilityLabel(L("密码生成器", "Password Generator"))
                Menu {
                    addMenuItems
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel(L("添加数据库", "Add Database"))
            }
        }
        .fileImporter(isPresented: $pickingDb, allowedContentTypes: [.item], allowsMultipleSelection: false) { res in
            if case .success(let urls) = res, let first = urls.first {
                let added = store.addFileDatabase(first)
                if store.activeDatabase?.id == added.id {
                    store.openBrowserRoot(for: added)
                } else {
                    pendingUnlock = added
                }
            }
        }
        .sheet(isPresented: $showingCreate) {
            CreateDatabaseSheet(store: store)
        }
        .sheet(isPresented: $showingLanApprover) {
            LanApproverSheet()
        }
        .onAppear {
            approvalMonitor.configure()
        }
        .onChange(of: approvalMonitor.openApprovalsRequested) { _, open in
            if open {
                showingLanApprover = true
                approvalMonitor.openApprovalsRequested = false
            }
        }
        .sheet(isPresented: $showingAddRemote) {
            SyncSettingsView(
                title: L("连接远程", "Connect Remote"),
                showNameField: true,
                saveLabel: L("添加", "Add"),
                onTest: { await store.testSync($0) },
                onSave: { name, config in
                    let added = store.addRemoteDatabase(name: name, config: config)
                    Task { @MainActor in
                        try? await Task.sleep(nanoseconds: 250_000_000)
                        pendingUnlock = added
                    }
                    return nil
                }
            )
        }
        .sheet(item: $pendingUnlock) { db in
            UnlockDatabaseSheet(store: store, databaseId: db.id)
        }
        .sheet(isPresented: $showingGenerator) {
            PasswordGeneratorSheet(store: store, onUse: nil)
        }
        .task {
            let state = await ASCredentialIdentityStore.shared.state()
            autofillEnabled = state.isEnabled
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.willEnterForegroundNotification)) { _ in
            Task {
                let state = await ASCredentialIdentityStore.shared.state()
                autofillEnabled = state.isEnabled
            }
        }
        .alert(L("系统密码自动填充", "System Password AutoFill"), isPresented: $showingAutofillGuide) {
            if let settingsUrl = URL(string: UIApplication.openSettingsURLString) {
                Button(L("打开系统设置", "Open Settings")) {
                    UIApplication.shared.open(settingsUrl)
                }
            }
            Button(L("知道了", "OK"), role: .cancel) {}
        } message: {
            Text(
                autofillEnabled
                    ? L(
                        "WirePass 自动填充已开启。打开任意数据库一次后，即可在 Safari 与其他 App 登录页直接自动填充。",
                        "WirePass AutoFill is enabled. Open a database once to autofill logins across Safari and apps."
                    )
                    : L(
                        "前往「设置 → 通用 → 自动填充与密码」开启 WirePass，即可在 Safari 与 App 中一键填充账号密码。",
                        "Go to Settings → General → AutoFill & Passwords and enable WirePass to autofill logins across Safari and apps."
                    )
            )
        }
    }

    @ViewBuilder
    private var addMenuItems: some View {
        Button {
            pickingDb = true
        } label: {
            Label(L("打开文件", "Open File"), systemImage: "folder")
        }
        Button {
            showingCreate = true
        } label: {
            Label(L("新建数据库", "New Database"), systemImage: "doc.badge.plus")
        }
        Button {
            showingAddRemote = true
        } label: {
            Label(L("连接远程", "Connect Remote"), systemImage: "cloud")
        }
    }
}

struct CreateDatabaseSheet: View {
    @ObservedObject var store: VaultStore
    @Environment(\.dismiss) private var dismiss
    @State private var name = "WirePass"
    @State private var password = ""
    @State private var confirm = ""
    @State private var busy = false
    @State private var errorMessage: String?
    @State private var showingGenerator = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField(L("名称", "Name"), text: $name)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                }
                Section {
                    HStack {
                        SecureField(L("主密码", "Master Password"), text: $password)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled(true)
                        Button {
                            showingGenerator = true
                        } label: {
                            Image(systemName: "wand.and.stars")
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(L("密码生成器", "Password Generator"))
                    }
                    SecureField(L("确认主密码", "Confirm Master Password"), text: $confirm)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                }
                if let err = errorMessage {
                    Section {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
            }
            .autocorrectionDisabled(true)
            .disabled(busy)
            .navigationTitle(L("新建数据库", "New Database"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("取消", "Cancel")) { dismiss() }
                        .disabled(busy)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(busy ? L("创建中…", "Creating…") : L("创建", "Create")) {
                        guard !busy else { return }
                        guard password.count >= 8 else {
                            errorMessage = L("主密码至少 8 位", "Master password must be at least 8 characters")
                            return
                        }
                        guard password == confirm else {
                            errorMessage = L("两次输入不一致", "Passwords do not match")
                            return
                        }
                        busy = true
                        errorMessage = nil
                        let pw = password
                        let dbName = name
                        Task {
                            do {
                                _ = try await store.createNewDb(name: dbName, password: pw)
                                dismiss()
                            } catch {
                                errorMessage = error.localizedDescription
                                busy = false
                            }
                        }
                    }
                    .disabled(busy)
                }
            }
            .sheet(isPresented: $showingGenerator) {
                PasswordGeneratorSheet(store: store) { generated in
                    password = generated
                    confirm = generated
                }
            }
        }
    }
}

struct UnlockDatabaseSheet: View {
    @ObservedObject var store: VaultStore
    let databaseId: String

    @Environment(\.dismiss) private var dismiss
    @State private var masterPassword = ""
    @State private var readOnly = false
    @State private var busy = false
    @State private var errorMessage: String?
    @State private var pickingKey = false
    @State private var didAutoPrompt = false
    @FocusState private var passwordFocused: Bool

    private var database: SavedDatabase? {
        store.database(byId: databaseId)
    }

    var body: some View {
        NavigationStack {
            Form {
                if let db = database {
                    Section {
                        HStack(spacing: 14) {
                            Image(systemName: db.iconName)
                                .font(.system(size: 32))
                                .foregroundStyle(db.isRemote ? .cyan : .blue)
                            VStack(alignment: .leading, spacing: 3) {
                                Text(db.name)
                                    .font(.headline)
                                    .lineLimit(1)
                                Text(db.displaySourceLabel)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 4)
                    }

                    Section {
                        SecureField(L("主密码", "Master Password"), text: $masterPassword)
                            .focused($passwordFocused)
                            .submitLabel(.go)
                            .onSubmit { submitPassword(db) }

                        Button {
                            submitPassword(db)
                        } label: {
                            HStack {
                                Spacer()
                                if busy {
                                    ProgressView()
                                        .padding(.trailing, 6)
                                }
                                Text(busy ? L("正在解锁…", "Unlocking…") : L("解锁", "Unlock"))
                                    .fontWeight(.semibold)
                                Spacer()
                            }
                        }
                        .disabled(busy || (masterPassword.isEmpty && db.keyfileBookmarkData == nil))
                    }

                    if store.canBiometricUnlock(db) {
                        Section {
                            Button {
                                Task { await attemptBiometric(db) }
                            } label: {
                                Label(store.biometricLabel, systemImage: store.biometricIconName)
                                    .frame(maxWidth: .infinity)
                            }
                            .disabled(busy)
                        }
                    }

                    Section {
                        Toggle(L("只读打开", "Open Read-Only"), isOn: $readOnly)
                            .onChange(of: readOnly) { _, next in
                                store.setPreferReadOnly(next, for: db.id)
                            }
                        if let keyName = db.keyfileName {
                            HStack {
                                Label(keyName, systemImage: "key.fill")
                                    .font(.subheadline)
                                    .lineLimit(1)
                                Spacer()
                                Button(L("移除", "Remove"), role: .destructive) {
                                    _ = store.setKeyfile(nil, for: db.id)
                                }
                                .font(.subheadline)
                            }
                        } else {
                            Button {
                                pickingKey = true
                            } label: {
                                Label(L("密钥文件", "Key File"), systemImage: "key")
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }

                    if let err = errorMessage {
                        Section {
                            Text(err)
                                .font(.footnote)
                                .foregroundStyle(.red)
                        }
                    }
                }
            }
            .navigationTitle(L("解锁", "Unlock"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("取消", "Cancel")) { dismiss() }
                }
            }
            .fileImporter(isPresented: $pickingKey, allowedContentTypes: [.item], allowsMultipleSelection: false) { res in
                if case .success(let urls) = res, let first = urls.first {
                    _ = store.setKeyfile(first, for: databaseId)
                }
            }
            .task {
                guard !didAutoPrompt, let db = database else { return }
                didAutoPrompt = true
                readOnly = db.preferReadOnly ?? false
                if store.canBiometricUnlock(db) {
                    await attemptBiometric(db)
                } else {
                    passwordFocused = true
                }
            }
        }
        .presentationDetents([.medium, .large])
    }

    private func submitPassword(_ db: SavedDatabase) {
        guard !busy, !masterPassword.isEmpty || db.keyfileBookmarkData != nil else { return }
        let pw = masterPassword
        let ro = readOnly
        busy = true
        errorMessage = nil
        Task {
            do {
                try await store.unlock(database: db, password: pw, readOnly: ro)
                masterPassword = ""
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
                busy = false
            }
        }
    }

    private func attemptBiometric(_ db: SavedDatabase) async {
        let ro = readOnly
        busy = true
        errorMessage = nil
        do {
            try await store.unlockWithBiometrics(database: db, readOnly: ro)
            dismiss()
        } catch let err as NSError where err.code == Int(errSecUserCanceled) || err.code == LAError.userCancel.rawValue {
            busy = false
            passwordFocused = true
        } catch {
            errorMessage = L("请使用主密码解锁", "Please unlock with master password")
            busy = false
            passwordFocused = true
        }
    }
}

struct GroupBrowserView: View {
    @ObservedObject var store: VaultStore
    let groupId: String?
    let title: String
    let isRoot: Bool

    @State private var browseResult: BrowseResult?
    @State private var searchText = ""
    @State private var searchResults: [KdbxEntrySummary] = []
    @State private var loadError: String?
    @State private var showingNewEntry = false
    @State private var showingNewFolder = false
    @State private var newFolderName = ""
    @State private var showingSyncSettings = false

    private var isSearching: Bool {
        !searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var matchedFolders: [KdbxGroupInfo] {
        let trimmed = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return [] }
        let tokens = trimmed.split(whereSeparator: \.isWhitespace).map(String.init)
        return store.allGroups.filter { group in
            let haystack = "\(group.name) \(group.path)".lowercased()
            return tokens.allSatisfy { haystack.contains($0) }
        }
    }

    private var effectiveGroupId: String? {
        groupId ?? browseResult?.group_id
    }

    var body: some View {
        List {
            if isSearching {
                if matchedFolders.isEmpty && searchResults.isEmpty {
                    ContentUnavailableView.search(text: searchText)
                } else {
                    if !matchedFolders.isEmpty {
                        Section(L("文件夹", "Folders")) {
                            ForEach(matchedFolders) { folder in
                                NavigationLink(value: VaultRoute.folder(id: folder.id, title: folder.name, isRoot: false)) {
                                    HStack(spacing: 12) {
                                        Image(systemName: "folder.fill")
                                            .font(.title3)
                                            .foregroundStyle(Color.blue)
                                            .frame(width: 26)
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(folder.name)
                                                .font(.body.weight(.medium))
                                                .lineLimit(1)
                                            if folder.path != folder.name {
                                                Text(folder.path.replacingOccurrences(of: "/", with: " / "))
                                                    .font(.caption)
                                                    .foregroundStyle(.secondary)
                                                    .lineLimit(1)
                                            }
                                        }
                                        Spacer()
                                        Text(L("文件夹", "Folder"))
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(Color.blue.opacity(0.16), in: Capsule())
                                            .foregroundStyle(.blue)
                                        Text("\(folder.entry_count)")
                                            .font(.subheadline)
                                            .foregroundStyle(.secondary)
                                    }
                                    .padding(.vertical, 2)
                                }
                            }
                        }
                    }
                    if !searchResults.isEmpty {
                        Section(L("条目", "Items")) {
                            ForEach(searchResults) { item in
                                entryRow(item, showGroup: true)
                            }
                        }
                    }
                }
            } else if let result = browseResult {
                if result.folders.isEmpty && result.entries.isEmpty {
                    ContentUnavailableView(L("空文件夹", "Empty Folder"), systemImage: "folder")
                } else {
                    if !result.folders.isEmpty {
                        Section {
                            ForEach(result.folders) { folder in
                                NavigationLink(value: VaultRoute.folder(id: folder.id, title: folder.name, isRoot: false)) {
                                    HStack(spacing: 12) {
                                        Image(systemName: folder.is_recycle_bin ? "trash.fill" : "folder.fill")
                                            .font(.title3)
                                            .foregroundStyle(folder.is_recycle_bin ? Color.secondary : Color.blue)
                                            .frame(width: 26)
                                        Text(folder.name)
                                            .font(.body)
                                            .lineLimit(1)
                                        Spacer()
                                        Text("\(folder.totalCount)")
                                            .font(.subheadline)
                                            .foregroundStyle(.secondary)
                                    }
                                    .padding(.vertical, 2)
                                }
                            }
                        }
                    }

                    if !result.entries.isEmpty {
                        Section {
                            ForEach(result.entries) { item in
                                entryRow(item, showGroup: false)
                            }
                        }
                    }
                }
            } else if let err = loadError {
                Text(err)
                    .font(.footnote)
                    .foregroundStyle(.red)
            } else {
                HStack {
                    Spacer()
                    ProgressView()
                    Spacer()
                }
                .listRowBackground(Color.clear)
            }
        }
        .listStyle(.insetGrouped)
        .searchable(text: $searchText, placement: .navigationBarDrawer(displayMode: .automatic), prompt: L("搜索", "Search"))
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(isRoot ? .large : .inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                if store.isReadOnly {
                    Text(L("只读", "Read-Only"))
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.orange.opacity(0.18), in: Capsule())
                        .foregroundStyle(.orange)
                } else {
                    Menu {
                        Button {
                            showingNewEntry = true
                        } label: {
                            Label(L("新建条目", "New Entry"), systemImage: "key.fill")
                        }
                        Button {
                            newFolderName = ""
                            showingNewFolder = true
                        } label: {
                            Label(L("新建文件夹", "New Folder"), systemImage: "folder.badge.plus")
                        }
                    } label: {
                        Image(systemName: "plus")
                    }
                    .accessibilityLabel(L("新建", "New"))
                }

                Menu {
                    if store.activeDatabase?.isRemote == true && !store.isReadOnly {
                        Button {
                            Task { _ = await store.runSync() }
                        } label: {
                            Label(L("立即同步", "Sync Now"), systemImage: "arrow.triangle.2.circlepath")
                        }
                        Button {
                            showingSyncSettings = true
                        } label: {
                            Label(L("同步设置", "Sync Settings"), systemImage: "gearshape")
                        }
                        Divider()
                    }
                    Button(role: .destructive) {
                        store.lock()
                    } label: {
                        Label(L("锁定", "Lock"), systemImage: "lock.fill")
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .accessibilityLabel(L("更多", "More"))
            }
        }
        .task(id: "\(groupId ?? "root")-\(store.revision)") {
            await loadFolder()
            if isSearching {
                await runSearch(searchText)
            }
        }
        .onChange(of: searchText) { _, next in
            Task { await runSearch(next) }
        }
        .refreshable {
            if store.activeDatabase?.isRemote == true && !store.isReadOnly {
                _ = await store.runSync()
            } else {
                await loadFolder()
            }
        }
        .sheet(isPresented: $showingNewEntry) {
            EntryEditorView(store: store, existing: nil, groupId: effectiveGroupId, defaultGroup: title)
        }
        .sheet(isPresented: $showingSyncSettings) {
            if let db = store.activeDatabase {
                SyncSettingsView(
                    title: L("同步设置", "Sync Settings"),
                    initialConfig: store.loadSyncConfig(for: db.id),
                    showNameField: false,
                    saveLabel: L("保存并同步", "Save & Sync"),
                    onTest: { await store.testSync($0) },
                    onSave: { _, config in
                        store.updateRemoteConfig(for: db.id, config: config)
                        let result = await store.runSync()
                        return result == L("同步完成", "Sync complete") ? nil : result
                    }
                )
            }
        }
        .alert(L("新建文件夹", "New Folder"), isPresented: $showingNewFolder) {
            TextField(L("名称", "Name"), text: $newFolderName)
            Button(L("取消", "Cancel"), role: .cancel) {}
            Button(L("创建", "Create")) {
                let name = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !name.isEmpty else { return }
                Task {
                    do {
                        try await store.createGroup(parentId: effectiveGroupId, name: name)
                    } catch {
                        store.showToast(error.localizedDescription)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func entryRow(_ item: KdbxEntrySummary, showGroup: Bool) -> some View {
        NavigationLink(value: VaultRoute.entry(id: item.id, title: item.title)) {
            HStack(spacing: 12) {
                Image(systemName: "key.fill")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .frame(width: 26, height: 26)
                    .background(Color.secondary.opacity(0.16), in: RoundedRectangle(cornerRadius: 6))
                VStack(alignment: .leading, spacing: 2) {
                    Text(item.title)
                        .font(.body.weight(.medium))
                        .lineLimit(1)
                    if !item.username.isEmpty || !item.url.isEmpty {
                        Text(item.username.isEmpty ? item.url : item.username)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    if showGroup && !item.group.isEmpty {
                        Label(displayPath(item.group), systemImage: "folder")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                    }
                    if let snippet = item.match_snippet, !snippet.isEmpty {
                        Text(snippet)
                            .font(.caption2)
                            .foregroundStyle(.blue)
                            .lineLimit(1)
                    }
                }
                Spacer()
                if item.has_totp {
                    Text("2FA")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.green.opacity(0.18), in: Capsule())
                        .foregroundStyle(.green)
                }
                if item.has_ssh_key == true {
                    Text("SSH")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.orange.opacity(0.18), in: Capsule())
                        .foregroundStyle(.orange)
                }
                if let attCount = item.attachment_count, attCount > 0 {
                    Label("\(attCount)", systemImage: "paperclip")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.blue.opacity(0.15), in: Capsule())
                        .foregroundStyle(.blue)
                }
            }
            .padding(.vertical, 2)
        }
    }

    private func displayPath(_ raw: String) -> String {
        let parts = raw.split(separator: "/")
        if parts.count > 1 {
            return parts.dropFirst().joined(separator: " / ")
        }
        return raw
    }

    private func loadFolder() async {
        do {
            browseResult = try await store.browse(groupId: groupId)
            loadError = nil
        } catch {
            loadError = error.localizedDescription
        }
    }

    private func runSearch(_ raw: String) async {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            searchResults = []
            return
        }
        if let hits = try? await store.search(query: trimmed) {
            if searchText.trimmingCharacters(in: .whitespacesAndNewlines) == trimmed {
                searchResults = hits
            }
        }
    }
}

struct EntryDetailView: View {
    @ObservedObject var store: VaultStore
    let entryId: String
    let title: String

    @Environment(\.dismiss) private var dismiss
    @State private var detail: KdbxEntrySecret?
    @State private var revealPassword = false
    @State private var totpCode: String?
    @State private var totpRemaining = 0
    @State private var showingEdit = false
    @State private var loadError: String?
    @State private var showingAttachImporter = false
    @State private var previewAttachment: AttachmentData?
    @State private var inspectHistory: HistorySnapshot?

    private let ticker = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        Form {
            if let d = detail {
                Section {
                    if !d.username.isEmpty {
                        HStack {
                            Text(L("账号", "Username")).foregroundStyle(.secondary)
                            Spacer()
                            Text(d.username).font(.body.monospaced())
                            Button { store.copyPlain(d.username, label: L("已复制账号", "Username copied")) } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                        }
                    }

                    HStack {
                        Text(L("密码", "Password")).foregroundStyle(.secondary)
                        Spacer()
                        if !d.password.isEmpty {
                            Text(revealPassword ? d.password : String(repeating: "•", count: d.password.count))
                                .font(.body.monospaced())
                                .lineLimit(1)
                            Button { revealPassword.toggle() } label: {
                                Image(systemName: revealPassword ? "eye.slash" : "eye")
                            }
                            .buttonStyle(.borderless)
                            Button { store.copySensitive(d.password, label: L("已复制密码", "Password copied")) } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                        }
                    }

                    if let code = totpCode {
                        HStack {
                            Text(L("验证码", "TOTP")).foregroundStyle(.secondary)
                            Spacer()
                            Text(formatTotp(code))
                                .font(.headline.monospaced())
                                .foregroundStyle(.green)
                            Text("\(totpRemaining)s")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            Button { store.copySensitive(code, label: L("已复制验证码", "TOTP copied")) } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                        }
                    }

                    if !d.allUrls.isEmpty {
                        ForEach(Array(d.allUrls.enumerated()), id: \.offset) { idx, entryUrl in
                            HStack {
                                Text(idx == 0 ? L("网址", "URL") : "\(L("网址", "URL")) \(idx + 1)")
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Text(entryUrl)
                                    .font(.footnote.monospaced())
                                    .lineLimit(1)
                                Button { store.copyPlain(entryUrl, label: L("已复制网址", "URL copied")) } label: {
                                    Image(systemName: "doc.on.doc")
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                    }

                    if let ref = d.reference {
                        HStack {
                            Text(L("CLI 引用", "CLI Reference")).foregroundStyle(.secondary)
                            Spacer()
                            Text(ref)
                                .font(.footnote.monospaced())
                                .lineLimit(1)
                            Button { store.copyPlain(ref, label: L("已复制引用", "Reference copied")) } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                        }
                    }

                    if d.ssh_private_key_present == true {
                        HStack {
                            Text(L("SSH 密钥", "SSH Key")).foregroundStyle(.secondary)
                            Spacer()
                            Text(L("已配置", "Configured"))
                                .font(.caption.weight(.semibold))
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.orange.opacity(0.18), in: Capsule())
                                .foregroundStyle(.orange)
                        }
                    }
                }

                if !d.notes.isEmpty {
                    Section(L("备注", "Notes")) {
                        Text(d.notes)
                    }
                }

                if let fields = d.custom_fields, !fields.isEmpty {
                    Section(L("自定义字段", "Custom Fields")) {
                        ForEach(fields.keys.sorted(), id: \.self) { key in
                            HStack {
                                Text(key).foregroundStyle(.secondary)
                                Spacer()
                                Text(fields[key] ?? "")
                                    .font(.footnote.monospaced())
                                    .lineLimit(2)
                                Button {
                                    store.copyPlain(fields[key] ?? "", label: L("已复制字段", "Field copied"))
                                } label: {
                                    Image(systemName: "doc.on.doc")
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                    }
                }

                Section {
                    let atts = d.attachments ?? []
                    if atts.isEmpty {
                        Text(L("暂无附件", "No attachments"))
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(atts) { att in
                            HStack {
                                Image(systemName: "paperclip")
                                    .foregroundStyle(.secondary)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(att.name).lineLimit(1)
                                    Text(formatByteSize(att.size_bytes))
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button(L("查看", "View")) {
                                    Task {
                                        if let loaded = try? await store.getAttachment(uuid: d.id, name: att.name) {
                                            previewAttachment = loaded
                                        }
                                    }
                                }
                                .buttonStyle(.borderless)
                            }
                            .swipeActions(edge: .trailing) {
                                if !store.isReadOnly {
                                    Button(L("删除", "Delete"), role: .destructive) {
                                        Task {
                                            if let updated = try? await store.deleteAttachment(uuid: d.id, name: att.name) {
                                                detail = updated
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if !store.isReadOnly {
                        Button {
                            showingAttachImporter = true
                        } label: {
                            Label(L("导入文件", "Import File"), systemImage: "square.and.arrow.down")
                        }
                    }
                } header: {
                    Text(L("附件", "Attachments"))
                }

                if let hist = d.history, !hist.isEmpty {
                    Section(L("历史版本", "History")) {
                        ForEach(hist.reversed()) { snap in
                            Button {
                                inspectHistory = snap
                            } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(snap.title.isEmpty ? L("未命名", "Untitled") : snap.title)
                                            .foregroundStyle(.primary)
                                        Text(formatIsoTimestamp(snap.updated_at))
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if let snapAtts = snap.attachments, !snapAtts.isEmpty {
                                        Label("\(snapAtts.count)", systemImage: "paperclip")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    Image(systemName: "chevron.right")
                                        .font(.caption)
                                        .foregroundStyle(.tertiary)
                                }
                            }
                        }
                    }
                }

                if !store.isReadOnly {
                    Section {
                        Button(L("删除条目", "Delete Entry"), role: .destructive) {
                            Task {
                                await store.deleteEntry(uuid: d.id)
                                dismiss()
                            }
                        }
                    }
                }
            } else if let err = loadError {
                Text(err).foregroundStyle(.red)
            } else {
                ProgressView()
            }
        }
        .navigationTitle(detail?.title ?? title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if detail != nil && !store.isReadOnly {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(L("编辑", "Edit")) { showingEdit = true }
                }
            }
        }
        .task { await reload() }
        .onReceive(ticker) { _ in
            guard totpCode != nil else { return }
            if totpRemaining <= 1 {
                Task { await refreshTotp() }
            } else {
                totpRemaining -= 1
            }
        }
        .sheet(isPresented: $showingEdit, onDismiss: { Task { await reload() } }) {
            if let d = detail {
                EntryEditorView(store: store, existing: d, groupId: nil, defaultGroup: d.group)
            }
        }
        .sheet(item: $previewAttachment) { att in
            AttachmentPreviewSheet(store: store, attachment: att)
        }
        .sheet(item: $inspectHistory) { snap in
            if let d = detail {
                HistorySnapshotSheet(
                    store: store,
                    entryId: d.id,
                    snapshot: snap,
                    onUpdated: { updated in
                        detail = updated
                    }
                )
            }
        }
        .fileImporter(isPresented: $showingAttachImporter, allowedContentTypes: [.data, .item]) { result in
            guard case .success(let url) = result, let d = detail else { return }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard let bytes = try? Data(contentsOf: url) else {
                store.showToast(L("无法读取所选文件", "Cannot read selected file"))
                return
            }
            let fileName = url.lastPathComponent
            Task {
                do {
                    detail = try await store.putAttachment(uuid: d.id, name: fileName, data: bytes)
                } catch {
                    store.showToast(error.localizedDescription)
                }
            }
        }
    }

    private func reload() async {
        do {
            let loaded = try await store.loadDetail(uuid: entryId)
            detail = loaded
            totpCode = loaded.totp
            totpRemaining = loaded.totp_remaining_secs ?? 30
        } catch {
            loadError = error.localizedDescription
        }
    }

    private func refreshTotp() async {
        let bridge = store.ffi
        let id = entryId
        if let res = try? await Task.detached(operation: { try bridge.totp(uuid: id) }).value {
            totpCode = res.code
            totpRemaining = res.remaining_secs
        }
    }

    private func formatTotp(_ code: String) -> String {
        guard code.count == 6 else { return code }
        return "\(code.prefix(3)) \(code.suffix(3))"
    }
}

private func formatByteSize(_ bytes: Int) -> String {
    if bytes < 1024 {
        return "\(bytes) B"
    }
    if bytes < 1024 * 1024 {
        return String(format: "%.1f KB", Double(bytes) / 1024.0)
    }
    return String(format: "%.2f MB", Double(bytes) / (1024.0 * 1024.0))
}

private func formatIsoTimestamp(_ raw: String) -> String {
    let parser = ISO8601DateFormatter()
    parser.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    let date = parser.date(from: raw) ?? ISO8601DateFormatter().date(from: raw)
    guard let date else { return raw }
    let fmt = DateFormatter()
    fmt.dateStyle = .medium
    fmt.timeStyle = .short
    return fmt.string(from: date)
}

struct AttachmentPreviewSheet: View {
    @ObservedObject var store: VaultStore
    let attachment: AttachmentData

    @Environment(\.dismiss) private var dismiss
    @State private var exportURL: URL?

    var body: some View {
        NavigationStack {
            Group {
                if attachment.preview_kind == "image",
                   let bytes = attachment.rawBytes,
                   let uiImage = UIImage(data: bytes) {
                    ScrollView([.horizontal, .vertical]) {
                        Image(uiImage: uiImage)
                            .resizable()
                            .scaledToFit()
                            .padding()
                    }
                } else if attachment.preview_kind == "text",
                          let bytes = attachment.rawBytes,
                          let text = String(data: bytes, encoding: .utf8) {
                    ScrollView {
                        Text(text)
                            .font(.system(.footnote, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding()
                    }
                } else {
                    VStack(spacing: 12) {
                        Image(systemName: "doc.fill")
                            .font(.system(size: 44))
                            .foregroundStyle(.secondary)
                        Text(attachment.name).font(.headline)
                        Text("\(formatByteSize(attachment.size_bytes)) · \(attachment.mime_type)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding()
                }
            }
            .navigationTitle(attachment.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("关闭", "Close")) { dismiss() }
                }
                ToolbarItemGroup(placement: .topBarTrailing) {
                    if attachment.preview_kind == "text",
                       let bytes = attachment.rawBytes,
                       let text = String(data: bytes, encoding: .utf8) {
                        Button {
                            store.copySensitive(text, label: L("已复制内容", "Content copied"))
                        } label: {
                            Image(systemName: "doc.on.doc")
                        }
                    }
                    if let url = exportURL {
                        ShareLink(item: url) {
                            Image(systemName: "square.and.arrow.up")
                        }
                    }
                }
            }
            .onAppear {
                if let bytes = attachment.rawBytes {
                    let safeName = (attachment.name as NSString).lastPathComponent
                    let tmp = FileManager.default.temporaryDirectory.appendingPathComponent(safeName)
                    if (try? bytes.write(to: tmp, options: .atomic)) != nil {
                        exportURL = tmp
                    }
                }
            }
            .onDisappear {
                if let url = exportURL {
                    try? FileManager.default.removeItem(at: url)
                }
            }
        }
    }
}

struct HistorySnapshotSheet: View {
    @ObservedObject var store: VaultStore
    let entryId: String
    let snapshot: HistorySnapshot
    let onUpdated: (KdbxEntrySecret) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var revealPassword = false
    @State private var previewAttachment: AttachmentData?
    @State private var busy = false

    var body: some View {
        NavigationStack {
            Form {
                Section(L("版本信息", "Version")) {
                    HStack {
                        Text(L("时间", "Modified")).foregroundStyle(.secondary)
                        Spacer()
                        Text(formatIsoTimestamp(snapshot.updated_at)).font(.footnote)
                    }
                    HStack {
                        Text(L("标题", "Title")).foregroundStyle(.secondary)
                        Spacer()
                        Text(snapshot.title)
                    }
                    if !snapshot.username.isEmpty {
                        HStack {
                            Text(L("账号", "Username")).foregroundStyle(.secondary)
                            Spacer()
                            Text(snapshot.username).font(.footnote.monospaced())
                            Button { store.copyPlain(snapshot.username, label: L("已复制账号", "Username copied")) } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                    if !snapshot.password.isEmpty {
                        HStack {
                            Text(L("密码", "Password")).foregroundStyle(.secondary)
                            Spacer()
                            Text(revealPassword ? snapshot.password : String(repeating: "•", count: snapshot.password.count))
                                .font(.footnote.monospaced())
                                .lineLimit(1)
                            Button { revealPassword.toggle() } label: {
                                Image(systemName: revealPassword ? "eye.slash" : "eye")
                            }
                            .buttonStyle(.borderless)
                            Button { store.copySensitive(snapshot.password, label: L("已复制密码", "Password copied")) } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                    if !snapshot.allUrls.isEmpty {
                        ForEach(Array(snapshot.allUrls.enumerated()), id: \.offset) { idx, snapUrl in
                            HStack {
                                Text(idx == 0 ? L("网址", "URL") : "\(L("网址", "URL")) \(idx + 1)")
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Text(snapUrl).font(.footnote.monospaced()).lineLimit(1)
                            }
                        }
                    }
                    if let tags = snapshot.tags, !tags.isEmpty {
                        HStack {
                            Text(L("标签", "Tags")).foregroundStyle(.secondary)
                            Spacer()
                            Text(tags.joined(separator: ", ")).font(.footnote)
                        }
                    }
                    if let totp = snapshot.totp_secret, !totp.isEmpty {
                        HStack {
                            Text(L("TOTP 密钥", "TOTP Secret")).foregroundStyle(.secondary)
                            Spacer()
                            Text(totp).font(.footnote.monospaced()).lineLimit(1)
                        }
                    }
                }

                if !snapshot.notes.isEmpty {
                    Section(L("备注", "Notes")) {
                        Text(snapshot.notes)
                    }
                }

                if let fields = snapshot.custom_fields, !fields.isEmpty {
                    Section(L("自定义字段", "Custom Fields")) {
                        ForEach(fields.keys.sorted(), id: \.self) { key in
                            HStack {
                                Text(key).foregroundStyle(.secondary)
                                Spacer()
                                Text(fields[key] ?? "").font(.footnote.monospaced())
                            }
                        }
                    }
                }

                if let atts = snapshot.attachments, !atts.isEmpty {
                    Section(L("附件", "Attachments")) {
                        ForEach(atts) { att in
                            HStack {
                                Image(systemName: "paperclip").foregroundStyle(.secondary)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(att.name).lineLimit(1)
                                    Text(formatByteSize(att.size_bytes))
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button(L("查看", "View")) {
                                    Task {
                                        if let loaded = try? await store.getHistoryAttachment(
                                            uuid: entryId,
                                            index: snapshot.index,
                                            name: att.name
                                        ) {
                                            previewAttachment = loaded
                                        }
                                    }
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                    }
                }

                if !store.isReadOnly {
                    Section {
                        Button(L("恢复此版本", "Restore This Version")) {
                            busy = true
                            Task {
                                defer { busy = false }
                                do {
                                    let updated = try await store.restoreHistory(uuid: entryId, index: snapshot.index)
                                    onUpdated(updated)
                                    dismiss()
                                } catch {
                                    store.showToast(error.localizedDescription)
                                }
                            }
                        }
                        .disabled(busy)

                        Button(L("删除此记录", "Delete Snapshot"), role: .destructive) {
                            busy = true
                            Task {
                                defer { busy = false }
                                do {
                                    let updated = try await store.deleteHistory(uuid: entryId, index: snapshot.index)
                                    onUpdated(updated)
                                    dismiss()
                                } catch {
                                    store.showToast(error.localizedDescription)
                                }
                            }
                        }
                        .disabled(busy)
                    }
                }
            }
            .navigationTitle(L("历史版本", "History Snapshot"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("关闭", "Close")) { dismiss() }
                }
            }
            .sheet(item: $previewAttachment) { att in
                AttachmentPreviewSheet(store: store, attachment: att)
            }
        }
    }
}

struct EntryEditorView: View {
    @ObservedObject var store: VaultStore
    let existing: KdbxEntrySecret?
    let groupId: String?
    let defaultGroup: String

    @Environment(\.dismiss) private var dismiss
    @State private var title = ""
    @State private var username = ""
    @State private var password = ""
    @State private var urls: [String] = [""]
    @State private var totpSecret = ""
    @State private var notes = ""
    @State private var isSaving = false
    @State private var saveError: String?
    @State private var showingGenerator = false

    private func normalizedUrls() -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for raw in urls {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            let key = trimmed.lowercased()
            if seen.insert(key).inserted {
                out.append(trimmed)
            }
        }
        return out
    }

    var body: some View {
        NavigationStack {
            Form {
                TextField(L("标题", "Title"), text: $title)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled(true)
                TextField(L("账号", "Username"), text: $username)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled(true)
                HStack {
                    TextField(L("密码", "Password"), text: $password)
                        .font(.body.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                    Button {
                        showingGenerator = true
                    } label: {
                        Label(L("生成", "Generate"), systemImage: "wand.and.stars")
                            .font(.subheadline)
                    }
                    .buttonStyle(.borderless)
                }
                Section(L("网址", "URLs")) {
                    ForEach(urls.indices, id: \.self) { idx in
                        HStack {
                            TextField(
                                idx == 0 ? "https://example.com" : "https://mirror-\(idx).example.com",
                                text: Binding(
                                    get: { urls.indices.contains(idx) ? urls[idx] : "" },
                                    set: { val in
                                        if urls.indices.contains(idx) {
                                            urls[idx] = val
                                        }
                                    }
                                )
                            )
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled(true)
                            .keyboardType(.URL)
                            if urls.count > 1 {
                                Button(role: .destructive) {
                                    urls.remove(at: idx)
                                    if urls.isEmpty {
                                        urls = [""]
                                    }
                                } label: {
                                    Image(systemName: "minus.circle.fill")
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                    }
                    Button {
                        urls.append("")
                    } label: {
                        Label(L("添加网址", "Add URL"), systemImage: "plus.circle")
                    }
                }
                TextField(L("动态验证码密钥", "TOTP Secret"), text: $totpSecret)
                    .font(.body.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled(true)
                Section(L("备注", "Notes")) {
                    TextEditor(text: $notes)
                        .autocorrectionDisabled(true)
                        .textInputAutocapitalization(.never)
                        .frame(minHeight: 80)
                }
                if let err = saveError {
                    Text(err).foregroundStyle(.red).font(.footnote)
                }
            }
            .autocorrectionDisabled(true)
            .disabled(isSaving)
            .navigationTitle(existing == nil ? L("新建条目", "New Entry") : L("编辑条目", "Edit Entry"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("取消", "Cancel")) { dismiss() }
                        .disabled(isSaving)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(isSaving ? L("保存中…", "Saving…") : L("保存", "Save")) {
                        guard !isSaving else { return }
                        isSaving = true
                        saveError = nil
                        let cleanedUrls = normalizedUrls()
                        let input = MobileEntryInput(
                            id: existing?.id,
                            group_id: existing == nil ? groupId : nil,
                            group: existing == nil && groupId == nil ? defaultGroup : nil,
                            title: title,
                            username: username,
                            password: password,
                            url: cleanedUrls.first ?? "",
                            urls: cleanedUrls,
                            totp_secret: totpSecret,
                            notes: notes
                        )
                        Task {
                            do {
                                _ = try await store.saveEntry(input)
                                dismiss()
                            } catch {
                                saveError = error.localizedDescription
                                isSaving = false
                            }
                        }
                    }
                    .disabled(isSaving || title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .sheet(isPresented: $showingGenerator) {
                PasswordGeneratorSheet(store: store) { generated in
                    password = generated
                }
            }
            .onAppear {
                if let e = existing {
                    title = e.title
                    username = e.username
                    password = e.password
                    let existingUrls = e.allUrls
                    urls = existingUrls.isEmpty ? [""] : existingUrls
                    totpSecret = e.totp_secret ?? ""
                    notes = e.notes
                }
            }
        }
    }
}

struct PasswordGeneratorSheet: View {
    @ObservedObject var store: VaultStore
    let onUse: ((String) -> Void)?

    @Environment(\.dismiss) private var dismiss
    @State private var length: Double = 20
    @State private var useUpper = true
    @State private var useLower = true
    @State private var useDigits = true
    @State private var useSymbols = true
    @State private var excludeAmbiguous = false
    @State private var value = ""

    private static let ambiguous = Set("0Oo1lI")

    private func secureRandomIndex(_ upperBound: Int) -> Int {
        guard upperBound > 1 else { return 0 }
        var num: UInt32 = 0
        let limit = UInt32.max - (UInt32.max % UInt32(upperBound))
        repeat {
            _ = SecRandomCopyBytes(kSecRandomDefault, MemoryLayout<UInt32>.size, &num)
        } while num >= limit
        return Int(num % UInt32(upperBound))
    }

    private func filter(_ s: String) -> [Character] {
        excludeAmbiguous ? s.filter { !Self.ambiguous.contains($0) } : Array(s)
    }

    private func regenerate() {
        var pools: [[Character]] = []
        if useUpper { pools.append(filter("ABCDEFGHIJKLMNOPQRSTUVWXYZ")) }
        if useLower { pools.append(filter("abcdefghijklmnopqrstuvwxyz")) }
        if useDigits { pools.append(filter("0123456789")) }
        if useSymbols { pools.append(Array("!@#$%^&*()-_=+[]{};:,.<>?~")) }
        let active = pools.filter { !$0.isEmpty }
        let combined = active.flatMap { $0 }
        guard !combined.isEmpty else {
            value = ""
            return
        }
        let targetLen = max(4, min(128, Int(length.rounded())))
        var chars: [Character] = []
        for pool in active where chars.count < targetLen {
            chars.append(pool[secureRandomIndex(pool.count)])
        }
        while chars.count < targetLen {
            chars.append(combined[secureRandomIndex(combined.count)])
        }
        if chars.count > 1 {
            for i in stride(from: chars.count - 1, through: 1, by: -1) {
                let j = secureRandomIndex(i + 1)
                chars.swapAt(i, j)
            }
        }
        value = String(chars)
    }

    private var strengthInfo: (score: Int, bits: Int, label: String, color: Color) {
        let count = value.count
        guard count > 0 else { return (0, 0, L("空", "Empty"), .secondary) }
        var pool = 0
        if value.rangeOfCharacter(from: .lowercaseLetters) != nil { pool += 26 }
        if value.rangeOfCharacter(from: .uppercaseLetters) != nil { pool += 26 }
        if value.rangeOfCharacter(from: .decimalDigits) != nil { pool += 10 }
        if value.rangeOfCharacter(from: CharacterSet.alphanumerics.inverted) != nil { pool += 32 }
        if pool == 0 { pool = 26 }
        let uniqueRatio = Double(Set(value).count) / Double(count)
        let bits = Int((Double(count) * log2(Double(pool)) * min(1.0, uniqueRatio + 0.35)).rounded())
        if bits < 36 || count < 8 {
            return (1, bits, L("较弱", "Weak"), .red)
        }
        if bits < 56 {
            return (2, bits, L("中等", "Fair"), .orange)
        }
        if bits < 84 {
            return (3, bits, L("强", "Strong"), .blue)
        }
        return (4, bits, L("极强", "Very Strong"), .green)
    }

    private var enabledClassCount: Int {
        (useUpper ? 1 : 0) + (useLower ? 1 : 0) + (useDigits ? 1 : 0) + (useSymbols ? 1 : 0)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    HStack {
                        TextField(L("生成的密码", "Generated Password"), text: $value)
                            .font(.body.monospaced())
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled(true)
                        Button {
                            regenerate()
                        } label: {
                            Image(systemName: "arrow.clockwise")
                        }
                        .buttonStyle(.borderless)
                        Button {
                            if !value.isEmpty {
                                store.copySensitive(value, label: L("已复制生成的密码", "Password copied"))
                            }
                        } label: {
                            Image(systemName: "doc.on.doc")
                        }
                        .buttonStyle(.borderless)
                    }
                    let info = strengthInfo
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 4) {
                            ForEach(1...4, id: \.self) { step in
                                Capsule()
                                    .fill(info.score >= step ? info.color : Color.secondary.opacity(0.25))
                                    .frame(height: 5)
                            }
                        }
                        HStack {
                            Text(info.label)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(info.color)
                            Spacer()
                            Text("\(info.bits) bits · \(value.count)")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }

                Section {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(L("长度", "Length"))
                            Spacer()
                            Text("\(Int(length.rounded()))")
                                .font(.body.monospacedDigit().weight(.semibold))
                        }
                        Slider(value: $length, in: 6...64, step: 1)
                            .onChange(of: length) { _, _ in regenerate() }
                    }
                    Toggle(L("大写字母 A-Z", "Uppercase A-Z"), isOn: Binding(
                        get: { useUpper },
                        set: { next in
                            if next || enabledClassCount > 1 {
                                useUpper = next
                                regenerate()
                            }
                        }
                    ))
                    Toggle(L("小写字母 a-z", "Lowercase a-z"), isOn: Binding(
                        get: { useLower },
                        set: { next in
                            if next || enabledClassCount > 1 {
                                useLower = next
                                regenerate()
                            }
                        }
                    ))
                    Toggle(L("数字 0-9", "Digits 0-9"), isOn: Binding(
                        get: { useDigits },
                        set: { next in
                            if next || enabledClassCount > 1 {
                                useDigits = next
                                regenerate()
                            }
                        }
                    ))
                    Toggle(L("特殊符号 !@#$", "Symbols !@#$"), isOn: Binding(
                        get: { useSymbols },
                        set: { next in
                            if next || enabledClassCount > 1 {
                                useSymbols = next
                                regenerate()
                            }
                        }
                    ))
                    Toggle(L("排除易混淆字符 0O1lI", "Exclude Ambiguous 0O1lI"), isOn: Binding(
                        get: { excludeAmbiguous },
                        set: { next in
                            excludeAmbiguous = next
                            regenerate()
                        }
                    ))
                }

                Section {
                    Button {
                        if !value.isEmpty {
                            store.copySensitive(value, label: L("已复制生成的密码", "Password copied"))
                        }
                    } label: {
                        Label(L("复制密码", "Copy Password"), systemImage: "doc.on.doc")
                            .frame(maxWidth: .infinity)
                    }
                    if let onUse {
                        Button {
                            if !value.isEmpty {
                                onUse(value)
                                dismiss()
                            }
                        } label: {
                            Label(L("填入密码", "Use Password"), systemImage: "checkmark.circle.fill")
                                .fontWeight(.semibold)
                                .frame(maxWidth: .infinity)
                        }
                    }
                }
            }
            .autocorrectionDisabled(true)
            .navigationTitle(L("密码生成器", "Password Generator"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("关闭", "Close")) { dismiss() }
                }
            }
            .onAppear {
                if value.isEmpty {
                    regenerate()
                }
            }
        }
    }
}
