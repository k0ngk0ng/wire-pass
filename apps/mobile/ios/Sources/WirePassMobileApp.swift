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
        guard let data = UserDefaults.standard.data(forKey: databasesKey),
              let decoded = try? JSONDecoder().decode([SavedDatabase].self, from: data) else {
            databases = []
            return
        }
        databases = decoded
    }

    private func persistDatabases() {
        if let data = try? JSONEncoder().encode(databases) {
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
        let sourceLabel = url.map { inferFileSourceLabel($0) } ?? "文件"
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
            return "本机"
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
        return "文件"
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
        biometricIconName == "touchid" ? "触控 ID 解锁" : "面容 ID 解锁"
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
                throw NSError(domain: "WirePass", code: 1, userInfo: [NSLocalizedDescriptionKey: "无法访问数据库文件"])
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
        if db.isRemote {
            try data.write(to: remoteCacheUrl(for: db.id), options: [.atomic, .completeFileProtection])
            return
        }
        guard let target = resolveBookmark(db.bookmarkData) else {
            throw NSError(domain: "WirePass", code: 2, userInfo: [NSLocalizedDescriptionKey: "无法写入数据库文件"])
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
                sourceLabel: "本机",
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
            isReadOnly = false
            revision += 1
            openBrowserRoot(for: created)
            showToast("已创建")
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
                        throw NSError(domain: "WirePass", code: 3, userInfo: [NSLocalizedDescriptionKey: "缺少远程连接配置"])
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
            isReadOnly = readOnly
            activeDatabase = database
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
        do {
            let keyB64 = try await Task.detached(priority: .userInitiated) {
                try store.loadQuickUnlockKey(databaseId: dbId, reason: "解锁 \(database.name)")
            }.value
            let (dbPath, _) = try stageDatabase(database)
            guard FileManager.default.fileExists(atPath: dbPath) else {
                throw NSError(domain: "WirePass", code: 4, userInfo: [NSLocalizedDescriptionKey: "首次打开请使用主密码"])
            }
            _ = try await Task.detached(priority: .userInitiated) {
                try bridge.openWithKey(dbPath: dbPath, compositeKeyB64: keyB64)
            }.value
            bridge.setReadOnly(readOnly)
            isReadOnly = readOnly
            activeDatabase = database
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
            throw NSError(domain: "WirePass", code: 5, userInfo: [NSLocalizedDescriptionKey: "数据库为只读模式"])
        }
        let bridge = ffi
        _ = try await Task.detached(priority: .userInitiated) {
            try bridge.createGroup(parentId: parentId, name: name)
        }.value
        try persistStaged()
        revision += 1
        showToast("已新建文件夹")
        if activeDatabase?.isRemote == true {
            Task { _ = await self.runSync(silent: true) }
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
            throw NSError(domain: "WirePass", code: 5, userInfo: [NSLocalizedDescriptionKey: "数据库为只读模式"])
        }
        let bridge = ffi
        let saved = try await Task.detached(priority: .userInitiated) {
            try bridge.saveEntry(input)
        }.value
        try persistStaged()
        revision += 1
        showToast("已保存")
        if activeDatabase?.isRemote == true {
            Task { _ = await self.runSync(silent: true) }
        }
        return saved
    }

    func deleteEntry(uuid: String) async {
        guard !isReadOnly else {
            showToast("数据库为只读模式")
            return
        }
        let bridge = ffi
        do {
            try await Task.detached(priority: .userInitiated) {
                try bridge.deleteEntry(uuid: uuid, permanent: false)
            }.value
            try persistStaged()
            revision += 1
            showToast("已移入回收站")
            if activeDatabase?.isRemote == true {
                Task { _ = await self.runSync(silent: true) }
            }
        } catch {
            showToast(error.localizedDescription)
        }
    }

    func testSync(_ config: SyncConfig) async -> String {
        let json = config.toTargetJson()
        let bridge = ffi
        do {
            let res = try await Task.detached(priority: .userInitiated) {
                try bridge.testSync(targetJson: json)
            }.value
            if !res.reachable {
                return "无法访问目标"
            }
            return res.remote_exists ? "连接正常，远端文件已存在" : "连接正常，远端文件尚未创建"
        } catch {
            return error.localizedDescription
        }
    }

    func runSync(silent: Bool = false) async -> String {
        guard !isReadOnly else {
            return "数据库为只读模式"
        }
        guard let db = activeDatabase, db.isRemote,
              let config = keyStore.loadSyncConfig(databaseId: db.id) else {
            return "未配置远程连接"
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
            revision += 1
            if !silent {
                showToast("同步完成")
            }
            return "同步完成"
        } catch {
            if !silent {
                showToast("同步失败")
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

    func copySensitive(_ value: String, label: String = "已复制") {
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
        showToast("已清空剪贴板")
    }

    func copyPlain(_ value: String, label: String = "已复制") {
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
                                    Text("剪贴板 \(Int(ceil(remain)))s")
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
                                    .accessibilityLabel("立即清空剪贴板")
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

    var body: some View {
        Group {
            if store.databases.isEmpty {
                ContentUnavailableView {
                    Label("没有数据库", systemImage: "lock.shield.fill")
                } actions: {
                    Menu {
                        addMenuItems
                    } label: {
                        Label("添加数据库", systemImage: "plus")
                            .padding(.horizontal, 8)
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else {
                List {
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
                                        Text(db.sourceLabel)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if store.activeDatabase?.id == db.id {
                                        if store.isReadOnly {
                                            Text("只读")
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
                                Button("移除", role: .destructive) {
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
                    .accessibilityLabel("锁定")
                }
            }
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    addMenuItems
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel("添加数据库")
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
        .sheet(isPresented: $showingAddRemote) {
            SyncSettingsView(
                title: "连接远程",
                showNameField: true,
                saveLabel: "添加",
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
    }

    @ViewBuilder
    private var addMenuItems: some View {
        Button {
            pickingDb = true
        } label: {
            Label("打开文件", systemImage: "folder")
        }
        Button {
            showingCreate = true
        } label: {
            Label("新建数据库", systemImage: "doc.badge.plus")
        }
        Button {
            showingAddRemote = true
        } label: {
            Label("连接远程", systemImage: "cloud")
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

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("名称", text: $name)
                }
                Section {
                    SecureField("主密码", text: $password)
                    SecureField("确认主密码", text: $confirm)
                }
                if let err = errorMessage {
                    Section {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("新建数据库")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("创建") {
                        guard password.count >= 8 else {
                            errorMessage = "主密码至少 8 位"
                            return
                        }
                        guard password == confirm else {
                            errorMessage = "两次输入不一致"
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
                                Text(db.sourceLabel)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 4)
                    }

                    Section {
                        SecureField("主密码", text: $masterPassword)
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
                                Text(busy ? "正在解锁…" : "解锁")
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
                        Toggle("只读打开", isOn: $readOnly)
                            .onChange(of: readOnly) { _, next in
                                store.setPreferReadOnly(next, for: db.id)
                            }
                        if let keyName = db.keyfileName {
                            HStack {
                                Label(keyName, systemImage: "key.fill")
                                    .font(.subheadline)
                                    .lineLimit(1)
                                Spacer()
                                Button("移除", role: .destructive) {
                                    _ = store.setKeyfile(nil, for: db.id)
                                }
                                .font(.subheadline)
                            }
                        } else {
                            Button {
                                pickingKey = true
                            } label: {
                                Label("密钥文件", systemImage: "key")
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
            .navigationTitle("解锁")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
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
            errorMessage = "请使用主密码解锁"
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

    private var effectiveGroupId: String? {
        groupId ?? browseResult?.group_id
    }

    var body: some View {
        List {
            if isSearching {
                if searchResults.isEmpty {
                    ContentUnavailableView.search(text: searchText)
                } else {
                    Section {
                        ForEach(searchResults) { item in
                            entryRow(item, showGroup: true)
                        }
                    }
                }
            } else if let result = browseResult {
                if result.folders.isEmpty && result.entries.isEmpty {
                    ContentUnavailableView("空文件夹", systemImage: "folder")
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
        .searchable(text: $searchText, placement: .navigationBarDrawer(displayMode: .automatic), prompt: "搜索")
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(isRoot ? .large : .inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                if store.isReadOnly {
                    Text("只读")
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
                            Label("新建条目", systemImage: "key.fill")
                        }
                        Button {
                            newFolderName = ""
                            showingNewFolder = true
                        } label: {
                            Label("新建文件夹", systemImage: "folder.badge.plus")
                        }
                    } label: {
                        Image(systemName: "plus")
                    }
                    .accessibilityLabel("新建")
                }

                Menu {
                    if store.activeDatabase?.isRemote == true && !store.isReadOnly {
                        Button {
                            Task { _ = await store.runSync() }
                        } label: {
                            Label("立即同步", systemImage: "arrow.triangle.2.circlepath")
                        }
                        Button {
                            showingSyncSettings = true
                        } label: {
                            Label("同步设置", systemImage: "gearshape")
                        }
                        Divider()
                    }
                    Button(role: .destructive) {
                        store.lock()
                    } label: {
                        Label("锁定", systemImage: "lock.fill")
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .accessibilityLabel("更多")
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
                    title: "同步设置",
                    initialConfig: store.loadSyncConfig(for: db.id),
                    showNameField: false,
                    saveLabel: "保存并同步",
                    onTest: { await store.testSync($0) },
                    onSave: { _, config in
                        store.updateRemoteConfig(for: db.id, config: config)
                        let result = await store.runSync()
                        return result == "同步完成" ? nil : result
                    }
                )
            }
        }
        .alert("新建文件夹", isPresented: $showingNewFolder) {
            TextField("名称", text: $newFolderName)
            Button("取消", role: .cancel) {}
            Button("创建") {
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

    private let ticker = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        Form {
            if let d = detail {
                Section {
                    if !d.username.isEmpty {
                        HStack {
                            Text("账号").foregroundStyle(.secondary)
                            Spacer()
                            Text(d.username).font(.body.monospaced())
                            Button { store.copyPlain(d.username, label: "已复制账号") } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                        }
                    }

                    HStack {
                        Text("密码").foregroundStyle(.secondary)
                        Spacer()
                        if !d.password.isEmpty {
                            Text(revealPassword ? d.password : String(repeating: "•", count: d.password.count))
                                .font(.body.monospaced())
                                .lineLimit(1)
                            Button { revealPassword.toggle() } label: {
                                Image(systemName: revealPassword ? "eye.slash" : "eye")
                            }
                            .buttonStyle(.borderless)
                            Button { store.copySensitive(d.password, label: "已复制密码") } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                        }
                    }

                    if let code = totpCode {
                        HStack {
                            Text("验证码").foregroundStyle(.secondary)
                            Spacer()
                            Text(formatTotp(code))
                                .font(.headline.monospaced())
                                .foregroundStyle(.green)
                            Text("\(totpRemaining)s")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            Button { store.copySensitive(code, label: "已复制验证码") } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                        }
                    }

                    if !d.url.isEmpty {
                        HStack {
                            Text("网址").foregroundStyle(.secondary)
                            Spacer()
                            Text(d.url)
                                .font(.footnote.monospaced())
                                .lineLimit(1)
                            Button { store.copyPlain(d.url, label: "已复制网址") } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                        }
                    }

                    if let ref = d.reference {
                        HStack {
                            Text("CLI 引用").foregroundStyle(.secondary)
                            Spacer()
                            Text(ref)
                                .font(.footnote.monospaced())
                                .lineLimit(1)
                            Button { store.copyPlain(ref, label: "已复制引用") } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                        }
                    }

                    if d.ssh_private_key_present == true {
                        HStack {
                            Text("SSH 密钥").foregroundStyle(.secondary)
                            Spacer()
                            Text("已配置")
                                .font(.caption.weight(.semibold))
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.orange.opacity(0.18), in: Capsule())
                                .foregroundStyle(.orange)
                        }
                    }
                }

                if !d.notes.isEmpty {
                    Section("备注") {
                        Text(d.notes)
                    }
                }

                if !store.isReadOnly {
                    Section {
                        Button("删除条目", role: .destructive) {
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
                    Button("编辑") { showingEdit = true }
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

struct EntryEditorView: View {
    @ObservedObject var store: VaultStore
    let existing: KdbxEntrySecret?
    let groupId: String?
    let defaultGroup: String

    @Environment(\.dismiss) private var dismiss
    @State private var title = ""
    @State private var username = ""
    @State private var password = ""
    @State private var url = ""
    @State private var totpSecret = ""
    @State private var notes = ""
    @State private var saveError: String?

    var body: some View {
        NavigationStack {
            Form {
                TextField("标题", text: $title)
                TextField("账号", text: $username)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                HStack {
                    TextField("密码", text: $password)
                        .font(.body.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button("生成") {
                        if let gen = try? store.ffi.generatePassword(length: 24, symbols: true) {
                            password = gen
                        }
                    }
                }
                TextField("网址", text: $url)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                TextField("动态验证码密钥", text: $totpSecret)
                    .font(.body.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Section("备注") {
                    TextEditor(text: $notes)
                        .frame(minHeight: 80)
                }
                if let err = saveError {
                    Text(err).foregroundStyle(.red).font(.footnote)
                }
            }
            .navigationTitle(existing == nil ? "新建条目" : "编辑条目")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        let input = MobileEntryInput(
                            id: existing?.id,
                            group_id: existing == nil ? groupId : nil,
                            group: existing == nil && groupId == nil ? defaultGroup : nil,
                            title: title,
                            username: username,
                            password: password,
                            url: url,
                            totp_secret: totpSecret,
                            notes: notes
                        )
                        Task {
                            do {
                                _ = try await store.saveEntry(input)
                                dismiss()
                            } catch {
                                saveError = error.localizedDescription
                            }
                        }
                    }
                    .disabled(title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .onAppear {
                if let e = existing {
                    title = e.title
                    username = e.username
                    password = e.password
                    url = e.url
                    totpSecret = e.totp_secret ?? ""
                    notes = e.notes
                }
            }
        }
    }
}
