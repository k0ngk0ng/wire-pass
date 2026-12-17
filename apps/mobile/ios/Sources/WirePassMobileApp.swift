import Combine
import SwiftUI
import UIKit
import UniformTypeIdentifiers

@MainActor
final class VaultStore: ObservableObject {
    @Published var dbUrl: URL?
    @Published var keyUrl: URL?
    @Published var unlocked = false
    @Published var dbName = "WirePass"
    @Published var groups: [KdbxGroupInfo] = []
    @Published var entries: [KdbxEntrySummary] = []
    @Published var hasQuickUnlock = false
    @Published var busy = false
    @Published var errorMessage: String?
    @Published var toastMessage: String?
    @Published var syncConfig: SyncConfig

    let ffi = WirePassFfiBridge()
    private let keyStore = SecureEnclaveKeyStore()
    private let dbBookmarkKey = "wp_db_bookmark"
    private let keyBookmarkKey = "wp_key_bookmark"
    private let etagKey = "wp_sync_etag"
    private var backgroundedAt: Date?

    private var stagedDbUrl: URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("wirepass-active.kdbx")
    }

    private var stagedKeyUrl: URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("wirepass-active.keyx")
    }

    private var defaultLocalDbUrl: URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return docs.appendingPathComponent("WirePass.kdbx")
    }

    init() {
        self.syncConfig = keyStore.loadSyncConfig()
        self.hasQuickUnlock = keyStore.hasQuickUnlockKey()
        self.dbUrl = restoreBookmark(forKey: dbBookmarkKey)
        self.keyUrl = restoreBookmark(forKey: keyBookmarkKey)
    }

    private func restoreBookmark(forKey key: String) -> URL? {
        guard let data = UserDefaults.standard.data(forKey: key) else {
            return nil
        }
        var stale = false
        return try? URL(resolvingBookmarkData: data, bookmarkDataIsStale: &stale)
    }

    private func saveBookmark(_ url: URL, forKey key: String) {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
        }
        if let data = try? url.bookmarkData() {
            UserDefaults.standard.set(data, forKey: key)
        }
    }

    func selectDb(_ url: URL) {
        saveBookmark(url, forKey: dbBookmarkKey)
        dbUrl = url
        keyStore.deleteQuickUnlockKey()
        hasQuickUnlock = false
        errorMessage = nil
    }

    func selectKey(_ url: URL) {
        saveBookmark(url, forKey: keyBookmarkKey)
        keyUrl = url
        errorMessage = nil
    }

    func clearKey() {
        UserDefaults.standard.removeObject(forKey: keyBookmarkKey)
        keyUrl = nil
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

    private func stageFromSecurityScoped() throws -> (String, String?) {
        guard let target = dbUrl else {
            throw NSError(domain: "WirePass", code: 1, userInfo: [NSLocalizedDescriptionKey: "请先选择数据库"])
        }
        try copyCoordinated(from: target, to: stagedDbUrl)
        var kfPath: String?
        if let kf = keyUrl {
            try copyCoordinated(from: kf, to: stagedKeyUrl)
            kfPath = stagedKeyUrl.path
        }
        return (stagedDbUrl.path, kfPath)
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

    private func flushBackToDb() throws {
        guard let target = dbUrl else { return }
        let data = try Data(contentsOf: stagedDbUrl)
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

    func createNewDb(name: String, password: String) async {
        busy = true
        errorMessage = nil
        let target = defaultLocalDbUrl
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "WirePass" : name
        let bridge = ffi
        let stagePath = stagedDbUrl.path
        do {
            let snap = try await Task.detached(priority: .userInitiated) {
                try bridge.createDb(dbPath: stagePath, dbName: cleanName, password: password, keyfilePath: nil)
            }.value
            let data = try Data(contentsOf: stagedDbUrl)
            try data.write(to: target, options: [.atomic, .completeFileProtection])
            saveBookmark(target, forKey: dbBookmarkKey)
            dbUrl = target
            applySnapshot(snap)
            showToast("已创建")
        } catch {
            errorMessage = error.localizedDescription
            wipeStaged()
        }
        busy = false
    }

    func unlock(password: String) async {
        busy = true
        errorMessage = nil
        let bridge = ffi
        do {
            let (dbPath, kfPath) = try stageFromSecurityScoped()
            let pw = password.isEmpty ? nil : password
            let snap = try await Task.detached(priority: .userInitiated) {
                try bridge.open(dbPath: dbPath, password: pw, keyfilePath: kfPath)
            }.value
            applySnapshot(snap)
            if let keyB64 = snap.composite_key_b64 {
                try? keyStore.saveQuickUnlockKey(keyB64)
                hasQuickUnlock = keyStore.hasQuickUnlockKey()
            }
        } catch {
            errorMessage = error.localizedDescription
            wipeStaged()
        }
        busy = false
    }

    func unlockWithBiometrics() async {
        busy = true
        errorMessage = nil
        let bridge = ffi
        do {
            let keyB64 = try keyStore.loadQuickUnlockKey(reason: "解锁 WirePass")
            let (dbPath, _) = try stageFromSecurityScoped()
            let snap = try await Task.detached(priority: .userInitiated) {
                try bridge.openWithKey(dbPath: dbPath, compositeKeyB64: keyB64)
            }.value
            applySnapshot(snap)
        } catch {
            errorMessage = "生物识别解锁失败，请使用主密码"
            wipeStaged()
        }
        busy = false
    }

    func applySnapshot(_ snap: SessionSnapshot) {
        dbName = snap.db_name
        groups = snap.groups
        entries = snap.entries
        unlocked = true
    }

    func refresh() async {
        let bridge = ffi
        if let snap = try? await Task.detached(priority: .userInitiated, operation: { try bridge.list() }).value {
            applySnapshot(snap)
        }
    }

    func loadDetail(uuid: String) async throws -> KdbxEntrySecret {
        let bridge = ffi
        return try await Task.detached(priority: .userInitiated) {
            try bridge.getEntry(uuid: uuid)
        }.value
    }

    func saveEntry(_ input: MobileEntryInput) async throws -> KdbxEntrySecret {
        let bridge = ffi
        let saved = try await Task.detached(priority: .userInitiated) {
            try bridge.saveEntry(input)
        }.value
        try flushBackToDb()
        await refresh()
        showToast("已保存")
        return saved
    }

    func deleteEntry(uuid: String) async {
        let bridge = ffi
        do {
            try await Task.detached(priority: .userInitiated) {
                try bridge.deleteEntry(uuid: uuid, permanent: false)
            }.value
            try flushBackToDb()
            await refresh()
            showToast("已移入回收站")
        } catch {
            errorMessage = error.localizedDescription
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
            return res.remote_exists ? "连接正常，远端文件已存在" : "连接正常，首次同步将上传"
        } catch {
            return error.localizedDescription
        }
    }

    func saveAndSync(_ config: SyncConfig) async -> String {
        syncConfig = config
        keyStore.saveSyncConfig(config)
        guard unlocked else {
            return "已保存配置"
        }
        return await runSync()
    }

    func runSync() async -> String {
        guard syncConfig.kind != "none" else {
            return "未启用远程同步"
        }
        let json = syncConfig.toTargetJson()
        let etag = UserDefaults.standard.string(forKey: etagKey)
        let bridge = ffi
        do {
            let res = try await Task.detached(priority: .userInitiated) {
                try bridge.sync(targetJson: json, lastEtag: etag)
            }.value
            if let nextEtag = res.etag {
                UserDefaults.standard.set(nextEtag, forKey: etagKey)
            }
            try flushBackToDb()
            await refresh()
            showToast("同步完成")
            return "\(res.action) · 新增 \(res.entries_added) 更新 \(res.entries_updated) 删除 \(res.entries_deleted)"
        } catch {
            return error.localizedDescription
        }
    }

    func lock() {
        unlocked = false
        entries = []
        groups = []
        ffi.lock()
        wipeStaged()
    }

    func handleScenePhase(_ phase: ScenePhase) {
        if phase == .background {
            backgroundedAt = Date()
        } else if phase == .active {
            if unlocked, let since = backgroundedAt, Date().timeIntervalSince(since) > 60 {
                lock()
            }
            backgroundedAt = nil
        }
    }

    func copySensitive(_ value: String, label: String = "已复制") {
        let item: [String: Any] = [UTType.utf8PlainText.identifier: value]
        UIPasteboard.general.setItems(
            [item],
            options: [
                .localOnly: true,
                .expirationDate: Date().addingTimeInterval(20)
            ]
        )
        showToast("\(label)，20 秒后清空")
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
                if store.unlocked {
                    VaultListView(store: store)
                } else {
                    UnlockView(store: store)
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

                if let toast = store.toastMessage {
                    VStack {
                        Spacer()
                        Text(toast)
                            .font(.subheadline.weight(.medium))
                            .padding(.horizontal, 16)
                            .padding(.vertical, 10)
                            .background(.ultraThinMaterial, in: Capsule())
                            .padding(.bottom, 28)
                    }
                    .transition(.opacity)
                }
            }
            .preferredColorScheme(.dark)
            .onChange(of: scenePhase) { _, next in
                store.handleScenePhase(next)
            }
        }
    }
}

struct UnlockView: View {
    @ObservedObject var store: VaultStore
    @State private var pickingDb = false
    @State private var pickingKey = false
    @State private var showingCreate = false
    @State private var showingSync = false
    @State private var masterPassword = ""
    @State private var newDbName = "WirePass"
    @State private var newDbPass = ""
    @State private var newDbConfirm = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    HStack(spacing: 12) {
                        Image(systemName: "lock.shield.fill")
                            .font(.system(size: 32))
                            .foregroundStyle(.blue)
                        Text(store.dbUrl?.lastPathComponent ?? "未选择数据库")
                            .font(.headline)
                            .lineLimit(1)
                    }
                    .padding(.vertical, 4)

                    Button("选择数据库") { pickingDb = true }
                    Button("新建数据库") {
                        newDbName = "WirePass"
                        newDbPass = ""
                        newDbConfirm = ""
                        showingCreate = true
                    }
                }

                Section("密钥文件") {
                    if let key = store.keyUrl {
                        HStack {
                            Text(key.lastPathComponent)
                                .font(.footnote.monospaced())
                                .lineLimit(1)
                            Spacer()
                            Button("清除", role: .destructive) { store.clearKey() }
                        }
                    } else {
                        Button("选择密钥文件") { pickingKey = true }
                    }
                }

                Section {
                    if store.dbUrl != nil && store.hasQuickUnlock {
                        Button {
                            Task { await store.unlockWithBiometrics() }
                        } label: {
                            Label("面容 / 触控 ID 解锁", systemImage: "faceid")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(store.busy)
                    }

                    SecureField("主密码", text: $masterPassword)
                        .submitLabel(.go)
                        .onSubmit { submitUnlock() }

                    Button {
                        submitUnlock()
                    } label: {
                        Text(store.busy ? "正在解锁…" : "解锁")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(store.busy || store.dbUrl == nil || (masterPassword.isEmpty && store.keyUrl == nil))
                }

                if let err = store.errorMessage {
                    Section {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("WirePass")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showingSync = true
                    } label: {
                        Image(systemName: "arrow.triangle.2.circlepath")
                    }
                    .accessibilityLabel("远程同步")
                }
            }
            .fileImporter(isPresented: $pickingDb, allowedContentTypes: [.data], allowsMultipleSelection: false) { res in
                if case .success(let urls) = res, let first = urls.first {
                    store.selectDb(first)
                }
            }
            .fileImporter(isPresented: $pickingKey, allowedContentTypes: [.data], allowsMultipleSelection: false) { res in
                if case .success(let urls) = res, let first = urls.first {
                    store.selectKey(first)
                }
            }
            .sheet(isPresented: $showingCreate) {
                NavigationStack {
                    Form {
                        TextField("数据库名称", text: $newDbName)
                        SecureField("主密码", text: $newDbPass)
                        SecureField("确认主密码", text: $newDbConfirm)
                    }
                    .navigationTitle("新建数据库")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("取消") { showingCreate = false }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("创建") {
                                guard newDbPass.count >= 8 else {
                                    store.errorMessage = "主密码至少 8 位"
                                    return
                                }
                                guard newDbPass == newDbConfirm else {
                                    store.errorMessage = "两次输入不一致"
                                    return
                                }
                                let pw = newDbPass
                                let name = newDbName
                                newDbPass = ""
                                newDbConfirm = ""
                                showingCreate = false
                                Task { await store.createNewDb(name: name, password: pw) }
                            }
                        }
                    }
                }
            }
            .sheet(isPresented: $showingSync) {
                SyncSettingsView(
                    config: $store.syncConfig,
                    isUnlocked: false,
                    onTest: { await store.testSync($0) },
                    onSaveAndSync: { await store.saveAndSync($0) }
                )
            }
        }
    }

    private func submitUnlock() {
        let pw = masterPassword
        masterPassword = ""
        Task { await store.unlock(password: pw) }
    }
}

struct VaultListView: View {
    @ObservedObject var store: VaultStore
    @State private var searchText = ""
    @State private var selectedGroup = ""
    @State private var showingEditor = false
    @State private var showingSync = false

    private var filtered: [KdbxEntrySummary] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return store.entries.filter { item in
            let gOk = selectedGroup.isEmpty || item.group.hasSuffix(selectedGroup)
            let qOk = q.isEmpty
                || item.title.lowercased().contains(q)
                || item.username.lowercased().contains(q)
                || item.url.lowercased().contains(q)
            return gOk && qOk
        }
    }

    var body: some View {
        NavigationStack {
            List {
                if !store.groups.isEmpty {
                    Section {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 8) {
                                groupChip(title: "全部", value: "")
                                ForEach(store.groups) { g in
                                    groupChip(title: g.name, value: g.name)
                                }
                            }
                            .padding(.vertical, 2)
                        }
                        .listRowInsets(EdgeInsets(top: 6, leading: 12, bottom: 6, trailing: 12))
                    }
                }

                if filtered.isEmpty {
                    ContentUnavailableView("暂无条目", systemImage: "key.fill")
                } else {
                    ForEach(filtered) { item in
                        NavigationLink {
                            EntryDetailView(store: store, entryId: item.id, title: item.title)
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(item.title)
                                        .font(.body.weight(.semibold))
                                    Text(item.username.isEmpty ? (item.url.isEmpty ? item.group : item.url) : item.username)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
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
                            }
                        }
                    }
                }
            }
            .searchable(text: $searchText, prompt: "搜索")
            .navigationTitle(store.dbName)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        store.lock()
                    } label: {
                        Image(systemName: "lock.fill")
                    }
                    .accessibilityLabel("锁定")
                }
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        showingSync = true
                    } label: {
                        Image(systemName: "arrow.triangle.2.circlepath")
                    }
                    .accessibilityLabel("同步")

                    Button {
                        showingEditor = true
                    } label: {
                        Image(systemName: "plus")
                    }
                    .accessibilityLabel("新建条目")
                }
            }
            .refreshable {
                if store.syncConfig.kind != "none" {
                    _ = await store.runSync()
                } else {
                    await store.refresh()
                }
            }
            .sheet(isPresented: $showingEditor) {
                EntryEditorView(store: store, existing: nil, defaultGroup: selectedGroup.isEmpty ? "日常网站" : selectedGroup)
            }
            .sheet(isPresented: $showingSync) {
                SyncSettingsView(
                    config: $store.syncConfig,
                    isUnlocked: true,
                    onTest: { await store.testSync($0) },
                    onSaveAndSync: { await store.saveAndSync($0) }
                )
            }
        }
    }

    private func groupChip(title: String, value: String) -> some View {
        let active = selectedGroup == value
        return Button(title) {
            selectedGroup = value
        }
        .font(.caption.weight(.semibold))
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(active ? Color.blue : Color.secondary.opacity(0.2), in: Capsule())
        .foregroundStyle(.white)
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
                        Text(revealPassword ? d.password : "••••••••••••")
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
                }

                if !d.notes.isEmpty {
                    Section("备注") {
                        Text(d.notes)
                    }
                }

                Section {
                    Button("删除条目", role: .destructive) {
                        Task {
                            await store.deleteEntry(uuid: d.id)
                            dismiss()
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
            if detail != nil {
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
                EntryEditorView(store: store, existing: d, defaultGroup: d.group)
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
    let defaultGroup: String

    @Environment(\.dismiss) private var dismiss
    @State private var title = ""
    @State private var group = "日常网站"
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
                TextField("分组", text: $group)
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
                            group: group.isEmpty ? "日常网站" : group,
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
                }
            }
            .onAppear {
                if let e = existing {
                    title = e.title
                    group = e.group.split(separator: "/").last.map(String.init) ?? defaultGroup
                    username = e.username
                    password = e.password
                    url = e.url
                    totpSecret = e.totp_secret ?? ""
                    notes = e.notes
                } else {
                    group = defaultGroup
                }
            }
        }
    }
}
