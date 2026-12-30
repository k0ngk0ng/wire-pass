import AuthenticationServices
import LocalAuthentication
import SwiftUI
import UIKit

final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let model = AutoFillViewModel()
    private var hostController: UIHostingController<AutoFillRootView>?

    override func viewDidLoad() {
        super.viewDidLoad()
        let rootView = AutoFillRootView(
            model: model,
            onComplete: { [weak self] username, password, totp in
                self?.finishWithCredential(username: username, password: password, totp: totp)
            },
            onCancel: { [weak self] in
                self?.cancelRequest()
            }
        )
        let hosting = UIHostingController(rootView: rootView)
        addChild(hosting)
        hosting.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(hosting.view)
        NSLayoutConstraint.activate([
            hosting.view.topAnchor.constraint(equalTo: view.topAnchor),
            hosting.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            hosting.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            hosting.view.trailingAnchor.constraint(equalTo: view.trailingAnchor)
        ])
        hosting.didMove(toParent: self)
        hostController = hosting
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let domains = serviceIdentifiers.map { $0.identifier }
        Task { @MainActor in
            model.configure(serviceDomains: domains, directRecordIdentifier: nil)
        }
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        extensionContext.cancelRequest(
            withError: NSError(
                domain: ASExtensionErrorDomain,
                code: ASExtensionError.userInteractionRequired.rawValue
            )
        )
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        let domain = credentialIdentity.serviceIdentifier.identifier
        let recordId = credentialIdentity.recordIdentifier
        Task { @MainActor in
            model.configure(serviceDomains: [domain], directRecordIdentifier: recordId)
        }
    }

    private func finishWithCredential(username: String, password: String, totp: String?) {
        if let totp, !totp.isEmpty {
            UIPasteboard.general.setItems(
                [[UIPasteboard.typeAutomatic: totp]],
                options: [
                    .expirationDate: Date().addingTimeInterval(60),
                    .localOnly: true
                ]
            )
        }
        model.lockSession()
        let credential = ASPasswordCredential(user: username, password: password)
        extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
    }

    private func cancelRequest() {
        model.lockSession()
        extensionContext.cancelRequest(
            withError: NSError(
                domain: ASExtensionErrorDomain,
                code: ASExtensionError.userCanceled.rawValue
            )
        )
    }
}

@MainActor
final class AutoFillViewModel: ObservableObject {
    @Published var databases: [SavedDatabase] = []
    @Published var selectedDatabaseId: String?
    @Published var serviceDomains: [String] = []
    @Published var directRecordIdentifier: String?
    @Published var isUnlocked = false
    @Published var isBusy = false
    @Published var errorMessage: String?
    @Published var passwordInput = ""
    @Published var searchQuery = ""
    @Published var matches: [AutoFillMatchEntry] = []
    @Published var allEntries: [KdbxEntrySummary] = []

    let ffi = WirePassFfiBridge()
    private let keyStore = SecureEnclaveKeyStore()
    private var autoPromptedBiometric = false

    var selectedDatabase: SavedDatabase? {
        databases.first(where: { $0.id == selectedDatabaseId }) ?? databases.first
    }

    var primaryDomain: String {
        serviceDomains.first ?? ""
    }

    var canUseBiometrics: Bool {
        guard let db = selectedDatabase else { return false }
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {
            return false
        }
        return keyStore.hasQuickUnlockKey(databaseId: db.id)
    }

    func configure(serviceDomains: [String], directRecordIdentifier: String?) {
        self.serviceDomains = serviceDomains
        self.directRecordIdentifier = directRecordIdentifier
        self.databases = SharedVaultContainer.loadSavedDatabases()

        if let recordId = directRecordIdentifier,
           let dbId = recordId.split(separator: "|", maxSplits: 1).first.map(String.init),
           databases.contains(where: { $0.id == dbId }) {
            self.selectedDatabaseId = dbId
        } else {
            self.selectedDatabaseId = databases.first?.id
        }

        self.errorMessage = nil
        self.isUnlocked = false
        self.autoPromptedBiometric = false

        if canUseBiometrics {
            autoPromptedBiometric = true
            Task { await unlockWithBiometrics() }
        }
    }

    func unlockWithPassword() async {
        guard let db = selectedDatabase else { return }
        let dbUrl = SharedVaultContainer.autofillDbUrl(for: db.id)
        guard FileManager.default.fileExists(atPath: dbUrl.path) else {
            errorMessage = L("请先在 WirePass 主应用中打开一次此数据库", "Open this database once in WirePass first")
            return
        }
        let kfUrl = SharedVaultContainer.autofillKeyfileUrl(for: db.id)
        let kfPath = FileManager.default.fileExists(atPath: kfUrl.path) ? kfUrl.path : nil
        let pw = passwordInput.isEmpty ? nil : passwordInput
        let bridge = ffi
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let snap = try await Task.detached(priority: .userInitiated) {
                let s = try bridge.open(dbPath: dbUrl.path, password: pw, keyfilePath: kfPath)
                bridge.setReadOnly(true)
                return s
            }.value
            passwordInput = ""
            await loadMatchesAfterUnlock(entries: snap.entries)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func unlockWithBiometrics() async {
        guard let db = selectedDatabase else { return }
        let dbUrl = SharedVaultContainer.autofillDbUrl(for: db.id)
        guard FileManager.default.fileExists(atPath: dbUrl.path) else {
            errorMessage = L("请先在 WirePass 主应用中打开一次此数据库", "Open this database once in WirePass first")
            return
        }
        let store = keyStore
        let dbId = db.id
        let bridge = ffi
        let reason = L("解锁 \(db.name) 以自动填充", "Unlock \(db.name) to autofill")
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let keyB64 = try await Task.detached(priority: .userInitiated) {
                try store.loadQuickUnlockKey(databaseId: dbId, reason: reason)
            }.value
            let snap = try await Task.detached(priority: .userInitiated) {
                let s = try bridge.openWithKey(dbPath: dbUrl.path, compositeKeyB64: keyB64)
                bridge.setReadOnly(true)
                return s
            }.value
            await loadMatchesAfterUnlock(entries: snap.entries)
        } catch {
            errorMessage = L("请使用主密码解锁", "Use master password to unlock")
        }
    }

    private func loadMatchesAfterUnlock(entries: [KdbxEntrySummary]) async {
        let bridge = ffi
        let domains = serviceDomains
        let found = await Task.detached(priority: .userInitiated) { () -> [AutoFillMatchEntry] in
            var seen = Set<String>()
            var out: [AutoFillMatchEntry] = []
            for domain in domains {
                if let items = try? bridge.findByOrigin(domain) {
                    for item in items where !seen.contains(item.id) {
                        seen.insert(item.id)
                        out.append(item)
                    }
                }
            }
            return out
        }.value
        allEntries = entries
        matches = found
        isUnlocked = true
    }

    func loadSecret(entryId: String) async throws -> KdbxEntrySecret {
        let bridge = ffi
        return try await Task.detached(priority: .userInitiated) {
            try bridge.getEntry(uuid: entryId)
        }.value
    }

    func directEntryIdIfPresent() -> String? {
        guard let recordId = directRecordIdentifier else { return nil }
        let parts = recordId.split(separator: "|", maxSplits: 1)
        return parts.count == 2 ? String(parts[1]) : nil
    }

    func lockSession() {
        ffi.lock()
        isUnlocked = false
    }
}

struct AutoFillRootView: View {
    @ObservedObject var model: AutoFillViewModel
    let onComplete: (String, String, String?) -> Void
    let onCancel: () -> Void

    private var filteredAll: [KdbxEntrySummary] {
        let q = model.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let matchedIds = Set(model.matches.map(\.id))
        let base = q.isEmpty
            ? model.allEntries.filter { !matchedIds.contains($0.id) }
            : model.allEntries.filter {
                $0.title.lowercased().contains(q)
                    || $0.username.lowercased().contains(q)
                    || $0.allUrls.contains(where: { $0.lowercased().contains(q) })
                    || $0.group.lowercased().contains(q)
            }
        return Array(base.prefix(80))
    }

    var body: some View {
        NavigationStack {
            Group {
                if !model.isUnlocked {
                    unlockBody
                } else {
                    pickerBody
                }
            }
            .navigationTitle(model.primaryDomain.isEmpty ? "WirePass" : model.primaryDomain)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("取消", "Cancel")) { onCancel() }
                }
            }
        }
        .preferredColorScheme(.dark)
        .autocorrectionDisabled(true)
        .onChange(of: model.isUnlocked) { _, unlocked in
            if unlocked, let directId = model.directEntryIdIfPresent() {
                Task {
                    if let secret = try? await model.loadSecret(entryId: directId) {
                        onComplete(secret.username, secret.password, secret.totp)
                    }
                }
            }
        }
    }

    private var unlockBody: some View {
        Form {
            if model.databases.isEmpty {
                Section {
                    Text(L("请先在 WirePass 主应用中添加并打开数据库。", "Add and open a database in the WirePass app first."))
                        .foregroundStyle(.secondary)
                }
            } else {
                if model.databases.count > 1 {
                    Section(L("选择数据库", "Database")) {
                        Picker(L("数据库", "Database"), selection: $model.selectedDatabaseId) {
                            ForEach(model.databases) { db in
                                Text(db.name).tag(Optional(db.id))
                            }
                        }
                        .pickerStyle(.menu)
                    }
                }

                Section {
                    if model.canUseBiometrics {
                        Button {
                            Task { await model.unlockWithBiometrics() }
                        } label: {
                            Label(L("使用面容 / 触控 ID 解锁", "Unlock with Face ID / Touch ID"), systemImage: "faceid")
                                .frame(maxWidth: .infinity)
                        }
                        .disabled(model.isBusy)
                    }

                    SecureField(L("输入主密码", "Enter Master Password"), text: $model.passwordInput)
                        .submitLabel(.go)
                        .onSubmit {
                            Task { await model.unlockWithPassword() }
                        }

                    Button {
                        Task { await model.unlockWithPassword() }
                    } label: {
                        HStack {
                            Spacer()
                            if model.isBusy {
                                ProgressView()
                            } else {
                                Text(L("解锁", "Unlock"))
                                    .fontWeight(.semibold)
                            }
                            Spacer()
                        }
                    }
                    .disabled(model.isBusy)
                }

                if let err = model.errorMessage {
                    Section {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
            }
        }
    }

    private var pickerBody: some View {
        List {
            if model.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !model.matches.isEmpty {
                Section(L("推荐匹配", "Recommended")) {
                    ForEach(model.matches) { item in
                        Button {
                            onComplete(item.username, item.password, item.totp)
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(item.title)
                                        .font(.body.weight(.semibold))
                                        .foregroundStyle(.primary)
                                    if !item.username.isEmpty {
                                        Text(item.username)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                Spacer()
                                if item.has_totp == true {
                                    Text("2FA")
                                        .font(.caption2.weight(.bold))
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.blue.opacity(0.2), in: Capsule())
                                        .foregroundStyle(.blue)
                                }
                            }
                        }
                    }
                }
            }

            Section(model.searchQuery.isEmpty ? L("全部条目", "All Entries") : L("搜索结果", "Results")) {
                if filteredAll.isEmpty && model.matches.isEmpty {
                    Text(L("未找到匹配条目", "No matching entries"))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(filteredAll) { entry in
                        Button {
                            Task {
                                if let secret = try? await model.loadSecret(entryId: entry.id) {
                                    onComplete(secret.username, secret.password, secret.totp)
                                }
                            }
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(entry.title)
                                        .font(.body.weight(.semibold))
                                        .foregroundStyle(.primary)
                                    if !entry.username.isEmpty {
                                        Text(entry.username)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                Spacer()
                                if entry.has_totp {
                                    Text("2FA")
                                        .font(.caption2.weight(.bold))
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.blue.opacity(0.2), in: Capsule())
                                        .foregroundStyle(.blue)
                                }
                            }
                        }
                    }
                }
            }
        }
        .searchable(text: $model.searchQuery, prompt: L("搜索账号或网站", "Search logins or sites"))
    }
}
