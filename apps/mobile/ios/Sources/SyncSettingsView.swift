import AVFoundation
import CryptoKit
import LocalAuthentication
import SwiftUI
import UIKit
import UserNotifications

struct SyncSettingsView: View {
    let title: String
    let showNameField: Bool
    let saveLabel: String
    @State private var displayName: String
    @State private var config: SyncConfig
    let onTest: (SyncConfig) async -> String
    let onSave: (String, SyncConfig) async -> String?

    @Environment(\.dismiss) private var dismiss
    @State private var busy = false
    @State private var statusMessage = ""

    private let providers: [(String, String)] = [
        ("webdav", "WebDAV"),
        ("s3", "S3"),
        ("onedrive", "OneDrive"),
        ("google_drive", "Google Drive"),
        ("dropbox", "Dropbox")
    ]

    init(
        title: String = L("远程连接", "Remote Connection"),
        initialName: String = "",
        initialConfig: SyncConfig = SyncConfig(),
        showNameField: Bool = false,
        saveLabel: String = L("保存", "Save"),
        onTest: @escaping (SyncConfig) async -> String,
        onSave: @escaping (String, SyncConfig) async -> String?
    ) {
        self.title = title
        self.showNameField = showNameField
        self.saveLabel = saveLabel
        var normalized = initialConfig
        if normalized.kind == "none" || normalized.kind.isEmpty {
            normalized.kind = "webdav"
        }
        _displayName = State(initialValue: initialName)
        _config = State(initialValue: normalized)
        self.onTest = onTest
        self.onSave = onSave
    }

    var body: some View {
        NavigationStack {
            Form {
                if showNameField {
                    Section {
                        TextField(L("名称", "Name"), text: $displayName)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled(true)
                    }
                }

                Section {
                    Picker(L("协议", "Protocol"), selection: $config.kind) {
                        ForEach(providers, id: \.0) { item in
                            Text(item.1).tag(item.0)
                        }
                    }
                    .pickerStyle(.menu)
                }

                if config.kind == "webdav" {
                    Section("WebDAV") {
                        TextField(L("地址", "URL"), text: $config.url)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
                        TextField(L("用户名", "Username"), text: $config.username)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        SecureField(L("密码", "Password"), text: $config.password)
                        SecureField(L("Bearer 令牌", "Bearer Token"), text: $config.bearer_token)
                        Toggle(L("允许局域网 HTTP", "Allow LAN HTTP"), isOn: $config.allow_insecure_http)
                    }
                }

                if config.kind == "s3" {
                    Section("S3") {
                        TextField("Endpoint", text: $config.endpoint)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
                        TextField("Region", text: $config.region)
                            .textInputAutocapitalization(.never)
                        TextField("Bucket", text: $config.bucket)
                            .textInputAutocapitalization(.never)
                        TextField(L("对象路径", "Object Key"), text: $config.key)
                            .textInputAutocapitalization(.never)
                        TextField("Access Key ID", text: $config.access_key_id)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        SecureField("Secret Access Key", text: $config.secret_access_key)
                        Toggle("Path Style", isOn: $config.path_style)
                        Toggle(L("允许局域网 HTTP", "Allow LAN HTTP"), isOn: $config.allow_insecure_http)
                    }
                }

                if config.kind == "onedrive" || config.kind == "google_drive" || config.kind == "dropbox" {
                    Section(L("连接凭据", "Credentials")) {
                        if config.kind == "google_drive" {
                            TextField(L("文件名", "File Name"), text: $config.file_name)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        } else {
                            TextField(L("远程路径", "Remote Path"), text: $config.remote_path)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }
                        TextField("Client ID", text: $config.client_id)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        SecureField("Access Token", text: $config.access_token)
                        SecureField("Refresh Token", text: $config.refresh_token)
                    }
                }

                Section {
                    Button(L("测试连接", "Test Connection")) {
                        busy = true
                        statusMessage = ""
                        let snapshot = config
                        Task {
                            statusMessage = await onTest(snapshot)
                            busy = false
                        }
                    }
                    .disabled(busy)
                }

                if !statusMessage.isEmpty {
                    Section {
                        Text(statusMessage)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .autocorrectionDisabled(true)
            .disabled(busy)
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("取消", "Cancel")) { dismiss() }
                        .disabled(busy)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(busy ? L("保存中…", "Saving…") : saveLabel) {
                        guard !busy else { return }
                        busy = true
                        statusMessage = ""
                        let name = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
                        let finalName = name.isEmpty ? config.suggestedName : name
                        let snapshot = config
                        Task {
                            if let err = await onSave(finalName, snapshot) {
                                statusMessage = err
                                busy = false
                            } else {
                                busy = false
                                dismiss()
                            }
                        }
                    }
                    .disabled(busy || !isValid)
                }
            }
        }
    }

    private var isValid: Bool {
        switch config.kind {
        case "webdav":
            return !config.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case "s3":
            return !config.endpoint.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                && !config.bucket.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        default:
            return !config.access_token.isEmpty || !config.refresh_token.isEmpty
        }
    }
}

struct LanPendingApprovalItem: Codable, Identifiable {
    let request_id: String
    let version: Int
    let challenge_nonce: String
    let caller: String
    let action: String
    let target: String
    let entry_titles: [String]
    let method: String?
    let path: String?
    var id: String { request_id }
}

private struct LanPairConfig: Codable, Identifiable, Equatable {
    let id: String
    let name: String
    let url: String
    let deviceId: String
    let seedB64: String
}

private struct LanPendingEntry: Identifiable {
    let desktop: LanPairConfig
    let item: LanPendingApprovalItem
    var id: String { "\(desktop.id):\(item.request_id)" }
}

private func normalizeLanBaseUrl(_ raw: String) -> String? {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty {
        return nil
    }
    let withScheme = trimmed.contains("://") ? trimmed : "http://\(trimmed)"
    guard var comps = URLComponents(string: withScheme), let host = comps.host, !host.isEmpty else {
        return nil
    }
    if comps.port == nil {
        comps.port = 47892
    }
    comps.path = ""
    comps.query = nil
    comps.fragment = nil
    guard let built = comps.url?.absoluteString else {
        return nil
    }
    return built.hasSuffix("/") ? String(built.dropLast()) : built
}

private func defaultDesktopLabel(for baseUrl: String) -> String {
    guard let comps = URLComponents(string: baseUrl), let host = comps.host else {
        return baseUrl
    }
    if let port = comps.port, port != 47892 {
        return "\(host):\(port)"
    }
    return host
}

private let lanLegacyStorageKey = "wirepass.lan.approver.v1"
private let lanListStorageKey = "wirepass.lan.approver.v2"

private func loadStoredLanDesktops() -> [LanPairConfig] {
    if let data = UserDefaults.standard.data(forKey: lanListStorageKey),
       let list = try? JSONDecoder().decode([LanPairConfig].self, from: data) {
        return list
    }
    if let legacyData = UserDefaults.standard.data(forKey: lanLegacyStorageKey),
       let obj = try? JSONSerialization.jsonObject(with: legacyData) as? [String: Any],
       let url = obj["url"] as? String,
       let deviceId = obj["deviceId"] as? String,
       let seedB64 = obj["seedB64"] as? String {
        let migrated = [
            LanPairConfig(
                id: deviceId,
                name: defaultDesktopLabel(for: url),
                url: url,
                deviceId: deviceId,
                seedB64: seedB64
            )
        ]
        if let encoded = try? JSONEncoder().encode(migrated) {
            UserDefaults.standard.set(encoded, forKey: lanListStorageKey)
        }
        UserDefaults.standard.removeObject(forKey: lanLegacyStorageKey)
        return migrated
    }
    return []
}

final class ApprovalNotificationMonitor: NSObject, ObservableObject, UNUserNotificationCenterDelegate {
    static let shared = ApprovalNotificationMonitor()

    @Published var pendingCount: Int = 0
    @Published var notificationAuthorized: Bool = false
    @Published var openApprovalsRequested: Bool = false

    private var seenIds: Set<String> = []
    private var pollTask: Task<Void, Never>?
    private var configured = false

    func configure() {
        if !configured {
            configured = true
            UNUserNotificationCenter.current().delegate = self
        }
        refreshAuthStatus()
        startPolling()
    }

    func refreshAuthStatus() {
        UNUserNotificationCenter.current().getNotificationSettings { settings in
            let ok = settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional
            DispatchQueue.main.async {
                self.notificationAuthorized = ok
            }
        }
    }

    func requestPermission() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { granted, _ in
            DispatchQueue.main.async {
                self.notificationAuthorized = granted
            }
        }
    }

    func startPolling() {
        pollTask?.cancel()
        pollTask = Task {
            while !Task.isCancelled {
                await pollOnce()
                try? await Task.sleep(nanoseconds: 3_000_000_000)
            }
        }
    }

    private func pollOnce() async {
        let desktops = loadStoredLanDesktops()
        if desktops.isEmpty {
            await MainActor.run {
                self.pendingCount = 0
            }
            return
        }
        let conf = URLSessionConfiguration.ephemeral
        conf.timeoutIntervalForRequest = 3
        conf.timeoutIntervalForResource = 5
        let session = URLSession(configuration: conf)
        var total = 0
        var activeIds: Set<String> = []

        for cfg in desktops {
            guard let seed = Data(base64Encoded: cfg.seedB64),
                  let priv = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed),
                  let reqUrl = URL(string: "\(cfg.url)/lan/v1/pending") else {
                continue
            }
            let ts = Int64(Date().timeIntervalSince1970)
            let msg = "GET\n/lan/v1/pending\n\(ts)"
            guard let sig = try? priv.signature(for: Data(msg.utf8)) else {
                continue
            }
            var req = URLRequest(url: reqUrl)
            req.httpMethod = "GET"
            req.setValue(cfg.deviceId, forHTTPHeaderField: "X-WP-Device")
            req.setValue(String(ts), forHTTPHeaderField: "X-WP-Timestamp")
            req.setValue(sig.base64EncodedString(), forHTTPHeaderField: "X-WP-Signature")
            do {
                let (respData, resp) = try await session.data(for: req)
                guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
                    continue
                }
                let items = (try? JSONDecoder().decode([LanPendingApprovalItem].self, from: respData)) ?? []
                total += items.count
                for item in items {
                    let key = "\(cfg.id):\(item.request_id)"
                    activeIds.insert(key)
                    if !seenIds.contains(key) {
                        seenIds.insert(key)
                        scheduleLocalNotification(desktop: cfg.name, item: item, id: key)
                    }
                }
            } catch {
                continue
            }
        }
        seenIds = seenIds.intersection(activeIds)
        await MainActor.run {
            self.pendingCount = total
        }
    }

    private func scheduleLocalNotification(desktop: String, item: LanPendingApprovalItem, id: String) {
        let content = UNMutableNotificationContent()
        content.title = L("WirePass 授权申请", "WirePass Approval Request")
        let titles = item.entry_titles.joined(separator: ", ")
        content.body = "\(desktop) · \(item.caller) · \(titles.isEmpty ? item.action : titles)"
        content.sound = .default
        content.userInfo = ["open_approvals": true]
        let req = UNNotificationRequest(identifier: "wp-approval-\(id)", content: content, trigger: nil)
        UNUserNotificationCenter.current().add(req, withCompletionHandler: nil)
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound, .list])
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        DispatchQueue.main.async {
            self.openApprovalsRequested = true
        }
        completionHandler()
    }
}

struct LanApproverSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var monitor = ApprovalNotificationMonitor.shared
    @State private var hostInput = ""
    @State private var pairCodeInput = ""
    @State private var desktopNameInput = ""
    @State private var pairedDesktops: [LanPairConfig] = []
    @State private var pendingEntries: [LanPendingEntry] = []
    @State private var reachableDesktopIds: Set<String> = []
    @State private var statusText = ""
    @State private var busy = false
    @State private var showAddForm = false
    @State private var showingQrScanner = false

    private let legacyStorageKey = lanLegacyStorageKey
    private let listStorageKey = lanListStorageKey

    var body: some View {
        NavigationStack {
            List {
                if !monitor.notificationAuthorized {
                    Section {
                        Button {
                            monitor.requestPermission()
                        } label: {
                            Label(L("开启审批通知提醒", "Enable Approval Notifications"), systemImage: "bell.badge")
                        }
                    }
                }

                if !pairedDesktops.isEmpty {
                    Section(L("待审批请求", "Pending Approvals")) {
                        if pendingEntries.isEmpty {
                            Text(L("当前无待审批申请", "No pending requests"))
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(pendingEntries) { entry in
                                VStack(alignment: .leading, spacing: 8) {
                                    Text("\(entry.desktop.name) · \(entry.item.caller)")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                    Text(entry.item.entry_titles.joined(separator: ", "))
                                        .font(.subheadline.weight(.semibold))
                                    Text("\(entry.item.method ?? "") \(entry.item.target)".trimmingCharacters(in: .whitespaces))
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                    HStack(spacing: 8) {
                                        Button(L("批准一次", "Approve Once")) {
                                            Task { await decideWithBiometrics(entry.desktop, item: entry.item, decision: "approve_once") }
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .controlSize(.small)
                                        Button(L("租约 3 次", "Lease x3")) {
                                            Task { await decideWithBiometrics(entry.desktop, item: entry.item, decision: "approve_lease") }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                        Button(L("拒绝", "Deny"), role: .destructive) {
                                            Task { await decideWithBiometrics(entry.desktop, item: entry.item, decision: "deny") }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                    }
                                    .disabled(busy)
                                }
                                .padding(.vertical, 4)
                            }
                        }
                        Button(L("刷新全部桌面端", "Refresh All Desktops")) {
                            Task { await pollAllDesktops() }
                        }
                        .disabled(busy)
                    }

                    Section(L("已配对桌面端 (\(pairedDesktops.count))", "Paired Desktops (\(pairedDesktops.count))")) {
                        ForEach(pairedDesktops) { cfg in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Circle()
                                            .fill(reachableDesktopIds.contains(cfg.id) ? Color.green : Color.secondary)
                                            .frame(width: 8, height: 8)
                                        Text(cfg.name)
                                            .font(.subheadline.weight(.medium))
                                    }
                                    Text(cfg.url)
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button(L("解绑", "Unpair"), role: .destructive) {
                                    removeDesktop(cfg)
                                }
                                .buttonStyle(.borderless)
                                .font(.caption)
                            }
                        }
                        Button {
                            showingQrScanner = true
                        } label: {
                            Label(L("扫码添加桌面端", "Scan QR to Add Desktop"), systemImage: "qrcode.viewfinder")
                        }
                        .disabled(busy)
                        Button(showAddForm ? L("收起手动输入", "Hide Manual Entry") : L("手动输入地址配对", "Pair by Address")) {
                            showAddForm.toggle()
                        }
                    }
                }

                if pairedDesktops.isEmpty || showAddForm {
                    Section(L("配对桌面端", "Pair Desktop")) {
                        Button {
                            showingQrScanner = true
                        } label: {
                            Label(L("扫码配对", "Scan QR Code"), systemImage: "qrcode.viewfinder")
                        }
                        .disabled(busy)
                        TextField(
                            L("桌面地址（IP 或 IP:端口，或粘贴配对串）", "Address (IP, IP:port, or paste payload)"),
                            text: $hostInput,
                            axis: .vertical
                        )
                        .lineLimit(1...4)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        if !hostInput.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{") {
                            TextField(L("6 位配对码", "6-digit pair code"), text: $pairCodeInput)
                                .keyboardType(.numberPad)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled(true)
                            TextField(L("设备备注（可选，如 办公室 Mac）", "Desktop label (optional)"), text: $desktopNameInput)
                                .autocorrectionDisabled(true)
                        }
                        Button(L("立即配对", "Pair Now")) {
                            Task { await pairDesktop() }
                        }
                        .disabled(busy || !canSubmitPair)
                    }
                }

                if !statusText.isEmpty {
                    Section {
                        Text(statusText)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .navigationTitle(L("授权审批", "Approvals"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("关闭", "Close")) { dismiss() }
                }
            }
            .onAppear {
                monitor.configure()
                monitor.requestPermission()
                loadDesktops()
                if !pairedDesktops.isEmpty {
                    Task { await pollAllDesktops() }
                }
            }
            .sheet(isPresented: $showingQrScanner) {
                QrScannerSheet(
                    onScanned: { code in
                        showingQrScanner = false
                        hostInput = code
                        pairCodeInput = ""
                        Task { await pairDesktop() }
                    },
                    onCancel: {
                        showingQrScanner = false
                    }
                )
            }
        }
    }

    private var canSubmitPair: Bool {
        let host = hostInput.trimmingCharacters(in: .whitespacesAndNewlines)
        if host.isEmpty {
            return false
        }
        if host.hasPrefix("{") {
            return true
        }
        return !pairCodeInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private func loadDesktops() {
        if let data = UserDefaults.standard.data(forKey: listStorageKey),
           let list = try? JSONDecoder().decode([LanPairConfig].self, from: data) {
            pairedDesktops = list
            return
        }
        if let legacyData = UserDefaults.standard.data(forKey: legacyStorageKey),
           let obj = try? JSONSerialization.jsonObject(with: legacyData) as? [String: Any],
           let url = obj["url"] as? String,
           let deviceId = obj["deviceId"] as? String,
           let seedB64 = obj["seedB64"] as? String {
            let migrated = LanPairConfig(
                id: deviceId,
                name: defaultDesktopLabel(for: url),
                url: url,
                deviceId: deviceId,
                seedB64: seedB64
            )
            pairedDesktops = [migrated]
            persistDesktops()
        }
    }

    private func persistDesktops() {
        if let encoded = try? JSONEncoder().encode(pairedDesktops) {
            UserDefaults.standard.set(encoded, forKey: listStorageKey)
        }
        UserDefaults.standard.removeObject(forKey: legacyStorageKey)
    }

    private func removeDesktop(_ cfg: LanPairConfig) {
        pairedDesktops.removeAll { $0.id == cfg.id }
        pendingEntries.removeAll { $0.desktop.id == cfg.id }
        reachableDesktopIds.remove(cfg.id)
        persistDesktops()
    }

    private func lanSession() -> URLSession {
        let conf = URLSessionConfiguration.ephemeral
        conf.timeoutIntervalForRequest = 4
        conf.timeoutIntervalForResource = 6
        return URLSession(configuration: conf)
    }

    private func pairDesktop() async {
        busy = true
        defer { busy = false }
        let rawHost = hostInput.trimmingCharacters(in: .whitespacesAndNewlines)
        var candidateUrls: [String] = []
        var pairId: String? = nil
        var pairCode = pairCodeInput.trimmingCharacters(in: .whitespacesAndNewlines)

        if rawHost.hasPrefix("{") {
            guard let data = rawHost.data(using: .utf8),
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let parsedCode = json["pair_code"] as? String,
                  let urls = json["urls"] as? [String] else {
                statusText = L("配对串格式无效", "Invalid pairing payload")
                return
            }
            pairId = json["pair_id"] as? String
            pairCode = parsedCode.trimmingCharacters(in: .whitespacesAndNewlines)
            candidateUrls = urls.compactMap { normalizeLanBaseUrl($0) }
        } else {
            guard let normalized = normalizeLanBaseUrl(rawHost) else {
                statusText = L("请输入有效地址（如 192.168.1.10 或 IP:端口）", "Enter a valid IP or IP:port")
                return
            }
            candidateUrls = [normalized]
        }

        if candidateUrls.isEmpty || pairCode.isEmpty {
            statusText = L("请填写桌面地址和 6 位配对码", "Enter desktop address and 6-digit pair code")
            return
        }

        let priv = Curve25519.Signing.PrivateKey()
        let pubB64 = priv.publicKey.rawRepresentation.base64EncodedString()
        let seedB64 = priv.rawRepresentation.base64EncodedString()
        let deviceName = UIDevice.current.name
        let session = lanSession()
        var lastError = L("无法连接桌面端，请确认地址、端口并已点击「配对手机」", "Unable to reach desktop")

        for baseUrl in candidateUrls {
            guard let reqUrl = URL(string: "\(baseUrl)/lan/v1/pair/complete") else { continue }
            var req = URLRequest(url: reqUrl)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            var body: [String: Any] = [
                "pair_code": pairCode,
                "device_name": deviceName,
                "device_pub_key_b64": pubB64
            ]
            if let pairId, !pairId.isEmpty {
                body["pair_id"] = pairId
            }
            req.httpBody = try? JSONSerialization.data(withJSONObject: body)
            do {
                let (respData, resp) = try await session.data(for: req)
                guard let http = resp as? HTTPURLResponse else { continue }
                if http.statusCode == 200,
                   let obj = try? JSONSerialization.jsonObject(with: respData) as? [String: Any],
                   let deviceId = obj["device_id"] as? String {
                    let trimmedLabel = desktopNameInput.trimmingCharacters(in: .whitespacesAndNewlines)
                    let label = trimmedLabel.isEmpty ? defaultDesktopLabel(for: baseUrl) : trimmedLabel
                    let cfg = LanPairConfig(
                        id: deviceId,
                        name: label,
                        url: baseUrl,
                        deviceId: deviceId,
                        seedB64: seedB64
                    )
                    pairedDesktops.removeAll { $0.url == baseUrl }
                    pairedDesktops.append(cfg)
                    persistDesktops()
                    monitor.requestPermission()
                    monitor.startPolling()
                    hostInput = ""
                    pairCodeInput = ""
                    desktopNameInput = ""
                    showAddForm = false
                    statusText = L("配对成功：\(label)", "Paired: \(label)")
                    await pollAllDesktops()
                    return
                }
                if let errObj = try? JSONSerialization.jsonObject(with: respData) as? [String: Any],
                   let errMsg = errObj["error"] as? String {
                    lastError = errMsg
                } else {
                    lastError = "HTTP \(http.statusCode)"
                }
            } catch {
                lastError = error.localizedDescription
            }
        }
        statusText = lastError
    }

    private func pollAllDesktops() async {
        busy = true
        defer { busy = false }
        let desktops = pairedDesktops
        if desktops.isEmpty {
            pendingEntries = []
            reachableDesktopIds = []
            return
        }
        let session = lanSession()
        var collected: [LanPendingEntry] = []
        var reachable: Set<String> = []
        var offlineCount = 0

        for cfg in desktops {
            guard let seed = Data(base64Encoded: cfg.seedB64),
                  let priv = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed),
                  let reqUrl = URL(string: "\(cfg.url)/lan/v1/pending") else {
                offlineCount += 1
                continue
            }
            let ts = Int64(Date().timeIntervalSince1970)
            let msg = "GET\n/lan/v1/pending\n\(ts)"
            guard let sig = try? priv.signature(for: Data(msg.utf8)) else {
                offlineCount += 1
                continue
            }
            var req = URLRequest(url: reqUrl)
            req.httpMethod = "GET"
            req.setValue(cfg.deviceId, forHTTPHeaderField: "X-WP-Device")
            req.setValue(String(ts), forHTTPHeaderField: "X-WP-Timestamp")
            req.setValue(sig.base64EncodedString(), forHTTPHeaderField: "X-WP-Signature")
            do {
                let (respData, resp) = try await session.data(for: req)
                if let http = resp as? HTTPURLResponse, http.statusCode == 200 {
                    reachable.insert(cfg.id)
                    let items = (try? JSONDecoder().decode([LanPendingApprovalItem].self, from: respData)) ?? []
                    for item in items {
                        collected.append(LanPendingEntry(desktop: cfg, item: item))
                    }
                } else {
                    offlineCount += 1
                }
            } catch {
                offlineCount += 1
            }
        }

        pendingEntries = collected
        reachableDesktopIds = reachable
        if reachable.isEmpty {
            statusText = L("当前未连上任何已配对桌面端", "No paired desktops reachable")
        } else if offlineCount > 0 {
            statusText = L("已连接 \(reachable.count)/\(desktops.count) 台桌面端", "Connected \(reachable.count)/\(desktops.count) desktops")
        } else {
            statusText = collected.isEmpty ? L("已同步 \(reachable.count) 台桌面端", "Synced \(reachable.count) desktop(s)") : ""
        }
    }

    private func decideWithBiometrics(_ cfg: LanPairConfig, item: LanPendingApprovalItem, decision: String) async {
        if decision != "deny" {
            let ctx = LAContext()
            var authErr: NSError?
            if ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authErr) {
                let ok = (try? await ctx.evaluatePolicy(
                    .deviceOwnerAuthentication,
                    localizedReason: L("确认 WirePass AI 授权请求", "Confirm WirePass AI approval")
                )) ?? false
                if !ok {
                    statusText = L("生物识别验证已取消", "Biometric confirmation cancelled")
                    return
                }
            }
        }
        busy = true
        defer { busy = false }
        guard let seed = Data(base64Encoded: cfg.seedB64),
              let priv = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed),
              let reqUrl = URL(string: "\(cfg.url)/lan/v1/approvals/\(item.request_id)/decide") else {
            return
        }
        let ttl: Int? = decision == "approve_lease" ? 300 : nil
        let maxUses: Int? = decision == "approve_lease" ? 3 : nil
        let methods: [String]? = decision == "approve_lease" ? (item.method.map { [$0] }) : nil
        let paths: [String]? = decision == "approve_lease" ? (item.path.map { [$0] }) : nil
        let ttlStr: String = ttl.map(String.init) ?? ""
        let maxUsesStr: String = maxUses.map(String.init) ?? ""
        let methodsStr: String = methods?.joined(separator: ",") ?? ""
        let pathsStr: String = paths?.joined(separator: ",") ?? ""
        let canonParts: [String] = [
            "decide",
            item.request_id,
            String(item.version),
            item.challenge_nonce,
            decision,
            ttlStr,
            maxUsesStr,
            methodsStr,
            pathsStr
        ]
        let canon = canonParts.joined(separator: "\n")
        guard let sig = try? priv.signature(for: Data(canon.utf8)) else {
            return
        }
        var payloadObj: [String: Any] = [
            "request_id": item.request_id,
            "version": item.version,
            "challenge_nonce": item.challenge_nonce,
            "decision": decision
        ]
        if let ttl { payloadObj["ttl_secs"] = ttl }
        if let maxUses { payloadObj["max_uses"] = maxUses }
        if let methods { payloadObj["allowed_methods"] = methods }
        if let paths { payloadObj["allowed_path_prefixes"] = paths }
        let body: [String: Any] = [
            "device_id": cfg.deviceId,
            "signature_b64": sig.base64EncodedString(),
            "payload": payloadObj
        ]
        var req = URLRequest(url: reqUrl)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        do {
            let (_, resp) = try await lanSession().data(for: req)
            if let http = resp as? HTTPURLResponse, http.statusCode == 200 {
                statusText = decision == "deny" ? L("已拒绝", "Denied") : L("已批准", "Approved")
                await pollAllDesktops()
            } else {
                statusText = L("提交决定失败", "Failed to submit decision")
            }
        } catch {
            statusText = error.localizedDescription
        }
    }
}

private struct QrScannerSheet: View {
    let onScanned: (String) -> Void
    let onCancel: () -> Void
    @State private var errorMsg = ""

    var body: some View {
        NavigationStack {
            ZStack {
                QrCameraPreviewView(
                    onScanned: onScanned,
                    onError: { msg in errorMsg = msg }
                )
                .ignoresSafeArea(edges: .bottom)

                if !errorMsg.isEmpty {
                    VStack(spacing: 12) {
                        Text(errorMsg)
                            .multilineTextAlignment(.center)
                            .padding()
                            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 12))
                    }
                    .padding()
                }
            }
            .navigationTitle(L("扫码配对", "Scan QR Code"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("取消", "Cancel")) { onCancel() }
                }
            }
        }
    }
}

private struct QrCameraPreviewView: UIViewControllerRepresentable {
    let onScanned: (String) -> Void
    let onError: (String) -> Void

    func makeUIViewController(context: Context) -> QrScannerViewController {
        let vc = QrScannerViewController()
        vc.onScanned = onScanned
        vc.onError = onError
        return vc
    }

    func updateUIViewController(_ uiViewController: QrScannerViewController, context: Context) {}
}

private final class QrScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onScanned: ((String) -> Void)?
    var onError: ((String) -> Void)?

    private let session = AVCaptureSession()
    private let sessionQueue = DispatchQueue(label: "wirepass.qr.scanner")
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var didEmit = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        checkPermissionAndStart()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        stopSession()
    }

    private func checkPermissionAndStart() {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            configureAndStartSession()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                DispatchQueue.main.async {
                    if granted {
                        self?.configureAndStartSession()
                    } else {
                        self?.onError?(L("请在系统设置中允许 WirePass 访问相机", "Allow camera access in Settings"))
                    }
                }
            }
        default:
            onError?(L("请在系统设置中允许 WirePass 访问相机", "Allow camera access in Settings"))
        }
    }

    private func configureAndStartSession() {
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.addSublayer(layer)
        previewLayer = layer

        sessionQueue.async { [weak self] in
            guard let self else { return }
            self.session.beginConfiguration()
            guard let device = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: device),
                  self.session.canAddInput(input) else {
                self.session.commitConfiguration()
                DispatchQueue.main.async {
                    self.onError?(L("当前设备无法打开相机", "Camera unavailable on this device"))
                }
                return
            }
            self.session.addInput(input)
            let output = AVCaptureMetadataOutput()
            if self.session.canAddOutput(output) {
                self.session.addOutput(output)
                output.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
                output.metadataObjectTypes = [.qr]
            }
            self.session.commitConfiguration()
            self.session.startRunning()
        }
    }

    private func stopSession() {
        sessionQueue.async { [weak self] in
            guard let self else { return }
            if self.session.isRunning {
                self.session.stopRunning()
            }
        }
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard !didEmit else { return }
        guard let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              obj.type == .qr,
              let text = obj.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines),
              !text.isEmpty else {
            return
        }
        didEmit = true
        stopSession()
        onScanned?(text)
    }
}
