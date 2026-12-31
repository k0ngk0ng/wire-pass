import CryptoKit
import LocalAuthentication
import SwiftUI
import UIKit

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

private struct LanPairConfig: Codable {
    let url: String
    let deviceId: String
    let seedB64: String
}

struct LanApproverSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var pairPayloadText = ""
    @State private var savedConfig: LanPairConfig?
    @State private var pending: [LanPendingApprovalItem] = []
    @State private var statusText = ""
    @State private var busy = false

    private let storageKey = "wirepass.lan.approver.v1"

    var body: some View {
        NavigationStack {
            List {
                if let cfg = savedConfig {
                    Section(L("已配对桌面端", "Paired Desktop")) {
                        Text(cfg.url)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                        Button(L("刷新待审批", "Refresh Pending")) {
                            Task { await pollPending(cfg) }
                        }
                        .disabled(busy)
                        Button(L("取消配对", "Unpair"), role: .destructive) {
                            UserDefaults.standard.removeObject(forKey: storageKey)
                            savedConfig = nil
                            pending = []
                            statusText = ""
                        }
                    }

                    Section(L("待审批请求", "Pending Approvals")) {
                        if pending.isEmpty {
                            Text(L("当前无待审批申请", "No pending requests"))
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(pending) { item in
                                VStack(alignment: .leading, spacing: 8) {
                                    Text("\(item.caller) · \(item.entry_titles.joined(separator: ", "))")
                                        .font(.subheadline.weight(.semibold))
                                    Text("\(item.method ?? "") \(item.target)".trimmingCharacters(in: .whitespaces))
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                    HStack(spacing: 8) {
                                        Button(L("批准一次", "Approve Once")) {
                                            Task { await decideWithBiometrics(cfg, item: item, decision: "approve_once") }
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .controlSize(.small)
                                        Button(L("租约 3 次", "Lease x3")) {
                                            Task { await decideWithBiometrics(cfg, item: item, decision: "approve_lease") }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                        Button(L("拒绝", "Deny"), role: .destructive) {
                                            Task { await decideWithBiometrics(cfg, item: item, decision: "deny") }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                    }
                                    .disabled(busy)
                                }
                                .padding(.vertical, 4)
                            }
                        }
                    }
                } else {
                    Section(L("配对局域网桌面端", "Pair LAN Desktop")) {
                        TextField(L("粘贴桌面端配对串", "Paste desktop pairing payload"), text: $pairPayloadText, axis: .vertical)
                            .lineLimit(3...6)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled(true)
                        Button(L("立即配对", "Pair Now")) {
                            Task { await pairFromPayload() }
                        }
                        .disabled(busy || pairPayloadText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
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
            .navigationTitle(L("局域网审批", "LAN Approver"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("关闭", "Close")) { dismiss() }
                }
            }
            .onAppear {
                if let data = UserDefaults.standard.data(forKey: storageKey),
                   let cfg = try? JSONDecoder().decode(LanPairConfig.self, from: data) {
                    savedConfig = cfg
                    Task { await pollPending(cfg) }
                }
            }
        }
    }

    private func pairFromPayload() async {
        busy = true
        defer { busy = false }
        guard let data = pairPayloadText.trimmingCharacters(in: .whitespacesAndNewlines).data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let pairId = json["pair_id"] as? String,
              let pairCode = json["pair_code"] as? String,
              let urls = json["urls"] as? [String],
              let firstUrl = urls.first else {
            statusText = L("配对串格式无效", "Invalid pairing payload")
            return
        }
        let priv = Curve25519.Signing.PrivateKey()
        let pubB64 = priv.publicKey.rawRepresentation.base64EncodedString()
        let seedB64 = priv.rawRepresentation.base64EncodedString()
        let deviceName = UIDevice.current.name
        guard let reqUrl = URL(string: "\(firstUrl)/lan/v1/pair/complete") else {
            statusText = L("内网地址无效", "Invalid LAN URL")
            return
        }
        var req = URLRequest(url: reqUrl)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let body: [String: Any] = [
            "pair_id": pairId,
            "pair_code": pairCode,
            "device_name": deviceName,
            "device_pub_key_b64": pubB64
        ]
        req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        do {
            let (respData, resp) = try await URLSession.shared.data(for: req)
            guard let http = resp as? HTTPURLResponse, http.statusCode == 200,
                  let obj = try? JSONSerialization.jsonObject(with: respData) as? [String: Any],
                  let deviceId = obj["device_id"] as? String else {
                statusText = L("配对被桌面端拒绝，请检查局域网和配对码", "Pairing rejected by desktop")
                return
            }
            let cfg = LanPairConfig(url: firstUrl, deviceId: deviceId, seedB64: seedB64)
            if let encoded = try? JSONEncoder().encode(cfg) {
                UserDefaults.standard.set(encoded, forKey: storageKey)
            }
            savedConfig = cfg
            pairPayloadText = ""
            statusText = L("配对成功", "Paired successfully")
            await pollPending(cfg)
        } catch {
            statusText = error.localizedDescription
        }
    }

    private func pollPending(_ cfg: LanPairConfig) async {
        busy = true
        defer { busy = false }
        guard let seed = Data(base64Encoded: cfg.seedB64),
              let priv = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed),
              let reqUrl = URL(string: "\(cfg.url)/lan/v1/pending") else {
            return
        }
        let ts = Int64(Date().timeIntervalSince1970)
        let msg = "GET\n/lan/v1/pending\n\(ts)"
        guard let sig = try? priv.signature(for: Data(msg.utf8)) else {
            return
        }
        var req = URLRequest(url: reqUrl)
        req.httpMethod = "GET"
        req.setValue(cfg.deviceId, forHTTPHeaderField: "X-WP-Device")
        req.setValue(String(ts), forHTTPHeaderField: "X-WP-Timestamp")
        req.setValue(sig.base64EncodedString(), forHTTPHeaderField: "X-WP-Signature")
        do {
            let (respData, resp) = try await URLSession.shared.data(for: req)
            guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
                statusText = L("获取待审批失败，请确认桌面端在同一局域网", "Failed to fetch pending approvals")
                return
            }
            pending = (try? JSONDecoder().decode([LanPendingApprovalItem].self, from: respData)) ?? []
            statusText = pending.isEmpty ? L("暂无待审批", "Up to date") : ""
        } catch {
            statusText = error.localizedDescription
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
            let (_, resp) = try await URLSession.shared.data(for: req)
            if let http = resp as? HTTPURLResponse, http.statusCode == 200 {
                statusText = decision == "deny" ? L("已拒绝", "Denied") : L("已批准", "Approved")
                await pollPending(cfg)
            } else {
                statusText = L("提交决定失败", "Failed to submit decision")
            }
        } catch {
            statusText = error.localizedDescription
        }
    }
}
