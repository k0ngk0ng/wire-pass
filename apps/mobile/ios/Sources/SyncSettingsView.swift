import SwiftUI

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
        title: String = "远程连接",
        initialName: String = "",
        initialConfig: SyncConfig = SyncConfig(),
        showNameField: Bool = false,
        saveLabel: String = "保存",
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
                        TextField("名称", text: $displayName)
                    }
                }

                Section {
                    Picker("协议", selection: $config.kind) {
                        ForEach(providers, id: \.0) { item in
                            Text(item.1).tag(item.0)
                        }
                    }
                    .pickerStyle(.menu)
                }

                if config.kind == "webdav" {
                    Section("WebDAV") {
                        TextField("地址", text: $config.url)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
                        TextField("用户名", text: $config.username)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        SecureField("密码", text: $config.password)
                        SecureField("Bearer 令牌", text: $config.bearer_token)
                        Toggle("允许局域网 HTTP", isOn: $config.allow_insecure_http)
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
                        TextField("对象路径", text: $config.key)
                            .textInputAutocapitalization(.never)
                        TextField("Access Key ID", text: $config.access_key_id)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        SecureField("Secret Access Key", text: $config.secret_access_key)
                        Toggle("Path Style", isOn: $config.path_style)
                        Toggle("允许局域网 HTTP", isOn: $config.allow_insecure_http)
                    }
                }

                if config.kind == "onedrive" || config.kind == "google_drive" || config.kind == "dropbox" {
                    Section("连接凭据") {
                        if config.kind == "google_drive" {
                            TextField("文件名", text: $config.file_name)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        } else {
                            TextField("远程路径", text: $config.remote_path)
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
                    Button("测试连接") {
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
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(saveLabel) {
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
