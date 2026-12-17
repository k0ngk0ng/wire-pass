import SwiftUI

struct SyncSettingsView: View {
    @Binding var config: SyncConfig
    let isUnlocked: Bool
    let onTest: (SyncConfig) async -> String
    let onSaveAndSync: (SyncConfig) async -> String

    @Environment(\.dismiss) private var dismiss
    @State private var busy = false
    @State private var statusMessage = ""

    private let providers: [(String, String)] = [
        ("none", "关闭"),
        ("webdav", "WebDAV"),
        ("s3", "S3"),
        ("onedrive", "OneDrive"),
        ("google_drive", "Google Drive"),
        ("dropbox", "Dropbox")
    ]

    var body: some View {
        NavigationStack {
            Form {
                Section("协议与网盘") {
                    Picker("方式", selection: $config.kind) {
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
                    if config.kind != "none" {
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

                    Button(isUnlocked ? "保存并同步" : "保存") {
                        busy = true
                        statusMessage = ""
                        let snapshot = config
                        Task {
                            statusMessage = await onSaveAndSync(snapshot)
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
            .navigationTitle("远程同步")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }
}
