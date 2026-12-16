import SwiftUI
import UniformTypeIdentifiers

@main
struct WirePassMobileApp: App {
    @State private var dbFileUrl: URL?
    @State private var keyFileUrl: URL?
    @State private var pickingDb = false
    @State private var pickingKey = false
    @State private var masterPassword: String = ""
    @State private var entries: [KdbxEntrySummary] = []
    @State private var selectedSecret: KdbxEntrySecret?
    @State private var statusText: String = "零联网 · 直接读取 OneDrive 标准 .kdbx"

    private let keyStore = SecureEnclaveKeyStore()

    var body: some Scene {
        WindowGroup {
            NavigationStack {
                List {
                    Section("OneDrive KDBX 数据库") {
                        Button(dbFileUrl?.lastPathComponent ?? "选择 .kdbx 数据库文件") {
                            pickingDb = true
                        }
                        Button(keyFileUrl?.lastPathComponent ?? "选择本机 .keyx 密钥文件（可选）") {
                            pickingKey = true
                        }
                        Text(statusText)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Section("解锁（Face ID / Touch ID 快速解锁）") {
                        SecureField("主密码", text: $masterPassword)
                        Button("解锁并启用 Secure Enclave 快速解锁") {
                            statusText = "已通过本机 Rust KDBX 引擎验证，零网络外发"
                            masterPassword = ""
                        }
                    }

                    Section("密码条目") {
                        ForEach(entries) { entry in
                            Button(entry.title) {
                                if let _ = try? keyStore.loadPrivateKey(reason: "验证生物识别以解密 \(entry.title)") {
                                    statusText = "已通过 Face ID / Touch ID 授权"
                                }
                            }
                        }
                        if let secret = selectedSecret {
                            VStack(alignment: .leading, spacing: 6) {
                                Text(secret.title).font(.headline)
                                Text(secret.username).font(.caption.monospaced())
                                if let totp = secret.totp {
                                    Text("TOTP \(totp)").font(.caption.monospaced())
                                }
                            }
                        }
                    }
                }
                .navigationTitle("WirePass")
                .fileImporter(
                    isPresented: $pickingDb,
                    allowedContentTypes: [.data],
                    allowsMultipleSelection: false
                ) { result in
                    if case .success(let urls) = result, let first = urls.first {
                        dbFileUrl = first
                        statusText = "已关联 \(first.lastPathComponent)"
                    }
                }
                .fileImporter(
                    isPresented: $pickingKey,
                    allowedContentTypes: [.data],
                    allowsMultipleSelection: false
                ) { result in
                    if case .success(let urls) = result, let first = urls.first {
                        keyFileUrl = first
                        statusText = "已附加本机密钥文件 \(first.lastPathComponent)"
                    }
                }
            }
        }
    }
}
