import SwiftUI
import UniformTypeIdentifiers

@main
struct WirePassMobileApp: App {
    @State private var vaultBookmarkUrl: URL?
    @State private var pickingFolder = false
    @State private var deviceId: String = ""
    @State private var enrollmentJson: String = ""
    @State private var entries: [MobileVaultEntry] = []
    @State private var selectedSecret: MobileSecretDetail?
    @State private var statusText: String = "Daily compartment only · Zero master password"

    private let keyStore = SecureEnclaveKeyStore()

    var body: some Scene {
        WindowGroup {
            NavigationStack {
                List {
                    Section("Vault Folder") {
                        Button(vaultBookmarkUrl?.lastPathComponent ?? "Select OneDrive Folder") {
                            pickingFolder = true
                        }
                        Text(statusText)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Section("Zero-MasterPass Enrollment") {
                        Button("Prepare Secure Enclave Device Key") {
                            let newId = "ios-\(UUID().uuidString.prefix(8))"
                            deviceId = newId
                            enrollmentJson = "{\"device_id\":\"\(newId)\",\"kind\":\"mobile_ios\"}"
                            statusText = "Scan QR on trusted desktop to grant Daily slot"
                        }
                        if !enrollmentJson.isEmpty {
                            Text(enrollmentJson)
                                .font(.system(.caption2, design: .monospaced))
                                .textSelection(.enabled)
                        }
                    }

                    Section("Daily Entries") {
                        ForEach(entries) { entry in
                            Button(entry.title) {
                                if let _ = try? keyStore.loadPrivateKey(reason: "Decrypt \(entry.title)") {
                                    statusText = "Authenticated \(entry.title) via Secure Enclave"
                                }
                            }
                        }
                        if let secret = selectedSecret {
                            VStack(alignment: .leading, spacing: 6) {
                                Text(secret.title).font(.headline)
                                if let user = secret.username {
                                    Text(user).font(.caption.monospaced())
                                }
                                if let totp = secret.totp {
                                    Text("TOTP \(totp)").font(.caption.monospaced())
                                }
                            }
                        }
                    }
                }
                .navigationTitle("wire-pass")
                .fileImporter(
                    isPresented: $pickingFolder,
                    allowedContentTypes: [.folder],
                    allowsMultipleSelection: false
                ) { result in
                    if case .success(let urls) = result, let first = urls.first {
                        vaultBookmarkUrl = first
                        statusText = "Linked \(first.lastPathComponent)"
                    }
                }
            }
        }
    }
}
