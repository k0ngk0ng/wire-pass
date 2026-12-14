import SwiftUI
import UniformTypeIdentifiers

@main
struct WirePassMobileApp: App {
    @State private var vaultBookmarkUrl: URL?
    @State private var enrollmentPayload: String = ""
    @State private var statusText: String = "Enrolled for Daily compartment only"

    var body: some Scene {
        WindowGroup {
            NavigationStack {
                VStack(spacing: 16) {
                    Text("wire-pass")
                        .font(.title2.bold())
                    Text(statusText)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    if !enrollmentPayload.isEmpty {
                        ScrollView {
                            Text(enrollmentPayload)
                                .font(.system(.caption, design: .monospaced))
                                .padding()
                        }
                        .frame(maxHeight: 220)
                    }
                    Button("Select OneDrive Vault Folder") {
                        statusText = vaultBookmarkUrl?.path ?? "Pick OneDrive folder via File Provider"
                    }
                    .buttonStyle(.borderedProminent)
                }
                .padding()
            }
        }
    }
}
