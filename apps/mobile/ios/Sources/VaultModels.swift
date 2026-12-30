import Foundation

func isChineseSystemLocale(_ preferred: [String] = Locale.preferredLanguages) -> Bool {
    guard let first = preferred.first?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
          !first.isEmpty else {
        return false
    }
    return first == "zh" || first.hasPrefix("zh-") || first.hasPrefix("zh_")
}

func L(_ zh: String, _ en: String) -> String {
    isChineseSystemLocale() ? zh : en
}

struct FfiEnvelope<T: Decodable>: Decodable {
    let ok: Bool
    let data: T?
    let error: String?
}

struct SavedDatabase: Codable, Identifiable, Hashable {
    var id: String
    var name: String
    var sourceKind: String
    var sourceLabel: String
    var bookmarkData: Data?
    var keyfileBookmarkData: Data?
    var keyfileName: String?
    var lastEtag: String?
    var preferReadOnly: Bool? = nil

    var isRemote: Bool {
        sourceKind != "file"
    }

    var displaySourceLabel: String {
        switch sourceLabel {
        case "local":
            return L("本机", "Local")
        case "file":
            return L("文件", "File")
        default:
            return sourceLabel
        }
    }

    var iconName: String {
        switch sourceKind {
        case "file":
            return sourceLabel == "local" ? "internaldrive.fill" : "folder.fill"
        case "s3":
            return "externaldrive.connected.to.line.below.fill"
        case "webdav":
            return "server.rack"
        default:
            return "cloud.fill"
        }
    }
}

enum VaultRoute: Hashable {
    case folder(id: String?, title: String, isRoot: Bool)
    case entry(id: String, title: String)
}

struct KdbxGroupInfo: Decodable, Identifiable, Hashable {
    let id: String
    let name: String
    let path: String
    let entry_count: Int
}

struct BrowseFolderItem: Decodable, Identifiable, Hashable {
    let id: String
    let name: String
    let path: String?
    let entry_count: Int
    let folder_count: Int
    let is_recycle_bin: Bool

    var totalCount: Int {
        entry_count + folder_count
    }
}

struct BrowseResult: Decodable, Hashable {
    let group_id: String
    let name: String
    let path: String
    let is_root: Bool
    let folders: [BrowseFolderItem]
    let entries: [KdbxEntrySummary]
}

struct AttachmentMeta: Decodable, Identifiable, Hashable {
    var id: String { name }
    let name: String
    let size_bytes: Int
    let mime_type: String
    let preview_kind: String
}

struct AttachmentData: Decodable, Identifiable {
    var id: String { name }
    let name: String
    let size_bytes: Int
    let mime_type: String
    let preview_kind: String
    let data_b64: String

    var rawBytes: Data? {
        Data(base64Encoded: data_b64)
    }
}

struct HistorySnapshot: Decodable, Identifiable {
    var id: Int { index }
    let index: Int
    let title: String
    let username: String
    let password: String
    let url: String
    let urls: [String]?
    let notes: String
    let tags: [String]?
    let totp_secret: String?
    let ssh_private_key_present: Bool?
    let custom_fields: [String: String]?
    let attachments: [AttachmentMeta]?
    let updated_at: String

    var allUrls: [String] {
        let list = (urls ?? []).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        if !list.isEmpty {
            return list
        }
        let single = url.trimmingCharacters(in: .whitespacesAndNewlines)
        return single.isEmpty ? [] : [single]
    }
}

struct KdbxEntrySummary: Decodable, Identifiable, Hashable {
    let id: String
    let title: String
    let username: String
    let url: String
    let urls: [String]?
    let group: String
    let reference: String?
    let has_totp: Bool
    let has_ssh_key: Bool?
    let attachment_count: Int?
    let match_snippet: String?

    var allUrls: [String] {
        let list = (urls ?? []).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        if !list.isEmpty {
            return list
        }
        let single = url.trimmingCharacters(in: .whitespacesAndNewlines)
        return single.isEmpty ? [] : [single]
    }
}

struct AutoFillMatchEntry: Decodable, Identifiable, Hashable {
    let id: String
    let title: String
    let username: String
    let password: String
    let url: String
    let group: String
    let has_totp: Bool?
    let totp: String?
}

struct KdbxEntrySecret: Decodable, Identifiable {
    let id: String
    let group: String
    let reference: String?
    let title: String
    let username: String
    let password: String
    let url: String
    let urls: [String]?
    let notes: String
    let tags: [String]?
    let totp_secret: String?
    let totp: String?
    let totp_remaining_secs: Int?
    let ssh_private_key_present: Bool?
    let custom_fields: [String: String]?
    let attachments: [AttachmentMeta]?
    let history: [HistorySnapshot]?
    let history_count: Int?

    var allUrls: [String] {
        let list = (urls ?? []).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        if !list.isEmpty {
            return list
        }
        let single = url.trimmingCharacters(in: .whitespacesAndNewlines)
        return single.isEmpty ? [] : [single]
    }
}

struct SessionSnapshot: Decodable {
    let db_name: String
    let entry_count: Int
    let groups: [KdbxGroupInfo]
    let entries: [KdbxEntrySummary]
    let composite_key_b64: String?
}

struct TotpResult: Decodable {
    let code: String
    let remaining_secs: Int
}

struct GeneratedPassword: Decodable {
    let value: String
}

struct SyncProbeResult: Decodable {
    let reachable: Bool
    let remote_exists: Bool
}

struct RemoteSyncResult: Decodable {
    let action: String
    let entries_added: Int
    let entries_updated: Int
    let entries_deleted: Int
    let etag: String?
}

struct MobileEntryInput: Encodable {
    let id: String?
    let group_id: String?
    let group: String?
    let title: String
    let username: String
    let password: String
    let url: String
    let urls: [String]
    let totp_secret: String
    let notes: String
}

struct SyncConfig: Codable, Equatable {
    var kind: String = "webdav"
    var url: String = ""
    var username: String = ""
    var password: String = ""
    var bearer_token: String = ""
    var allow_insecure_http: Bool = false
    var endpoint: String = ""
    var region: String = "auto"
    var bucket: String = ""
    var key: String = "WirePass.kdbx"
    var access_key_id: String = ""
    var secret_access_key: String = ""
    var path_style: Bool = true
    var remote_path: String = "WirePass.kdbx"
    var file_name: String = "WirePass.kdbx"
    var client_id: String = ""
    var access_token: String = ""
    var refresh_token: String = ""

    var providerLabel: String {
        switch kind {
        case "webdav": return "WebDAV"
        case "s3": return "S3"
        case "onedrive": return "OneDrive"
        case "google_drive": return "Google Drive"
        case "dropbox": return "Dropbox"
        default: return kind
        }
    }

    var suggestedName: String {
        let raw: String
        switch kind {
        case "webdav":
            raw = URL(string: url)?.deletingPathExtension().lastPathComponent ?? ""
        case "s3":
            raw = (key as NSString).lastPathComponent
        case "google_drive":
            raw = file_name
        default:
            raw = (remote_path as NSString).lastPathComponent
        }
        let cleaned = raw
            .replacingOccurrences(of: ".kdbx", with: "", options: .caseInsensitive)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? providerLabel : cleaned
    }

    func toTargetJson() -> String {
        var dict: [String: Any] = ["kind": kind]
        switch kind {
        case "webdav":
            dict["url"] = url.trimmingCharacters(in: .whitespacesAndNewlines)
            dict["username"] = username
            dict["password"] = password
            dict["bearer_token"] = bearer_token
            dict["allow_insecure_http"] = allow_insecure_http
        case "s3":
            dict["endpoint"] = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
            dict["region"] = region.trimmingCharacters(in: .whitespacesAndNewlines)
            dict["bucket"] = bucket.trimmingCharacters(in: .whitespacesAndNewlines)
            dict["key"] = key.trimmingCharacters(in: .whitespacesAndNewlines)
            dict["access_key_id"] = access_key_id
            dict["secret_access_key"] = secret_access_key
            dict["path_style"] = path_style
            dict["allow_insecure_http"] = allow_insecure_http
        case "onedrive":
            dict["remote_path"] = remote_path.trimmingCharacters(in: .whitespacesAndNewlines)
            dict["client_id"] = client_id
            dict["access_token"] = access_token
            dict["refresh_token"] = refresh_token
        case "google_drive":
            dict["file_name"] = file_name.trimmingCharacters(in: .whitespacesAndNewlines)
            dict["client_id"] = client_id
            dict["access_token"] = access_token
            dict["refresh_token"] = refresh_token
        case "dropbox":
            let trimmed = remote_path.trimmingCharacters(in: .whitespacesAndNewlines)
            dict["remote_path"] = trimmed.hasPrefix("/") ? trimmed : "/\(trimmed)"
            dict["client_id"] = client_id
            dict["access_token"] = access_token
            dict["refresh_token"] = refresh_token
        default:
            break
        }
        guard let data = try? JSONSerialization.data(withJSONObject: dict),
              let text = String(data: data, encoding: .utf8) else {
            return "{\"kind\":\"none\"}"
        }
        return text
    }
}
