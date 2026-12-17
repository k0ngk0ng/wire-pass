import Foundation

struct FfiEnvelope<T: Decodable>: Decodable {
    let ok: Bool
    let data: T?
    let error: String?
}

struct KdbxGroupInfo: Decodable, Identifiable, Hashable {
    let id: String
    let name: String
    let path: String
    let entry_count: Int
}

struct KdbxEntrySummary: Decodable, Identifiable, Hashable {
    let id: String
    let title: String
    let username: String
    let url: String
    let group: String
    let reference: String?
    let has_totp: Bool
}

struct KdbxEntrySecret: Decodable, Identifiable {
    let id: String
    let group: String
    let reference: String?
    let title: String
    let username: String
    let password: String
    let url: String
    let notes: String
    let totp_secret: String?
    let totp: String?
    let totp_remaining_secs: Int?
    let history_count: Int?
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
    let group: String
    let title: String
    let username: String
    let password: String
    let url: String
    let totp_secret: String
    let notes: String
}

struct SyncConfig: Codable, Equatable {
    var kind: String = "none"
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

    func toTargetJson() -> String {
        var dict: [String: Any] = ["kind": kind]
        switch kind {
        case "webdav":
            dict["url"] = url
            dict["username"] = username
            dict["password"] = password
            dict["bearer_token"] = bearer_token
            dict["allow_insecure_http"] = allow_insecure_http
        case "s3":
            dict["endpoint"] = endpoint
            dict["region"] = region
            dict["bucket"] = bucket
            dict["key"] = key
            dict["access_key_id"] = access_key_id
            dict["secret_access_key"] = secret_access_key
            dict["path_style"] = path_style
            dict["allow_insecure_http"] = allow_insecure_http
        case "onedrive":
            dict["remote_path"] = remote_path
            dict["client_id"] = client_id
            dict["access_token"] = access_token
            dict["refresh_token"] = refresh_token
        case "google_drive":
            dict["file_name"] = file_name
            dict["client_id"] = client_id
            dict["access_token"] = access_token
            dict["refresh_token"] = refresh_token
        case "dropbox":
            dict["remote_path"] = remote_path.hasPrefix("/") ? remote_path : "/\(remote_path)"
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
