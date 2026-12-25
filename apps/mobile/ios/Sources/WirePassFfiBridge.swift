import CWirePassFfi
import Foundation

final class WirePassFfiBridge: @unchecked Sendable {
    private func consume<T: Decodable>(_ ptr: UnsafeMutablePointer<CChar>?) throws -> T {
        guard let ptr else {
            throw NSError(
                domain: "WirePass",
                code: -1,
                userInfo: [NSLocalizedDescriptionKey: "空响应"]
            )
        }
        defer { wire_pass_free_string(ptr) }
        let raw = String(cString: ptr)
        guard let data = raw.data(using: .utf8) else {
            throw NSError(domain: "WirePass", code: -2)
        }
        let envelope = try JSONDecoder().decode(FfiEnvelope<T>.self, from: data)
        if envelope.ok, let value = envelope.data {
            return value
        }
        throw NSError(
            domain: "WirePass",
            code: -3,
            userInfo: [NSLocalizedDescriptionKey: envelope.error ?? "操作失败"]
        )
    }

    func createDb(dbPath: String, dbName: String, password: String?, keyfilePath: String?) throws -> SessionSnapshot {
        let ptr = dbPath.withCString { dbP in
            dbName.withCString { nameP in
                withOptionalCString(password) { pwP in
                    withOptionalCString(keyfilePath) { kfP in
                        wire_pass_session_create_db(dbP, nameP, pwP, kfP, 0)
                    }
                }
            }
        }
        return try consume(ptr)
    }

    func open(dbPath: String, password: String?, keyfilePath: String?) throws -> SessionSnapshot {
        let ptr = dbPath.withCString { dbP in
            withOptionalCString(password) { pwP in
                withOptionalCString(keyfilePath) { kfP in
                    wire_pass_session_open(dbP, pwP, kfP)
                }
            }
        }
        return try consume(ptr)
    }

    func openRemote(dbPath: String, targetJson: String, password: String?, keyfilePath: String?) throws -> SessionSnapshot {
        let ptr = dbPath.withCString { dbP in
            targetJson.withCString { tP in
                withOptionalCString(password) { pwP in
                    withOptionalCString(keyfilePath) { kfP in
                        wire_pass_session_open_remote(dbP, tP, pwP, kfP)
                    }
                }
            }
        }
        return try consume(ptr)
    }

    func openWithKey(dbPath: String, compositeKeyB64: String) throws -> SessionSnapshot {
        let ptr = dbPath.withCString { dbP in
            compositeKeyB64.withCString { keyP in
                wire_pass_session_open_with_key(dbP, keyP)
            }
        }
        return try consume(ptr)
    }

    func list() throws -> SessionSnapshot {
        try consume(wire_pass_session_list())
    }

    func browse(groupId: String?) throws -> BrowseResult {
        let ptr = withOptionalCString(groupId) { wire_pass_session_browse($0) }
        return try consume(ptr)
    }

    func search(query: String) throws -> [KdbxEntrySummary] {
        let ptr = query.withCString { wire_pass_session_search($0) }
        return try consume(ptr)
    }

    func findByOrigin(_ origin: String) throws -> [AutoFillMatchEntry] {
        let ptr = origin.withCString { wire_pass_session_find_by_origin($0) }
        return try consume(ptr)
    }

    func createGroup(parentId: String?, name: String) throws -> BrowseFolderItem {
        let ptr = withOptionalCString(parentId) { pP in
            name.withCString { nP in
                wire_pass_session_create_group(pP, nP)
            }
        }
        return try consume(ptr)
    }

    func getEntry(uuid: String) throws -> KdbxEntrySecret {
        let ptr = uuid.withCString { wire_pass_session_get_entry($0) }
        return try consume(ptr)
    }

    func totp(uuid: String) throws -> TotpResult {
        let ptr = uuid.withCString { wire_pass_session_totp($0) }
        return try consume(ptr)
    }

    func saveEntry(_ input: MobileEntryInput) throws -> KdbxEntrySecret {
        let data = try JSONEncoder().encode(input)
        guard let json = String(data: data, encoding: .utf8) else {
            throw NSError(domain: "WirePass", code: -4)
        }
        let ptr = json.withCString { wire_pass_session_save_entry($0) }
        return try consume(ptr)
    }

    func deleteEntry(uuid: String, permanent: Bool) throws {
        let ptr = uuid.withCString { wire_pass_session_delete_entry($0, permanent ? 1 : 0) }
        if let ptr {
            wire_pass_free_string(ptr)
        }
    }

    func getAttachment(uuid: String, name: String) throws -> AttachmentData {
        let ptr = uuid.withCString { idP in
            name.withCString { nP in
                wire_pass_session_get_attachment(idP, nP)
            }
        }
        return try consume(ptr)
    }

    func putAttachment(uuid: String, name: String, dataB64: String) throws -> KdbxEntrySecret {
        let ptr = uuid.withCString { idP in
            name.withCString { nP in
                dataB64.withCString { bP in
                    wire_pass_session_put_attachment(idP, nP, bP)
                }
            }
        }
        return try consume(ptr)
    }

    func deleteAttachment(uuid: String, name: String) throws -> KdbxEntrySecret {
        let ptr = uuid.withCString { idP in
            name.withCString { nP in
                wire_pass_session_delete_attachment(idP, nP)
            }
        }
        return try consume(ptr)
    }

    func getHistoryAttachment(uuid: String, index: Int, name: String) throws -> AttachmentData {
        let ptr = uuid.withCString { idP in
            name.withCString { nP in
                wire_pass_session_get_history_attachment(idP, index, nP)
            }
        }
        return try consume(ptr)
    }

    func restoreHistory(uuid: String, index: Int) throws -> KdbxEntrySecret {
        let ptr = uuid.withCString { idP in
            wire_pass_session_restore_history(idP, index)
        }
        return try consume(ptr)
    }

    func deleteHistory(uuid: String, index: Int) throws -> KdbxEntrySecret {
        let ptr = uuid.withCString { idP in
            wire_pass_session_delete_history(idP, index)
        }
        return try consume(ptr)
    }

    func sync(targetJson: String, lastEtag: String?) throws -> RemoteSyncResult {
        let ptr = targetJson.withCString { tP in
            withOptionalCString(lastEtag) { eP in
                wire_pass_session_sync(tP, eP)
            }
        }
        return try consume(ptr)
    }

    func testSync(targetJson: String) throws -> SyncProbeResult {
        let ptr = targetJson.withCString { wire_pass_sync_test($0) }
        return try consume(ptr)
    }

    func generatePassword(length: Int = 24, symbols: Bool = true) throws -> String {
        let ptr = wire_pass_generate_password(Int32(length), symbols ? 1 : 0, 0, 0)
        let res: GeneratedPassword = try consume(ptr)
        return res.value
    }

    func setReadOnly(_ readOnly: Bool) {
        if let ptr = wire_pass_session_set_read_only(readOnly ? 1 : 0) {
            wire_pass_free_string(ptr)
        }
    }

    func lock() {
        if let ptr = wire_pass_session_lock() {
            wire_pass_free_string(ptr)
        }
    }

    private func withOptionalCString<R>(_ value: String?, _ body: (UnsafePointer<CChar>?) -> R) -> R {
        guard let value, !value.isEmpty else {
            return body(nil)
        }
        return value.withCString(body)
    }
}
