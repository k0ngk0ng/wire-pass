package com.k0ngk0ng.wirepass

import org.json.JSONObject

object WirePassFfi {
    init {
        System.loadLibrary("wirepass_jni")
    }

    external fun deriveCompositeKey(password: String?, keyfilePath: String?): String
    external fun listEntries(dbPath: String, compositeKeyB64: String): String
    external fun findByOrigin(dbPath: String, compositeKeyB64: String, origin: String): String
    external fun getEntry(dbPath: String, compositeKeyB64: String, entryUuid: String): String

    external fun sessionCreateDb(
        dbPath: String,
        dbName: String,
        password: String?,
        keyfilePath: String?
    ): String

    external fun sessionOpen(dbPath: String, password: String?, keyfilePath: String?): String
    external fun sessionOpenRemote(
        dbPath: String,
        targetJson: String,
        password: String?,
        keyfilePath: String?
    ): String
    external fun sessionOpenWithKey(dbPath: String, compositeKeyB64: String): String
    external fun sessionList(): String
    external fun sessionBrowse(groupUuid: String?): String
    external fun sessionSearch(query: String): String
    external fun sessionCreateGroup(parentUuid: String?, name: String): String
    external fun sessionGetEntry(entryUuid: String): String
    external fun sessionTotp(entryUuid: String): String
    external fun sessionFindByOrigin(origin: String): String
    external fun sessionSaveEntry(entryJson: String): String
    external fun sessionDeleteEntry(entryUuid: String, permanent: Boolean): String
    external fun sessionGetAttachment(entryUuid: String, name: String): String
    external fun sessionPutAttachment(entryUuid: String, name: String, dataB64: String): String
    external fun sessionDeleteAttachment(entryUuid: String, name: String): String
    external fun sessionGetHistoryAttachment(entryUuid: String, historyIndex: Int, name: String): String
    external fun sessionRestoreHistory(entryUuid: String, historyIndex: Int): String
    external fun sessionDeleteHistory(entryUuid: String, historyIndex: Int): String
    external fun sessionSync(targetJson: String, lastEtag: String?): String
    external fun syncTest(targetJson: String): String
    external fun sessionSetReadOnly(readOnly: Boolean): String
    external fun sessionLock(): String
    external fun generatePassword(
        length: Int,
        includeSymbols: Boolean,
        passphrase: Boolean,
        words: Int
    ): String
    external fun ed25519Generate(): String
    external fun ed25519Sign(seedB64: String, message: String): String

    fun unwrap(rawJson: String): Result<Any?> {
        return try {
            val obj = JSONObject(rawJson)
            if (obj.optBoolean("ok", false)) {
                Result.success(obj.opt("data"))
            } else {
                Result.failure(IllegalStateException(obj.optString("error", "操作失败")))
            }
        } catch (err: Exception) {
            Result.failure(err)
        }
    }
}
