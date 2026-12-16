package com.k0ngk0ng.wirepass

object WirePassFfi {
    init {
        System.loadLibrary("wire_pass_ffi")
    }

    external fun deriveCompositeKey(password: String?, keyfilePath: String?): String
    external fun listEntries(dbPath: String, compositeKeyB64: String): String
    external fun findByOrigin(dbPath: String, compositeKeyB64: String, origin: String): String
    external fun getEntry(dbPath: String, compositeKeyB64: String, entryUuid: String): String
}
