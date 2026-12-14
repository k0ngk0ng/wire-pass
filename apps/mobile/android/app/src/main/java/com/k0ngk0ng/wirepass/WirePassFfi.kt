package com.k0ngk0ng.wirepass

object WirePassFfi {
    init {
        System.loadLibrary("wire_pass_ffi")
    }

    external fun generateEnrollment(label: String, kind: String): String
    external fun listDailyEntries(vaultDir: String, deviceId: String, privateKeyB64: String): String
    external fun findByOrigin(
        vaultDir: String,
        deviceId: String,
        privateKeyB64: String,
        origin: String
    ): String

    external fun getEntryJit(
        vaultDir: String,
        deviceId: String,
        privateKeyB64: String,
        entryId: String
    ): String
}
