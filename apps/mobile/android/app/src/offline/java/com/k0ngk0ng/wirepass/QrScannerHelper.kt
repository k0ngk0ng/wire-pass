package com.k0ngk0ng.wirepass

import androidx.appcompat.app.AppCompatActivity

object QrScannerHelper {
    fun register(
        activity: AppCompatActivity,
        onScanned: (String) -> Unit
    ): (String) -> Unit {
        return { _ -> }
    }
}
