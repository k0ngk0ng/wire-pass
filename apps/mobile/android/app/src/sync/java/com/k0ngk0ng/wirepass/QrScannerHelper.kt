package com.k0ngk0ng.wirepass

import androidx.appcompat.app.AppCompatActivity
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions

object QrScannerHelper {
    fun register(
        activity: AppCompatActivity,
        onScanned: (String) -> Unit
    ): (String) -> Unit {
        val launcher = activity.registerForActivityResult(ScanContract()) { result ->
            val contents = result?.contents?.trim()
            if (!contents.isNullOrEmpty()) {
                onScanned(contents)
            }
        }
        return { prompt ->
            val opts = ScanOptions().apply {
                setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                setBeepEnabled(false)
                setOrientationLocked(false)
                setPrompt(prompt)
            }
            launcher.launch(opts)
        }
    }
}
