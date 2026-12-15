package com.k0ngk0ng.wirepass

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    private val pickTreeCode = 4091
    private val keyWrapper = StrongBoxKeyWrapper()
    private var vaultTreeUri: Uri? = null
    private lateinit var statusView: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 64, 48, 48)
        }

        val title = TextView(this).apply {
            text = "wire-pass"
            textSize = 24f
        }
        statusView = TextView(this).apply {
            text = "Zero-Network · Daily Only · StrongBox"
        }

        val pickBtn = Button(this).apply {
            text = "Select OneDrive Vault (SAF)"
            setOnClickListener {
                val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
                startActivityForResult(intent, pickTreeCode)
            }
        }

        val enrollBtn = Button(this).apply {
            text = "Generate Device Enrollment"
            setOnClickListener {
                keyWrapper.ensureKey()
                val payload = WirePassFfi.generateEnrollment("android-device", "mobile_android")
                statusView.text = payload.take(240)
            }
        }

        root.addView(title)
        root.addView(statusView)
        root.addView(pickBtn)
        root.addView(enrollBtn)
        setContentView(root)
    }

    @Deprecated("Uses platform activity result for zero-dependency Activity shell")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == pickTreeCode && resultCode == RESULT_OK) {
            val uri = data?.data ?: return
            contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION
            )
            vaultTreeUri = uri
            statusView.text = "Linked SAF vault: $uri"
        }
    }
}
