package com.k0ngk0ng.wirepass

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    private val pickDbCode = 4091
    private val pickKeyCode = 4092
    private val keyWrapper = StrongBoxKeyWrapper()
    private var dbFileUri: Uri? = null
    private var keyFileUri: Uri? = null
    private lateinit var statusView: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 64, 48, 48)
        }

        val title = TextView(this).apply {
            text = "WirePass"
            textSize = 24f
        }
        statusView = TextView(this).apply {
            text = "零网络权限 · 直接读写 OneDrive 标准 .kdbx · StrongBox"
        }

        val pickDbBtn = Button(this).apply {
            text = "选择 OneDrive 中的 .kdbx 数据库"
            setOnClickListener {
                val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "*/*"
                }
                startActivityForResult(intent, pickDbCode)
            }
        }

        val pickKeyBtn = Button(this).apply {
            text = "附加本机 .keyx 密钥文件（可选）"
            setOnClickListener {
                val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "*/*"
                }
                startActivityForResult(intent, pickKeyCode)
            }
        }

        val quickUnlockBtn = Button(this).apply {
            text = "启用 StrongBox 生物识别快速解锁"
            setOnClickListener {
                keyWrapper.ensureKey()
                statusView.text = "StrongBox 硬件密钥已就绪（零网络外发）"
            }
        }

        root.addView(title)
        root.addView(statusView)
        root.addView(pickDbBtn)
        root.addView(pickKeyBtn)
        root.addView(quickUnlockBtn)
        setContentView(root)
    }

    @Deprecated("Uses platform activity result for zero-dependency Activity shell")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK) {
            return
        }
        val uri = data?.data ?: return
        contentResolver.takePersistableUriPermission(
            uri,
            Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        )
        if (requestCode == pickDbCode) {
            dbFileUri = uri
            statusView.text = "已关联 .kdbx 数据库: $uri"
        } else if (requestCode == pickKeyCode) {
            keyFileUri = uri
            statusView.text = "已附加本机密钥文件: $uri"
        }
    }
}
