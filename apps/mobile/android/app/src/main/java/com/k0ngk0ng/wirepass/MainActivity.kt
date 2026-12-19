package com.k0ngk0ng.wirepass

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.OpenableColumns
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.util.Base64
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.Executors

internal fun isChineseLocale(locale: java.util.Locale = java.util.Locale.getDefault()): Boolean {
    val lang = locale.language.lowercase(java.util.Locale.ROOT)
    return lang == "zh"
}

internal fun tr(zh: String, en: String): String {
    return if (isChineseLocale()) zh else en
}

data class SavedDb(
    val id: String,
    var name: String,
    var sourceKind: String,
    var sourceLabel: String,
    var dbUri: String?,
    var keyUri: String?,
    var keyName: String?,
    var lastEtag: String?,
    var preferReadOnly: Boolean
) {
    val isRemote: Boolean get() = sourceKind != "file"

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("sourceKind", sourceKind)
        put("sourceLabel", sourceLabel)
        put("dbUri", dbUri ?: JSONObject.NULL)
        put("keyUri", keyUri ?: JSONObject.NULL)
        put("keyName", keyName ?: JSONObject.NULL)
        put("lastEtag", lastEtag ?: JSONObject.NULL)
        put("preferReadOnly", preferReadOnly)
    }

    companion object {
        fun fromJson(obj: JSONObject): SavedDb = SavedDb(
            id = obj.optString("id").ifEmpty { UUID.randomUUID().toString() },
            name = obj.optString("name").ifEmpty { "WirePass" },
            sourceKind = obj.optString("sourceKind").ifEmpty { "file" },
            sourceLabel = obj.optString("sourceLabel").ifEmpty { tr("文件", "File") },
            dbUri = obj.optString("dbUri", "").takeIf { it.isNotEmpty() && !obj.isNull("dbUri") },
            keyUri = obj.optString("keyUri", "").takeIf { it.isNotEmpty() && !obj.isNull("keyUri") },
            keyName = obj.optString("keyName", "").takeIf { it.isNotEmpty() && !obj.isNull("keyName") },
            lastEtag = obj.optString("lastEtag", "").takeIf { it.isNotEmpty() && !obj.isNull("lastEtag") },
            preferReadOnly = obj.optBoolean("preferReadOnly", false)
        )
    }
}

data class FolderRow(
    val id: String,
    val name: String,
    val entryCount: Int,
    val folderCount: Int,
    val isRecycleBin: Boolean
)

data class EntryRow(
    val id: String,
    val title: String,
    val username: String,
    val url: String,
    val group: String,
    val hasTotp: Boolean,
    val matchSnippet: String
)

enum class ScreenMode {
    DATABASES,
    UNLOCK,
    BROWSER
}

class MainActivity : AppCompatActivity() {
    private val bgColor = Color.parseColor("#0B0F17")
    private val surfaceColor = Color.parseColor("#141B29")
    private val surface2Color = Color.parseColor("#1C2537")
    private val borderColor = Color.parseColor("#253147")
    private val textColor = Color.parseColor("#EEF3FB")
    private val mutedColor = Color.parseColor("#8C9BB5")
    private val accentColor = Color.parseColor("#3B82F6")
    private val cyanColor = Color.parseColor("#06B6D4")
    private val okColor = Color.parseColor("#10B981")
    private val warnColor = Color.parseColor("#F59E0B")

    private val worker = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val keyWrapper = StrongBoxKeyWrapper()

    private val prefs by lazy { getSharedPreferences("wirepass_prefs", Context.MODE_PRIVATE) }
    private val activeDbFile by lazy { File(cacheDir, "active.kdbx") }
    private val stagedKeyFile by lazy { File(cacheDir, "active.keyx") }

    private val databases = mutableListOf<SavedDb>()
    private var screenMode = ScreenMode.DATABASES
    private var selectedDbId: String? = null
    private var activeDbId: String? = null
    private var isReadOnly = false
    private var pendingCompositeKey: String? = null
    private var pendingKeyForDbId: String? = null
    private var autoPromptedDbId: String? = null
    private var unlockReadOnly = false

    private val folderStack = mutableListOf<Pair<String?, String>>()
    private var currentGroupId: String? = null
    private var currentFolders: List<FolderRow> = emptyList()
    private var currentEntries: List<EntryRow> = emptyList()
    private var searchResults: List<EntryRow> = emptyList()
    private var searchQuery = ""
    private var listHolderRef: LinearLayout? = null
    private var searchSeq = 0

    private var backgroundedAt = 0L
    private var lastCopiedHash: String? = null
    private var clearClipRunnable: Runnable? = null

    private lateinit var rootContainer: LinearLayout

    private val pickDbLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) {
                takePersistable(uri)
                val added = addFileDatabase(uri)
                openDatabaseTarget(added)
            }
        }

    private val createDbLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
            if (uri != null) {
                takePersistable(uri)
                showCreatePasswordDialog(uri)
            }
        }

    private val pickKeyLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            val targetId = pendingKeyForDbId
            if (uri != null && targetId != null) {
                takePersistable(uri)
                val db = databases.firstOrNull { it.id == targetId }
                if (db != null) {
                    db.keyUri = uri.toString()
                    db.keyName = displayNameOf(uri)
                    persistDatabases()
                    render()
                }
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        loadDatabases()
        migrateLegacyIfNeeded()

        rootContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(bgColor)
        }
        setContentView(rootContainer)

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                when (screenMode) {
                    ScreenMode.BROWSER -> {
                        if (searchQuery.isNotEmpty()) {
                            searchQuery = ""
                            render()
                            loadCurrentFolder()
                        } else if (folderStack.size > 1) {
                            folderStack.removeAt(folderStack.lastIndex)
                            render()
                            loadCurrentFolder()
                        } else {
                            screenMode = ScreenMode.DATABASES
                            render()
                        }
                    }
                    ScreenMode.UNLOCK -> {
                        screenMode = ScreenMode.DATABASES
                        autoPromptedDbId = null
                        render()
                    }
                    ScreenMode.DATABASES -> finish()
                }
            }
        })

        render()
    }

    override fun onStop() {
        super.onStop()
        backgroundedAt = System.currentTimeMillis()
    }

    override fun onStart() {
        super.onStart()
        if (activeDbId != null && backgroundedAt > 0L && System.currentTimeMillis() - backgroundedAt > 60_000L) {
            lockVault(silent = true)
            render()
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        if (isFinishing) {
            lockVault(silent = true)
        }
        worker.shutdown()
    }

    private fun remoteCacheFile(databaseId: String): File = File(filesDir, "remote-$databaseId.kdbx")

    private fun loadDatabases() {
        databases.clear()
        val raw = prefs.getString("wp_databases_v2", null) ?: return
        runCatching {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                databases.add(SavedDb.fromJson(obj))
            }
        }
    }

    private fun persistDatabases() {
        val arr = JSONArray()
        for (db in databases) {
            arr.put(db.toJson())
        }
        prefs.edit().putString("wp_databases_v2", arr.toString()).apply()
    }

    private fun migrateLegacyIfNeeded() {
        if (databases.isNotEmpty()) return
        val legacyDb = prefs.getString("db_uri", null) ?: return
        val uri = Uri.parse(legacyDb)
        val rawName = displayNameOf(uri)
        val cleanName = rawName.removeSuffix(".kdbx").ifBlank { "WirePass" }
        val legacyKey = prefs.getString("key_uri", null)
        val keyName = legacyKey?.let { displayNameOf(Uri.parse(it)) }
        databases.add(
            SavedDb(
                id = UUID.randomUUID().toString(),
                name = cleanName,
                sourceKind = "file",
                sourceLabel = inferSourceLabel(uri),
                dbUri = legacyDb,
                keyUri = legacyKey,
                keyName = keyName,
                lastEtag = null,
                preferReadOnly = false
            )
        )
        persistDatabases()
        prefs.edit().remove("db_uri").remove("key_uri").apply()
    }

    private fun inferSourceLabel(uri: Uri): String {
        val auth = uri.authority.orEmpty().lowercase()
        val text = uri.toString().lowercase()
        return when {
            auth.contains("onedrive") || auth.contains("skydrive") || text.contains("onedrive") -> "OneDrive"
            auth.contains("google") || text.contains("googledrive") -> "Google Drive"
            auth.contains("dropbox") -> "Dropbox"
            auth.contains("nextcloud") -> "Nextcloud"
            auth.contains("synology") -> "Synology Drive"
            auth.contains("externalstorage") -> tr("本机", "Local")
            else -> tr("文件", "File")
        }
    }

    private fun displaySourceLabel(raw: String): String = when (raw) {
        "\u672c\u673a", "Local" -> tr("本机", "Local")
        "\u6587\u4ef6", "File" -> tr("文件", "File")
        else -> raw
    }

    private fun providerLabel(kind: String): String = when (kind) {
        "webdav" -> "WebDAV"
        "s3" -> "S3"
        "onedrive" -> "OneDrive"
        "google_drive" -> "Google Drive"
        "dropbox" -> "Dropbox"
        else -> kind
    }

    private fun activeDb(): SavedDb? = activeDbId?.let { id -> databases.firstOrNull { it.id == id } }

    private fun selectedDb(): SavedDb? = selectedDbId?.let { id -> databases.firstOrNull { it.id == id } }

    private fun addFileDatabase(uri: Uri): SavedDb {
        val uriStr = uri.toString()
        val name = displayNameOf(uri).replace(Regex("\\.kdbx$", RegexOption.IGNORE_CASE), "").ifBlank { "WirePass" }
        val label = inferSourceLabel(uri)
        val existing = databases.firstOrNull { !it.isRemote && it.dbUri == uriStr }
        if (existing != null) {
            existing.name = name
            existing.sourceLabel = label
            persistDatabases()
            return existing
        }
        val created = SavedDb(
            id = UUID.randomUUID().toString(),
            name = name,
            sourceKind = "file",
            sourceLabel = label,
            dbUri = uriStr,
            keyUri = null,
            keyName = null,
            lastEtag = null,
            preferReadOnly = false
        )
        databases.add(created)
        persistDatabases()
        return created
    }

    private fun removeDatabase(db: SavedDb) {
        if (activeDbId == db.id) {
            lockVault(silent = true)
        }
        clearQuickUnlock(db.id)
        prefs.edit().remove("sync_cfg_${db.id}").apply()
        val cache = remoteCacheFile(db.id)
        if (cache.exists()) cache.delete()
        databases.removeAll { it.id == db.id }
        persistDatabases()
        if (selectedDbId == db.id) {
            selectedDbId = null
            screenMode = ScreenMode.DATABASES
        }
        render()
    }

    private fun openDatabaseTarget(db: SavedDb) {
        if (activeDbId == db.id) {
            screenMode = ScreenMode.BROWSER
            render()
            loadCurrentFolder()
        } else {
            selectedDbId = db.id
            unlockReadOnly = db.preferReadOnly
            autoPromptedDbId = null
            screenMode = ScreenMode.UNLOCK
            render()
        }
    }

    private fun takePersistable(uri: Uri) {
        val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        try {
            contentResolver.takePersistableUriPermission(uri, flags)
        } catch (_: SecurityException) {
            try {
                contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
            } catch (_: SecurityException) {
            }
        }
    }

    private fun displayNameOf(uri: Uri?): String {
        if (uri == null) return ""
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) return c.getString(idx)
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/') ?: "WirePass.kdbx"
    }

    private fun stageInputFiles(db: SavedDb): Pair<File, File?> {
        if (db.isRemote) {
            val cache = remoteCacheFile(db.id)
            if (cache.exists()) {
                FileInputStream(cache).use { input ->
                    FileOutputStream(activeDbFile).use { output -> input.copyTo(output) }
                }
            } else if (activeDbFile.exists()) {
                activeDbFile.delete()
            }
        } else {
            val uriStr = db.dbUri ?: throw IllegalStateException(tr("无法读取数据库文件", "Cannot read database file"))
            val uri = Uri.parse(uriStr)
            contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(activeDbFile).use { output -> input.copyTo(output) }
            } ?: throw IllegalStateException(tr("无法读取数据库文件", "Cannot read database file"))
        }

        val stagedKey = db.keyUri?.let { kuStr ->
            val ku = Uri.parse(kuStr)
            contentResolver.openInputStream(ku)?.use { input ->
                FileOutputStream(stagedKeyFile).use { output -> input.copyTo(output) }
            } ?: throw IllegalStateException(tr("无法读取密钥文件", "Cannot read key file"))
            stagedKeyFile
        }
        return Pair(activeDbFile, stagedKey)
    }

    private fun flushDb(db: SavedDb? = activeDb()) {
        if (isReadOnly || db == null || !activeDbFile.exists()) return
        if (db.isRemote) {
            val cache = remoteCacheFile(db.id)
            FileInputStream(activeDbFile).use { input ->
                FileOutputStream(cache).use { output -> input.copyTo(output) }
            }
            return
        }
        val uriStr = db.dbUri ?: return
        contentResolver.openOutputStream(Uri.parse(uriStr), "wt")?.use { output ->
            FileInputStream(activeDbFile).use { input -> input.copyTo(output) }
        }
    }

    private fun wipeStagedFiles() {
        if (activeDbFile.exists()) activeDbFile.delete()
        if (stagedKeyFile.exists()) stagedKeyFile.delete()
        val oldBackup = File(cacheDir, "active.old.kdbx")
        if (oldBackup.exists()) oldBackup.delete()
    }

    private fun maskPassword(pw: String): String {
        if (pw.isEmpty()) return ""
        val count = pw.codePointCount(0, pw.length)
        return "•".repeat(count)
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun roundedBg(fill: Int, stroke: Int = borderColor, radiusDp: Int = 10): GradientDrawable {
        return GradientDrawable().apply {
            setColor(fill)
            cornerRadius = dp(radiusDp).toFloat()
            setStroke(dp(1), stroke)
        }
    }

    private fun makeButton(label: String, primary: Boolean = false, onClick: () -> Unit): Button {
        return Button(this).apply {
            text = label
            isAllCaps = false
            setTextColor(textColor)
            textSize = 14f
            minHeight = 0
            minimumHeight = 0
            minWidth = 0
            minimumWidth = 0
            background = roundedBg(if (primary) accentColor else surface2Color, if (primary) accentColor else borderColor, 10)
            setPadding(dp(12), dp(9), dp(12), dp(9))
            setOnClickListener { onClick() }
        }
    }

    private fun makeInput(hintText: String, password: Boolean = false, initial: String = ""): EditText {
        return EditText(this).apply {
            hint = hintText
            setText(initial)
            setTextColor(textColor)
            setHintTextColor(mutedColor)
            background = roundedBg(surfaceColor, borderColor, 10)
            setPadding(dp(14), dp(11), dp(14), dp(11))
            inputType = if (password) {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            } else {
                InputType.TYPE_CLASS_TEXT
            }
        }
    }

    private fun lpMatchWrap(topDp: Int = 0): LinearLayout.LayoutParams {
        return LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(topDp) }
    }

    private fun lpWrap(startDp: Int = 0): LinearLayout.LayoutParams {
        return LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { marginStart = dp(startDp) }
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }

    private fun render() {
        listHolderRef = null
        rootContainer.removeAllViews()
        when (screenMode) {
            ScreenMode.DATABASES -> renderDatabases()
            ScreenMode.UNLOCK -> renderUnlock()
            ScreenMode.BROWSER -> renderBrowser()
        }
    }

    private fun showAddDatabaseMenu(anchor: View) {
        val menu = PopupMenu(this, anchor)
        menu.menu.add(0, 1, 0, tr("打开文件", "Open File"))
        menu.menu.add(0, 2, 1, tr("新建数据库", "New Database"))
        if (BuildConfig.SYNC_ENABLED) {
            menu.menu.add(0, 3, 2, tr("连接远程", "Connect Remote"))
        }
        menu.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                1 -> pickDbLauncher.launch(arrayOf("*/*"))
                2 -> createDbLauncher.launch("WirePass.kdbx")
                3 -> showRemoteDialog(null)
            }
            true
        }
        menu.show()
    }

    private fun renderDatabases() {
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(18), dp(20), dp(18), dp(12))
        }
        val title = TextView(this).apply {
            text = "WirePass"
            textSize = 24f
            setTypeface(null, Typeface.BOLD)
            setTextColor(textColor)
        }
        header.addView(title, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        if (activeDbId != null) {
            header.addView(makeButton(tr("锁定", "Lock")) { lockVault(silent = false) })
        }
        val addBtn = makeButton("+", primary = true) {}
        addBtn.setOnClickListener { showAddDatabaseMenu(addBtn) }
        header.addView(addBtn, lpWrap(8))
        rootContainer.addView(header, lpMatchWrap())

        if (databases.isEmpty()) {
            val emptyBox = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                setPadding(dp(32), dp(32), dp(32), dp(32))
            }
            emptyBox.addView(TextView(this).apply {
                text = tr("没有数据库", "No Databases")
                textSize = 18f
                setTypeface(null, Typeface.BOLD)
                setTextColor(textColor)
                gravity = Gravity.CENTER
            }, lpMatchWrap())
            val cta = makeButton(tr("添加数据库", "Add Database"), primary = true) {}
            cta.setOnClickListener { showAddDatabaseMenu(cta) }
            emptyBox.addView(cta, lpWrap(0).apply { topMargin = dp(18) })
            rootContainer.addView(
                emptyBox,
                LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
            )
            return
        }

        val scroll = ScrollView(this)
        val list = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(4), dp(16), dp(24))
        }
        for (db in databases) {
            val isOpen = activeDbId == db.id
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                background = roundedBg(surfaceColor, if (isOpen) okColor else borderColor, 12)
                setPadding(dp(14), dp(14), dp(14), dp(14))
                setOnClickListener { openDatabaseTarget(db) }
                setOnLongClickListener {
                    AlertDialog.Builder(this@MainActivity)
                        .setTitle(db.name)
                        .setItems(arrayOf(tr("从列表移除", "Remove from List"))) { _, _ -> removeDatabase(db) }
                        .show()
                    true
                }
            }
            val icon = TextView(this).apply {
                text = if (db.isRemote) tr("云", "CL") else tr("库", "DB")
                textSize = 13f
                setTypeface(null, Typeface.BOLD)
                setTextColor(if (db.isRemote) cyanColor else accentColor)
                gravity = Gravity.CENTER
                background = roundedBg(surface2Color, if (db.isRemote) cyanColor else accentColor, 8)
            }
            row.addView(icon, LinearLayout.LayoutParams(dp(34), dp(34)).apply { marginEnd = dp(12) })

            val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            col.addView(TextView(this).apply {
                text = db.name
                textSize = 16f
                setTypeface(null, Typeface.BOLD)
                setTextColor(textColor)
            })
            col.addView(TextView(this).apply {
                text = displaySourceLabel(db.sourceLabel)
                textSize = 12f
                setTextColor(mutedColor)
            })
            row.addView(col, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))

            if (isOpen && isReadOnly) {
                row.addView(TextView(this).apply {
                    text = tr("只读", "Read-Only")
                    textSize = 11f
                    setTextColor(warnColor)
                    background = roundedBg(surface2Color, warnColor, 8)
                    setPadding(dp(7), dp(2), dp(7), dp(2))
                }, lpWrap(6))
            }
            row.addView(TextView(this).apply {
                text = if (isOpen) tr("已解锁", "Unlocked") else "›"
                textSize = if (isOpen) 12f else 18f
                setTextColor(if (isOpen) okColor else mutedColor)
            }, lpWrap(8))
            list.addView(row, lpMatchWrap(10))
        }
        scroll.addView(list)
        rootContainer.addView(
            scroll,
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        )
    }

    private fun renderUnlock() {
        val db = selectedDb()
        if (db == null) {
            screenMode = ScreenMode.DATABASES
            renderDatabases()
            return
        }
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(14), dp(18), dp(16), dp(8))
        }
        header.addView(makeButton(tr("‹ 返回", "‹ Back")) {
            screenMode = ScreenMode.DATABASES
            autoPromptedDbId = null
            render()
        })
        rootContainer.addView(header, lpMatchWrap())

        val scroll = ScrollView(this).apply { isFillViewport = true }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(24), dp(16), dp(24), dp(36))
        }

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBg(surfaceColor, borderColor, 16)
            setPadding(dp(18), dp(22), dp(18), dp(22))
        }
        card.addView(TextView(this).apply {
            text = db.name
            textSize = 20f
            setTypeface(null, Typeface.BOLD)
            setTextColor(textColor)
        }, lpMatchWrap())
        card.addView(TextView(this).apply {
            text = displaySourceLabel(db.sourceLabel)
            textSize = 12f
            setTextColor(mutedColor)
        }, lpMatchWrap(2))

        val canBio = canBiometricUnlock(db)
        if (canBio) {
            card.addView(makeButton(tr("生物识别解锁", "Unlock with Biometrics"), primary = true) {
                triggerBiometricUnlock(db)
            }, lpMatchWrap(18))
        }

        val passInput = makeInput(tr("主密码", "Master Password"), password = true)
        card.addView(passInput, lpMatchWrap(16))

        val roCheck = CheckBox(this).apply {
            text = tr("只读打开", "Open Read-Only")
            setTextColor(mutedColor)
            isChecked = unlockReadOnly
            setOnCheckedChangeListener { _, checked ->
                unlockReadOnly = checked
                db.preferReadOnly = checked
                persistDatabases()
            }
        }
        card.addView(roCheck, lpMatchWrap(10))

        card.addView(makeButton(tr("解锁", "Unlock"), primary = !canBio) {
            val pw = passInput.text.toString()
            if (pw.isEmpty() && db.keyUri == null) {
                toast(tr("请输入主密码", "Enter master password"))
                return@makeButton
            }
            passInput.text.clear()
            unlockWithPassword(db, pw, unlockReadOnly)
        }, lpMatchWrap(12))

        val keyRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val keyBtn = makeButton(if (db.keyName != null) tr("密钥：${db.keyName}", "Key: ${db.keyName}") else tr("密钥文件", "Key File")) {
            pendingKeyForDbId = db.id
            pickKeyLauncher.launch(arrayOf("*/*"))
        }
        keyRow.addView(keyBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        if (db.keyUri != null) {
            keyRow.addView(makeButton(tr("清除", "Clear")) {
                db.keyUri = null
                db.keyName = null
                persistDatabases()
                render()
            }, lpWrap(8))
        }
        card.addView(keyRow, lpMatchWrap(14))

        box.addView(card, lpMatchWrap())
        scroll.addView(box)
        rootContainer.addView(
            scroll,
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        )

        if (canBio && autoPromptedDbId != db.id) {
            autoPromptedDbId = db.id
            mainHandler.post { triggerBiometricUnlock(db) }
        }
    }

    private fun renderBrowser() {
        val db = activeDb()
        if (db == null) {
            screenMode = ScreenMode.DATABASES
            renderDatabases()
            return
        }
        val currentTitle = folderStack.lastOrNull()?.second ?: db.name

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(16), dp(12), dp(8))
        }
        header.addView(makeButton("‹") {
            if (folderStack.size > 1) {
                folderStack.removeAt(folderStack.lastIndex)
                searchQuery = ""
                render()
                loadCurrentFolder()
            } else {
                screenMode = ScreenMode.DATABASES
                render()
            }
        })
        header.addView(TextView(this).apply {
            text = currentTitle
            textSize = 18f
            setTypeface(null, Typeface.BOLD)
            setTextColor(textColor)
            setSingleLine(true)
            setPadding(dp(10), 0, dp(6), 0)
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))

        if (isReadOnly) {
            header.addView(TextView(this).apply {
                text = tr("只读", "Read-Only")
                textSize = 11f
                setTextColor(warnColor)
                background = roundedBg(surface2Color, warnColor, 8)
                setPadding(dp(8), dp(4), dp(8), dp(4))
            }, lpWrap(4))
        }
        if (pendingCompositeKey != null && !hasQuickUnlock(db.id) && canUseBiometrics()) {
            header.addView(makeButton(tr("指纹", "Bio")) { triggerBiometricEnroll(db) }, lpWrap(6))
        }
        if (BuildConfig.SYNC_ENABLED && db.isRemote && !isReadOnly) {
            header.addView(makeButton(tr("同步", "Sync")) { showRemoteDialog(db) }, lpWrap(6))
        }
        if (!isReadOnly) {
            val plusBtn = makeButton("+", primary = true) {}
            plusBtn.setOnClickListener {
                val menu = PopupMenu(this, plusBtn)
                menu.menu.add(0, 1, 0, tr("新建条目", "New Entry"))
                menu.menu.add(0, 2, 1, tr("新建文件夹", "New Folder"))
                menu.setOnMenuItemClickListener { item ->
                    when (item.itemId) {
                        1 -> showEntryEditor(null)
                        2 -> showNewFolderDialog()
                    }
                    true
                }
                menu.show()
            }
            header.addView(plusBtn, lpWrap(6))
        }
        header.addView(makeButton(tr("锁定", "Lock")) { lockVault(silent = false) }, lpWrap(6))
        rootContainer.addView(header, lpMatchWrap())

        val searchBox = makeInput(tr("搜索", "Search"), password = false, initial = searchQuery).apply {
            setSelection(text.length)
        }
        val listHolder = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(24))
        }
        listHolderRef = listHolder
        searchBox.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                val next = s?.toString()?.trim().orEmpty()
                if (next == searchQuery) return
                searchQuery = next
                if (next.isEmpty()) {
                    searchResults = emptyList()
                    populateBrowserList()
                } else {
                    runSearch(next)
                }
            }
        })
        rootContainer.addView(
            searchBox,
            lpMatchWrap(2).apply { marginStart = dp(16); marginEnd = dp(16) }
        )

        val scroll = ScrollView(this)
        populateBrowserList()
        scroll.addView(listHolder)
        rootContainer.addView(
            scroll,
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        )
    }

    private fun displayGroupPath(raw: String): String {
        val parts = raw.split("/").filter { it.isNotEmpty() }
        return if (parts.size > 1) parts.drop(1).joinToString(" / ") else raw
    }

    private fun populateBrowserList() {
        val holder = listHolderRef ?: return
        holder.removeAllViews()
        val searching = searchQuery.isNotEmpty()
        if (searching) {
            if (searchResults.isEmpty()) {
                holder.addView(emptyTextView(tr("没有匹配结果", "No matching results")), lpMatchWrap())
                return
            }
            for (item in searchResults) {
                holder.addView(buildEntryRow(item, showGroup = true), lpMatchWrap(8))
            }
            return
        }
        if (currentFolders.isEmpty() && currentEntries.isEmpty()) {
            holder.addView(emptyTextView(tr("空文件夹", "Empty folder")), lpMatchWrap())
            return
        }
        for (folder in currentFolders) {
            holder.addView(buildFolderRow(folder), lpMatchWrap(8))
        }
        for (item in currentEntries) {
            holder.addView(buildEntryRow(item, showGroup = false), lpMatchWrap(8))
        }
    }

    private fun emptyTextView(label: String): TextView = TextView(this).apply {
        text = label
        setTextColor(mutedColor)
        gravity = Gravity.CENTER
        setPadding(0, dp(48), 0, 0)
    }

    private fun buildFolderRow(folder: FolderRow): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = roundedBg(surfaceColor, borderColor, 12)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            setOnClickListener {
                folderStack.add(folder.id to folder.name)
                render()
                loadCurrentFolder()
            }
        }
        val icon = TextView(this).apply {
            text = if (folder.isRecycleBin) tr("删", "T") else tr("夹", "F")
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            setTextColor(if (folder.isRecycleBin) mutedColor else accentColor)
            gravity = Gravity.CENTER
            background = roundedBg(surface2Color, if (folder.isRecycleBin) borderColor else accentColor, 7)
        }
        row.addView(icon, LinearLayout.LayoutParams(dp(28), dp(28)).apply { marginEnd = dp(12) })
        row.addView(TextView(this).apply {
            text = folder.name
            textSize = 15f
            setTextColor(textColor)
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        row.addView(TextView(this).apply {
            text = "${folder.entryCount + folder.folderCount}  ›"
            textSize = 13f
            setTextColor(mutedColor)
        })
        return row
    }

    private fun buildEntryRow(item: EntryRow, showGroup: Boolean): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = roundedBg(surfaceColor, borderColor, 12)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            setOnClickListener { openEntryDetail(item.id) }
        }
        val textCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        textCol.addView(TextView(this).apply {
            text = item.title
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            setTextColor(textColor)
        })
        val sub = item.username.ifEmpty { item.url }
        if (sub.isNotEmpty()) {
            textCol.addView(TextView(this).apply {
                text = sub
                textSize = 12f
                setTextColor(mutedColor)
            })
        }
        if (showGroup && item.group.isNotEmpty()) {
            textCol.addView(TextView(this).apply {
                text = displayGroupPath(item.group)
                textSize = 11f
                setTextColor(mutedColor)
            })
        }
        if (item.matchSnippet.isNotEmpty()) {
            textCol.addView(TextView(this).apply {
                text = item.matchSnippet
                textSize = 11f
                setTextColor(accentColor)
            })
        }
        row.addView(textCol, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        if (item.hasTotp) {
            row.addView(TextView(this).apply {
                text = "2FA"
                textSize = 11f
                setTextColor(okColor)
                background = roundedBg(surface2Color, okColor, 8)
                setPadding(dp(8), dp(2), dp(8), dp(2))
            })
        }
        return row
    }

    private fun parseEntryArray(arr: JSONArray?): List<EntryRow> {
        if (arr == null) return emptyList()
        val out = mutableListOf<EntryRow>()
        for (i in 0 until arr.length()) {
            val e = arr.optJSONObject(i) ?: continue
            out.add(
                EntryRow(
                    id = e.optString("id"),
                    title = e.optString("title"),
                    username = e.optString("username"),
                    url = e.optString("url"),
                    group = e.optString("group"),
                    hasTotp = e.optBoolean("has_totp", false),
                    matchSnippet = e.optString("match_snippet", "")
                )
            )
        }
        return out
    }

    private fun loadCurrentFolder() {
        val targetId = folderStack.lastOrNull()?.first
        worker.execute {
            val parsed = WirePassFfi.unwrap(WirePassFfi.sessionBrowse(targetId))
            mainHandler.post {
                parsed.onSuccess { data ->
                    val obj = data as JSONObject
                    currentGroupId = obj.optString("group_id").ifEmpty { targetId }
                    val fArr = obj.optJSONArray("folders") ?: JSONArray()
                    val folders = mutableListOf<FolderRow>()
                    for (i in 0 until fArr.length()) {
                        val f = fArr.optJSONObject(i) ?: continue
                        folders.add(
                            FolderRow(
                                id = f.optString("id"),
                                name = f.optString("name"),
                                entryCount = f.optInt("entry_count", 0),
                                folderCount = f.optInt("folder_count", 0),
                                isRecycleBin = f.optBoolean("is_recycle_bin", false)
                            )
                        )
                    }
                    currentFolders = folders
                    currentEntries = parseEntryArray(obj.optJSONArray("entries"))
                    populateBrowserList()
                }.onFailure { err ->
                    toast(err.message ?: tr("读取失败", "Failed to load"))
                }
            }
        }
    }

    private fun runSearch(query: String) {
        val seq = ++searchSeq
        worker.execute {
            val parsed = WirePassFfi.unwrap(WirePassFfi.sessionSearch(query))
            mainHandler.post {
                if (seq != searchSeq || searchQuery != query) return@post
                parsed.onSuccess { data ->
                    searchResults = parseEntryArray(data as? JSONArray)
                    populateBrowserList()
                }
            }
        }
    }

    private fun showNewFolderDialog() {
        if (isReadOnly) return
        val input = makeInput(tr("名称", "Name"))
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(14), dp(20), dp(8))
            addView(input, lpMatchWrap())
        }
        AlertDialog.Builder(this)
            .setTitle(tr("新建文件夹", "New Folder"))
            .setView(box)
            .setNegativeButton(tr("取消", "Cancel"), null)
            .setPositiveButton(tr("创建", "Create")) { _, _ ->
                val name = input.text.toString().trim()
                if (name.isEmpty()) return@setPositiveButton
                val parentId = currentGroupId ?: folderStack.lastOrNull()?.first
                worker.execute {
                    val res = WirePassFfi.unwrap(WirePassFfi.sessionCreateGroup(parentId, name))
                    if (res.isSuccess) flushDb()
                    mainHandler.post {
                        res.onSuccess {
                            toast(tr("已新建文件夹", "Folder created"))
                            loadCurrentFolder()
                        }.onFailure { err ->
                            toast(err.message ?: tr("创建失败", "Failed to create"))
                        }
                    }
                }
            }
            .show()
    }

    private fun showCreatePasswordDialog(targetUri: Uri) {
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(16), dp(20), dp(8))
        }
        val defaultName = displayNameOf(targetUri)
            .replace(Regex("\\.kdbx$", RegexOption.IGNORE_CASE), "")
            .ifBlank { "WirePass" }
        val nameInput = makeInput(tr("名称", "Name"), initial = defaultName)
        val pwInput = makeInput(tr("主密码", "Master Password"), password = true)
        val confirmInput = makeInput(tr("确认主密码", "Confirm Master Password"), password = true)
        layout.addView(nameInput, lpMatchWrap())
        layout.addView(pwInput, lpMatchWrap(10))
        layout.addView(confirmInput, lpMatchWrap(10))

        AlertDialog.Builder(this)
            .setTitle(tr("新建数据库", "New Database"))
            .setView(layout)
            .setNegativeButton(tr("取消", "Cancel"), null)
            .setPositiveButton(tr("创建", "Create")) { _, _ ->
                val pw = pwInput.text.toString()
                if (pw.length < 8) {
                    toast(tr("主密码至少 8 位", "Master password must be at least 8 characters"))
                    return@setPositiveButton
                }
                if (pw != confirmInput.text.toString()) {
                    toast(tr("两次输入不一致", "Passwords do not match"))
                    return@setPositiveButton
                }
                val name = nameInput.text.toString().trim().ifEmpty { "WirePass" }
                worker.execute {
                    if (activeDbId != null) {
                        runCatching { WirePassFfi.sessionLock() }
                    }
                    val raw = WirePassFfi.sessionCreateDb(activeDbFile.absolutePath, name, pw, null)
                    val parsed = WirePassFfi.unwrap(raw)
                    if (parsed.isSuccess) {
                        contentResolver.openOutputStream(targetUri, "wt")?.use { out ->
                            FileInputStream(activeDbFile).use { inp -> inp.copyTo(out) }
                        }
                    }
                    mainHandler.post {
                        parsed.onSuccess { data ->
                            val added = addFileDatabase(targetUri)
                            added.name = name
                            persistDatabases()
                            finishUnlock(added, data as JSONObject, readOnly = false)
                            toast(tr("已创建", "Created"))
                        }.onFailure { err ->
                            toast(err.message ?: tr("创建失败", "Failed to create"))
                        }
                    }
                }
            }
            .show()
    }

    private fun unlockWithPassword(db: SavedDb, password: String, readOnly: Boolean) {
        toast(tr("正在解锁…", "Unlocking…"))
        worker.execute {
            try {
                if (activeDbId != null) {
                    runCatching { WirePassFfi.sessionLock() }
                }
                val (dbFile, kfFile) = stageInputFiles(db)
                val pw = password.ifEmpty { null }
                val raw = if (db.isRemote) {
                    val cache = remoteCacheFile(db.id)
                    val hasCache = cache.exists()
                    if (readOnly && hasCache) {
                        WirePassFfi.sessionOpen(dbFile.absolutePath, pw, kfFile?.absolutePath)
                    } else {
                        val cfg = prefs.getString("sync_cfg_${db.id}", null)
                            ?: throw IllegalStateException(tr("缺少远程连接配置", "Missing remote connection settings"))
                        val r = WirePassFfi.sessionOpenRemote(dbFile.absolutePath, cfg, pw, kfFile?.absolutePath)
                        if (WirePassFfi.unwrap(r).isSuccess && (!readOnly || !hasCache)) {
                            FileInputStream(activeDbFile).use { inp ->
                                FileOutputStream(cache).use { out -> inp.copyTo(out) }
                            }
                        }
                        r
                    }
                } else {
                    WirePassFfi.sessionOpen(dbFile.absolutePath, pw, kfFile?.absolutePath)
                }
                val parsed = WirePassFfi.unwrap(raw)
                if (parsed.isSuccess) {
                    WirePassFfi.sessionSetReadOnly(readOnly)
                }
                mainHandler.post {
                    parsed.onSuccess { data ->
                        finishUnlock(db, data as JSONObject, readOnly)
                    }.onFailure { err ->
                        wipeStagedFiles()
                        toast(err.message ?: tr("解锁失败", "Unlock failed"))
                    }
                }
            } catch (err: Exception) {
                mainHandler.post { toast(err.message ?: tr("读取失败", "Failed to load")) }
            }
        }
    }

    private fun unlockWithCompositeKey(db: SavedDb, compositeKeyB64: String, readOnly: Boolean) {
        toast(tr("正在解锁…", "Unlocking…"))
        worker.execute {
            try {
                if (activeDbId != null) {
                    runCatching { WirePassFfi.sessionLock() }
                }
                val (dbFile, _) = stageInputFiles(db)
                if (!dbFile.exists()) {
                    throw IllegalStateException(tr("首次打开请使用主密码", "Use master password for first open"))
                }
                val raw = WirePassFfi.sessionOpenWithKey(dbFile.absolutePath, compositeKeyB64)
                val parsed = WirePassFfi.unwrap(raw)
                if (parsed.isSuccess) {
                    WirePassFfi.sessionSetReadOnly(readOnly)
                }
                mainHandler.post {
                    parsed.onSuccess { data ->
                        finishUnlock(db, data as JSONObject, readOnly)
                    }.onFailure { err ->
                        wipeStagedFiles()
                        toast(err.message ?: tr("快速解锁失败", "Quick unlock failed"))
                    }
                }
            } catch (err: Exception) {
                mainHandler.post { toast(err.message ?: tr("读取失败", "Failed to load")) }
            }
        }
    }

    private fun finishUnlock(db: SavedDb, obj: JSONObject, readOnly: Boolean) {
        val comp = obj.optString("composite_key_b64", "")
        pendingCompositeKey = comp.ifEmpty { null }
        activeDbId = db.id
        selectedDbId = db.id
        isReadOnly = readOnly
        searchQuery = ""
        searchResults = emptyList()
        currentFolders = emptyList()
        currentEntries = emptyList()
        folderStack.clear()
        folderStack.add(null to db.name)
        screenMode = ScreenMode.BROWSER
        render()
        loadCurrentFolder()
    }

    private fun lockVault(silent: Boolean) {
        activeDbId = null
        isReadOnly = false
        pendingCompositeKey = null
        currentGroupId = null
        currentFolders = emptyList()
        currentEntries = emptyList()
        searchResults = emptyList()
        searchQuery = ""
        folderStack.clear()
        runCatching { WirePassFfi.sessionLock() }
        wipeStagedFiles()
        clearClipboardIfOurs()
        screenMode = ScreenMode.DATABASES
        if (!silent) {
            render()
            toast(tr("已锁定", "Locked"))
        }
    }

    private fun openEntryDetail(uuid: String) {
        worker.execute {
            val parsed = WirePassFfi.unwrap(WirePassFfi.sessionGetEntry(uuid))
            mainHandler.post {
                parsed.onSuccess { data -> showEntryDetailDialog(data as JSONObject) }
                    .onFailure { err -> toast(err.message ?: tr("读取失败", "Failed to load")) }
            }
        }
    }

    private fun showEntryDetailDialog(detail: JSONObject) {
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(14), dp(20), dp(8))
        }
        val username = detail.optString("username")
        val password = detail.optString("password")
        val url = detail.optString("url")
        val notes = detail.optString("notes")
        val totp = detail.optString("totp")
        val remaining = detail.optInt("totp_remaining_secs", 0)
        var revealed = false

        if (username.isNotEmpty()) {
            layout.addView(TextView(this).apply {
                text = tr("账号：$username", "Username: $username")
                setTextColor(textColor)
                setPadding(0, dp(4), 0, dp(4))
            })
        }
        val masked = maskPassword(password)
        val passView = TextView(this).apply {
            text = tr("密码：$masked", "Password: $masked")
            setTextColor(textColor)
            typeface = Typeface.MONOSPACE
            setPadding(0, dp(6), 0, dp(6))
            if (password.isNotEmpty()) {
                setOnClickListener {
                    revealed = !revealed
                    text = if (revealed) tr("密码：$password", "Password: $password") else tr("密码：$masked", "Password: $masked")
                }
            }
        }
        layout.addView(passView)

        if (totp.isNotEmpty()) {
            val totpBtn = makeButton(tr("验证码：$totp · ${remaining}s", "TOTP: $totp · ${remaining}s")) {
                copySensitive("WirePass", totp)
            }
            layout.addView(totpBtn, lpMatchWrap(6))
        }
        if (url.isNotEmpty()) {
            layout.addView(TextView(this).apply {
                text = tr("网址：$url", "URL: $url")
                setTextColor(mutedColor)
                setPadding(0, dp(6), 0, dp(2))
            })
        }
        if (notes.isNotEmpty()) {
            layout.addView(TextView(this).apply {
                text = notes
                setTextColor(mutedColor)
                setPadding(0, dp(8), 0, dp(2))
            })
        }

        if (password.isNotEmpty() || username.isNotEmpty()) {
            val actions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            if (password.isNotEmpty()) {
                actions.addView(
                    makeButton(tr("复制密码", "Copy Password"), primary = true) { copySensitive("WirePass", password) },
                    LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                        if (username.isNotEmpty()) marginEnd = dp(6)
                    }
                )
            }
            if (username.isNotEmpty()) {
                actions.addView(
                    makeButton(tr("复制账号", "Copy Username")) { copyPlain("WirePass", username) },
                    LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                )
            }
            layout.addView(actions, lpMatchWrap(14))
        }

        val uuid = detail.optString("id")
        val builder = AlertDialog.Builder(this)
            .setTitle(detail.optString("title"))
            .setView(layout)
            .setNegativeButton(tr("关闭", "Close"), null)
        if (!isReadOnly) {
            builder.setPositiveButton(tr("编辑", "Edit")) { _, _ -> showEntryEditor(detail) }
            builder.setNeutralButton(tr("删除", "Delete")) { _, _ -> deleteEntry(uuid) }
        }
        builder.show()
    }

    private fun showEntryEditor(existing: JSONObject?) {
        if (isReadOnly) return
        val scroll = ScrollView(this)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(14), dp(20), dp(8))
        }
        val titleInput = makeInput(tr("标题", "Title"), initial = existing?.optString("title").orEmpty())
        val userInput = makeInput(tr("账号", "Username"), initial = existing?.optString("username").orEmpty())
        val passRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val passInput = makeInput(tr("密码", "Password"), password = false, initial = existing?.optString("password").orEmpty())
        val genBtn = makeButton(tr("生成", "Generate")) {
            worker.execute {
                val res = WirePassFfi.unwrap(WirePassFfi.generatePassword(24, true, false, 0))
                mainHandler.post {
                    res.onSuccess { d -> passInput.setText((d as JSONObject).optString("value")) }
                }
            }
        }
        passRow.addView(
            passInput,
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) }
        )
        passRow.addView(genBtn)
        val urlInput = makeInput(tr("网址", "URL"), initial = existing?.optString("url").orEmpty())
        val totpInput = makeInput(tr("动态验证码密钥", "TOTP Secret"), initial = existing?.optString("totp_secret").orEmpty())
        val notesInput = makeInput(tr("备注", "Notes"), initial = existing?.optString("notes").orEmpty())

        layout.addView(titleInput, lpMatchWrap())
        layout.addView(userInput, lpMatchWrap(8))
        layout.addView(passRow, lpMatchWrap(8))
        layout.addView(urlInput, lpMatchWrap(8))
        layout.addView(totpInput, lpMatchWrap(8))
        layout.addView(notesInput, lpMatchWrap(8))
        scroll.addView(layout)

        val targetGroupId = currentGroupId ?: folderStack.lastOrNull()?.first
        AlertDialog.Builder(this)
            .setTitle(if (existing == null) tr("新建条目", "New Entry") else tr("编辑条目", "Edit Entry"))
            .setView(scroll)
            .setNegativeButton(tr("取消", "Cancel"), null)
            .setPositiveButton(tr("保存", "Save")) { _, _ ->
                val payload = JSONObject().apply {
                    existing?.optString("id")?.takeIf { it.isNotEmpty() }?.let { put("id", it) }
                    if (existing == null && targetGroupId != null) {
                        put("group_id", targetGroupId)
                    }
                    put("title", titleInput.text.toString())
                    put("username", userInput.text.toString())
                    put("password", passInput.text.toString())
                    put("url", urlInput.text.toString())
                    put("totp_secret", totpInput.text.toString())
                    put("notes", notesInput.text.toString())
                }
                worker.execute {
                    val res = WirePassFfi.unwrap(WirePassFfi.sessionSaveEntry(payload.toString()))
                    if (res.isSuccess) flushDb()
                    mainHandler.post {
                        res.onSuccess {
                            toast(tr("已保存", "Saved"))
                            loadCurrentFolder()
                            if (searchQuery.isNotEmpty()) runSearch(searchQuery)
                        }.onFailure { err ->
                            toast(err.message ?: tr("保存失败", "Failed to save"))
                        }
                    }
                }
            }
            .show()
    }

    private fun deleteEntry(uuid: String) {
        if (isReadOnly) return
        worker.execute {
            val res = WirePassFfi.unwrap(WirePassFfi.sessionDeleteEntry(uuid, false))
            if (res.isSuccess) flushDb()
            mainHandler.post {
                res.onSuccess {
                    toast(tr("已移入回收站", "Moved to Recycle Bin"))
                    loadCurrentFolder()
                    if (searchQuery.isNotEmpty()) runSearch(searchQuery)
                }.onFailure { err ->
                    toast(err.message ?: tr("删除失败", "Failed to delete"))
                }
            }
        }
    }

    private fun showRemoteDialog(editingDb: SavedDb?) {
        val scroll = ScrollView(this)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(14), dp(20), dp(8))
        }
        val kinds = listOf("webdav", "s3", "onedrive", "google_drive", "dropbox")
        val labels = listOf("WebDAV", "S3", "OneDrive", "Google Drive", "Dropbox")
        val savedJson = editingDb?.let { prefs.getString("sync_cfg_${it.id}", null) }
        val saved = savedJson?.let { runCatching { JSONObject(it) }.getOrNull() }

        val nameInput = makeInput(tr("名称", "Name"), initial = editingDb?.name.orEmpty())
        if (editingDb == null) {
            layout.addView(nameInput, lpMatchWrap())
        }
        val spinner = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, labels)
            val idx = kinds.indexOf(saved?.optString("kind", "webdav") ?: "webdav")
            if (idx >= 0) setSelection(idx)
        }
        layout.addView(spinner, lpMatchWrap(if (editingDb == null) 10 else 0))

        val field1 = makeInput(tr("地址 / 路径", "URL / Path"))
        val field2 = makeInput(tr("用户名 / Bucket / Client ID", "Username / Bucket / Client ID"))
        val field3 = makeInput(tr("密码 / Access Key / Access Token", "Password / Access Key / Access Token"), password = true)
        val field4 = makeInput("Secret Key / Refresh Token", password = true)
        val field5 = makeInput(tr("Region:对象路径", "Region:Object Key"))
        layout.addView(field1, lpMatchWrap(10))
        layout.addView(field2, lpMatchWrap(8))
        layout.addView(field3, lpMatchWrap(8))
        layout.addView(field4, lpMatchWrap(8))
        layout.addView(field5, lpMatchWrap(8))

        fun applyKindHints(kind: String) {
            val src = if (saved?.optString("kind") == kind) saved else null
            when (kind) {
                "webdav" -> {
                    field1.hint = tr("WebDAV 地址", "WebDAV URL")
                    field1.setText(src?.optString("url").orEmpty())
                    field2.hint = tr("用户名", "Username")
                    field2.setText(src?.optString("username").orEmpty())
                    field3.hint = tr("密码", "Password")
                    field3.setText(src?.optString("password").orEmpty())
                    field4.hint = tr("Bearer 令牌", "Bearer Token")
                    field4.setText(src?.optString("bearer_token").orEmpty())
                    field5.visibility = View.GONE
                }
                "s3" -> {
                    field1.hint = "Endpoint"
                    field1.setText(src?.optString("endpoint").orEmpty())
                    field2.hint = "Bucket"
                    field2.setText(src?.optString("bucket").orEmpty())
                    field3.hint = "Access Key ID"
                    field3.setText(src?.optString("access_key_id").orEmpty())
                    field4.hint = "Secret Access Key"
                    field4.setText(src?.optString("secret_access_key").orEmpty())
                    field5.visibility = View.VISIBLE
                    field5.hint = tr("Region:对象路径", "Region:Object Key")
                    field5.setText(
                        if (src != null) "${src.optString("region", "auto")}:${src.optString("key", "WirePass.kdbx")}" else "auto:WirePass.kdbx"
                    )
                }
                else -> {
                    field1.hint = if (kind == "google_drive") tr("文件名", "File Name") else tr("远程路径", "Remote Path")
                    field1.setText(
                        src?.optString(if (kind == "google_drive") "file_name" else "remote_path")
                            ?: if (kind == "dropbox") "/WirePass.kdbx" else "WirePass.kdbx"
                    )
                    field2.hint = "Client ID"
                    field2.setText(src?.optString("client_id").orEmpty())
                    field3.hint = "Access Token"
                    field3.setText(src?.optString("access_token").orEmpty())
                    field4.hint = "Refresh Token"
                    field4.setText(src?.optString("refresh_token").orEmpty())
                    field5.visibility = View.GONE
                }
            }
        }

        spinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, pos: Int, id: Long) {
                applyKindHints(kinds[pos])
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        fun buildTarget(): Pair<String, String> {
            val kind = kinds[spinner.selectedItemPosition]
            val obj = JSONObject().put("kind", kind)
            when (kind) {
                "webdav" -> {
                    obj.put("url", field1.text.toString().trim())
                    obj.put("username", field2.text.toString())
                    obj.put("password", field3.text.toString())
                    obj.put("bearer_token", field4.text.toString())
                    obj.put("allow_insecure_http", false)
                }
                "s3" -> {
                    val parts = field5.text.toString().split(":", limit = 2)
                    obj.put("endpoint", field1.text.toString().trim())
                    obj.put("bucket", field2.text.toString().trim())
                    obj.put("access_key_id", field3.text.toString().trim())
                    obj.put("secret_access_key", field4.text.toString().trim())
                    obj.put("region", parts.getOrElse(0) { "auto" }.ifBlank { "auto" })
                    obj.put("key", parts.getOrElse(1) { "WirePass.kdbx" }.ifBlank { "WirePass.kdbx" })
                    obj.put("path_style", true)
                }
                "google_drive" -> {
                    obj.put("file_name", field1.text.toString().trim())
                    obj.put("client_id", field2.text.toString().trim())
                    obj.put("access_token", field3.text.toString().trim())
                    obj.put("refresh_token", field4.text.toString().trim())
                }
                else -> {
                    obj.put("remote_path", field1.text.toString().trim())
                    obj.put("client_id", field2.text.toString().trim())
                    obj.put("access_token", field3.text.toString().trim())
                    obj.put("refresh_token", field4.text.toString().trim())
                }
            }
            return kind to obj.toString()
        }

        scroll.addView(layout)
        AlertDialog.Builder(this)
            .setTitle(if (editingDb == null) tr("连接远程", "Connect Remote") else tr("同步设置", "Sync Settings"))
            .setView(scroll)
            .setNegativeButton(tr("取消", "Cancel"), null)
            .setNeutralButton(tr("测试", "Test")) { _, _ ->
                val (_, cfg) = buildTarget()
                worker.execute {
                    val res = WirePassFfi.unwrap(WirePassFfi.syncTest(cfg))
                    mainHandler.post {
                        res.onSuccess { toast(tr("连接正常", "Connection OK")) }
                            .onFailure { err -> toast(err.message ?: tr("连接失败", "Connection failed")) }
                    }
                }
            }
            .setPositiveButton(if (editingDb == null) tr("添加", "Add") else tr("保存并同步", "Save & Sync")) { _, _ ->
                val (kind, cfg) = buildTarget()
                if (editingDb == null) {
                    val displayName = nameInput.text.toString().trim().ifEmpty { providerLabel(kind) }
                    val created = SavedDb(
                        id = UUID.randomUUID().toString(),
                        name = displayName,
                        sourceKind = kind,
                        sourceLabel = providerLabel(kind),
                        dbUri = null,
                        keyUri = null,
                        keyName = null,
                        lastEtag = null,
                        preferReadOnly = false
                    )
                    prefs.edit().putString("sync_cfg_${created.id}", cfg).apply()
                    databases.add(created)
                    persistDatabases()
                    openDatabaseTarget(created)
                } else {
                    prefs.edit().putString("sync_cfg_${editingDb.id}", cfg).apply()
                    editingDb.sourceKind = kind
                    editingDb.sourceLabel = providerLabel(kind)
                    persistDatabases()
                    if (activeDbId == editingDb.id && !isReadOnly) {
                        toast(tr("正在同步…", "Syncing…"))
                        worker.execute {
                            val res = WirePassFfi.unwrap(WirePassFfi.sessionSync(cfg, editingDb.lastEtag))
                            if (res.isSuccess) {
                                val d = res.getOrNull() as? JSONObject
                                d?.optString("etag")?.takeIf { it.isNotEmpty() }?.let {
                                    editingDb.lastEtag = it
                                    persistDatabases()
                                }
                                flushDb(editingDb)
                            }
                            mainHandler.post {
                                res.onSuccess {
                                    toast(tr("同步完成", "Sync complete"))
                                    loadCurrentFolder()
                                }.onFailure { err ->
                                    toast(err.message ?: tr("同步失败", "Sync failed"))
                                }
                            }
                        }
                    }
                }
            }
            .show()
    }

    private fun canUseBiometrics(): Boolean {
        val mgr = BiometricManager.from(this)
        return mgr.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    private fun hasQuickUnlock(databaseId: String): Boolean {
        return !prefs.getString("qu_ct_$databaseId", null).isNullOrEmpty() &&
            !prefs.getString("qu_iv_$databaseId", null).isNullOrEmpty()
    }

    private fun canBiometricUnlock(db: SavedDb): Boolean {
        if (!canUseBiometrics() || !hasQuickUnlock(db.id)) return false
        return if (db.isRemote) remoteCacheFile(db.id).exists() else db.dbUri != null
    }

    private fun clearQuickUnlock(databaseId: String) {
        prefs.edit().remove("qu_ct_$databaseId").remove("qu_iv_$databaseId").apply()
        runCatching { keyWrapper.deleteKey(databaseId) }
    }

    private fun triggerBiometricEnroll(db: SavedDb) {
        val secret = pendingCompositeKey ?: return
        val cipher = runCatching { keyWrapper.wrapCipher(db.id) }.getOrElse {
            toast(tr("无法初始化硬件密钥", "Unable to initialize hardware key"))
            return
        }
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authed = result.cryptoObject?.cipher ?: return
                    val ct = authed.doFinal(secret.toByteArray(StandardCharsets.UTF_8))
                    val iv = authed.iv
                    prefs.edit()
                        .putString("qu_ct_${db.id}", Base64.encodeToString(ct, Base64.NO_WRAP))
                        .putString("qu_iv_${db.id}", Base64.encodeToString(iv, Base64.NO_WRAP))
                        .apply()
                    pendingCompositeKey = null
                    toast(tr("已启用生物识别解锁", "Biometric unlock enabled"))
                    render()
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(tr("启用生物识别解锁", "Enable Biometric Unlock"))
            .setNegativeButtonText(tr("取消", "Cancel"))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun triggerBiometricUnlock(db: SavedDb) {
        val ctB64 = prefs.getString("qu_ct_${db.id}", null) ?: return
        val ivB64 = prefs.getString("qu_iv_${db.id}", null) ?: return
        val iv = Base64.decode(ivB64, Base64.NO_WRAP)
        val ct = Base64.decode(ctB64, Base64.NO_WRAP)
        val cipher = runCatching { keyWrapper.unwrapCipher(db.id, iv) }.getOrElse {
            clearQuickUnlock(db.id)
            toast(tr("生物识别凭据已失效，请使用主密码", "Biometric credential expired. Use master password."))
            render()
            return
        }
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authed = result.cryptoObject?.cipher ?: return
                    val plain = authed.doFinal(ct)
                    val keyB64 = String(plain, StandardCharsets.UTF_8)
                    plain.fill(0)
                    unlockWithCompositeKey(db, keyB64, unlockReadOnly)
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(tr("解锁 ${db.name}", "Unlock ${db.name}"))
            .setNegativeButtonText(tr("使用主密码", "Use Master Password"))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun sha256Hex(text: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(StandardCharsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun copyPlain(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        toast(tr("已复制", "Copied"))
    }

    private fun copySensitive(label: String, text: String) {
        if (text.isEmpty()) return
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText(label, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        cm.setPrimaryClip(clip)
        lastCopiedHash = sha256Hex(text)
        clearClipRunnable?.let { mainHandler.removeCallbacks(it) }
        val task = Runnable { clearClipboardIfOurs() }
        clearClipRunnable = task
        mainHandler.postDelayed(task, 20_000L)
        toast(tr("已复制，20 秒后清空", "Copied; clears in 20s"))
    }

    private fun clearClipboardIfOurs() {
        val expected = lastCopiedHash ?: return
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val current = cm.primaryClip?.getItemAt(0)?.text?.toString()
        if (current != null && sha256Hex(current) == expected) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                cm.clearPrimaryClip()
            } else {
                cm.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
        lastCopiedHash = null
    }
}
