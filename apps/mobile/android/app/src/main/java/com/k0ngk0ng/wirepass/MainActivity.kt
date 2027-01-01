package com.k0ngk0ng.wirepass

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.BitmapFactory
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
import android.provider.Settings
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.util.Base64
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.ScrollView
import android.widget.SeekBar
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
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.Executors
import kotlin.math.log2
import kotlin.math.min
import kotlin.math.roundToInt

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

data class SearchFolderRow(
    val id: String,
    val name: String,
    val path: String,
    val entryCount: Int
)

data class EntryRow(
    val id: String,
    val title: String,
    val username: String,
    val url: String,
    val urls: List<String>,
    val group: String,
    val hasTotp: Boolean,
    val attachmentCount: Int,
    val matchSnippet: String
)

data class AttachmentMeta(
    val name: String,
    val sizeBytes: Long,
    val mimeType: String,
    val previewKind: String
)

data class HistorySnapshot(
    val index: Int,
    val title: String,
    val username: String,
    val password: String,
    val url: String,
    val urls: List<String>,
    val notes: String,
    val tags: List<String>,
    val totpSecret: String,
    val sshPrivateKeyPresent: Boolean,
    val customFields: List<Pair<String, String>>,
    val attachments: List<AttachmentMeta>,
    val updatedAt: String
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
    private val dangerColor = Color.parseColor("#EF4444")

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
    private var allGroups: List<SearchFolderRow> = emptyList()
    private var currentFolders: List<FolderRow> = emptyList()
    private var currentEntries: List<EntryRow> = emptyList()
    private var searchResults: List<EntryRow> = emptyList()
    private var searchQuery = ""
    private var listHolderRef: LinearLayout? = null
    private var searchSeq = 0

    private var backgroundedAt = 0L
    private var lastCopiedHash: String? = null
    private var clearClipRunnable: Runnable? = null
    private var currentDetailDialog: AlertDialog? = null
    private var pendingExportBytes: ByteArray? = null
    private var pendingImportEntryUuid: String? = null
    private var pendingImportOnUpdated: ((JSONObject) -> Unit)? = null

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

    private val exportAttachmentLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
            val bytes = pendingExportBytes
            pendingExportBytes = null
            if (uri != null && bytes != null) {
                worker.execute {
                    val result = runCatching {
                        contentResolver.openOutputStream(uri, "wt")?.use { out ->
                            out.write(bytes)
                        } ?: throw IllegalStateException(tr("无法写入文件", "Cannot write file"))
                    }
                    mainHandler.post {
                        result.onSuccess {
                            toast(tr("已保存附件", "Attachment saved"))
                        }.onFailure { err ->
                            toast(err.message ?: tr("保存失败", "Failed to save"))
                        }
                    }
                }
            }
        }

    private val importAttachmentLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            val entryUuid = pendingImportEntryUuid
            val onUpdated = pendingImportOnUpdated
            pendingImportEntryUuid = null
            pendingImportOnUpdated = null
            if (uri != null && entryUuid != null && !isReadOnly) {
                worker.execute {
                    val ffiRes = runCatching {
                        val name = displayNameOf(uri).ifBlank { "attachment" }
                        val bytes = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                            ?: throw IllegalStateException(tr("无法读取文件", "Cannot read file"))
                        val b64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
                        val data = WirePassFfi.unwrap(
                            WirePassFfi.sessionPutAttachment(entryUuid, name, b64)
                        ).getOrThrow()
                        flushDb()
                        data
                    }
                    mainHandler.post {
                        ffiRes.onSuccess { data ->
                            toast(tr("已导入附件", "Attachment imported"))
                            loadCurrentFolder()
                            if (searchQuery.isNotEmpty()) runSearch(searchQuery)
                            (data as? JSONObject)?.let { onUpdated?.invoke(it) }
                        }.onFailure { err ->
                            toast(err.message ?: tr("导入失败", "Import failed"))
                        }
                    }
                }
            }
        }

    private val launchQrScanner: (String) -> Unit =
        QrScannerHelper.register(this) { scanned ->
            LanApproverDialog.onQrScanned(this, scanned, { zh, en -> tr(zh, en) }) {
                launchQrPairingScan()
            }
        }

    private fun launchQrPairingScan() {
        launchQrScanner(tr("请扫描桌面端配对二维码", "Scan desktop pairing QR code"))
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
        if (BuildConfig.SYNC_ENABLED) {
            LanApproverDialog.startPolling(this) { zh, en -> tr(zh, en) }
            handleApprovalsIntent(intent)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (BuildConfig.SYNC_ENABLED) {
            handleApprovalsIntent(intent)
        }
    }

    private fun handleApprovalsIntent(intent: Intent?) {
        if (intent?.getBooleanExtra(LanApproverDialog.EXTRA_OPEN_APPROVALS, false) == true) {
            intent.removeExtra(LanApproverDialog.EXTRA_OPEN_APPROVALS)
            LanApproverDialog.show(this, { zh, en -> tr(zh, en) }) {
                launchQrPairingScan()
            }
        }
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

    override fun onResume() {
        super.onResume()
        if (BuildConfig.SYNC_ENABLED) {
            LanApproverDialog.startPolling(this) { zh, en -> tr(zh, en) }
        }
        if (screenMode == ScreenMode.DATABASES) {
            render()
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        if (isFinishing) {
            LanApproverDialog.stopPolling()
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
        if (BuildConfig.SYNC_ENABLED) {
            LanApproverDialog.startPolling(this) { zh, en -> tr(zh, en) }
            handleApprovalsIntent(intent)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (BuildConfig.SYNC_ENABLED) {
            handleApprovalsIntent(intent)
        }
    }

    private fun handleApprovalsIntent(intent: Intent?) {
        if (intent?.getBooleanExtra(LanApproverDialog.EXTRA_OPEN_APPROVALS, false) == true) {
            intent.removeExtra(LanApproverDialog.EXTRA_OPEN_APPROVALS)
            LanApproverDialog.show(this, { zh, en -> tr(zh, en) }) {
                launchQrPairingScan()
            }
        }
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

    private fun makeSmallButton(
        label: String,
        primary: Boolean = false,
        danger: Boolean = false,
        onClick: () -> Unit
    ): Button {
        val fill = if (primary) accentColor else surface2Color
        val stroke = when {
            primary -> accentColor
            danger -> dangerColor
            else -> borderColor
        }
        return Button(this).apply {
            text = label
            isAllCaps = false
            setTextColor(if (danger) dangerColor else textColor)
            textSize = 12f
            minHeight = 0
            minimumHeight = 0
            minWidth = 0
            minimumWidth = 0
            background = roundedBg(fill, stroke, 8)
            setPadding(dp(10), dp(6), dp(10), dp(6))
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
                InputType.TYPE_CLASS_TEXT or
                    InputType.TYPE_TEXT_VARIATION_PASSWORD or
                    InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            } else {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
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

    private fun showAutofillGuideDialog(enabled: Boolean) {
        val title = if (enabled) {
            tr("系统自动填充已开启", "System AutoFill Active")
        } else {
            tr("开启系统自动填充", "Enable System AutoFill")
        }
        val message = if (enabled) {
            tr(
                "WirePass 已设为系统自动填充服务。\n\n在登录页点击输入框即可弹出填充提示；若使用 Chrome，请在 Chrome「设置 → 自动填充服务」选择「使用其他提供程序自动填充」。",
                "WirePass is active as your system autofill service.\n\nTap any login field to autofill. In Chrome, go to Settings → Autofill services and choose Autofill using another service."
            )
        } else {
            tr(
                "系统需要手动授权，请按步骤开启：\n\n1. 点击「前往系统设置」，在「首选服务」或「自动填充服务」中选择 WirePass 并确认。\n2. 若在 Chrome 中使用，请在 Chrome「设置 → 自动填充服务」选择「使用其他提供程序自动填充」。",
                "Android requires manual confirmation:\n\n1. Tap Open Settings, then select WirePass under Preferred service or Autofill service.\n2. In Chrome, open Settings → Autofill services and choose Autofill using another service."
            )
        }
        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(message)
            .setPositiveButton(tr("前往系统设置", "Open Settings")) { _, _ ->
                runCatching {
                    startActivity(
                        Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                            data = Uri.parse("package:$packageName")
                        }
                    )
                }.onFailure {
                    runCatching { startActivity(Intent(Settings.ACTION_SETTINGS)) }
                        .onFailure {
                            toast(tr("请在系统设置中启用 WirePass 自动填充", "Enable WirePass AutoFill in system settings"))
                        }
                }
            }
            .setNegativeButton(if (enabled) tr("知道了", "OK") else tr("取消", "Cancel"), null)
            .show()
    }

    private fun showAddDatabaseMenu(anchor: View) {
        val menu = PopupMenu(this, anchor)
        menu.menu.add(0, 1, 0, tr("打开文件", "Open File"))
        menu.menu.add(0, 2, 1, tr("新建数据库", "New Database"))
        if (BuildConfig.SYNC_ENABLED) {
            menu.menu.add(0, 3, 2, tr("连接远程", "Connect Remote"))
            menu.menu.add(0, 4, 3, tr("授权审批", "Approvals"))
        }
        menu.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                1 -> pickDbLauncher.launch(arrayOf("*/*"))
                2 -> createDbLauncher.launch("WirePass.kdbx")
                3 -> showRemoteDialog(null)
                4 -> LanApproverDialog.show(this, { zh, en -> tr(zh, en) }) {
                    launchQrPairingScan()
                }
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
        val afm = getSystemService(AutofillManager::class.java)
        if (afm != null && afm.isAutofillSupported) {
            val enabled = afm.hasEnabledAutofillServices()
            header.addView(
                makeSmallButton(
                    if (enabled) tr("自动填充已启", "AutoFill On") else tr("开启自动填充", "AutoFill"),
                    primary = !enabled
                ) {
                    showAutofillGuideDialog(enabled)
                },
                lpWrap(6)
            )
        }
        header.addView(makeSmallButton(tr("密码生成", "Generator")) {
            showPasswordGeneratorDialog(null)
        }, lpWrap(6))
        if (activeDbId != null) {
            header.addView(makeButton(tr("锁定", "Lock")) { lockVault(silent = false) }, lpWrap(6))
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
        card.addView(makeButton(tr("密码生成器", "Password Generator")) {
            showPasswordGeneratorDialog(null)
        }, lpMatchWrap(10))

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

        val clearSearchBtn = TextView(this).apply {
            text = "×"
            textSize = 18f
            setTextColor(mutedColor)
            gravity = Gravity.CENTER
            setPadding(dp(10), dp(4), dp(10), dp(4))
            visibility = if (searchQuery.isEmpty()) View.GONE else View.VISIBLE
        }
        val searchBox = makeInput(tr("搜索", "Search"), password = false, initial = searchQuery).apply {
            background = null
            setPadding(dp(14), dp(11), dp(4), dp(11))
            setSelection(text.length)
        }
        clearSearchBtn.setOnClickListener {
            searchBox.setText("")
        }
        val searchRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = roundedBg(surfaceColor, borderColor, 10)
            addView(searchBox, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            addView(clearSearchBtn)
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
                clearSearchBtn.visibility = if (next.isEmpty()) View.GONE else View.VISIBLE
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
            searchRow,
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

    private fun parseSearchGroups(arr: JSONArray?): List<SearchFolderRow> {
        if (arr == null) return emptyList()
        val out = mutableListOf<SearchFolderRow>()
        for (i in 0 until arr.length()) {
            val g = arr.optJSONObject(i) ?: continue
            val id = g.optString("id")
            val name = g.optString("name")
            if (id.isEmpty() || name.isEmpty()) continue
            out.add(
                SearchFolderRow(
                    id = id,
                    name = name,
                    path = g.optString("path", name),
                    entryCount = g.optInt("entry_count", 0)
                )
            )
        }
        return out
    }

    private fun refreshAllGroups() {
        worker.execute {
            val parsed = WirePassFfi.unwrap(WirePassFfi.sessionList())
            mainHandler.post {
                parsed.onSuccess { data ->
                    val obj = data as? JSONObject ?: return@onSuccess
                    allGroups = parseSearchGroups(obj.optJSONArray("groups"))
                    if (searchQuery.isNotEmpty()) {
                        populateBrowserList()
                    }
                }
            }
        }
    }

    private fun matchedSearchFolders(query: String): List<SearchFolderRow> {
        val tokens = query.trim().lowercase().split(Regex("\\s+")).filter { it.isNotEmpty() }
        if (tokens.isEmpty()) return emptyList()
        return allGroups.filter { g ->
            val hay = "${g.name} ${g.path}".lowercase()
            tokens.all { hay.contains(it) }
        }
    }

    private fun buildSearchFolderRow(folder: SearchFolderRow): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = roundedBg(surfaceColor, borderColor, 12)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            setOnClickListener {
                searchQuery = ""
                searchResults = emptyList()
                folderStack.add(folder.id to folder.name)
                render()
                loadCurrentFolder()
            }
        }
        val icon = TextView(this).apply {
            text = tr("夹", "F")
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            setTextColor(accentColor)
            gravity = Gravity.CENTER
            background = roundedBg(surface2Color, accentColor, 7)
        }
        row.addView(icon, LinearLayout.LayoutParams(dp(28), dp(28)).apply { marginEnd = dp(12) })
        val textCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        textCol.addView(TextView(this).apply {
            text = folder.name
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            setTextColor(textColor)
        })
        if (folder.path != folder.name) {
            textCol.addView(TextView(this).apply {
                text = folder.path.replace("/", " / ")
                textSize = 11f
                setTextColor(mutedColor)
            })
        }
        row.addView(textCol, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        row.addView(TextView(this).apply {
            text = tr("文件夹", "Folder")
            textSize = 10f
            setTextColor(accentColor)
            background = roundedBg(surface2Color, accentColor, 8)
            setPadding(dp(7), dp(2), dp(7), dp(2))
        }, lpWrap(6))
        row.addView(TextView(this).apply {
            text = "${folder.entryCount}  ›"
            textSize = 13f
            setTextColor(mutedColor)
        }, lpWrap(8))
        return row
    }

    private fun populateBrowserList() {
        val holder = listHolderRef ?: return
        holder.removeAllViews()
        val searching = searchQuery.isNotEmpty()
        if (searching) {
            val folders = matchedSearchFolders(searchQuery)
            if (folders.isEmpty() && searchResults.isEmpty()) {
                holder.addView(emptyTextView(tr("没有匹配结果", "No matching results")), lpMatchWrap())
                return
            }
            if (folders.isNotEmpty()) {
                holder.addView(
                    makeSectionTitle(tr("文件夹 · ${folders.size}", "Folders · ${folders.size}")),
                    lpMatchWrap(4)
                )
                for (folder in folders) {
                    holder.addView(buildSearchFolderRow(folder), lpMatchWrap(8))
                }
            }
            if (searchResults.isNotEmpty()) {
                holder.addView(
                    makeSectionTitle(tr("条目 · ${searchResults.size}", "Items · ${searchResults.size}")),
                    lpMatchWrap(if (folders.isNotEmpty()) 14 else 4)
                )
                for (item in searchResults) {
                    holder.addView(buildEntryRow(item, showGroup = true), lpMatchWrap(8))
                }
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
        val sub = item.username.ifEmpty { item.urls.firstOrNull().orEmpty().ifEmpty { item.url } }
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
        if (item.attachmentCount > 0) {
            row.addView(TextView(this).apply {
                text = tr(
                    "附件 ${item.attachmentCount}",
                    if (item.attachmentCount == 1) "1 File" else "${item.attachmentCount} Files"
                )
                textSize = 11f
                setTextColor(cyanColor)
                background = roundedBg(surface2Color, cyanColor, 8)
                setPadding(dp(8), dp(2), dp(8), dp(2))
            }, lpWrap(0).apply { if (item.hasTotp) marginEnd = dp(6) })
        }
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
            val singleUrl = e.optString("url")
            val parsedUrls = parseStringList(e.optJSONArray("urls")).ifEmpty {
                if (singleUrl.isNotBlank()) listOf(singleUrl) else emptyList()
            }
            out.add(
                EntryRow(
                    id = e.optString("id"),
                    title = e.optString("title"),
                    username = e.optString("username"),
                    url = singleUrl,
                    urls = parsedUrls,
                    group = e.optString("group"),
                    hasTotp = e.optBoolean("has_totp", false),
                    attachmentCount = e.optInt("attachment_count", 0),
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
        val dialog = AlertDialog.Builder(this)
            .setTitle(tr("新建文件夹", "New Folder"))
            .setView(box)
            .setNegativeButton(tr("取消", "Cancel"), null)
            .setPositiveButton(tr("创建", "Create"), null)
            .create()
        dialog.setOnShowListener {
            var creating = false
            val createBtn = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            val cancelBtn = dialog.getButton(AlertDialog.BUTTON_NEGATIVE)
            createBtn.setOnClickListener {
                if (creating) return@setOnClickListener
                val name = input.text.toString().trim()
                if (name.isEmpty()) return@setOnClickListener
                creating = true
                createBtn.isEnabled = false
                cancelBtn.isEnabled = false
                createBtn.text = tr("创建中…", "Creating…")
                val parentId = currentGroupId ?: folderStack.lastOrNull()?.first
                worker.execute {
                    val res = WirePassFfi.unwrap(WirePassFfi.sessionCreateGroup(parentId, name))
                    if (res.isSuccess) flushDb()
                    mainHandler.post {
                        res.onSuccess {
                            toast(tr("已新建文件夹", "Folder created"))
                            dialog.dismiss()
                            loadCurrentFolder()
                            refreshAllGroups()
                        }.onFailure { err ->
                            creating = false
                            createBtn.isEnabled = true
                            cancelBtn.isEnabled = true
                            createBtn.text = tr("创建", "Create")
                            toast(err.message ?: tr("创建失败", "Failed to create"))
                        }
                    }
                }
            }
        }
        dialog.show()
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
        val pwRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val pwInput = makeInput(tr("主密码", "Master Password"), password = true)
        val confirmInput = makeInput(tr("确认主密码", "Confirm Master Password"), password = true)
        pwRow.addView(
            pwInput,
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) }
        )
        pwRow.addView(makeButton(tr("生成", "Generate")) {
            showPasswordGeneratorDialog { generated ->
                pwInput.setText(generated)
                confirmInput.setText(generated)
            }
        })
        layout.addView(nameInput, lpMatchWrap())
        layout.addView(pwRow, lpMatchWrap(10))
        layout.addView(confirmInput, lpMatchWrap(10))

        val dialog = AlertDialog.Builder(this)
            .setTitle(tr("新建数据库", "New Database"))
            .setView(layout)
            .setNegativeButton(tr("取消", "Cancel"), null)
            .setPositiveButton(tr("创建", "Create"), null)
            .create()
        dialog.setOnShowListener {
            var creating = false
            val createBtn = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            val cancelBtn = dialog.getButton(AlertDialog.BUTTON_NEGATIVE)
            createBtn.setOnClickListener {
                if (creating) return@setOnClickListener
                val pw = pwInput.text.toString()
                if (pw.length < 8) {
                    toast(tr("主密码至少 8 位", "Master password must be at least 8 characters"))
                    return@setOnClickListener
                }
                if (pw != confirmInput.text.toString()) {
                    toast(tr("两次输入不一致", "Passwords do not match"))
                    return@setOnClickListener
                }
                val name = nameInput.text.toString().trim().ifEmpty { "WirePass" }
                creating = true
                createBtn.isEnabled = false
                cancelBtn.isEnabled = false
                createBtn.text = tr("创建中…", "Creating…")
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
                            dialog.dismiss()
                            finishUnlock(added, data as JSONObject, readOnly = false)
                            toast(tr("已创建", "Created"))
                        }.onFailure { err ->
                            creating = false
                            createBtn.isEnabled = true
                            cancelBtn.isEnabled = true
                            createBtn.text = tr("创建", "Create")
                            toast(err.message ?: tr("创建失败", "Failed to create"))
                        }
                    }
                }
            }
        }
        dialog.show()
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
        allGroups = parseSearchGroups(obj.optJSONArray("groups"))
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
        allGroups = emptyList()
        currentFolders = emptyList()
        currentEntries = emptyList()
        searchResults = emptyList()
        searchQuery = ""
        folderStack.clear()
        currentDetailDialog?.dismiss()
        currentDetailDialog = null
        pendingExportBytes = null
        pendingImportEntryUuid = null
        pendingImportOnUpdated = null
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

    private fun JSONObject.optNonNullString(key: String): String {
        return if (isNull(key)) "" else optString(key, "")
    }

    private fun parseStringList(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        val out = mutableListOf<String>()
        for (i in 0 until arr.length()) {
            val v = arr.optString(i, "").trim()
            if (v.isNotEmpty()) out.add(v)
        }
        return out
    }

    private fun parseCustomFields(obj: JSONObject?): List<Pair<String, String>> {
        if (obj == null) return emptyList()
        val keys = mutableListOf<String>()
        val iter = obj.keys()
        while (iter.hasNext()) {
            keys.add(iter.next())
        }
        keys.sort()
        return keys.map { k -> k to obj.optNonNullString(k) }
    }

    private fun parseAttachments(arr: JSONArray?): List<AttachmentMeta> {
        if (arr == null) return emptyList()
        val out = mutableListOf<AttachmentMeta>()
        for (i in 0 until arr.length()) {
            val a = arr.optJSONObject(i) ?: continue
            out.add(
                AttachmentMeta(
                    name = a.optNonNullString("name"),
                    sizeBytes = a.optLong("size_bytes", 0L),
                    mimeType = a.optNonNullString("mime_type"),
                    previewKind = a.optNonNullString("preview_kind")
                )
            )
        }
        return out
    }

    private fun parseHistorySnapshots(arr: JSONArray?): List<HistorySnapshot> {
        if (arr == null) return emptyList()
        val out = mutableListOf<HistorySnapshot>()
        for (i in 0 until arr.length()) {
            val h = arr.optJSONObject(i) ?: continue
            val singleUrl = h.optNonNullString("url")
            val parsedUrls = parseStringList(h.optJSONArray("urls")).ifEmpty {
                if (singleUrl.isNotBlank()) listOf(singleUrl) else emptyList()
            }
            out.add(
                HistorySnapshot(
                    index = h.optInt("index", i),
                    title = h.optNonNullString("title"),
                    username = h.optNonNullString("username"),
                    password = h.optNonNullString("password"),
                    url = singleUrl,
                    urls = parsedUrls,
                    notes = h.optNonNullString("notes"),
                    tags = parseStringList(h.optJSONArray("tags")),
                    totpSecret = h.optNonNullString("totp_secret"),
                    sshPrivateKeyPresent = h.optBoolean("ssh_private_key_present", false),
                    customFields = parseCustomFields(h.optJSONObject("custom_fields")),
                    attachments = parseAttachments(h.optJSONArray("attachments")),
                    updatedAt = h.optNonNullString("updated_at")
                )
            )
        }
        return out
    }

    private fun formatByteSize(bytes: Long): String {
        return when {
            bytes < 1024L -> "$bytes B"
            bytes < 1024L * 1024L -> String.format(java.util.Locale.US, "%.1f KB", bytes / 1024.0)
            else -> String.format(java.util.Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0))
        }
    }

    private fun formatTimestamp(raw: String): String {
        if (raw.isBlank()) return "-"
        val clean = raw.replace('T', ' ')
            .substringBefore('.')
            .substringBefore('Z')
            .substringBefore('+')
        return clean.ifBlank { raw }
    }

    private fun makeSectionDivider(): View {
        return View(this).apply {
            setBackgroundColor(borderColor)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(1)
            ).apply {
                topMargin = dp(14)
                bottomMargin = dp(10)
            }
        }
    }

    private fun makeSectionTitle(title: String): TextView {
        return TextView(this).apply {
            text = title
            textSize = 13f
            setTypeface(null, Typeface.BOLD)
            setTextColor(mutedColor)
        }
    }

    private fun buildAttachmentCard(
        att: AttachmentMeta,
        onView: () -> Unit,
        onSave: () -> Unit,
        onDelete: (() -> Unit)?
    ): View {
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBg(surface2Color, borderColor, 10)
            setPadding(dp(10), dp(10), dp(10), dp(10))
        }
        card.addView(TextView(this).apply {
            text = att.name
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            setTextColor(textColor)
        })
        card.addView(TextView(this).apply {
            text = formatByteSize(att.sizeBytes)
            textSize = 12f
            setTextColor(mutedColor)
        }, lpMatchWrap(2))
        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        btnRow.addView(makeSmallButton(tr("查看", "View")) { onView() })
        btnRow.addView(makeSmallButton(tr("保存", "Save")) { onSave() }, lpWrap(6))
        if (onDelete != null) {
            btnRow.addView(makeSmallButton(tr("删除", "Delete"), danger = true) { onDelete() }, lpWrap(6))
        }
        card.addView(btnRow, lpMatchWrap(8))
        return card
    }

    private fun showEntryDetailDialog(detail: JSONObject) {
        currentDetailDialog?.dismiss()
        val scroll = ScrollView(this)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(14), dp(20), dp(10))
        }
        val uuid = detail.optNonNullString("id")
        val title = detail.optNonNullString("title")
        val username = detail.optNonNullString("username")
        val password = detail.optNonNullString("password")
        val url = detail.optNonNullString("url")
        val urls = parseStringList(detail.optJSONArray("urls")).ifEmpty {
            if (url.isNotBlank()) listOf(url) else emptyList()
        }
        val notes = detail.optNonNullString("notes")
        val totp = detail.optNonNullString("totp")
        val remaining = detail.optInt("totp_remaining_secs", 0)
        val tags = parseStringList(detail.optJSONArray("tags"))
        val sshKeyPresent = detail.optBoolean("ssh_private_key_present", false)
        val customFields = parseCustomFields(detail.optJSONObject("custom_fields"))
        val attachments = parseAttachments(detail.optJSONArray("attachments"))
        val history = parseHistorySnapshots(detail.optJSONArray("history"))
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
        for ((idx, entryUrl) in urls.withIndex()) {
            val label = if (idx == 0) tr("网址", "URL") else "${tr("网址", "URL")} ${idx + 1}"
            layout.addView(TextView(this).apply {
                text = "$label：$entryUrl"
                setTextColor(mutedColor)
                setPadding(0, dp(6), 0, dp(2))
                setOnClickListener { copyPlain("WirePass", entryUrl) }
            })
        }
        if (notes.isNotEmpty()) {
            layout.addView(TextView(this).apply {
                text = notes
                setTextColor(mutedColor)
                setPadding(0, dp(8), 0, dp(2))
            })
        }
        if (tags.isNotEmpty()) {
            layout.addView(TextView(this).apply {
                text = tr("标签：${tags.joinToString(", ")}", "Tags: ${tags.joinToString(", ")}")
                textSize = 12f
                setTextColor(cyanColor)
                setPadding(0, dp(6), 0, dp(2))
            })
        }
        if (sshKeyPresent) {
            layout.addView(TextView(this).apply {
                text = tr("SSH 私钥：已存储", "SSH Key: Present")
                textSize = 12f
                setTextColor(okColor)
                setPadding(0, dp(6), 0, dp(2))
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

        if (customFields.isNotEmpty()) {
            layout.addView(makeSectionDivider())
            layout.addView(makeSectionTitle(tr("自定义字段", "Custom Fields")), lpMatchWrap())
            for ((k, v) in customFields) {
                val fieldRow = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    background = roundedBg(surface2Color, borderColor, 8)
                    setPadding(dp(10), dp(8), dp(10), dp(8))
                    setOnClickListener {
                        if (v.isNotEmpty()) copySensitive("WirePass", v)
                    }
                }
                fieldRow.addView(TextView(this).apply {
                    text = k
                    textSize = 11f
                    setTextColor(mutedColor)
                })
                fieldRow.addView(TextView(this).apply {
                    text = v.ifEmpty { "-" }
                    textSize = 13f
                    setTextColor(textColor)
                    typeface = Typeface.MONOSPACE
                }, lpMatchWrap(2))
                layout.addView(fieldRow, lpMatchWrap(6))
            }
        }

        layout.addView(makeSectionDivider())
        val attHeader = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val attTitle = if (attachments.isEmpty()) {
            tr("附件", "Attachments")
        } else {
            tr("附件 · ${attachments.size}", "Attachments · ${attachments.size}")
        }
        attHeader.addView(
            makeSectionTitle(attTitle),
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        )
        if (!isReadOnly) {
            attHeader.addView(makeSmallButton(tr("导入文件", "Import"), primary = true) {
                pendingImportEntryUuid = uuid
                pendingImportOnUpdated = { updated -> showEntryDetailDialog(updated) }
                importAttachmentLauncher.launch(arrayOf("*/*"))
            })
        }
        layout.addView(attHeader, lpMatchWrap())

        if (attachments.isEmpty()) {
            layout.addView(TextView(this).apply {
                text = tr("暂无附件", "No attachments")
                textSize = 12f
                setTextColor(mutedColor)
            }, lpMatchWrap(6))
        } else {
            for (att in attachments) {
                layout.addView(
                    buildAttachmentCard(
                        att = att,
                        onView = { fetchAndViewAttachment(uuid, null, att) },
                        onSave = { fetchAndExportAttachment(uuid, null, att) },
                        onDelete = if (!isReadOnly) {
                            { confirmDeleteAttachment(uuid, att.name) }
                        } else {
                            null
                        }
                    ),
                    lpMatchWrap(8)
                )
            }
        }

        layout.addView(makeSectionDivider())
        val histTitle = if (history.isEmpty()) {
            tr("历史版本", "History")
        } else {
            tr("历史版本 · ${history.size}", "History · ${history.size}")
        }
        layout.addView(makeSectionTitle(histTitle), lpMatchWrap())

        if (history.isEmpty()) {
            layout.addView(TextView(this).apply {
                text = tr("暂无历史版本", "No history versions")
                textSize = 12f
                setTextColor(mutedColor)
            }, lpMatchWrap(6))
        } else {
            for (snap in history.sortedByDescending { it.index }) {
                val snapRow = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    background = roundedBg(surface2Color, borderColor, 10)
                    setPadding(dp(10), dp(10), dp(10), dp(10))
                    setOnClickListener { showHistorySnapshotDialog(uuid, snap) }
                }
                val snapCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
                snapCol.addView(TextView(this).apply {
                    text = formatTimestamp(snap.updatedAt)
                    textSize = 12f
                    setTextColor(cyanColor)
                })
                snapCol.addView(TextView(this).apply {
                    text = snap.title.ifEmpty { tr("无标题", "Untitled") }
                    textSize = 14f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(textColor)
                }, lpMatchWrap(2))
                if (snap.username.isNotEmpty()) {
                    snapCol.addView(TextView(this).apply {
                        text = snap.username
                        textSize = 12f
                        setTextColor(mutedColor)
                    }, lpMatchWrap(2))
                }
                snapRow.addView(snapCol, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                if (snap.attachments.isNotEmpty()) {
                    snapRow.addView(TextView(this).apply {
                        text = tr(
                            "附件 ${snap.attachments.size}",
                            if (snap.attachments.size == 1) "1 File" else "${snap.attachments.size} Files"
                        )
                        textSize = 11f
                        setTextColor(cyanColor)
                        background = roundedBg(surfaceColor, cyanColor, 8)
                        setPadding(dp(6), dp(2), dp(6), dp(2))
                    }, lpWrap(6))
                }
                snapRow.addView(TextView(this).apply {
                    text = "›"
                    textSize = 18f
                    setTextColor(mutedColor)
                }, lpWrap(8))
                layout.addView(snapRow, lpMatchWrap(8))
            }
        }

        scroll.addView(layout)
        val builder = AlertDialog.Builder(this)
            .setTitle(title)
            .setView(scroll)
            .setNegativeButton(tr("关闭", "Close"), null)
        if (!isReadOnly) {
            builder.setPositiveButton(tr("编辑", "Edit")) { _, _ -> showEntryEditor(detail) }
            builder.setNeutralButton(tr("删除", "Delete")) { _, _ -> deleteEntry(uuid) }
        }
        val dialog = builder.create()
        currentDetailDialog = dialog
        dialog.setOnDismissListener {
            if (currentDetailDialog === dialog) currentDetailDialog = null
        }
        dialog.show()
    }

    private fun fetchAttachmentBytes(
        entryUuid: String,
        historyIndex: Int?,
        name: String,
        onLoaded: (JSONObject, ByteArray) -> Unit
    ) {
        worker.execute {
            val raw = if (historyIndex == null) {
                WirePassFfi.sessionGetAttachment(entryUuid, name)
            } else {
                WirePassFfi.sessionGetHistoryAttachment(entryUuid, historyIndex, name)
            }
            val decoded = WirePassFfi.unwrap(raw).mapCatching { data ->
                val obj = data as JSONObject
                val b64 = obj.optNonNullString("data_b64")
                val bytes = Base64.decode(b64, Base64.DEFAULT)
                obj to bytes
            }
            mainHandler.post {
                decoded.onSuccess { (obj, bytes) ->
                    onLoaded(obj, bytes)
                }.onFailure { err ->
                    toast(err.message ?: tr("读取附件失败", "Failed to load attachment"))
                }
            }
        }
    }

    private fun fetchAndViewAttachment(entryUuid: String, historyIndex: Int?, meta: AttachmentMeta) {
        fetchAttachmentBytes(entryUuid, historyIndex, meta.name) { obj, bytes ->
            showAttachmentPreviewDialog(
                name = obj.optNonNullString("name").ifEmpty { meta.name },
                sizeBytes = obj.optLong("size_bytes", meta.sizeBytes),
                mimeType = obj.optNonNullString("mime_type").ifEmpty { meta.mimeType },
                previewKind = obj.optNonNullString("preview_kind").ifEmpty { meta.previewKind },
                bytes = bytes
            )
        }
    }

    private fun fetchAndExportAttachment(entryUuid: String, historyIndex: Int?, meta: AttachmentMeta) {
        fetchAttachmentBytes(entryUuid, historyIndex, meta.name) { obj, bytes ->
            val fileName = obj.optNonNullString("name").ifEmpty { meta.name }
            launchAttachmentExport(fileName, bytes)
        }
    }

    private fun launchAttachmentExport(fileName: String, bytes: ByteArray) {
        pendingExportBytes = bytes
        exportAttachmentLauncher.launch(fileName.ifBlank { "attachment" })
    }

    private fun showAttachmentPreviewDialog(
        name: String,
        sizeBytes: Long,
        mimeType: String,
        previewKind: String,
        bytes: ByteArray
    ) {
        val scroll = ScrollView(this)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(14), dp(20), dp(10))
        }
        val metaLabel = if (mimeType.isNotEmpty()) {
            "${formatByteSize(sizeBytes)} · $mimeType"
        } else {
            formatByteSize(sizeBytes)
        }
        layout.addView(TextView(this).apply {
            text = metaLabel
            textSize = 12f
            setTextColor(mutedColor)
        }, lpMatchWrap())

        when (previewKind) {
            "image" -> {
                val bitmap = runCatching {
                    BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
                }.getOrNull()
                if (bitmap != null) {
                    val img = ImageView(this).apply {
                        adjustViewBounds = true
                        scaleType = ImageView.ScaleType.FIT_CENTER
                        maxHeight = dp(380)
                        setImageBitmap(bitmap)
                        background = roundedBg(surface2Color, borderColor, 8)
                        setPadding(dp(6), dp(6), dp(6), dp(6))
                    }
                    layout.addView(img, lpMatchWrap(12))
                } else {
                    layout.addView(TextView(this).apply {
                        text = tr("无法直接预览此图片格式，请使用保存导出。", "Cannot preview this image format directly. Use Save to export.")
                        textSize = 13f
                        setTextColor(mutedColor)
                    }, lpMatchWrap(12))
                }
            }
            "text" -> {
                val content = String(bytes, StandardCharsets.UTF_8)
                layout.addView(makeSmallButton(tr("复制文本", "Copy Text"), primary = true) {
                    copySensitive("WirePass", content)
                }, lpWrap(0).apply { topMargin = dp(10) })
                layout.addView(TextView(this).apply {
                    text = content
                    textSize = 12f
                    typeface = Typeface.MONOSPACE
                    setTextColor(textColor)
                    setTextIsSelectable(true)
                    background = roundedBg(surface2Color, borderColor, 8)
                    setPadding(dp(12), dp(10), dp(12), dp(10))
                }, lpMatchWrap(10))
            }
            else -> {
                layout.addView(TextView(this).apply {
                    text = tr("此文件类型不支持预览，请使用保存导出。", "Preview is not available for this file type. Use Save to export.")
                    textSize = 13f
                    setTextColor(mutedColor)
                }, lpMatchWrap(12))
            }
        }

        scroll.addView(layout)
        AlertDialog.Builder(this)
            .setTitle(name)
            .setView(scroll)
            .setNegativeButton(tr("关闭", "Close"), null)
            .setPositiveButton(tr("保存", "Save")) { _, _ -> launchAttachmentExport(name, bytes) }
            .show()
    }

    private fun confirmDeleteAttachment(entryUuid: String, name: String) {
        if (isReadOnly) return
        AlertDialog.Builder(this)
            .setTitle(tr("删除附件", "Delete Attachment"))
            .setMessage(tr("确定删除附件 $name？", "Delete attachment $name?"))
            .setNegativeButton(tr("取消", "Cancel"), null)
            .setPositiveButton(tr("删除", "Delete")) { _, _ ->
                worker.execute {
                    val res = WirePassFfi.unwrap(WirePassFfi.sessionDeleteAttachment(entryUuid, name))
                    if (res.isSuccess) flushDb()
                    mainHandler.post {
                        res.onSuccess { data ->
                            toast(tr("已删除附件", "Attachment deleted"))
                            loadCurrentFolder()
                            if (searchQuery.isNotEmpty()) runSearch(searchQuery)
                            (data as? JSONObject)?.let { showEntryDetailDialog(it) }
                        }.onFailure { err ->
                            toast(err.message ?: tr("删除失败", "Failed to delete"))
                        }
                    }
                }
            }
            .show()
    }

    private fun showHistorySnapshotDialog(entryUuid: String, snap: HistorySnapshot) {
        val scroll = ScrollView(this)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(14), dp(20), dp(10))
        }

        fun addLabeledField(label: String, value: String, mono: Boolean = false, copyAction: (() -> Unit)? = null) {
            val box = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(6), 0, dp(6))
            }
            val topRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            topRow.addView(TextView(this).apply {
                text = label
                textSize = 11f
                setTextColor(mutedColor)
            }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            if (copyAction != null) {
                topRow.addView(makeSmallButton(tr("复制", "Copy")) { copyAction() })
            }
            box.addView(topRow, lpMatchWrap())
            box.addView(TextView(this).apply {
                text = value.ifEmpty { "-" }
                textSize = 14f
                setTextColor(textColor)
                if (mono) typeface = Typeface.MONOSPACE
            }, lpMatchWrap(2))
            layout.addView(box, lpMatchWrap())
        }

        addLabeledField(tr("修改时间", "Modified"), formatTimestamp(snap.updatedAt))
        addLabeledField(tr("标题", "Title"), snap.title)
        addLabeledField(
            tr("账号", "Username"),
            snap.username,
            copyAction = if (snap.username.isNotEmpty()) {
                { copyPlain("WirePass", snap.username) }
            } else {
                null
            }
        )

        val passBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(6), 0, dp(6))
        }
        passBox.addView(TextView(this).apply {
            text = tr("密码", "Password")
            textSize = 11f
            setTextColor(mutedColor)
        })
        if (snap.password.isEmpty()) {
            passBox.addView(TextView(this).apply {
                text = "-"
                textSize = 14f
                setTextColor(textColor)
            }, lpMatchWrap(2))
        } else {
            var pwRevealed = false
            val pwMasked = maskPassword(snap.password)
            val pwText = TextView(this).apply {
                text = pwMasked
                textSize = 14f
                typeface = Typeface.MONOSPACE
                setTextColor(textColor)
            }
            passBox.addView(pwText, lpMatchWrap(2))
            val pwActions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            val toggleBtn = makeSmallButton(tr("显示", "Reveal")) {}
            toggleBtn.setOnClickListener {
                pwRevealed = !pwRevealed
                pwText.text = if (pwRevealed) snap.password else pwMasked
                toggleBtn.text = if (pwRevealed) tr("隐藏", "Hide") else tr("显示", "Reveal")
            }
            pwText.setOnClickListener { toggleBtn.performClick() }
            pwActions.addView(toggleBtn)
            pwActions.addView(
                makeSmallButton(tr("复制密码", "Copy Password"), primary = true) {
                    copySensitive("WirePass", snap.password)
                },
                lpWrap(6)
            )
            passBox.addView(pwActions, lpMatchWrap(6))
        }
        layout.addView(passBox, lpMatchWrap())

        if (snap.urls.isEmpty()) {
            addLabeledField(tr("网址", "URL"), "")
        } else {
            for ((idx, snapUrl) in snap.urls.withIndex()) {
                val label = if (idx == 0) tr("网址", "URL") else "${tr("网址", "URL")} ${idx + 1}"
                addLabeledField(label, snapUrl, mono = true) { copyPlain("WirePass", snapUrl) }
            }
        }
        addLabeledField(tr("备注", "Notes"), snap.notes)
        addLabeledField(tr("标签", "Tags"), snap.tags.joinToString(", "))

        val totpBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(6), 0, dp(6))
        }
        totpBox.addView(TextView(this).apply {
            text = tr("动态验证码密钥", "TOTP Secret")
            textSize = 11f
            setTextColor(mutedColor)
        })
        if (snap.totpSecret.isEmpty()) {
            totpBox.addView(TextView(this).apply {
                text = "-"
                textSize = 14f
                setTextColor(textColor)
            }, lpMatchWrap(2))
        } else {
            var totpRevealed = false
            val totpMasked = maskPassword(snap.totpSecret)
            val totpText = TextView(this).apply {
                text = totpMasked
                textSize = 13f
                typeface = Typeface.MONOSPACE
                setTextColor(textColor)
            }
            totpBox.addView(totpText, lpMatchWrap(2))
            val totpActions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            val revealTotpBtn = makeSmallButton(tr("显示", "Reveal")) {}
            revealTotpBtn.setOnClickListener {
                totpRevealed = !totpRevealed
                totpText.text = if (totpRevealed) snap.totpSecret else totpMasked
                revealTotpBtn.text = if (totpRevealed) tr("隐藏", "Hide") else tr("显示", "Reveal")
            }
            totpText.setOnClickListener { revealTotpBtn.performClick() }
            totpActions.addView(revealTotpBtn)
            totpActions.addView(
                makeSmallButton(tr("复制", "Copy")) { copySensitive("WirePass", snap.totpSecret) },
                lpWrap(6)
            )
            totpBox.addView(totpActions, lpMatchWrap(6))
        }
        layout.addView(totpBox, lpMatchWrap())

        addLabeledField(
            tr("SSH 私钥", "SSH Key"),
            if (snap.sshPrivateKeyPresent) tr("已存储", "Present") else tr("无", "None")
        )

        layout.addView(makeSectionDivider())
        layout.addView(makeSectionTitle(tr("自定义字段", "Custom Fields")), lpMatchWrap())
        if (snap.customFields.isEmpty()) {
            layout.addView(TextView(this).apply {
                text = tr("无", "None")
                textSize = 12f
                setTextColor(mutedColor)
            }, lpMatchWrap(6))
        } else {
            for ((k, v) in snap.customFields) {
                val fieldRow = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    background = roundedBg(surface2Color, borderColor, 8)
                    setPadding(dp(10), dp(8), dp(10), dp(8))
                    setOnClickListener {
                        if (v.isNotEmpty()) copySensitive("WirePass", v)
                    }
                }
                fieldRow.addView(TextView(this).apply {
                    text = k
                    textSize = 11f
                    setTextColor(mutedColor)
                })
                fieldRow.addView(TextView(this).apply {
                    text = v.ifEmpty { "-" }
                    textSize = 13f
                    setTextColor(textColor)
                    typeface = Typeface.MONOSPACE
                }, lpMatchWrap(2))
                layout.addView(fieldRow, lpMatchWrap(6))
            }
        }

        layout.addView(makeSectionDivider())
        val histAttTitle = if (snap.attachments.isEmpty()) {
            tr("附件", "Attachments")
        } else {
            tr("附件 · ${snap.attachments.size}", "Attachments · ${snap.attachments.size}")
        }
        layout.addView(makeSectionTitle(histAttTitle), lpMatchWrap())
        if (snap.attachments.isEmpty()) {
            layout.addView(TextView(this).apply {
                text = tr("无", "None")
                textSize = 12f
                setTextColor(mutedColor)
            }, lpMatchWrap(6))
        } else {
            for (att in snap.attachments) {
                layout.addView(
                    buildAttachmentCard(
                        att = att,
                        onView = { fetchAndViewAttachment(entryUuid, snap.index, att) },
                        onSave = { fetchAndExportAttachment(entryUuid, snap.index, att) },
                        onDelete = null
                    ),
                    lpMatchWrap(8)
                )
            }
        }

        scroll.addView(layout)
        val builder = AlertDialog.Builder(this)
            .setTitle(tr("历史版本", "History Snapshot"))
            .setView(scroll)
            .setNegativeButton(tr("关闭", "Close"), null)
        if (!isReadOnly) {
            builder.setPositiveButton(tr("恢复此版本", "Restore")) { _, _ ->
                confirmRestoreHistory(entryUuid, snap.index)
            }
            builder.setNeutralButton(tr("删除", "Delete")) { _, _ ->
                confirmDeleteHistory(entryUuid, snap.index)
            }
        }
        builder.show()
    }

    private fun confirmRestoreHistory(entryUuid: String, historyIndex: Int) {
        if (isReadOnly) return
        AlertDialog.Builder(this)
            .setTitle(tr("恢复此版本", "Restore"))
            .setMessage(tr("将条目恢复到此历史版本，当前版本会先保存为新的历史记录。", "Restore this snapshot. The current version will be saved to history first."))
            .setNegativeButton(tr("取消", "Cancel"), null)
            .setPositiveButton(tr("恢复此版本", "Restore")) { _, _ ->
                worker.execute {
                    val res = WirePassFfi.unwrap(WirePassFfi.sessionRestoreHistory(entryUuid, historyIndex))
                    if (res.isSuccess) flushDb()
                    mainHandler.post {
                        res.onSuccess { data ->
                            toast(tr("已恢复历史版本", "Version restored"))
                            loadCurrentFolder()
                            if (searchQuery.isNotEmpty()) runSearch(searchQuery)
                            (data as? JSONObject)?.let { showEntryDetailDialog(it) }
                        }.onFailure { err ->
                            toast(err.message ?: tr("恢复失败", "Restore failed"))
                        }
                    }
                }
            }
            .show()
    }

    private fun confirmDeleteHistory(entryUuid: String, historyIndex: Int) {
        if (isReadOnly) return
        AlertDialog.Builder(this)
            .setTitle(tr("删除历史版本", "Delete History"))
            .setMessage(tr("确定删除此历史版本？", "Delete this history snapshot?"))
            .setNegativeButton(tr("取消", "Cancel"), null)
            .setPositiveButton(tr("删除", "Delete")) { _, _ ->
                worker.execute {
                    val res = WirePassFfi.unwrap(WirePassFfi.sessionDeleteHistory(entryUuid, historyIndex))
                    if (res.isSuccess) flushDb()
                    mainHandler.post {
                        res.onSuccess { data ->
                            toast(tr("已删除历史版本", "History deleted"))
                            loadCurrentFolder()
                            if (searchQuery.isNotEmpty()) runSearch(searchQuery)
                            (data as? JSONObject)?.let { showEntryDetailDialog(it) }
                        }.onFailure { err ->
                            toast(err.message ?: tr("删除失败", "Failed to delete"))
                        }
                    }
                }
            }
            .show()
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
            showPasswordGeneratorDialog { generated ->
                passInput.setText(generated)
            }
        }
        passRow.addView(
            passInput,
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) }
        )
        passRow.addView(genBtn)

        val initialUrls = parseStringList(existing?.optJSONArray("urls")).ifEmpty {
            val single = existing?.optString("url").orEmpty().trim()
            if (single.isNotEmpty()) listOf(single) else listOf("")
        }
        val urlInputs = mutableListOf<EditText>()
        val urlsContainer = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        fun addUrlInputRow(initialVal: String) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val field = makeInput(
                if (urlInputs.isEmpty()) "https://example.com" else "https://mirror-${urlInputs.size}.example.com",
                initial = initialVal
            )
            urlInputs.add(field)
            row.addView(
                field,
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            )
            if (urlInputs.size > 1) {
                val rmBtn = makeSmallButton("×") {
                    urlInputs.remove(field)
                    urlsContainer.removeView(row)
                }
                row.addView(rmBtn, lpWrap(6))
            }
            urlsContainer.addView(row, lpMatchWrap(if (urlInputs.size == 1) 0 else 6))
        }
        for (u in initialUrls) {
            addUrlInputRow(u)
        }
        val urlHeader = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        urlHeader.addView(
            makeSectionTitle(tr("网址", "URLs")),
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        )
        urlHeader.addView(makeSmallButton(tr("+ 添加网址", "+ Add URL")) { addUrlInputRow("") })

        val totpInput = makeInput(tr("动态验证码密钥", "TOTP Secret"), initial = existing?.optString("totp_secret").orEmpty())
        val notesInput = makeInput(tr("备注", "Notes"), initial = existing?.optString("notes").orEmpty())

        layout.addView(titleInput, lpMatchWrap())
        layout.addView(userInput, lpMatchWrap(8))
        layout.addView(passRow, lpMatchWrap(8))
        layout.addView(urlHeader, lpMatchWrap(10))
        layout.addView(urlsContainer, lpMatchWrap(4))
        layout.addView(totpInput, lpMatchWrap(8))
        layout.addView(notesInput, lpMatchWrap(8))
        scroll.addView(layout)

        val targetGroupId = currentGroupId ?: folderStack.lastOrNull()?.first
        val dialog = AlertDialog.Builder(this)
            .setTitle(if (existing == null) tr("新建条目", "New Entry") else tr("编辑条目", "Edit Entry"))
            .setView(scroll)
            .setNegativeButton(tr("取消", "Cancel"), null)
            .setPositiveButton(tr("保存", "Save"), null)
            .create()
        dialog.setOnShowListener {
            var saving = false
            val saveBtn = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            val cancelBtn = dialog.getButton(AlertDialog.BUTTON_NEGATIVE)
            saveBtn.setOnClickListener {
                if (saving) return@setOnClickListener
                val titleText = titleInput.text.toString().trim()
                if (titleText.isEmpty()) {
                    toast(tr("请填写标题", "Title is required"))
                    return@setOnClickListener
                }
                val seen = LinkedHashSet<String>()
                val cleanedUrls = mutableListOf<String>()
                for (inp in urlInputs) {
                    val trimmed = inp.text.toString().trim()
                    if (trimmed.isNotEmpty() && seen.add(trimmed.lowercase())) {
                        cleanedUrls.add(trimmed)
                    }
                }
                saving = true
                saveBtn.isEnabled = false
                cancelBtn.isEnabled = false
                saveBtn.text = tr("保存中…", "Saving…")
                val payload = JSONObject().apply {
                    existing?.optString("id")?.takeIf { it.isNotEmpty() }?.let { put("id", it) }
                    if (existing == null && targetGroupId != null) {
                        put("group_id", targetGroupId)
                    }
                    put("title", titleText)
                    put("username", userInput.text.toString())
                    put("password", passInput.text.toString())
                    put("url", cleanedUrls.firstOrNull().orEmpty())
                    val arr = JSONArray()
                    for (u in cleanedUrls) arr.put(u)
                    put("urls", arr)
                    put("totp_secret", totpInput.text.toString())
                    put("notes", notesInput.text.toString())
                }
                worker.execute {
                    val res = WirePassFfi.unwrap(WirePassFfi.sessionSaveEntry(payload.toString()))
                    if (res.isSuccess) flushDb()
                    mainHandler.post {
                        res.onSuccess {
                            toast(tr("已保存", "Saved"))
                            dialog.dismiss()
                            loadCurrentFolder()
                            if (searchQuery.isNotEmpty()) runSearch(searchQuery)
                        }.onFailure { err ->
                            saving = false
                            saveBtn.isEnabled = true
                            cancelBtn.isEnabled = true
                            saveBtn.text = tr("保存", "Save")
                            toast(err.message ?: tr("保存失败", "Failed to save"))
                        }
                    }
                }
            }
        }
        dialog.show()
    }

    private fun showPasswordGeneratorDialog(onUse: ((String) -> Unit)?) {
        val random = SecureRandom()
        val ambiguous = setOf('0', 'O', 'o', '1', 'l', 'I')
        var lengthVal = 20
        var useUpper = true
        var useLower = true
        var useDigits = true
        var useSymbols = true
        var excludeAmbiguous = false

        fun filterChars(src: String): String =
            if (excludeAmbiguous) src.filter { it !in ambiguous } else src

        fun generate(): String {
            val pools = mutableListOf<String>()
            if (useUpper) pools.add(filterChars("ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
            if (useLower) pools.add(filterChars("abcdefghijklmnopqrstuvwxyz"))
            if (useDigits) pools.add(filterChars("0123456789"))
            if (useSymbols) pools.add("!@#$%^&*()-_=+[]{};:,.<>?~")
            val active = pools.filter { it.isNotEmpty() }
            val combined = active.joinToString("")
            if (combined.isEmpty()) return ""
            val chars = mutableListOf<Char>()
            for (pool in active) {
                if (chars.size < lengthVal) {
                    chars.add(pool[random.nextInt(pool.length)])
                }
            }
            while (chars.size < lengthVal) {
                chars.add(combined[random.nextInt(combined.length)])
            }
            for (i in chars.size - 1 downTo 1) {
                val j = random.nextInt(i + 1)
                val tmp = chars[i]
                chars[i] = chars[j]
                chars[j] = tmp
            }
            return String(chars.toCharArray())
        }

        fun evaluateStrength(pw: String): Triple<String, Int, Int> {
            if (pw.isEmpty()) return Triple(tr("空", "Empty"), 0, mutedColor)
            var pool = 0
            if (pw.any { it in 'a'..'z' }) pool += 26
            if (pw.any { it in 'A'..'Z' }) pool += 26
            if (pw.any { it in '0'..'9' }) pool += 10
            if (pw.any { !it.isLetterOrDigit() }) pool += 32
            if (pool == 0) pool = 26
            val uniqueRatio = pw.toSet().size.toDouble() / pw.length.toDouble()
            val bits = (pw.length * log2(pool.toDouble()) * min(1.0, uniqueRatio + 0.35)).roundToInt()
            return when {
                bits < 36 || pw.length < 8 -> Triple(tr("较弱", "Weak"), bits, dangerColor)
                bits < 56 -> Triple(tr("中等", "Fair"), bits, warnColor)
                bits < 84 -> Triple(tr("强", "Strong"), bits, accentColor)
                else -> Triple(tr("极强", "Very Strong"), bits, okColor)
            }
        }

        val scroll = ScrollView(this)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(14), dp(20), dp(8))
        }

        val outputInput = makeInput(tr("生成的密码", "Generated Password"), password = false, initial = generate()).apply {
            typeface = Typeface.MONOSPACE
        }
        val strengthView = TextView(this).apply {
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
        }
        fun updateStrengthLabel(text: String) {
            val (label, bits, color) = evaluateStrength(text)
            strengthView.text = "$label · $bits bits · ${text.length}"
            strengthView.setTextColor(color)
        }
        updateStrengthLabel(outputInput.text.toString())
        outputInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                updateStrengthLabel(s?.toString().orEmpty())
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        fun refreshOutput() {
            val next = generate()
            outputInput.setText(next)
            updateStrengthLabel(next)
        }

        layout.addView(outputInput, lpMatchWrap())
        layout.addView(strengthView, lpMatchWrap(6))

        val quickRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        quickRow.addView(makeSmallButton(tr("换一个", "Regenerate")) { refreshOutput() })
        quickRow.addView(makeSmallButton(tr("复制", "Copy"), primary = onUse == null) {
            val pw = outputInput.text.toString()
            if (pw.isNotEmpty()) copySensitive("WirePass", pw)
        }, lpWrap(8))
        layout.addView(quickRow, lpMatchWrap(8))

        val lenLabel = TextView(this).apply {
            text = tr("长度：$lengthVal", "Length: $lengthVal")
            textSize = 13f
            setTextColor(textColor)
        }
        val seekBar = SeekBar(this).apply {
            max = 58
            progress = lengthVal - 6
            setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                override fun onProgressChanged(sb: SeekBar?, p: Int, fromUser: Boolean) {
                    lengthVal = p + 6
                    lenLabel.text = tr("长度：$lengthVal", "Length: $lengthVal")
                    if (fromUser) refreshOutput()
                }
                override fun onStartTrackingTouch(sb: SeekBar?) {}
                override fun onStopTrackingTouch(sb: SeekBar?) {}
            })
        }
        layout.addView(lenLabel, lpMatchWrap(12))
        layout.addView(seekBar, lpMatchWrap(4))

        fun enabledCount(): Int =
            (if (useUpper) 1 else 0) + (if (useLower) 1 else 0) + (if (useDigits) 1 else 0) + (if (useSymbols) 1 else 0)

        fun makeOptionCheck(label: String, checked: Boolean, onToggle: (Boolean, CheckBox) -> Unit): CheckBox {
            return CheckBox(this).apply {
                text = label
                setTextColor(textColor)
                isChecked = checked
                setOnCheckedChangeListener { _, next -> onToggle(next, this) }
            }
        }

        layout.addView(makeOptionCheck(tr("大写字母 A-Z", "Uppercase A-Z"), useUpper) { next, cb ->
            if (!next && enabledCount() <= 1) {
                cb.isChecked = true
            } else {
                useUpper = next
                refreshOutput()
            }
        }, lpMatchWrap(6))
        layout.addView(makeOptionCheck(tr("小写字母 a-z", "Lowercase a-z"), useLower) { next, cb ->
            if (!next && enabledCount() <= 1) {
                cb.isChecked = true
            } else {
                useLower = next
                refreshOutput()
            }
        }, lpMatchWrap(2))
        layout.addView(makeOptionCheck(tr("数字 0-9", "Digits 0-9"), useDigits) { next, cb ->
            if (!next && enabledCount() <= 1) {
                cb.isChecked = true
            } else {
                useDigits = next
                refreshOutput()
            }
        }, lpMatchWrap(2))
        layout.addView(makeOptionCheck(tr("特殊符号 !@#$", "Symbols !@#$"), useSymbols) { next, cb ->
            if (!next && enabledCount() <= 1) {
                cb.isChecked = true
            } else {
                useSymbols = next
                refreshOutput()
            }
        }, lpMatchWrap(2))
        layout.addView(makeOptionCheck(tr("排除易混淆字符 0O1lI", "Exclude Ambiguous 0O1lI"), excludeAmbiguous) { next, _ ->
            excludeAmbiguous = next
            refreshOutput()
        }, lpMatchWrap(2))

        scroll.addView(layout)
        val builder = AlertDialog.Builder(this)
            .setTitle(tr("密码生成器", "Password Generator"))
            .setView(scroll)
            .setNegativeButton(tr("关闭", "Close"), null)
        if (onUse != null) {
            builder.setPositiveButton(tr("填入密码", "Use Password")) { _, _ ->
                val pw = outputInput.text.toString()
                if (pw.isNotEmpty()) onUse(pw)
            }
        }
        builder.show()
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
                                    refreshAllGroups()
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
