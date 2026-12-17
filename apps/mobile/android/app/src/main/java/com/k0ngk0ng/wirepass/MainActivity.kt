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
import android.widget.EditText
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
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
import java.util.concurrent.Executors

data class EntryRow(
    val id: String,
    val title: String,
    val username: String,
    val url: String,
    val group: String,
    val hasTotp: Boolean
)

class MainActivity : AppCompatActivity() {
    private val bgColor = Color.parseColor("#0B0F17")
    private val surfaceColor = Color.parseColor("#141B29")
    private val surface2Color = Color.parseColor("#1C2537")
    private val borderColor = Color.parseColor("#253147")
    private val textColor = Color.parseColor("#EEF3FB")
    private val mutedColor = Color.parseColor("#8C9BB5")
    private val accentColor = Color.parseColor("#3B82F6")
    private val okColor = Color.parseColor("#10B981")

    private val worker = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val keyWrapper = StrongBoxKeyWrapper()

    private val prefs by lazy { getSharedPreferences("wirepass_prefs", Context.MODE_PRIVATE) }
    private val activeDbFile by lazy { File(cacheDir, "active.kdbx") }
    private val localKeyFile by lazy { File(filesDir, "local.keyx") }

    private var dbUri: Uri? = null
    private var keyUri: Uri? = null
    private var unlocked = false
    private var dbName = "WirePass"
    private var pendingCompositeKey: String? = null
    private var allEntries: List<EntryRow> = emptyList()
    private var groups: List<String> = emptyList()
    private var selectedGroup = ""
    private var searchQuery = ""
    private var backgroundedAt = 0L
    private var lastCopiedHash: String? = null
    private var clearClipRunnable: Runnable? = null

    private lateinit var rootContainer: LinearLayout

    private val pickDbLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) {
                takePersistable(uri)
                dbUri = uri
                prefs.edit().putString("db_uri", uri.toString()).apply()
                clearQuickUnlock()
                render()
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
            if (uri != null) {
                takePersistable(uri)
                keyUri = uri
                prefs.edit().putString("key_uri", uri.toString()).apply()
                render()
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        prefs.getString("db_uri", null)?.let { dbUri = Uri.parse(it) }
        prefs.getString("key_uri", null)?.let { keyUri = Uri.parse(it) }

        rootContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(bgColor)
        }
        setContentView(rootContainer)
        render()
    }

    override fun onStop() {
        super.onStop()
        backgroundedAt = System.currentTimeMillis()
    }

    override fun onStart() {
        super.onStart()
        if (unlocked && backgroundedAt > 0L && System.currentTimeMillis() - backgroundedAt > 60_000L) {
            lockVault(silent = true)
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        if (isFinishing) {
            lockVault(silent = true)
        }
        worker.shutdown()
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

    private fun stageInputFiles(): Pair<File, File?> {
        val uri = dbUri ?: throw IllegalStateException("请先选择数据库")
        contentResolver.openInputStream(uri)?.use { input ->
            FileOutputStream(activeDbFile).use { output -> input.copyTo(output) }
        } ?: throw IllegalStateException("无法读取数据库文件")

        val stagedKey = keyUri?.let { ku ->
            contentResolver.openInputStream(ku)?.use { input ->
                FileOutputStream(localKeyFile).use { output -> input.copyTo(output) }
            }
            localKeyFile
        }
        return Pair(activeDbFile, stagedKey)
    }

    private fun flushDbToSaf() {
        val uri = dbUri ?: return
        if (!activeDbFile.exists()) return
        contentResolver.openOutputStream(uri, "wt")?.use { output ->
            FileInputStream(activeDbFile).use { input -> input.copyTo(output) }
        }
    }

    private fun wipeStagedFiles() {
        if (activeDbFile.exists()) {
            activeDbFile.delete()
        }
        val oldBackup = File(cacheDir, "active.old.kdbx")
        if (oldBackup.exists()) {
            oldBackup.delete()
        }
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
            background = roundedBg(if (primary) accentColor else surface2Color, if (primary) accentColor else borderColor, 10)
            setPadding(dp(14), dp(10), dp(14), dp(10))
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
            setPadding(dp(14), dp(12), dp(14), dp(12))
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

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }

    private fun render() {
        rootContainer.removeAllViews()
        if (unlocked) {
            renderVault()
        } else {
            renderLocked()
        }
    }

    private fun renderLocked() {
        val scroll = ScrollView(this).apply {
            isFillViewport = true
        }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(24), dp(48), dp(24), dp(36))
        }

        val title = TextView(this).apply {
            text = "WirePass"
            textSize = 28f
            setTypeface(null, Typeface.BOLD)
            setTextColor(textColor)
            gravity = Gravity.CENTER
        }
        box.addView(title, lpMatchWrap())

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBg(surfaceColor, borderColor, 16)
            setPadding(dp(18), dp(20), dp(18), dp(20))
        }

        val dbLabel = TextView(this).apply {
            text = if (dbUri != null) displayNameOf(dbUri) else "未选择数据库"
            setTextColor(if (dbUri != null) textColor else mutedColor)
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
        }
        card.addView(dbLabel, lpMatchWrap())

        val fileRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val openBtn = makeButton("选择数据库") { pickDbLauncher.launch(arrayOf("*/*")) }
        val newBtn = makeButton("新建") { createDbLauncher.launch("WirePass.kdbx") }
        fileRow.addView(
            openBtn,
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) }
        )
        fileRow.addView(
            newBtn,
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        )
        card.addView(fileRow, lpMatchWrap(12))

        val keyRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val keyBtn = makeButton(if (keyUri != null) "密钥：${displayNameOf(keyUri)}" else "密钥文件") {
            pickKeyLauncher.launch(arrayOf("*/*"))
        }
        keyRow.addView(keyBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        if (keyUri != null) {
            val clearKey = makeButton("清除") {
                keyUri = null
                prefs.edit().remove("key_uri").apply()
                render()
            }
            keyRow.addView(
                clearKey,
                LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
                    .apply { marginStart = dp(8) }
            )
        }
        card.addView(keyRow, lpMatchWrap(10))

        if (dbUri != null && hasQuickUnlock() && canUseBiometrics()) {
            val bioBtn = makeButton("生物识别解锁", primary = true) { triggerBiometricUnlock() }
            card.addView(bioBtn, lpMatchWrap(16))
        }

        val passInput = makeInput("主密码", password = true)
        card.addView(passInput, lpMatchWrap(14))

        val unlockBtn = makeButton("解锁", primary = !(hasQuickUnlock() && canUseBiometrics())) {
            val pw = passInput.text.toString()
            if (dbUri == null) {
                toast("请先选择数据库")
                return@makeButton
            }
            if (pw.isEmpty() && keyUri == null) {
                toast("请输入主密码")
                return@makeButton
            }
            passInput.text.clear()
            unlockWithPassword(pw)
        }
        card.addView(unlockBtn, lpMatchWrap(12))

        box.addView(card, lpMatchWrap(24))
        scroll.addView(box)
        rootContainer.addView(
            scroll,
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.MATCH_PARENT)
        )
    }

    private fun renderVault() {
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(16), dp(18), dp(16), dp(10))
        }
        val title = TextView(this).apply {
            text = dbName
            textSize = 20f
            setTypeface(null, Typeface.BOLD)
            setTextColor(textColor)
        }
        header.addView(title, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        if (BuildConfig.SYNC_ENABLED) {
            header.addView(makeButton("同步") { showSyncDialog() }.apply {
                setPadding(dp(10), dp(6), dp(10), dp(6))
            })
        }
        if (pendingCompositeKey != null && !hasQuickUnlock() && canUseBiometrics()) {
            header.addView(makeButton("指纹") { triggerBiometricEnroll() }.apply {
                setPadding(dp(10), dp(6), dp(10), dp(6))
            }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                marginStart = dp(6)
            })
        }
        header.addView(makeButton("新建", primary = true) { showEntryEditor(null) }.apply {
            setPadding(dp(10), dp(6), dp(10), dp(6))
        }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            marginStart = dp(6)
        })
        header.addView(makeButton("锁定") { lockVault(silent = false) }.apply {
            setPadding(dp(10), dp(6), dp(10), dp(6))
        }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            marginStart = dp(6)
        })
        rootContainer.addView(header, lpMatchWrap())

        val searchBox = makeInput("搜索", password = false, initial = searchQuery).apply {
            setSelection(text.length)
        }
        val listHolder = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(24))
        }
        searchBox.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                searchQuery = s?.toString()?.trim().orEmpty()
                populateEntryList(listHolder)
            }
        })
        rootContainer.addView(
            searchBox,
            lpMatchWrap(4).apply { marginStart = dp(16); marginEnd = dp(16) }
        )

        val groupScroll = HorizontalScrollView(this).apply { isHorizontalScrollBarEnabled = false }
        val groupRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(16), dp(10), dp(16), dp(4))
        }
        val chipItems = listOf("" to "全部") + groups.map { it to it }
        for ((gVal, gLabel) in chipItems) {
            val active = selectedGroup == gVal
            val chip = makeButton(gLabel, primary = active) {
                selectedGroup = gVal
                render()
            }.apply {
                textSize = 12f
                setPadding(dp(12), dp(6), dp(12), dp(6))
            }
            groupRow.addView(
                chip,
                LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
                    .apply { marginEnd = dp(8) }
            )
        }
        groupScroll.addView(groupRow)
        rootContainer.addView(groupScroll, lpMatchWrap())

        val scroll = ScrollView(this)
        populateEntryList(listHolder)
        scroll.addView(listHolder)
        rootContainer.addView(
            scroll,
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        )
    }

    private fun populateEntryList(holder: LinearLayout) {
        holder.removeAllViews()
        val q = searchQuery.lowercase()
        val filtered = allEntries.filter { item ->
            val groupOk = selectedGroup.isEmpty() || item.group.endsWith(selectedGroup)
            val queryOk = q.isEmpty() ||
                item.title.lowercase().contains(q) ||
                item.username.lowercase().contains(q) ||
                item.url.lowercase().contains(q)
            groupOk && queryOk
        }
        if (filtered.isEmpty()) {
            val empty = TextView(this).apply {
                text = "暂无条目"
                setTextColor(mutedColor)
                gravity = Gravity.CENTER
                setPadding(0, dp(48), 0, 0)
            }
            holder.addView(empty, lpMatchWrap())
            return
        }
        for (item in filtered) {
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
            val sub = item.username.ifEmpty { item.url.ifEmpty { item.group } }
            textCol.addView(TextView(this).apply {
                text = sub
                textSize = 12f
                setTextColor(mutedColor)
            })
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
            holder.addView(row, lpMatchWrap(8))
        }
    }

    private fun showCreatePasswordDialog(targetUri: Uri) {
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(16), dp(20), dp(8))
        }
        val nameInput = makeInput("数据库名称", initial = "WirePass")
        val pwInput = makeInput("主密码", password = true)
        val confirmInput = makeInput("确认主密码", password = true)
        layout.addView(nameInput, lpMatchWrap())
        layout.addView(pwInput, lpMatchWrap(10))
        layout.addView(confirmInput, lpMatchWrap(10))

        AlertDialog.Builder(this)
            .setTitle("新建数据库")
            .setView(layout)
            .setNegativeButton("取消", null)
            .setPositiveButton("创建") { _, _ ->
                val pw = pwInput.text.toString()
                if (pw.length < 8) {
                    toast("主密码至少 8 位")
                    return@setPositiveButton
                }
                if (pw != confirmInput.text.toString()) {
                    toast("两次输入不一致")
                    return@setPositiveButton
                }
                val name = nameInput.text.toString().ifBlank { "WirePass" }
                dbUri = targetUri
                prefs.edit().putString("db_uri", targetUri.toString()).apply()
                worker.execute {
                    val raw = WirePassFfi.sessionCreateDb(activeDbFile.absolutePath, name, pw, null)
                    val parsed = WirePassFfi.unwrap(raw)
                    if (parsed.isSuccess) {
                        flushDbToSaf()
                    }
                    mainHandler.post {
                        parsed.onSuccess { data ->
                            applySessionSnapshot(data as JSONObject)
                            toast("已创建")
                        }.onFailure { err ->
                            toast(err.message ?: "创建失败")
                        }
                    }
                }
            }
            .show()
    }

    private fun unlockWithPassword(password: String) {
        toast("正在解锁…")
        worker.execute {
            try {
                val (dbFile, kfFile) = stageInputFiles()
                val raw = WirePassFfi.sessionOpen(
                    dbFile.absolutePath,
                    password.ifEmpty { null },
                    kfFile?.absolutePath
                )
                val parsed = WirePassFfi.unwrap(raw)
                mainHandler.post {
                    parsed.onSuccess { data ->
                        applySessionSnapshot(data as JSONObject)
                    }.onFailure { err ->
                        wipeStagedFiles()
                        toast(err.message ?: "解锁失败")
                    }
                }
            } catch (err: Exception) {
                mainHandler.post { toast(err.message ?: "读取失败") }
            }
        }
    }

    private fun unlockWithCompositeKey(compositeKeyB64: String) {
        toast("正在解锁…")
        worker.execute {
            try {
                val (dbFile, _) = stageInputFiles()
                val raw = WirePassFfi.sessionOpenWithKey(dbFile.absolutePath, compositeKeyB64)
                val parsed = WirePassFfi.unwrap(raw)
                mainHandler.post {
                    parsed.onSuccess { data ->
                        applySessionSnapshot(data as JSONObject)
                    }.onFailure { err ->
                        wipeStagedFiles()
                        toast(err.message ?: "快速解锁失败")
                    }
                }
            } catch (err: Exception) {
                mainHandler.post { toast(err.message ?: "读取失败") }
            }
        }
    }

    private fun applySessionSnapshot(obj: JSONObject) {
        dbName = obj.optString("db_name", "WirePass")
        val comp = obj.optString("composite_key_b64", "")
        if (comp.isNotEmpty()) {
            pendingCompositeKey = comp
        }
        val gArr = obj.optJSONArray("groups") ?: JSONArray()
        val gList = mutableListOf<String>()
        for (i in 0 until gArr.length()) {
            val g = gArr.optJSONObject(i)?.optString("name").orEmpty()
            if (g.isNotEmpty() && !gList.contains(g)) {
                gList.add(g)
            }
        }
        groups = gList

        val eArr = obj.optJSONArray("entries") ?: JSONArray()
        val eList = mutableListOf<EntryRow>()
        for (i in 0 until eArr.length()) {
            val e = eArr.optJSONObject(i) ?: continue
            eList.add(
                EntryRow(
                    id = e.optString("id"),
                    title = e.optString("title"),
                    username = e.optString("username"),
                    url = e.optString("url"),
                    group = e.optString("group"),
                    hasTotp = e.optBoolean("has_totp", false)
                )
            )
        }
        allEntries = eList
        unlocked = true
        render()
    }

    private fun refreshSession() {
        worker.execute {
            val parsed = WirePassFfi.unwrap(WirePassFfi.sessionList())
            mainHandler.post {
                parsed.onSuccess { data -> applySessionSnapshot(data as JSONObject) }
            }
        }
    }

    private fun lockVault(silent: Boolean) {
        unlocked = false
        pendingCompositeKey = null
        allEntries = emptyList()
        groups = emptyList()
        selectedGroup = ""
        searchQuery = ""
        try {
            WirePassFfi.sessionLock()
        } catch (_: Throwable) {
        }
        wipeStagedFiles()
        clearClipboardIfOurs()
        if (!silent) {
            render()
            toast("已锁定")
        }
    }

    private fun openEntryDetail(uuid: String) {
        worker.execute {
            val parsed = WirePassFfi.unwrap(WirePassFfi.sessionGetEntry(uuid))
            mainHandler.post {
                parsed.onSuccess { data -> showEntryDetailDialog(data as JSONObject) }
                    .onFailure { err -> toast(err.message ?: "读取失败") }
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
                text = "账号：$username"
                setTextColor(textColor)
                setPadding(0, dp(4), 0, dp(4))
            })
        }
        val passView = TextView(this).apply {
            text = "密码：••••••••••••"
            setTextColor(textColor)
            typeface = Typeface.MONOSPACE
            setPadding(0, dp(6), 0, dp(6))
            setOnClickListener {
                revealed = !revealed
                text = if (revealed) "密码：$password" else "密码：••••••••••••"
            }
        }
        layout.addView(passView)

        if (totp.isNotEmpty()) {
            val totpBtn = makeButton("验证码：$totp · ${remaining}s") {
                copySensitive("WirePass", totp)
            }
            layout.addView(totpBtn, lpMatchWrap(6))
        }
        if (url.isNotEmpty()) {
            layout.addView(TextView(this).apply {
                text = "网址：$url"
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

        val actions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        actions.addView(
            makeButton("复制密码", primary = true) { copySensitive("WirePass", password) },
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(6) }
        )
        if (username.isNotEmpty()) {
            actions.addView(
                makeButton("复制账号") { copyPlain("WirePass", username) },
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            )
        }
        layout.addView(actions, lpMatchWrap(14))

        val uuid = detail.optString("id")
        AlertDialog.Builder(this)
            .setTitle(detail.optString("title"))
            .setView(layout)
            .setPositiveButton("编辑") { _, _ -> showEntryEditor(detail) }
            .setNeutralButton("删除") { _, _ -> deleteEntry(uuid) }
            .setNegativeButton("关闭", null)
            .show()
    }

    private fun showEntryEditor(existing: JSONObject?) {
        val scroll = ScrollView(this)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(14), dp(20), dp(8))
        }
        val groupInput = makeInput(
            "分组",
            initial = existing?.optString("group")?.substringAfterLast('/') ?: "日常网站"
        )
        val titleInput = makeInput("标题", initial = existing?.optString("title").orEmpty())
        val userInput = makeInput("账号", initial = existing?.optString("username").orEmpty())
        val passRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val passInput = makeInput("密码", password = false, initial = existing?.optString("password").orEmpty())
        val genBtn = makeButton("生成") {
            worker.execute {
                val res = WirePassFfi.unwrap(WirePassFfi.generatePassword(24, true, false, 0))
                mainHandler.post {
                    res.onSuccess { d ->
                        passInput.setText((d as JSONObject).optString("value"))
                    }
                }
            }
        }
        passRow.addView(
            passInput,
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) }
        )
        passRow.addView(genBtn)
        val urlInput = makeInput("网址", initial = existing?.optString("url").orEmpty())
        val totpInput = makeInput("动态验证码密钥", initial = existing?.optString("totp_secret").orEmpty())
        val notesInput = makeInput("备注", initial = existing?.optString("notes").orEmpty())

        layout.addView(titleInput, lpMatchWrap())
        layout.addView(groupInput, lpMatchWrap(8))
        layout.addView(userInput, lpMatchWrap(8))
        layout.addView(passRow, lpMatchWrap(8))
        layout.addView(urlInput, lpMatchWrap(8))
        layout.addView(totpInput, lpMatchWrap(8))
        layout.addView(notesInput, lpMatchWrap(8))
        scroll.addView(layout)

        AlertDialog.Builder(this)
            .setTitle(if (existing == null) "新建条目" else "编辑条目")
            .setView(scroll)
            .setNegativeButton("取消", null)
            .setPositiveButton("保存") { _, _ ->
                val payload = JSONObject().apply {
                    existing?.optString("id")?.takeIf { it.isNotEmpty() }?.let { put("id", it) }
                    put("group", groupInput.text.toString().ifBlank { "日常网站" })
                    put("title", titleInput.text.toString())
                    put("username", userInput.text.toString())
                    put("password", passInput.text.toString())
                    put("url", urlInput.text.toString())
                    put("totp_secret", totpInput.text.toString())
                    put("notes", notesInput.text.toString())
                }
                worker.execute {
                    val res = WirePassFfi.unwrap(WirePassFfi.sessionSaveEntry(payload.toString()))
                    if (res.isSuccess) {
                        flushDbToSaf()
                    }
                    mainHandler.post {
                        res.onSuccess {
                            toast("已保存")
                            refreshSession()
                        }.onFailure { err ->
                            toast(err.message ?: "保存失败")
                        }
                    }
                }
            }
            .show()
    }

    private fun deleteEntry(uuid: String) {
        worker.execute {
            val res = WirePassFfi.unwrap(WirePassFfi.sessionDeleteEntry(uuid, false))
            if (res.isSuccess) {
                flushDbToSaf()
            }
            mainHandler.post {
                res.onSuccess {
                    toast("已移入回收站")
                    refreshSession()
                }.onFailure { err ->
                    toast(err.message ?: "删除失败")
                }
            }
        }
    }

    private fun showSyncDialog() {
        val scroll = ScrollView(this)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(14), dp(20), dp(8))
        }
        val kinds = listOf("webdav", "s3", "onedrive", "google_drive", "dropbox")
        val labels = listOf("WebDAV", "S3", "OneDrive", "Google Drive", "Dropbox")
        val savedJson = prefs.getString("sync_target_json", null)
        val saved = savedJson?.let { runCatching { JSONObject(it) }.getOrNull() }
        val spinner = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, labels)
            val idx = kinds.indexOf(saved?.optString("kind", "webdav") ?: "webdav")
            if (idx >= 0) setSelection(idx)
        }
        layout.addView(spinner, lpMatchWrap())

        val field1 = makeInput("地址 / 路径")
        val field2 = makeInput("用户名 / Bucket / Client ID")
        val field3 = makeInput("密码 / Access Key / Access Token", password = true)
        val field4 = makeInput("Secret Key / Refresh Token", password = true)
        val field5 = makeInput("Region / 对象路径")
        layout.addView(field1, lpMatchWrap(10))
        layout.addView(field2, lpMatchWrap(8))
        layout.addView(field3, lpMatchWrap(8))
        layout.addView(field4, lpMatchWrap(8))
        layout.addView(field5, lpMatchWrap(8))

        fun applyKindHints(kind: String) {
            val src = if (saved?.optString("kind") == kind) saved else null
            when (kind) {
                "webdav" -> {
                    field1.hint = "WebDAV 地址"
                    field1.setText(src?.optString("url").orEmpty())
                    field2.hint = "用户名"
                    field2.setText(src?.optString("username").orEmpty())
                    field3.hint = "密码"
                    field3.setText(src?.optString("password").orEmpty())
                    field4.hint = "Bearer 令牌"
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
                    field5.hint = "Region:对象路径"
                    field5.setText(
                        if (src != null) "${src.optString("region", "auto")}:${src.optString("key", "WirePass.kdbx")}" else "auto:WirePass.kdbx"
                    )
                }
                else -> {
                    field1.hint = if (kind == "google_drive") "文件名" else "远程路径"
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

        fun buildTargetJson(): String {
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
            return obj.toString()
        }

        scroll.addView(layout)
        AlertDialog.Builder(this)
            .setTitle("远程同步")
            .setView(scroll)
            .setNegativeButton("取消", null)
            .setNeutralButton("测试") { _, _ ->
                val cfg = buildTargetJson()
                worker.execute {
                    val res = WirePassFfi.unwrap(WirePassFfi.syncTest(cfg))
                    mainHandler.post {
                        res.onSuccess { toast("连接正常") }
                            .onFailure { err -> toast(err.message ?: "连接失败") }
                    }
                }
            }
            .setPositiveButton("保存并同步") { _, _ ->
                val cfg = buildTargetJson()
                prefs.edit().putString("sync_target_json", cfg).apply()
                val etag = prefs.getString("sync_last_etag", null)
                toast("正在同步…")
                worker.execute {
                    val res = WirePassFfi.unwrap(WirePassFfi.sessionSync(cfg, etag))
                    if (res.isSuccess) {
                        val d = res.getOrNull() as? JSONObject
                        d?.optString("etag")?.takeIf { it.isNotEmpty() }?.let {
                            prefs.edit().putString("sync_last_etag", it).apply()
                        }
                        flushDbToSaf()
                    }
                    mainHandler.post {
                        res.onSuccess {
                            toast("同步完成")
                            refreshSession()
                        }.onFailure { err ->
                            toast(err.message ?: "同步失败")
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

    private fun hasQuickUnlock(): Boolean {
        return !prefs.getString("qu_ct", null).isNullOrEmpty() &&
            !prefs.getString("qu_iv", null).isNullOrEmpty()
    }

    private fun clearQuickUnlock() {
        prefs.edit().remove("qu_ct").remove("qu_iv").apply()
        runCatching { keyWrapper.deleteKey() }
    }

    private fun triggerBiometricEnroll() {
        val secret = pendingCompositeKey ?: return
        val cipher = runCatching { keyWrapper.wrapCipher() }.getOrElse {
            toast("无法初始化硬件密钥")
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
                        .putString("qu_ct", Base64.encodeToString(ct, Base64.NO_WRAP))
                        .putString("qu_iv", Base64.encodeToString(iv, Base64.NO_WRAP))
                        .apply()
                    pendingCompositeKey = null
                    toast("已启用生物识别快速解锁")
                    render()
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("启用快速解锁")
            .setNegativeButtonText("取消")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun triggerBiometricUnlock() {
        val ctB64 = prefs.getString("qu_ct", null) ?: return
        val ivB64 = prefs.getString("qu_iv", null) ?: return
        val iv = Base64.decode(ivB64, Base64.NO_WRAP)
        val ct = Base64.decode(ctB64, Base64.NO_WRAP)
        val cipher = runCatching { keyWrapper.unwrapCipher(iv) }.getOrElse {
            clearQuickUnlock()
            toast("生物识别凭据已失效，请使用主密码")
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
                    unlockWithCompositeKey(keyB64)
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("解锁 WirePass")
            .setNegativeButtonText("使用主密码")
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
        toast("已复制")
    }

    private fun copySensitive(label: String, text: String) {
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
        toast("已复制，20 秒后清空")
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
