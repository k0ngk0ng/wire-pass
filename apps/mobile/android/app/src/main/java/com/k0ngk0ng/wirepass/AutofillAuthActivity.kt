package com.k0ngk0ng.wirepass

import android.app.Activity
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
import android.service.autofill.Dataset
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.util.Base64
import android.view.Gravity
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RemoteViews
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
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
import java.util.concurrent.Executors

class AutofillAuthActivity : AppCompatActivity() {
    companion object {
        const val EXTRA_USER_IDS = "wp_af_user_ids"
        const val EXTRA_PASS_IDS = "wp_af_pass_ids"
        const val EXTRA_OTP_IDS = "wp_af_otp_ids"
        const val EXTRA_QUERY_ORIGIN = "wp_af_query_origin"
        const val EXTRA_DISPLAY_TARGET = "wp_af_display_target"
        const val EXTRA_NEED_UNLOCK = "wp_af_need_unlock"
    }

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
    private val stagedKeyFile by lazy { File(cacheDir, "active.keyx") }

    private var userIds: List<AutofillId> = emptyList()
    private var passIds: List<AutofillId> = emptyList()
    private var otpIds: List<AutofillId> = emptyList()
    private var queryOrigin = ""
    private var displayTarget = ""

    private val databases = mutableListOf<SavedDb>()
    private var selectedDb: SavedDb? = null
    private var isUnlocked = false
    private var autoPromptedBiometric = false

    private var matchedEntries: List<JSONObject> = emptyList()
    private var allEntries: List<JSONObject> = emptyList()
    private var searchQuery = ""

    private lateinit var rootContainer: LinearLayout
    private var listHolder: LinearLayout? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        userIds = readParcelableIds(EXTRA_USER_IDS)
        passIds = readParcelableIds(EXTRA_PASS_IDS)
        otpIds = readParcelableIds(EXTRA_OTP_IDS)
        queryOrigin = intent.getStringExtra(EXTRA_QUERY_ORIGIN) ?: ""
        displayTarget = intent.getStringExtra(EXTRA_DISPLAY_TARGET) ?: ""

        loadDatabases()
        selectedDb = databases.firstOrNull()

        rootContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(bgColor)
        }
        setContentView(rootContainer)

        val sessionCheck = runCatching { WirePassFfi.unwrap(WirePassFfi.sessionList()) }.getOrNull()
        isUnlocked = sessionCheck?.isSuccess == true
        if (isUnlocked) {
            loadVaultMatches()
        } else {
            render()
        }
    }

    @Suppress("DEPRECATION")
    private fun readParcelableIds(key: String): List<AutofillId> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(key, AutofillId::class.java) ?: emptyList()
        } else {
            intent.getParcelableArrayListExtra<AutofillId>(key) ?: emptyList()
        }
    }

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

    private fun remoteCacheFile(databaseId: String): File = File(filesDir, "remote-$databaseId.kdbx")

    private fun hasQuickUnlock(databaseId: String): Boolean {
        return !prefs.getString("qu_ct_$databaseId", null).isNullOrEmpty() &&
            !prefs.getString("qu_iv_$databaseId", null).isNullOrEmpty()
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun roundedBg(fill: Int, stroke: Int = borderColor, radiusDp: Int = 10): GradientDrawable {
        return GradientDrawable().apply {
            setColor(fill)
            cornerRadius = dp(radiusDp).toFloat()
            setStroke(dp(1), stroke)
        }
    }

    private fun lpMatchWrap(topDp: Int = 0): LinearLayout.LayoutParams {
        return LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(topDp) }
    }

    private fun makeButton(label: String, primary: Boolean = false, onClick: () -> Unit): Button {
        return Button(this).apply {
            text = label
            isAllCaps = false
            setTextColor(textColor)
            textSize = 14f
            minHeight = 0
            minimumHeight = 0
            background = roundedBg(if (primary) accentColor else surface2Color, if (primary) accentColor else borderColor, 10)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            setOnClickListener { onClick() }
        }
    }

    private fun render() {
        rootContainer.removeAllViews()
        listHolder = null

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(16), dp(18), dp(16), dp(10))
        }
        val titleCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        titleCol.addView(TextView(this).apply {
            text = tr("WirePass 自动填充", "WirePass AutoFill")
            textSize = 19f
            setTypeface(null, Typeface.BOLD)
            setTextColor(textColor)
        })
        if (displayTarget.isNotEmpty()) {
            titleCol.addView(TextView(this).apply {
                text = displayTarget
                textSize = 12f
                setTextColor(mutedColor)
            })
        }
        header.addView(titleCol, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        header.addView(makeButton(tr("取消", "Cancel")) {
            setResult(Activity.RESULT_CANCELED)
            finish()
        })
        rootContainer.addView(header, lpMatchWrap())

        if (!isUnlocked) {
            renderUnlockView()
        } else {
            renderPickerView()
        }
    }

    private fun renderUnlockView() {
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(24))
        }

        if (databases.isEmpty()) {
            body.addView(TextView(this).apply {
                text = tr("请先在 WirePass 应用中添加数据库", "Add a database in WirePass first")
                textSize = 14f
                setTextColor(mutedColor)
                gravity = Gravity.CENTER
                setPadding(dp(16), dp(36), dp(16), dp(16))
            }, lpMatchWrap())
            body.addView(makeButton(tr("打开 WirePass", "Open WirePass"), primary = true) {
                startActivity(Intent(this, MainActivity::class.java))
                setResult(Activity.RESULT_CANCELED)
                finish()
            }, lpMatchWrap(12))
            rootContainer.addView(body, lpMatchWrap())
            return
        }

        val db = selectedDb ?: databases.first()
        selectedDb = db

        if (databases.size > 1) {
            val dbRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            for (item in databases) {
                val selected = item.id == db.id
                dbRow.addView(makeButton(item.name, primary = selected) {
                    selectedDb = item
                    autoPromptedBiometric = false
                    render()
                }, LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { marginEnd = dp(8) })
            }
            body.addView(dbRow, lpMatchWrap(4))
        }

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBg(surfaceColor, borderColor, 14)
            setPadding(dp(16), dp(16), dp(16), dp(16))
        }
        card.addView(TextView(this).apply {
            text = db.name
            textSize = 16f
            setTypeface(null, Typeface.BOLD)
            setTextColor(textColor)
        }, lpMatchWrap())

        val canBio = hasQuickUnlock(db.id) &&
            BiometricManager.from(this).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS

        if (canBio) {
            card.addView(makeButton(tr("生物识别解锁", "Unlock with Biometrics"), primary = true) {
                promptBiometricUnlock(db)
            }, lpMatchWrap(12))
            if (!autoPromptedBiometric) {
                autoPromptedBiometric = true
                mainHandler.postDelayed({ promptBiometricUnlock(db) }, 160)
            }
        }

        val passInput = EditText(this).apply {
            hint = tr("主密码", "Master Password")
            setHintTextColor(mutedColor)
            setTextColor(textColor)
            inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_VARIATION_PASSWORD or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            background = roundedBg(surface2Color, borderColor, 10)
            setPadding(dp(12), dp(11), dp(12), dp(11))
        }
        card.addView(passInput, lpMatchWrap(12))
        card.addView(makeButton(tr("主密码解锁", "Unlock with Password"), primary = !canBio) {
            unlockWithPassword(db, passInput.text.toString())
        }, lpMatchWrap(10))

        body.addView(card, lpMatchWrap(10))
        rootContainer.addView(body, lpMatchWrap())
    }

    private fun stageFiles(db: SavedDb): Pair<File, File?> {
        if (db.isRemote) {
            val cache = remoteCacheFile(db.id)
            if (!cache.exists()) {
                throw IllegalStateException(tr("请先在 WirePass 中同步此数据库", "Sync this database in WirePass first"))
            }
            FileInputStream(cache).use { inp ->
                FileOutputStream(activeDbFile).use { out -> inp.copyTo(out) }
            }
        } else {
            val uriStr = db.dbUri ?: throw IllegalStateException(tr("无法读取数据库文件", "Cannot read database file"))
            contentResolver.openInputStream(Uri.parse(uriStr))?.use { inp ->
                FileOutputStream(activeDbFile).use { out -> inp.copyTo(out) }
            } ?: throw IllegalStateException(tr("无法读取数据库文件", "Cannot read database file"))
        }
        val keyFile = db.keyUri?.let { kuStr ->
            contentResolver.openInputStream(Uri.parse(kuStr))?.use { inp ->
                FileOutputStream(stagedKeyFile).use { out -> inp.copyTo(out) }
            } ?: throw IllegalStateException(tr("无法读取密钥文件", "Cannot read key file"))
            stagedKeyFile
        }
        return Pair(activeDbFile, keyFile)
    }

    private fun unlockWithPassword(db: SavedDb, password: String) {
        Toast.makeText(this, tr("正在解锁…", "Unlocking…"), Toast.LENGTH_SHORT).show()
        worker.execute {
            val res = runCatching {
                val (dbFile, keyFile) = stageFiles(db)
                WirePassFfi.unwrap(
                    WirePassFfi.sessionOpen(dbFile.absolutePath, password.ifEmpty { null }, keyFile?.absolutePath)
                ).getOrThrow()
                WirePassFfi.sessionSetReadOnly(true)
            }
            mainHandler.post {
                res.onSuccess {
                    isUnlocked = true
                    loadVaultMatches()
                }.onFailure { err ->
                    Toast.makeText(
                        this,
                        err.message ?: tr("解锁失败", "Unlock failed"),
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
        }
    }

    private fun promptBiometricUnlock(db: SavedDb) {
        val ctB64 = prefs.getString("qu_ct_${db.id}", null) ?: return
        val ivB64 = prefs.getString("qu_iv_${db.id}", null) ?: return
        val cipher = try {
            keyWrapper.unwrapCipher(db.id, Base64.decode(ivB64, Base64.NO_WRAP))
        } catch (_: Exception) {
            return
        }
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authed = result.cryptoObject?.cipher ?: return
                    worker.execute {
                        val res = runCatching {
                            val keyBytes = authed.doFinal(Base64.decode(ctB64, Base64.NO_WRAP))
                            val compositeB64 = String(keyBytes, StandardCharsets.UTF_8)
                            val (dbFile, _) = stageFiles(db)
                            WirePassFfi.unwrap(
                                WirePassFfi.sessionOpenWithKey(dbFile.absolutePath, compositeB64)
                            ).getOrThrow()
                            WirePassFfi.sessionSetReadOnly(true)
                        }
                        mainHandler.post {
                            res.onSuccess {
                                isUnlocked = true
                                loadVaultMatches()
                            }.onFailure { err ->
                                Toast.makeText(
                                    this@AutofillAuthActivity,
                                    err.message ?: tr("生物识别解锁失败", "Biometric unlock failed"),
                                    Toast.LENGTH_SHORT
                                ).show()
                            }
                        }
                    }
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(db.name)
            .setNegativeButtonText(tr("使用主密码", "Use Master Password"))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun loadVaultMatches() {
        worker.execute {
            val matches = mutableListOf<JSONObject>()
            if (queryOrigin.isNotEmpty()) {
                val arr = runCatching {
                    WirePassFfi.unwrap(WirePassFfi.sessionFindByOrigin(queryOrigin)).getOrNull() as? JSONArray
                }.getOrNull()
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        arr.optJSONObject(i)?.let { matches.add(it) }
                    }
                }
            }
            val all = mutableListOf<JSONObject>()
            val snap = runCatching {
                WirePassFfi.unwrap(WirePassFfi.sessionList()).getOrNull() as? JSONObject
            }.getOrNull()
            val entriesArr = snap?.optJSONArray("entries")
            if (entriesArr != null) {
                for (i in 0 until entriesArr.length()) {
                    entriesArr.optJSONObject(i)?.let { all.add(it) }
                }
            }
            mainHandler.post {
                matchedEntries = matches
                allEntries = all
                render()
            }
        }
    }

    private fun renderPickerView() {
        val clearBtn = TextView(this).apply {
            text = "×"
            textSize = 18f
            setTextColor(mutedColor)
            gravity = Gravity.CENTER
            setPadding(dp(10), dp(4), dp(10), dp(4))
            visibility = if (searchQuery.isEmpty()) android.view.View.GONE else android.view.View.VISIBLE
        }
        val searchBox = EditText(this).apply {
            hint = tr("搜索全部条目…", "Search all entries…")
            setHintTextColor(mutedColor)
            setTextColor(textColor)
            setText(searchQuery)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            background = null
            setPadding(dp(12), dp(10), dp(4), dp(10))
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                    searchQuery = s?.toString()?.trim() ?: ""
                    clearBtn.visibility = if (searchQuery.isEmpty()) android.view.View.GONE else android.view.View.VISIBLE
                    populateList()
                }
                override fun afterTextChanged(s: Editable?) {}
            })
        }
        clearBtn.setOnClickListener { searchBox.setText("") }
        val searchRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = roundedBg(surfaceColor, borderColor, 10)
            addView(searchBox, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            addView(clearBtn)
        }
        val wrap = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(4), dp(16), dp(8))
        }
        wrap.addView(searchRow, lpMatchWrap())
        rootContainer.addView(wrap, lpMatchWrap())

        val scroll = ScrollView(this)
        val holder = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(4), dp(16), dp(24))
        }
        listHolder = holder
        scroll.addView(holder)
        rootContainer.addView(
            scroll,
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        )
        populateList()
    }

    private fun populateList() {
        val holder = listHolder ?: return
        holder.removeAllViews()
        val q = searchQuery.lowercase()

        if (q.isEmpty() && matchedEntries.isNotEmpty()) {
            holder.addView(TextView(this).apply {
                text = tr("推荐匹配", "Recommended Matches")
                textSize = 12f
                setTypeface(null, Typeface.BOLD)
                setTextColor(okColor)
            }, lpMatchWrap(4))
            for (item in matchedEntries) {
                holder.addView(buildEntryCard(item, highlight = true), lpMatchWrap(8))
            }
        }

        val filtered = if (q.isEmpty()) {
            val matchedIds = matchedEntries.map { it.optString("id") }.toSet()
            allEntries.filter { it.optString("id") !in matchedIds }
        } else {
            allEntries.filter { obj ->
                val urlsArr = obj.optJSONArray("urls")
                var urlHit = obj.optString("url").lowercase().contains(q)
                if (!urlHit && urlsArr != null) {
                    for (i in 0 until urlsArr.length()) {
                        if (urlsArr.optString(i, "").lowercase().contains(q)) {
                            urlHit = true
                            break
                        }
                    }
                }
                obj.optString("title").lowercase().contains(q) ||
                    obj.optString("username").lowercase().contains(q) ||
                    urlHit ||
                    obj.optString("group").lowercase().contains(q)
            }
        }

        if (filtered.isNotEmpty()) {
            holder.addView(TextView(this).apply {
                text = if (q.isEmpty()) tr("全部条目", "All Entries") else tr("搜索结果", "Search Results")
                textSize = 12f
                setTypeface(null, Typeface.BOLD)
                setTextColor(mutedColor)
            }, lpMatchWrap(14))
            for (item in filtered.take(80)) {
                holder.addView(buildEntryCard(item, highlight = false), lpMatchWrap(8))
            }
        } else if (matchedEntries.isEmpty()) {
            holder.addView(TextView(this).apply {
                text = tr("未找到匹配条目", "No matching entries")
                textSize = 14f
                setTextColor(mutedColor)
                gravity = Gravity.CENTER
                setPadding(dp(12), dp(32), dp(12), dp(12))
            }, lpMatchWrap())
        }
    }

    private fun buildEntryCard(item: JSONObject, highlight: Boolean): LinearLayout {
        val entryId = item.optString("id")
        val title = item.optString("title").ifEmpty { "WirePass" }
        val user = item.optString("username", "")
        val hasTotp = item.optBoolean("has_totp", false)

        return LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = roundedBg(surfaceColor, if (highlight) okColor else borderColor, 12)
            setPadding(dp(14), dp(12), dp(14), dp(12))

            val meta = LinearLayout(this@AutofillAuthActivity).apply {
                orientation = LinearLayout.VERTICAL
            }
            meta.addView(TextView(this@AutofillAuthActivity).apply {
                text = title
                textSize = 15f
                setTypeface(null, Typeface.BOLD)
                setTextColor(textColor)
            })
            if (user.isNotEmpty()) {
                meta.addView(TextView(this@AutofillAuthActivity).apply {
                    text = user
                    textSize = 12f
                    setTextColor(mutedColor)
                })
            }
            addView(meta, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))

            if (hasTotp) {
                addView(TextView(this@AutofillAuthActivity).apply {
                    text = "2FA"
                    textSize = 11f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(accentColor)
                    setPadding(dp(8), dp(2), dp(8), dp(2))
                })
            }

            setOnClickListener { selectAndFillEntry(entryId) }
        }
    }

    private fun selectAndFillEntry(entryId: String) {
        worker.execute {
            val detail = runCatching {
                WirePassFfi.unwrap(WirePassFfi.sessionGetEntry(entryId)).getOrThrow() as JSONObject
            }
            mainHandler.post {
                detail.onSuccess { obj ->
                    val title = obj.optString("title", "WirePass")
                    val user = obj.optString("username", "")
                    val pass = obj.optString("password", "")
                    val totp = obj.optString("totp", "")

                    if (totp.isNotEmpty() && otpIds.isEmpty()) {
                        copySensitiveTotp(totp)
                    }

                    val label = if (user.isNotEmpty()) "$title · $user" else title
                    val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                        setTextViewText(android.R.id.text1, label)
                    }
                    val dsBuilder = Dataset.Builder(presentation)
                    var bound = 0
                    if (user.isNotEmpty()) {
                        for (id in userIds) {
                            dsBuilder.setValue(id, AutofillValue.forText(user))
                            bound += 1
                        }
                    }
                    if (pass.isNotEmpty()) {
                        for (id in passIds) {
                            dsBuilder.setValue(id, AutofillValue.forText(pass))
                            bound += 1
                        }
                    }
                    if (totp.isNotEmpty()) {
                        for (id in otpIds) {
                            dsBuilder.setValue(id, AutofillValue.forText(totp))
                            bound += 1
                        }
                    }
                    if (bound == 0) {
                        Toast.makeText(
                            this,
                            tr("当前条目没有可填充的字段", "No fillable fields in this entry"),
                            Toast.LENGTH_SHORT
                        ).show()
                        return@onSuccess
                    }

                    val reply = Intent().apply {
                        putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dsBuilder.build())
                    }
                    setResult(Activity.RESULT_OK, reply)
                    finish()
                }.onFailure { err ->
                    Toast.makeText(
                        this,
                        err.message ?: tr("读取条目失败", "Failed to load entry"),
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
        }
    }

    private fun copySensitiveTotp(code: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        val clip = ClipData.newPlainText("WirePass TOTP", code)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        cm.setPrimaryClip(clip)
        Toast.makeText(this, tr("动态验证码已复制", "2FA code copied"), Toast.LENGTH_SHORT).show()
    }
}
