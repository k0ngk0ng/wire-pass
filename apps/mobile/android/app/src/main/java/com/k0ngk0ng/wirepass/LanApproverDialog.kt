package com.k0ngk0ng.wirepass

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.text.InputType
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.util.Collections
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

object LanApproverDialog {
    const val EXTRA_OPEN_APPROVALS = "open_approvals"
    private const val PREF_NAME = "wirepass_lan_approver"
    private const val KEY_URL = "lan_url"
    private const val KEY_DEVICE_ID = "device_id"
    private const val KEY_SEED_B64 = "seed_b64"
    private const val KEY_DESKTOPS_V2 = "paired_desktops_v2"
    private const val DEFAULT_LAN_PORT = 47892
    private const val CHANNEL_ID = "wirepass_approvals"
    private const val REQ_POST_NOTIFICATIONS = 47892
    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val seenRequestIds: MutableSet<String> = Collections.synchronizedSet(HashSet())
    @Volatile
    private var pollScheduler: ScheduledExecutorService? = null

    private data class PairedDesktop(
        val id: String,
        val name: String,
        val url: String,
        val deviceId: String,
        val seedB64: String
    )

    private data class PendingEntry(
        val desktop: PairedDesktop,
        val item: JSONObject
    )

    fun ensureNotificationPermission(activity: AppCompatActivity, tr: (String, String) -> String) {
        if (!BuildConfig.SYNC_ENABLED) {
            return
        }
        val nm = activity.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                tr("授权审批提醒", "Approval Alerts"),
                NotificationManager.IMPORTANCE_HIGH
            )
            nm.createNotificationChannel(ch)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                activity,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                ActivityCompat.requestPermissions(
                    activity,
                    arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                    REQ_POST_NOTIFICATIONS
                )
            }
        }
    }

    fun startPolling(activity: AppCompatActivity, tr: (String, String) -> String) {
        if (!BuildConfig.SYNC_ENABLED) {
            return
        }
        val appCtx = activity.applicationContext
        val nm = appCtx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                tr("授权审批提醒", "Approval Alerts"),
                NotificationManager.IMPORTANCE_HIGH
            )
            nm.createNotificationChannel(ch)
        }
        if (pollScheduler != null) {
            return
        }
        val scheduler = Executors.newSingleThreadScheduledExecutor()
        pollScheduler = scheduler
        scheduler.scheduleWithFixedDelay(
            {
                try {
                    pollAndNotify(appCtx, tr)
                } catch (_: Exception) {
                }
            },
            1L,
            3L,
            TimeUnit.SECONDS
        )
    }

    fun stopPolling() {
        pollScheduler?.shutdownNow()
        pollScheduler = null
    }

    private fun pollAndNotify(context: Context, tr: (String, String) -> String) {
        val desktops = loadDesktops(context)
        if (desktops.isEmpty()) {
            return
        }
        val activeKeys = HashSet<String>()
        for (d in desktops) {
            try {
                val ts = System.currentTimeMillis() / 1000L
                val pollMsg = "GET\n/lan/v1/pending\n$ts"
                val sigObj = WirePassFfi.unwrap(WirePassFfi.ed25519Sign(d.seedB64, pollMsg)).getOrThrow() as JSONObject
                val sigB64 = sigObj.getString("signature_b64")
                val respText = httpRequest(
                    "GET",
                    "${d.url}/lan/v1/pending",
                    mapOf(
                        "X-WP-Device" to d.deviceId,
                        "X-WP-Timestamp" to ts.toString(),
                        "X-WP-Signature" to sigB64
                    ),
                    null
                )
                val arr = JSONArray(respText)
                for (i in 0 until arr.length()) {
                    val item = arr.getJSONObject(i)
                    val reqId = item.optString("request_id", "")
                    if (reqId.isEmpty()) {
                        continue
                    }
                    val key = "${d.id}:$reqId"
                    activeKeys.add(key)
                    if (seenRequestIds.add(key)) {
                        postApprovalNotification(context, d.name, item, key.hashCode(), tr)
                    }
                }
            } catch (_: Exception) {
            }
        }
        synchronized(seenRequestIds) {
            seenRequestIds.retainAll(activeKeys)
        }
    }

    private fun postApprovalNotification(
        context: Context,
        desktopName: String,
        item: JSONObject,
        notifId: Int,
        tr: (String, String) -> String
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                return
            }
        }
        val caller = item.optString("caller", "cli")
        val action = item.optString("action", "cli_proxy")
        val titlesArr = item.optJSONArray("entry_titles")
        val entryLabel = if (titlesArr != null && titlesArr.length() > 0) {
            titlesArr.optString(0, action)
        } else {
            action
        }
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_OPEN_APPROVALS, true)
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            notifId,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notif = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle(tr("WirePass 授权申请", "WirePass Approval Request"))
            .setContentText("$desktopName · $caller · $entryLabel")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()
        try {
            NotificationManagerCompat.from(context).notify(notifId, notif)
        } catch (_: SecurityException) {
        }
    }

    fun show(
        activity: AppCompatActivity,
        tr: (String, String) -> String,
        onScanQr: (() -> Unit)? = null
    ) {
        if (!BuildConfig.SYNC_ENABLED) {
            return
        }
        ensureNotificationPermission(activity, tr)
        val desktops = loadDesktops(activity)
        if (desktops.isEmpty()) {
            showPairDialog(activity, tr, onScanQr)
        } else {
            showPendingDialog(activity, desktops, tr, onScanQr)
        }
    }

    fun onQrScanned(
        activity: AppCompatActivity,
        payload: String,
        tr: (String, String) -> String,
        onScanQr: (() -> Unit)? = null
    ) {
        if (!BuildConfig.SYNC_ENABLED) {
            return
        }
        val trimmed = payload.trim()
        if (trimmed.isNotEmpty()) {
            pairWithDesktop(activity, trimmed, "", "", tr, onScanQr)
        }
    }

    private fun normalizeLanBaseUrl(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return null
        }
        val withScheme = if (trimmed.contains("://")) trimmed else "http://$trimmed"
        return try {
            val uri = URI(withScheme)
            val host = uri.host ?: return null
            val scheme = uri.scheme ?: "http"
            val port = if (uri.port > 0) uri.port else DEFAULT_LAN_PORT
            "$scheme://$host:$port"
        } catch (_: Exception) {
            null
        }
    }

    private fun defaultDesktopLabel(baseUrl: String): String {
        return try {
            val uri = URI(baseUrl)
            val host = uri.host ?: return baseUrl
            if (uri.port > 0 && uri.port != DEFAULT_LAN_PORT) "$host:${uri.port}" else host
        } catch (_: Exception) {
            baseUrl
        }
    }

    private fun loadDesktops(context: Context): MutableList<PairedDesktop> {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val raw = prefs.getString(KEY_DESKTOPS_V2, null)
        if (!raw.isNullOrBlank()) {
            return try {
                val arr = JSONArray(raw)
                val out = mutableListOf<PairedDesktop>()
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    out.add(
                        PairedDesktop(
                            id = o.getString("id"),
                            name = o.optString("name", o.getString("url")),
                            url = o.getString("url"),
                            deviceId = o.getString("deviceId"),
                            seedB64 = o.getString("seedB64")
                        )
                    )
                }
                out
            } catch (_: Exception) {
                mutableListOf()
            }
        }
        val savedUrl = prefs.getString(KEY_URL, null)
        val savedDevId = prefs.getString(KEY_DEVICE_ID, null)
        val savedSeed = prefs.getString(KEY_SEED_B64, null)
        if (!savedUrl.isNullOrBlank() && !savedDevId.isNullOrBlank() && !savedSeed.isNullOrBlank()) {
            val migrated = mutableListOf(
                PairedDesktop(
                    id = savedDevId,
                    name = defaultDesktopLabel(savedUrl),
                    url = savedUrl,
                    deviceId = savedDevId,
                    seedB64 = savedSeed
                )
            )
            saveDesktops(context, migrated)
            return migrated
        }
        return mutableListOf()
    }

    private fun saveDesktops(context: Context, list: List<PairedDesktop>) {
        val arr = JSONArray()
        for (d in list) {
            arr.put(
                JSONObject().apply {
                    put("id", d.id)
                    put("name", d.name)
                    put("url", d.url)
                    put("deviceId", d.deviceId)
                    put("seedB64", d.seedB64)
                }
            )
        }
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit()
            .putString(KEY_DESKTOPS_V2, arr.toString())
            .remove(KEY_URL)
            .remove(KEY_DEVICE_ID)
            .remove(KEY_SEED_B64)
            .apply()
    }

    private fun showPairDialog(
        activity: AppCompatActivity,
        tr: (String, String) -> String,
        onScanQr: (() -> Unit)?
    ) {
        val box = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 24, 48, 12)
        }
        val hostInput = EditText(activity).apply {
            hint = tr("桌面地址（IP 或 IP:端口，或粘贴配对串）", "Address (IP, IP:port, or paste payload)")
            minLines = 1
        }
        val codeInput = EditText(activity).apply {
            hint = tr("6 位配对码", "6-digit pair code")
            inputType = InputType.TYPE_CLASS_NUMBER
        }
        val labelInput = EditText(activity).apply {
            hint = tr("设备备注（可选，如 办公室 Mac）", "Desktop label (optional)")
        }
        box.addView(hostInput)
        box.addView(codeInput)
        box.addView(labelInput)
        val builder = AlertDialog.Builder(activity)
            .setTitle(tr("配对桌面端", "Pair Desktop"))
            .setView(box)
            .setPositiveButton(tr("配对", "Pair")) { _, _ ->
                val rawHost = hostInput.text.toString().trim()
                val rawCode = codeInput.text.toString().trim()
                val rawLabel = labelInput.text.toString().trim()
                if (rawHost.isNotEmpty()) {
                    pairWithDesktop(activity, rawHost, rawCode, rawLabel, tr, onScanQr)
                }
            }
            .setNegativeButton(tr("取消", "Cancel"), null)
        if (onScanQr != null) {
            builder.setNeutralButton(tr("扫码配对", "Scan QR")) { _, _ ->
                onScanQr()
            }
        }
        builder.show()
    }

    private fun pairWithDesktop(
        activity: AppCompatActivity,
        rawHost: String,
        rawCode: String,
        rawLabel: String,
        tr: (String, String) -> String,
        onScanQr: (() -> Unit)?
    ) {
        ioExecutor.execute {
            try {
                val candidateUrls = mutableListOf<String>()
                var pairId: String? = null
                var pairCode = rawCode
                if (rawHost.startsWith("{")) {
                    val obj = JSONObject(rawHost)
                    pairId = obj.optString("pair_id", "").ifBlank { null }
                    pairCode = obj.getString("pair_code").trim()
                    val urls = obj.getJSONArray("urls")
                    for (i in 0 until urls.length()) {
                        normalizeLanBaseUrl(urls.getString(i))?.let { candidateUrls.add(it) }
                    }
                } else {
                    val normalized = normalizeLanBaseUrl(rawHost)
                        ?: throw IllegalArgumentException(tr("地址格式无效", "Invalid address"))
                    candidateUrls.add(normalized)
                }
                if (candidateUrls.isEmpty() || pairCode.isEmpty()) {
                    throw IllegalArgumentException(tr("请填写桌面地址和 6 位配对码", "Enter desktop address and 6-digit pair code"))
                }

                val gen = WirePassFfi.unwrap(WirePassFfi.ed25519Generate()).getOrThrow() as JSONObject
                val seedB64 = gen.getString("seed_b64")
                val pubB64 = gen.getString("pub_b64")

                var lastErr: Exception? = null
                for (baseUrl in candidateUrls) {
                    try {
                        val body = JSONObject().apply {
                            if (!pairId.isNullOrBlank()) {
                                put("pair_id", pairId)
                            }
                            put("pair_code", pairCode)
                            put("device_name", Build.MODEL ?: "Android")
                            put("device_pub_key_b64", pubB64)
                        }
                        val respText = httpRequest("POST", "$baseUrl/lan/v1/pair/complete", emptyMap(), body.toString())
                        val resp = JSONObject(respText)
                        val deviceId = resp.getString("device_id")
                        val label = rawLabel.ifBlank { defaultDesktopLabel(baseUrl) }
                        val list = loadDesktops(activity)
                        list.removeAll { it.url == baseUrl }
                        list.add(
                            PairedDesktop(
                                id = deviceId,
                                name = label,
                                url = baseUrl,
                                deviceId = deviceId,
                                seedB64 = seedB64
                            )
                        )
                        saveDesktops(activity, list)
                        activity.runOnUiThread {
                            ensureNotificationPermission(activity, tr)
                            startPolling(activity, tr)
                            showPendingDialog(activity, list, tr, onScanQr)
                        }
                        return@execute
                    } catch (err: Exception) {
                        lastErr = err
                    }
                }
                throw lastErr ?: IllegalStateException(tr("无法连接桌面端", "Unable to reach desktop"))
            } catch (err: Exception) {
                activity.runOnUiThread {
                    AlertDialog.Builder(activity)
                        .setTitle(tr("配对失败", "Pairing Failed"))
                        .setMessage(err.message ?: "error")
                        .setPositiveButton(tr("确定", "OK"), null)
                        .show()
                }
            }
        }
    }

    private fun showPendingDialog(
        activity: AppCompatActivity,
        desktops: List<PairedDesktop>,
        tr: (String, String) -> String,
        onScanQr: (() -> Unit)?
    ) {
        ioExecutor.execute {
            val pending = mutableListOf<PendingEntry>()
            var reachable = 0
            for (d in desktops) {
                try {
                    val ts = System.currentTimeMillis() / 1000L
                    val pollMsg = "GET\n/lan/v1/pending\n$ts"
                    val sigObj = WirePassFfi.unwrap(WirePassFfi.ed25519Sign(d.seedB64, pollMsg)).getOrThrow() as JSONObject
                    val sigB64 = sigObj.getString("signature_b64")
                    val respText = httpRequest(
                        "GET",
                        "${d.url}/lan/v1/pending",
                        mapOf(
                            "X-WP-Device" to d.deviceId,
                            "X-WP-Timestamp" to ts.toString(),
                            "X-WP-Signature" to sigB64
                        ),
                        null
                    )
                    reachable += 1
                    val arr = JSONArray(respText)
                    for (i in 0 until arr.length()) {
                        pending.add(PendingEntry(d, arr.getJSONObject(i)))
                    }
                } catch (_: Exception) {
                }
            }
            activity.runOnUiThread {
                renderPendingList(activity, desktops, reachable, pending, tr, onScanQr)
            }
        }
    }

    private fun showManageDesktopsDialog(
        activity: AppCompatActivity,
        tr: (String, String) -> String,
        onScanQr: (() -> Unit)?
    ) {
        val list = loadDesktops(activity)
        val labels = list.map { "${it.name} (${it.url})" }.toTypedArray()
        val builder = AlertDialog.Builder(activity)
            .setTitle(tr("已配对桌面端（点击解绑）", "Paired Desktops (Tap to Unpair)"))
            .setItems(labels) { _, which ->
                val removed = list.removeAt(which)
                saveDesktops(activity, list)
                if (list.isEmpty()) {
                    showPairDialog(activity, tr, onScanQr)
                } else {
                    AlertDialog.Builder(activity)
                        .setTitle(tr("已解绑", "Unpaired"))
                        .setMessage(removed.name)
                        .setPositiveButton(tr("确定", "OK")) { _, _ ->
                            showPendingDialog(activity, list, tr, onScanQr)
                        }
                        .show()
                }
            }
            .setPositiveButton(tr("手动添加", "Add Manually")) { _, _ ->
                showPairDialog(activity, tr, onScanQr)
            }
            .setNegativeButton(tr("关闭", "Close"), null)
        if (onScanQr != null) {
            builder.setNeutralButton(tr("扫码添加", "Scan QR")) { _, _ ->
                onScanQr()
            }
        }
        builder.show()
    }

    private fun renderPendingList(
        activity: AppCompatActivity,
        desktops: List<PairedDesktop>,
        reachable: Int,
        pending: List<PendingEntry>,
        tr: (String, String) -> String,
        onScanQr: (() -> Unit)?
    ) {
        if (pending.isEmpty()) {
            val summary = buildString {
                append(tr("已连接 $reachable/${desktops.size} 台桌面端", "Connected $reachable/${desktops.size} desktop(s)"))
                append("\n")
                append(tr("当前无待审批申请", "No pending requests"))
                for (d in desktops) {
                    append("\n• ${d.name} (${d.url})")
                }
            }
            AlertDialog.Builder(activity)
                .setTitle(tr("授权审批", "Approvals"))
                .setMessage(summary)
                .setPositiveButton(tr("刷新", "Refresh")) { _, _ ->
                    showPendingDialog(activity, loadDesktops(activity), tr, onScanQr)
                }
                .setNeutralButton(tr("添加 / 管理桌面端", "Add / Manage")) { _, _ ->
                    showManageDesktopsDialog(activity, tr, onScanQr)
                }
                .setNegativeButton(tr("关闭", "Close"), null)
                .show()
            return
        }
        val first = pending[0]
        val caller = first.item.optString("caller", "cli")
        val action = first.item.optString("action", "cli_proxy")
        val target = first.item.optString("target", "")
        val method = first.item.optString("method", "")
        val container = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 24, 48, 12)
        }
        container.addView(TextView(activity).apply {
            text = "${first.desktop.name}\n$caller · $action\n$method $target".trim()
        })
        val scroll = ScrollView(activity).apply { addView(container) }
        AlertDialog.Builder(activity)
            .setTitle(tr("确认 AI 授权请求 (${pending.size})", "Confirm AI Request (${pending.size})"))
            .setView(scroll)
            .setPositiveButton(tr("批准一次", "Approve Once")) { _, _ ->
                confirmAndSubmit(activity, first.desktop, first.item, "approve_once", tr, onScanQr)
            }
            .setNeutralButton(tr("租约 3 次", "Lease x3")) { _, _ ->
                confirmAndSubmit(activity, first.desktop, first.item, "approve_lease", tr, onScanQr)
            }
            .setNegativeButton(tr("拒绝", "Deny")) { _, _ ->
                submitDecision(activity, first.desktop, first.item, "deny", tr, onScanQr)
            }
            .show()
    }

    private fun confirmAndSubmit(
        activity: AppCompatActivity,
        desktop: PairedDesktop,
        item: JSONObject,
        decision: String,
        tr: (String, String) -> String,
        onScanQr: (() -> Unit)?
    ) {
        val bm = BiometricManager.from(activity)
        val canAuth = bm.canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        ) == BiometricManager.BIOMETRIC_SUCCESS
        if (!canAuth) {
            submitDecision(activity, desktop, item, decision, tr, onScanQr)
            return
        }
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    submitDecision(activity, desktop, item, decision, tr, onScanQr)
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(tr("确认 WirePass AI 授权", "Confirm WirePass Approval"))
            .setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
            .build()
        prompt.authenticate(info)
    }

    private fun submitDecision(
        activity: AppCompatActivity,
        desktop: PairedDesktop,
        item: JSONObject,
        decision: String,
        tr: (String, String) -> String,
        onScanQr: (() -> Unit)?
    ) {
        ioExecutor.execute {
            try {
                val reqId = item.getString("request_id")
                val version = item.getInt("version")
                val nonce = item.getString("challenge_nonce")
                val method = item.optString("method", "")
                val reqPath = item.optString("path", "")
                val ttl = if (decision == "approve_lease") "300" else ""
                val uses = if (decision == "approve_lease") "3" else ""
                val methodsStr = if (decision == "approve_lease" && method.isNotEmpty()) method else ""
                val pathsStr = if (decision == "approve_lease" && reqPath.isNotEmpty()) reqPath else ""
                val canon = listOf(
                    "decide",
                    reqId,
                    version.toString(),
                    nonce,
                    decision,
                    ttl,
                    uses,
                    methodsStr,
                    pathsStr
                ).joinToString("\n")
                val sigObj = WirePassFfi.unwrap(WirePassFfi.ed25519Sign(desktop.seedB64, canon)).getOrThrow() as JSONObject
                val payload = JSONObject().apply {
                    put("request_id", reqId)
                    put("version", version)
                    put("challenge_nonce", nonce)
                    put("decision", decision)
                    if (decision == "approve_lease") {
                        put("ttl_secs", 300)
                        put("max_uses", 3)
                        if (method.isNotEmpty()) {
                            put("allowed_methods", JSONArray(listOf(method)))
                        }
                        if (reqPath.isNotEmpty()) {
                            put("allowed_path_prefixes", JSONArray(listOf(reqPath)))
                        }
                    }
                }
                val body = JSONObject().apply {
                    put("device_id", desktop.deviceId)
                    put("signature_b64", sigObj.getString("signature_b64"))
                    put("payload", payload)
                }
                httpRequest("POST", "${desktop.url}/lan/v1/approvals/$reqId/decide", emptyMap(), body.toString())
                activity.runOnUiThread {
                    showPendingDialog(activity, loadDesktops(activity), tr, onScanQr)
                }
            } catch (err: Exception) {
                activity.runOnUiThread {
                    AlertDialog.Builder(activity)
                        .setTitle(tr("提交失败", "Submit Failed"))
                        .setMessage(err.message ?: "error")
                        .setPositiveButton(tr("确定", "OK"), null)
                        .show()
                }
            }
        }
    }

    private fun httpRequest(
        method: String,
        urlStr: String,
        headers: Map<String, String>,
        body: String?
    ): String {
        val conn = URL(urlStr).openConnection() as HttpURLConnection
        conn.requestMethod = method
        conn.connectTimeout = 2500
        conn.readTimeout = 4000
        for ((k, v) in headers) {
            conn.setRequestProperty(k, v)
        }
        if (body != null) {
            conn.setRequestProperty("Content-Type", "application/json")
            conn.doOutput = true
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val text = BufferedReader(InputStreamReader(stream ?: return "")).use { it.readText() }
        if (code !in 200..299) {
            throw IllegalStateException("HTTP $code: $text")
        }
        return text
    }
}
