package com.k0ngk0ng.wirepass

import android.content.Context
import android.os.Build
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors

object LanApproverDialog {
    private const val PREF_NAME = "wirepass_lan_approver"
    private const val KEY_URL = "lan_url"
    private const val KEY_DEVICE_ID = "device_id"
    private const val KEY_SEED_B64 = "seed_b64"
    private val ioExecutor = Executors.newSingleThreadExecutor()

    fun show(activity: AppCompatActivity, tr: (String, String) -> String) {
        if (!BuildConfig.SYNC_ENABLED) {
            return
        }
        val prefs = activity.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val savedUrl = prefs.getString(KEY_URL, null)
        val savedDevId = prefs.getString(KEY_DEVICE_ID, null)
        val savedSeed = prefs.getString(KEY_SEED_B64, null)

        if (savedUrl.isNullOrBlank() || savedDevId.isNullOrBlank() || savedSeed.isNullOrBlank()) {
            showPairDialog(activity, tr)
        } else {
            showPendingDialog(activity, savedUrl, savedDevId, savedSeed, tr)
        }
    }

    private fun showPairDialog(activity: AppCompatActivity, tr: (String, String) -> String) {
        val input = EditText(activity).apply {
            hint = tr("粘贴桌面端配对串", "Paste desktop pairing payload")
            minLines = 3
        }
        AlertDialog.Builder(activity)
            .setTitle(tr("配对局域网桌面端", "Pair LAN Desktop"))
            .setView(input)
            .setPositiveButton(tr("配对", "Pair")) { _, _ ->
                val raw = input.text.toString().trim()
                if (raw.isNotEmpty()) {
                    pairWithDesktop(activity, raw, tr)
                }
            }
            .setNegativeButton(tr("取消", "Cancel"), null)
            .show()
    }

    private fun pairWithDesktop(
        activity: AppCompatActivity,
        payloadRaw: String,
        tr: (String, String) -> String
    ) {
        ioExecutor.execute {
            try {
                val obj = JSONObject(payloadRaw)
                val pairId = obj.getString("pair_id")
                val pairCode = obj.getString("pair_code")
                val urls = obj.getJSONArray("urls")
                if (urls.length() == 0) {
                    throw IllegalArgumentException("missing LAN url")
                }
                val baseUrl = urls.getString(0).trimEnd('/')
                val gen = WirePassFfi.unwrap(WirePassFfi.ed25519Generate()).getOrThrow() as JSONObject
                val seedB64 = gen.getString("seed_b64")
                val pubB64 = gen.getString("pub_b64")
                val body = JSONObject().apply {
                    put("pair_id", pairId)
                    put("pair_code", pairCode)
                    put("device_name", Build.MODEL ?: "Android")
                    put("device_pub_key_b64", pubB64)
                }
                val respText = httpRequest("POST", "$baseUrl/lan/v1/pair/complete", emptyMap(), body.toString())
                val resp = JSONObject(respText)
                val deviceId = resp.getString("device_id")
                activity.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit()
                    .putString(KEY_URL, baseUrl)
                    .putString(KEY_DEVICE_ID, deviceId)
                    .putString(KEY_SEED_B64, seedB64)
                    .apply()
                activity.runOnUiThread {
                    showPendingDialog(activity, baseUrl, deviceId, seedB64, tr)
                }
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
        baseUrl: String,
        deviceId: String,
        seedB64: String,
        tr: (String, String) -> String
    ) {
        ioExecutor.execute {
            try {
                val ts = System.currentTimeMillis() / 1000L
                val pollMsg = "GET\n/lan/v1/pending\n$ts"
                val sigObj = WirePassFfi.unwrap(WirePassFfi.ed25519Sign(seedB64, pollMsg)).getOrThrow() as JSONObject
                val sigB64 = sigObj.getString("signature_b64")
                val respText = httpRequest(
                    "GET",
                    "$baseUrl/lan/v1/pending",
                    mapOf(
                        "X-WP-Device" to deviceId,
                        "X-WP-Timestamp" to ts.toString(),
                        "X-WP-Signature" to sigB64
                    ),
                    null
                )
                val arr = JSONArray(respText)
                activity.runOnUiThread {
                    renderPendingList(activity, baseUrl, deviceId, seedB64, arr, tr)
                }
            } catch (err: Exception) {
                activity.runOnUiThread {
                    AlertDialog.Builder(activity)
                        .setTitle(tr("局域网审批", "LAN Approver"))
                        .setMessage(err.message ?: tr("无法连接桌面端", "Unable to reach desktop"))
                        .setPositiveButton(tr("重试", "Retry")) { _, _ ->
                            showPendingDialog(activity, baseUrl, deviceId, seedB64, tr)
                        }
                        .setNeutralButton(tr("取消配对", "Unpair")) { _, _ ->
                            activity.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().clear().apply()
                        }
                        .setNegativeButton(tr("关闭", "Close"), null)
                        .show()
                }
            }
        }
    }

    private fun renderPendingList(
        activity: AppCompatActivity,
        baseUrl: String,
        deviceId: String,
        seedB64: String,
        items: JSONArray,
        tr: (String, String) -> String
    ) {
        if (items.length() == 0) {
            AlertDialog.Builder(activity)
                .setTitle(tr("局域网审批", "LAN Approver"))
                .setMessage(tr("当前无待审批申请\n$baseUrl", "No pending requests\n$baseUrl"))
                .setPositiveButton(tr("刷新", "Refresh")) { _, _ ->
                    showPendingDialog(activity, baseUrl, deviceId, seedB64, tr)
                }
                .setNeutralButton(tr("取消配对", "Unpair")) { _, _ ->
                    activity.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().clear().apply()
                }
                .setNegativeButton(tr("关闭", "Close"), null)
                .show()
            return
        }
        val first = items.getJSONObject(0)
        val reqId = first.getString("request_id")
        val caller = first.optString("caller", "cli")
        val action = first.optString("action", "cli_proxy")
        val target = first.optString("target", "")
        val method = first.optString("method", "")
        val container = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 24, 48, 12)
        }
        container.addView(TextView(activity).apply {
            text = "$caller · $action\n$method $target".trim()
        })
        val scroll = ScrollView(activity).apply { addView(container) }
        AlertDialog.Builder(activity)
            .setTitle(tr("确认 AI 授权请求", "Confirm AI Request"))
            .setView(scroll)
            .setPositiveButton(tr("批准一次", "Approve Once")) { _, _ ->
                confirmAndSubmit(activity, baseUrl, deviceId, seedB64, first, "approve_once", tr)
            }
            .setNeutralButton(tr("租约 3 次", "Lease x3")) { _, _ ->
                confirmAndSubmit(activity, baseUrl, deviceId, seedB64, first, "approve_lease", tr)
            }
            .setNegativeButton(tr("拒绝", "Deny")) { _, _ ->
                submitDecision(activity, baseUrl, deviceId, seedB64, first, "deny", tr)
            }
            .show()
    }

    private fun confirmAndSubmit(
        activity: AppCompatActivity,
        baseUrl: String,
        deviceId: String,
        seedB64: String,
        item: JSONObject,
        decision: String,
        tr: (String, String) -> String
    ) {
        val bm = BiometricManager.from(activity)
        val canAuth = bm.canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        ) == BiometricManager.BIOMETRIC_SUCCESS
        if (!canAuth) {
            submitDecision(activity, baseUrl, deviceId, seedB64, item, decision, tr)
            return
        }
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    submitDecision(activity, baseUrl, deviceId, seedB64, item, decision, tr)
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
        baseUrl: String,
        deviceId: String,
        seedB64: String,
        item: JSONObject,
        decision: String,
        tr: (String, String) -> String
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
                val sigObj = WirePassFfi.unwrap(WirePassFfi.ed25519Sign(seedB64, canon)).getOrThrow() as JSONObject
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
                    put("device_id", deviceId)
                    put("signature_b64", sigObj.getString("signature_b64"))
                    put("payload", payload)
                }
                httpRequest("POST", "$baseUrl/lan/v1/approvals/$reqId/decide", emptyMap(), body.toString())
                activity.runOnUiThread {
                    showPendingDialog(activity, baseUrl, deviceId, seedB64, tr)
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
        conn.connectTimeout = 5000
        conn.readTimeout = 8000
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
