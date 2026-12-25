package com.k0ngk0ng.wirepass

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import org.json.JSONArray
import java.util.concurrent.atomic.AtomicInteger

class WirePassAutofillService : AutofillService() {
    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val parsed = AutofillFieldParser.parse(structure, packageName)
        if (!parsed.hasTargetFields) {
            callback.onSuccess(null)
            return
        }

        val allIds = parsed.allIds
        if (allIds.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val queryOrigin = parsed.queryOrigin
        val matchResult = if (queryOrigin.isNotEmpty()) {
            runCatching { WirePassFfi.unwrap(WirePassFfi.sessionFindByOrigin(queryOrigin)) }.getOrNull()
        } else {
            runCatching { WirePassFfi.unwrap(WirePassFfi.sessionList()) }.getOrNull()
        }

        val isLocked = matchResult == null || matchResult.isFailure
        if (isLocked) {
            val authIntent = buildAuthIntent(parsed, needUnlock = true)
            val presentation = makePresentation(
                tr("解锁 WirePass 自动填充", "Unlock WirePass to Autofill")
            )
            val response = FillResponse.Builder()
                .setAuthentication(allIds, authIntent.intentSender, presentation)
                .build()
            callback.onSuccess(response)
            return
        }

        val responseBuilder = FillResponse.Builder()
        val list = matchResult.getOrNull() as? JSONArray
        if (list != null) {
            for (i in 0 until list.length()) {
                val item = list.optJSONObject(i) ?: continue
                val title = item.optString("title", parsed.displayTarget.ifEmpty { "WirePass" })
                val user = item.optString("username", "")
                val pass = item.optString("password", "")
                val totp = item.optString("totp", "")
                if (user.isEmpty() && pass.isEmpty() && totp.isEmpty()) {
                    continue
                }
                val label = if (user.isNotEmpty()) "$title · $user" else title
                val dsBuilder = Dataset.Builder(makePresentation(label))
                var bound = 0
                if (user.isNotEmpty()) {
                    for (id in parsed.usernameIds) {
                        dsBuilder.setValue(id, AutofillValue.forText(user))
                        bound += 1
                    }
                }
                if (pass.isNotEmpty()) {
                    for (id in parsed.passwordIds) {
                        dsBuilder.setValue(id, AutofillValue.forText(pass))
                        bound += 1
                    }
                }
                if (totp.isNotEmpty()) {
                    for (id in parsed.otpIds) {
                        dsBuilder.setValue(id, AutofillValue.forText(totp))
                        bound += 1
                    }
                }
                if (bound > 0) {
                    responseBuilder.addDataset(dsBuilder.build())
                }
            }
        }

        val pickerIntent = buildAuthIntent(parsed, needUnlock = false)
        val pickerDataset = Dataset.Builder(
            makePresentation(tr("在 WirePass 中选择账号…", "Choose in WirePass…"))
        ).apply {
            for (id in allIds) {
                setValue(id, null)
            }
            setAuthentication(pickerIntent.intentSender)
        }.build()
        responseBuilder.addDataset(pickerDataset)

        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onFailure(tr("请在 WirePass 中保存条目", "Save entries in WirePass"))
    }

    private fun makePresentation(label: String): RemoteViews {
        return RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, label)
        }
    }

    private fun buildAuthIntent(parsed: ParsedAutofillRequest, needUnlock: Boolean): PendingIntent {
        val intent = Intent(this, AutofillAuthActivity::class.java).apply {
            putParcelableArrayListExtra(AutofillAuthActivity.EXTRA_USER_IDS, ArrayList(parsed.usernameIds))
            putParcelableArrayListExtra(AutofillAuthActivity.EXTRA_PASS_IDS, ArrayList(parsed.passwordIds))
            putParcelableArrayListExtra(AutofillAuthActivity.EXTRA_OTP_IDS, ArrayList(parsed.otpIds))
            putExtra(AutofillAuthActivity.EXTRA_QUERY_ORIGIN, parsed.queryOrigin)
            putExtra(AutofillAuthActivity.EXTRA_DISPLAY_TARGET, parsed.displayTarget)
            putExtra(AutofillAuthActivity.EXTRA_NEED_UNLOCK, needUnlock)
        }
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        return PendingIntent.getActivity(this, reqCounter.incrementAndGet(), intent, flags)
    }

    companion object {
        private val reqCounter = AtomicInteger(1000)
    }
}
