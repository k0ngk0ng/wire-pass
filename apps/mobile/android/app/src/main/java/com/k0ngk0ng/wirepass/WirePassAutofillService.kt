package com.k0ngk0ng.wirepass

import android.app.assist.AssistStructure
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import org.json.JSONArray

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

        var usernameId: AutofillId? = null
        var passwordId: AutofillId? = null
        var webDomain: String? = null

        for (i in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(i).rootViewNode
            traverseNode(root) { node ->
                if (webDomain == null && !node.webDomain.isNullOrBlank()) {
                    webDomain = node.webDomain
                }
                val hints = node.autofillHints ?: emptyArray()
                if (hints.contains(View.AUTOFILL_HINT_USERNAME) || hints.contains(View.AUTOFILL_HINT_EMAIL_ADDRESS)) {
                    usernameId = node.autofillId
                }
                if (hints.contains(View.AUTOFILL_HINT_PASSWORD)) {
                    passwordId = node.autofillId
                }
            }
        }

        val targetDomain = webDomain
        val passField = passwordId
        if (targetDomain.isNullOrBlank() || passField == null) {
            callback.onSuccess(null)
            return
        }

        val raw = try {
            WirePassFfi.sessionFindByOrigin("https://$targetDomain")
        } catch (_: Throwable) {
            callback.onSuccess(null)
            return
        }
        val list = WirePassFfi.unwrap(raw).getOrNull() as? JSONArray
        if (list == null || list.length() == 0) {
            callback.onSuccess(null)
            return
        }

        val responseBuilder = FillResponse.Builder()
        var added = 0
        for (i in 0 until list.length()) {
            val item = list.optJSONObject(i) ?: continue
            val title = item.optString("title", targetDomain)
            val user = item.optString("username", "")
            val pass = item.optString("password", "")
            if (pass.isEmpty()) {
                continue
            }
            val label = if (user.isNotEmpty()) "$title · $user" else title
            val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                setTextViewText(android.R.id.text1, label)
            }
            val dsBuilder = Dataset.Builder(presentation)
            usernameId?.let { dsBuilder.setValue(it, AutofillValue.forText(user)) }
            dsBuilder.setValue(passField, AutofillValue.forText(pass))
            responseBuilder.addDataset(dsBuilder.build())
            added += 1
        }
        if (added == 0) {
            callback.onSuccess(null)
        } else {
            callback.onSuccess(responseBuilder.build())
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onFailure(tr("请在 WirePass 中保存条目", "Save entries in WirePass"))
    }

    private fun traverseNode(node: AssistStructure.ViewNode, visit: (AssistStructure.ViewNode) -> Unit) {
        visit(node)
        for (i in 0 until node.childCount) {
            traverseNode(node.getChildAt(i), visit)
        }
    }
}
