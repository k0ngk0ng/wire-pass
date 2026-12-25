package com.k0ngk0ng.wirepass

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import java.util.Locale

data class ParsedAutofillRequest(
    val usernameIds: List<AutofillId>,
    val passwordIds: List<AutofillId>,
    val otpIds: List<AutofillId>,
    val webDomain: String?,
    val appPackage: String?
) {
    val allIds: Array<AutofillId>
        get() = (usernameIds + passwordIds + otpIds).distinct().toTypedArray()

    val hasTargetFields: Boolean
        get() = usernameIds.isNotEmpty() || passwordIds.isNotEmpty() || otpIds.isNotEmpty()

    val queryOrigin: String
        get() = when {
            !webDomain.isNullOrBlank() -> "https://${webDomain.trim()}"
            !appPackage.isNullOrBlank() -> "androidapp://${appPackage.trim()}"
            else -> ""
        }

    val displayTarget: String
        get() = when {
            !webDomain.isNullOrBlank() -> webDomain.trim()
            !appPackage.isNullOrBlank() -> appPackage.trim()
            else -> ""
        }
}

object AutofillFieldParser {
    private val ignoredPackages = setOf(
        "android",
        "com.android.systemui",
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.chrome.canary",
        "com.microsoft.emmx",
        "com.brave.browser",
        "org.mozilla.firefox",
        "org.mozilla.firefox_beta",
        "com.vivaldi.browser",
        "com.opera.browser",
        "com.sec.android.app.sbrowser"
    )

    fun parse(structure: AssistStructure, selfPackage: String): ParsedAutofillRequest {
        val usernameIds = mutableListOf<AutofillId>()
        val passwordIds = mutableListOf<AutofillId>()
        val otpIds = mutableListOf<AutofillId>()
        val textCandidates = mutableListOf<AutofillId>()
        var webDomain: String? = null
        var detectedPackage: String? = structure.activityComponent?.packageName
            ?.takeIf { it.isNotBlank() && it != selfPackage && !ignoredPackages.contains(it) }

        for (i in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(i).rootViewNode ?: continue
            traverse(root) { node ->
                if (webDomain.isNullOrBlank() && !node.webDomain.isNullOrBlank()) {
                    webDomain = node.webDomain
                }
                if (detectedPackage.isNullOrBlank()) {
                    val pkg = node.idPackage
                    if (!pkg.isNullOrBlank() && pkg != selfPackage && !ignoredPackages.contains(pkg)) {
                        detectedPackage = pkg
                    }
                }

                val autofillId = node.autofillId ?: return@traverse
                if (node.visibility != View.VISIBLE || !node.isEnabled) {
                    return@traverse
                }
                val isEditableText = isEditableInput(node)
                if (!isEditableText && node.autofillHints.isNullOrEmpty()) {
                    return@traverse
                }

                when {
                    isPasswordNode(node) -> passwordIds.add(autofillId)
                    isOtpNode(node) -> otpIds.add(autofillId)
                    isUsernameNode(node) -> usernameIds.add(autofillId)
                    isEditableText -> textCandidates.add(autofillId)
                }
            }
        }

        if (usernameIds.isEmpty() && passwordIds.isNotEmpty() && textCandidates.isNotEmpty()) {
            usernameIds.add(textCandidates.last())
        }

        return ParsedAutofillRequest(
            usernameIds = usernameIds.distinct(),
            passwordIds = passwordIds.distinct(),
            otpIds = otpIds.distinct(),
            webDomain = webDomain,
            appPackage = detectedPackage
        )
    }

    private fun isEditableInput(node: AssistStructure.ViewNode): Boolean {
        if (node.autofillType == View.AUTOFILL_TYPE_NONE) {
            return false
        }
        val className = node.className?.lowercase(Locale.ROOT) ?: ""
        if (className.contains("edittext") || className.contains("autocompletetextview")) {
            return true
        }
        val htmlTag = node.htmlInfo?.tag?.lowercase(Locale.ROOT) ?: ""
        if (htmlTag == "input") {
            val htmlType = htmlAttr(node, "type")
            return htmlType !in setOf(
                "hidden",
                "submit",
                "button",
                "checkbox",
                "radio",
                "search",
                "file",
                "range",
                "color"
            )
        }
        return node.inputType != 0
    }

    private fun htmlAttr(node: AssistStructure.ViewNode, key: String): String {
        val attrs = node.htmlInfo?.attributes ?: return ""
        for (pair in attrs) {
            if (pair.first.equals(key, ignoreCase = true)) {
                return (pair.second ?: "").lowercase(Locale.ROOT)
            }
        }
        return ""
    }

    private fun combinedHints(node: AssistStructure.ViewNode): String {
        val parts = mutableListOf<String>()
        node.autofillHints?.forEach { parts.add(it) }
        node.hint?.let { parts.add(it) }
        node.idEntry?.let { parts.add(it) }
        val attrs = node.htmlInfo?.attributes
        if (attrs != null) {
            for (pair in attrs) {
                val k = pair.first.lowercase(Locale.ROOT)
                if (k == "name" || k == "id" || k == "autocomplete" || k == "placeholder" || k == "aria-label") {
                    pair.second?.let { parts.add(it) }
                }
            }
        }
        return parts.joinToString(" ").lowercase(Locale.ROOT)
    }

    private fun isPasswordNode(node: AssistStructure.ViewNode): Boolean {
        val hints = node.autofillHints ?: emptyArray()
        if (hints.any {
                it.equals(View.AUTOFILL_HINT_PASSWORD, ignoreCase = true) ||
                    it.contains("password", ignoreCase = true)
            }
        ) {
            return true
        }
        if (htmlAttr(node, "type") == "password") {
            return true
        }
        val variation = node.inputType and InputType.TYPE_MASK_VARIATION
        val inputClass = node.inputType and InputType.TYPE_MASK_CLASS
        if (inputClass == InputType.TYPE_CLASS_TEXT &&
            (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)
        ) {
            return true
        }
        if (inputClass == InputType.TYPE_CLASS_NUMBER &&
            variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
        ) {
            return true
        }
        val text = combinedHints(node)
        return text.contains("password") || text.contains("passwd") || text.contains("密码")
    }

    private fun isOtpNode(node: AssistStructure.ViewNode): Boolean {
        val hints = node.autofillHints ?: emptyArray()
        if (hints.any {
                it.contains("otp", ignoreCase = true) ||
                    it.contains("2fa", ignoreCase = true) ||
                    it.contains("one-time-code", ignoreCase = true)
            }
        ) {
            return true
        }
        if (htmlAttr(node, "autocomplete").contains("one-time-code")) {
            return true
        }
        val text = combinedHints(node)
        return text.contains("totp") ||
            text.contains("otp") ||
            text.contains("2fa") ||
            text.contains("mfa") ||
            text.contains("one-time-code") ||
            text.contains("验证码")
    }

    private fun isUsernameNode(node: AssistStructure.ViewNode): Boolean {
        val hints = node.autofillHints ?: emptyArray()
        if (hints.any {
                it.equals(View.AUTOFILL_HINT_USERNAME, ignoreCase = true) ||
                    it.equals(View.AUTOFILL_HINT_EMAIL_ADDRESS, ignoreCase = true) ||
                    it.contains("username", ignoreCase = true) ||
                    it.contains("email", ignoreCase = true)
            }
        ) {
            return true
        }
        if (htmlAttr(node, "type") == "email") {
            return true
        }
        val variation = node.inputType and InputType.TYPE_MASK_VARIATION
        val inputClass = node.inputType and InputType.TYPE_MASK_CLASS
        if (inputClass == InputType.TYPE_CLASS_TEXT &&
            (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)
        ) {
            return true
        }
        val text = combinedHints(node)
        return text.contains("user") ||
            text.contains("login") ||
            text.contains("email") ||
            text.contains("account") ||
            text.contains("acct") ||
            text.contains("用户名") ||
            text.contains("账号") ||
            text.contains("邮箱")
    }

    private fun traverse(node: AssistStructure.ViewNode, visit: (AssistStructure.ViewNode) -> Unit) {
        visit(node)
        for (i in 0 until node.childCount) {
            traverse(node.getChildAt(i), visit)
        }
    }
}
