/* SPDX-License-Identifier: Apache-2.0 */

package com.wireguard.android.activity

import android.graphics.Bitmap
import android.net.Uri
import android.os.Bundle
import android.util.Log
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.webkit.CookieManager
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.webkit.WebViewCompat
import com.wireguard.android.Application
import com.wireguard.android.R
import com.wireguard.android.backend.TurnBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.android.turn.VkAccountSession
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

class VkAccountActivity : AppCompatActivity() {
    private var webView: WebView? = null
    private var loginUrl = LOGIN_RU

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        loginUrl = savedInstanceState?.getString(LOGIN_URL_KEY) ?: LOGIN_RU
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            fitsSystemWindows = true
        }
        val status = TextView(this).apply { setText(R.string.vk_account_login_instruction) }
        root.addView(status)
        setContentView(root)
        if (!VkAccountSession.isSupported()) {
            status.setText(R.string.vk_account_webview_required)
            return
        }

        val page = WebView(this)
        webView = page
        WebViewCompat.setProfile(page, VkAccountSession.PROFILE)
        val cookies = WebViewCompat.getProfile(page).cookieManager
        root.addView(page, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        val done = Button(this).apply { setText(R.string.vk_account_verify) }
        root.addView(done)
        val retry = Button(this).apply {
            setText(R.string.vk_account_load_retry)
            visibility = View.GONE
        }
        root.addView(retry)
        page.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
        }
        cookies.setAcceptCookie(true)
        cookies.setAcceptThirdPartyCookies(page, true)
        fun loadLogin(url: String) {
            loginUrl = url
            status.setText(R.string.vk_account_login_instruction)
            retry.visibility = View.GONE
            done.isEnabled = false
            page.loadUrl(url)
        }
        fun loadFailed() {
            status.setText(R.string.vk_account_load_error)
            retry.visibility = View.VISIBLE
            done.isEnabled = false
        }
        retry.setOnClickListener { loadLogin(if (loginUrl == LOGIN_RU) LOGIN_COM else LOGIN_RU) }
        page.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                if (!request.isForMainFrame || isVkUrl(request.url)) return false
                Log.w(TAG, "Blocked main-frame navigation outside VK login hosts")
                loadFailed()
                return true
            }

            override fun onPageStarted(view: WebView, url: String, favicon: Bitmap?) {
                if (!isVkUrl(Uri.parse(url))) {
                    view.stopLoading()
                    loadFailed()
                }
            }

            override fun onPageCommitVisible(view: WebView, url: String) {
                val uri = Uri.parse(url)
                if (isVkUrl(uri) && retry.visibility == View.GONE) {
                    Log.i(TAG, "VK login page visible on ${uri.host}")
                    done.isEnabled = true
                }
            }

            override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
                if (request.isForMainFrame) {
                    Log.w(TAG, "VK login page failed to load (${error.errorCode})")
                    loadFailed()
                }
            }

            override fun onReceivedHttpError(view: WebView, request: WebResourceRequest, response: WebResourceResponse) {
                if (request.isForMainFrame) {
                    Log.w(TAG, "VK login page returned HTTP ${response.statusCode}")
                    loadFailed()
                }
            }
        }
        done.setOnClickListener {
            done.isEnabled = false
            lifecycleScope.launch {
                val ok = withContext(Dispatchers.IO) { verify(cookies) }
                if (ok) {
                    VkAccountSession.enable(applicationContext, cookies)
                    setResult(RESULT_OK)
                    finish()
                } else {
                    status.setText(R.string.vk_account_login_retry)
                    done.isEnabled = true
                }
            }
        }
        if (savedInstanceState == null || page.restoreState(savedInstanceState) == null) {
            done.isEnabled = false
            lifecycleScope.launch {
                // A failed TURN start leaves the local WireGuard interface up.
                // Bring it down so the interactive login can reach VK.
                val manager = Application.getTunnelManager()
                try {
                    for (tunnel in manager.getTunnels().toList()) {
                        if (tunnel.state == Tunnel.State.UP && tunnel.turnSettings?.mode == "vk_link")
                            manager.setTunnelState(tunnel, Tunnel.State.DOWN)
                    }
                    loadLogin(loginUrl)
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (_: Exception) {
                    loadFailed()
                }
            }
        }
    }

    private fun verify(cookies: CookieManager): Boolean {
        return try {
            val reply = JSONObject(TurnBackend.verifyVkAccountSession(cookies) ?: return false)
            if (!reply.optBoolean("ok")) return false
            val data = JSONObject(reply.getString("body"))
            data.optString("type") == "okay" && !data.optJSONObject("data")?.optString("access_token").isNullOrBlank()
        } catch (_: Exception) {
            false
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(LOGIN_URL_KEY, loginUrl)
        webView?.saveState(outState)
    }

    override fun onDestroy() {
        webView?.let { view ->
            view.stopLoading()
            (view.parent as? ViewGroup)?.removeView(view)
            view.destroy()
        }
        webView = null
        super.onDestroy()
    }

    private fun isVkUrl(uri: Uri): Boolean =
        uri.scheme == "https" && uri.userInfo == null && (uri.port == -1 || uri.port == 443) &&
            uri.host?.lowercase() in LOGIN_HOSTS

    private companion object {
        const val TAG = "WireGuard/VkAccount"
        const val LOGIN_URL_KEY = "login_url"
        const val LOGIN_RU = "https://m.vk.ru/login"
        const val LOGIN_COM = "https://m.vk.com/login"
        val LOGIN_HOSTS = setOf(
            "vk.ru", "vk.com", "m.vk.ru", "m.vk.com", "id.vk.ru", "id.vk.com",
            "login.vk.ru", "login.vk.com", "oauth.vk.ru", "oauth.vk.com",
        )
    }
}
