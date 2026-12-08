/* SPDX-License-Identifier: Apache-2.0 */

package com.wireguard.android.turn

import android.content.Context
import android.webkit.CookieManager
import androidx.webkit.ProfileStore
import androidx.webkit.WebViewFeature
import com.wireguard.android.backend.TurnBackend
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

object VkAccountSession {
    const val PROFILE = "wgturn-vk-account"
    private const val PREFS = "vk_account"
    private const val ENABLED = "signed_in"

    @Volatile
    private var activeCookies: CookieManager? = null

    val isSignedIn: Boolean
        get() = activeCookies != null

    fun isSupported() = WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)

    // Access the profile on the main thread. The token exchange only uses its cookie store.
    fun initialize(context: Context) {
        TurnBackend.setVkAccountCookies { activeCookies }
        val preferences = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (preferences.getBoolean(ENABLED, false) && isSupported()) {
            activeCookies = ProfileStore.getInstance().getOrCreateProfile(PROFILE).cookieManager
        }
    }

    fun enable(context: Context, cookies: CookieManager) {
        cookies.flush()
        activeCookies = cookies
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(ENABLED, true).apply()
    }

    suspend fun signOut(context: Context) {
        val cookies = activeCookies
        activeCookies = null
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().remove(ENABLED).apply()
        if (cookies != null) {
            suspendCancellableCoroutine { result ->
                cookies.removeAllCookies {
                    cookies.flush()
                    if (result.isActive)
                        result.resume(Unit)
                }
            }
        }
    }
}
