package com.sam.lockdown

import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.webkit.WebView
import androidx.activity.enableEdgeToEdge

class MainActivity : TauriActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    // Keep the vault out of screenshots, screen recordings and the recent-apps preview.
    window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    // Android 12+: other apps' floating windows (chat heads, "draw over other apps") are hidden while lockDown is
    // in front, so one can't sit over the password box and catch or redirect taps. Needs HIDE_OVERLAY_WINDOWS,
    // which is granted without asking. System windows (the keyboard, notifications) still show.
    if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true)
    super.onCreate(savedInstanceState)
    // Android 14+: accessibility services that aren't real accessibility tools (screen readers, switch access)
    // can't read lockDown's window or what's typed into it. That's how Android keyloggers and banking trojans read
    // other apps; children of the window inherit it.
    if (Build.VERSION.SDK_INT >= 34) window.decorView.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
  }

  override fun onWebViewCreate(webView: WebView) {
    // Ignore taps that arrive while another app's window covers lockDown (tapjacking), on phones before Android 12
    // too, where overlays can't be hidden.
    webView.filterTouchesWhenObscured = true
    if (Build.VERSION.SDK_INT >= 34) webView.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
  }
}
