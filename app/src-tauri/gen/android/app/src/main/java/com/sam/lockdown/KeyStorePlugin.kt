package com.sam.lockdown

import android.app.Activity
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.PowerManager
import android.os.PersistableBundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.accessibility.AccessibilityManager
import android.webkit.WebView
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

@InvokeArg
class DataArgs {
    lateinit var data: String
}

/**
 * The phone's side of the key file (PARANOID.md 2): the key file is kept in app storage encrypted under an AES-256
 * key that lives in the Android Keystore (StrongBox if the phone has one, else the TEE) and can never be exported.
 * Rust calls this, never the page. Also copies passwords to the clipboard marked sensitive, so Android 13+ hides
 * them in the clipboard preview.
 *
 * Honest limit: the key file passes through here as a Java string and byte arrays. The arrays are zeroed, but the
 * JVM can copy them and strings can't be wiped.
 */
@TauriPlugin
class KeyStorePlugin(private val activity: Activity) : Plugin(activity) {
    private val alias = "lockdown-key-file"

    /** Set when the screen turns off; cleared when Rust reads it, so a quick off-and-on between reads still counts. */
    @Volatile private var screenWentOff = false

    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) { screenWentOff = true }
    }

    override fun load(webView: WebView) {
        // SCREEN_OFF is only delivered to receivers registered at run time, which is what this is.
        activity.registerReceiver(screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF))
    }

    /**
     * Whether lockDown should lock now: the screen went off since the last call, is off, or the phone is locked.
     * Rust asks every second while a vault is open (lib.rs, watch_phone).
     */
    @Command
    fun shouldLock(invoke: Invoke) {
        val off = screenWentOff
        screenWentOff = false
        val power = activity.getSystemService(Context.POWER_SERVICE) as PowerManager
        val res = JSObject()
        res.put("lock", off || !power.isInteractive || phoneLocked())
        invoke.resolve(res)
    }

    /**
     * Accessibility services that are on and can read the screen and what's typed: Android's usual keylogger.
     * On Android 14+ lockDown's window is marked data-sensitive (MainActivity), which shuts out every service that
     * isn't a real accessibility tool (a screen reader, switch access); on older phones nothing can, so the lock
     * screen names them. Tools that declare themselves as such (TalkBack and the like) aren't listed on Android 12+.
     */
    @Command
    fun screenReaders(invoke: Invoke) {
        val am = activity.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
        val list = JSArray()
        for (info in am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)) {
            if (Build.VERSION.SDK_INT >= 31 && info.isAccessibilityTool) continue
            val si = info.resolveInfo?.serviceInfo
            val name = try { si?.applicationInfo?.loadLabel(activity.packageManager)?.toString() } catch (e: Exception) { null }
            list.put(name ?: si?.packageName ?: info.id ?: "an unknown app")
        }
        val res = JSObject()
        res.put("apps", list)
        res.put("shielded", Build.VERSION.SDK_INT >= 34)
        invoke.resolve(res)
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
        if (strongBox && Build.VERSION.SDK_INT >= 28) spec.setIsStrongBoxBacked(true)
        // Unusable while the phone is locked: something running in the background then can't unwrap the key file.
        // lockDown only needs it when you unlock the vault, which you do on an unlocked phone. Applies to keys made
        // from now on; a key made before keeps working as it was until the app is reinstalled or its data cleared.
        if (Build.VERSION.SDK_INT >= 28) spec.setUnlockedDeviceRequired(true)
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(spec.build())
        return gen.generateKey()
    }

    /** The Keystore key, made on first use: StrongBox if the phone has one, otherwise the TEE. */
    private fun key(): SecretKey {
        (keyStore().getKey(alias, null) as? SecretKey)?.let { return it }
        return try { generate(true) } catch (e: Exception) { generate(false) }
    }

    /** Where the key lives: "strongbox", "tee" or "software" (an old or unusual phone). */
    private fun level(key: SecretKey): String = try {
        val info = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java) as KeyInfo
        if (Build.VERSION.SDK_INT >= 31) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
                else -> "software"
            }
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) "tee" else "software"
        }
    } catch (e: Exception) { "unknown" }

    /** Encrypts `data` (base64): returns base64 of the 12-byte IV followed by the ciphertext and tag. */
    @Command
    fun wrap(invoke: Invoke) {
        val plain = Base64.decode(invoke.parseArgs(DataArgs::class.java).data, Base64.NO_WRAP)
        try {
            val key = key()
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, key)
            val out = c.iv + c.doFinal(plain)
            val res = JSObject()
            res.put("data", Base64.encodeToString(out, Base64.NO_WRAP))
            res.put("level", level(key))
            invoke.resolve(res)
        } catch (e: Exception) {
            invoke.reject("the phone's keystore refused: ${e.message}")
        } finally {
            plain.fill(0)
        }
    }

    /** Decrypts what [wrap] made. */
    @Command
    fun unwrap(invoke: Invoke) {
        val blob = Base64.decode(invoke.parseArgs(DataArgs::class.java).data, Base64.NO_WRAP)
        var plain: ByteArray? = null
        try {
            val key = keyStore().getKey(alias, null) as? SecretKey
                ?: return invoke.reject("this phone's keystore no longer has the key for the key file")
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob, 0, 12))
            plain = c.doFinal(blob, 12, blob.size - 12)
            val res = JSObject()
            res.put("data", Base64.encodeToString(plain, Base64.NO_WRAP))
            invoke.resolve(res)
        } catch (e: Exception) {
            if (phoneLocked()) return invoke.reject("unlock your phone first: the key file can't be opened while it's locked")
            invoke.reject("the phone's copy of the key file can't be opened: ${e.message}")
        } finally {
            plain?.fill(0)
        }
    }

    /** Copies a password, marked sensitive (hidden in Android 13+'s clipboard preview and kept out of suggestions). */
    @Command
    fun copySensitive(invoke: Invoke) {
        val text = invoke.parseArgs(DataArgs::class.java).data
        activity.runOnUiThread {
            try {
                val clip = ClipData.newPlainText("lockDown", text)
                clip.description.extras = PersistableBundle().apply {
                    // ClipDescription.EXTRA_IS_SENSITIVE (API 33); older versions ignore it.
                    putBoolean("android.content.extra.IS_SENSITIVE", true)
                }
                clipboard().setPrimaryClip(clip)
                invoke.resolve()
            } catch (e: Exception) {
                invoke.reject("can't copy: ${e.message}")
            }
        }
    }

    /** Clears the clipboard if it still holds what lockDown copied (its label is "lockDown"). */
    @Command
    fun clearIfOurs(invoke: Invoke) {
        activity.runOnUiThread {
            try {
                val cb = clipboard()
                val ours = cb.primaryClipDescription?.label == "lockDown"
                if (ours) {
                    if (Build.VERSION.SDK_INT >= 28) cb.clearPrimaryClip()
                    else cb.setPrimaryClip(ClipData.newPlainText("", ""))
                }
                val res = JSObject()
                res.put("cleared", ours)
                invoke.resolve(res)
            } catch (e: Exception) {
                invoke.reject("can't clear the clipboard: ${e.message}")
            }
        }
    }

    private fun phoneLocked(): Boolean =
        (activity.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager).isDeviceLocked

    private fun clipboard() = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
}
