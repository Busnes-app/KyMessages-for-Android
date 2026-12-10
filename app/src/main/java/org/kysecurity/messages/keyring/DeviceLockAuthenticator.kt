package org.kysecurity.messages.keyring

import android.app.KeyguardManager
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import androidx.activity.ComponentActivity
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlin.coroutines.resume

/**
 * Platform biometric / device-credential prompt helper for the D1 opt-in
 * "Require device lock for encryption key" Keystore policy (minSdk 31; uses platform
 * `android.hardware.biometrics.BiometricPrompt` with zero extra dependencies).
 */
object DeviceLockAuthenticator {
    private const val ALLOWED_AUTHENTICATORS =
        BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL

    fun canAuthenticate(context: Context): Boolean {
        val bm = context.getSystemService(BiometricManager::class.java)
        if (bm != null && bm.canAuthenticate(ALLOWED_AUTHENTICATORS) == BiometricManager.BIOMETRIC_SUCCESS) {
            return true
        }
        val km = context.getSystemService(KeyguardManager::class.java)
        return km?.isDeviceSecure == true
    }

    suspend fun authenticate(
        activity: ComponentActivity,
        title: String,
        subtitle: String,
    ): Boolean = withContext(Dispatchers.Main.immediate) {
        if (activity.isFinishing || activity.isDestroyed || !canAuthenticate(activity)) {
            return@withContext false
        }
        suspendCancellableCoroutine { cont ->
            val signal = CancellationSignal()
            cont.invokeOnCancellation { signal.cancel() }
            try {
                val prompt = BiometricPrompt.Builder(activity)
                    .setTitle(title)
                    .setSubtitle(subtitle)
                    .setAllowedAuthenticators(ALLOWED_AUTHENTICATORS)
                    .build()
                prompt.authenticate(
                    signal,
                    ContextCompat.getMainExecutor(activity),
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                            if (cont.isActive) cont.resume(true)
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                            if (cont.isActive) cont.resume(false)
                        }
                    },
                )
            } catch (_: Exception) {
                if (cont.isActive) cont.resume(false)
            }
        }
    }
}
