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
import javax.crypto.Cipher
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Platform biometric / device-credential `CryptoObject` helper for the D1 opt-in
 * "Require device lock for encryption key" Keystore policy (minSdk 31; uses platform
 * `android.hardware.biometrics.BiometricPrompt` with zero extra dependencies).
 *
 * Every seal/open operation under D1 binds a freshly initialized [Cipher] via
 * `BiometricPrompt.CryptoObject(cipher)` and executes `updateAAD` + `doFinal` exclusively on
 * `result.cryptoObject.cipher` inside `onAuthenticationSucceeded`.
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

    /**
     * Prompts the user with [BiometricPrompt.CryptoObject] wrapping [cipher] and runs `updateAAD`
     * plus `doFinal` exclusively with `result.cryptoObject.cipher` inside
     * `onAuthenticationSucceeded`.
     *
     * Returns `(iv, output)` on success, or `null` if authentication was cancelled or unavailable.
     */
    suspend fun authenticateAndDoFinal(
        activity: ComponentActivity,
        title: String,
        subtitle: String,
        cipher: Cipher,
        aad: ByteArray,
        input: ByteArray,
    ): Pair<ByteArray?, ByteArray>? = withContext(Dispatchers.Main.immediate) {
        if (activity.isFinishing || activity.isDestroyed || !canAuthenticate(activity)) {
            return@withContext null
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
                    BiometricPrompt.CryptoObject(cipher),
                    signal,
                    ContextCompat.getMainExecutor(activity),
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                            val authedCipher = result?.cryptoObject?.cipher
                            if (authedCipher == null) {
                                if (cont.isActive) cont.resume(null)
                                return
                            }
                            try {
                                authedCipher.updateAAD(aad)
                                val iv = authedCipher.iv
                                val output = authedCipher.doFinal(input)
                                if (cont.isActive) cont.resume(iv to output)
                            } catch (e: Exception) {
                                if (cont.isActive) cont.resumeWithException(e)
                            }
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                            if (cont.isActive) cont.resume(null)
                        }
                    },
                )
            } catch (_: Exception) {
                if (cont.isActive) cont.resume(null)
            }
        }
    }
}
