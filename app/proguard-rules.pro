# Keep Compose and BouncyCastle entries intact when R8 minifies release builds.
-dontwarn org.bouncycastle.**

# Preserve JNI class and native method names exported by libkymessages_crypto.so.
-keep class org.kysecurity.messages.core.crypto.VodozemacNative {
    native <methods>;
}

# Preserve E2EEManager.frameCryptors so RawCallKeyProvider updates local sender keyIndex on rotation.
-keepclassmembers class io.livekit.android.e2ee.E2EEManager {
    private java.util.Map frameCryptors;
}
