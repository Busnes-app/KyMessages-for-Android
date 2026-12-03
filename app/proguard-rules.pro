# Keep Compose and BouncyCastle entries intact when R8 minifies release builds.
-dontwarn org.bouncycastle.**

# Preserve JNI class and native method names exported by libkymessages_crypto.so.
-keep class org.kysecurity.messages.core.crypto.VodozemacNative {
    native <methods>;
}
