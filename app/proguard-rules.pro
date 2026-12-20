# Keep Compose and BouncyCastle entries intact when R8 minifies release builds.
-dontwarn org.bouncycastle.**

# org.unifiedpush.android:connector bundles optional RFC 8291 WebPush decryption helpers that
# reference Tink; KyMessages wakes are content-free nudges and never invoke WebPush decryption.
-dontwarn com.google.crypto.tink.**

# Manifest-declared ringing and push components instantiated reflectively by the framework.
-keep class org.kysecurity.messages.ring.RingActivity { <init>(); }
-keep class org.kysecurity.messages.ring.RingActionReceiver { <init>(); }
-keep class org.kysecurity.messages.ring.PendingDeclineJobService { <init>(); }
-keep class org.kysecurity.messages.ring.RingForegroundService { <init>(); }
-keep class org.kysecurity.messages.ring.KyMessagesUnifiedPushService { <init>(); }
-keep class org.kysecurity.messages.push.KyFirebaseMessagingService { <init>(); }

# Preserve JNI class and native method names exported by libkymessages_crypto.so.
-keep class org.kysecurity.messages.core.crypto.VodozemacNative {
    native <methods>;
}

# Preserve E2EEManager.frameCryptors so RawCallKeyProvider updates local sender keyIndex on rotation.
-keepclassmembers class io.livekit.android.e2ee.E2EEManager {
    private java.util.Map frameCryptors;
}
