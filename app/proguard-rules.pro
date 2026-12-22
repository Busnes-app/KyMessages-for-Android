# Keep Compose and BouncyCastle entries intact when R8 minifies release builds.
-dontwarn org.bouncycastle.**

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
