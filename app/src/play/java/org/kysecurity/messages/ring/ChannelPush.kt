package org.kysecurity.messages.ring

import android.content.Context
import com.google.firebase.messaging.FirebaseMessaging
import kotlinx.coroutines.tasks.await

/** Play-only Firebase Cloud Messaging transport (spec §3, §5.1). */
object ChannelPush : ChannelPushTransport {
    override val hasFirebase: Boolean = true

    override suspend fun fetchFcmToken(context: Context): String? =
        runCatching { FirebaseMessaging.getInstance().token.await() }.getOrNull()

    override suspend fun deleteFcmToken(context: Context) {
        runCatching { FirebaseMessaging.getInstance().deleteToken().await() }
    }
}
