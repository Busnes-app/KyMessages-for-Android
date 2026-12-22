package org.kysecurity.messages.ring

import android.content.Context

/** Google-free stub for `github` and `fdroid` channels (UnifiedPush only, spec §3, §5.1). */
object ChannelPush : ChannelPushTransport {
    override val hasFirebase: Boolean = false
    override suspend fun fetchFcmToken(context: Context): String? = null
    override suspend fun deleteFcmToken(context: Context) = Unit
}
