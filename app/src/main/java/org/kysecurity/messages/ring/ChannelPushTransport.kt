package org.kysecurity.messages.ring

import android.content.Context

/** Flavor-specific push transport abstraction: Play uses FCM; GitHub/F-Droid stay Google-free. */
interface ChannelPushTransport {
    val hasFirebase: Boolean
    suspend fun fetchFcmToken(context: Context): String?
    suspend fun deleteFcmToken(context: Context)
}
