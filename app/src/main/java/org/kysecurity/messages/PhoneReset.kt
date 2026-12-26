package org.kysecurity.messages

import android.app.ActivityManager
import android.content.Context

internal object PhoneReset {
    /**
     * The same as "Clear storage" in Android's settings: files, Keystore keys, jobs, notifications and
     * permissions, for this user or work profile only. The process ends. False when Android refuses.
     * Device tests replace it, or it would end the test run.
     */
    @Volatile
    var clear: (Context) -> Boolean = { context ->
        context.getSystemService(ActivityManager::class.java).clearApplicationUserData()
    }
}
