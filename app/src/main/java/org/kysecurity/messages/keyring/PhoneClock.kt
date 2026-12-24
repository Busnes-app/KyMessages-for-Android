package org.kysecurity.messages.keyring

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import org.kysecurity.messages.core.keyring.lifecycle.PhoneTime
import kotlin.random.Random

/** For a phone that doesn't count its starts: a number of this process only, so it always asks after a new start of the app. */
private val unknownBoot = -Random.nextInt(1, Int.MAX_VALUE)

fun phoneTime(context: Context) = PhoneTime(
    System.currentTimeMillis(),
    SystemClock.elapsedRealtime(),
    runCatching { Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT) }.getOrDefault(unknownBoot),
)
