package org.kysecurity.messages.keyring

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import org.kysecurity.messages.core.keyring.lifecycle.PhoneTime
import kotlin.random.Random

/** For a phone that doesn't count its starts: a number of this process only, so it always asks after a new start of the app. */
private val unknownBoot = -Random.nextInt(1, Int.MAX_VALUE)

/** The count can't change while this process lives, so the first answer stays, whatever fails later. */
@Volatile
private var knownBoot: Int? = null

private fun bootCount(context: Context): Int = knownBoot
    ?: runCatching { Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT) }
        .onSuccess { knownBoot = it }
        .getOrDefault(unknownBoot)

fun phoneTime(context: Context) =
    PhoneTime(System.currentTimeMillis(), SystemClock.elapsedRealtime(), bootCount(context))
