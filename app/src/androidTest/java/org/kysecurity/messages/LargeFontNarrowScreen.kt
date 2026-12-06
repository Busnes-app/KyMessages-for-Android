package org.kysecurity.messages

import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry

/**
 * Test-only: the device as a narrow phone (360dp wide at most) at the largest system font
 * (font_scale 2.0, Android 14's maximum) until [close] puts both settings back.
 */
class LargeFontNarrowScreen : AutoCloseable {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val oldScale = shell("settings get system font_scale").trim()
    private val oldSize = Regex("Override size: (\\d+x\\d+)").find(shell("wm size"))?.groupValues?.get(1)
    private val oldWidthDp = instrumentation.targetContext.applicationContext.resources.configuration.screenWidthDp

    init {
        val (width, height) = Regex("Physical size: (\\d+)x(\\d+)").find(shell("wm size"))!!.destructured
        val narrow = 360 * instrumentation.targetContext.resources.displayMetrics.densityDpi / 160
        if (width.toInt() > narrow) shell("wm size ${narrow}x$height")
        shell("settings put system font_scale 2.0")
        awaitConfig { it.fontScale == 2f && it.screenWidthDp <= 360 }
    }

    override fun close() {
        shell(if (oldScale == "null") "settings delete system font_scale" else "settings put system font_scale $oldScale")
        shell("wm size ${oldSize ?: "reset"}")
        awaitConfig {
            val scaleRestored = it.fontScale.toString() == oldScale || (oldScale == "null" && it.fontScale == 1f)
            scaleRestored && it.screenWidthDp == oldWidthDp
        }
        instrumentation.waitForIdleSync()
    }

    private fun awaitConfig(ready: (android.content.res.Configuration) -> Boolean) {
        repeat(100) {
            if (ready(instrumentation.targetContext.applicationContext.resources.configuration)) return
            Thread.sleep(100)
        }
        error("display settings did not apply")
    }

    private fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command))
            .use { it.readBytes().decodeToString() }
}
