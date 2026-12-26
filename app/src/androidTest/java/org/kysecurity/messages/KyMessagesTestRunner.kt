package org.kysecurity.messages

import android.app.Application
import android.content.Context
import androidx.test.runner.AndroidJUnitRunner

/** A real reset would end the process with every test in it, so here Android always says no. */
class KyMessagesTestRunner : AndroidJUnitRunner() {
    override fun newApplication(cl: ClassLoader?, className: String?, context: Context?): Application {
        PhoneReset.clear = { false }
        return super.newApplication(cl, className, context)
    }
}
