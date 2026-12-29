package org.kysecurity.messages.notifications

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import kotlinx.coroutines.Job
import org.kysecurity.messages.KyMessagesApp

/**
 * Schedules periodic background unread-count pulls via Android's built-in [JobScheduler].
 * Requires zero Google Play Services dependencies so Play, GitHub, and F-Droid builds all
 * deliver zero-plaintext unread notifications while the app is backgrounded.
 */
object UnreadPollScheduler {
    internal const val JOB_ID = 2001
    private const val POLL_INTERVAL_MS = 15L * 60L * 1000L

    fun schedule(context: Context) {
        val appContext = context.applicationContext
        val scheduler = appContext.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler ?: return
        if (scheduler.getPendingJob(JOB_ID) != null) return
        val job = JobInfo.Builder(
            JOB_ID,
            ComponentName(appContext, UnreadPollJobService::class.java),
        )
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            .setPeriodic(POLL_INTERVAL_MS)
            .setPersisted(true)
            .build()
        runCatching { scheduler.schedule(job) }
    }

    fun cancel(context: Context) {
        val appContext = context.applicationContext
        val scheduler = appContext.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler ?: return
        scheduler.cancel(JOB_ID)
    }
}

/**
 * Unexported [JobService] that pulls only the aggregate unread message count over the
 * authenticated account session (zero message plaintext, zero sender names, zero room names)
 * and updates [MessageNotifier] while the app is backgrounded.
 */
class UnreadPollJobService : JobService() {
    @Volatile
    private var activePollJob: Job? = null

    override fun onStartJob(params: JobParameters): Boolean {
        val app = application as? KyMessagesApp ?: return false
        activePollJob?.cancel()
        activePollJob = app.launchBackgroundUnreadPoll {
            jobFinished(params, false)
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        activePollJob?.cancel()
        activePollJob = null
        return true
    }
}

/**
 * Has the check scheduled again after an update, also when nobody opens the app. Not exported, and only the
 * system can send MY_PACKAGE_REPLACED.
 */
class UpdatedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        (context.applicationContext as? KyMessagesApp)?.keepUnreadPoll()
    }
}
