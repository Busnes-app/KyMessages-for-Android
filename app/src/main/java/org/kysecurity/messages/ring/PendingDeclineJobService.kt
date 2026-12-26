package org.kysecurity.messages.ring

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.kysecurity.messages.KyMessagesApp

/**
 * Expedited `JobScheduler` job for durable `pending_declines` delivery within the 60-second
 * ring window (`2026-12-11-android-call-ringing-design.md` §5.2, §5.4).
 *
 * - `setExpedited(true)`, `NETWORK_TYPE_ANY`, NOT persisted across reboot, no latency/deadline.
 * - Declared `exported="false"`, `permission="android.permission.BIND_JOB_SERVICE"`,
 *   `directBootAware="false"`.
 */
class PendingDeclineJobService : JobService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var monitorJob: Job? = null

    @Volatile
    private var hasPendingDeclinesSnapshot = true

    override fun onStartJob(params: JobParameters): Boolean {
        val app = applicationContext as? KyMessagesApp ?: return false
        val snap = app.sessionOwner.snapshot.value
        if (app.appReset.owed || !snap.isActive) {
            cancel(this)
            return false
        }
        val startedEpoch = snap.accessEpoch
        app.ringController.onStart()
        monitorJob?.cancel()
        monitorJob = serviceScope.launch {
            // Keep expedited job alive while unexpired pending_declines remain (bounded to <= 65s).
            val deadline = System.currentTimeMillis() + 65_000L
            while (System.currentTimeMillis() < deadline) {
                if (!app.sessionOwner.isActive(startedEpoch)) {
                    hasPendingDeclinesSnapshot = false
                    break
                }
                val remaining = app.ringStore.hasPendingDeclines()
                hasPendingDeclinesSnapshot = remaining
                if (!remaining) break
                delay(1_000L)
            }
            hasPendingDeclinesSnapshot = app.sessionOwner.isActive(startedEpoch) && app.ringStore.hasPendingDeclines()
            jobFinished(params, false)
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        monitorJob?.cancel()
        return hasPendingDeclinesSnapshot
    }

    companion object {
        const val JOB_ID = 42019

        fun schedule(context: Context) {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
            val info = JobInfo.Builder(
                JOB_ID,
                ComponentName(context, PendingDeclineJobService::class.java),
            )
                .setExpedited(true)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPersisted(false)
                .build()
            runCatching { scheduler.schedule(info) }
        }

        fun cancel(context: Context) {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
            runCatching { scheduler.cancel(JOB_ID) }
        }
    }
}
