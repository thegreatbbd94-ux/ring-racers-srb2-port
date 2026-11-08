package dev.firmwarebooter.app

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import dev.firmwarebooter.vmcore.VmEntry
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** Owns all running VM sessions so they survive screen changes; keeps the foreground service alive while any runs. */
class VmManager(private val ctx: Context, private val scope: CoroutineScope) {
    private val sessions = LinkedHashMap<String, VmSession>()
    private val _active = MutableStateFlow<Map<String, VmSession>>(emptyMap())
    val active: StateFlow<Map<String, VmSession>> = _active

    @Synchronized fun sessionFor(id: String): VmSession? = sessions[id]

    @Synchronized fun start(entry: VmEntry): VmSession {
        sessions[entry.config.id]?.let { if (!it.isFinished) return it }
        val app = ctx.app
        val s = VmSession(ctx, entry, app.library.vmDir(entry.config.id), app.engine, scope, onFinished = { onSessionFinished() })
        sessions[entry.config.id] = s
        publish()
        ContextCompat.startForegroundService(ctx, Intent(ctx, VmService::class.java))
        s.start()
        return s
    }

    @Synchronized private fun onSessionFinished() {
        publish()
        if (sessions.values.none { !it.isFinished }) ctx.stopService(Intent(ctx, VmService::class.java))
    }

    @Synchronized fun forget(id: String) { sessions[id]?.takeIf { it.isFinished }?.let { sessions.remove(id); publish() } }

    @Synchronized fun runningCount(): Int = sessions.values.count { !it.isFinished }

    @Synchronized fun stopAll() { sessions.values.filter { !it.isFinished }.forEach { it.forceStop() } }

    private fun publish() { _active.value = LinkedHashMap(sessions) }
}
