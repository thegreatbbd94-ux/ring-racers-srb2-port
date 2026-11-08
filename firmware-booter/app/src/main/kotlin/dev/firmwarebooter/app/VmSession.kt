package dev.firmwarebooter.app

import android.content.Context
import dev.firmwarebooter.analyzer.AnalysisCancelled
import dev.firmwarebooter.vmcore.Framebuffer
import dev.firmwarebooter.vmcore.ImagePreparer
import dev.firmwarebooter.vmcore.PrepareException
import dev.firmwarebooter.vmcore.Ports
import dev.firmwarebooter.vmcore.QemuCommandBuilder
import dev.firmwarebooter.vmcore.QemuRuntime
import dev.firmwarebooter.vmcore.RfbClient
import dev.firmwarebooter.vmcore.VmEntry
import dev.firmwarebooter.vmcore.VncPassword
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

/** One run of one VM: prepare images -> spawn QEMU -> attach the VNC display -> watch the process. */
class VmSession(
    private val ctx: Context,
    val entry: VmEntry,
    private val vmDir: File,
    private val engine: QemuEngine,
    private val scope: CoroutineScope,
    private val onFinished: () -> Unit,
) {
    sealed interface State {
        data object Idle : State
        data class Preparing(val stage: String, val done: Long, val total: Long) : State
        data object Starting : State
        data class Running(val width: Int, val height: Int) : State
        data object Stopping : State
        data class Stopped(val exitCode: Int?, val note: String?) : State
        data class Failed(val message: String, val advice: String? = null) : State
    }

    private val _state = MutableStateFlow<State>(State.Idle)
    val state: StateFlow<State> = _state

    /** Bumps whenever the guest screen changed. */
    private val _frames = MutableStateFlow(0L)
    val frames: StateFlow<Long> = _frames

    private val _log = MutableStateFlow<List<String>>(emptyList())
    val log: StateFlow<List<String>> = _log

    @Volatile var client: RfbClient? = null; private set
    val framebuffer: Framebuffer? get() = client?.framebuffer
    @Volatile private var process: Process? = null
    private val cancelled = AtomicBoolean(false)
    private val finished = AtomicBoolean(false)
    val isFinished: Boolean get() = finished.get()

    private fun appendLog(line: String) {
        val cur = _log.value
        _log.value = (if (cur.size >= 600) cur.drop(cur.size - 500) else cur) + line
    }

    fun start() {
        scope.launch(Dispatchers.IO) { run() }
    }

    private fun fail(msg: String, advice: String? = null) {
        appendLog("ERROR: $msg")
        _state.value = State.Failed(msg, advice)
        finish()
    }

    private fun finish() {
        if (finished.compareAndSet(false, true)) {
            runCatching { client?.close() }
            File(vmDir, "runtime/vnc.pw").delete()
            onFinished()
        }
    }

    private fun run() {
        val cfg = entry.config
        val report = entry.report
        if (report == null) return fail("The analysis report for this VM is missing.", "Re-import the firmware.")
        val binary = engine.binaryFor(cfg.arch)
            ?: return fail("The QEMU engine for ${cfg.arch.displayName} is not installed in this build.",
                "Firmware Booter does not bundle QEMU. See \"About & limits\" for how to add libqemu-system-*.so binaries.")
        val firmwareFile = File(vmDir, cfg.firmware.relativePath)
        if (!firmwareFile.exists()) return fail("The imported firmware file is missing (${cfg.firmware.relativePath}).", "Delete this VM and import the firmware again.")

        val boot = try {
            ImagePreparer({ stage, d, t -> _state.value = State.Preparing(stage, d, t); if (d == 0L) appendLog(stage) }, { cancelled.get() })
                .prepare(report, firmwareFile, vmDir, cfg)
        } catch (e: AnalysisCancelled) { _state.value = State.Stopped(null, "Cancelled"); return finish()
        } catch (e: PrepareException) { return fail(e.message ?: "Could not prepare the images.")
        } catch (e: IOException) { return fail("Disk error while preparing images: ${e.message}", "Check free storage space.")
        } catch (e: OutOfMemoryError) { return fail("Out of memory while preparing images.") }
        boot.notes.forEach { appendLog("note: $it") }
        if (cancelled.get()) { _state.value = State.Stopped(null, "Cancelled"); return finish() }

        _state.value = State.Starting
        val runtimeDir = File(vmDir, "runtime").also { it.mkdirs() }
        val password = VncPassword.random()
        val pwFile = File(runtimeDir, "vnc.pw").also { it.writeText(password) }
        val serial = File(runtimeDir, "serial.log").also { it.delete() }
        val port = try { Ports.freeVncPort(ctx.app.vms.active.value.values.mapNotNull { it.vncPort }.toSet()) } catch (e: IOException) { return fail("No free local port for the display.") }
        vncPort = port
        val argv = try {
            QemuCommandBuilder.build(cfg, boot, QemuRuntime(binary, engine.shareDir(), port, pwFile, serial))
        } catch (e: IllegalArgumentException) { return fail("Invalid VM configuration: ${e.message}") }
        appendLog("$ " + argv.joinToString(" ") { if (it.contains(' ')) "'$it'" else it })

        writeResolvConf(File(runtimeDir, "resolv.conf"))
        val pb = ProcessBuilder(argv).directory(runtimeDir).redirectErrorStream(true)
        pb.environment()["LD_LIBRARY_PATH"] = engine.libraryPath
        pb.environment()["TMPDIR"] = ctx.cacheDir.path
        pb.environment()["HOME"] = runtimeDir.path
        val proc = try { pb.start() } catch (e: IOException) {
            return fail("Could not start QEMU: ${e.message}", "On Android 10+ the binary must be packaged as a native library (lib*.so) and the app must target API 34 or lower.")
        }
        process = proc

        // stdout/stderr + serial console -> in-app log
        Thread({ proc.inputStream.bufferedReader().useLines { ls -> ls.forEach { appendLog(it) } } }, "qemu-out").also { it.isDaemon = true; it.start() }
        Thread({ tailSerial(serial, proc) }, "qemu-serial").also { it.isDaemon = true; it.start() }

        val rfb = RfbClient("127.0.0.1", port, password, object : RfbClient.Listener {
            override fun onConnected(width: Int, height: Int, name: String) { _state.value = State.Running(width, height); appendLog("display connected: ${width}x$height ($name)") }
            override fun onFrame(fb: Framebuffer) { _frames.value = fb.version; (_state.value as? State.Running)?.let { if (it.width != fb.width || it.height != fb.height) _state.value = State.Running(fb.width, fb.height) } }
        })
        try {
            rfb.connect(60_000) { !proc.isAlive || cancelled.get() }
            client = rfb
        } catch (e: IOException) {
            if (proc.isAlive) { proc.destroyForcibly(); proc.waitFor() }
            val tail = _log.value.takeLast(8).joinToString("\n")
            return fail("The emulator started but its display could not be reached: ${e.message}", if (tail.isNotBlank()) "Last output:\n$tail" else null)
        }

        val code = proc.waitFor()
        val explanation = when {
            _state.value is State.Stopping || cancelled.get() -> "Stopped"
            code == 0 -> "The guest shut down or rebooted."
            else -> "QEMU exited with code $code. See the log."
        }
        _state.value = State.Stopped(code, explanation)
        finish()
    }

    @Volatile var vncPort: Int? = null; private set

    /** QEMU's user-mode networking (libslirp) forwards guest DNS queries to the servers listed in ./resolv.conf. */
    private fun writeResolvConf(f: File) {
        val servers = runCatching {
            val cm = ctx.getSystemService(android.net.ConnectivityManager::class.java)
            cm.getLinkProperties(cm.activeNetwork)?.dnsServers?.filterIsInstance<java.net.Inet4Address>()?.mapNotNull { it.hostAddress }
        }.getOrNull().orEmpty().ifEmpty { listOf("8.8.8.8", "1.1.1.1") }
        f.writeText(servers.joinToString("\n") { "nameserver $it" } + "\n")
    }

    private fun tailSerial(f: File, proc: Process) {
        var pos = 0L
        val partial = StringBuilder()
        while (proc.isAlive) {
            try {
                if (f.exists() && f.length() > pos) {
                    java.io.RandomAccessFile(f, "r").use { r ->
                        r.seek(pos); val buf = ByteArray((f.length() - pos).coerceAtMost(64 * 1024).toInt()); val n = r.read(buf); if (n > 0) {
                            pos += n
                            for (ch in String(buf, 0, n, Charsets.UTF_8)) { if (ch == '\n') { appendLog("[serial] $partial"); partial.clear() } else if (ch != '\r') partial.append(ch) }
                        }
                    }
                } else Thread.sleep(300)
            } catch (_: Exception) { Thread.sleep(500) }
        }
    }

    private fun monitor(cmd: String) {
        runCatching { process?.outputStream?.let { it.write("$cmd\n".toByteArray()); it.flush() } }
    }

    /** ACPI power button: asks Android to shut down cleanly; falls back to quit after [graceMs]. */
    fun requestShutdown(graceMs: Long = 15_000) {
        if (finished.get()) return
        _state.value = State.Stopping
        monitor("system_powerdown")
        scope.launch(Dispatchers.IO) { Thread.sleep(graceMs); if (!finished.get()) forceStop() }
    }

    /** Equivalent to pulling the plug (guest data on the user-data disk may need an fsck on next boot). */
    fun forceStop() {
        if (finished.get()) return
        cancelled.set(true)
        _state.value = State.Stopping
        monitor("quit")
        scope.launch(Dispatchers.IO) { Thread.sleep(2500); process?.takeIf { it.isAlive }?.destroyForcibly() }
    }
}
