package dev.firmwarebooter.app

import android.content.Context
import android.net.Uri
import android.os.StatFs
import android.provider.OpenableColumns
import dev.firmwarebooter.analyzer.AnalyzerOptions
import dev.firmwarebooter.analyzer.FirmwareAnalyzer
import dev.firmwarebooter.analyzer.FirmwareReport
import dev.firmwarebooter.vmcore.FirmwareRef
import dev.firmwarebooter.vmcore.VmConfig
import dev.firmwarebooter.vmcore.VmPolicy
import java.io.File
import java.io.IOException
import java.util.UUID

/** Copies a picked document into app storage, analyses it, and finally turns it into a VM. */
class Importer(private val ctx: Context) {
    data class Picked(val name: String, val size: Long)

    class Staged(val dir: File, val file: File, val displayName: String)

    fun describe(uri: Uri): Picked {
        ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
            if (c.moveToFirst()) return Picked(c.getString(0) ?: "firmware", if (c.isNull(1)) -1 else c.getLong(1))
        }
        return Picked(uri.lastPathSegment ?: "firmware", -1)
    }

    fun safeName(n: String): String = n.substringAfterLast('/').replace(Regex("""[^\w.\- ()\[\]+]"""), "_").take(120).ifBlank { "firmware.bin" }

    /** Copies [uri] to staging storage, reporting progress; throws IOException (e.g. when space runs out). */
    fun stage(uri: Uri, picked: Picked, isCancelled: () -> Boolean, progress: (Long, Long) -> Unit): Staged {
        val free = StatFs(ctx.filesDir.path).availableBytes
        if (picked.size > 0 && picked.size * 12 / 10 > free)
            throw IOException("Not enough free space: the file is ${picked.size / (1 shl 20)} MB and only ${free / (1 shl 20)} MB is free.")
        val dir = File(ctx.filesDir, "staging/${UUID.randomUUID()}").also { it.mkdirs() }
        val file = File(dir, safeName(picked.name))
        try {
            ctx.contentResolver.openInputStream(uri)?.use { input ->
                file.outputStream().use { out ->
                    val buf = ByteArray(1 shl 20); var done = 0L
                    while (true) {
                        if (isCancelled()) throw java.util.concurrent.CancellationException()
                        val n = input.read(buf); if (n < 0) break
                        out.write(buf, 0, n); done += n; progress(done, picked.size)
                    }
                }
            } ?: throw IOException("Cannot open the selected file.")
        } catch (e: Throwable) { dir.deleteRecursively(); throw e }
        return Staged(dir, file, picked.name)
    }

    fun analyze(staged: Staged, expected: String?, deep: Boolean, engine: QemuEngine, isCancelled: () -> Boolean, progress: (String, Long, Long) -> Unit): FirmwareReport =
        FirmwareAnalyzer(
            AnalyzerOptions(deepVerify = deep, expectedChecksum = expected, workDir = ctx.cacheDir, hostCpu = engine.hostCpu(), originalFileName = staged.displayName),
            { s, d, t -> progress(s, d, t) }, isCancelled,
        ).analyze(staged.file)

    /** Moves the staged file into a new VM directory and saves the VM with sensible defaults. */
    fun createVm(staged: Staged, report: FirmwareReport, name: String): VmConfig {
        val app = ctx.app
        val id = app.library.newId()
        val vmDir = app.library.vmDir(id)
        val fwDir = File(vmDir, "firmware").also { it.mkdirs() }
        val dest = File(fwDir, staged.file.name)
        if (!staged.file.renameTo(dest)) { staged.file.copyTo(dest, overwrite = true); staged.file.delete() }
        staged.dir.deleteRecursively()
        val ref = FirmwareRef(
            fileName = report.fileName, relativePath = "firmware/${dest.name}", sizeBytes = report.fileSize, sha256 = report.digests?.sha256,
            androidName = report.android?.displayName, apiLevel = report.android?.apiLevel, kindLabel = report.kind.label, bootLevel = report.boot.level,
            importedAtMillis = System.currentTimeMillis(),
        )
        val cfg = VmPolicy.defaults(report, app.engine.hostInfo(), id, app.library.uniqueName(name.ifBlank { report.fileName.substringBeforeLast('.') }), ref, System.currentTimeMillis())
        app.library.save(cfg, report)
        return cfg
    }

    fun discard(staged: Staged) { staged.dir.deleteRecursively() }

    /** Removes leftovers from imports that were interrupted. */
    fun cleanStaging() { File(ctx.filesDir, "staging").deleteRecursively() }
}
