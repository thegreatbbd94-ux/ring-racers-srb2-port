package dev.firmwarebooter.vmcore

import dev.firmwarebooter.analyzer.ArchiveReader
import dev.firmwarebooter.analyzer.FileRandomAccess
import dev.firmwarebooter.analyzer.ImageFormat
import dev.firmwarebooter.analyzer.Magic
import dev.firmwarebooter.analyzer.SingleFileArchive
import dev.firmwarebooter.analyzer.TarArchiveReader
import dev.firmwarebooter.analyzer.ZipArchiveReader
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.zip.GZIPInputStream

class PrepareException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** A flat, uniform view of the files inside any supported firmware container. */
class FirmwareSource private constructor(val entries: MutableList<Entry>, private val closeables: List<Closeable>) : Closeable {
    class Entry(val path: String, val size: Long, val open: () -> InputStream) {
        val base: String = path.substringAfterLast('/').lowercase()
    }

    fun find(vararg bases: String): Entry? = entries.firstOrNull { it.base in bases }
    fun findAll(pred: (Entry) -> Boolean): List<Entry> = entries.filter(pred)
    override fun close() { closeables.forEach { runCatching { it.close() } } }

    companion object {
        fun open(file: File, displayName: String, workDir: File): FirmwareSource {
            val prefix = FileRandomAccess(file).use { it.readAtMost(0, Magic.SNIFF_BYTES) }
            val closeables = ArrayList<Closeable>()
            val entries = ArrayList<Entry>()
            fun addAll(r: ArchiveReader, prefix: String = "") {
                closeables.add(r)
                for (e in r.entries) if (!e.isDirectory) entries.add(Entry(prefix + e.name, e.size) { r.open(e) })
            }
            try {
                when (Magic.detect(prefix)) {
                    ImageFormat.ZIP -> {
                        val r = ZipArchiveReader(file); addAll(r)
                        for (e in r.entries.filter { it.baseName.lowercase().let { n -> n.startsWith("image-") && n.endsWith(".zip") } }) {
                            workDir.mkdirs()
                            val tmp = File.createTempFile("nested", ".zip", workDir)
                            r.open(e).use { i -> tmp.outputStream().use { o -> i.copyTo(o, 1 shl 20) } }
                            closeables.add(Closeable { tmp.delete() })
                            addAll(ZipArchiveReader(tmp), e.name + "!/")
                        }
                    }
                    ImageFormat.GZIP -> {
                        val inner = GZIPInputStream(file.inputStream()).use { it.readNBytes(Magic.SNIFF_BYTES) }
                        if (Magic.detect(inner) == ImageFormat.TAR) addAll(TarArchiveReader(file, gzip = true))
                        else addAll(SingleFileArchive(file, displayName.removeSuffix(".gz"), gzip = true))
                    }
                    ImageFormat.TAR -> addAll(TarArchiveReader(file, gzip = false))
                    ImageFormat.PAYLOAD -> addAll(SingleFileArchive(file, "payload.bin"))
                    ImageFormat.LZ4_FRAME, ImageFormat.LZ4_LEGACY -> addAll(SingleFileArchive(file, displayName.removeSuffix(".lz4")))
                    else -> addAll(SingleFileArchive(file, displayName))
                }
            } catch (e: IOException) {
                closeables.forEach { runCatching { it.close() } }
                throw PrepareException("Cannot open firmware: ${e.message}", e)
            }
            return FirmwareSource(entries, closeables)
        }
    }
}
