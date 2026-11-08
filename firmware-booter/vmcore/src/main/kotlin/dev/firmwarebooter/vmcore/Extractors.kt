package dev.firmwarebooter.vmcore

import dev.firmwarebooter.analyzer.ImageFormat
import dev.firmwarebooter.analyzer.Lz4InputStream
import dev.firmwarebooter.analyzer.Magic
import dev.firmwarebooter.analyzer.PayloadOp
import dev.firmwarebooter.analyzer.PayloadParser
import dev.firmwarebooter.analyzer.RandomAccess
import dev.firmwarebooter.analyzer.SparseImage
import dev.firmwarebooter.analyzer.TransferList
import dev.firmwarebooter.analyzer.parseDetailed
import org.brotli.dec.BrotliInputStream
import org.itadaki.bzip2.BZip2InputStream
import org.tukaani.xz.XZInputStream
import java.io.BufferedInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.RandomAccessFile
import java.util.zip.GZIPInputStream

/** Low-level converters from Android distribution formats to raw partition images. */
object Extractors {
    private const val BUF = 1 shl 20

    /** Opens [raw] undoing a gzip or lz4 wrapper, whichever it turns out to be. */
    fun decode(raw: InputStream): InputStream {
        val s = BufferedInputStream(raw, 1 shl 16)
        s.mark(16)
        val head = ByteArray(8); var n = 0
        while (n < 8) { val r = s.read(head, n, 8 - n); if (r < 0) break; n += r }
        s.reset()
        return when (Magic.detect(head.copyOf(n))) {
            ImageFormat.GZIP -> GZIPInputStream(s, 1 shl 16)
            ImageFormat.LZ4_FRAME, ImageFormat.LZ4_LEGACY -> Lz4InputStream(s)
            else -> s
        }
    }

    /** Writes [input] to [dest] as a raw image: undoes gzip/lz4 and expands Android sparse images (keeping holes). */
    fun materialize(input: InputStream, dest: File, maxBytes: Long = Long.MAX_VALUE, tick: (Long) -> Unit = {}): Long {
        dest.parentFile?.mkdirs()
        decode(input).use { d ->
            val s = BufferedInputStream(d, 1 shl 16); s.mark(8)
            val head = ByteArray(4); var n = 0
            while (n < 4) { val r = s.read(head, n, 4 - n); if (r < 0) break; n += r }
            s.reset()
            RandomAccessFile(dest, "rw").use { out ->
                out.setLength(0)
                return if (n == 4 && Magic.detect(head) == ImageFormat.SPARSE) SparseImage.expand(s, out, maxBytes, tick)
                else copyKeepingHoles(s, out, maxBytes, tick)
            }
        }
    }

    /** Copies [input] to [out], seeking over all-zero 4 KiB blocks so the destination stays sparse on disk. */
    fun copyKeepingHoles(input: InputStream, out: RandomAccessFile, maxBytes: Long = Long.MAX_VALUE, tick: (Long) -> Unit = {}): Long {
        val buf = ByteArray(BUF)
        var pos = 0L
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            pos = writeSkippingZeros(out, pos, buf, n)
            if (pos > maxBytes) throw IOException("Image exceeds the ${maxBytes} byte limit")
            tick(pos)
        }
        if (out.length() < pos) out.setLength(pos)
        return pos
    }

    private fun writeSkippingZeros(out: RandomAccessFile, pos: Long, buf: ByteArray, n: Int): Long {
        var i = 0
        while (i < n) {
            val len = minOf(4096, n - i)
            var allZero = true
            for (k in i until i + len) if (buf[k].toInt() != 0) { allZero = false; break }
            if (!allZero) { out.seek(pos + i); out.write(buf, i, len) }
            i += len
        }
        return pos + n
    }

    /** Copies a region of a random-access source to [dest], leaving zero blocks as holes. */
    fun copyRegion(src: RandomAccess, dest: File, tick: (Long) -> Unit = {}) {
        dest.parentFile?.mkdirs()
        RandomAccessFile(dest, "rw").use { out ->
            out.setLength(0)
            val buf = ByteArray(BUF)
            var pos = 0L
            while (pos < src.length) {
                val n = src.readAt(pos, buf, 0, minOf(BUF.toLong(), src.length - pos).toInt())
                if (n <= 0) throw IOException("Short read at $pos")
                writeSkippingZeros(out, pos, buf, n)
                pos += n
                tick(pos)
            }
            out.setLength(src.length)
        }
    }

    // ------------------------------------------------------------------------------------------
    /** Extracts the named partitions from a *full* A/B OTA payload.bin into outDir/<name>.img. */
    fun extractPayload(payload: File, outDir: File, wanted: (String) -> Boolean, tick: (String, Long, Long) -> Unit = { _, _, _ -> }): List<File> {
        val detail = payload.inputStream().buffered().use { PayloadParser.parseDetailed(it) }
        if (detail.info.isIncremental) throw PrepareException("This is an incremental OTA payload; it can't be unpacked without the previous build.")
        val out = ArrayList<File>()
        RandomAccessFile(payload, "r").use { src ->
            for (p in detail.partitions) {
                if (!wanted(p.name)) continue
                val dest = File(outDir, "${p.name}.img"); outDir.mkdirs()
                RandomAccessFile(dest, "rw").use { img ->
                    img.setLength(p.sizeBytes)
                    val total = p.ops.sumOf { it.dataLength }
                    var done = 0L
                    for (op in p.ops) {
                        when (op.type) {
                            PayloadOp.ZERO, PayloadOp.DISCARD -> {}
                            PayloadOp.REPLACE, PayloadOp.REPLACE_BZ, PayloadOp.REPLACE_XZ -> {
                                val raw = ByteArray(op.dataLength.toInt())
                                src.seek(detail.dataStart + op.dataOffset); src.readFully(raw)
                                val decoded: InputStream = when (op.type) {
                                    PayloadOp.REPLACE_XZ -> XZInputStream(raw.inputStream())
                                    PayloadOp.REPLACE_BZ -> BZip2InputStream(raw.inputStream(), false)
                                    else -> raw.inputStream()
                                }
                                var remaining = op.dstExtents
                                val block = ByteArray(1 shl 16)
                                for ((start, num) in remaining) {
                                    var left = num * detail.blockSize
                                    img.seek(start * detail.blockSize)
                                    while (left > 0) {
                                        val n = decoded.read(block, 0, minOf(block.size.toLong(), left).toInt())
                                        if (n < 0) throw IOException("Payload operation for ${p.name} ended early")
                                        img.write(block, 0, n); left -= n
                                    }
                                }
                                done += op.dataLength
                                tick(p.name, done, total)
                            }
                            else -> throw PrepareException("Payload uses an unsupported operation type (${op.type}) for ${p.name}; only full OTAs with REPLACE/XZ/BZ2 are supported.")
                        }
                    }
                }
                out.add(dest)
            }
        }
        return out
    }

    // ------------------------------------------------------------------------------------------
    /** sdat2img: converts `<name>.new.dat[.br]` + `<name>.transfer.list` into a raw image. */
    fun convertBlockOta(transferList: String, dat: InputStream, brotli: Boolean, dest: File, tick: (Long) -> Unit = {}) {
        val lines = transferList.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
        val version = lines.firstOrNull()?.toIntOrNull() ?: throw PrepareException("Bad transfer list")
        val totalBlocks = lines.getOrNull(1)?.toLongOrNull() ?: throw PrepareException("Bad transfer list")
        val tl = TransferList.parse(transferList)
        if (tl != null && tl.isIncremental) throw PrepareException("Incremental block OTA: needs the previous system image.")
        val block = 4096
        dest.parentFile?.mkdirs()
        val data = BufferedInputStream(if (brotli) BrotliInputStream(dat) else dat, 1 shl 20)
        RandomAccessFile(dest, "rw").use { out ->
            out.setLength(0); out.setLength(totalBlocks * block)
            val buf = ByteArray(block * 256)
            var written = 0L
            for (i in (if (version >= 2) 4 else 2) until lines.size) {
                val parts = lines[i].split(' ')
                val cmd = parts[0]
                if (cmd == "new") {
                    val nums = parts[1].split(',').map { it.toLong() }
                    var k = 1
                    while (k + 1 < nums.size) {
                        var left = (nums[k + 1] - nums[k]) * block
                        out.seek(nums[k] * block)
                        while (left > 0) {
                            val n = data.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
                            if (n < 0) throw IOException("system.new.dat ended early")
                            out.write(buf, 0, n); left -= n; written += n
                        }
                        k += 2
                        tick(written)
                    }
                } else if (cmd != "zero" && cmd != "erase") {
                    throw PrepareException("Unsupported transfer-list command '$cmd'")
                }
            }
        }
    }
}
