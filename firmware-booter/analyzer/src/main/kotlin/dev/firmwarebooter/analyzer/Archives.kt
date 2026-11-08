package dev.firmwarebooter.analyzer

import java.io.BufferedInputStream
import java.io.Closeable
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.InputStream
import java.util.zip.GZIPInputStream
import java.util.zip.ZipException
import java.util.zip.ZipFile

data class ArchiveEntry(
    val name: String,
    /** Uncompressed size, or -1 when unknown (gzip single file). */
    val size: Long,
    val isDirectory: Boolean = false,
    /** CRC-32 recorded in the archive (zip only). */
    val crc32: Long? = null,
) {
    val baseName: String get() = name.trimEnd('/').substringAfterLast('/')
}

interface ArchiveReader : Closeable {
    val entries: List<ArchiveEntry>
    /** Opens the (decompressed) content of [entry]. */
    fun open(entry: ArchiveEntry): InputStream
    /** True when the archive ended unexpectedly (truncated download). */
    val truncated: Boolean get() = false
}

class ZipArchiveReader(file: File) : ArchiveReader {
    private val zip: ZipFile = try { ZipFile(file) } catch (e: ZipException) { throw IOException("Corrupt zip: ${e.message}", e) }
    private val map = HashMap<String, java.util.zip.ZipEntry>()
    override val entries: List<ArchiveEntry>

    init {
        val list = ArrayList<ArchiveEntry>()
        for (e in zip.entries()) {
            map[e.name] = e
            list.add(ArchiveEntry(e.name, e.size, e.isDirectory, e.crc.takeIf { it >= 0 }))
        }
        entries = list
    }

    override fun open(entry: ArchiveEntry): InputStream = zip.getInputStream(map[entry.name] ?: throw IOException("No such entry ${entry.name}"))
    override fun close() = zip.close()
}

object TarHeader {
    fun isValid(b: ByteArray): Boolean {
        if (b.size < 512) return false
        if (b.startsWith(ascii("ustar"), 257)) return true
        // Fall back to checksum check (v7 tar).
        val stored = parseOctal(b, 148, 8) ?: return false
        if (stored == 0L && b.all { it.toInt() == 0 }) return false
        var sum = 0L
        for (i in 0 until 512) sum += if (i in 148 until 156) 32 else b.u8(i)
        return sum == stored && b.u8(0) != 0
    }

    fun parseOctal(b: ByteArray, off: Int, len: Int): Long? {
        if (b.u8(off) and 0x80 != 0) { // base-256
            var v = (b.u8(off) and 0x7f).toLong()
            for (i in 1 until len) v = (v shl 8) or b.u8(off + i).toLong()
            return v
        }
        var v = 0L
        var seen = false
        for (i in off until off + len) {
            val c = b[i].toInt()
            if (c == 0 || c == ' '.code) { if (seen) break else continue }
            if (c < '0'.code || c > '7'.code) return null
            v = v * 8 + (c - '0'.code); seen = true
        }
        return v
    }
}

/** Reads ustar/pax/GNU tar, optionally gzip-compressed. Builds an index up front. */
class TarArchiveReader(private val file: File, private val gzip: Boolean, private val maxEntries: Int = 200_000) : ArchiveReader {
    private class Idx(val entry: ArchiveEntry, val dataOffset: Long)
    private val index = LinkedHashMap<String, Idx>()
    override val entries: List<ArchiveEntry> get() = index.values.map { it.entry }
    override var truncated: Boolean = false
        private set
    /** Total number of bytes occupied by the tar stream (up to the end-of-archive marker) for non-gzip tar. */
    var tarLength: Long = 0
        private set

    init { scan() }

    private fun rawStream(): InputStream = BufferedInputStream(FileInputStream(file), 256 * 1024).let { if (gzip) GZIPInputStream(it, 256 * 1024) else it }

    private fun scan() {
        rawStream().use { s ->
            var pos = 0L
            var longName: String? = null
            var paxPath: String? = null
            var paxSize: Long? = null
            val hdr = ByteArray(512)
            try {
                while (index.size < maxEntries) {
                    val n = s.readUpTo(512).also { System.arraycopy(it, 0, hdr, 0, it.size) }.size
                    if (n == 0) { if (tarLength == 0L) truncated = true; break } // EOF without an end-of-archive marker
                    if (n < 512) { truncated = true; break }
                    if (hdr.all { it.toInt() == 0 }) { tarLength = pos + 512; break }
                    if (!TarHeader.isValid(hdr)) {
                        if (index.isEmpty()) throw IOException("Not a tar archive")
                        break // trailing text such as Samsung's md5 line
                    }
                    pos += 512
                    var size = TarHeader.parseOctal(hdr, 124, 12) ?: throw IOException("Bad tar size field")
                    val type = hdr[156].toInt().toChar()
                    val padded = alignUp(size, 512)
                    when (type) {
                        'x' -> {
                            val data = ByteArray(size.toInt()); s.readFully(data); s.skipFully(padded - size)
                            parsePax(data).let { (p, sz) -> paxPath = p ?: paxPath; paxSize = sz ?: paxSize }
                            pos += padded
                        }
                        'g' -> { s.skipFully(padded); pos += padded }
                        'L' -> {
                            val data = ByteArray(size.toInt()); s.readFully(data); s.skipFully(padded - size)
                            longName = String(data, Charsets.UTF_8).trimEnd('\u0000'); pos += padded
                        }
                        'K' -> { s.skipFully(padded); pos += padded }
                        else -> {
                            var name = hdr.cString(0, 100)
                            if (hdr.startsWith(ascii("ustar"), 257)) {
                                val prefix = hdr.cString(345, 155)
                                if (prefix.isNotEmpty()) name = "$prefix/$name"
                            }
                            longName?.let { name = it }; paxPath?.let { name = it }
                            paxSize?.let { size = it }
                            longName = null; paxPath = null; paxSize = null
                            val isDir = type == '5' || name.endsWith("/")
                            val isFile = type == '0' || type == '\u0000' || type == '7'
                            val dataPad = alignUp(size, 512)
                            if (isFile || isDir) {
                                index[name] = Idx(ArchiveEntry(name.removePrefix("./"), if (isDir) 0 else size, isDir), pos)
                            }
                            s.skipFully(if (isFile) dataPad else 0)
                            pos += if (isFile) dataPad else 0
                        }
                    }
                }
            } catch (e: java.io.EOFException) {
                truncated = true
            } catch (e: java.util.zip.ZipException) {
                truncated = true
            }
            if (!gzip && tarLength == 0L) tarLength = pos
        }
        if (index.isEmpty() && !truncated) throw IOException("Empty tar archive")
    }

    private fun parsePax(data: ByteArray): Pair<String?, Long?> {
        var path: String? = null
        var size: Long? = null
        val text = String(data, Charsets.UTF_8)
        for (rec in text.split('\n')) {
            val sp = rec.indexOf(' ')
            if (sp < 0) continue
            val kv = rec.substring(sp + 1)
            val eq = kv.indexOf('=')
            if (eq < 0) continue
            when (kv.substring(0, eq)) { "path" -> path = kv.substring(eq + 1); "size" -> size = kv.substring(eq + 1).toLongOrNull() }
        }
        return path to size
    }

    override fun open(entry: ArchiveEntry): InputStream {
        val idx = index.values.firstOrNull { it.entry.name == entry.name } ?: throw IOException("No such entry ${entry.name}")
        val raw = rawStream()
        raw.skipFully(idx.dataOffset)
        return BoundedInputStream(raw, idx.entry.size)
    }

    override fun close() {}
}

/** Limits a stream to [limit] bytes and closes the underlying one on close(). */
class BoundedInputStream(private val src: InputStream, private var left: Long) : InputStream() {
    override fun read(): Int {
        if (left <= 0) return -1
        val r = src.read()
        if (r >= 0) left--
        return r
    }
    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (left <= 0) return -1
        val r = src.read(b, off, minOf(len.toLong(), left).toInt())
        if (r > 0) left -= r
        return r
    }
    override fun available(): Int = minOf(src.available().toLong(), left).toInt()
    override fun close() = src.close()
}

/** A single file presented as an archive with one entry (raw .img, .iso, payload.bin, .lz4, .gz). */
class SingleFileArchive(private val file: File, private val entryName: String, private val gzip: Boolean = false) : ArchiveReader {
    override val entries: List<ArchiveEntry> = listOf(ArchiveEntry(entryName, if (gzip) -1 else file.length()))
    override fun open(entry: ArchiveEntry): InputStream =
        BufferedInputStream(FileInputStream(file), 256 * 1024).let { if (gzip) GZIPInputStream(it) else it }
    override fun close() {}
}

/** Samsung Odin `.tar.md5`: a tar with "<md5>  <name>.tar\n" appended to the end. */
object TarMd5 {
    data class Trailer(val md5: String, val name: String, val tarBytes: Long)

    fun readTrailer(file: File): Trailer? {
        val len = file.length()
        if (len < 40) return null
        val tailLen = minOf(len, 1024L).toInt()
        val tail = java.io.RandomAccessFile(file, "r").use { raf -> raf.seek(len - tailLen); ByteArray(tailLen).also { raf.readFully(it) } }
        val text = String(tail, Charsets.ISO_8859_1)
        val m = Regex("""([0-9a-fA-F]{32})[ \t]+\*?([^\r\n]+?)[ \t]*\r?\n?$""").find(text) ?: return null
        val startInTail = m.range.first
        // The hash line must start at a line boundary.
        if (startInTail > 0 && text[startInTail - 1] != '\n' && tail[startInTail - 1].toInt() != 0) return null
        return Trailer(m.groupValues[1].lowercase(), m.groupValues[2], len - tailLen + startInTail)
    }
}

/** Minimal ISO 9660 reader: volume label and the root directory listing. */
object Iso9660 {
    data class Info(val volumeLabel: String, val rootEntries: List<String>, val sizeBytes: Long)

    fun read(ra: RandomAccess): Info? {
        val pvd = ra.readAtMost(16 * 2048L, 2048)
        if (pvd.size < 2048 || pvd[0].toInt() != 1 || !pvd.startsWith(ascii("CD001"), 1)) return null
        val label = String(pvd, 40, 32, Charsets.ISO_8859_1).trim()
        val blocks = pvd.le32(80)
        val rootLba = pvd.le32(156 + 2)
        val rootSize = pvd.le32(156 + 10)
        val names = ArrayList<String>()
        try {
            val dir = ra.readAtMost(rootLba * 2048, minOf(rootSize, 256 * 1024L).toInt())
            var p = 0
            while (p < dir.size) {
                val len = dir.u8(p)
                if (len == 0) { p = ((p / 2048) + 1) * 2048; continue }
                if (p + 33 > dir.size) break
                val nameLen = dir.u8(p + 32)
                if (p + 33 + nameLen > dir.size) break
                val raw = String(dir, p + 33, nameLen, Charsets.ISO_8859_1)
                if (nameLen == 1 && (raw[0].code == 0 || raw[0].code == 1)) { p += len; continue }
                names.add(raw.substringBefore(';').trimEnd('.'))
                p += len
            }
        } catch (_: IOException) {}
        return Info(label, names, blocks * 2048)
    }
}
