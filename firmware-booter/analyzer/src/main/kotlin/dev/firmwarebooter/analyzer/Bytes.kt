package dev.firmwarebooter.analyzer

import java.io.EOFException
import java.io.InputStream

internal fun ByteArray.u8(o: Int): Int = this[o].toInt() and 0xff
internal fun ByteArray.le16(o: Int): Int = u8(o) or (u8(o + 1) shl 8)
internal fun ByteArray.le32(o: Int): Long =
    (u8(o).toLong()) or (u8(o + 1).toLong() shl 8) or (u8(o + 2).toLong() shl 16) or (u8(o + 3).toLong() shl 24)
internal fun ByteArray.le64(o: Int): Long = le32(o) or (le32(o + 4) shl 32)
internal fun ByteArray.be32(o: Int): Long =
    (u8(o).toLong() shl 24) or (u8(o + 1).toLong() shl 16) or (u8(o + 2).toLong() shl 8) or u8(o + 3).toLong()
internal fun ByteArray.be64(o: Int): Long = (be32(o) shl 32) or be32(o + 4)

/** Reads a NUL-terminated (or full-length) ASCII/UTF-8 string out of a fixed-size field. */
internal fun ByteArray.cString(o: Int, max: Int): String {
    var end = o
    val limit = minOf(size, o + max)
    while (end < limit && this[end].toInt() != 0) end++
    return String(this, o, end - o, Charsets.UTF_8)
}

internal fun ByteArray.startsWith(prefix: ByteArray, at: Int = 0): Boolean {
    if (at < 0 || size < at + prefix.size) return false
    for (i in prefix.indices) if (this[at + i] != prefix[i]) return false
    return true
}

internal fun ascii(s: String): ByteArray = s.toByteArray(Charsets.ISO_8859_1)

/** Reads up to [len] bytes, returning fewer only at EOF. */
internal fun InputStream.readUpTo(len: Int): ByteArray {
    val buf = ByteArray(len)
    var n = 0
    while (n < len) {
        val r = read(buf, n, len - n)
        if (r < 0) break
        n += r
    }
    return if (n == len) buf else buf.copyOf(n)
}

internal fun InputStream.readFully(buf: ByteArray, off: Int = 0, len: Int = buf.size - off) {
    var n = 0
    while (n < len) {
        val r = read(buf, off + n, len - n)
        if (r < 0) throw EOFException("Unexpected end of data (wanted $len bytes, got $n)")
        n += r
    }
}

/** Skips exactly [n] bytes (read-and-discard fallback when skip() makes no progress). */
internal fun InputStream.skipFully(n: Long) {
    var left = n
    val scratch by lazy { ByteArray(64 * 1024) }
    while (left > 0) {
        val s = skip(left)
        if (s > 0) {
            left -= s
        } else {
            val r = read(scratch, 0, minOf(scratch.size.toLong(), left).toInt())
            if (r < 0) throw EOFException("Unexpected end of data while skipping")
            left -= r
        }
    }
}

internal fun alignUp(v: Long, align: Long): Long = if (align <= 0) v else (v + align - 1) / align * align

public fun humanSize(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val units = arrayOf("KiB", "MiB", "GiB", "TiB")
    var v = bytes.toDouble()
    var i = -1
    while (v >= 1024 && i < units.size - 1) { v /= 1024; i++ }
    return String.format(java.util.Locale.ROOT, "%.1f %s", v, units[i])
}

/** Public aliases for helpers other modules need. */
fun java.io.InputStream.readUpToPublic(len: Int): ByteArray = readUpTo(len)
fun alignUpPublic(v: Long, align: Long): Long = alignUp(v, align)
