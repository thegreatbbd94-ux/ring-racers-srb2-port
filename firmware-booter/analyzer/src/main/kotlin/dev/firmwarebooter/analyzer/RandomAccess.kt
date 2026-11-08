package dev.firmwarebooter.analyzer

import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile

/** Minimal positional read interface used by the filesystem and partition-table parsers. */
interface RandomAccess : Closeable {
    val length: Long

    /** Reads up to [len] bytes at [pos]; returns bytes read or -1 at/after the end. */
    fun readAt(pos: Long, buf: ByteArray, off: Int = 0, len: Int = buf.size - off): Int

    fun readFullyAt(pos: Long, len: Int): ByteArray {
        val out = ByteArray(len)
        var n = 0
        while (n < len) {
            val r = readAt(pos + n, out, n, len - n)
            if (r <= 0) throw IOException("Read past end of image at ${pos + n}")
            n += r
        }
        return out
    }

    /** Like [readFullyAt] but returns a shorter array if the source ends early. */
    fun readAtMost(pos: Long, len: Int): ByteArray {
        if (pos >= length) return ByteArray(0)
        return readFullyAt(pos, minOf(len.toLong(), length - pos).toInt())
    }
}

class FileRandomAccess(file: File) : RandomAccess {
    private val raf = RandomAccessFile(file, "r")
    override val length: Long = raf.length()
    override fun readAt(pos: Long, buf: ByteArray, off: Int, len: Int): Int {
        if (pos >= length) return -1
        raf.seek(pos)
        return raf.read(buf, off, len)
    }
    override fun close() = raf.close()
}

class ByteArrayRandomAccess(private val data: ByteArray) : RandomAccess {
    override val length: Long get() = data.size.toLong()
    override fun readAt(pos: Long, buf: ByteArray, off: Int, len: Int): Int {
        if (pos >= data.size) return -1
        val n = minOf(len.toLong(), data.size - pos).toInt()
        System.arraycopy(data, pos.toInt(), buf, off, n)
        return n
    }
    override fun close() {}
}

/** A window [offset, offset+length) of another source (does not close the base). */
class SliceRandomAccess(private val base: RandomAccess, private val offset: Long, override val length: Long) : RandomAccess {
    override fun readAt(pos: Long, buf: ByteArray, off: Int, len: Int): Int {
        if (pos >= length) return -1
        return base.readAt(offset + pos, buf, off, minOf(len.toLong(), length - pos).toInt())
    }
    override fun close() {}
}

/** A logical device made of consecutive extents of a base source (Android "super" partition members). */
class ExtentsRandomAccess(
    private val base: RandomAccess,
    private val extents: List<Extent>,
) : RandomAccess {
    /** [baseOffset] and [length] are in bytes. Zero extents read as zeros. */
    data class Extent(val baseOffset: Long, val length: Long, val zero: Boolean = false)

    override val length: Long = extents.sumOf { it.length }

    override fun readAt(pos: Long, buf: ByteArray, off: Int, len: Int): Int {
        if (pos >= length) return -1
        var cursor = 0L
        for (e in extents) {
            if (pos < cursor + e.length) {
                val within = pos - cursor
                val n = minOf(len.toLong(), e.length - within).toInt()
                if (e.zero) { java.util.Arrays.fill(buf, off, off + n, 0); return n }
                return base.readAt(e.baseOffset + within, buf, off, n)
            }
            cursor += e.length
        }
        return -1
    }
    override fun close() {}
}
