package dev.firmwarebooter.analyzer

import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.RandomAccessFile

/** Android sparse image ("simg") support: `system.img`, `super.img` etc. are usually stored this way. */
object SparseImage {
    const val MAGIC: Long = 0xED26FF3AL
    private const val RAW = 0xCAC1
    private const val FILL = 0xCAC2
    private const val DONT_CARE = 0xCAC3
    private const val CRC32 = 0xCAC4

    fun isSparse(prefix: ByteArray): Boolean = prefix.size >= 4 && prefix.le32(0) == MAGIC

    class Header(val blockSize: Int, val totalBlocks: Long, val totalChunks: Long, val fileHeaderSize: Int, val chunkHeaderSize: Int) {
        val logicalSize: Long get() = totalBlocks * blockSize
    }

    fun parseHeader(h: ByteArray): Header {
        if (h.size < 28 || !isSparse(h)) throw IOException("Not a sparse image")
        val fileHdr = h.le16(8)
        val chunkHdr = h.le16(10)
        val blk = h.le32(12)
        if (fileHdr < 28 || chunkHdr < 12 || blk <= 0 || blk % 4 != 0L) throw IOException("Malformed sparse header")
        return Header(blk.toInt(), h.le32(16), h.le32(20), fileHdr, chunkHdr)
    }

    private class Chunk(val type: Int, val blocks: Long, val dataBytes: Long)

    private fun readChunk(input: InputStream, hdr: Header): Chunk {
        val c = ByteArray(hdr.chunkHeaderSize)
        input.readFully(c)
        val type = c.le16(0)
        val blocks = c.le32(4)
        val total = c.le32(8)
        return Chunk(type, blocks, total - hdr.chunkHeaderSize)
    }

    /**
     * Expands [input] into [out], leaving DONT_CARE / zero-fill regions as file holes.
     * Returns the logical image size. Throws if it exceeds [limit].
     */
    fun expand(input: InputStream, out: RandomAccessFile, limit: Long = Long.MAX_VALUE, onProgress: ((Long) -> Unit)? = null): Long {
        val hdr = parseHeader(input.readUpTo(28).let { it })
        if (hdr.fileHeaderSize > 28) input.skipFully((hdr.fileHeaderSize - 28).toLong())
        if (hdr.logicalSize > limit) throw IOException("Image too large (${humanSize(hdr.logicalSize)} > ${humanSize(limit)})")
        var pos = 0L
        val buf = ByteArray(256 * 1024)
        repeat(hdr.totalChunks.toInt()) {
            val ch = readChunk(input, hdr)
            val bytes = ch.blocks * hdr.blockSize
            when (ch.type) {
                RAW -> {
                    out.seek(pos)
                    var left = bytes
                    while (left > 0) {
                        val n = input.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
                        if (n < 0) throw EOFException("Sparse image truncated")
                        out.write(buf, 0, n); left -= n
                    }
                    pos += bytes
                }
                FILL -> {
                    val pat = ByteArray(4); input.readFully(pat)
                    if (pat.any { it.toInt() != 0 }) {
                        out.seek(pos)
                        val block = ByteArray(minOf(bytes, 64L * 1024).toInt() / 4 * 4)
                        for (i in block.indices step 4) System.arraycopy(pat, 0, block, i, 4)
                        var left = bytes
                        while (left > 0) {
                            val n = minOf(left, block.size.toLong()).toInt()
                            out.write(block, 0, n); left -= n
                        }
                    }
                    pos += bytes
                }
                DONT_CARE -> pos += bytes
                CRC32 -> input.skipFully(4)
                else -> throw IOException("Unknown sparse chunk type 0x%x".format(ch.type))
            }
            onProgress?.invoke(pos)
        }
        if (out.length() < pos) out.setLength(pos)
        return pos
    }

    /** Sequential expanding view of a sparse image (holes read as zeros). */
    fun openStream(input: InputStream): InputStream = SparseInputStream(input)

    private class SparseInputStream(private val src: InputStream) : InputStream() {
        private val hdr: Header
        private var chunksLeft: Long
        private var type = -1
        private var left = 0L
        private val pattern = ByteArray(4)
        private var patPos = 0

        init {
            hdr = parseHeader(src.readUpTo(28))
            if (hdr.fileHeaderSize > 28) src.skipFully((hdr.fileHeaderSize - 28).toLong())
            chunksLeft = hdr.totalChunks
        }

        private fun advance(): Boolean {
            while (left == 0L) {
                if (chunksLeft == 0L) return false
                chunksLeft--
                val ch = readChunk(src, hdr)
                type = ch.type
                left = ch.blocks * hdr.blockSize
                when (ch.type) {
                    FILL -> { src.readFully(pattern); patPos = 0 }
                    CRC32 -> { src.skipFully(4); left = 0 }
                    RAW, DONT_CARE -> {}
                    else -> throw IOException("Unknown sparse chunk type")
                }
            }
            return true
        }

        override fun read(): Int {
            val b = ByteArray(1)
            return if (read(b, 0, 1) < 0) -1 else b[0].toInt() and 0xff
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            if (!advance()) return -1
            val n = minOf(len.toLong(), left).toInt()
            when (type) {
                RAW -> {
                    val r = src.read(b, off, n)
                    if (r < 0) throw EOFException("Sparse image truncated")
                    left -= r
                    return r
                }
                FILL -> for (i in 0 until n) { b[off + i] = pattern[patPos]; patPos = (patPos + 1) and 3 }
                else -> java.util.Arrays.fill(b, off, off + n, 0)
            }
            left -= n
            return n
        }

        override fun close() = src.close()
    }
}
