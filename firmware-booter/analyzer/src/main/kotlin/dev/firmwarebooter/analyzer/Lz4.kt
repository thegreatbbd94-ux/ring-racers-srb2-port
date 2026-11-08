package dev.firmwarebooter.analyzer

import java.io.IOException
import java.io.InputStream

/**
 * Streaming LZ4 decoder supporting the standard frame format (Samsung `.lz4` files, `lz4 -c`)
 * and the legacy frame format (Linux kernel / ramdisk `lz4 -l`). Concatenated frames are decoded
 * back-to-back; skippable frames are ignored. Content checksums are not verified.
 */
public class Lz4InputStream(private val src: InputStream) : InputStream() {
    private var window = ByteArray(0)
    private var dictLen = 0
    private var outStart = 0
    private var outEnd = 0
    private var eof = false
    private var mode = Mode.NONE
    private var blockMax = 0
    private var blockChecksum = false
    private var linked = false
    private val one = ByteArray(1)

    private enum class Mode { NONE, FRAME, LEGACY }

    override fun read(): Int = if (read(one, 0, 1) < 0) -1 else one[0].toInt() and 0xff

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        while (outStart >= outEnd) {
            if (eof) return -1
            nextBlock()
        }
        val n = minOf(len, outEnd - outStart)
        System.arraycopy(window, outStart, b, off, n)
        outStart += n
        return n
    }

    override fun close() { src.close() }

    private fun readLe32OrEof(): Long {
        val b = ByteArray(4)
        var n = 0
        while (n < 4) {
            val r = src.read(b, n, 4 - n)
            if (r < 0) { if (n == 0) return -1 else throw IOException("Truncated LZ4 data") }
            n += r
        }
        return b.le32(0)
    }

    private fun need(n: Int): ByteArray {
        val b = ByteArray(n)
        src.readFully(b)
        return b
    }

    private fun nextBlock() {
        if (mode == Mode.NONE) {
            if (!startFrame()) { eof = true; return }
        }
        if (mode == Mode.FRAME) frameBlock() else legacyBlock()
    }

    /** Reads the next frame header. Returns false at clean EOF. */
    private fun startFrame(): Boolean {
        while (true) {
            val magic = if (pendingMagic >= 0) pendingMagic.also { pendingMagic = -1 } else readLe32OrEof()
            if (magic < 0) return false
            when {
                magic == 0x184D2204L -> {
                    val flg = src.read()
                    val bd = src.read()
                    if (flg < 0 || bd < 0) throw IOException("Truncated LZ4 frame header")
                    if ((flg ushr 6) != 1) throw IOException("Unsupported LZ4 frame version")
                    linked = (flg and 0x20) == 0
                    blockChecksum = (flg and 0x10) != 0
                    val hasSize = (flg and 0x08) != 0
                    val hasDict = (flg and 0x01) != 0
                    blockMax = when ((bd ushr 4) and 7) {
                        4 -> 64 * 1024; 5 -> 256 * 1024; 6 -> 1024 * 1024; 7 -> 4 * 1024 * 1024
                        else -> throw IOException("Bad LZ4 block size id")
                    }
                    if (hasSize) need(8)
                    if (hasDict) need(4)
                    need(1) // header checksum
                    contentChecksum = (flg and 0x04) != 0
                    mode = Mode.FRAME
                    window = ByteArray(64 * 1024 + blockMax)
                    dictLen = 0; outStart = 0; outEnd = 0
                    return true
                }
                magic == 0x184C2102L -> {
                    mode = Mode.LEGACY
                    blockMax = 8 * 1024 * 1024
                    window = ByteArray(blockMax)
                    dictLen = 0; outStart = 0; outEnd = 0
                    return true
                }
                (magic and 0xFFFFFFF0L) == 0x184D2A50L -> {
                    val sz = readLe32OrEof()
                    src.skipFully(sz)
                }
                else -> throw IOException("Not an LZ4 stream (magic 0x%08x)".format(magic))
            }
        }
    }

    private var contentChecksum = false

    private fun frameBlock() {
        val raw = readLe32OrEof()
        if (raw < 0) throw IOException("Truncated LZ4 frame")
        if (raw == 0L) { // EndMark
            if (contentChecksum) need(4)
            mode = Mode.NONE
            return
        }
        val uncompressed = (raw and 0x80000000L) != 0L
        val size = (raw and 0x7FFFFFFFL).toInt()
        if (size > blockMax) throw IOException("LZ4 block larger than declared maximum")
        val data = need(size)
        if (blockChecksum) need(4)
        // Keep up to 64 KiB of history at the front of the window for linked blocks.
        if (outEnd > 0) {
            val keep = if (linked) minOf(outEnd, 64 * 1024) else 0
            if (keep > 0) System.arraycopy(window, outEnd - keep, window, 0, keep)
            dictLen = keep
        }
        val end = if (uncompressed) {
            System.arraycopy(data, 0, window, dictLen, size); dictLen + size
        } else decodeBlock(data, size, window, dictLen)
        outStart = dictLen
        outEnd = end
    }

    private fun legacyBlock() {
        val sz = readLe32OrEof()
        if (sz < 0) { eof = true; mode = Mode.NONE; return }
        // A new frame magic can follow directly after the last block.
        if (sz == 0x184C2102L || sz == 0x184D2204L) {
            mode = Mode.NONE
            pendingMagic = sz
            return
        }
        val data = need(sz.toInt())
        val end = decodeBlock(data, data.size, window, 0)
        outStart = 0
        outEnd = end
    }

    private var pendingMagic: Long = -1

    public companion object {
        /** Decodes one raw LZ4 block from [src] into [dst] starting at [dstPos]; returns the new end position. */
        public fun decodeBlock(src: ByteArray, srcLen: Int, dst: ByteArray, dstPos: Int): Int {
            var s = 0
            var d = dstPos
            try {
                while (s < srcLen) {
                    val token = src[s++].toInt() and 0xff
                    var lit = token ushr 4
                    if (lit == 15) {
                        var b: Int
                        do { b = src[s++].toInt() and 0xff; lit += b } while (b == 255)
                    }
                    if (d + lit > dst.size || s + lit > srcLen) throw IOException("Corrupt LZ4 block (literal run)")
                    System.arraycopy(src, s, dst, d, lit)
                    s += lit; d += lit
                    if (s >= srcLen) break
                    val offset = (src[s].toInt() and 0xff) or ((src[s + 1].toInt() and 0xff) shl 8)
                    s += 2
                    if (offset == 0 || offset > d) throw IOException("Corrupt LZ4 block (offset)")
                    var mlen = token and 15
                    if (mlen == 15) {
                        var b: Int
                        do { b = src[s++].toInt() and 0xff; mlen += b } while (b == 255)
                    }
                    mlen += 4
                    if (d + mlen > dst.size) throw IOException("Corrupt LZ4 block (match run)")
                    var from = d - offset
                    repeat(mlen) { dst[d++] = dst[from++] }
                }
            } catch (e: ArrayIndexOutOfBoundsException) {
                throw IOException("Corrupt LZ4 block (truncated)", e)
            }
            return d
        }
    }
}
