package dev.firmwarebooter.analyzer

import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Builders for synthetic firmware files used across the tests. */
object Fx {
    fun b(s: String) = s.toByteArray(Charsets.UTF_8)

    fun zip(vararg entries: Pair<String, ByteArray>, stored: Boolean = false): ByteArray {
        val bos = ByteArrayOutputStream()
        ZipOutputStream(bos).use { z ->
            for ((name, data) in entries) {
                val e = ZipEntry(name)
                if (stored) {
                    e.method = ZipEntry.STORED; e.size = data.size.toLong(); e.compressedSize = data.size.toLong()
                    val crc = java.util.zip.CRC32().also { it.update(data) }; e.crc = crc.value
                }
                z.putNextEntry(e); z.write(data); z.closeEntry()
            }
        }
        return bos.toByteArray()
    }

    fun tar(vararg entries: Pair<String, ByteArray>): ByteArray {
        val bos = ByteArrayOutputStream()
        for ((name, data) in entries) {
            val h = ByteArray(512)
            val nb = name.toByteArray(); System.arraycopy(nb, 0, h, 0, minOf(100, nb.size))
            fun oct(v: Long, off: Int, len: Int) { val s = java.lang.Long.toOctalString(v).padStart(len - 1, '0'); System.arraycopy(s.toByteArray(), 0, h, off, len - 1) }
            oct(420, 100, 8); oct(0, 108, 8); oct(0, 116, 8); oct(data.size.toLong(), 124, 12); oct(0, 136, 12)
            h[156] = '0'.code.toByte()
            System.arraycopy("ustar\u0000".toByteArray(), 0, h, 257, 6); System.arraycopy("00".toByteArray(), 0, h, 263, 2)
            for (i in 148 until 156) h[i] = 32
            val sum = h.sumOf { it.toInt() and 0xff }
            val cs = java.lang.Long.toOctalString(sum.toLong()).padStart(6, '0')
            System.arraycopy(cs.toByteArray(), 0, h, 148, 6); h[154] = 0; h[155] = 32
            bos.write(h); bos.write(data)
            bos.write(ByteArray(((512 - data.size % 512) % 512)))
        }
        bos.write(ByteArray(1024))
        return bos.toByteArray()
    }

    fun md5Hex(data: ByteArray) = Checksums.hex(MessageDigest.getInstance("MD5").digest(data))
    fun sha256Hex(data: ByteArray) = Checksums.hex(MessageDigest.getInstance("SHA-256").digest(data))

    /** Samsung style: tar + "<md5>  name.tar\n". */
    fun tarMd5(name: String, vararg entries: Pair<String, ByteArray>, corrupt: Boolean = false): ByteArray {
        val t = tar(*entries)
        val md5 = if (corrupt) "0".repeat(32) else md5Hex(t)
        return t + b("$md5  $name\n")
    }

    fun gzip(data: ByteArray): ByteArray = ByteArrayOutputStream().also { o -> GZIPOutputStream(o).use { it.write(data) } }.toByteArray()
    fun gunzip(data: ByteArray): ByteArray = GZIPInputStream(data.inputStream()).readBytes()

    /** LZ4 frame made of *uncompressed* blocks (valid per spec; decoder-wise exercises framing). */
    fun lz4Frame(data: ByteArray, blockSize: Int = 64 * 1024): ByteArray {
        val o = ByteArrayOutputStream()
        o.write(byteArrayOf(0x04, 0x22, 0x4D, 0x18))
        o.write(0x60) // version 01, block independent, no checksums, no size
        o.write(0x40) // 64 KiB max block
        o.write(0x00) // header checksum (not verified by our decoder)
        var p = 0
        while (p < data.size) {
            val n = minOf(blockSize, data.size - p)
            o.write(le32(n.toLong() or 0x80000000L)); o.write(data, p, n); p += n
        }
        o.write(le32(0))
        return o.toByteArray()
    }

    fun le32(v: Long) = byteArrayOf(v.toByte(), (v shr 8).toByte(), (v shr 16).toByte(), (v shr 24).toByte())
    fun le16(v: Int) = byteArrayOf(v.toByte(), (v shr 8).toByte())
    fun be32(v: Long) = byteArrayOf((v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(), v.toByte())
    fun be64(v: Long) = be32(v shr 32) + be32(v and 0xffffffffL)

    sealed interface Chunk
    class Raw(val data: ByteArray) : Chunk
    class Fill(val pattern: Int, val blocks: Int) : Chunk
    class DontCare(val blocks: Int) : Chunk

    fun sparse(chunks: List<Chunk>, blockSize: Int = 4096): ByteArray {
        val o = ByteArrayOutputStream()
        var totalBlocks = 0
        val body = ByteArrayOutputStream()
        for (c in chunks) when (c) {
            is Raw -> { val blocks = (c.data.size + blockSize - 1) / blockSize; totalBlocks += blocks
                body.write(le16(0xCAC1)); body.write(le16(0)); body.write(le32(blocks.toLong())); body.write(le32(12L + blocks * blockSize))
                body.write(c.data); body.write(ByteArray(blocks * blockSize - c.data.size)) }
            is Fill -> { totalBlocks += c.blocks
                body.write(le16(0xCAC2)); body.write(le16(0)); body.write(le32(c.blocks.toLong())); body.write(le32(16)); body.write(le32(c.pattern.toLong() and 0xffffffffL)) }
            is DontCare -> { totalBlocks += c.blocks
                body.write(le16(0xCAC3)); body.write(le16(0)); body.write(le32(c.blocks.toLong())); body.write(le32(12)) }
        }
        o.write(le32(SparseImage.MAGIC)); o.write(le16(1)); o.write(le16(0)); o.write(le16(28)); o.write(le16(12))
        o.write(le32(blockSize.toLong())); o.write(le32(totalBlocks.toLong())); o.write(le32(chunks.size.toLong())); o.write(le32(0))
        o.write(body.toByteArray())
        return o.toByteArray()
    }

    /** Wraps raw bytes as a single-chunk sparse image. */
    fun sparseOf(raw: ByteArray) = sparse(listOf(Raw(raw)))

    fun osVersion(a: Int, bb: Int, c: Int, year: Int, month: Int): Long =
        ((((a shl 14) or (bb shl 7) or c).toLong()) shl 11) or (((year - 2000) shl 4) or month).toLong()

    val arm64Kernel: ByteArray = ByteArray(4096).also { System.arraycopy("ARMd".toByteArray(), 0, it, 56, 4) }
    val arm32Kernel: ByteArray = ByteArray(4096).also { System.arraycopy(le32(0x016F2818), 0, it, 36, 4) }
    val x86Kernel: ByteArray = ByteArray(4096).also { System.arraycopy("HdrS".toByteArray(), 0, it, 0x202, 4) }
    val x8664Kernel: ByteArray = x86Kernel.copyOf().also { it[0x236] = 1 }

    fun cpioNewc(vararg files: Pair<String, ByteArray>): ByteArray {
        val o = ByteArrayOutputStream()
        fun entry(name: String, data: ByteArray, mode: Int = 0x81A4) {
            val nm = name.toByteArray() + 0
            o.write(("070701" + listOf(1, mode, 0, 0, 1, 0, data.size, 0, 0, 0, 0, nm.size, 0).joinToString("") { "%08X".format(it) }).toByteArray())
            o.write(nm); o.write(ByteArray((4 - (110 + nm.size) % 4) % 4))
            o.write(data); o.write(ByteArray((4 - data.size % 4) % 4))
        }
        for ((n, d) in files) entry(n, d)
        entry("TRAILER!!!", ByteArray(0), 0)
        return o.toByteArray()
    }

    /** boot.img v0..v2 (page 2048) or v3/v4 (page 4096). */
    fun bootImage(version: Int, kernel: ByteArray, ramdisk: ByteArray = ByteArray(0), os: Long = 0, cmdline: String = ""): ByteArray {
        val page = if (version >= 3) 4096 else 2048
        val h = ByteArray(page)
        System.arraycopy("ANDROID!".toByteArray(), 0, h, 0, 8)
        val bb = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN)
        if (version >= 3) {
            bb.putInt(8, kernel.size); bb.putInt(12, ramdisk.size); bb.putInt(16, os.toInt()); bb.putInt(20, 4096); bb.putInt(40, version)
            System.arraycopy(cmdline.toByteArray(), 0, h, 44, cmdline.length)
        } else {
            bb.putInt(8, kernel.size); bb.putInt(16, ramdisk.size); bb.putInt(36, page); bb.putInt(40, version); bb.putInt(44, os.toInt())
            System.arraycopy(cmdline.toByteArray(), 0, h, 64, minOf(512, cmdline.length))
        }
        val o = ByteArrayOutputStream()
        o.write(h)
        fun padded(d: ByteArray) { o.write(d); o.write(ByteArray(((page - d.size % page) % page))) }
        padded(kernel); padded(ramdisk)
        return o.toByteArray()
    }

    // ---- protobuf / payload.bin ----
    private fun varint(v: Long): ByteArray { val o = ByteArrayOutputStream(); var x = v; while (true) { if (x and 0x7f.inv().toLong() == 0L) { o.write(x.toInt()); break }; o.write(((x and 0x7f) or 0x80).toInt()); x = x ushr 7 }; return o.toByteArray() }
    private fun tagV(f: Int, v: Long) = varint((f.toLong() shl 3) or 0) + varint(v)
    private fun tagL(f: Int, d: ByteArray) = varint((f.toLong() shl 3) or 2) + varint(d.size.toLong()) + d

    fun payloadBin(partitions: List<Triple<String, Long, Boolean>>, minor: Long = 0, spl: String = "2024-01-05", dynamic: List<String> = emptyList(), deltaOps: Boolean = false): ByteArray {
        val m = ByteArrayOutputStream()
        m.write(tagV(3, 4096)); m.write(tagV(12, minor))
        for ((name, size, incremental) in partitions) {
            val pu = ByteArrayOutputStream()
            pu.write(tagL(1, b(name)))
            if (incremental) pu.write(tagL(6, tagV(1, size)))
            pu.write(tagL(7, tagV(1, size)))
            pu.write(tagL(8, tagV(1, if (deltaOps) 4 else 8) + tagV(2, 0)))
            pu.write(tagL(8, tagV(1, 6)))
            m.write(tagL(13, pu.toByteArray()))
        }
        m.write(tagV(14, 1700000000))
        if (dynamic.isNotEmpty()) {
            val grp = tagL(1, b("main")) + tagV(2, 8_000_000_000) + dynamic.joinToString("") { String(tagL(3, b(it)), Charsets.ISO_8859_1) }.toByteArray(Charsets.ISO_8859_1)
            m.write(tagL(15, tagL(1, grp) + tagV(3, 1)))
        }
        m.write(tagL(18, b(spl)))
        val manifest = m.toByteArray()
        return b("CrAU") + be64(2) + be64(manifest.size.toLong()) + be32(0) + manifest + ByteArray(256)
    }

    /** payload.bin whose partitions contain real operations: each op = (type, data, dstStartBlock, dstBlocks). */
    class TestOp(val type: Int, val data: ByteArray, val dstStart: Long, val dstBlocks: Long)
    fun payloadWithOps(partitions: List<Pair<String, List<TestOp>>>, sizes: Map<String, Long>): ByteArray {
        val blob = ByteArrayOutputStream()
        val m = ByteArrayOutputStream()
        m.write(tagV(3, 4096)); m.write(tagV(12, 0))
        for ((name, ops) in partitions) {
            val pu = ByteArrayOutputStream()
            pu.write(tagL(1, b(name)))
            pu.write(tagL(7, tagV(1, sizes.getValue(name))))
            for (op in ops) {
                val off = blob.size().toLong(); blob.write(op.data)
                val ext = tagV(1, op.dstStart) + tagV(2, op.dstBlocks)
                pu.write(tagL(8, tagV(1, op.type.toLong()) + tagV(2, off) + tagV(3, op.data.size.toLong()) + tagL(6, ext)))
            }
            m.write(tagL(13, pu.toByteArray()))
        }
        val manifest = m.toByteArray()
        return b("CrAU") + be64(2) + be64(manifest.size.toLong()) + be32(0) + manifest + blob.toByteArray()
    }

    // ---- LP "super" ----
    fun lpSuper(parts: List<Pair<String, ByteArray>>): ByteArray {
        // geometry @4096, metadata @12288 (4096 + 2*4096), data from 1 MiB
        val dataStart = 1L shl 20
        val partsBytes = ByteArrayOutputStream(); val extBytes = ByteArrayOutputStream()
        var cursor = dataStart
        val image = ByteArrayOutputStream()
        val layout = ArrayList<Pair<Long, ByteArray>>()
        parts.forEachIndexed { idx, (name, data) ->
            val padded = data.copyOf(((data.size + 4095) / 4096) * 4096)
            val p = ByteArray(52); System.arraycopy(name.toByteArray(), 0, p, 0, name.length)
            ByteBuffer.wrap(p).order(ByteOrder.LITTLE_ENDIAN).apply { putInt(40, idx); putInt(44, 1); putInt(48, 0) }
            partsBytes.write(p)
            val e = ByteArray(24)
            ByteBuffer.wrap(e).order(ByteOrder.LITTLE_ENDIAN).apply { putLong(0, padded.size / 512L); putInt(8, 0); putLong(12, cursor / 512) }
            extBytes.write(e)
            layout.add(cursor to padded)
            cursor += padded.size
        }
        val group = ByteArray(48); System.arraycopy("default".toByteArray(), 0, group, 0, 7)
        val tables = partsBytes.toByteArray() + extBytes.toByteArray() + group
        val pOff = 0; val eOff = partsBytes.size(); val gOff = eOff + extBytes.size()
        val header = ByteArray(128)
        ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(0, 0x414C5030); putShort(4, 10); putShort(6, 0); putInt(8, 128); putInt(44, tables.size)
            putInt(80, pOff); putInt(84, parts.size); putInt(88, 52)
            putInt(92, eOff); putInt(96, parts.size); putInt(100, 24)
            putInt(104, gOff); putInt(108, 1); putInt(112, 48)
        }
        val geo = ByteArray(52)
        ByteBuffer.wrap(geo).order(ByteOrder.LITTLE_ENDIAN).apply { putInt(0, 0x616c4467); putInt(4, 52); putInt(40, 65536); putInt(44, 1); putInt(48, 4096) }
        val total = cursor
        val out = ByteArray(total.toInt())
        System.arraycopy(geo, 0, out, 4096, geo.size)
        System.arraycopy(geo, 0, out, 8192, geo.size)
        System.arraycopy(header, 0, out, 12288, header.size)
        System.arraycopy(tables, 0, out, 12288 + 128, tables.size)
        for ((off, d) in layout) System.arraycopy(d, 0, out, off.toInt(), d.size)
        return out
    }

    // ---- ISO 9660 ----
    fun iso(label: String, rootNames: List<String>): ByteArray {
        val out = ByteArray(40 * 2048)
        val pvd = 16 * 2048
        out[pvd] = 1; System.arraycopy("CD001".toByteArray(), 0, out, pvd + 1, 5); out[pvd + 6] = 1
        System.arraycopy(label.padEnd(32).toByteArray(), 0, out, pvd + 40, 32)
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).putInt(pvd + 80, 40)
        val rootLba = 20
        // root directory record inside the PVD
        out[pvd + 156] = 34; ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).apply { putInt(pvd + 156 + 2, rootLba); putInt(pvd + 156 + 10, 2048) }
        var p = rootLba * 2048
        for (n in listOf("\u0000", "\u0001") + rootNames.map { "$it;1" }) {
            val nb = n.toByteArray(Charsets.ISO_8859_1)
            val len = 33 + nb.size + (if (nb.size % 2 == 0) 1 else 0)
            out[p] = len.toByte(); out[p + 32] = nb.size.toByte(); System.arraycopy(nb, 0, out, p + 33, nb.size); p += len
        }
        return out
    }

    fun resource(name: String): ByteArray = gunzip(Fx::class.java.getResourceAsStream("/$name")!!.readBytes())

    fun write(dir: File, name: String, data: ByteArray): File = File(dir, name).also { it.writeBytes(data) }

    val buildPropGsi = """
        ro.build.version.sdk=34
        ro.build.version.release=14
        ro.product.cpu.abilist=arm64-v8a,armeabi-v7a,armeabi
        ro.product.brand=google
        ro.product.device=generic_arm64
        ro.build.fingerprint=google/gsi_arm64/gsi_arm64:14/UP1A.231005.007/10754064:userdebug/dev-keys
    """.trimIndent()
}
