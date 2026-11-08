package dev.firmwarebooter.analyzer

import java.io.ByteArrayOutputStream
import java.io.IOException

/**
 * Small read-only ext2/3/4 reader (extents + classic block maps, linear and htree directories).
 * Enough to pull `build.prop` and list `lib64/` out of a system/vendor image without mounting it.
 */
class Ext4Reader(private val dev: RandomAccess) {
    private val blockSize: Int
    private val inodesPerGroup: Long
    private val inodeSize: Int
    private val descSize: Int
    private val firstDataBlock: Long
    private val gdtBlock: Long
    val volumeName: String
    val blocksCount: Long

    init {
        val sb = dev.readFullyAt(1024, 1024)
        if (sb.le16(56) != 0xEF53) throw IOException("Not an ext filesystem")
        val logBs = sb.le32(24).toInt()
        if (logBs > 6) throw IOException("Implausible ext block size")
        blockSize = 1024 shl logBs
        inodesPerGroup = sb.le32(40)
        val rev = sb.le32(76)
        inodeSize = if (rev >= 1) sb.le16(88) else 128
        val incompat = sb.le32(96)
        val is64 = incompat and 0x80L != 0L
        descSize = if (is64) maxOf(sb.le16(254), 32) else 32
        firstDataBlock = sb.le32(20)
        gdtBlock = firstDataBlock + 1
        volumeName = sb.cString(120, 16)
        blocksCount = sb.le32(4) or (if (is64) sb.le32(336) shl 32 else 0)
        if (inodesPerGroup == 0L || inodeSize < 128) throw IOException("Corrupt ext superblock")
    }

    private class Inode(val mode: Int, val size: Long, val flags: Long, val iblock: ByteArray, val blocks512: Long)

    private fun readInode(ino: Long): Inode {
        if (ino < 1) throw IOException("Bad inode $ino")
        val group = (ino - 1) / inodesPerGroup
        val idx = (ino - 1) % inodesPerGroup
        val gd = dev.readFullyAt(gdtBlock * blockSize + group * descSize, descSize)
        var table = gd.le32(8)
        if (descSize >= 64) table = table or (gd.le32(40) shl 32)
        val raw = dev.readFullyAt(table * blockSize + idx * inodeSize, 128)
        val mode = raw.le16(0)
        val sizeLo = raw.le32(4)
        val sizeHi = if ((mode and 0xF000) == 0x8000 || (mode and 0xF000) == 0x4000) raw.le32(108) else 0L
        return Inode(mode, sizeLo or (sizeHi shl 32), raw.le32(32), raw.copyOfRange(40, 100), raw.le32(28))
    }

    /** Physical block numbers (0 = hole) for logical blocks 0 until [count]. */
    private fun blockList(inode: Inode, count: Long): LongArray {
        val out = LongArray(count.toInt())
        val ib = inode.iblock
        if (inode.flags and 0x80000L != 0L) {
            walkExtents(ib, 0, out)
        } else {
            var n = 0
            fun add(b: Long) { if (n < out.size) out[n] = b; n++ }
            for (i in 0 until 12) add(ib.le32(i * 4))
            fun indirect(blk: Long, depth: Int) {
                if (n >= out.size) return
                if (blk == 0L) { // hole covering pointersPerBlock^depth blocks
                    var skip = 1L
                    repeat(depth) { skip *= blockSize / 4 }
                    n += skip.toInt().coerceAtMost(Int.MAX_VALUE - n); return
                }
                val data = dev.readFullyAt(blk * blockSize, blockSize)
                for (i in 0 until blockSize / 4) {
                    if (n >= out.size) return
                    val p = data.le32(i * 4)
                    if (depth == 1) add(p) else indirect(p, depth - 1)
                }
            }
            indirect(ib.le32(48), 1)
            indirect(ib.le32(52), 2)
            indirect(ib.le32(56), 3)
        }
        return out
    }

    private fun walkExtents(node: ByteArray, base: Int, out: LongArray) {
        if (node.le16(base) != 0xF30A) throw IOException("Bad extent header")
        val entries = node.le16(base + 2)
        val depth = node.le16(base + 6)
        for (i in 0 until entries) {
            val o = base + 12 + i * 12
            if (o + 12 > node.size) break
            if (depth == 0) {
                val lblk = node.le32(o)
                var len = node.le16(o + 4)
                if (len > 32768) len -= 32768
                val start = node.le32(o + 8) or (node.le16(o + 6).toLong() shl 32)
                for (k in 0 until len) {
                    val li = lblk + k
                    if (li < out.size) out[li.toInt()] = start + k
                }
            } else {
                val leaf = node.le32(o + 4) or (node.le16(o + 8).toLong() shl 32)
                walkExtents(dev.readFullyAt(leaf * blockSize, blockSize), 0, out)
            }
        }
    }

    private fun readData(inode: Inode, max: Long): ByteArray {
        if (inode.flags and 0x10000000L != 0L) { // inline data
            return inode.iblock.copyOf(minOf(inode.size, 60, max).toInt())
        }
        val want = minOf(inode.size, max)
        val nBlocks = (want + blockSize - 1) / blockSize
        val blocks = blockList(inode, nBlocks)
        val out = ByteArrayOutputStream(want.toInt().coerceAtLeast(16))
        for (i in 0 until nBlocks.toInt()) {
            val remaining = want - i.toLong() * blockSize
            val n = minOf(blockSize.toLong(), remaining).toInt()
            if (blocks[i] == 0L) out.write(ByteArray(n)) else out.write(dev.readFullyAt(blocks[i] * blockSize, n))
        }
        return out.toByteArray()
    }

    data class DirEntry(val name: String, val inode: Long, val type: Int)

    private fun listInode(inode: Inode): List<DirEntry> {
        val data = readData(inode, 4L * 1024 * 1024)
        val out = ArrayList<DirEntry>()
        var p = 0
        while (p + 8 <= data.size) {
            val ino = data.le32(p)
            val recLen = data.le16(p + 4)
            val nameLen = data.u8(p + 6)
            if (recLen < 8 || recLen % 4 != 0 || p + recLen > data.size) { // jump to next block on corruption
                p = ((p / blockSize) + 1) * blockSize; continue
            }
            if (ino != 0L && nameLen > 0 && p + 8 + nameLen <= data.size) {
                val name = String(data, p + 8, nameLen, Charsets.UTF_8)
                if (name != "." && name != "..") out.add(DirEntry(name, ino, data.u8(p + 7)))
            }
            p += recLen
        }
        return out
    }

    private fun resolve(path: String, followLast: Boolean = true, depth: Int = 0): Inode? {
        if (depth > 8) return null
        var cur = readInode(2)
        val parts = path.split('/').filter { it.isNotEmpty() }
        for ((i, part) in parts.withIndex()) {
            if ((cur.mode and 0xF000) != 0x4000) return null
            val e = listInode(cur).firstOrNull { it.name == part } ?: return null
            var next = readInode(e.inode)
            if ((next.mode and 0xF000) == 0xA000 && (followLast || i < parts.size - 1)) {
                val target = String(
                    if (next.size < 60 && next.blocks512 == 0L) next.iblock.copyOf(next.size.toInt()) else readData(next, 4096),
                    Charsets.UTF_8,
                )
                val base = parts.take(i).joinToString("/")
                val full = if (target.startsWith("/")) target else "$base/$target"
                val rest = parts.drop(i + 1).joinToString("/")
                next = resolve(normalize(full) + (if (rest.isNotEmpty()) "/$rest" else ""), followLast, depth + 1) ?: return null
            }
            cur = next
        }
        return cur
    }

    private fun normalize(p: String): String {
        val st = ArrayList<String>()
        for (s in p.split('/')) when (s) { "", "." -> {}; ".." -> if (st.isNotEmpty()) st.removeAt(st.size - 1); else -> st.add(s) }
        return st.joinToString("/")
    }

    fun exists(path: String): Boolean = try { resolve(path) != null } catch (_: IOException) { false }

    fun list(path: String): List<DirEntry>? = try {
        resolve(path)?.takeIf { (it.mode and 0xF000) == 0x4000 }?.let { listInode(it) }
    } catch (_: IOException) { null }

    fun readFile(path: String, maxBytes: Long = 4L * 1024 * 1024): ByteArray? = try {
        resolve(path)?.takeIf { (it.mode and 0xF000) == 0x8000 }?.let { readData(it, maxBytes) }
    } catch (_: IOException) { null }
}
